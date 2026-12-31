//! Memory management, boot module mapping, userspace pager handlers, platform/PCI
//! MMIO mapping, and IOMMU / graceful DMA drain operations.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cairn_abi::{
    CapId, Cqe, PAGE_SIZE, Sqe, cap_rights, cqe_flags, domain_priv, errno, fault_reply,
    flight_event, pci_query,
};
use cairn_core::cspace::CapKind;
use cairn_core::dma_drain::DmaDrainEntry;
use cairn_core::flight::emit_flight;
use cairn_core::qsbr::RetiredItem;
use cairn_core::quota::QuotaId;
use cairn_rt::USER_BOOTSTRAP_VA;

use crate::arch::MapFlags;
use crate::hw;
use crate::mm::frame::{self, PhysAddr};

use super::state::{
    IOMMU_DOMAINS_COUNT, IPC_STATE, QUOTAS, domain_meta, sync_dma_drain_deadline,
};
use super::{
    IommuMapping, KernelRuntime, MAX_ANON_RANGES, MemMapping, MemoryObject, SYS_PROD_VA,
    VCoreState, validate_user_va_range,
};

const HUGE_PAGE_SIZE: usize = 2 * 1024 * 1024;
const HUGE_PAGE_PAGES: usize = HUGE_PAGE_SIZE / PAGE_SIZE;
const HUGE_PAGE_MASK: u64 = (HUGE_PAGE_SIZE as u64) - 1;

/// Returns `true` iff `pages[..512]` forms a naturally 2 MiB-aligned, physically contiguous
/// 2 MiB block eligible for hardware `VSpace::map_2m_page`.
#[inline]
fn is_contiguous_2m_block(pages: &[PhysAddr]) -> bool {
    if pages.len() < HUGE_PAGE_PAGES {
        return false;
    }
    let base = pages[0].0;
    if (base & HUGE_PAGE_MASK) != 0 {
        return false;
    }
    for (k, pa) in pages[..HUGE_PAGE_PAGES].iter().enumerate().skip(1) {
        if pa.0 != base + (k * PAGE_SIZE) as u64 {
            return false;
        }
    }
    true
}

impl KernelRuntime {
    pub(super) fn finish_dma_drain_unmap(&mut self, entry: DmaDrainEntry, force_flr: bool) {
        let page_count = entry.phys_pages.len();
        hw::iommu::with_backend(|be| {
            for i in 0..page_count {
                let page_iova = entry.iova.wrapping_add((i * PAGE_SIZE) as u64);
                let _ = be.unmap_page(entry.iommu_domain_id, page_iova);
            }
            be.sync_iotlb(entry.iommu_domain_id);
        });
        if force_flr {
            if let Some(&(_, dev_idx)) = self
                .iommu_devices
                .iter()
                .find(|&&(dom, _)| dom == entry.iommu_domain_id)
            {
                hw::iommu::with_hardware_state(|st| {
                    if !st.ecam_virt.is_null() {
                        if let Some(dev) = st.device(dev_idx) {
                            let _ = hw::pci::trigger_flr(st.ecam_virt, dev);
                        }
                    }
                });
            }
        }
        let end_iova = entry.iova.saturating_add((page_count * PAGE_SIZE) as u64);
        let mut removed: Vec<IommuMapping> = Vec::new();
        self.iommu_mappings.retain(|m| {
            if m.iommu_dom_id == entry.iommu_domain_id && m.iova >= entry.iova && m.iova < end_iova
            {
                removed.push(*m);
                false
            } else {
                true
            }
        });
        for m in removed {
            if m.mem_obj_id != 0 {
                // Release DMA pin; retires frames only if the MemoryObject was revoked and
                // this was its final active DMA pin.
                let _ = self.unpin_memory_object_dma(m.mem_obj_id);
            } else if frame::is_usable_ram(PhysAddr(m.phys)) {
                // Only retire verified allocator-managed RAM frames (never MMIO); live
                // domain-owned frames are preserved by `is_frame_still_owned`.
                self.qsbr.retire(RetiredItem::QuarantinedFrame {
                    phys: m.phys,
                    pages: 1,
                });
            }
        }
        if self.revoked_iommu_domains.contains(&entry.iommu_domain_id)
            && !self
                .iommu_mappings
                .iter()
                .any(|m| m.iommu_dom_id == entry.iommu_domain_id)
            && !self
                .dma_drain
                .has_pending_for_iommu_domain(entry.iommu_domain_id)
        {
            hw::iommu::with_backend(|be| be.free_domain(entry.iommu_domain_id));
            self.iommu_devices
                .retain(|&(dom, _)| dom != entry.iommu_domain_id);
            IOMMU_DOMAINS_COUNT.store(self.iommu_devices.len() as u32, Ordering::Relaxed);
            self.revoked_iommu_domains
                .retain(|&dom| dom != entry.iommu_domain_id);
        }
        self.advance_qsbr_epoch();
        self.sync_remote_quiescent_states();
        self.drain_qsbr_reclaimable();
    }

    pub(super) fn poll_expired_dma_drains(&mut self) {
        if self.dma_drain.is_empty() {
            self.earliest_dma_drain_deadline_ns = u64::MAX;
            sync_dma_drain_deadline(u64::MAX);
            return;
        }
        let now = crate::arch::monotonic_ns();
        let expired = self.dma_drain.poll_expired(now);
        for entry in expired {
            self.finish_dma_drain_unmap(entry, true);
        }
        if self.dma_drain.is_empty() {
            self.earliest_dma_drain_deadline_ns = u64::MAX;
            sync_dma_drain_deadline(u64::MAX);
        } else if now >= self.earliest_dma_drain_deadline_ns {
            self.earliest_dma_drain_deadline_ns = now.saturating_add(1_000_000);
            sync_dma_drain_deadline(self.earliest_dma_drain_deadline_ns);
        }
    }

    pub(super) fn op_boot_module_info(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if !self.domains[domain_idx].has_priv(domain_priv::BOOT_MODULES) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let idx = sqe.args[0] as usize;
        let Some(file) = self.modules.get(idx) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        Cqe {
            user_data: sqe.user_data,
            result: file.size as i64,
            flags: 0,
            aux32: Self::module_tag(file.path()),
            aux64: 0,
        }
    }

    pub(super) fn op_boot_module_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if !self.domains[domain_idx].has_priv(domain_priv::BOOT_MODULES) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let mod_idx = sqe.args[0] as usize;
        let requested_va = sqe.args[1];
        let Some(&file) = self.modules.get(mod_idx) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        let size = file.size as usize;
        if size == 0 {
            if requested_va != 0 {
                if let Err(e) = validate_user_va_range(requested_va, PAGE_SIZE as u64) {
                    return Cqe::simple(sqe.user_data, e, 0);
                }
            }
            return Cqe {
                user_data: sqe.user_data,
                result: 0,
                flags: 0,
                aux32: 0,
                aux64: requested_va,
            };
        }
        let pages = size.saturating_add(PAGE_SIZE - 1) / PAGE_SIZE;
        let Some(total_map_bytes) = (pages as u64).checked_mul(PAGE_SIZE as u64) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        let auto_allocated = requested_va == 0;
        if !auto_allocated {
            if let Err(e) = validate_user_va_range(requested_va, total_map_bytes) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        let entropy = crate::arch::monotonic_ns()
            ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ sqe.user_data;

        let ro_flags = MapFlags::USER | MapFlags::READ;
        let dst_va = if (file.address as usize & 0xFFF) == 0 {
            let base_pa = (file.address as u64).wrapping_sub(frame::hhdm_offset());
            let mut mem = self.domains[domain_idx].mem.lock();
            if mem.dead || mem.page_tables_freed {
                return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
            }
            let dst_va = if auto_allocated {
                match mem.vma.alloc_auto_va(total_map_bytes, entropy) {
                    Ok(va) => va,
                    Err(e) => return Cqe::simple(sqe.user_data, e, 0),
                }
            } else {
                if let Err(e) = mem.vma.reserve_fixed_va(requested_va, total_map_bytes) {
                    return Cqe::simple(sqe.user_data, e, 0);
                }
                requested_va
            };
            for p in 0..pages {
                let va = dst_va + (p * PAGE_SIZE) as u64;
                let pa = PhysAddr(base_pa + (p * PAGE_SIZE) as u64);
                if let Err(e) = mem.vspace.map_page(va, pa, ro_flags) {
                    for r in 0..p {
                        let _ = mem.vspace.unmap_page(dst_va + (r * PAGE_SIZE) as u64);
                    }
                    mem.vma.free_auto_va(dst_va, total_map_bytes);
                    return Cqe::simple(sqe.user_data, e, 0);
                }
            }
            dst_va
        } else {
            let data = file.data();
            let mut allocated = Vec::with_capacity(pages);
            let dst_va = {
                let mut mem = self.domains[domain_idx].mem.lock();
                if mem.dead || mem.page_tables_freed {
                    return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
                }
                let dst_va = if auto_allocated {
                    match mem.vma.alloc_auto_va(total_map_bytes, entropy) {
                        Ok(va) => va,
                        Err(e) => return Cqe::simple(sqe.user_data, e, 0),
                    }
                } else {
                    if let Err(e) = mem.vma.reserve_fixed_va(requested_va, total_map_bytes) {
                        return Cqe::simple(sqe.user_data, e, 0);
                    }
                    requested_va
                };
                for p in 0..pages {
                    let Some(pa) = frame::alloc_frame() else {
                        for (r, prev_pa) in allocated.into_iter().enumerate() {
                            let _ = mem.vspace.unmap_page(dst_va + (r * PAGE_SIZE) as u64);
                            frame::free_frame(prev_pa);
                        }
                        mem.vma.free_auto_va(dst_va, total_map_bytes);
                        return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
                    };
                    let src_off = p * PAGE_SIZE;
                    let copy_len = (size - src_off).min(PAGE_SIZE);
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            data.as_ptr().add(src_off),
                            frame::phys_to_virt(pa),
                            copy_len,
                        );
                    }
                    let va = dst_va + (p * PAGE_SIZE) as u64;
                    if let Err(e) = mem.vspace.map_page(va, pa, ro_flags) {
                        frame::free_frame(pa);
                        for (r, prev_pa) in allocated.into_iter().enumerate() {
                            let _ = mem.vspace.unmap_page(dst_va + (r * PAGE_SIZE) as u64);
                            frame::free_frame(prev_pa);
                        }
                        mem.vma.free_auto_va(dst_va, total_map_bytes);
                        return Cqe::simple(sqe.user_data, e, 0);
                    }
                    allocated.push(pa);
                }
                dst_va
            };
            self.domains[domain_idx]
                .boot_module_frames
                .extend(allocated);
            dst_va
        };

        Cqe {
            user_data: sqe.user_data,
            result: file.size as i64,
            flags: 0,
            aux32: 0,
            aux64: dst_va,
        }
    }

    pub(super) fn op_mem_alloc(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let quota_cap = CapId(sqe.cap_or_grant);
        let num_pages = sqe.args[0] as usize;
        if !(1..=2048).contains(&num_pages) {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let qid = match self.domains[domain_idx]
            .cspace
            .lookup(quota_cap, cap_rights::GRANT)
        {
            Ok(e) if e.kind == CapKind::MemoryQuota => QuotaId(e.object_id as u32),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let total_bytes = (num_pages * PAGE_SIZE) as u64;
        if let Err(e) = QUOTAS.lock().charge(qid, total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let mut pages = Vec::with_capacity(num_pages);
        let mut remaining = num_pages;
        // Prefer naturally 2 MiB-aligned buddy order-9 blocks for >= 2 MiB requests so
        // `OP_MEM_MAP` automatically promotes them to hardware 2 MiB huge/large pages.
        while remaining >= HUGE_PAGE_PAGES {
            if let Some(base_pa) = frame::alloc_contiguous(HUGE_PAGE_PAGES) {
                for k in 0..HUGE_PAGE_PAGES {
                    pages.push(base_pa.add((k * PAGE_SIZE) as u64));
                }
                remaining -= HUGE_PAGE_PAGES;
            } else {
                break;
            }
        }
        for _ in 0..remaining {
            match frame::alloc_frame() {
                Some(pa) => pages.push(pa),
                None => {
                    for pa in pages {
                        frame::free_frame(pa);
                    }
                    QUOTAS.lock().refund(qid, total_bytes);
                    return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
                }
            }
        }

        let mem_id = self.next_mem_id;
        self.next_mem_id += 1;
        self.memory_objects.push(MemoryObject {
            id: mem_id,
            pages,
            owner_quota: qid,
            mappings: Vec::new(),
            dma_pin_count: 0,
            revoked: false,
        });

        let rights = cap_rights::READ
            | cap_rights::WRITE
            | cap_rights::EXEC
            | cap_rights::MAP
            | cap_rights::GRANT
            | cap_rights::REVOKE;
        match self.alloc_cap(domain_idx, CapKind::Memory, mem_id, rights, None) {
            Ok((mem_cap, _)) => Cqe {
                user_data: sqe.user_data,
                result: mem_cap.raw() as i64,
                flags: 0,
                aux32: num_pages as u32,
                aux64: total_bytes,
            },
            Err(e) => {
                if let Some(pos) = self.memory_objects.iter().position(|m| m.id == mem_id) {
                    let mem = self.memory_objects.swap_remove(pos);
                    for pa in mem.pages {
                        frame::free_frame(pa);
                    }
                }
                QUOTAS.lock().refund(qid, total_bytes);
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    pub(super) fn op_mem_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let mem_cap = CapId(sqe.cap_or_grant);
        let target_dom_cap = CapId(sqe.args[0] as u32);
        let requested_va = sqe.args[1];
        let map_rights = sqe.args[2] as u32;
        let page_offset = (sqe.args[3] & 0xFFFF_FFFF) as usize;
        let page_count_raw = (sqe.args[3] >> 32) as usize;

        if requested_va != 0 && (requested_va & 0xFFF) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let (mem_id, mem_rights) = match self.domains[domain_idx]
            .cspace
            .lookup(mem_cap, cap_rights::MAP)
        {
            Ok(e) if e.kind == CapKind::Memory => (e.object_id, e.rights),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        if (map_rights & !mem_rights) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        // Strict W^X enforcement.
        if (map_rights & cap_rights::WRITE) != 0 && (map_rights & cap_rights::EXEC) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if (map_rights & (cap_rights::READ | cap_rights::WRITE | cap_rights::EXEC)) == 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let req_dom_rights = if target_dom_cap == CapId::SELF_DOMAIN {
            cap_rights::READ
        } else {
            cap_rights::GRANT
        };
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_dom_cap, req_dom_rights)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        let Some(mem_idx) = self.memory_objects.iter().position(|m| m.id == mem_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if self.memory_objects[mem_idx].revoked {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }

        // Enforce per-domain W^X dual-aliasing invariant: a domain may not concurrently map
        // the same MemoryObject with both WRITE and EXEC in its own address space (while
        // permitting cross-domain supervisor RW mirrors).
        let want_write = (map_rights & cap_rights::WRITE) != 0;
        let want_exec = (map_rights & cap_rights::EXEC) != 0;
        if want_exec
            && self.memory_objects[mem_idx]
                .mappings
                .iter()
                .any(|m| m.domain_id == target_id && (m.rights & cap_rights::WRITE) != 0)
        {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if want_write
            && self.memory_objects[mem_idx]
                .mappings
                .iter()
                .any(|m| m.domain_id == target_id && (m.rights & cap_rights::EXEC) != 0)
        {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }

        let total_pages = self.memory_objects[mem_idx].pages.len();
        if page_offset >= total_pages {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let count = if page_count_raw == 0 {
            total_pages - page_offset
        } else {
            page_count_raw
        };
        if count == 0 || page_offset.checked_add(count).is_none_or(|end| end > total_pages) {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let map_bytes = (count * PAGE_SIZE) as u64;
        let auto_allocated = requested_va == 0;
        if !auto_allocated {
            if let Err(e) = validate_user_va_range(requested_va, map_bytes) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        let has_2m_buddy_block = count >= HUGE_PAGE_PAGES
            && is_contiguous_2m_block(&self.memory_objects[mem_idx].pages[page_offset..]);

        let mut flags = MapFlags::USER;
        if (map_rights & cap_rights::READ) != 0 {
            flags |= MapFlags::READ;
        }
        if (map_rights & cap_rights::WRITE) != 0 {
            flags |= MapFlags::WRITE;
        }
        if (map_rights & cap_rights::EXEC) != 0 {
            flags |= MapFlags::EXEC;
        }

        let entropy = crate::arch::monotonic_ns()
            ^ (self.domains[tidx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ sqe.user_data;
        let pages = &self.memory_objects[mem_idx].pages;
        let mut reclaimed_l0: Vec<PhysAddr> = Vec::new();
        let map_outcome: Result<u64, i64> = {
            let mut mem = self.domains[tidx].mem.lock();
            if mem.dead || mem.page_tables_freed {
                Err(errno::ERR_REVOKED)
            } else {
                let dst_va_res = if auto_allocated {
                    if has_2m_buddy_block {
                        mem.vma
                            .alloc_auto_va_aligned(map_bytes, HUGE_PAGE_SIZE as u64, entropy)
                    } else {
                        mem.vma.alloc_auto_va(map_bytes, entropy)
                    }
                } else {
                    let mut overlap = false;
                    for p in 0..count {
                        if mem
                            .vspace
                            .translate(requested_va + (p * PAGE_SIZE) as u64)
                            .is_some()
                        {
                            overlap = true;
                            break;
                        }
                    }
                    if overlap {
                        Err(errno::ERR_BUSY)
                    } else {
                        mem.vma
                            .reserve_fixed_va(requested_va, map_bytes)
                            .map(|()| requested_va)
                    }
                };
                match dst_va_res {
                    Err(e) => Err(e),
                    Ok(dst_va) => {
                        let mut res = Ok(());
                        let mut i = 0usize;
                        while i < count {
                            let va = dst_va + (i * PAGE_SIZE) as u64;
                            if (count - i) >= HUGE_PAGE_PAGES
                                && (va & HUGE_PAGE_MASK) == 0
                                && is_contiguous_2m_block(
                                    &pages[page_offset + i..page_offset + count],
                                )
                            {
                                match mem.vspace.map_2m_page(va, pages[page_offset + i], flags) {
                                    Ok(detached_l0) => {
                                        if let Some(l0_pa) = detached_l0 {
                                            reclaimed_l0.push(l0_pa);
                                        }
                                        i += HUGE_PAGE_PAGES;
                                    }
                                    Err(e) => {
                                        mem.vspace.unmap_range(dst_va, i);
                                        res = Err(e);
                                        break;
                                    }
                                }
                            } else {
                                if let Err(e) =
                                    mem.vspace.map_page(va, pages[page_offset + i], flags)
                                {
                                    mem.vspace.unmap_range(dst_va, i);
                                    res = Err(e);
                                    break;
                                }
                                i += 1;
                            }
                        }
                        if let Err(e) = res {
                            mem.vma.free_auto_va(dst_va, map_bytes);
                            Err(e)
                        } else {
                            Ok(dst_va)
                        }
                    }
                }
            }
        };

        let dst_va = match map_outcome {
            Ok(va) => va,
            Err(e) => {
                if !reclaimed_l0.is_empty() {
                    let asid = self.domains[tidx].vspace_token.asid;
                    self.shootdown_domain_tlb(target_id, asid);
                    for l0_pa in reclaimed_l0 {
                        self.qsbr.retire(RetiredItem::QuarantinedFrame {
                            phys: l0_pa.0,
                            pages: 1,
                        });
                    }
                    self.advance_qsbr_epoch();
                }
                return Cqe::simple(sqe.user_data, e, 0);
            }
        };

        self.memory_objects[mem_idx].mappings.push(MemMapping {
            domain_id: target_id,
            va: dst_va,
            pages: count,
            rights: map_rights,
        });

        let need_shootdown = tidx != domain_idx
            || !reclaimed_l0.is_empty()
            || self.domains[tidx].vcores.len() > 1;
        if need_shootdown {
            let asid = self.domains[tidx].vspace_token.asid;
            self.shootdown_domain_tlb(target_id, asid);
        }
        if !reclaimed_l0.is_empty() {
            for l0_pa in reclaimed_l0 {
                self.qsbr.retire(RetiredItem::QuarantinedFrame {
                    phys: l0_pa.0,
                    pages: 1,
                });
            }
            self.advance_qsbr_epoch();
        }
        Cqe {
            user_data: sqe.user_data,
            result: map_bytes as i64,
            flags: 0,
            aux32: 0,
            aux64: dst_va,
        }
    }

    pub(super) fn op_mem_unmap(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_dom_cap = CapId(sqe.cap_or_grant);
        let va = sqe.args[0];
        let len = sqe.args[1];

        if (len & 0xFFF) != 0 || len > 64 * 1024 * 1024 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if let Err(e) = validate_user_va_range(va, len) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let req_dom_rights = if target_dom_cap == CapId::SELF_DOMAIN {
            cap_rights::READ
        } else {
            cap_rights::GRANT
        };
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_dom_cap, req_dom_rights)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };

        let pages = (len as usize) / PAGE_SIZE;
        let asid = self.domains[tidx].vspace_token.asid;
        {
            let mut mem = self.domains[tidx].mem.lock();
            if !mem.page_tables_freed {
                if let Err(e) = mem.vspace.try_unmap_range(va, pages) {
                    return Cqe::simple(sqe.user_data, e, 0);
                }
                mem.vma.free_auto_va(va, len);
            }
        }

        // Remove/trim/split tracked active MemoryObject mappings overlapping `[va, va + len)`.
        let unmap_end = va.saturating_add(len);
        for mem in &mut self.memory_objects {
            let mut i = 0usize;
            while i < mem.mappings.len() {
                let m = mem.mappings[i];
                if m.domain_id != target_id {
                    i += 1;
                    continue;
                }
                let m_end = m.va.saturating_add((m.pages * PAGE_SIZE) as u64);
                if m_end <= va || m.va >= unmap_end {
                    i += 1;
                    continue;
                }
                if va <= m.va && unmap_end >= m_end {
                    mem.mappings.swap_remove(i);
                } else if va <= m.va && unmap_end < m_end {
                    mem.mappings[i].va = unmap_end;
                    mem.mappings[i].pages = ((m_end - unmap_end) as usize) / PAGE_SIZE;
                    i += 1;
                } else if va > m.va && unmap_end >= m_end {
                    mem.mappings[i].pages = ((va - m.va) as usize) / PAGE_SIZE;
                    i += 1;
                } else {
                    mem.mappings[i].pages = ((va - m.va) as usize) / PAGE_SIZE;
                    mem.mappings.push(MemMapping {
                        domain_id: m.domain_id,
                        va: unmap_end,
                        pages: ((m_end - unmap_end) as usize) / PAGE_SIZE,
                        rights: m.rights,
                    });
                    i += 1;
                }
            }
        }
        // Also prune/trim/split overlapping StandaloneSlab mappings so auto-VA reuse
        // followed by slab revocation can never unmap an unrelated mapping.
        if super::STANDALONE_SLAB_PAGES.load(Ordering::Acquire) > 0 {
            IPC_STATE.lock().prune_slab_mappings(target_id, va, len);
        }
        // Prune any observer telemetry/flight mapping records unmapped by this domain.
        for dom in &mut self.domains {
            if !dom.observer_maps.is_empty() {
                dom.observer_maps
                    .retain(|&(obs_id, obs_va)| !(obs_id == target_id && obs_va >= va && obs_va < unmap_end));
            }
        }

        if !super::VSpace::UNMAP_RANGE_BROADCASTS_TLB {
            self.shootdown_domain_tlb(target_id, asid);
        }
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    pub(super) fn op_pager_register(
        &mut self,
        domain_idx: usize,
        vcore_idx: usize,
        sqe: Sqe,
    ) -> Option<Cqe> {
        let target_cap = CapId(sqe.cap_or_grant);
        let target_id = match self.domains[domain_idx].cspace.lookup(target_cap, 0) {
            Ok(e)
                if e.kind == CapKind::Domain
                    && (e.rights & (cap_rights::GRANT | cap_rights::REVOKE)) != 0 =>
            {
                e.object_id as u32
            }
            Ok(e) if e.kind == CapKind::Domain => {
                return Some(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
            }
            Ok(_) => return Some(Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0)),
            Err(e) => return Some(Cqe::simple(sqe.user_data, e, 0)),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Some(Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0));
        };
        let caller_id = self.domains[domain_idx].id;
        self.domains[tidx].pager_domain_id = Some(caller_id);
        self.domains[tidx].pager_cookie = sqe.args[0];

        // SMP race closure: if a freshly started child VCore hit a page fault on another CPU
        // before the supervisor finished calling `OP_PAGER_REGISTER`, retroactively promote
        // that `Faulted` VCore to `FrozenFault` and deliver `Cqe::fault` to the new pager
        // strictly AFTER the `OP_PAGER_REGISTER` completion CQE.
        if let Some((fvidx, far, pc, is_write, is_exec)) = self.domains[tidx].last_page_fault.take()
            && fvidx < self.domains[tidx].vcores.len()
            && self.domains[tidx].vcores[fvidx].state() == VCoreState::Faulted
        {
            self.domains[tidx].vcores[fvidx].set_state(VCoreState::FrozenFault {
                far,
                pc,
                is_write,
                is_exec,
            });
            self.sync_domain_meta(tidx);
            if let Some(meta) = domain_meta(target_id) {
                meta.exit_marker.store(0, Ordering::Release);
            }
            self.domains[tidx]
                .telemetry()
                .page_faults_pager
                .fetch_add(1, Ordering::Relaxed);
            let access_flags = if is_write {
                cqe_flags::FAULT_WRITE
            } else if is_exec {
                cqe_flags::FAULT_EXEC
            } else {
                cqe_flags::FAULT_READ
            };
            let ts = self.domain_timestamp_ns(tidx);
            emit_flight(
                self.domains[tidx].flight_page(),
                ts,
                flight_event::FAULT_PAGER,
                target_id,
                access_flags,
                far,
                pc,
            );
            let fault_cqe = Cqe::fault(
                sqe.args[0],
                far,
                access_flags,
                target_id as u16,
                fvidx as u16,
                pc,
            );
            if vcore_idx == 0 {
                if let Some(sr) = self.domains[domain_idx].vcores[0].sys_ring.as_ref() {
                    let mut ring = sr.lock_ring();
                    let _ = ring
                        .consumer
                        .push_cqe(Cqe::simple(sqe.user_data, errno::OK, 0));
                    let _ = ring.consumer.push_cqe(fault_cqe);
                }
                return None;
            }
            self.push_system_cqe(domain_idx, fault_cqe);
        }
        Some(Cqe::simple(sqe.user_data, errno::OK, 0))
    }

    pub(super) fn op_anon_range_add(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let start_va = sqe.args[0];
        let len = sqe.args[1];
        let req_rights = if target_cap == CapId::SELF_DOMAIN {
            cap_rights::READ
        } else {
            cap_rights::GRANT
        };
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_cap, req_rights)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if (len & 0xFFF) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if let Err(e) = validate_user_va_range(start_va, len) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let end_va = start_va + len;
        // Reject overlap with kernel-managed fixed SystemRing / ActiveBitmap / UserBootstrap pages.
        let sys_end = SYS_PROD_VA + (3 * PAGE_SIZE) as u64;
        let boot_va = USER_BOOTSTRAP_VA as u64;
        let boot_end = boot_va + PAGE_SIZE as u64;
        if (start_va < sys_end && end_va > SYS_PROD_VA)
            || (start_va < boot_end && end_va > boot_va)
        {
            return Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0);
        }
        let mut mem = self.domains[tidx].mem.lock();
        if mem.anon_ranges.len() >= MAX_ANON_RANGES {
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        }
        mem.anon_ranges.push((start_va, end_va));
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    pub(super) fn op_fault_reply(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let target_id = match self.domains[domain_idx].cspace.lookup(target_cap, 0) {
            Ok(e)
                if e.kind == CapKind::Domain
                    && (e.rights & (cap_rights::REVOKE | cap_rights::GRANT | cap_rights::READ))
                        != 0 =>
            {
                e.object_id as u32
            }
            Ok(e) if e.kind == CapKind::Domain => {
                return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
            }
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        let caller_id = self.domains[domain_idx].id;
        if self.domains[tidx].pager_domain_id != Some(caller_id) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let req_vcore = sqe.args[1] as usize;
        let frozen_info = if let Some(vc) = self.domains[tidx].vcores.get(req_vcore)
            && let VCoreState::FrozenFault {
                far,
                pc,
                is_write,
                is_exec,
            } = vc.state()
        {
            Some((req_vcore, far, pc, is_write, is_exec))
        } else if req_vcore == 0 {
            self.domains[tidx]
                .vcores
                .iter()
                .enumerate()
                .find_map(|(vi, vc)| match vc.state() {
                    VCoreState::FrozenFault {
                        far,
                        pc,
                        is_write,
                        is_exec,
                    } => Some((vi, far, pc, is_write, is_exec)),
                    _ => None,
                })
        } else {
            None
        };
        let Some((frozen_vidx, far, pc, is_write, is_exec)) = frozen_info else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };

        let action = sqe.args[0];
        match action {
            fault_reply::RESUME => {
                self.domains[tidx].vcores[frozen_vidx].set_state(VCoreState::Runnable);
                self.sync_domain_meta(tidx);
                self.enqueue_and_wake(tidx, frozen_vidx);
            }
            fault_reply::RESUME_MAP_ZERO => {
                let page_va = far & !0xFFF;
                if let Err(e) = validate_user_va_range(page_va, PAGE_SIZE as u64) {
                    return Cqe::simple(sqe.user_data, e, 0);
                }
                let asid = self.domains[tidx].vspace_token.asid;
                let existing = {
                    let mem = self.domains[tidx].mem.lock();
                    if mem.dead || mem.page_tables_freed {
                        return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
                    }
                    mem.vspace.translate_with_flags(page_va)
                };
                if let Some((_, existing_flags)) = existing {
                    if (is_write && !existing_flags.contains(MapFlags::WRITE))
                        || (is_exec && !existing_flags.contains(MapFlags::EXEC))
                    {
                        return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                    }
                    // Sibling VCore already mapped this page with sufficient permissions.
                    self.shootdown_domain_tlb(target_id, asid);
                    self.domains[tidx].vcores[frozen_vidx].set_state(VCoreState::Runnable);
                    self.sync_domain_meta(tidx);
                    self.enqueue_and_wake(tidx, frozen_vidx);
                } else {
                    let qid = self.domains[tidx].quota_id;
                    if let Err(e) = QUOTAS.lock().charge(qid, PAGE_SIZE as u64) {
                        return Cqe::simple(sqe.user_data, e, 0);
                    }
                    let Some(pa) = frame::alloc_frame() else {
                        QUOTAS.lock().refund(qid, PAGE_SIZE as u64);
                        return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
                    };
                    let map_res: Result<bool, i64> = {
                        let mut mem = self.domains[tidx].mem.lock();
                        if mem.dead || mem.page_tables_freed {
                            Err(errno::ERR_REVOKED)
                        } else if let Some((_, existing_flags)) =
                            mem.vspace.translate_with_flags(page_va)
                        {
                            // A sibling VCore raced in via demand-zero fast path.
                            if (is_write && !existing_flags.contains(MapFlags::WRITE))
                                || (is_exec && !existing_flags.contains(MapFlags::EXEC))
                            {
                                Err(errno::ERR_PERM)
                            } else {
                                Ok(false)
                            }
                        } else {
                            match mem.vspace.map_page(
                                page_va,
                                pa,
                                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
                            ) {
                                Ok(()) => {
                                    mem.owned_frames.push(pa);
                                    Ok(true)
                                }
                                Err(e) => Err(e),
                            }
                        }
                    };
                    match map_res {
                        Ok(did_map) => {
                            if !did_map {
                                frame::free_frame(pa);
                                QUOTAS.lock().refund(qid, PAGE_SIZE as u64);
                            }
                        }
                        Err(e) => {
                            frame::free_frame(pa);
                            QUOTAS.lock().refund(qid, PAGE_SIZE as u64);
                            return Cqe::simple(sqe.user_data, e, 0);
                        }
                    }
                    self.shootdown_domain_tlb(target_id, asid);
                    self.sync_domain_quota_telemetry(tidx);
                    self.domains[tidx].vcores[frozen_vidx].set_state(VCoreState::Runnable);
                    self.sync_domain_meta(tidx);
                    self.enqueue_and_wake(tidx, frozen_vidx);
                }
            }
            fault_reply::TERMINATE => {
                let ts = self.domain_timestamp_ns(tidx);
                let aux = (action as u32) | ((is_write as u32) << 8) | ((is_exec as u32) << 9);
                emit_flight(
                    self.domains[tidx].flight_page(),
                    ts,
                    flight_event::FAULT_PAGER,
                    target_id,
                    aux,
                    far,
                    pc,
                );
                self.teardown_domain(tidx);
                return Cqe::simple(sqe.user_data, errno::OK, 0);
            }
            _ => return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        }

        let ts = self.domain_timestamp_ns(tidx);
        let aux = (action as u32) | ((is_write as u32) << 8) | ((is_exec as u32) << 9);
        emit_flight(
            self.domains[tidx].flight_page(),
            ts,
            flight_event::FAULT_PAGER,
            target_id,
            aux,
            far,
            pc,
        );
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    pub(super) fn op_pci_enum_info(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if !self.domains[domain_idx].has_priv(domain_priv::PCI_IOMMU) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let dev_idx = sqe.args[0] as usize;
        let query = sqe.args[1];
        let sub = sqe.args[2] as usize;

        hw::iommu::with_hardware_state(|st| {
            let Some(dev) = st.device(dev_idx) else {
                return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
            };
            match query {
                pci_query::IDENTITY => Cqe {
                    user_data: sqe.user_data,
                    result: dev.packed_vendor_device() as i64,
                    flags: 0,
                    aux32: dev.packed_bdf_irq(),
                    aux64: dev.packed_class(),
                },
                pci_query::BAR_INFO => {
                    if sub >= 6 {
                        return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
                    }
                    let bar = dev.bars[sub];
                    Cqe {
                        user_data: sqe.user_data,
                        result: bar.size as i64,
                        flags: 0,
                        aux32: bar.flags(),
                        aux64: bar.base,
                    }
                }
                pci_query::VIRTIO_CAP => {
                    if !(1..=4).contains(&sub) {
                        return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
                    }
                    let Some(cap) = dev.virtio_caps[sub] else {
                        return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
                    };
                    Cqe {
                        user_data: sqe.user_data,
                        result: cap.bar as i64,
                        flags: 0,
                        aux32: cap.offset,
                        aux64: cap.notify_off_multiplier as u64,
                    }
                }
                _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
            }
        })
    }

    pub(super) fn op_platform_mmio_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if !self.domains[domain_idx].has_priv(domain_priv::PCI_IOMMU) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let device_id = sqe.args[0];
        let dst_va = sqe.args[1];
        if device_id != cairn_abi::platform_mmio::CONSOLE_UART
            || dst_va == 0
            || (dst_va & 0xFFF) != 0
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if let Err(e) = validate_user_va_range(dst_va, PAGE_SIZE as u64) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let Some((uart_pa, uart_kind)) = crate::arch::PLATFORM_UART_MMIO else {
            return Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0);
        };
        let flags = MapFlags::USER | MapFlags::READ | MapFlags::WRITE | MapFlags::DEVICE;
        {
            let mut mem = self.domains[domain_idx].mem.lock();
            if mem.dead || mem.page_tables_freed {
                return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
            }
            if let Err(e) = mem.vma.reserve_fixed_va(dst_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
            if let Err(e) = mem.vspace.map_page(dst_va, PhysAddr(uart_pa), flags) {
                mem.vma.free_auto_va(dst_va, PAGE_SIZE as u64);
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        let dom_id = self.domains[domain_idx].id;
        let asid = self.domains[domain_idx].vspace_token.asid;
        self.shootdown_domain_tlb(dom_id, asid);
        self.console_uart_mmio_owner = Some(self.domains[domain_idx].id);
        super::CONSOLE_OWNED_BY_USER.store(true, Ordering::Release);
        super::HAS_CONSOLE_WAITERS.store(false, Ordering::Release);
        Cqe {
            user_data: sqe.user_data,
            result: PAGE_SIZE as i64,
            flags: 0,
            aux32: uart_kind,
            aux64: uart_pa,
        }
    }

    pub(super) fn op_pci_bar_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if !self.domains[domain_idx].has_priv(domain_priv::PCI_IOMMU) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let dev_idx = sqe.args[0] as usize;
        let bar_idx = sqe.args[1] as usize;
        let dst_va = sqe.args[2];
        if bar_idx >= 6 || dst_va == 0 || (dst_va & 0xFFF) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let Some(bar) =
            hw::iommu::with_hardware_state(|st| st.device(dev_idx).map(|d| d.bars[bar_idx]))
        else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        if bar.base == 0 || bar.size == 0 || bar.is_io {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let base_aligned = bar.base & !0xFFF;
        let pages = ((bar.size as usize).saturating_add(PAGE_SIZE - 1) / PAGE_SIZE).clamp(1, 64);
        if let Err(e) = validate_user_va_range(dst_va, (pages * PAGE_SIZE) as u64) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let flags = MapFlags::USER | MapFlags::READ | MapFlags::WRITE | MapFlags::DEVICE;

        {
            let mut mem = self.domains[domain_idx].mem.lock();
            if mem.dead || mem.page_tables_freed {
                return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
            }
            if let Err(e) = mem.vma.reserve_fixed_va(dst_va, (pages * PAGE_SIZE) as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
            for p in 0..pages {
                let va = dst_va.wrapping_add((p * PAGE_SIZE) as u64);
                let pa = PhysAddr(base_aligned.wrapping_add((p * PAGE_SIZE) as u64));
                if let Err(e) = mem.vspace.map_page(va, pa, flags) {
                    for r in 0..p {
                        let _ = mem
                            .vspace
                            .unmap_page(dst_va.wrapping_add((r * PAGE_SIZE) as u64));
                    }
                    mem.vma.free_auto_va(dst_va, (pages * PAGE_SIZE) as u64);
                    return Cqe::simple(sqe.user_data, e, 0);
                }
            }
        }
        let dom_id = self.domains[domain_idx].id;
        let asid = self.domains[domain_idx].vspace_token.asid;
        self.shootdown_domain_tlb(dom_id, asid);
        Cqe::simple(sqe.user_data, bar.size as i64, 0)
    }

    pub(super) fn op_iommu_domain_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if !self.domains[domain_idx].has_priv(domain_priv::PCI_IOMMU) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let dev_idx = sqe.args[0] as usize;
        let Some(req_id) =
            hw::iommu::with_hardware_state(|st| st.device(dev_idx).map(|d| d.requester_id()))
        else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };

        let (iommu_dom, kind) = match hw::iommu::with_backend(|be| {
            let dom = be.create_domain()?;
            if let Err(e) = be.attach_device(dom, req_id) {
                be.free_domain(dom);
                return Err(e);
            }
            Ok::<(u32, u32), i64>((dom, be.kind()))
        }) {
            Ok(v) => v,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let rights = cap_rights::READ
            | cap_rights::WRITE
            | cap_rights::DMA
            | cap_rights::REVOKE
            | cap_rights::GRANT;
        match self.alloc_cap(
            domain_idx,
            CapKind::IommuDomain,
            iommu_dom as u64,
            rights,
            None,
        ) {
            Ok((cap_id, _)) => {
                self.iommu_devices.push((iommu_dom, dev_idx));
                IOMMU_DOMAINS_COUNT.store(self.iommu_devices.len() as u32, Ordering::Relaxed);
                let ts = self.domain_timestamp_ns(domain_idx);
                emit_flight(
                    self.domains[domain_idx].flight_page(),
                    ts,
                    flight_event::IOMMU_OP,
                    self.domains[domain_idx].id,
                    iommu_dom,
                    req_id as u64,
                    kind as u64,
                );
                Cqe {
                    user_data: sqe.user_data,
                    result: cap_id.raw() as i64,
                    flags: 0,
                    aux32: kind,
                    aux64: iommu_dom as u64,
                }
            }
            Err(e) => {
                hw::iommu::with_backend(|be| be.free_domain(iommu_dom));
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    pub(super) fn op_iommu_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if !self.domains[domain_idx].has_priv(domain_priv::PCI_IOMMU) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let cap_id = CapId(sqe.cap_or_grant);
        let iommu_dom_id = match self.domains[domain_idx]
            .cspace
            .lookup(cap_id, cap_rights::DMA)
        {
            Ok(e) if e.kind == CapKind::IommuDomain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        if self.revoked_iommu_domains.contains(&iommu_dom_id)
            || !self.iommu_devices.iter().any(|&(dom, _)| dom == iommu_dom_id)
        {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }

        let iova = sqe.args[0];
        let user_va = sqe.args[1];
        let len = sqe.args[2];
        let writable = sqe.args[3] != 0;

        if (iova & 0xFFF) != 0
            || (user_va & 0xFFF) != 0
            || (len & 0xFFF) != 0
            || !(4096..=(2 * 1024 * 1024)).contains(&len)
            || iova.checked_add(len).is_none()
            || user_va.checked_add(len).is_none()
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if self.revoked_iommu_domains.contains(&iommu_dom_id) {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let end_iova = iova + len;
        if self.iommu_mappings.iter().any(|m| {
            m.iommu_dom_id == iommu_dom_id && m.iova >= iova && m.iova < end_iova
        }) {
            return Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0);
        }

        let page_count = (len as usize) / PAGE_SIZE;
        let mut translated: Vec<(u64, u64, u64)> = Vec::with_capacity(page_count);
        {
            let dom = &self.domains[domain_idx];
            let mem = dom.mem.lock();
            if mem.dead || mem.page_tables_freed {
                return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
            }
            for p in 0..page_count {
                let off = (p * PAGE_SIZE) as u64;
                let page_va = user_va + off;
                let Some((pa, pte_flags)) = mem.vspace.translate_with_flags(page_va) else {
                    return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
                };
                if !pte_flags.contains(MapFlags::USER) || pte_flags.contains(MapFlags::DEVICE) {
                    return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                }
                if writable
                    && (!pte_flags.contains(MapFlags::WRITE)
                        || pte_flags.contains(MapFlags::EXEC))
                {
                    return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                }
                let page_pa = PhysAddr(pa.0 & !0xFFF);

                // Reject non-RAM physical addresses (PCI BAR MMIO, UART MMIO, kmsg, vDSO,
                // telemetry, flight recorder, system rings, boot modules).
                if !frame::is_usable_ram(page_pa) {
                    return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                }
                if dom.vcores.iter().any(|vc| vc.owns_frame(page_pa))
                    || page_pa == dom.telemetry_pa
                    || page_pa == dom.flight_pa
                    || page_pa == dom.boot_pa
                    || (dom.syscall_trap_frame_pa != 0 && page_pa.0 == dom.syscall_trap_frame_pa)
                {
                    return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                }

                let mem_obj_id = if let Some(mo) = self
                    .memory_objects
                    .iter()
                    .find(|m| !m.revoked && m.pages.contains(&page_pa))
                {
                    let mapping_ok = mo.mappings.iter().any(|m| {
                        let m_end = m.va.saturating_add((m.pages * PAGE_SIZE) as u64);
                        m.domain_id == dom.id
                            && page_va >= m.va
                            && page_va < m_end
                            && (!writable
                                || ((m.rights & cap_rights::WRITE) != 0
                                    && (m.rights & cap_rights::EXEC) == 0))
                    });
                    if !mapping_ok {
                        return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                    }
                    mo.id
                } else if mem.owned_frames.contains(&page_pa) {
                    0
                } else {
                    return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                };

                translated.push((iova + off, page_pa.0, mem_obj_id));
            }
        }

        let map_res: Result<(), i64> = hw::iommu::with_backend(|be| {
            for (idx, &(page_iova, page_pa, _)) in translated.iter().enumerate() {
                if let Err(e) = be.map_page(iommu_dom_id, page_iova, page_pa, writable) {
                    for &(prev_iova, _, _) in &translated[..idx] {
                        let _ = be.unmap_page(iommu_dom_id, prev_iova);
                    }
                    be.sync_iotlb(iommu_dom_id);
                    return Err(e);
                }
            }
            be.sync_iotlb(iommu_dom_id);
            Ok(())
        });

        if let Err(e) = map_res {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let owner_id = self.domains[domain_idx].id;
        for (page_iova, page_pa, mem_obj_id) in translated {
            if mem_obj_id != 0 {
                if let Some(mem) = self.memory_objects.iter_mut().find(|m| m.id == mem_obj_id) {
                    mem.dma_pin_count = mem.dma_pin_count.saturating_add(1);
                }
            }
            self.iommu_mappings.push(IommuMapping {
                iommu_dom_id,
                iova: page_iova,
                phys: page_pa,
                owner_domain_id: owner_id,
                mem_obj_id,
            });
        }
        self.domains[domain_idx]
            .telemetry()
            .iommu_maps
            .fetch_add(1, Ordering::Relaxed);
        let ts = self.domain_timestamp_ns(domain_idx);
        emit_flight(
            self.domains[domain_idx].flight_page(),
            ts,
            flight_event::IOMMU_OP,
            owner_id,
            iommu_dom_id,
            iova,
            len,
        );
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    pub(super) fn op_iommu_unmap(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if !self.domains[domain_idx].has_priv(domain_priv::PCI_IOMMU) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let cap_id = CapId(sqe.cap_or_grant);
        let iommu_dom_id = match self.domains[domain_idx]
            .cspace
            .lookup(cap_id, cap_rights::DMA)
        {
            Ok(e) if e.kind == CapKind::IommuDomain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        if self.revoked_iommu_domains.contains(&iommu_dom_id)
            || !self.iommu_devices.iter().any(|&(dom, _)| dom == iommu_dom_id)
        {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }

        let iova = sqe.args[0];
        let len = sqe.args[1];
        if (iova & 0xFFF) != 0
            || (len & 0xFFF) != 0
            || !(4096..=(2 * 1024 * 1024)).contains(&len)
            || iova.checked_add(len).is_none()
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let page_count = (len as usize) / PAGE_SIZE;
        let res: Result<(), i64> = hw::iommu::with_backend(|be| {
            let mut first_err = Ok(());
            for p in 0..page_count {
                let page_iova = iova + (p * PAGE_SIZE) as u64;
                if let Err(e) = be.unmap_page(iommu_dom_id, page_iova) {
                    if first_err.is_ok() {
                        first_err = Err(e);
                    }
                }
            }
            be.sync_iotlb(iommu_dom_id);
            first_err
        });

        let end_iova = iova + len;
        // Coalesce repeated `mem_obj_id` unpins so unmapping a 512-page MemoryObject scans
        // `self.memory_objects` once instead of 512 times.
        let mut unpinned_counts: Vec<(u64, u32)> = Vec::new();
        self.iommu_mappings.retain(|m| {
            if m.iommu_dom_id == iommu_dom_id && m.iova >= iova && m.iova < end_iova {
                if m.mem_obj_id != 0 {
                    if let Some(entry) =
                        unpinned_counts.iter_mut().find(|(id, _)| *id == m.mem_obj_id)
                    {
                        entry.1 = entry.1.saturating_add(1);
                    } else {
                        unpinned_counts.push((m.mem_obj_id, 1));
                    }
                }
                false
            } else {
                true
            }
        });
        let mut retired_any = false;
        for (mem_id, cnt) in unpinned_counts {
            if self.unpin_memory_object_dma_count(mem_id, cnt) {
                retired_any = true;
            }
        }
        if retired_any {
            self.advance_qsbr_epoch();
            self.sync_remote_quiescent_states();
            self.drain_qsbr_reclaimable();
        }

        let ts = self.domain_timestamp_ns(domain_idx);
        emit_flight(
            self.domains[domain_idx].flight_page(),
            ts,
            flight_event::IOMMU_OP,
            self.domains[domain_idx].id,
            iommu_dom_id,
            iova,
            len,
        );

        match res {
            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    pub(super) fn op_dma_drain_confirm(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let drain_id = sqe.args[0];
        let caller_id = self.domains[domain_idx].id;
        match self.dma_drain.confirm_drain(caller_id, drain_id) {
            Ok(entry) => {
                self.finish_dma_drain_unmap(entry, false);
                if self.dma_drain.is_empty() {
                    self.earliest_dma_drain_deadline_ns = u64::MAX;
                    sync_dma_drain_deadline(u64::MAX);
                }
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }
}
