//! Native Intel VT-d (DMAR DRHD) hardware IOMMU driver (`QEMU -M q35 -device intel-iommu,intremap=off`).
//!
//! Dynamically selects 3-level (39-bit AGAW, QEMU default `aw-bits=39`) or 4-level (48-bit AGAW)
//! Second-Level Page Tables (SLPT) from `CAP.SAGAW`, defaults all unattached Root and Context
//! entries to non-present (`Present = 0`, blocking unattached DMA) rather than Pass-Through,
//! and synchronizes Context Cache and IOTLB via hardware register invalidation (`CCMD`, `IOTLB_REG`).

#![allow(dead_code)]

use core::hint::spin_loop;
use core::sync::atomic::{Ordering, fence};

use cairn_abi::{errno, iommu_kind};

use crate::arch::pt_walk::{self, KernelPtMem, PtConfig, PtMem, Unmap4kOutcome};
use crate::mm::frame::{self, PAGE_SIZE, PhysAddr};

const VTD_MMIO_SIZE: usize = 0x1000;

// Intel VT-d register offsets.
const REG_VER: usize = 0x00;
const REG_CAP: usize = 0x08;
const REG_ECAP: usize = 0x10;
const REG_GCMD: usize = 0x18;
const REG_GSTS: usize = 0x1C;
const REG_RTADDR: usize = 0x20;
const REG_CCMD: usize = 0x28;
const REG_FSTS: usize = 0x34;

// GCMD / GSTS bits.
const GCMD_TE: u32 = 1 << 31;
const GCMD_SRTP: u32 = 1 << 30;
const GCMD_QIE: u32 = 1 << 26;
const GCMD_IRE: u32 = 1 << 25;
const GSTS_TES: u32 = 1 << 31;
const GSTS_RTPS: u32 = 1 << 30;
const GSTS_QIES: u32 = 1 << 26;
const GSTS_IRES: u32 = 1 << 25;
// Persistent enable bits in GSTS preserved when writing GCMD (explicitly excludes QIE/IRE
// because this driver uses register-based invalidation, which VT-d ignores while QIES == 1).
const GSTS_PERSISTENT_MASK: u32 = (1 << 31) | (1 << 28) | (1 << 23);
// Full persistent mask used only when clearing firmware-enabled IRE/QIE bits during init.
const GSTS_ALL_ENABLE_MASK: u32 = (1 << 31) | (1 << 28) | (1 << 26) | (1 << 25) | (1 << 23);

// CCMD bits.
const CCMD_ICC: u64 = 1 << 63;
const CCMD_CIRG_GLOBAL: u64 = 1 << 61;

// IOTLB_REG bits.
const IOTLB_IVT: u64 = 1 << 63;
const IOTLB_IIRG_GLOBAL: u64 = 1 << 60;
const IOTLB_IIRG_DOMAIN: u64 = 2 << 60;
const IOTLB_DR: u64 = 1 << 49;
const IOTLB_DW: u64 = 1 << 48;

// SLPT constants.
const PAGE_OFFSET_MASK: u64 = (PAGE_SIZE as u64) - 1;
const PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const SLPT_READ: u64 = 1 << 0;
const SLPT_WRITE: u64 = 1 << 1;

const POLL_MAX_SPINS: usize = 1_000_000;
const MAX_DOMAINS: usize = 64;

#[derive(Clone, Copy)]
struct VtdDomain {
    id: u32,
    slpt_root: PhysAddr,
    attached_rid: Option<u16>,
}

/// Intel VT-d DMA Remapping Hardware Unit (DRHD) driver.
pub struct IntelVtd {
    mmio: *mut u8,
    root_table_phys: PhysAddr,
    iotlb_reg_offset: usize,
    aw_field: u64,
    slpt_levels: usize,
    coherent: bool,
    clflush_line_size: usize,
    max_domain_id: u32,
    next_domain_id: u32,
    domains: [Option<VtdDomain>; MAX_DOMAINS],
}

unsafe impl Send for IntelVtd {}

#[inline]
fn clflush_line(virt: *const u8) {
    unsafe {
        core::arch::asm!(
            "clflush [{}]",
            in(reg) virt,
            options(nostack, preserves_flags)
        );
    }
    fence(Ordering::SeqCst);
}

#[inline]
fn clflush_page(pa: PhysAddr, line_size: usize) {
    let base = frame::phys_to_virt(pa);
    let step = line_size.max(16);
    let mut off = 0usize;
    while off < PAGE_SIZE {
        unsafe {
            core::arch::asm!(
                "clflush [{}]",
                in(reg) base.add(off),
                options(nostack, preserves_flags)
            );
        }
        off += step;
    }
    fence(Ordering::SeqCst);
}

/// [`PtMem`] adapter that flushes modified PTEs and newly allocated SLPT pages from CPU
/// caches whenever the VT-d unit advertises non-coherent page walks (`ECAP.C == 0`).
struct VtdPtMem {
    coherent: bool,
    clflush_line_size: usize,
}

impl PtMem for VtdPtMem {
    #[inline]
    fn read_entry(&self, table_pa: u64, idx: usize) -> u64 {
        KernelPtMem.read_entry(table_pa, idx)
    }

    #[inline]
    fn write_entry(&mut self, table_pa: u64, idx: usize, val: u64) {
        KernelPtMem.write_entry(table_pa, idx, val);
        if !self.coherent {
            let ptr = unsafe { (frame::phys_to_virt(PhysAddr(table_pa)) as *const u64).add(idx) };
            clflush_line(ptr as *const u8);
        }
    }

    #[inline]
    fn alloc_table(&mut self) -> Option<u64> {
        let pa = KernelPtMem.alloc_table()?;
        if !self.coherent {
            clflush_page(PhysAddr(pa), self.clflush_line_size);
        }
        Some(pa)
    }

    #[inline]
    fn free_table(&mut self, table_pa: u64) {
        KernelPtMem.free_table(table_pa);
    }
}

struct VtdSlptConfig;

impl PtConfig for VtdSlptConfig {
    #[inline]
    fn is_valid(entry: u64) -> bool {
        (entry & (SLPT_READ | SLPT_WRITE)) != 0
    }
    #[inline]
    fn is_branch(entry: u64, level: usize) -> bool {
        level > 0 && (entry & (SLPT_READ | SLPT_WRITE)) != 0 && (entry & (1 << 7)) == 0
    }
    #[inline]
    fn is_leaf(entry: u64, level: usize) -> bool {
        level == 0 && (entry & (SLPT_READ | SLPT_WRITE)) != 0
    }
    #[inline]
    fn entry_addr(entry: u64, _level: usize) -> u64 {
        entry & PHYS_ADDR_MASK
    }
    #[inline]
    fn make_branch(next_pa: u64) -> u64 {
        (next_pa & PHYS_ADDR_MASK) | SLPT_READ | SLPT_WRITE
    }
}

impl IntelVtd {
    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        unsafe { (self.mmio.add(offset) as *const u32).read_volatile() }
    }

    #[inline]
    fn write32(&self, offset: usize, val: u32) {
        unsafe {
            (self.mmio.add(offset) as *mut u32).write_volatile(val);
        }
    }

    #[inline]
    fn read64(&self, offset: usize) -> u64 {
        unsafe { (self.mmio.add(offset) as *const u64).read_volatile() }
    }

    #[inline]
    fn write64(&self, offset: usize, val: u64) {
        unsafe {
            (self.mmio.add(offset) as *mut u64).write_volatile(val);
        }
    }

    #[inline]
    fn iova_limit(&self) -> u64 {
        1u64 << (12 + self.slpt_levels * 9)
    }

    #[inline]
    fn pt_mem(&self) -> VtdPtMem {
        VtdPtMem {
            coherent: self.coherent,
            clflush_line_size: self.clflush_line_size,
        }
    }

    #[inline]
    fn flush_line_if_noncoherent(&self, virt: *const u8) {
        if !self.coherent {
            clflush_line(virt);
        }
    }

    #[inline]
    fn flush_page_if_noncoherent(&self, pa: PhysAddr) {
        if !self.coherent {
            clflush_page(pa, self.clflush_line_size);
        }
    }

    fn issue_gcmd(&self, cmd_bit: u32, status_bit: u32) -> bool {
        let gsts = self.read32(REG_GSTS) & GSTS_PERSISTENT_MASK;
        self.write32(REG_GCMD, gsts | cmd_bit);
        for _ in 0..POLL_MAX_SPINS {
            if (self.read32(REG_GSTS) & status_bit) != 0 {
                return true;
            }
            spin_loop();
        }
        false
    }

    fn clear_gcmd(&self, clear_bit: u32, status_bit: u32) -> bool {
        let gsts = self.read32(REG_GSTS) & GSTS_ALL_ENABLE_MASK;
        if (gsts & status_bit) == 0 {
            return true;
        }
        self.write32(REG_GCMD, gsts & !clear_bit);
        for _ in 0..POLL_MAX_SPINS {
            if (self.read32(REG_GSTS) & status_bit) == 0 {
                return true;
            }
            spin_loop();
        }
        false
    }

    fn invalidate_context_global(&self) -> Result<(), i64> {
        self.write64(REG_CCMD, CCMD_ICC | CCMD_CIRG_GLOBAL);
        for _ in 0..POLL_MAX_SPINS {
            if (self.read64(REG_CCMD) & CCMD_ICC) == 0 {
                return Ok(());
            }
            spin_loop();
        }
        Err(errno::ERR_TIMEOUT)
    }

    fn invalidate_iotlb_global(&self) -> Result<(), i64> {
        self.write64(
            self.iotlb_reg_offset,
            IOTLB_IVT | IOTLB_IIRG_GLOBAL | IOTLB_DR | IOTLB_DW,
        );
        for _ in 0..POLL_MAX_SPINS {
            if (self.read64(self.iotlb_reg_offset) & IOTLB_IVT) == 0 {
                return Ok(());
            }
            spin_loop();
        }
        Err(errno::ERR_TIMEOUT)
    }

    fn invalidate_iotlb_domain(&self, domain_id: u32) -> Result<(), i64> {
        let val = IOTLB_IVT
            | IOTLB_IIRG_DOMAIN
            | IOTLB_DR
            | IOTLB_DW
            | (((domain_id as u64) & 0xFFFF) << 32);
        self.write64(self.iotlb_reg_offset, val);
        for _ in 0..POLL_MAX_SPINS {
            if (self.read64(self.iotlb_reg_offset) & IOTLB_IVT) == 0 {
                return Ok(());
            }
            spin_loop();
        }
        Err(errno::ERR_TIMEOUT)
    }

    /// Allocates and links a zeroed 4 KiB Context Table for `bus` if not already present.
    ///
    /// All 256 devfn slots start non-present (`Present = 0`), blocking DMA from any unattached
    /// device on `bus` until explicitly attached via [`Self::attach_device`].
    fn ensure_bus_context_table(&self, bus: usize) -> Result<PhysAddr, i64> {
        if bus >= 256 {
            return Err(errno::ERR_INVAL);
        }
        let root_ptr = frame::phys_to_virt(self.root_table_phys) as *mut u64;
        let root_lo = unsafe { root_ptr.add(bus * 2).read_volatile() };
        if (root_lo & 1) != 0 {
            return Ok(PhysAddr(root_lo & PHYS_ADDR_MASK));
        }

        // Freshly allocated frame is zeroed: every Context Entry has Present = 0 (block DMA).
        let ctx_phys = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        self.flush_page_if_noncoherent(ctx_phys);
        fence(Ordering::SeqCst);

        unsafe {
            root_ptr.add(bus * 2 + 1).write_volatile(0);
            root_ptr
                .add(bus * 2)
                .write_volatile((ctx_phys.0 & PHYS_ADDR_MASK) | 1);
            self.flush_line_if_noncoherent(root_ptr.add(bus * 2) as *const u8);
        }
        fence(Ordering::SeqCst);
        Ok(ctx_phys)
    }

    fn find_domain(&self, domain_id: u32) -> Option<VtdDomain> {
        self.domains
            .iter()
            .flatten()
            .copied()
            .find(|d| d.id == domain_id)
    }

    /// Probes an Intel VT-d unit at `mmio_phys`, programs its Root/Context tables with
    /// dynamically detected 39-bit or 48-bit SLPT depth, invalidates caches, and enables translation.
    pub fn probe_and_init(mmio_phys: u64) -> Option<Self> {
        if mmio_phys == 0 {
            return None;
        }
        let mmio = super::vspace::map_kernel_mmio_region(mmio_phys, VTD_MMIO_SIZE).ok()?;

        let ver = unsafe { (mmio.add(REG_VER) as *const u32).read_volatile() };
        let cap = unsafe { (mmio.add(REG_CAP) as *const u64).read_volatile() };
        let ecap = unsafe { (mmio.add(REG_ECAP) as *const u64).read_volatile() };
        if ver == 0 || ver == u32::MAX || cap == 0 || cap == u64::MAX {
            return None;
        }

        // Detect supported SLPT levels from CAP.SAGAW (bits [12:8]).
        // Bit 2 => 48-bit AGAW (4-level SLPT, AW=0b010).
        // Bit 1 => 39-bit AGAW (3-level SLPT, AW=0b001, QEMU intel-iommu default).
        let sagaw = (cap >> 8) & 0x1F;
        let (slpt_levels, aw_field) = if (sagaw & (1 << 2)) != 0 {
            (4usize, 0b010u64)
        } else if (sagaw & (1 << 1)) != 0 {
            (3usize, 0b001u64)
        } else {
            return None;
        };

        let iro = (((ecap >> 8) & 0x3FF) as usize) * 16;
        let iotlb_reg_offset = iro + 8;
        if iotlb_reg_offset + 8 > VTD_MMIO_SIZE {
            return None;
        }

        let nd = (cap & 0x7) as u32;
        let max_domain_id = (1u32 << (4 + 2 * nd.min(6))).saturating_sub(1);
        // ECAP.C (bit 0): Page-walk Coherency. When 0, CPU caches must be flushed for VT-d tables.
        let coherent = (ecap & 1) != 0;
        let (_, ebx1, _, _) = super::smp::cpuid(1, 0);
        let raw_line = (((ebx1 >> 8) & 0xFF) as usize) * 8;
        let clflush_line_size = if (16..=256).contains(&raw_line) {
            raw_line
        } else {
            64
        };

        let root_table_phys = frame::alloc_frame()?;

        let vtd = Self {
            mmio,
            root_table_phys,
            iotlb_reg_offset,
            aw_field,
            slpt_levels,
            coherent,
            clflush_line_size,
            max_domain_id,
            next_domain_id: 1,
            domains: [None; MAX_DOMAINS],
        };

        // Leave the zeroed Root Table empty (Present = 0 for all buses) so all unattached
        // PCIe devices are blocked from DMA until explicitly attached via `attach_device`.
        vtd.flush_page_if_noncoherent(root_table_phys);

        // Disable any firmware-enabled Interrupt Remapping (IRE) and Queued Invalidation (QIE)
        // before using register-based invalidation (Intel VT-d Spec §6.5.1 / §10.4.4.2).
        if !vtd.clear_gcmd(GCMD_IRE, GSTS_IRES) {
            return None;
        }
        if !vtd.clear_gcmd(GCMD_QIE, GSTS_QIES) {
            return None;
        }

        // Clear any latched fault status bits.
        let fsts = vtd.read32(REG_FSTS);
        if fsts != 0 {
            vtd.write32(REG_FSTS, fsts);
        }

        // Program RTADDR (legacy mode TTM=0b00) and latch with SRTP.
        vtd.write64(REG_RTADDR, root_table_phys.0 & PHYS_ADDR_MASK);
        if !vtd.issue_gcmd(GCMD_SRTP, GSTS_RTPS) {
            return None;
        }

        // Global Context-Cache and IOTLB invalidation prior to enabling translation.
        vtd.invalidate_context_global().ok()?;
        vtd.invalidate_iotlb_global().ok()?;

        // Enable DMA translation (GCMD.TE -> GSTS.TES).
        if !vtd.issue_gcmd(GCMD_TE, GSTS_TES) {
            return None;
        }

        Some(vtd)
    }

    #[inline]
    pub const fn kind(&self) -> u32 {
        iommu_kind::INTEL_VTD
    }

    /// Creates a new isolated VT-d DMA domain backed by a fresh SLPT root table.
    pub fn create_domain(&mut self) -> Result<u32, i64> {
        let slot = self
            .domains
            .iter()
            .position(|d| d.is_none())
            .ok_or(errno::ERR_NOMEM)?;

        let max_id = self.max_domain_id.max(1);
        let mut candidate = if self.next_domain_id == 0 || self.next_domain_id > max_id {
            1
        } else {
            self.next_domain_id
        };
        let mut domain_id = None;
        let search_limit = max_id.min((MAX_DOMAINS as u32) + 2);
        for _ in 0..search_limit {
            if self.find_domain(candidate).is_none() {
                domain_id = Some(candidate);
                break;
            }
            candidate = if candidate >= max_id { 1 } else { candidate + 1 };
        }
        let domain_id = domain_id.ok_or(errno::ERR_NOMEM)?;

        let slpt_root = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        self.flush_page_if_noncoherent(slpt_root);
        self.next_domain_id = if domain_id >= max_id { 1 } else { domain_id + 1 };

        self.domains[slot] = Some(VtdDomain {
            id: domain_id,
            slpt_root,
            attached_rid: None,
        });
        Ok(domain_id)
    }

    /// Reclaims `domain_id`, clearing any attached Context Entry back to non-present
    /// (`Present = 0`, blocking DMA), invalidating Context Cache & IOTLB, and freeing
    /// all SLPT page-table frames.
    pub fn free_domain(&mut self, domain_id: u32) {
        let Some(slot) = self
            .domains
            .iter()
            .position(|d| d.is_some_and(|dom| dom.id == domain_id))
        else {
            return;
        };
        let Some(dom) = self.domains[slot].take() else {
            return;
        };

        if let Some(rid) = dom.attached_rid {
            let bus = (rid >> 8) as usize;
            let devfn = (rid & 0xFF) as usize;
            if bus < 256 {
                let root_ptr = frame::phys_to_virt(self.root_table_phys) as *const u64;
                let root_lo = unsafe { root_ptr.add(bus * 2).read_volatile() };
                if (root_lo & 1) != 0 {
                    let ctx_phys = PhysAddr(root_lo & PHYS_ADDR_MASK);
                    let ctx_ptr = frame::phys_to_virt(ctx_phys) as *mut u64;
                    unsafe {
                        // Clear Present bit first, then clear upper word -> blocks DMA.
                        ctx_ptr.add(devfn * 2).write_volatile(0);
                        fence(Ordering::SeqCst);
                        ctx_ptr.add(devfn * 2 + 1).write_volatile(0);
                        self.flush_line_if_noncoherent(ctx_ptr.add(devfn * 2) as *const u8);
                    }
                    fence(Ordering::SeqCst);
                }
            }
        }

        let synced = self.invalidate_context_global().is_ok()
            && self.invalidate_iotlb_domain(domain_id).is_ok();

        if synced {
            if !dom.slpt_root.is_null() {
                pt_walk::free_tables_range::<VtdSlptConfig, _>(
                    &mut KernelPtMem,
                    dom.slpt_root.0,
                    self.slpt_levels,
                    0,
                    512,
                );
            }
        } else {
            // Keep slot quarantined so `create_domain` never hands out this DID while
            // stale hardware IOTLB entries may still reference its SLPT.
            self.domains[slot] = Some(dom);
            crate::kbootln!(
                "[vtd ] invalidation timeout during free_domain(dom={}); quarantining DID & SLPT",
                domain_id
            );
        }
    }

    /// Attaches PCIe device `requester_id` (`(bus << 8) | (dev << 3) | func`) to `domain_id`.
    pub fn attach_device(&mut self, domain_id: u32, requester_id: u16) -> Result<(), i64> {
        // Enforce strict 1:1 device-to-domain ownership: reject if `requester_id` is already
        // attached to any active domain or if `domain_id` already owns a device.
        if self
            .domains
            .iter()
            .flatten()
            .any(|d| d.attached_rid == Some(requester_id))
        {
            return Err(errno::ERR_BUSY);
        }
        let slot = self
            .domains
            .iter()
            .position(|d| d.is_some_and(|dom| dom.id == domain_id))
            .ok_or(errno::ERR_INVAL)?;
        let dom = self.domains[slot].unwrap();
        if dom.attached_rid.is_some() {
            return Err(errno::ERR_BUSY);
        }
        let bus = (requester_id >> 8) as usize;
        let devfn = (requester_id & 0xFF) as usize;
        let ctx_phys = self.ensure_bus_context_table(bus)?;

        let ctx_ptr = frame::phys_to_virt(ctx_phys) as *mut u64;
        // Context Entry: lo = SLPT root | P(1) | TT=0b00 (Translated); hi = AW | (DID << 8).
        let ce_lo = (dom.slpt_root.0 & PHYS_ADDR_MASK) | 1u64;
        let ce_hi = self.aw_field | (((domain_id as u64) & 0xFFFF) << 8);

        // Full break-before-make if an existing context entry was present.
        let prev_lo = unsafe { ctx_ptr.add(devfn * 2).read_volatile() };
        if (prev_lo & 1) != 0 {
            unsafe {
                ctx_ptr.add(devfn * 2).write_volatile(0);
                self.flush_line_if_noncoherent(ctx_ptr.add(devfn * 2) as *const u8);
            }
            fence(Ordering::SeqCst);
            self.invalidate_context_global()?;
            self.invalidate_iotlb_global()?;
        }

        unsafe {
            ctx_ptr.add(devfn * 2 + 1).write_volatile(ce_hi);
            fence(Ordering::SeqCst);
            ctx_ptr.add(devfn * 2).write_volatile(ce_lo);
            self.flush_line_if_noncoherent(ctx_ptr.add(devfn * 2) as *const u8);
        }
        fence(Ordering::SeqCst);

        if let Some(d) = self.domains[slot].as_mut() {
            d.attached_rid = Some(requester_id);
        }

        self.invalidate_context_global()?;
        self.invalidate_iotlb_domain(domain_id)?;
        Ok(())
    }

    /// Maps a 4 KiB DMA page `iova -> phys` inside `domain_id`'s Second-Level Page Table.
    pub fn map_page(
        &mut self,
        domain_id: u32,
        iova: u64,
        phys: u64,
        writable: bool,
    ) -> Result<(), i64> {
        if iova >= self.iova_limit()
            || (iova & PAGE_OFFSET_MASK) != 0
            || (phys & PAGE_OFFSET_MASK) != 0
        {
            return Err(errno::ERR_INVAL);
        }
        let dom = self.find_domain(domain_id).ok_or(errno::ERR_INVAL)?;
        let mut mem = self.pt_mem();
        let l0_pa = pt_walk::walk_to_level_alloc::<VtdSlptConfig, _>(
            &mut mem,
            dom.slpt_root.0,
            self.slpt_levels,
            0,
            iova,
        )?;

        let perm = if writable {
            SLPT_READ | SLPT_WRITE
        } else {
            SLPT_READ
        };
        let pte = (phys & PHYS_ADDR_MASK) | perm;
        mem.write_entry(l0_pa, pt_walk::va_level_index(iova, 0), pte);
        fence(Ordering::SeqCst);
        Ok(())
    }

    /// Unmaps a 4 KiB DMA page at `iova` from `domain_id`, flushes IOTLB, and returns the old PA.
    pub fn unmap_page(&mut self, domain_id: u32, iova: u64) -> Result<u64, i64> {
        if iova >= self.iova_limit() || (iova & PAGE_OFFSET_MASK) != 0 {
            return Err(errno::ERR_INVAL);
        }
        let dom = self.find_domain(domain_id).ok_or(errno::ERR_INVAL)?;
        let mut mem = self.pt_mem();
        match pt_walk::unmap_4k_walk::<VtdSlptConfig, _>(
            &mut mem,
            dom.slpt_root.0,
            self.slpt_levels,
            iova,
            false,
            || {},
        ) {
            Some(Unmap4kOutcome::Cleared4k(old_phys)) => {
                fence(Ordering::SeqCst);
                Ok(old_phys)
            }
            _ => Err(errno::ERR_INVAL),
        }
    }

    /// Invalidates VT-d Context Cache and Domain-Selective IOTLB entries for `domain_id`.
    pub fn sync_iotlb(&mut self, domain_id: u32) {
        if self.invalidate_context_global().is_err()
            || self.invalidate_iotlb_domain(domain_id).is_err()
        {
            crate::kbootln!(
                "[vtd ] invalidation timeout during sync_iotlb(dom={})",
                domain_id
            );
        }
    }

    /// Walks `domain_id`'s SLPT in software to translate `iova` for diagnostics.
    pub fn translate_debug(&self, domain_id: u32, iova: u64) -> Option<u64> {
        if iova >= self.iova_limit() {
            return None;
        }
        let dom = self.find_domain(domain_id)?;
        pt_walk::translate::<VtdSlptConfig, _>(&KernelPtMem, dom.slpt_root.0, self.slpt_levels, iova)
    }
}
