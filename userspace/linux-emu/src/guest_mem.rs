//! Dual-mapped capability-backed guest memory manager (`GuestMem`).
//!
//! Every page mapped into the sandboxed `TrustTier::Untrusted` Linux guest domain
//! (ELF `PT_LOAD` segments, Linux initial stack, `brk` heap, and `mmap` regions) is
//! allocated by `linux-emu` via `OP_MEM_ALLOC` and mapped into BOTH:
//! - `linux-emu` (RW mirror via `OP_MEM_MAP(SELF_DOMAIN, va=0)` auto-VMA), and
//! - the child domain (strict-W^X via `OP_MEM_MAP(child_cap, guest_va)`).
//!
//! This gives `linux-emu` O(1), bounds-checked read/write access to every byte of
//! guest memory with ZERO kernel cross-process memory syscalls.

use alloc::string::String;
use alloc::vec::Vec;

use cairn_abi::{CapId, Cqe, PAGE_SIZE, Sqe, cap_rights, cqe_flags, opcode};

/// Maximum pages permitted per single `OP_MEM_ALLOC` SQE (matches microkernel limit).
const MAX_ALLOC_PAGES: usize = 512;

/// Top of the Linux guest's initial stack (page-aligned, strictly lower-half user VA).
pub const GUEST_STACK_TOP: u64 = 0x0000_0000_7F00_0000;
/// Initial eagerly mapped Linux guest stack size (256 KiB).
pub const GUEST_STACK_INITIAL_BYTES: u64 = 256 * 1024;
/// Minimum allowed guest stack growth floor (1 MiB total stack cap).
pub const GUEST_STACK_MIN: u64 = GUEST_STACK_TOP - 1024 * 1024;

/// Starting virtual address for anonymous `mmap` allocations in the Linux guest.
const GUEST_MMAP_BASE: u64 = 0x0000_0000_4000_0000;
/// Upper ceiling for `mmap` allocations (kept safely below the guest stack).
const GUEST_MMAP_LIMIT: u64 = 0x0000_0000_7000_0000;
/// Maximum `brk` heap growth permitted per guest (8 MiB).
const MAX_BRK_GROWTH: u64 = 8 * 1024 * 1024;

/// Standard Linux errno values used by memory helpers.
pub const EFAULT: i64 = -14;
pub const EINVAL: i64 = -22;
pub const ENOMEM: i64 = -12;
pub const ENAMETOOLONG: i64 = -36;

/// Linux `PROT_*` flags.
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;

/// Linux `mremap` flags.
pub const MREMAP_MAYMOVE: u64 = 1;
pub const MREMAP_FIXED: u64 = 2;
pub const MREMAP_DONTUNMAP: u64 = 4;

#[inline]
pub const fn align_down(addr: u64, align: u64) -> u64 {
    addr & !(align - 1)
}

#[inline]
pub const fn align_up(addr: u64, align: u64) -> Option<u64> {
    match addr.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

/// Convert Linux `PROT_*` flags to strict-W^X Cairn `cap_rights::*` flags.
/// Returns `None` for `PROT_NONE` (0) or `Err(EINVAL)` for forbidden `W+X`.
pub fn prot_to_cairn_rights(prot: u64) -> Result<Option<u32>, i64> {
    let r = (prot & PROT_READ) != 0;
    let w = (prot & PROT_WRITE) != 0;
    let x = (prot & PROT_EXEC) != 0;
    if w && x {
        return Err(EINVAL);
    }
    if !r && !w && !x {
        return Ok(None);
    }
    let mut rights = 0u32;
    if r || w {
        rights |= cap_rights::READ;
    }
    if w {
        rights |= cap_rights::WRITE;
    }
    if x {
        rights |= cap_rights::READ | cap_rights::EXEC;
    }
    Ok(Some(rights))
}

/// Submit a single System SQE synchronously via the global `cairn` runtime,
/// preserving any interleaved `SYSCALL_TRAP` / `FAULT` CQEs in `pending_events`.
pub fn submit_sys_sqe(
    mut sqe: Sqe,
    pending_events: &mut alloc::collections::VecDeque<Cqe>,
) -> Result<Cqe, i64> {
    cairn::__rt::with_runtime(|rt| {
        let target_ud = rt.alloc_ud();
        sqe.user_data = target_ud;
        if rt.sys.push_sqe(sqe).is_err() {
            return Err(cairn_abi::errno::ERR_AGAIN);
        }
        let rc = rt.sys.submit_and_wait(1, 0);
        if rc < 0 {
            return Err(rc);
        }
        loop {
            let mut found = None;
            let mut popped = false;
            while let Some(cqe) = rt.sys.pop_cqe() {
                popped = true;
                if (cqe.flags & (cqe_flags::SYSCALL_TRAP | cqe_flags::FAULT)) != 0 {
                    pending_events.push_back(cqe);
                } else if (cqe.flags & cqe_flags::WATCH) == 0 && cqe.user_data == target_ud {
                    found = Some(cqe);
                    break;
                }
            }
            if popped {
                rt.sys.commit_cq();
            }
            if let Some(cqe) = found {
                return Ok(cqe);
            }
            let rc = rt.sys.wait(1, 0);
            if rc < 0 {
                return Err(rc);
            }
        }
    })
    .unwrap_or(Err(cairn_abi::errno::ERR_INVAL))
}

/// One capability-backed region mapped into both `linux-emu` (RW mirror) and the guest.
#[derive(Clone, Debug)]
pub struct GuestRegion {
    pub guest_va: u64,
    pub host_va: u64,
    pub len: u64,
    pub mem_cap: CapId,
    pub child_rights: u32,
    pub mapped_in_child: bool,
}

impl GuestRegion {
    #[inline]
    pub const fn guest_end(&self) -> u64 {
        self.guest_va.saturating_add(self.len)
    }
}

/// Reserved `PROT_NONE` virtual range in the guest (no backing frames until `mprotect`).
#[derive(Clone, Copy, Debug)]
struct ReservedRange {
    start: u64,
    len: u64,
}

/// Tracks all dual-mapped regions, `brk` heap, `mmap` cursor, and stack bounds for a guest.
pub struct GuestMem {
    pub child_cap: CapId,
    pub quota_cap: CapId,
    regions: Vec<GuestRegion>,
    reserved: Vec<ReservedRange>,
    pub brk_start: u64,
    pub brk_cur: u64,
    pub brk_mapped_end: u64,
    mmap_cursor: u64,
    pub stack_bottom: u64,
    pub stack_top: u64,
}

impl GuestMem {
    pub fn new(child_cap: CapId, quota_cap: CapId) -> Self {
        Self {
            child_cap,
            quota_cap,
            regions: Vec::new(),
            reserved: Vec::new(),
            brk_start: 0,
            brk_cur: 0,
            brk_mapped_end: 0,
            mmap_cursor: GUEST_MMAP_BASE,
            stack_bottom: GUEST_STACK_TOP,
            stack_top: GUEST_STACK_TOP,
        }
    }

    pub fn init_brk(&mut self, brk_start: u64) {
        let aligned = align_up(brk_start, PAGE_SIZE as u64).unwrap_or(brk_start);
        self.brk_start = aligned;
        self.brk_cur = aligned;
        self.brk_mapped_end = aligned;
    }

    /// Returns true if any existing mapped or reserved interval overlaps `[start, start + len)`.
    pub fn overlaps(&self, start: u64, len: u64) -> bool {
        let end = start.saturating_add(len);
        self.regions
            .iter()
            .any(|r| r.guest_va < end && start < r.guest_end())
            || self
                .reserved
                .iter()
                .any(|r| r.start < end && start < r.start.saturating_add(r.len))
    }

    /// Allocate backing `MemoryObject`(s) billed to `quota_cap`, map RW mirror(s) into
    /// `linux-emu`, run `init_chunk(byte_offset_in_region, host_rw_slice)` before mapping
    /// into the child (ensuring instruction cache coherency on `EXEC` mappings!), and map
    /// `[guest_va, guest_va + aligned_len)` into the child with `child_rights`.
    pub fn alloc_and_map_with_init<F>(
        &mut self,
        guest_va: u64,
        len: u64,
        child_rights: u32,
        pending: &mut alloc::collections::VecDeque<Cqe>,
        mut init_chunk: F,
    ) -> Result<u64, i64>
    where
        F: FnMut(usize, &mut [u8]),
    {
        if (guest_va & 0xFFF) != 0 || len == 0 {
            return Err(EINVAL);
        }
        let aligned_len = align_up(len, PAGE_SIZE as u64).ok_or(EINVAL)?;
        let total_pages = (aligned_len as usize) / PAGE_SIZE;

        let mut remaining_pages = total_pages;
        let mut done_bytes = 0usize;
        let initial_regions = self.regions.len();

        while remaining_pages > 0 {
            let chunk_pages = remaining_pages.min(MAX_ALLOC_PAGES);
            let chunk_bytes = (chunk_pages * PAGE_SIZE) as u64;
            let chunk_guest_va = guest_va.checked_add(done_bytes as u64).ok_or(EINVAL)?;

            // 1. Allocate zeroed physical frames via OP_MEM_ALLOC.
            let alloc_cqe = submit_sys_sqe(
                Sqe {
                    opcode: opcode::OP_MEM_ALLOC,
                    cap_or_grant: self.quota_cap.raw(),
                    args: [chunk_pages as u64, 0, 0, 0],
                    ..Sqe::default()
                },
                pending,
            );
            let mem_cap = match alloc_cqe {
                Ok(cqe) if cqe.result >= 0 => CapId(cqe.result as u32),
                _ => {
                    self.rollback_regions(initial_regions, pending);
                    return Err(ENOMEM);
                }
            };

            // 2. Map RW mirror into linux-emu via auto-VMA (`dst_va == 0`).
            let host_map_cqe = submit_sys_sqe(
                Sqe {
                    opcode: opcode::OP_MEM_MAP,
                    cap_or_grant: mem_cap.raw(),
                    args: [
                        CapId::SELF_DOMAIN.raw() as u64,
                        0,
                        (cap_rights::READ | cap_rights::WRITE) as u64,
                        0,
                    ],
                    ..Sqe::default()
                },
                pending,
            );
            let host_va = match host_map_cqe {
                Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => cqe.aux64,
                _ => {
                    let _ = submit_sys_sqe(
                        Sqe {
                            opcode: opcode::OP_CAP_REVOKE,
                            cap_or_grant: mem_cap.raw(),
                            ..Sqe::default()
                        },
                        pending,
                    );
                    self.rollback_regions(initial_regions, pending);
                    return Err(ENOMEM);
                }
            };

            // 3. Populate bytes via RW mirror BEFORE mapping RX/R into the child.
            {
                let slice = unsafe {
                    core::slice::from_raw_parts_mut(host_va as *mut u8, chunk_bytes as usize)
                };
                init_chunk(done_bytes, slice);
            }

            // 4. Map into child domain at `chunk_guest_va` with strict-W^X rights.
            let child_map_cqe = submit_sys_sqe(
                Sqe {
                    opcode: opcode::OP_MEM_MAP,
                    cap_or_grant: mem_cap.raw(),
                    args: [
                        self.child_cap.raw() as u64,
                        chunk_guest_va,
                        child_rights as u64,
                        0,
                    ],
                    ..Sqe::default()
                },
                pending,
            );
            if !matches!(child_map_cqe, Ok(cqe) if cqe.result >= 0) {
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_MEM_UNMAP,
                        cap_or_grant: CapId::SELF_DOMAIN.raw(),
                        args: [host_va, chunk_bytes, 0, 0],
                        ..Sqe::default()
                    },
                    pending,
                );
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_CAP_REVOKE,
                        cap_or_grant: mem_cap.raw(),
                        ..Sqe::default()
                    },
                    pending,
                );
                self.rollback_regions(initial_regions, pending);
                return Err(ENOMEM);
            }

            self.regions.push(GuestRegion {
                guest_va: chunk_guest_va,
                host_va,
                len: chunk_bytes,
                mem_cap,
                child_rights,
                mapped_in_child: true,
            });

            remaining_pages -= chunk_pages;
            done_bytes += chunk_bytes as usize;
        }

        Ok(guest_va)
    }

    /// Convenience wrapper allocating zeroed dual-mapped pages.
    pub fn alloc_and_map(
        &mut self,
        guest_va: u64,
        len: u64,
        child_rights: u32,
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        self.alloc_and_map_with_init(guest_va, len, child_rights, pending, |_, _| {})
    }

    fn rollback_regions(
        &mut self,
        keep_len: usize,
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) {
        while self.regions.len() > keep_len {
            if let Some(r) = self.regions.pop() {
                if r.mapped_in_child {
                    let _ = submit_sys_sqe(
                        Sqe {
                            opcode: opcode::OP_MEM_UNMAP,
                            cap_or_grant: self.child_cap.raw(),
                            args: [r.guest_va, r.len, 0, 0],
                            ..Sqe::default()
                        },
                        pending,
                    );
                }
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_MEM_UNMAP,
                        cap_or_grant: CapId::SELF_DOMAIN.raw(),
                        args: [r.host_va, r.len, 0, 0],
                        ..Sqe::default()
                    },
                    pending,
                );
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_CAP_REVOKE,
                        cap_or_grant: r.mem_cap.raw(),
                        ..Sqe::default()
                    },
                    pending,
                );
            }
        }
    }

    /// Allocate the initial Linux guest stack `[GUEST_STACK_TOP - GUEST_STACK_INITIAL_BYTES, GUEST_STACK_TOP)`.
    pub fn alloc_initial_stack(
        &mut self,
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        let base = GUEST_STACK_TOP - GUEST_STACK_INITIAL_BYTES;
        self.alloc_and_map(
            base,
            GUEST_STACK_INITIAL_BYTES,
            cap_rights::READ | cap_rights::WRITE,
            pending,
        )?;
        self.stack_bottom = base;
        self.stack_top = GUEST_STACK_TOP;
        Ok(GUEST_STACK_TOP)
    }

    /// Demand-grow the guest stack downwards to cover faulting address `far`.
    pub fn grow_stack_to(
        &mut self,
        far: u64,
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) -> Result<(), i64> {
        let page_va = align_down(far, PAGE_SIZE as u64);
        if page_va < GUEST_STACK_MIN || page_va >= self.stack_bottom {
            return Err(EFAULT);
        }
        let grow_len = self.stack_bottom - page_va;
        self.alloc_and_map(
            page_va,
            grow_len,
            cap_rights::READ | cap_rights::WRITE,
            pending,
        )?;
        self.stack_bottom = page_va;
        Ok(())
    }

    /// Find the `GuestRegion` containing `guest_va` and return `(host_ptr, available_bytes)`.
    #[inline]
    fn locate(&self, guest_va: u64) -> Option<(*mut u8, usize)> {
        for r in &self.regions {
            if guest_va >= r.guest_va && guest_va < r.guest_end() {
                let off = (guest_va - r.guest_va) as usize;
                let avail = (r.len as usize) - off;
                let ptr = (r.host_va as *mut u8).wrapping_add(off);
                return Some((ptr, avail));
            }
        }
        None
    }

    /// Safely copy `dst.len()` bytes out of the guest's virtual address space.
    pub fn read_guest(&self, mut guest_va: u64, dst: &mut [u8]) -> Result<(), i64> {
        let mut written = 0usize;
        while written < dst.len() {
            let Some((ptr, avail)) = self.locate(guest_va) else {
                return Err(EFAULT);
            };
            let take = (dst.len() - written).min(avail);
            unsafe {
                core::ptr::copy_nonoverlapping(ptr as *const u8, dst.as_mut_ptr().add(written), take);
            }
            written += take;
            guest_va = guest_va.checked_add(take as u64).ok_or(EFAULT)?;
        }
        Ok(())
    }

    /// Safely copy `src` into the guest's virtual address space via `linux-emu`'s RW mirror.
    pub fn write_guest(&self, mut guest_va: u64, src: &[u8]) -> Result<(), i64> {
        let mut read = 0usize;
        while read < src.len() {
            let Some((ptr, avail)) = self.locate(guest_va) else {
                return Err(EFAULT);
            };
            let take = (src.len() - read).min(avail);
            unsafe {
                core::ptr::copy_nonoverlapping(src.as_ptr().add(read), ptr, take);
            }
            read += take;
            guest_va = guest_va.checked_add(take as u64).ok_or(EFAULT)?;
        }
        Ok(())
    }

    /// Safely read a NUL-terminated C string from `guest_va` (up to `max_len` bytes).
    pub fn read_guest_cstr(&self, mut guest_va: u64, max_len: usize) -> Result<String, i64> {
        let mut out = Vec::new();
        while out.len() < max_len {
            let Some((ptr, avail)) = self.locate(guest_va) else {
                return Err(EFAULT);
            };
            let chunk_len = avail.min(max_len - out.len());
            let slice = unsafe { core::slice::from_raw_parts(ptr as *const u8, chunk_len) };
            if let Some(nul) = slice.iter().position(|&b| b == 0) {
                out.extend_from_slice(&slice[..nul]);
                return Ok(String::from_utf8(out)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()));
            }
            out.extend_from_slice(slice);
            guest_va = guest_va.checked_add(chunk_len as u64).ok_or(EFAULT)?;
        }
        Err(ENAMETOOLONG)
    }

    #[inline]
    pub fn read_guest_u32(&self, guest_va: u64) -> Result<u32, i64> {
        let mut buf = [0u8; 4];
        self.read_guest(guest_va, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    #[inline]
    pub fn write_guest_u32(&self, guest_va: u64, val: u32) -> Result<(), i64> {
        self.write_guest(guest_va, &val.to_le_bytes())
    }

    #[inline]
    pub fn read_guest_u64(&self, guest_va: u64) -> Result<u64, i64> {
        let mut buf = [0u8; 8];
        self.read_guest(guest_va, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    #[inline]
    pub fn write_guest_u64(&self, guest_va: u64, val: u64) -> Result<(), i64> {
        self.write_guest(guest_va, &val.to_le_bytes())
    }

    /// Emulate Linux `brk(new_brk)`.
    pub fn set_brk(
        &mut self,
        new_brk: u64,
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) -> u64 {
        if new_brk == 0 || new_brk < self.brk_start {
            return self.brk_cur;
        }
        if new_brk > self.brk_start.saturating_add(MAX_BRK_GROWTH) {
            return self.brk_cur;
        }
        if new_brk <= self.brk_mapped_end {
            self.brk_cur = new_brk;
            return self.brk_cur;
        }
        let Some(new_end) = align_up(new_brk, PAGE_SIZE as u64) else {
            return self.brk_cur;
        };
        let grow = new_end - self.brk_mapped_end;
        if self.overlaps(self.brk_mapped_end, grow) {
            return self.brk_cur;
        }
        if self
            .alloc_and_map(
                self.brk_mapped_end,
                grow,
                cap_rights::READ | cap_rights::WRITE,
                pending,
            )
            .is_err()
        {
            return self.brk_cur;
        }
        self.brk_mapped_end = new_end;
        self.brk_cur = new_brk;
        self.brk_cur
    }

    /// Pick a free page-aligned guest VA range of `aligned_len` bytes inside
    /// `[GUEST_MMAP_BASE, GUEST_MMAP_LIMIT)`.
    fn choose_mmap_va(
        &mut self,
        addr_hint: u64,
        aligned_len: u64,
        fixed: bool,
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        if fixed {
            if addr_hint == 0 || (addr_hint & 0xFFF) != 0 {
                return Err(EINVAL);
            }
            // MAP_FIXED may overwrite existing mappings in `[addr_hint, addr_hint + aligned_len)`.
            let _ = self.munmap(addr_hint, aligned_len, pending);
            return Ok(addr_hint);
        }
        if addr_hint != 0
            && (addr_hint & 0xFFF) == 0
            && addr_hint >= GUEST_MMAP_BASE
            && addr_hint.saturating_add(aligned_len) <= GUEST_MMAP_LIMIT
            && !self.overlaps(addr_hint, aligned_len)
        {
            return Ok(addr_hint);
        }

        // First scan from `mmap_cursor` upwards, then wrap around from `GUEST_MMAP_BASE`.
        let mut cand = self.mmap_cursor;
        while cand.saturating_add(aligned_len) <= GUEST_MMAP_LIMIT {
            if !self.overlaps(cand, aligned_len) {
                self.mmap_cursor = cand.saturating_add(aligned_len);
                return Ok(cand);
            }
            cand = cand.saturating_add(PAGE_SIZE as u64);
        }
        cand = GUEST_MMAP_BASE;
        while cand < self.mmap_cursor && cand.saturating_add(aligned_len) <= GUEST_MMAP_LIMIT {
            if !self.overlaps(cand, aligned_len) {
                self.mmap_cursor = cand.saturating_add(aligned_len);
                return Ok(cand);
            }
            cand = cand.saturating_add(PAGE_SIZE as u64);
        }
        Err(ENOMEM)
    }

    /// Emulate anonymous `mmap(addr, len, prot, flags)`.
    pub fn mmap_anon(
        &mut self,
        addr_hint: u64,
        len: u64,
        prot: u64,
        fixed: bool,
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        if len == 0 {
            return Err(EINVAL);
        }
        let aligned_len = align_up(len, PAGE_SIZE as u64).ok_or(ENOMEM)?;
        let maybe_rights = prot_to_cairn_rights(prot)?;
        let guest_va = self.choose_mmap_va(addr_hint, aligned_len, fixed, pending)?;

        if let Some(rights) = maybe_rights {
            self.alloc_and_map(guest_va, aligned_len, rights, pending)?;
        } else {
            // PROT_NONE guard reservation: reserve VA range without burning physical frames.
            self.reserved.push(ReservedRange {
                start: guest_va,
                len: aligned_len,
            });
        }
        Ok(guest_va)
    }

    /// Emulate file-backed `mmap(addr, len, prot, MAP_PRIVATE, fd, offset)` by populating
    /// dual-mapped `MemoryObject` page(s) with `data` (zero-padded past `data.len()`).
    pub fn mmap_with_data(
        &mut self,
        addr_hint: u64,
        len: u64,
        prot: u64,
        fixed: bool,
        data: &[u8],
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        if len == 0 {
            return Err(EINVAL);
        }
        let aligned_len = align_up(len, PAGE_SIZE as u64).ok_or(ENOMEM)?;
        let maybe_rights = prot_to_cairn_rights(prot)?;
        let guest_va = self.choose_mmap_va(addr_hint, aligned_len, fixed, pending)?;

        if let Some(rights) = maybe_rights {
            let copy_limit = data.len().min(len as usize);
            self.alloc_and_map_with_init(
                guest_va,
                aligned_len,
                rights,
                pending,
                |chunk_off, host_buf| {
                    if chunk_off < copy_limit {
                        let take = (copy_limit - chunk_off).min(host_buf.len());
                        host_buf[..take].copy_from_slice(&data[chunk_off..chunk_off + take]);
                    }
                },
            )?;
        } else {
            self.reserved.push(ReservedRange {
                start: guest_va,
                len: aligned_len,
            });
        }
        Ok(guest_va)
    }

    /// Emulate Linux `mremap(old_address, old_size, new_size, flags, new_address)`:
    /// cleanly supports shrinking, in-place growth, relocating growth (`MREMAP_MAYMOVE`),
    /// and explicit destination remapping (`MREMAP_FIXED`).
    pub fn mremap(
        &mut self,
        old_addr: u64,
        old_size: u64,
        new_size: u64,
        flags: u64,
        new_addr: u64,
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        let valid_flags = MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP;
        if (flags & !valid_flags) != 0 {
            return Err(EINVAL);
        }
        if (old_addr & 0xFFF) != 0 || new_size == 0 {
            return Err(EINVAL);
        }
        let may_move = (flags & MREMAP_MAYMOVE) != 0;
        let is_fixed = (flags & MREMAP_FIXED) != 0;
        let dont_unmap = (flags & MREMAP_DONTUNMAP) != 0;
        if (is_fixed || dont_unmap) && !may_move {
            return Err(EINVAL);
        }

        let old_len = if old_size == 0 {
            0
        } else {
            align_up(old_size, PAGE_SIZE as u64).ok_or(ENOMEM)?
        };
        let new_len = align_up(new_size, PAGE_SIZE as u64).ok_or(ENOMEM)?;

        // Determine rights of the existing mapping at `old_addr`.
        let existing_rights = self
            .regions
            .iter()
            .find(|r| old_addr >= r.guest_va && old_addr < r.guest_end())
            .map(|r| r.child_rights);
        let is_reserved = existing_rights.is_none()
            && self
                .reserved
                .iter()
                .any(|r| old_addr >= r.start && old_addr < r.start.saturating_add(r.len));
        if old_len > 0 && existing_rights.is_none() && !is_reserved {
            return Err(EFAULT);
        }
        let rights = existing_rights.unwrap_or(cap_rights::READ | cap_rights::WRITE);

        // Explicit destination move (`MREMAP_FIXED`).
        if is_fixed {
            if new_addr == 0 || (new_addr & 0xFFF) != 0 {
                return Err(EINVAL);
            }
            let old_end = old_addr.saturating_add(old_len);
            let new_end = new_addr.saturating_add(new_len);
            if old_addr < new_end && new_addr < old_end {
                return Err(EINVAL);
            }
            let copy_len = old_len.min(new_len) as usize;
            let mut saved = alloc::vec![0u8; copy_len];
            if copy_len > 0 && existing_rights.is_some() {
                let _ = self.read_guest(old_addr, &mut saved);
            }
            let _ = self.munmap(new_addr, new_len, pending);
            if existing_rights.is_some() {
                self.alloc_and_map_with_init(
                    new_addr,
                    new_len,
                    rights,
                    pending,
                    |chunk_off, host_buf| {
                        if chunk_off < saved.len() {
                            let take = (saved.len() - chunk_off).min(host_buf.len());
                            host_buf[..take].copy_from_slice(&saved[chunk_off..chunk_off + take]);
                        }
                    },
                )?;
            } else {
                self.reserved.push(ReservedRange {
                    start: new_addr,
                    len: new_len,
                });
            }
            if !dont_unmap && old_len > 0 {
                let _ = self.munmap(old_addr, old_len, pending);
            }
            return Ok(new_addr);
        }

        // Same page-aligned size: no-op.
        if new_len == old_len {
            return Ok(old_addr);
        }

        // Shrinking in place: unmap tail pages cleanly.
        if new_len < old_len {
            let tail_addr = old_addr.saturating_add(new_len);
            let tail_len = old_len - new_len;
            let _ = self.munmap(tail_addr, tail_len, pending);
            return Ok(old_addr);
        }

        // Growing (`new_len > old_len`): try in-place extension first.
        let old_end = old_addr.checked_add(old_len).ok_or(ENOMEM)?;
        let extra = new_len - old_len;
        if old_end.saturating_add(extra) <= GUEST_MMAP_LIMIT && !self.overlaps(old_end, extra) {
            if existing_rights.is_some() {
                self.alloc_and_map(old_end, extra, rights, pending)?;
            } else {
                self.reserved.push(ReservedRange {
                    start: old_end,
                    len: extra,
                });
            }
            return Ok(old_addr);
        }

        if !may_move {
            return Err(ENOMEM);
        }

        // Relocate to a new contiguous range and copy existing bytes.
        let copy_len = old_len as usize;
        let mut saved = alloc::vec![0u8; copy_len];
        if copy_len > 0 && existing_rights.is_some() {
            self.read_guest(old_addr, &mut saved)?;
        }
        let dst_va = self.choose_mmap_va(0, new_len, false, pending)?;
        if existing_rights.is_some() {
            self.alloc_and_map_with_init(
                dst_va,
                new_len,
                rights,
                pending,
                |chunk_off, host_buf| {
                    if chunk_off < saved.len() {
                        let take = (saved.len() - chunk_off).min(host_buf.len());
                        host_buf[..take].copy_from_slice(&saved[chunk_off..chunk_off + take]);
                    }
                },
            )?;
        } else {
            self.reserved.push(ReservedRange {
                start: dst_va,
                len: new_len,
            });
        }
        if !dont_unmap && old_len > 0 {
            let _ = self.munmap(old_addr, old_len, pending);
        }
        Ok(dst_va)
    }

    /// Emulate Linux `munmap(addr, len)`.
    pub fn munmap(
        &mut self,
        addr: u64,
        len: u64,
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) -> i64 {
        if (addr & 0xFFF) != 0 || len == 0 {
            return EINVAL;
        }
        let Some(aligned_len) = align_up(len, PAGE_SIZE as u64) else {
            return EINVAL;
        };
        let end = addr.saturating_add(aligned_len);

        // Trim or drop reserved `PROT_NONE` ranges overlapping `[addr, end)`.
        let mut new_reserved = Vec::with_capacity(self.reserved.len());
        for r in self.reserved.drain(..) {
            let r_end = r.start.saturating_add(r.len);
            if r_end <= addr || r.start >= end {
                new_reserved.push(r);
            } else {
                if r.start < addr {
                    new_reserved.push(ReservedRange {
                        start: r.start,
                        len: addr - r.start,
                    });
                }
                if r_end > end {
                    new_reserved.push(ReservedRange {
                        start: end,
                        len: r_end - end,
                    });
                }
            }
        }
        self.reserved = new_reserved;

        // Unmap matching child pages and release any completely unmapped backing `MemoryObject`s.
        let mut i = 0usize;
        while i < self.regions.len() {
            let r_start = self.regions[i].guest_va;
            let r_end = self.regions[i].guest_end();
            if r_end <= addr || r_start >= end {
                i += 1;
                continue;
            }
            let overlap_start = r_start.max(addr);
            let overlap_end = r_end.min(end);
            let overlap_len = overlap_end - overlap_start;

            if self.regions[i].mapped_in_child {
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_MEM_UNMAP,
                        cap_or_grant: self.child_cap.raw(),
                        args: [overlap_start, overlap_len, 0, 0],
                        ..Sqe::default()
                    },
                    pending,
                );
            }

            if overlap_start == r_start && overlap_end == r_end {
                let removed = self.regions.remove(i);
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_MEM_UNMAP,
                        cap_or_grant: CapId::SELF_DOMAIN.raw(),
                        args: [removed.host_va, removed.len, 0, 0],
                        ..Sqe::default()
                    },
                    pending,
                );
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_CAP_REVOKE,
                        cap_or_grant: removed.mem_cap.raw(),
                        ..Sqe::default()
                    },
                    pending,
                );
            } else {
                // Partial unmap (prefix, suffix, or middle hole-punch): compact surviving
                // sub-range(s) into right-sized `MemoryObject`(s) so all unmapped physical
                // frames and quota bytes are immediately returned to the microkernel.
                let old = self.regions[i].clone();
                let mut pieces: [(u64, u64, u64); 2] = [(0, 0, 0); 2];
                let mut piece_count = 0usize;
                if overlap_start > r_start {
                    pieces[piece_count] = (r_start, old.host_va, overlap_start - r_start);
                    piece_count += 1;
                }
                if overlap_end < r_end {
                    let tail_off = overlap_end - r_start;
                    pieces[piece_count] = (overlap_end, old.host_va + tail_off, r_end - overlap_end);
                    piece_count += 1;
                }

                // Allocate new right-sized host mirrors and copy surviving bytes before
                // modifying the child's existing mappings.
                let mut new_regs: Vec<GuestRegion> = Vec::with_capacity(piece_count);
                let mut clone_ok = true;
                for &(p_guest_va, p_old_host_va, p_len) in &pieces[..piece_count] {
                    let mut rem_pages = (p_len as usize) / PAGE_SIZE;
                    let mut done = 0u64;
                    while rem_pages > 0 {
                        let cp = rem_pages.min(MAX_ALLOC_PAGES);
                        let cb = (cp * PAGE_SIZE) as u64;
                        let alloc_cqe = submit_sys_sqe(
                            Sqe {
                                opcode: opcode::OP_MEM_ALLOC,
                                cap_or_grant: self.quota_cap.raw(),
                                args: [cp as u64, 0, 0, 0],
                                ..Sqe::default()
                            },
                            pending,
                        );
                        let new_cap = match alloc_cqe {
                            Ok(c) if c.result >= 0 => CapId(c.result as u32),
                            _ => {
                                clone_ok = false;
                                break;
                            }
                        };
                        let map_cqe = submit_sys_sqe(
                            Sqe {
                                opcode: opcode::OP_MEM_MAP,
                                cap_or_grant: new_cap.raw(),
                                args: [
                                    CapId::SELF_DOMAIN.raw() as u64,
                                    0,
                                    (cap_rights::READ | cap_rights::WRITE) as u64,
                                    0,
                                ],
                                ..Sqe::default()
                            },
                            pending,
                        );
                        let new_host_va = match map_cqe {
                            Ok(c) if c.result >= 0 && c.aux64 != 0 => c.aux64,
                            _ => {
                                let _ = submit_sys_sqe(
                                    Sqe {
                                        opcode: opcode::OP_CAP_REVOKE,
                                        cap_or_grant: new_cap.raw(),
                                        ..Sqe::default()
                                    },
                                    pending,
                                );
                                clone_ok = false;
                                break;
                            }
                        };
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                (p_old_host_va + done) as *const u8,
                                new_host_va as *mut u8,
                                cb as usize,
                            );
                        }
                        new_regs.push(GuestRegion {
                            guest_va: p_guest_va + done,
                            host_va: new_host_va,
                            len: cb,
                            mem_cap: new_cap,
                            child_rights: old.child_rights,
                            mapped_in_child: old.mapped_in_child,
                        });
                        rem_pages -= cp;
                        done += cb;
                    }
                    if !clone_ok {
                        break;
                    }
                }

                if clone_ok {
                    // Swap child mappings for surviving pieces onto the right-sized caps.
                    if old.mapped_in_child {
                        for &(p_guest_va, _, p_len) in &pieces[..piece_count] {
                            let _ = submit_sys_sqe(
                                Sqe {
                                    opcode: opcode::OP_MEM_UNMAP,
                                    cap_or_grant: self.child_cap.raw(),
                                    args: [p_guest_va, p_len, 0, 0],
                                    ..Sqe::default()
                                },
                                pending,
                            );
                        }
                        for nr in &new_regs {
                            let _ = submit_sys_sqe(
                                Sqe {
                                    opcode: opcode::OP_MEM_MAP,
                                    cap_or_grant: nr.mem_cap.raw(),
                                    args: [
                                        self.child_cap.raw() as u64,
                                        nr.guest_va,
                                        nr.child_rights as u64,
                                        0,
                                    ],
                                    ..Sqe::default()
                                },
                                pending,
                            );
                        }
                    }
                    // Release the entire old oversized host mirror and `MemoryObject`.
                    let _ = submit_sys_sqe(
                        Sqe {
                            opcode: opcode::OP_MEM_UNMAP,
                            cap_or_grant: CapId::SELF_DOMAIN.raw(),
                            args: [old.host_va, old.len, 0, 0],
                            ..Sqe::default()
                        },
                        pending,
                    );
                    let _ = submit_sys_sqe(
                        Sqe {
                            opcode: opcode::OP_CAP_REVOKE,
                            cap_or_grant: old.mem_cap.raw(),
                            ..Sqe::default()
                        },
                        pending,
                    );
                    self.regions.remove(i);
                    let added = new_regs.len();
                    for (offset, nr) in new_regs.into_iter().enumerate() {
                        self.regions.insert(i + offset, nr);
                    }
                    i += added;
                } else {
                    // Roll back any partially allocated clone regions and fall back to
                    // metadata trimming on prefix/suffix unmaps.
                    for nr in new_regs {
                        let _ = submit_sys_sqe(
                            Sqe {
                                opcode: opcode::OP_MEM_UNMAP,
                                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                                args: [nr.host_va, nr.len, 0, 0],
                                ..Sqe::default()
                            },
                            pending,
                        );
                        let _ = submit_sys_sqe(
                            Sqe {
                                opcode: opcode::OP_CAP_REVOKE,
                                cap_or_grant: nr.mem_cap.raw(),
                                ..Sqe::default()
                            },
                            pending,
                        );
                    }
                    if overlap_start == r_start {
                        let host_unmap_va = self.regions[i].host_va;
                        let _ = submit_sys_sqe(
                            Sqe {
                                opcode: opcode::OP_MEM_UNMAP,
                                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                                args: [host_unmap_va, overlap_len, 0, 0],
                                ..Sqe::default()
                            },
                            pending,
                        );
                        self.regions[i].guest_va += overlap_len;
                        self.regions[i].host_va += overlap_len;
                        self.regions[i].len -= overlap_len;
                    } else if overlap_end == r_end {
                        let host_unmap_va = self.regions[i].host_va + (overlap_start - r_start);
                        let _ = submit_sys_sqe(
                            Sqe {
                                opcode: opcode::OP_MEM_UNMAP,
                                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                                args: [host_unmap_va, overlap_len, 0, 0],
                                ..Sqe::default()
                            },
                            pending,
                        );
                        self.regions[i].len -= overlap_len;
                    }
                    i += 1;
                }
            }
        }
        0
    }

    /// Emulate Linux `mprotect(addr, len, prot)`, upgrading `PROT_NONE` reservations to
    /// real dual-mapped pages and enforcing strict W^X on permission transitions.
    pub fn mprotect(
        &mut self,
        addr: u64,
        len: u64,
        prot: u64,
        pending: &mut alloc::collections::VecDeque<Cqe>,
    ) -> i64 {
        if (addr & 0xFFF) != 0 {
            return EINVAL;
        }
        if len == 0 {
            return 0;
        }
        let Some(aligned_len) = align_up(len, PAGE_SIZE as u64) else {
            return EINVAL;
        };
        let maybe_rights = match prot_to_cairn_rights(prot) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let end = addr.saturating_add(aligned_len);

        // 1. Upgrade any reserved `PROT_NONE` sub-ranges overlapping `[addr, end)`.
        if let Some(rights) = maybe_rights {
            let mut to_alloc: Vec<(u64, u64)> = Vec::new();
            let mut remaining = Vec::with_capacity(self.reserved.len());
            for r in self.reserved.drain(..) {
                let r_end = r.start.saturating_add(r.len);
                if r_end <= addr || r.start >= end {
                    remaining.push(r);
                } else {
                    if r.start < addr {
                        remaining.push(ReservedRange {
                            start: r.start,
                            len: addr - r.start,
                        });
                    }
                    let ov_start = r.start.max(addr);
                    let ov_end = r_end.min(end);
                    to_alloc.push((ov_start, ov_end - ov_start));
                    if r_end > end {
                        remaining.push(ReservedRange {
                            start: end,
                            len: r_end - end,
                        });
                    }
                }
            }
            self.reserved = remaining;
            for (s, l) in to_alloc {
                if let Err(e) = self.alloc_and_map(s, l, rights, pending) {
                    return e;
                }
            }
        }

        // 2. Update permissions on any already-mapped regions overlapping `[addr, end)`.
        for r in &mut self.regions {
            let r_start = r.guest_va;
            let r_end = r.guest_end();
            if r_end <= addr || r_start >= end {
                continue;
            }
            let ov_start = r_start.max(addr);
            let ov_end = r_end.min(end);
            let ov_len = ov_end - ov_start;
            let page_off = ((ov_start - r_start) / PAGE_SIZE as u64) & 0xFFFF_FFFF;
            let page_cnt = (ov_len / PAGE_SIZE as u64) & 0xFFFF_FFFF;

            match maybe_rights {
                None => {
                    if r.mapped_in_child {
                        let _ = submit_sys_sqe(
                            Sqe {
                                opcode: opcode::OP_MEM_UNMAP,
                                cap_or_grant: self.child_cap.raw(),
                                args: [ov_start, ov_len, 0, 0],
                                ..Sqe::default()
                            },
                            pending,
                        );
                        if ov_start == r_start && ov_end == r_end {
                            r.mapped_in_child = false;
                        }
                    }
                }
                Some(new_rights) if !r.mapped_in_child || new_rights != r.child_rights => {
                    if r.mapped_in_child {
                        let _ = submit_sys_sqe(
                            Sqe {
                                opcode: opcode::OP_MEM_UNMAP,
                                cap_or_grant: self.child_cap.raw(),
                                args: [ov_start, ov_len, 0, 0],
                                ..Sqe::default()
                            },
                            pending,
                        );
                    }
                    let packed = (page_cnt << 32) | page_off;
                    let res = submit_sys_sqe(
                        Sqe {
                            opcode: opcode::OP_MEM_MAP,
                            cap_or_grant: r.mem_cap.raw(),
                            args: [
                                self.child_cap.raw() as u64,
                                ov_start,
                                new_rights as u64,
                                packed,
                            ],
                            ..Sqe::default()
                        },
                        pending,
                    );
                    if !matches!(res, Ok(cqe) if cqe.result >= 0) {
                        return ENOMEM;
                    }
                    if ov_start == r_start && ov_end == r_end {
                        r.child_rights = new_rights;
                        r.mapped_in_child = true;
                    }
                }
                _ => {}
            }
        }
        0
    }

    /// Release all dual-mapped mirrors and capability handles on guest teardown.
    pub fn cleanup(&mut self, pending: &mut alloc::collections::VecDeque<Cqe>) {
        self.rollback_regions(0, pending);
        self.reserved.clear();
    }
}
