//! Dual-mapped capability-backed guest memory manager (`GuestMem`).
//!
//! Every page mapped into the sandboxed `TrustTier::Untrusted` Linux guest domain
//! (main ELF `PT_LOAD` segments, dynamic linker `PT_INTERP` segments, Linux initial
//! stack, `brk` heap, `mmap` regions, and clone thread trampoline) is allocated by
//! `linux-emu` via `OP_MEM_ALLOC` and mapped into BOTH:
//! - `linux-emu` (RW mirror via `OP_MEM_MAP(SELF_DOMAIN, va=0)` auto-VMA), and
//! - the child domain (strict-W^X via `OP_MEM_MAP(child_cap, guest_va)`).
//!
//! This gives `linux-emu` O(1), bounds-checked read/write access to every byte of
//! guest memory — as well as direct host-VA translation for kernel `OP_FUTEX` — with
//! ZERO kernel cross-process memory syscalls.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU32;

use cairn_abi::{CapId, Cqe, PAGE_SIZE, Sqe, cap_rights, cqe_flags, opcode, trap_arch};

/// Maximum pages permitted per single `OP_MEM_ALLOC` SQE (matches microkernel limit).
const MAX_ALLOC_PAGES: usize = 512;

/// Top of the Linux guest's initial stack (page-aligned, strictly lower-half user VA).
pub const GUEST_STACK_TOP: u64 = 0x0000_0000_7F00_0000;
/// Initial eagerly mapped Linux guest stack size (256 KiB).
pub const GUEST_STACK_INITIAL_BYTES: u64 = 256 * 1024;
/// Minimum allowed guest stack growth floor (8 MiB total stack cap, matching `RLIMIT_STACK`).
pub const GUEST_STACK_MIN: u64 = GUEST_STACK_TOP - 8 * 1024 * 1024;

/// Dedicated 1-page RX guest trampoline for `clone(CLONE_THREAD)` secondary VCores.
pub const CLONE_TRAMPOLINE_VA: u64 = 0x0000_0000_7E00_0000;
/// Dedicated 1-page RW per-thread init block array for `clone(CLONE_THREAD)` (`32 * 128` bytes).
pub const CLONE_DATA_VA: u64 = 0x0000_0000_7E00_1000;
/// Dedicated 1-page RX Linux vDSO (`AT_SYSINFO_EHDR`) for zero-trap `clock_gettime`.
pub const GUEST_VDSO_VA: u64 = 0x0000_0000_7E01_0000;
/// Byte stride of each `ThreadInitBlock` slot in `CLONE_DATA_VA`.
pub const CLONE_SLOT_STRIDE: u64 = 128;
/// Maximum concurrent clone thread init slots in `CLONE_DATA_VA`.
pub const MAX_CLONE_SLOTS: usize = (PAGE_SIZE as u64 / CLONE_SLOT_STRIDE) as usize;

/// Load bias for dynamically linked / PIE (`ET_DYN`) main executables.
pub const MAIN_PIE_LOAD_BIAS: u64 = 0x0000_0000_4000_0000;
/// Starting virtual address for `mmap` allocations in the Linux guest (512 MiB window).
pub const GUEST_MMAP_BASE: u64 = 0x0000_0000_5000_0000;
/// Upper ceiling for `mmap` allocations (kept safely below `INTERP_LOAD_BIAS`).
pub const GUEST_MMAP_LIMIT: u64 = 0x0000_0000_7000_0000;
/// Load bias for `PT_INTERP` dynamic linker ELFs (`ld-linux.so` / `ld-musl.so`).
pub const INTERP_LOAD_BIAS: u64 = 0x0000_0000_7000_0000;
/// Maximum `brk` heap growth permitted per guest (64 MiB; stays below `GUEST_MMAP_BASE`).
const MAX_BRK_GROWTH: u64 = 64 * 1024 * 1024;

/// Standard Linux errno values used by memory helpers.
pub const ENOMEM: i64 = -12;
pub const EFAULT: i64 = -14;
pub const EEXIST: i64 = -17;
pub const EINVAL: i64 = -22;
pub const ENAMETOOLONG: i64 = -36;

/// Linux `PROT_*` flags.
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;

/// Linux `mremap` flags.
pub const MREMAP_MAYMOVE: u64 = 1;
pub const MREMAP_FIXED: u64 = 2;
pub const MREMAP_DONTUNMAP: u64 = 4;

/// Placement mode for `mmap` calls (`MAP_FIXED` vs `MAP_FIXED_NOREPLACE` vs hint).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapFixedMode {
    None,
    Fixed,
    FixedNoReplace,
}

/// Verified aarch64 clone child trampoline:
/// ```asm
/// mov x9, x0              // save init_block_va
/// ldr x10, [x9, #0]       // entry_pc (instruction after svc #0)
/// ldr x11, [x9, #16]      // tls_base
/// msr tpidr_el0, x11      // install child TLS directly in EL0
/// mov x0, #0              // child clone() return value = 0
/// br  x10                 // resume at frame.pc with sp = newsp
/// ```
pub const AARCH64_CLONE_TRAMPOLINE: [u8; 24] = [
    0xE9, 0x03, 0x00, 0xAA, 0x2A, 0x01, 0x40, 0xF9, 0x2B, 0x09, 0x40, 0xF9, 0x4B, 0xD0, 0x1B,
    0xD5, 0x00, 0x00, 0x80, 0xD2, 0x40, 0x01, 0x1F, 0xD6,
];

/// Verified RV64I clone child trampoline (uncompressed instructions, universal RV64):
/// ```asm
/// ld   t0, 0(a0)          // entry_pc
/// ld   tp, 16(a0)         // tls_base -> tp (x4)
/// addi a0, zero, 0        // child clone() return value = 0
/// jalr zero, 0(t0)        // resume at frame.pc with sp = newsp
/// ```
pub const RISCV64_CLONE_TRAMPOLINE: [u8; 16] = [
    0x83, 0x32, 0x05, 0x00, 0x03, 0x32, 0x05, 0x01, 0x13, 0x05, 0x00, 0x00, 0x67, 0x80, 0x02,
    0x00,
];

/// Verified x86_64 clone child trampoline:
/// ```asm
/// mov r12, rdi
/// mov rsi, [r12 + 16]     // tls_base
/// test rsi, rsi
/// jz .skip_tls
/// mov eax, 158            // SYS_arch_prctl
/// mov edi, 0x1002         // ARCH_SET_FS
/// syscall                 // linux-emu replies RESUME_SET_TLS
/// .skip_tls:
/// mov r9,  [r12 + 24]     // preserve musl __clone function pointer in %r9
/// mov rsp, [r12 + 8]      // exact child_sp = newsp
/// mov r11, [r12 + 0]      // entry_pc = frame.pc
/// xor r12d, r12d
/// xor eax, eax            // child clone() return value = 0
/// jmp r11
/// ```
pub const X86_64_CLONE_TRAMPOLINE: [u8; 47] = [
    0x49, 0x89, 0xFC, 0x49, 0x8B, 0x74, 0x24, 0x10, 0x48, 0x85, 0xF6, 0x74, 0x0C, 0xB8, 0x9E,
    0x00, 0x00, 0x00, 0xBF, 0x02, 0x10, 0x00, 0x00, 0x0F, 0x05, 0x4D, 0x8B, 0x4C, 0x24, 0x18,
    0x49, 0x8B, 0x64, 0x24, 0x08, 0x4D, 0x8B, 0x1C, 0x24, 0x45, 0x31, 0xE4, 0x31, 0xC0, 0x41,
    0xFF, 0xE3,
];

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

/// Pure interval subtraction `[r_start, r_end) \ [cut_start, cut_end)` returning up to
/// two surviving `(start, len)` pieces.
#[inline]
pub fn subtract_interval(
    r_start: u64,
    r_len: u64,
    cut_start: u64,
    cut_end: u64,
) -> (Option<(u64, u64)>, Option<(u64, u64)>) {
    let r_end = r_start.saturating_add(r_len);
    if r_end <= cut_start || r_start >= cut_end {
        return (Some((r_start, r_len)), None);
    }
    let left = if r_start < cut_start {
        Some((r_start, cut_start - r_start))
    } else {
        None
    };
    let right = if r_end > cut_end {
        Some((cut_end, r_end - cut_end))
    } else {
        None
    };
    (left, right)
}

/// Pure interval split of `[r_start, r_end)` against `[cut_start, cut_end)` into
/// `(prefix, overlap, suffix)`.
#[inline]
pub fn split_interval(
    r_start: u64,
    r_len: u64,
    cut_start: u64,
    cut_end: u64,
) -> (Option<(u64, u64)>, Option<(u64, u64)>, Option<(u64, u64)>) {
    let r_end = r_start.saturating_add(r_len);
    if r_end <= cut_start || r_start >= cut_end {
        return (Some((r_start, r_len)), None, None);
    }
    let ov_start = r_start.max(cut_start);
    let ov_end = r_end.min(cut_end);
    let prefix = if ov_start > r_start {
        Some((r_start, ov_start - r_start))
    } else {
        None
    };
    let overlap = Some((ov_start, ov_end - ov_start));
    let suffix = if ov_end < r_end {
        Some((ov_end, r_end - ov_end))
    } else {
        None
    };
    (prefix, overlap, suffix)
}

/// Submit a single System SQE synchronously via the global `cairn` runtime,
/// preserving any interleaved `SYSCALL_TRAP` / `FAULT` CQEs in `pending_events`.
pub fn submit_sys_sqe(sqe: Sqe, pending_events: &mut VecDeque<Cqe>) -> Result<Cqe, i64> {
    #[cfg(test)]
    if let Some(res) = test_mock_kernel::try_submit(sqe) {
        return res;
    }

    let mut sqe = sqe;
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

/// Shared ownership record for an allocated `MemoryObject` and its host RW mirror.
/// When a `GuestRegion` is split by `mprotect`, the split sub-regions share this backing
/// so the host mirror and capability are released cleanly once the final sub-region is unmapped.
#[derive(Debug)]
struct MemCapBacking {
    mem_cap: CapId,
    host_base: u64,
    total_len: u64,
}

/// One capability-backed region mapped into both `linux-emu` (RW mirror) and the guest.
#[derive(Clone, Debug)]
pub struct GuestRegion {
    pub guest_va: u64,
    pub host_va: u64,
    pub len: u64,
    pub mem_page_offset: u32,
    backing: Arc<MemCapBacking>,
    pub child_rights: u32,
    pub mapped_in_child: bool,
}

impl GuestRegion {
    #[inline]
    pub const fn guest_end(&self) -> u64 {
        self.guest_va.saturating_add(self.len)
    }

    #[inline]
    fn mem_cap(&self) -> CapId {
        self.backing.mem_cap
    }
}

/// Reserved `PROT_NONE` virtual range in the guest (no backing frames until `mprotect`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReservedRange {
    start: u64,
    len: u64,
}

/// Threshold above which anonymous RW `mmap` / `mprotect` regions eagerly map their top
/// 64 KiB (for TLS / TSD / initial thread stack frames) and demand-page the lower region on fault.
const LAZY_ANON_THRESHOLD: u64 = 1024 * 1024;
/// Eagerly mapped tail window (64 KiB) for large anonymous RW regions (e.g. 8 MiB thread stacks).
const LAZY_EAGER_TAIL_BYTES: u64 = 64 * 1024;
/// Initial granularity (64 KiB = 16 pages) for demand-faulting pages inside a `lazy_rw` region.
const LAZY_FAULT_INIT_BYTES: u64 = 64 * 1024;
/// Maximum adaptive fault-ahead granularity (2 MiB = 512 pages, hitting kernel 2 MiB huge pages).
const LAZY_FAULT_MAX_BYTES: u64 = (MAX_ALLOC_PAGES * PAGE_SIZE) as u64;
/// Maximum size (16 pages = 64 KiB) eligible for the small-region `MemoryObject` recycle pool.
const RECYCLE_MAX_PAGES: usize = 16;
/// Maximum total pages cached in `recycle_pool` (256 pages = 1 MiB).
const RECYCLE_POOL_BUDGET_PAGES: usize = 256;
/// Maximum recently freed mmap VA holes retained for O(1) reuse.
const MAX_FREE_VA_HOLES: usize = 64;

/// Tracks all dual-mapped regions, `brk` heap, `mmap` cursor, stack bounds, and clone trampoline.
pub struct GuestMem {
    pub child_cap: CapId,
    pub quota_cap: CapId,
    regions: Vec<GuestRegion>,
    reserved: Vec<ReservedRange>,
    lazy_rw: Vec<ReservedRange>,
    /// Small exclusively-owned `MemoryObject`s (`<= 16` pages) kept mapped in `linux-emu`
    /// after guest `munmap` and zeroed on reuse so musl `mallocng` churn costs 1 SQE instead of 6.
    recycle_pool: Vec<Arc<MemCapBacking>>,
    recycle_pool_pages: usize,
    /// Recently freed `[start, len)` intervals inside `[GUEST_MMAP_BASE, GUEST_MMAP_LIMIT)`.
    free_va_holes: Vec<(u64, u64)>,
    /// Sequential fault-ahead tracker for `fault_lazy_rw`.
    last_lazy_start: u64,
    last_lazy_end: u64,
    lazy_fault_chunk: u64,
    pub brk_start: u64,
    pub brk_cur: u64,
    pub brk_mapped_end: u64,
    mmap_cursor: u64,
    pub stack_bottom: u64,
    pub stack_top: u64,
    clone_trampoline_mapped: bool,
    deferred_cqes: VecDeque<Cqe>,
    active_vcores: usize,
}

impl GuestMem {
    pub fn new(child_cap: CapId, quota_cap: CapId) -> Self {
        Self {
            child_cap,
            quota_cap,
            regions: Vec::new(),
            reserved: Vec::new(),
            lazy_rw: Vec::new(),
            recycle_pool: Vec::new(),
            recycle_pool_pages: 0,
            free_va_holes: Vec::new(),
            last_lazy_start: 0,
            last_lazy_end: 0,
            lazy_fault_chunk: LAZY_FAULT_INIT_BYTES,
            brk_start: 0,
            brk_cur: 0,
            brk_mapped_end: 0,
            mmap_cursor: GUEST_MMAP_BASE,
            stack_bottom: GUEST_STACK_TOP,
            stack_top: GUEST_STACK_TOP,
            clone_trampoline_mapped: false,
            deferred_cqes: VecDeque::new(),
            active_vcores: 1,
        }
    }

    /// Update the live VCore count so partial `munmap` skips compaction while sibling VCores run.
    #[inline]
    pub fn set_active_vcores(&mut self, count: usize) {
        self.active_vcores = count.max(1);
    }

    /// Move any interleaved trap/fault CQEs captured during demand-faulting into `pending`.
    #[inline]
    pub fn drain_deferred_cqes(&mut self, pending: &mut VecDeque<Cqe>) {
        pending.extend(self.deferred_cqes.drain(..));
    }

    pub fn init_brk(&mut self, brk_start: u64) {
        let aligned = align_up(brk_start, PAGE_SIZE as u64).unwrap_or(brk_start);
        self.brk_start = aligned;
        self.brk_cur = aligned;
        self.brk_mapped_end = aligned;
    }

    /// Returns true if any existing mapped, reserved, or lazy-RW interval overlaps `[start, start + len)`.
    pub fn overlaps(&self, start: u64, len: u64) -> bool {
        let end = start.saturating_add(len);
        self.regions
            .iter()
            .any(|r| r.guest_va < end && start < r.guest_end())
            || self
                .reserved
                .iter()
                .any(|r| r.start < end && start < r.start.saturating_add(r.len))
            || self
                .lazy_rw
                .iter()
                .any(|r| r.start < end && start < r.start.saturating_add(r.len))
    }

    /// Allocate an anonymous RW range: eagerly map small ranges (`<= LAZY_ANON_THRESHOLD`),
    /// or eagerly map the top 64 KiB and demand-page the lower sub-range for large allocations
    /// (such as 8 MiB `pthread_create` thread stacks).
    fn alloc_anon_rw_or_lazy(
        &mut self,
        guest_va: u64,
        aligned_len: u64,
        rights: u32,
        pending: &mut VecDeque<Cqe>,
    ) -> Result<(), i64> {
        if rights == (cap_rights::READ | cap_rights::WRITE)
            && aligned_len > LAZY_ANON_THRESHOLD
            && aligned_len > LAZY_EAGER_TAIL_BYTES
        {
            let lazy_len = aligned_len - LAZY_EAGER_TAIL_BYTES;
            let eager_va = guest_va.saturating_add(lazy_len);
            self.alloc_and_map(eager_va, LAZY_EAGER_TAIL_BYTES, rights, pending)?;
            self.lazy_rw.push(ReservedRange {
                start: guest_va,
                len: lazy_len,
            });
            Ok(())
        } else {
            self.alloc_and_map(guest_va, aligned_len, rights, pending)?;
            Ok(())
        }
    }

    /// Releases all cached small `MemoryObject`s back to the kernel (called on `ENOMEM` and `cleanup`).
    fn flush_recycle_pool(&mut self, pending: &mut VecDeque<Cqe>) {
        for backing in self.recycle_pool.drain(..) {
            Self::release_backing_if_last(backing, pending);
        }
        self.recycle_pool_pages = 0;
    }

    /// Demand-fault a page with adaptive sequential fault-ahead (`64 KiB -> 256 KiB -> 1 MiB -> 2 MiB`,
    /// hitting kernel hardware 2 MiB huge pages on bulk sequential allocations) if `far`
    /// falls within a `lazy_rw` anonymous RW reservation.
    pub fn fault_lazy_rw(&mut self, far: u64, pending: &mut VecDeque<Cqe>) -> Result<bool, i64> {
        let page_va = align_down(far, PAGE_SIZE as u64);
        let Some(idx) = self
            .lazy_rw
            .iter()
            .position(|r| page_va >= r.start && page_va < r.start.saturating_add(r.len))
        else {
            return Ok(false);
        };
        let r = self.lazy_rw[idx];
        let r_end = r.start.saturating_add(r.len);

        let is_forward_seq = page_va == self.last_lazy_end;
        let is_backward_seq = page_va.saturating_add(PAGE_SIZE as u64) == self.last_lazy_start;
        let target_chunk = if is_forward_seq || is_backward_seq {
            (self.lazy_fault_chunk.saturating_mul(4)).min(LAZY_FAULT_MAX_BYTES)
        } else {
            LAZY_FAULT_INIT_BYTES
        };

        let (mut chunk_start, mut chunk_end) = if is_forward_seq {
            let cs = page_va;
            let ce = cs.saturating_add(target_chunk).min(r_end);
            (cs, ce)
        } else if is_backward_seq {
            let ce = self.last_lazy_start.min(r_end);
            let cs = ce.saturating_sub(target_chunk).max(r.start);
            (cs, ce)
        } else {
            let cs = align_down(page_va, target_chunk).max(r.start);
            let ce = cs.saturating_add(target_chunk).min(r_end);
            (cs, ce)
        };
        let mut chunk_len = chunk_end - chunk_start;

        if self
            .alloc_and_map(
                chunk_start,
                chunk_len,
                cap_rights::READ | cap_rights::WRITE,
                pending,
            )
            .is_err()
        {
            // Fallback to single 4 KiB page under tight quota or fragmentation.
            chunk_start = page_va;
            chunk_end = page_va.saturating_add(PAGE_SIZE as u64).min(r_end);
            chunk_len = chunk_end - chunk_start;
            self.alloc_and_map(
                chunk_start,
                chunk_len,
                cap_rights::READ | cap_rights::WRITE,
                pending,
            )?;
            self.lazy_fault_chunk = LAZY_FAULT_INIT_BYTES;
        } else {
            self.lazy_fault_chunk = target_chunk;
        }
        self.last_lazy_start = chunk_start;
        self.last_lazy_end = chunk_end;

        self.lazy_rw.remove(idx);
        let (left, right) = subtract_interval(r.start, r.len, chunk_start, chunk_end);
        if let Some((s, l)) = left {
            self.lazy_rw.push(ReservedRange { start: s, len: l });
        }
        if let Some((s, l)) = right {
            self.lazy_rw.push(ReservedRange { start: s, len: l });
        }
        Ok(true)
    }

    /// Returns true if the single page `[page_va, page_va + PAGE_SIZE)` is already mapped.
    pub fn is_page_mapped(&self, page_va: u64) -> bool {
        let page_end = page_va.saturating_add(PAGE_SIZE as u64);
        self.regions
            .iter()
            .any(|r| r.guest_va < page_end && page_va < r.guest_end())
    }

    /// Return the current child-domain rights for the mapped page containing `page_va`, if any.
    pub fn page_child_rights(&self, page_va: u64) -> Option<u32> {
        let page_end = page_va.saturating_add(PAGE_SIZE as u64);
        self.regions
            .iter()
            .find(|r| r.mapped_in_child && r.guest_va < page_end && page_va < r.guest_end())
            .map(|r| r.child_rights)
    }

    /// Lazily map the arch-specific `clone(CLONE_THREAD)` RX trampoline and RW init-block page.
    pub fn ensure_clone_trampoline(
        &mut self,
        arch_id: u32,
        pending: &mut VecDeque<Cqe>,
    ) -> Result<(u64, u64), i64> {
        if self.clone_trampoline_mapped {
            return Ok((CLONE_TRAMPOLINE_VA, CLONE_DATA_VA));
        }
        let code: &[u8] = match arch_id {
            trap_arch::AARCH64 => &AARCH64_CLONE_TRAMPOLINE,
            trap_arch::X86_64 => &X86_64_CLONE_TRAMPOLINE,
            trap_arch::RISCV64 => &RISCV64_CLONE_TRAMPOLINE,
            _ => return Err(EINVAL),
        };
        self.alloc_and_map_with_init(
            CLONE_TRAMPOLINE_VA,
            PAGE_SIZE as u64,
            cap_rights::READ | cap_rights::EXEC,
            pending,
            |chunk_off, host_buf| {
                if chunk_off == 0 {
                    let n = code.len().min(host_buf.len());
                    host_buf[..n].copy_from_slice(&code[..n]);
                }
            },
        )?;
        if let Err(e) = self.alloc_and_map(
            CLONE_DATA_VA,
            PAGE_SIZE as u64,
            cap_rights::READ | cap_rights::WRITE,
            pending,
        ) {
            let _ = self.munmap(CLONE_TRAMPOLINE_VA, PAGE_SIZE as u64, pending);
            return Err(e);
        }
        self.clone_trampoline_mapped = true;
        Ok((CLONE_TRAMPOLINE_VA, CLONE_DATA_VA))
    }

    /// Allocate backing `MemoryObject`(s) billed to `quota_cap`, map RW mirror(s) into
    /// `linux-emu`, run `init_chunk(byte_offset_in_region, host_rw_slice)` before mapping
    /// into the child (ensuring instruction cache coherency on `EXEC` mappings), and map
    /// `[guest_va, guest_va + aligned_len)` into the child with `child_rights`.
    pub fn alloc_and_map_with_init<F>(
        &mut self,
        guest_va: u64,
        len: u64,
        child_rights: u32,
        pending: &mut VecDeque<Cqe>,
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

        // Fast path: reuse a cached small `MemoryObject` from `recycle_pool` (zeroed before
        // mapping into the child, paying 1 `OP_MEM_MAP` SQE instead of 3).
        if total_pages <= RECYCLE_MAX_PAGES
            && let Some(pos) = self
                .recycle_pool
                .iter()
                .position(|b| b.total_len == aligned_len)
        {
            let backing = self.recycle_pool.swap_remove(pos);
            self.recycle_pool_pages = self.recycle_pool_pages.saturating_sub(total_pages);
            let host_va = backing.host_base;
            let mem_cap = backing.mem_cap;
            {
                let slice = unsafe {
                    core::slice::from_raw_parts_mut(host_va as *mut u8, aligned_len as usize)
                };
                slice.fill(0);
                init_chunk(0, slice);
            }
            let child_map_cqe = submit_sys_sqe(
                Sqe {
                    opcode: opcode::OP_MEM_MAP,
                    cap_or_grant: mem_cap.raw(),
                    args: [
                        self.child_cap.raw() as u64,
                        guest_va,
                        child_rights as u64,
                        0,
                    ],
                    ..Sqe::default()
                },
                pending,
            );
            if matches!(child_map_cqe, Ok(cqe) if cqe.result >= 0) {
                self.regions.push(GuestRegion {
                    guest_va,
                    host_va,
                    len: aligned_len,
                    mem_page_offset: 0,
                    backing,
                    child_rights,
                    mapped_in_child: true,
                });
                return Ok(host_va);
            }
            Self::release_backing_if_last(backing, pending);
            return Err(ENOMEM);
        }

        let mut remaining_pages = total_pages;
        let mut done_bytes = 0usize;
        let initial_regions = self.regions.len();

        while remaining_pages > 0 {
            let chunk_pages = remaining_pages.min(MAX_ALLOC_PAGES);
            let chunk_bytes = (chunk_pages * PAGE_SIZE) as u64;
            let chunk_guest_va = guest_va.checked_add(done_bytes as u64).ok_or(EINVAL)?;

            // 1. Allocate zeroed physical frames via OP_MEM_ALLOC (flushing recycle_pool on ENOMEM).
            let mut alloc_cqe = submit_sys_sqe(
                Sqe {
                    opcode: opcode::OP_MEM_ALLOC,
                    cap_or_grant: self.quota_cap.raw(),
                    args: [chunk_pages as u64, 0, 0, 0],
                    ..Sqe::default()
                },
                pending,
            );
            if !matches!(alloc_cqe, Ok(cqe) if cqe.result >= 0) && !self.recycle_pool.is_empty() {
                self.flush_recycle_pool(pending);
                alloc_cqe = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_MEM_ALLOC,
                        cap_or_grant: self.quota_cap.raw(),
                        args: [chunk_pages as u64, 0, 0, 0],
                        ..Sqe::default()
                    },
                    pending,
                );
            }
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

            let backing = Arc::new(MemCapBacking {
                mem_cap,
                host_base: host_va,
                total_len: chunk_bytes,
            });
            self.regions.push(GuestRegion {
                guest_va: chunk_guest_va,
                host_va,
                len: chunk_bytes,
                mem_page_offset: 0,
                backing,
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
        pending: &mut VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        self.alloc_and_map_with_init(guest_va, len, child_rights, pending, |_, _| {})
    }

    fn release_backing_if_last(backing: Arc<MemCapBacking>, pending: &mut VecDeque<Cqe>) {
        if let Ok(inner) = Arc::try_unwrap(backing) {
            let _ = submit_sys_sqe(
                Sqe {
                    opcode: opcode::OP_MEM_UNMAP,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    args: [inner.host_base, inner.total_len, 0, 0],
                    ..Sqe::default()
                },
                pending,
            );
            let _ = submit_sys_sqe(
                Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: inner.mem_cap.raw(),
                    ..Sqe::default()
                },
                pending,
            );
        }
    }

    fn rollback_regions(&mut self, keep_len: usize, pending: &mut VecDeque<Cqe>) {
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
                Self::release_backing_if_last(r.backing, pending);
            }
        }
    }

    /// Allocate the initial Linux guest stack `[GUEST_STACK_TOP - GUEST_STACK_INITIAL_BYTES, GUEST_STACK_TOP)`.
    pub fn alloc_initial_stack(&mut self, pending: &mut VecDeque<Cqe>) -> Result<u64, i64> {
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
    pub fn grow_stack_to(&mut self, far: u64, pending: &mut VecDeque<Cqe>) -> Result<(), i64> {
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

    /// Find any `GuestRegion` containing `guest_va` regardless of child permissions.
    /// Exclusively for internal ELF loader writes before guest start and internal W^X cloning.
    #[inline]
    fn locate_raw(&self, guest_va: u64) -> Option<(*mut u8, usize)> {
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

    /// Find the mapped `GuestRegion` containing `guest_va` that grants `req_rights` to the child.
    #[inline]
    fn locate_with_rights(&self, guest_va: u64, req_rights: u32) -> Option<(*mut u8, usize)> {
        for r in &self.regions {
            if r.mapped_in_child
                && (r.child_rights & req_rights) == req_rights
                && guest_va >= r.guest_va
                && guest_va < r.guest_end()
            {
                let off = (guest_va - r.guest_va) as usize;
                let avail = (r.len as usize) - off;
                let ptr = (r.host_va as *mut u8).wrapping_add(off);
                return Some((ptr, avail));
            }
        }
        None
    }

    /// Locate `guest_va` requiring child `req_rights`, demand-materializing overlapping
    /// `lazy_rw` anonymous RW pages on first supervisor access.
    #[inline]
    fn locate_or_fault(&mut self, guest_va: u64, req_rights: u32) -> Option<(*mut u8, usize)> {
        if let Some(found) = self.locate_with_rights(guest_va, req_rights) {
            return Some(found);
        }
        if (req_rights & !(cap_rights::READ | cap_rights::WRITE)) == 0 {
            let mut local_pending = VecDeque::new();
            let faulted = matches!(self.fault_lazy_rw(guest_va, &mut local_pending), Ok(true));
            self.deferred_cqes.extend(local_pending);
            if faulted {
                return self.locate_with_rights(guest_va, req_rights);
            }
        }
        None
    }

    /// Translate a child-readable mapped guest virtual address to its dual-mapped host RW mirror.
    /// Useful for kernel `OP_FUTEX` which operates on the exact same physical frame.
    #[inline]
    pub fn translate_to_host_va(&mut self, guest_va: u64) -> Option<u64> {
        let (ptr, avail) = self.locate_or_fault(guest_va, cap_rights::READ)?;
        if avail < 4 {
            return None;
        }
        Some(ptr as usize as u64)
    }

    /// Translate a child-readable and child-writable mapped guest virtual address to its host mirror.
    #[inline]
    pub fn translate_to_host_va_rw(&mut self, guest_va: u64) -> Option<u64> {
        let (ptr, avail) = self.locate_or_fault(guest_va, cap_rights::READ | cap_rights::WRITE)?;
        if avail < 4 {
            return None;
        }
        Some(ptr as usize as u64)
    }

    /// Obtain a live `AtomicU32` view of a 4-byte-aligned child-readable guest word.
    #[inline]
    pub fn guest_atomic_u32(&mut self, guest_va: u64) -> Option<&AtomicU32> {
        if (guest_va & 3) != 0 {
            return None;
        }
        let host_va = self.translate_to_host_va(guest_va)?;
        // SAFETY: `host_va` is 4-byte aligned and points to a valid dual-mapped page.
        Some(unsafe { &*(host_va as *const AtomicU32) })
    }

    /// Obtain a live `AtomicU32` view of a 4-byte-aligned child-writable guest word (e.g. CLEARTID).
    #[inline]
    pub fn guest_atomic_u32_rw(&mut self, guest_va: u64) -> Option<&AtomicU32> {
        if (guest_va & 3) != 0 {
            return None;
        }
        let host_va = self.translate_to_host_va_rw(guest_va)?;
        // SAFETY: `host_va` is 4-byte aligned and points to a valid dual-mapped RW page.
        Some(unsafe { &*(host_va as *const AtomicU32) })
    }

    /// Internal raw read ignoring child page protections (used when cloning regions in `mprotect`).
    fn read_guest_raw(&self, mut guest_va: u64, dst: &mut [u8]) -> Result<(), i64> {
        let mut written = 0usize;
        while written < dst.len() {
            let Some((ptr, avail)) = self.locate_raw(guest_va) else {
                return Err(EFAULT);
            };
            let take = (dst.len() - written).min(avail);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    ptr as *const u8,
                    dst.as_mut_ptr().add(written),
                    take,
                );
            }
            written += take;
            guest_va = guest_va.checked_add(take as u64).ok_or(EFAULT)?;
        }
        Ok(())
    }

    /// Internal loader-only write bypassing child RO/RX protections for ELF loading before start.
    pub(crate) fn write_guest_loader(&self, mut guest_va: u64, src: &[u8]) -> Result<(), i64> {
        let mut read = 0usize;
        while read < src.len() {
            let Some((ptr, avail)) = self.locate_raw(guest_va) else {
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

    #[inline]
    pub(crate) fn write_guest_u64_loader(&self, guest_va: u64, val: u64) -> Result<(), i64> {
        self.write_guest_loader(guest_va, &val.to_le_bytes())
    }

    /// Safely copy `dst.len()` bytes out of child-readable guest virtual memory.
    pub fn read_guest(&mut self, mut guest_va: u64, dst: &mut [u8]) -> Result<(), i64> {
        let mut written = 0usize;
        while written < dst.len() {
            let Some((ptr, avail)) = self.locate_or_fault(guest_va, cap_rights::READ) else {
                return Err(EFAULT);
            };
            let take = (dst.len() - written).min(avail);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    ptr as *const u8,
                    dst.as_mut_ptr().add(written),
                    take,
                );
            }
            written += take;
            guest_va = guest_va.checked_add(take as u64).ok_or(EFAULT)?;
        }
        Ok(())
    }

    /// Safely copy `src` into child-writable guest virtual memory via `linux-emu`'s RW mirror.
    pub fn write_guest(&mut self, mut guest_va: u64, src: &[u8]) -> Result<(), i64> {
        let mut read = 0usize;
        while read < src.len() {
            let Some((ptr, avail)) = self.locate_or_fault(guest_va, cap_rights::WRITE) else {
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

    /// Safely read a NUL-terminated C string from child-readable `guest_va` (up to `max_len` bytes).
    pub fn read_guest_cstr(&mut self, mut guest_va: u64, max_len: usize) -> Result<String, i64> {
        let mut out = Vec::new();
        while out.len() < max_len {
            let Some((ptr, avail)) = self.locate_or_fault(guest_va, cap_rights::READ) else {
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
    pub fn read_guest_u32(&mut self, guest_va: u64) -> Result<u32, i64> {
        let mut buf = [0u8; 4];
        self.read_guest(guest_va, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    #[inline]
    pub fn write_guest_u32(&mut self, guest_va: u64, val: u32) -> Result<(), i64> {
        self.write_guest(guest_va, &val.to_le_bytes())
    }

    #[inline]
    pub fn read_guest_u64(&mut self, guest_va: u64) -> Result<u64, i64> {
        let mut buf = [0u8; 8];
        self.read_guest(guest_va, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    #[inline]
    pub fn write_guest_u64(&mut self, guest_va: u64, val: u64) -> Result<(), i64> {
        self.write_guest(guest_va, &val.to_le_bytes())
    }

    /// Emulate Linux `brk(new_brk)`.
    pub fn set_brk(&mut self, new_brk: u64, pending: &mut VecDeque<Cqe>) -> u64 {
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

    /// Pick a free page-aligned guest VA range of `aligned_len` bytes, honoring
    /// `MapFixedMode::Fixed` (replace overlapping sub-ranges) and
    /// `MapFixedMode::FixedNoReplace` (fail with `EEXIST` on any overlap).
    fn choose_mmap_va(
        &mut self,
        addr_hint: u64,
        aligned_len: u64,
        mode: MapFixedMode,
        pending: &mut VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        match mode {
            MapFixedMode::Fixed => {
                if addr_hint < PAGE_SIZE as u64 || (addr_hint & 0xFFF) != 0 {
                    return Err(EINVAL);
                }
                let Some(end) = addr_hint.checked_add(aligned_len) else {
                    return Err(ENOMEM);
                };
                if end > GUEST_STACK_TOP {
                    return Err(ENOMEM);
                }
                // MAP_FIXED cleanly unmaps/splits any overlapping existing mappings or reservations
                // without disturbing adjacent sub-ranges.
                let _ = self.munmap(addr_hint, aligned_len, pending);
                return Ok(addr_hint);
            }
            MapFixedMode::FixedNoReplace => {
                if addr_hint < PAGE_SIZE as u64 || (addr_hint & 0xFFF) != 0 {
                    return Err(EINVAL);
                }
                let Some(end) = addr_hint.checked_add(aligned_len) else {
                    return Err(ENOMEM);
                };
                if end > GUEST_STACK_TOP {
                    return Err(ENOMEM);
                }
                if self.overlaps(addr_hint, aligned_len) {
                    return Err(EEXIST);
                }
                return Ok(addr_hint);
            }
            MapFixedMode::None => {}
        }

        if addr_hint != 0
            && (addr_hint & 0xFFF) == 0
            && addr_hint >= GUEST_MMAP_BASE
            && addr_hint.saturating_add(aligned_len) <= GUEST_MMAP_LIMIT
            && !self.overlaps(addr_hint, aligned_len)
        {
            return Ok(addr_hint);
        }

        // First check recently freed mmap VA holes (reuses guest L3 page tables cleanly).
        if let Some(hidx) = self.free_va_holes.iter().position(|&(h_va, h_len)| {
            h_len >= aligned_len && !self.overlaps(h_va, aligned_len)
        }) {
            let (h_va, h_len) = self.free_va_holes.swap_remove(hidx);
            if h_len > aligned_len && self.free_va_holes.len() < MAX_FREE_VA_HOLES {
                self.free_va_holes
                    .push((h_va.saturating_add(aligned_len), h_len - aligned_len));
            }
            return Ok(h_va);
        }

        // Scan from `mmap_cursor` upwards, then wrap around from `GUEST_MMAP_BASE`.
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
        mode: MapFixedMode,
        pending: &mut VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        if len == 0 {
            return Err(EINVAL);
        }
        let aligned_len = align_up(len, PAGE_SIZE as u64).ok_or(ENOMEM)?;
        let maybe_rights = prot_to_cairn_rights(prot)?;
        let guest_va = self.choose_mmap_va(addr_hint, aligned_len, mode, pending)?;

        if let Some(rights) = maybe_rights {
            self.alloc_anon_rw_or_lazy(guest_va, aligned_len, rights, pending)?;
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
    /// dual-mapped `MemoryObject` page(s) with `data` (zero-padded past `data.len()` for `.bss` tails).
    pub fn mmap_with_data(
        &mut self,
        addr_hint: u64,
        len: u64,
        prot: u64,
        mode: MapFixedMode,
        data: &[u8],
        pending: &mut VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        if len == 0 {
            return Err(EINVAL);
        }
        let aligned_len = align_up(len, PAGE_SIZE as u64).ok_or(ENOMEM)?;
        let maybe_rights = prot_to_cairn_rights(prot)?;
        let guest_va = self.choose_mmap_va(addr_hint, aligned_len, mode, pending)?;

        if let Some(rights) = maybe_rights {
            // Copy up to `min(data.len(), aligned_len)` bytes; remaining `.bss`/tail bytes stay 0.
            let copy_limit = data.len().min(aligned_len as usize);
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

    /// Validate that every page in `[start, start + len)` is mapped (`regions`), demand-paged
    /// (`lazy_rw`), or reserved (`reserved`), returning the child rights if any sub-range is
    /// mapped or lazy-RW (`None` if the entire range is `PROT_NONE`).
    fn inspect_mremap_range(&self, start: u64, len: u64) -> Result<Option<u32>, i64> {
        let end = start.checked_add(len).ok_or(EFAULT)?;
        let mut cur = start;
        let mut rights: Option<u32> = None;

        while cur < end {
            if let Some(r) = self
                .regions
                .iter()
                .find(|r| cur >= r.guest_va && cur < r.guest_end())
            {
                if r.mapped_in_child && rights.is_none() {
                    rights = Some(r.child_rights);
                }
                cur = r.guest_end().min(end);
            } else if let Some(r) = self
                .lazy_rw
                .iter()
                .find(|r| cur >= r.start && cur < r.start.saturating_add(r.len))
            {
                if rights.is_none() {
                    rights = Some(cap_rights::READ | cap_rights::WRITE);
                }
                cur = r.start.saturating_add(r.len).min(end);
            } else if let Some(r) = self
                .reserved
                .iter()
                .find(|r| cur >= r.start && cur < r.start.saturating_add(r.len))
            {
                cur = r.start.saturating_add(r.len).min(end);
            } else {
                return Err(EFAULT);
            }
        }
        Ok(rights)
    }

    /// Stream-copy materialized pages from `[old_addr, old_addr + min(old_len, new_len))`
    /// into `[dst_va, dst_va + new_len)` without allocating a large intermediate host buffer,
    /// preserving untouched `lazy_rw` gaps cleanly.
    fn relocate_mremap_pages(
        &mut self,
        old_addr: u64,
        old_len: u64,
        dst_va: u64,
        new_len: u64,
        existing_rights: Option<u32>,
        pending: &mut VecDeque<Cqe>,
    ) -> Result<(), i64> {
        let Some(rights) = existing_rights else {
            self.reserved.push(ReservedRange {
                start: dst_va,
                len: new_len,
            });
            return Ok(());
        };

        let copy_len = old_len.min(new_len);
        let copy_end = old_addr.saturating_add(copy_len);
        let mut src_slices: Vec<(u64, u64, u64, bool, u32)> = Vec::new();
        for r in &self.regions {
            if r.guest_end() <= old_addr || r.guest_va >= copy_end {
                continue;
            }
            let ov_start = r.guest_va.max(old_addr);
            let ov_end = r.guest_end().min(copy_end);
            let off_in_copy = ov_start - old_addr;
            let src_host_va = r.host_va + (ov_start - r.guest_va);
            src_slices.push((
                off_in_copy,
                src_host_va,
                ov_end - ov_start,
                r.mapped_in_child,
                r.child_rights,
            ));
        }
        src_slices.sort_unstable_by_key(|&(off, _, _, _, _)| off);

        let initial_regions = self.regions.len();
        let initial_lazy = self.lazy_rw.len();
        let initial_reserved = self.reserved.len();
        let mut cur_off = 0u64;

        for (s_off, src_host_va, s_len, r_mapped, r_rights) in src_slices {
            if s_off > cur_off {
                let gap_src_start = old_addr.saturating_add(cur_off);
                let gap_src_end = old_addr.saturating_add(s_off);
                let mut gcur = gap_src_start;
                while gcur < gap_src_end {
                    if let Some(res) = self
                        .reserved
                        .iter()
                        .find(|r| gcur >= r.start && gcur < r.start.saturating_add(r.len))
                        .copied()
                    {
                        let seg_end = res.start.saturating_add(res.len).min(gap_src_end);
                        let seg_len = seg_end - gcur;
                        let dst_seg = dst_va.checked_add(gcur - old_addr).ok_or(ENOMEM)?;
                        self.reserved.push(ReservedRange {
                            start: dst_seg,
                            len: seg_len,
                        });
                        gcur = seg_end;
                        continue;
                    }
                    let next_res = self
                        .reserved
                        .iter()
                        .filter(|r| r.start > gcur && r.start < gap_src_end)
                        .map(|r| r.start)
                        .min()
                        .unwrap_or(gap_src_end);
                    let seg_len = next_res - gcur;
                    let dst_seg = dst_va.checked_add(gcur - old_addr).ok_or(ENOMEM)?;
                    if rights == (cap_rights::READ | cap_rights::WRITE) {
                        self.lazy_rw.push(ReservedRange {
                            start: dst_seg,
                            len: seg_len,
                        });
                    } else if let Err(e) = self.alloc_and_map(dst_seg, seg_len, rights, pending) {
                        self.rollback_regions(initial_regions, pending);
                        self.lazy_rw.truncate(initial_lazy);
                        self.reserved.truncate(initial_reserved);
                        return Err(e);
                    }
                    gcur = next_res;
                }
            }
            let piece_va = dst_va.checked_add(s_off).ok_or(ENOMEM)?;
            let map_rights = if r_mapped && r_rights != 0 {
                r_rights
            } else {
                cap_rights::READ | cap_rights::WRITE
            };
            let before_len = self.regions.len();
            if let Err(e) = self.alloc_and_map_with_init(
                piece_va,
                s_len,
                map_rights,
                pending,
                |chunk_off, host_buf| {
                    // SAFETY: `src_host_va` remains live until the caller unmaps `old_addr`,
                    // and `chunk_off + host_buf.len() <= s_len`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            (src_host_va + chunk_off as u64) as *const u8,
                            host_buf.as_mut_ptr(),
                            host_buf.len(),
                        );
                    }
                },
            ) {
                self.rollback_regions(initial_regions, pending);
                self.lazy_rw.truncate(initial_lazy);
                self.reserved.truncate(initial_reserved);
                return Err(e);
            }
            if !r_mapped {
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_MEM_UNMAP,
                        cap_or_grant: self.child_cap.raw(),
                        args: [piece_va, s_len, 0, 0],
                        ..Sqe::default()
                    },
                    pending,
                );
                for reg in &mut self.regions[before_len..] {
                    reg.mapped_in_child = false;
                    reg.child_rights = 0;
                }
            }
            cur_off = s_off + s_len;
        }

        if cur_off < copy_len {
            let gap_src_start = old_addr.saturating_add(cur_off);
            let gap_src_end = old_addr.saturating_add(copy_len);
            let mut gcur = gap_src_start;
            while gcur < gap_src_end {
                if let Some(res) = self
                    .reserved
                    .iter()
                    .find(|r| gcur >= r.start && gcur < r.start.saturating_add(r.len))
                    .copied()
                {
                    let seg_end = res.start.saturating_add(res.len).min(gap_src_end);
                    let seg_len = seg_end - gcur;
                    let dst_seg = dst_va.checked_add(gcur - old_addr).ok_or(ENOMEM)?;
                    self.reserved.push(ReservedRange {
                        start: dst_seg,
                        len: seg_len,
                    });
                    gcur = seg_end;
                    continue;
                }
                let next_res = self
                    .reserved
                    .iter()
                    .filter(|r| r.start > gcur && r.start < gap_src_end)
                    .map(|r| r.start)
                    .min()
                    .unwrap_or(gap_src_end);
                let seg_len = next_res - gcur;
                let dst_seg = dst_va.checked_add(gcur - old_addr).ok_or(ENOMEM)?;
                if rights == (cap_rights::READ | cap_rights::WRITE) {
                    self.lazy_rw.push(ReservedRange {
                        start: dst_seg,
                        len: seg_len,
                    });
                } else if let Err(e) = self.alloc_and_map(dst_seg, seg_len, rights, pending) {
                    self.rollback_regions(initial_regions, pending);
                    self.lazy_rw.truncate(initial_lazy);
                    self.reserved.truncate(initial_reserved);
                    return Err(e);
                }
                gcur = next_res;
            }
            cur_off = copy_len;
        }

        if cur_off < new_len {
            let tail_va = dst_va.checked_add(cur_off).ok_or(ENOMEM)?;
            let tail_len = new_len - cur_off;
            if let Err(e) = self.alloc_anon_rw_or_lazy(tail_va, tail_len, rights, pending) {
                self.rollback_regions(initial_regions, pending);
                self.lazy_rw.truncate(initial_lazy);
                self.reserved.truncate(initial_reserved);
                return Err(e);
            }
        }
        Ok(())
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
        pending: &mut VecDeque<Cqe>,
    ) -> Result<u64, i64> {
        let valid_flags = MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP;
        if (flags & !valid_flags) != 0 {
            return Err(EINVAL);
        }
        if (old_addr & 0xFFF) != 0 || old_size == 0 || new_size == 0 {
            return Err(EINVAL);
        }
        let may_move = (flags & MREMAP_MAYMOVE) != 0;
        let is_fixed = (flags & MREMAP_FIXED) != 0;
        let dont_unmap = (flags & MREMAP_DONTUNMAP) != 0;
        if (is_fixed || dont_unmap) && !may_move {
            return Err(EINVAL);
        }

        let old_len = align_up(old_size, PAGE_SIZE as u64).ok_or(ENOMEM)?;
        let new_len = align_up(new_size, PAGE_SIZE as u64).ok_or(ENOMEM)?;
        let max_mremap_len = GUEST_MMAP_LIMIT - GUEST_MMAP_BASE;
        if new_len > max_mremap_len {
            return Err(ENOMEM);
        }

        let old_end = old_addr.checked_add(old_len).ok_or(EFAULT)?;
        if old_end > GUEST_STACK_TOP {
            return Err(EFAULT);
        }

        // Validate the full `[old_addr, old_end)` range (including `lazy_rw` & `reserved`).
        let existing_rights = self.inspect_mremap_range(old_addr, old_len)?;

        // Explicit destination move (`MREMAP_FIXED`).
        if is_fixed {
            if new_addr < PAGE_SIZE as u64 || (new_addr & 0xFFF) != 0 {
                return Err(EINVAL);
            }
            let new_end = new_addr.checked_add(new_len).ok_or(ENOMEM)?;
            if new_end > GUEST_STACK_TOP {
                return Err(ENOMEM);
            }
            if old_addr < new_end && new_addr < old_end {
                return Err(EINVAL);
            }
            let _ = self.munmap(new_addr, new_len, pending);
            self.relocate_mremap_pages(
                old_addr,
                old_len,
                new_addr,
                new_len,
                existing_rights,
                pending,
            )?;
            if !dont_unmap {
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
        let extra = new_len - old_len;
        if old_end
            .checked_add(extra)
            .is_some_and(|e| e <= GUEST_MMAP_LIMIT)
            && !self.overlaps(old_end, extra)
        {
            if let Some(rights) = existing_rights {
                self.alloc_anon_rw_or_lazy(old_end, extra, rights, pending)?;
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

        // Relocate to a new contiguous range, streaming pages directly without giant host Vecs.
        let dst_va = self.choose_mmap_va(0, new_len, MapFixedMode::None, pending)?;
        self.relocate_mremap_pages(
            old_addr,
            old_len,
            dst_va,
            new_len,
            existing_rights,
            pending,
        )?;
        if !dont_unmap {
            let _ = self.munmap(old_addr, old_len, pending);
        }
        Ok(dst_va)
    }

    /// Emulate Linux `munmap(addr, len)`, cleanly trimming/splitting overlapping mapped
    /// regions and `PROT_NONE` reservations without corrupting adjacent mappings.
    pub fn munmap(&mut self, addr: u64, len: u64, pending: &mut VecDeque<Cqe>) -> i64 {
        if (addr & 0xFFF) != 0 || len == 0 {
            return EINVAL;
        }
        let Some(aligned_len) = align_up(len, PAGE_SIZE as u64) else {
            return EINVAL;
        };
        let end = addr.saturating_add(aligned_len);
        let tramp_end = CLONE_TRAMPOLINE_VA.saturating_add(2 * PAGE_SIZE as u64);
        if addr < tramp_end && end > CLONE_TRAMPOLINE_VA {
            self.clone_trampoline_mapped = false;
        }

        // Trim or drop reserved `PROT_NONE` and lazy-RW ranges overlapping `[addr, end)`.
        let mut new_reserved = Vec::with_capacity(self.reserved.len());
        for r in self.reserved.drain(..) {
            let (left, right) = subtract_interval(r.start, r.len, addr, end);
            if let Some((s, l)) = left {
                new_reserved.push(ReservedRange { start: s, len: l });
            }
            if let Some((s, l)) = right {
                new_reserved.push(ReservedRange { start: s, len: l });
            }
        }
        self.reserved = new_reserved;

        let mut new_lazy = Vec::with_capacity(self.lazy_rw.len());
        for r in self.lazy_rw.drain(..) {
            let (left, right) = subtract_interval(r.start, r.len, addr, end);
            if let Some((s, l)) = left {
                new_lazy.push(ReservedRange { start: s, len: l });
            }
            if let Some((s, l)) = right {
                new_lazy.push(ReservedRange { start: s, len: l });
            }
        }
        self.lazy_rw = new_lazy;

        // Unmap matching child pages and compact or split surviving sub-ranges.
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
                if r_start >= GUEST_MMAP_BASE
                    && r_end <= GUEST_MMAP_LIMIT
                    && self.free_va_holes.len() < MAX_FREE_VA_HOLES
                {
                    self.free_va_holes.push((r_start, r_end - r_start));
                }
                let backing_pages = (removed.backing.total_len as usize) / PAGE_SIZE;
                if removed.child_rights == (cap_rights::READ | cap_rights::WRITE)
                    && backing_pages > 0
                    && backing_pages <= RECYCLE_MAX_PAGES
                    && self.recycle_pool_pages + backing_pages <= RECYCLE_POOL_BUDGET_PAGES
                    && Arc::strong_count(&removed.backing) == 1
                {
                    self.recycle_pool_pages += backing_pages;
                    self.recycle_pool.push(removed.backing);
                } else {
                    Self::release_backing_if_last(removed.backing, pending);
                }
            } else {
                let old = self.regions[i].clone();
                let mut pieces: [(u64, u64, u64, u32); 2] = [(0, 0, 0, 0); 2];
                let mut piece_count = 0usize;
                if overlap_start > r_start {
                    pieces[piece_count] =
                        (r_start, old.host_va, overlap_start - r_start, old.mem_page_offset);
                    piece_count += 1;
                }
                if overlap_end < r_end {
                    let tail_off = overlap_end - r_start;
                    let tail_page_off =
                        old.mem_page_offset + (tail_off / PAGE_SIZE as u64) as u32;
                    pieces[piece_count] = (
                        overlap_end,
                        old.host_va + tail_off,
                        r_end - overlap_end,
                        tail_page_off,
                    );
                    piece_count += 1;
                }

                // If this region exclusively owns its backing `MemoryObject` AND no sibling
                // VCores are running concurrently, compact surviving sub-ranges into right-sized
                // `MemoryObject`(s) to return quota immediately. When sibling VCores are active
                // or backing is shared, use the metadata-split path so surviving pages are never
                // unmapped out from under executing sibling VCores.
                // Only compact partial unmaps when reclaiming >= 64 KiB; small trims use the
                // zero-copy metadata-split path instead of 7+ alloc/copy/remap SQEs.
                let exclusive = self.active_vcores <= 1
                    && overlap_len >= 64 * 1024
                    && Arc::strong_count(&old.backing) == 2;
                if exclusive {
                    let mut new_regs: Vec<GuestRegion> = Vec::with_capacity(piece_count);
                    let mut clone_ok = true;
                    for &(p_guest_va, p_old_host_va, p_len, _) in &pieces[..piece_count] {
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
                            let backing = Arc::new(MemCapBacking {
                                mem_cap: new_cap,
                                host_base: new_host_va,
                                total_len: cb,
                            });
                            new_regs.push(GuestRegion {
                                guest_va: p_guest_va + done,
                                host_va: new_host_va,
                                len: cb,
                                mem_page_offset: 0,
                                backing,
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
                        if old.mapped_in_child {
                            for &(p_guest_va, _, p_len, _) in &pieces[..piece_count] {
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
                                        cap_or_grant: nr.mem_cap().raw(),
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
                        let removed = self.regions.remove(i);
                        drop(old);
                        Self::release_backing_if_last(removed.backing, pending);
                        let added = new_regs.len();
                        for (offset, nr) in new_regs.into_iter().enumerate() {
                            self.regions.insert(i + offset, nr);
                        }
                        i += added;
                        continue;
                    } else {
                        for nr in new_regs {
                            Self::release_backing_if_last(nr.backing, pending);
                        }
                    }
                }

                // Metadata-split fallback (also used when `backing` is shared across `mprotect` splits).
                let removed = self.regions.remove(i);
                let backing = removed.backing;
                drop(old);
                for (idx, &(p_guest_va, p_host_va, p_len, p_page_off)) in
                    pieces[..piece_count].iter().enumerate()
                {
                    self.regions.insert(
                        i + idx,
                        GuestRegion {
                            guest_va: p_guest_va,
                            host_va: p_host_va,
                            len: p_len,
                            mem_page_offset: p_page_off,
                            backing: Arc::clone(&backing),
                            child_rights: removed.child_rights,
                            mapped_in_child: removed.mapped_in_child,
                        },
                    );
                }
                Self::release_backing_if_last(backing, pending);
                i += piece_count;
            }
        }
        0
    }

    /// Emulate Linux `mprotect(addr, len, prot)`, upgrading `PROT_NONE` reservations to
    /// real dual-mapped pages, cleanly splitting partially covered `GuestRegion`s (critical
    /// for `PT_GNU_RELRO` in `ld-linux.so`), and enforcing strict W^X on permission transitions.
    pub fn mprotect(&mut self, addr: u64, len: u64, prot: u64, pending: &mut VecDeque<Cqe>) -> i64 {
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
        let tramp_end = CLONE_TRAMPOLINE_VA.saturating_add(2 * PAGE_SIZE as u64);
        if addr < tramp_end && end > CLONE_TRAMPOLINE_VA {
            self.clone_trampoline_mapped = false;
        }

        // 1. Upgrade any reserved `PROT_NONE` sub-ranges overlapping `[addr, end)`.
        if let Some(rights) = maybe_rights {
            let mut to_alloc: Vec<(u64, u64)> = Vec::new();
            let mut remaining = Vec::with_capacity(self.reserved.len());
            for r in self.reserved.drain(..) {
                let (prefix, overlap, suffix) = split_interval(r.start, r.len, addr, end);
                if let Some((s, l)) = prefix {
                    remaining.push(ReservedRange { start: s, len: l });
                }
                if let Some((s, l)) = overlap {
                    to_alloc.push((s, l));
                }
                if let Some((s, l)) = suffix {
                    remaining.push(ReservedRange { start: s, len: l });
                }
            }
            self.reserved = remaining;
            for (s, l) in to_alloc {
                if let Err(e) = self.alloc_anon_rw_or_lazy(s, l, rights, pending) {
                    return e;
                }
            }
        }

        // 1b. Handle `lazy_rw` sub-ranges overlapping `[addr, end)` when downgrading permissions.
        if !self.lazy_rw.is_empty() {
            let mut remaining_lazy = Vec::with_capacity(self.lazy_rw.len());
            let mut to_materialize: Vec<(u64, u64)> = Vec::new();
            for r in self.lazy_rw.drain(..) {
                let (prefix, overlap, suffix) = split_interval(r.start, r.len, addr, end);
                if let Some((s, l)) = prefix {
                    remaining_lazy.push(ReservedRange { start: s, len: l });
                }
                if let Some((s, l)) = overlap {
                    match maybe_rights {
                        None => self.reserved.push(ReservedRange { start: s, len: l }),
                        Some(rights) if rights == (cap_rights::READ | cap_rights::WRITE) => {
                            remaining_lazy.push(ReservedRange { start: s, len: l });
                        }
                        Some(_) => to_materialize.push((s, l)),
                    }
                }
                if let Some((s, l)) = suffix {
                    remaining_lazy.push(ReservedRange { start: s, len: l });
                }
            }
            self.lazy_rw = remaining_lazy;
            if let Some(rights) = maybe_rights {
                for (s, l) in to_materialize {
                    if let Err(e) = self.alloc_and_map(s, l, rights, pending) {
                        return e;
                    }
                }
            }
        }

        // 2. Update permissions on any already-mapped regions overlapping `[addr, end)`,
        //    splitting `GuestRegion` entries cleanly when `mprotect` targets a sub-range.
        let mut i = 0usize;
        while i < self.regions.len() {
            let r_start = self.regions[i].guest_va;
            let r_len = self.regions[i].len;
            let (prefix, overlap, suffix) = split_interval(r_start, r_len, addr, end);
            let Some((ov_start, ov_len)) = overlap else {
                i += 1;
                continue;
            };

            let old_mapped = self.regions[i].mapped_in_child;
            let old_rights = self.regions[i].child_rights;
            let is_partial = prefix.is_some() || suffix.is_some();

            // Check if changing to `new_rights` would violate Ring-0's per-MemoryObject
            // W^X dual-aliasing invariant (another sibling piece of the same MemoryObject
            // holds WRITE while we want EXEC, or holds EXEC while we want WRITE).
            let needs_wx_clone = if let Some(new_rights) = maybe_rights {
                let target_cap = self.regions[i].mem_cap();
                let want_w = (new_rights & cap_rights::WRITE) != 0;
                let want_x = (new_rights & cap_rights::EXEC) != 0;
                if !want_w && !want_x {
                    false
                } else {
                    let conflict_with_split_siblings = is_partial
                        && old_mapped
                        && ((want_x && (old_rights & cap_rights::WRITE) != 0)
                            || (want_w && (old_rights & cap_rights::EXEC) != 0));
                    let conflict_with_other_regions = self.regions.iter().enumerate().any(|(j, o)| {
                        j != i
                            && o.mapped_in_child
                            && o.mem_cap() == target_cap
                            && ((want_x && (o.child_rights & cap_rights::WRITE) != 0)
                                || (want_w && (o.child_rights & cap_rights::EXEC) != 0))
                    });
                    let shared_backing_write =
                        want_w && Arc::strong_count(&self.regions[i].backing) > 1;
                    conflict_with_split_siblings
                        || conflict_with_other_regions
                        || shared_backing_write
                }
            } else {
                false
            };

            if needs_wx_clone {
                let new_rights = maybe_rights.unwrap();
                let mut saved = alloc::vec![0u8; ov_len as usize];
                if let Err(e) = self.read_guest_raw(ov_start, &mut saved) {
                    return e;
                }
                let _ = self.munmap(ov_start, ov_len, pending);
                if let Err(e) = self.alloc_and_map_with_init(
                    ov_start,
                    ov_len,
                    new_rights,
                    pending,
                    |chunk_off, host_buf| {
                        let take = (saved.len() - chunk_off).min(host_buf.len());
                        host_buf[..take].copy_from_slice(&saved[chunk_off..chunk_off + take]);
                    },
                ) {
                    return e;
                }
                // Restart scan safely since `munmap` + `alloc_and_map` modified `self.regions`.
                i = 0;
                continue;
            }

            let ov_page_off =
                self.regions[i].mem_page_offset + ((ov_start - r_start) / PAGE_SIZE as u64) as u32;
            let ov_page_cnt = (ov_len / PAGE_SIZE as u64) as u32;

            let (new_mapped, new_rights_val) = match maybe_rights {
                None => {
                    if old_mapped {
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
                    (false, 0u32)
                }
                Some(new_rights) => {
                    if !old_mapped || new_rights != old_rights {
                        if old_mapped {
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
                        let packed = ((ov_page_cnt as u64) << 32) | (ov_page_off as u64);
                        let res = submit_sys_sqe(
                            Sqe {
                                opcode: opcode::OP_MEM_MAP,
                                cap_or_grant: self.regions[i].mem_cap().raw(),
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
                            // Restore the previous mapping if we already unmapped it; if restoration
                            // also fails, sync region metadata to unmapped so our state stays exact.
                            let restored = if old_mapped {
                                matches!(
                                    submit_sys_sqe(
                                        Sqe {
                                            opcode: opcode::OP_MEM_MAP,
                                            cap_or_grant: self.regions[i].mem_cap().raw(),
                                            args: [
                                                self.child_cap.raw() as u64,
                                                ov_start,
                                                old_rights as u64,
                                                packed,
                                            ],
                                            ..Sqe::default()
                                        },
                                        pending,
                                    ),
                                    Ok(cqe) if cqe.result >= 0
                                )
                            } else {
                                true
                            };
                            if !restored {
                                if !is_partial {
                                    self.regions[i].mapped_in_child = false;
                                    self.regions[i].child_rights = 0;
                                } else {
                                    let orig = self.regions.remove(i);
                                    let mut inserted = 0usize;
                                    if let Some((ps, pl)) = prefix {
                                        self.regions.insert(
                                            i + inserted,
                                            GuestRegion {
                                                guest_va: ps,
                                                host_va: orig.host_va,
                                                len: pl,
                                                mem_page_offset: orig.mem_page_offset,
                                                backing: Arc::clone(&orig.backing),
                                                child_rights: orig.child_rights,
                                                mapped_in_child: orig.mapped_in_child,
                                            },
                                        );
                                        inserted += 1;
                                    }
                                    self.regions.insert(
                                        i + inserted,
                                        GuestRegion {
                                            guest_va: ov_start,
                                            host_va: orig.host_va + (ov_start - orig.guest_va),
                                            len: ov_len,
                                            mem_page_offset: ov_page_off,
                                            backing: Arc::clone(&orig.backing),
                                            child_rights: 0,
                                            mapped_in_child: false,
                                        },
                                    );
                                    inserted += 1;
                                    if let Some((ss, sl)) = suffix {
                                        let s_off = ss - orig.guest_va;
                                        self.regions.insert(
                                            i + inserted,
                                            GuestRegion {
                                                guest_va: ss,
                                                host_va: orig.host_va + s_off,
                                                len: sl,
                                                mem_page_offset: orig.mem_page_offset
                                                    + (s_off / PAGE_SIZE as u64) as u32,
                                                backing: orig.backing,
                                                child_rights: orig.child_rights,
                                                mapped_in_child: orig.mapped_in_child,
                                            },
                                        );
                                    }
                                }
                            }
                            return ENOMEM;
                        }
                    }
                    (true, new_rights)
                }
            };

            if !is_partial {
                self.regions[i].mapped_in_child = new_mapped;
                self.regions[i].child_rights = new_rights_val;
                i += 1;
            } else {
                // Split `self.regions[i]` cleanly into prefix, updated overlap, and suffix.
                let orig = self.regions.remove(i);
                let mut inserted = 0usize;
                if let Some((ps, pl)) = prefix {
                    self.regions.insert(
                        i + inserted,
                        GuestRegion {
                            guest_va: ps,
                            host_va: orig.host_va,
                            len: pl,
                            mem_page_offset: orig.mem_page_offset,
                            backing: Arc::clone(&orig.backing),
                            child_rights: orig.child_rights,
                            mapped_in_child: orig.mapped_in_child,
                        },
                    );
                    inserted += 1;
                }
                self.regions.insert(
                    i + inserted,
                    GuestRegion {
                        guest_va: ov_start,
                        host_va: orig.host_va + (ov_start - orig.guest_va),
                        len: ov_len,
                        mem_page_offset: ov_page_off,
                        backing: Arc::clone(&orig.backing),
                        child_rights: new_rights_val,
                        mapped_in_child: new_mapped,
                    },
                );
                inserted += 1;
                if let Some((ss, sl)) = suffix {
                    let s_off = ss - orig.guest_va;
                    self.regions.insert(
                        i + inserted,
                        GuestRegion {
                            guest_va: ss,
                            host_va: orig.host_va + s_off,
                            len: sl,
                            mem_page_offset: orig.mem_page_offset
                                + (s_off / PAGE_SIZE as u64) as u32,
                            backing: Arc::clone(&orig.backing),
                            child_rights: orig.child_rights,
                            mapped_in_child: orig.mapped_in_child,
                        },
                    );
                    inserted += 1;
                }
                i += inserted;
            }
        }
        0
    }

    /// Clone this guest address space into a fresh `Created` child domain for `fork()` / `vfork()`.
    ///
    /// Read-only / executable whole-object mappings (`RX` / `RO`, e.g. ELF `.text` and `.rodata`)
    /// share the underlying `MemoryObject` via `Arc<MemCapBacking>` (zero frames allocated,
    /// zero bytes copied). Writable or split mappings are eagerly deep-copied into fresh frames.
    pub fn clone_for_fork(
        &self,
        dst_child_cap: CapId,
        pending: &mut VecDeque<Cqe>,
    ) -> Result<Self, i64> {
        let mut dst = Self::new(dst_child_cap, self.quota_cap);
        dst.reserved = self.reserved.clone();
        dst.lazy_rw = self.lazy_rw.clone();
        dst.free_va_holes = self.free_va_holes.clone();
        dst.brk_start = self.brk_start;
        dst.brk_cur = self.brk_cur;
        dst.brk_mapped_end = self.brk_mapped_end;
        dst.mmap_cursor = self.mmap_cursor;
        dst.stack_bottom = self.stack_bottom;
        dst.stack_top = self.stack_top;

        for r in &self.regions {
            if !r.mapped_in_child {
                // `PROT_NONE` region: preserve as a reserved VA range so child can re-`mprotect` it.
                dst.reserved.push(ReservedRange {
                    start: r.guest_va,
                    len: r.len,
                });
                continue;
            }
            let can_share_ro = (r.child_rights & cap_rights::WRITE) == 0
                && r.mem_page_offset == 0
                && r.len == r.backing.total_len;
            if can_share_ro {
                let map_cqe = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_MEM_MAP,
                        cap_or_grant: r.backing.mem_cap.raw(),
                        args: [
                            dst_child_cap.raw() as u64,
                            r.guest_va,
                            r.child_rights as u64,
                            0,
                        ],
                        ..Sqe::default()
                    },
                    pending,
                );
                if matches!(map_cqe, Ok(cqe) if cqe.result >= 0) {
                    dst.regions.push(GuestRegion {
                        guest_va: r.guest_va,
                        host_va: r.host_va,
                        len: r.len,
                        mem_page_offset: 0,
                        backing: Arc::clone(&r.backing),
                        child_rights: r.child_rights,
                        mapped_in_child: true,
                    });
                    continue;
                }
            }

            // Writable, split, or non-shareable region: allocate fresh frames and copy bytes.
            let src_ptr = r.host_va as *const u8;
            let total_len = r.len as usize;
            if let Err(e) = dst.alloc_and_map_with_init(
                r.guest_va,
                r.len,
                r.child_rights,
                pending,
                |chunk_off, host_buf| {
                    let take = total_len.saturating_sub(chunk_off).min(host_buf.len());
                    if take > 0 {
                        // SAFETY: `r.host_va` is mapped RW in `linux-emu` for `r.len` bytes.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                src_ptr.add(chunk_off),
                                host_buf.as_mut_ptr(),
                                take,
                            );
                        }
                    }
                },
            ) {
                dst.cleanup(pending);
                return Err(e);
            }
        }
        Ok(dst)
    }

    /// Release all dual-mapped mirrors and capability handles on guest teardown.
    pub fn cleanup(&mut self, pending: &mut VecDeque<Cqe>) {
        self.flush_recycle_pool(pending);
        self.rollback_regions(0, pending);
        self.reserved.clear();
        self.lazy_rw.clear();
        self.free_va_holes.clear();
        self.deferred_cqes.clear();
        self.active_vcores = 1;
        self.clone_trampoline_mapped = false;
    }
}

#[cfg(test)]
pub(crate) mod test_mock_kernel {
    extern crate std;

    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    use cairn_abi::{CapId, Cqe, PAGE_SIZE, Sqe, cap_rights, errno, futex_op, opcode};

    use super::subtract_interval;

    struct MockMemObj {
        ptr: *mut u8,
        bytes: usize,
    }

    impl Drop for MockMemObj {
        fn drop(&mut self) {
            if !self.ptr.is_null() && self.bytes > 0 {
                let layout = Layout::from_size_align(self.bytes, PAGE_SIZE).unwrap();
                unsafe { dealloc(self.ptr, layout) };
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct ChildMapping {
        guest_va: u64,
        len: u64,
        mem_cap: u32,
        rights: u32,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct SpawnedVCore {
        pub cap: CapId,
        pub vcore_id: u32,
        pub entry_va: u64,
        pub sp: u64,
        pub arg0: u64,
        pub tls: u64,
        pub stopped: bool,
    }

    pub(crate) struct MockKernelState {
        next_cap: u32,
        next_vcore_id: u32,
        mem_objs: BTreeMap<u32, MockMemObj>,
        child_mappings: Vec<ChildMapping>,
        pub spawned_vcores: Vec<SpawnedVCore>,
        pub futex_wakes: Vec<(u64, u32)>,
    }

    impl MockKernelState {
        fn new() -> Self {
            Self {
                next_cap: 100,
                next_vcore_id: 1,
                mem_objs: BTreeMap::new(),
                child_mappings: Vec::new(),
                spawned_vcores: Vec::new(),
                futex_wakes: Vec::new(),
            }
        }

        fn submit(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
            match sqe.opcode {
                opcode::OP_MEM_ALLOC => {
                    let pages = sqe.args[0] as usize;
                    if pages == 0 || pages > super::MAX_ALLOC_PAGES {
                        return Ok(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                    }
                    let bytes = pages * PAGE_SIZE;
                    let layout = Layout::from_size_align(bytes, PAGE_SIZE).unwrap();
                    let ptr = unsafe { alloc_zeroed(layout) };
                    if ptr.is_null() {
                        return Ok(Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0));
                    }
                    let cap = self.next_cap;
                    self.next_cap += 1;
                    self.mem_objs.insert(cap, MockMemObj { ptr, bytes });
                    Ok(Cqe::simple(sqe.user_data, cap as i64, 0))
                }
                opcode::OP_MEM_MAP => {
                    let mem_cap = sqe.cap_or_grant;
                    let target_dom = sqe.args[0] as u32;
                    let dst_va = sqe.args[1];
                    let rights = sqe.args[2] as u32;
                    let packed = sqe.args[3];
                    let Some(obj) = self.mem_objs.get(&mem_cap) else {
                        return Ok(Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0));
                    };
                    if target_dom == CapId::SELF_DOMAIN.raw() {
                        return Ok(Cqe {
                            user_data: sqe.user_data,
                            result: 0,
                            flags: 0,
                            aux32: 0,
                            aux64: obj.ptr as usize as u64,
                        });
                    }
                    let want_w = (rights & cap_rights::WRITE) != 0;
                    let want_x = (rights & cap_rights::EXEC) != 0;
                    if want_w && want_x {
                        return Ok(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                    }
                    // Enforce Ring-0 per-MemoryObject W^X dual-aliasing invariant.
                    for m in &self.child_mappings {
                        if m.mem_cap == mem_cap
                            && ((want_w && (m.rights & cap_rights::EXEC) != 0)
                                || (want_x && (m.rights & cap_rights::WRITE) != 0))
                        {
                            return Ok(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                        }
                    }
                    let page_cnt = (packed >> 32) as usize;
                    let map_len = if page_cnt == 0 {
                        obj.bytes as u64
                    } else {
                        (page_cnt * PAGE_SIZE) as u64
                    };
                    self.child_mappings.push(ChildMapping {
                        guest_va: dst_va,
                        len: map_len,
                        mem_cap,
                        rights,
                    });
                    Ok(Cqe {
                        user_data: sqe.user_data,
                        result: 0,
                        flags: 0,
                        aux32: 0,
                        aux64: dst_va,
                    })
                }
                opcode::OP_MEM_UNMAP => {
                    let target_dom = sqe.cap_or_grant;
                    if target_dom != CapId::SELF_DOMAIN.raw() {
                        let va = sqe.args[0];
                        let len = sqe.args[1];
                        let end = va.saturating_add(len);
                        let mut next = Vec::with_capacity(self.child_mappings.len());
                        for m in self.child_mappings.drain(..) {
                            let (left, right) = subtract_interval(m.guest_va, m.len, va, end);
                            if let Some((s, l)) = left {
                                next.push(ChildMapping {
                                    guest_va: s,
                                    len: l,
                                    ..m
                                });
                            }
                            if let Some((s, l)) = right {
                                next.push(ChildMapping {
                                    guest_va: s,
                                    len: l,
                                    ..m
                                });
                            }
                        }
                        self.child_mappings = next;
                    }
                    Ok(Cqe::simple(sqe.user_data, 0, 0))
                }
                opcode::OP_CAP_REVOKE => {
                    let cap = sqe.cap_or_grant;
                    self.mem_objs.remove(&cap);
                    Ok(Cqe::simple(sqe.user_data, 0, 0))
                }
                opcode::OP_VCORE_CREATE => {
                    let cap = CapId(self.next_cap);
                    self.next_cap += 1;
                    let vcore_id = self.next_vcore_id;
                    self.next_vcore_id += 1;
                    self.spawned_vcores.push(SpawnedVCore {
                        cap,
                        vcore_id,
                        entry_va: sqe.args[0],
                        sp: sqe.args[1],
                        arg0: sqe.args[2],
                        tls: sqe.args[3],
                        stopped: false,
                    });
                    Ok(Cqe {
                        user_data: sqe.user_data,
                        result: cap.raw() as i64,
                        flags: 0,
                        aux32: vcore_id,
                        aux64: 0,
                    })
                }
                opcode::OP_VCORE_STOP => {
                    let cap = CapId(sqe.cap_or_grant);
                    for vc in &mut self.spawned_vcores {
                        if vc.cap == cap {
                            vc.stopped = true;
                        }
                    }
                    Ok(Cqe::simple(sqe.user_data, 0, 0))
                }
                opcode::OP_FUTEX => {
                    let host_va = sqe.args[0];
                    let op = sqe.args[1];
                    let count = sqe.args[2] as u32;
                    if op == futex_op::WAKE {
                        self.futex_wakes.push((host_va, count));
                        Ok(Cqe::simple(sqe.user_data, 0, 0))
                    } else {
                        Ok(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0))
                    }
                }
                _ => Ok(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
            }
        }
    }

    std::thread_local! {
        static ACTIVE: RefCell<Option<MockKernelState>> = const { RefCell::new(None) };
    }

    pub(crate) fn try_submit(sqe: Sqe) -> Option<Result<Cqe, i64>> {
        ACTIVE.with(|cell| {
            let mut borrow = cell.borrow_mut();
            borrow.as_mut().map(|st| st.submit(sqe))
        })
    }

    pub(crate) fn spawned_vcores() -> Vec<SpawnedVCore> {
        ACTIVE.with(|cell| {
            cell.borrow()
                .as_ref()
                .map(|st| st.spawned_vcores.clone())
                .unwrap_or_default()
        })
    }

    pub(crate) fn futex_wakes() -> Vec<(u64, u32)> {
        ACTIVE.with(|cell| {
            cell.borrow()
                .as_ref()
                .map(|st| st.futex_wakes.clone())
                .unwrap_or_default()
        })
    }

    pub(crate) fn with_mock_guest_kernel<R>(f: impl FnOnce() -> R) -> R {
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                ACTIVE.with(|cell| {
                    *cell.borrow_mut() = None;
                });
            }
        }
        ACTIVE.with(|cell| {
            *cell.borrow_mut() = Some(MockKernelState::new());
        });
        let _guard = Guard;
        f()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prot_flags_enforce_strict_wx() {
        assert_eq!(prot_to_cairn_rights(0), Ok(None));
        assert_eq!(prot_to_cairn_rights(PROT_READ), Ok(Some(cap_rights::READ)));
        assert_eq!(
            prot_to_cairn_rights(PROT_READ | PROT_WRITE),
            Ok(Some(cap_rights::READ | cap_rights::WRITE))
        );
        assert_eq!(
            prot_to_cairn_rights(PROT_READ | PROT_EXEC),
            Ok(Some(cap_rights::READ | cap_rights::EXEC))
        );
        assert_eq!(
            prot_to_cairn_rights(PROT_EXEC),
            Ok(Some(cap_rights::READ | cap_rights::EXEC))
        );
        assert_eq!(prot_to_cairn_rights(PROT_WRITE | PROT_EXEC), Err(EINVAL));
        assert_eq!(
            prot_to_cairn_rights(PROT_READ | PROT_WRITE | PROT_EXEC),
            Err(EINVAL)
        );
    }

    #[test]
    fn interval_subtraction_handles_prefix_suffix_middle_and_disjoint() {
        // Disjoint
        assert_eq!(
            subtract_interval(0x1000, 0x3000, 0x5000, 0x6000),
            (Some((0x1000, 0x3000)), None)
        );
        // Full cover
        assert_eq!(
            subtract_interval(0x1000, 0x3000, 0x1000, 0x4000),
            (None, None)
        );
        // Prefix cut
        assert_eq!(
            subtract_interval(0x1000, 0x3000, 0x1000, 0x2000),
            (None, Some((0x2000, 0x2000)))
        );
        // Suffix cut
        assert_eq!(
            subtract_interval(0x1000, 0x3000, 0x3000, 0x5000),
            (Some((0x1000, 0x2000)), None)
        );
        // Middle hole punch (MAP_FIXED overlaying inside a reservation)
        assert_eq!(
            subtract_interval(0x1000, 0x4000, 0x2000, 0x3000),
            (Some((0x1000, 0x1000)), Some((0x3000, 0x2000)))
        );
    }

    #[test]
    fn interval_split_handles_relro_subrange() {
        // PT_GNU_RELRO: 4-page RW segment [0x5000_0000, 0x5000_4000) -> make pages 1..3 PROT_READ
        let (pre, ov, suf) = split_interval(0x5000_0000, 0x4000, 0x5000_1000, 0x5000_3000);
        assert_eq!(pre, Some((0x5000_0000, 0x1000)));
        assert_eq!(ov, Some((0x5000_1000, 0x2000)));
        assert_eq!(suf, Some((0x5000_3000, 0x1000)));

        // Disjoint
        let (pre, ov, suf) = split_interval(0x5000_0000, 0x4000, 0x6000_0000, 0x6000_1000);
        assert_eq!(pre, Some((0x5000_0000, 0x4000)));
        assert_eq!(ov, None);
        assert_eq!(suf, None);
    }

    #[test]
    fn guest_va_layout_is_strictly_non_overlapping() {
        assert!(MAIN_PIE_LOAD_BIAS + MAX_BRK_GROWTH <= GUEST_MMAP_BASE);
        assert!(GUEST_MMAP_BASE < GUEST_MMAP_LIMIT);
        assert!(GUEST_MMAP_LIMIT <= INTERP_LOAD_BIAS);
        assert!(INTERP_LOAD_BIAS + 0x0100_0000 < CLONE_TRAMPOLINE_VA);
        assert!(CLONE_TRAMPOLINE_VA + PAGE_SIZE as u64 == CLONE_DATA_VA);
        assert!(CLONE_DATA_VA + PAGE_SIZE as u64 <= GUEST_STACK_MIN);
        assert_eq!(GUEST_STACK_TOP - GUEST_STACK_MIN, 8 * 1024 * 1024);
    }

    #[test]
    fn clone_trampolines_are_non_empty_and_fit_in_page() {
        assert_eq!(AARCH64_CLONE_TRAMPOLINE.len(), 24);
        assert_eq!(RISCV64_CLONE_TRAMPOLINE.len(), 16);
        assert_eq!(X86_64_CLONE_TRAMPOLINE.len(), 47);
        assert!(MAX_CLONE_SLOTS >= 32);
    }

    #[test]
    fn map_fixed_noreplace_rejects_reserved_overlap() {
        let mut gm = GuestMem::new(CapId::INVALID, CapId::INVALID);
        gm.reserved.push(ReservedRange {
            start: 0x5000_0000,
            len: 0x4000,
        });
        let mut pending = VecDeque::new();
        assert_eq!(
            gm.choose_mmap_va(0x5000_1000, 0x1000, MapFixedMode::FixedNoReplace, &mut pending),
            Err(EEXIST)
        );
        // Non-overlapping fixed noreplace succeeds.
        assert_eq!(
            gm.choose_mmap_va(0x5000_4000, 0x1000, MapFixedMode::FixedNoReplace, &mut pending),
            Ok(0x5000_4000)
        );
        // Unaligned fixed address fails with EINVAL.
        assert_eq!(
            gm.choose_mmap_va(0x5000_4001, 0x1000, MapFixedMode::Fixed, &mut pending),
            Err(EINVAL)
        );
    }
}
