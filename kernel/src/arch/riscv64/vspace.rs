//! RISC-V 64-bit dynamic Sv39 / Sv48 (`satp`) user address-space manager (`VSpace`).
//!
//! Dynamically inspects the active `satp.MODE` field (`satp >> 60`) established by Limine:
//! - **Sv39** (`mode == 8`, 3 page-table levels, lower canonical user VA `< 1 << 38`)
//! - **Sv48** (`mode == 9`, 4 page-table levels, lower canonical user VA `< 1 << 47`)
//!
//! On [`VSpace::new`], upper-half root page-table entries (`256..512`) are copied from the
//! active kernel `satp` root so the higher-half kernel image and HHDM remain mapped across
//! `satp` switches. [`VSpace::free_page_tables`] releases only lower-half (`0..256`) user tables.

#![allow(dead_code)]

use core::arch::asm;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use cairn_abi::errno;

use crate::arch::MapFlags;
use crate::arch::pt_walk::{self, KernelPtMem, PtConfig, PtMem, Unmap4kOutcome};
use crate::mm::frame::{self, PAGE_SIZE, PhysAddr};

/// Hardware 2 MiB megapage size (Sv39/Sv48 L1 leaf PTE, 512 * 4 KiB pages).
pub const HUGE_PAGE_SIZE: usize = 2 * 1024 * 1024;
const HUGE_PAGE_MASK: u64 = (HUGE_PAGE_SIZE as u64) - 1;

const PAGE_OFFSET_MASK: u64 = (PAGE_SIZE as u64) - 1;
const SATP_PPN_MASK: u64 = 0x0000_0FFF_FFFF_FFFF;
const PTE_PPN_MASK: u64 = 0x0000_0FFF_FFFF_FFFF;

const SATP_MODE_SV39: u64 = 8;
const SATP_MODE_SV48: u64 = 9;
const SATP_MODE_SV57: u64 = 10;

// Architectural RISC-V PTE flag bits (Sv39 / Sv48 / Sv57).
const PTE_V: u64 = 1 << 0;
const PTE_R: u64 = 1 << 1;
const PTE_W: u64 = 1 << 2;
const PTE_X: u64 = 1 << 3;
const PTE_U: u64 = 1 << 4;
const PTE_A: u64 = 1 << 6;
const PTE_D: u64 = 1 << 7;
const PTE_RWX: u64 = PTE_R | PTE_W | PTE_X;

#[repr(C, align(4096))]
struct PageTable([u64; 512]);

/// Static sub-table installed into a free upper-half kernel root slot during `vspace::init()`
/// so all future user `VSpace`s automatically inherit every dynamic kernel MMIO mapping.
static mut MMIO_SUB_TABLE: PageTable = PageTable([0; 512]);

/// Boot-captured `satp` mode (`8 = Sv39`, `9 = Sv48`, `10 = Sv57`) and kernel root page table PA.
static BOOT_SATP_MODE: AtomicU64 = AtomicU64::new(0);
static KERNEL_ROOT_PA: AtomicU64 = AtomicU64::new(0);
static MMIO_DYN_NEXT: AtomicU64 = AtomicU64::new(0);
static MMIO_DYN_END: AtomicU64 = AtomicU64::new(0);
static MMIO_LOCK: AtomicBool = AtomicBool::new(false);

#[inline]
fn lock_mmio() {
    while MMIO_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        while MMIO_LOCK.load(Ordering::Relaxed) {
            spin_loop();
        }
    }
}

#[inline]
fn unlock_mmio() {
    MMIO_LOCK.store(false, Ordering::Release);
}

/// Active RISC-V virtual memory paging mode detected from `satp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagingMode {
    Sv39,
    Sv48,
    Sv57,
}

impl PagingMode {
    #[inline]
    const fn from_satp_mode(mode: u64) -> Self {
        match mode {
            SATP_MODE_SV39 => Self::Sv39,
            SATP_MODE_SV48 => Self::Sv48,
            SATP_MODE_SV57 => Self::Sv57,
            _ => panic!("unsupported RISC-V satp paging mode"),
        }
    }

    #[inline]
    pub const fn satp_mode_bits(self) -> u64 {
        match self {
            Self::Sv39 => SATP_MODE_SV39,
            Self::Sv48 => SATP_MODE_SV48,
            Self::Sv57 => SATP_MODE_SV57,
        }
    }

    #[inline]
    pub const fn levels(self) -> usize {
        match self {
            Self::Sv39 => 3,
            Self::Sv48 => 4,
            Self::Sv57 => 5,
        }
    }

    /// Exclusive upper bound of valid lower-half canonical user virtual addresses.
    #[inline]
    pub const fn user_va_limit(self) -> u64 {
        match self {
            Self::Sv39 => 1u64 << 38,
            Self::Sv48 => 1u64 << 47,
            Self::Sv57 => 1u64 << 56,
        }
    }
}

#[inline]
fn read_satp() -> u64 {
    let satp: u64;
    unsafe {
        asm!("csrr {0}, satp", out(reg) satp, options(nomem, nostack));
    }
    satp
}

/// Captures the active paging mode (`Sv39`/`Sv48`/`Sv57`), records the kernel root page table,
/// and pre-installs `MMIO_SUB_TABLE` into a free upper-half root entry (`256..510`) so all
/// future user `VSpace`s automatically inherit every dynamic kernel MMIO mapping.
pub fn init(hhdm_offset: u64, kernel_phys_base: u64, kernel_virt_base: u64) {
    let satp = read_satp();
    let mode = satp >> 60;
    let root_pa = (satp & SATP_PPN_MASK) << 12;
    let paging_mode = PagingMode::from_satp_mode(mode);
    BOOT_SATP_MODE.store(mode, Ordering::Release);
    KERNEL_ROOT_PA.store(root_pa, Ordering::Release);

    let root = (hhdm_offset + root_pa) as *mut u64;
    let sub_virt = &raw const MMIO_SUB_TABLE as u64;
    let sub_phys = kernel_phys_base + (sub_virt - kernel_virt_base);

    let top_level = paging_mode.levels() - 1;
    let shift = 12 + top_level * 9;
    let sign_mask = !((1u64 << (shift + 9)) - 1);
    let slot_span = 1u64 << shift;

    // Scan downward from 509 to 256 to avoid kernel text (510/511) and Limine HHDM (256..).
    for slot in (256..=509usize).rev() {
        let entry = unsafe { root.add(slot).read_volatile() };
        if (entry & PTE_V) == 0 {
            let branch = pa_to_pte_ppn(PhysAddr(sub_phys)) | PTE_V;
            unsafe {
                root.add(slot).write_volatile(branch);
                asm!("sfence.vma", options(nomem, nostack));
            }
            let base = sign_mask | ((slot as u64) << shift);
            MMIO_DYN_NEXT.store(base, Ordering::Release);
            MMIO_DYN_END.store(base.wrapping_add(slot_span), Ordering::Release);
            break;
        }
    }
}

/// Maps `[phys, phys + size)` into the dedicated shared upper-half kernel MMIO window
/// (`PTE_V | PTE_R | PTE_W | PTE_A | PTE_D`, non-executable, supervisor-only), preserving
/// the sub-page offset of `phys`.
pub fn map_kernel_mmio_region(phys: u64, size: usize) -> Result<*mut u8, i64> {
    if size == 0 {
        return Err(errno::ERR_INVAL);
    }

    let offset = (phys & PAGE_OFFSET_MASK) as usize;
    let phys_aligned = phys & !PAGE_OFFSET_MASK;
    let total_len = offset.checked_add(size).ok_or(errno::ERR_INVAL)?;
    let pages = total_len
        .checked_add(PAGE_SIZE - 1)
        .ok_or(errno::ERR_INVAL)?
        / PAGE_SIZE;
    let map_bytes = (pages as u64)
        .checked_mul(PAGE_SIZE as u64)
        .ok_or(errno::ERR_INVAL)?;
    phys_aligned.checked_add(map_bytes).ok_or(errno::ERR_INVAL)?;

    lock_mmio();
    let result = map_dynamic_mmio_locked(phys_aligned, pages, offset);
    unlock_mmio();
    result
}

fn map_dynamic_mmio_locked(
    phys_aligned: u64,
    pages: usize,
    offset: usize,
) -> Result<*mut u8, i64> {
    let va_base = MMIO_DYN_NEXT.load(Ordering::Acquire);
    let va_limit = MMIO_DYN_END.load(Ordering::Acquire);
    if va_base == 0 || va_limit == 0 {
        return Err(errno::ERR_NOMEM);
    }
    let map_bytes = (pages as u64) * (PAGE_SIZE as u64);
    let va_end = va_base.checked_add(map_bytes).ok_or(errno::ERR_NOMEM)?;
    if va_end > va_limit {
        return Err(errno::ERR_NOMEM);
    }

    let levels = active_mode().levels();
    let root_pa = kernel_root_phys();
    let pte_flags = PTE_V | PTE_R | PTE_W | PTE_A | PTE_D;
    let mut mem = KernelPtMem;

    for i in 0..pages {
        let va = va_base + (i as u64) * (PAGE_SIZE as u64);
        let pa = PhysAddr(phys_aligned + (i as u64) * (PAGE_SIZE as u64));
        let l0_pa =
            pt_walk::walk_to_level_alloc::<RiscvPtConfig, _>(&mut mem, root_pa.0, levels, 0, va)?;
        let pte = pa_to_pte_ppn(pa) | pte_flags;
        mem.write_entry(l0_pa, pt_walk::va_level_index(va, 0), pte);
    }

    MMIO_DYN_NEXT.store(va_end, Ordering::Release);
    unsafe {
        asm!("sfence.vma", options(nomem, nostack));
    }

    Ok((va_base + offset as u64) as *mut u8)
}

/// Returns the active paging mode (preferring boot-captured `satp.MODE`, or reading live `satp`).
#[inline]
pub fn active_mode() -> PagingMode {
    let mode = BOOT_SATP_MODE.load(Ordering::Acquire);
    if mode != 0 {
        PagingMode::from_satp_mode(mode)
    } else {
        PagingMode::from_satp_mode(read_satp() >> 60)
    }
}

#[inline]
fn kernel_root_phys() -> PhysAddr {
    let pa = KERNEL_ROOT_PA.load(Ordering::Acquire);
    if pa != 0 {
        PhysAddr(pa)
    } else {
        PhysAddr((read_satp() & SATP_PPN_MASK) << 12)
    }
}

#[inline]
fn pte_to_pa(pte: u64) -> PhysAddr {
    PhysAddr(((pte >> 10) & PTE_PPN_MASK) << 12)
}

#[inline]
fn pa_to_pte_ppn(pa: PhysAddr) -> u64 {
    ((pa.0 >> 12) & PTE_PPN_MASK) << 10
}

struct RiscvPtConfig;

impl PtConfig for RiscvPtConfig {
    #[inline]
    fn is_valid(entry: u64) -> bool {
        (entry & PTE_V) != 0
    }
    #[inline]
    fn is_branch(entry: u64, level: usize) -> bool {
        level > 0 && (entry & PTE_V) != 0 && (entry & PTE_RWX) == 0
    }
    #[inline]
    fn is_leaf(entry: u64, _level: usize) -> bool {
        (entry & PTE_V) != 0 && (entry & PTE_RWX) != 0
    }
    #[inline]
    fn entry_addr(entry: u64, _level: usize) -> u64 {
        pte_to_pa(entry).0
    }
    #[inline]
    fn make_branch(next_pa: u64) -> u64 {
        pa_to_pte_ppn(PhysAddr(next_pa)) | PTE_V
    }
    #[inline]
    fn split_2m_leaf(leaf_pte: u64, sub_pa: u64) -> u64 {
        pa_to_pte_ppn(PhysAddr(sub_pa)) | (leaf_pte & 0x3FF)
    }
}

/// Cached maximum hardware ASID width (`(1 << ASIDLEN) - 1`) probed once from `satp`.
/// `u32::MAX` means not yet probed.
static MAX_HW_ASID: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(u32::MAX);

/// Probes `satp.ASIDLEN` per RISC-V Privileged Spec §4.1.11 by writing all-1s to the
/// `satp.ASID` field while keeping the current root PPN/mode intact, reading back the
/// writable bits, and immediately restoring the original `satp`.
pub fn max_hw_asid() -> u16 {
    let cached = MAX_HW_ASID.load(Ordering::Acquire);
    if cached != u32::MAX {
        return cached as u16;
    }
    let saved_irq = crate::arch::irq_save_disable();
    let orig_satp = read_satp();
    let probe_satp = orig_satp | (0xFFFFu64 << 44);
    let max_asid = unsafe {
        asm!("csrw satp, {0}", in(reg) probe_satp, options(nostack));
        let readback = read_satp();
        asm!("csrw satp, {0}", in(reg) orig_satp, options(nostack));
        asm!("sfence.vma zero, zero", options(nostack));
        ((readback >> 44) & 0xFFFF) as u16
    };
    crate::arch::irq_restore(saved_irq);
    MAX_HW_ASID.store(max_asid as u32, Ordering::Release);
    max_asid
}

/// Allocates the next non-zero ASID within hardware `satp.ASIDLEN`, flushing all TLBs on rollover.
#[allow(dead_code)]
pub fn alloc_asid(next_asid: &mut u16) -> u16 {
    let max_asid = max_hw_asid();
    if max_asid == 0 {
        return 0;
    }
    if *next_asid == 0 || *next_asid > max_asid {
        super::smp::tlb_shootdown_all();
        *next_asid = 1;
    }
    let asid = *next_asid;
    *next_asid = if asid >= max_asid { 0 } else { asid + 1 };
    asid
}

/// RISC-V 64-bit user address space (`satp` root + ASID, dynamic Sv39 / Sv48).
pub struct VSpace {
    pub root_phys: PhysAddr,
    pub asid: u16,
}

impl VSpace {
    /// Allocates a zeroed 4 KiB root page table and copies upper-half kernel entries (`256..512`)
    /// from the active kernel root so the higher-half kernel and HHDM stay mapped across `satp` switches.
    pub fn new(asid: u16) -> Option<Self> {
        let root_phys = frame::alloc_frame()?;
        let src_pa = kernel_root_phys().0;
        let mut mem = KernelPtMem;
        for i in 256..512 {
            let entry = mem.read_entry(src_pa, i);
            mem.write_entry(root_phys.0, i, entry);
        }

        Some(Self { root_phys, asid })
    }

    #[inline]
    pub const fn root_phys(&self) -> PhysAddr {
        self.root_phys
    }

    #[inline]
    pub const fn asid(&self) -> u16 {
        self.asid
    }

    fn encode_leaf_flags(flags: MapFlags) -> Result<u64, i64> {
        let mut pte_flags = PTE_V | PTE_A | PTE_D;
        if flags.contains(MapFlags::USER) {
            pte_flags |= PTE_U;
            if flags.contains(MapFlags::READ) {
                pte_flags |= PTE_R;
            }
            if flags.contains(MapFlags::WRITE) {
                // RISC-V reserves W=1, R=0; writable pages must also be readable.
                pte_flags |= PTE_R | PTE_W;
            }
            if flags.contains(MapFlags::EXEC) && !flags.contains(MapFlags::DEVICE) {
                pte_flags |= PTE_X;
            }
            // Device MMIO pages must never be executable and keep reserved PBMT bits [62:61] = 0
            // so hardware without Svpbmt enabled in `menvcfg` never faults on reserved PTE bits.
            if flags.contains(MapFlags::DEVICE) {
                pte_flags &= !PTE_X;
                if (pte_flags & PTE_RWX) == 0 {
                    pte_flags |= PTE_R;
                }
            }
            if (pte_flags & PTE_RWX) == 0 {
                return Err(errno::ERR_INVAL);
            }
        } else {
            // Kernel-only page: never set U, and never set X.
            pte_flags |= PTE_R;
            if flags.contains(MapFlags::WRITE) {
                pte_flags |= PTE_W;
            }
        }
        Ok(pte_flags)
    }

    #[inline]
    fn decode_leaf_flags(entry: u64) -> MapFlags {
        let mut flags = MapFlags::NONE;
        if (entry & PTE_R) != 0 {
            flags |= MapFlags::READ;
        }
        if (entry & PTE_W) != 0 {
            flags |= MapFlags::WRITE;
        }
        if (entry & PTE_X) != 0 {
            flags |= MapFlags::EXEC;
        }
        if (entry & PTE_U) != 0 {
            flags |= MapFlags::USER;
        }
        flags
    }

    #[inline]
    fn sfence_asid(asid: u16) {
        unsafe {
            asm!(
                "sfence.vma zero, {asid}",
                asid = in(reg) asid as u64,
                options(nomem, nostack),
            );
        }
    }

    /// False on RISC-V because cross-hart TLB shootdowns require SBI RFNC via `shootdown_domain_tlb`.
    pub const UNMAP_RANGE_BROADCASTS_TLB: bool = false;

    /// Returns `true` iff the 2 MiB L1 slot covering 2 MiB-aligned `va` is completely unmapped.
    pub fn is_2m_slot_empty(&self, va: u64) -> bool {
        let mode = active_mode();
        if (va & HUGE_PAGE_MASK) != 0 || va >= mode.user_va_limit() {
            return false;
        }
        let mem = KernelPtMem;
        let mut table_pa = self.root_phys.0;
        for level in (2..mode.levels()).rev() {
            let entry = mem.read_entry(table_pa, pt_walk::va_level_index(va, level));
            if !RiscvPtConfig::is_branch(entry, level) {
                return (entry & PTE_V) == 0;
            }
            table_pa = RiscvPtConfig::entry_addr(entry, level);
        }
        let l1_entry = mem.read_entry(table_pa, pt_walk::va_level_index(va, 1));
        (l1_entry & PTE_V) == 0
    }

    /// Maps up to `count` contiguous 4 KiB pages starting at `(base_va, base_pa)` within a
    /// single L0 page table, stopping before any already-valid PTE.
    pub fn map_4k_batch_unmapped(
        &mut self,
        base_va: u64,
        base_pa: PhysAddr,
        count: usize,
        flags: MapFlags,
    ) -> Result<usize, i64> {
        let mode = active_mode();
        if count == 0
            || (base_va & PAGE_OFFSET_MASK) != 0
            || !base_pa.is_aligned()
            || base_va
                .checked_add((count * PAGE_SIZE) as u64)
                .is_none_or(|e| e > mode.user_va_limit())
        {
            return Err(errno::ERR_INVAL);
        }
        let pte_flags = Self::encode_leaf_flags(flags)?;
        let start_idx = pt_walk::va_level_index(base_va, 0);
        let max_in_l0 = (512 - start_idx).min(count);
        let asid = self.asid;
        let mut mem = KernelPtMem;
        let l0_pa = pt_walk::walk_to_l0_alloc::<RiscvPtConfig, _>(
            &mut mem,
            self.root_phys.0,
            mode.levels(),
            base_va,
            false,
            || Self::sfence_asid(asid),
        )?;
        let mut mapped = 0usize;
        while mapped < max_in_l0 {
            let idx = start_idx + mapped;
            if (mem.read_entry(l0_pa, idx) & PTE_V) != 0 {
                break;
            }
            let pa = PhysAddr(base_pa.0 + (mapped * PAGE_SIZE) as u64);
            mem.write_entry(l0_pa, idx, pa_to_pte_ppn(pa) | pte_flags);
            mapped += 1;
        }
        if mapped > 0 {
            if mapped <= 4 {
                for m in 0..mapped {
                    let va = base_va + (m * PAGE_SIZE) as u64;
                    unsafe {
                        asm!(
                            "sfence.vma {va}, {asid}",
                            va = in(reg) va,
                            asid = in(reg) asid as u64,
                            options(nomem, nostack),
                        );
                    }
                }
            } else {
                Self::sfence_asid(asid);
            }
            if flags.contains(MapFlags::EXEC) {
                unsafe {
                    asm!("fence.i", options(nomem, nostack));
                }
            }
        }
        Ok(mapped)
    }

    /// Maps a single 4 KiB physical frame `pa` at virtual address `va` with `flags`.
    ///
    /// Walks 3 levels (Sv39) or 4 levels (Sv48), allocating intermediate tables on demand
    /// (cleanly splitting a 2 MiB L1 megapage if `va` falls within it), writes a leaf PTE,
    /// and issues `sfence.vma` (plus `fence.i` for executable pages).
    pub fn map_page(&mut self, va: u64, pa: PhysAddr, flags: MapFlags) -> Result<(), i64> {
        let mode = active_mode();
        if va >= mode.user_va_limit() || (va & PAGE_OFFSET_MASK) != 0 || !pa.is_aligned() {
            return Err(errno::ERR_INVAL);
        }

        let pte_flags = Self::encode_leaf_flags(flags)?;
        let asid = self.asid;
        let mut mem = KernelPtMem;
        let l0_pa = pt_walk::walk_to_l0_alloc::<RiscvPtConfig, _>(
            &mut mem,
            self.root_phys.0,
            mode.levels(),
            va,
            false,
            || Self::sfence_asid(asid),
        )?;

        let pte = pa_to_pte_ppn(pa) | pte_flags;
        mem.write_entry(l0_pa, pt_walk::va_level_index(va, 0), pte);
        unsafe {
            asm!(
                "sfence.vma {va}, {asid}",
                va = in(reg) va,
                asid = in(reg) asid as u64,
                options(nomem, nostack),
            );
            if flags.contains(MapFlags::EXEC) {
                asm!("fence.i", options(nomem, nostack));
            }
        }

        Ok(())
    }

    /// Maps a 2 MiB physically contiguous, 2 MiB-aligned block `pa` at 2 MiB-aligned `va`
    /// using an Sv39/Sv48 L1 megapage leaf PTE.
    ///
    /// If an empty L0 page table was detached from the L1 slot, returns `Ok(Some(old_l0_pa))`
    /// so the caller can retire it via QSBR after cross-CPU TLB shootdown completes.
    pub fn map_2m_page(&mut self, va: u64, pa: PhysAddr, flags: MapFlags) -> Result<Option<PhysAddr>, i64> {
        let mode = active_mode();
        if (va & HUGE_PAGE_MASK) != 0
            || (pa.0 & HUGE_PAGE_MASK) != 0
            || va
                .checked_add(HUGE_PAGE_SIZE as u64)
                .is_none_or(|end| end > mode.user_va_limit())
        {
            return Err(errno::ERR_INVAL);
        }

        let pte_flags = Self::encode_leaf_flags(flags)?;
        let asid = self.asid;
        let mut mem = KernelPtMem;
        let l1_pa = pt_walk::walk_to_level_alloc::<RiscvPtConfig, _>(
            &mut mem,
            self.root_phys.0,
            mode.levels(),
            1,
            va,
        )?;
        let l1_idx = pt_walk::va_level_index(va, 1);
        let old = mem.read_entry(l1_pa, l1_idx);
        let reclaimed_l0 = pt_walk::try_reclaim_empty_l0::<RiscvPtConfig, _>(
            &mut mem,
            l1_pa,
            l1_idx,
            old,
            || Self::sfence_asid(asid),
        )?;

        let pte = pa_to_pte_ppn(pa) | pte_flags;
        mem.write_entry(l1_pa, l1_idx, pte);
        Self::sfence_asid(asid);
        if flags.contains(MapFlags::EXEC) {
            unsafe {
                asm!("fence.i", options(nomem, nostack));
            }
        }
        Ok(reclaimed_l0.map(PhysAddr))
    }

    /// Unmaps a 2 MiB Sv39/Sv48 L1 megapage leaf PTE at 2 MiB-aligned `va`, flushes TLB,
    /// and returns its base physical address.
    pub fn unmap_2m_page(&mut self, va: u64) -> Option<PhysAddr> {
        let mode = active_mode();
        if va >= mode.user_va_limit() || (va & HUGE_PAGE_MASK) != 0 {
            return None;
        }
        let pa = pt_walk::unmap_2m_walk::<RiscvPtConfig, _>(
            &mut KernelPtMem,
            self.root_phys.0,
            mode.levels(),
            va,
        )?;
        Self::sfence_asid(self.asid);
        Some(PhysAddr(pa))
    }

    /// Unmaps the 4 KiB page at `va`, propagating `Err(ERR_NOMEM)` if splitting an enclosing
    /// 2 MiB L1 megapage fails under physical memory exhaustion.
    pub fn try_unmap_page(&mut self, va: u64) -> Result<Option<PhysAddr>, i64> {
        let mode = active_mode();
        if va >= mode.user_va_limit() || (va & PAGE_OFFSET_MASK) != 0 {
            return Ok(None);
        }
        let asid = self.asid;
        match pt_walk::unmap_4k_walk_fallible::<RiscvPtConfig, _>(
            &mut KernelPtMem,
            self.root_phys.0,
            mode.levels(),
            va,
            false,
            || Self::sfence_asid(asid),
        )? {
            None => Ok(None),
            Some(Unmap4kOutcome::Split2m(pa)) => Ok(Some(PhysAddr(pa))),
            Some(Unmap4kOutcome::Cleared4k(pa)) => {
                unsafe {
                    asm!(
                        "sfence.vma {va}, {asid}",
                        va = in(reg) va,
                        asid = in(reg) asid as u64,
                        options(nomem, nostack),
                    );
                }
                Ok(Some(PhysAddr(pa)))
            }
        }
    }

    /// Unmaps the 4 KiB page at `va`, issues `sfence.vma`, and returns the previous PA.
    /// Cleanly splits a 2 MiB L1 megapage if `va` targets a 4 KiB sub-page within it.
    pub fn unmap_page(&mut self, va: u64) -> Option<PhysAddr> {
        self.try_unmap_page(va).ok().flatten()
    }

    /// Atomically unmaps `pages` contiguous 4 KiB virtual pages starting at `va`.
    ///
    /// Pre-splits any partial start/end 2 MiB boundaries BEFORE clearing any PTEs so an
    /// out-of-memory failure (`Err(ERR_NOMEM)`) leaves all mappings intact.
    pub fn try_unmap_range(&mut self, va: u64, pages: usize) -> Result<(), i64> {
        if pages == 0 {
            return Ok(());
        }
        let mode = active_mode();
        let asid = self.asid;
        let mut mem = KernelPtMem;
        if ((va & HUGE_PAGE_MASK) != 0 || pages < 512) && va < mode.user_va_limit() {
            let _ = pt_walk::ensure_split_2m::<RiscvPtConfig, _>(
                &mut mem,
                self.root_phys.0,
                mode.levels(),
                va,
                false,
                || Self::sfence_asid(asid),
            )?;
        }
        let end_va = va.wrapping_add((pages * PAGE_SIZE) as u64);
        let last_va = va.wrapping_add(((pages - 1) * PAGE_SIZE) as u64);
        if (end_va & HUGE_PAGE_MASK) != 0
            && (last_va & !HUGE_PAGE_MASK) != (va & !HUGE_PAGE_MASK)
            && last_va < mode.user_va_limit()
        {
            let _ = pt_walk::ensure_split_2m::<RiscvPtConfig, _>(
                &mut mem,
                self.root_phys.0,
                mode.levels(),
                last_va,
                false,
                || Self::sfence_asid(asid),
            )?;
        }
        pt_walk::unmap_range_2m_fast(self, va, pages, Self::unmap_2m_page, Self::unmap_page);
        Ok(())
    }

    /// Unmaps `pages` contiguous 4 KiB virtual pages starting at `va`, fast-pathing aligned
    /// 2 MiB L1 megapages via [`Self::unmap_2m_page`] without splitting. For non-failable
    /// revocation paths, falls back to unmapping the enclosing 2 MiB leaf on OOM split failure.
    pub fn unmap_range(&mut self, va: u64, pages: usize) {
        let mut i = 0usize;
        while i < pages {
            let cur_va = va.wrapping_add((i * PAGE_SIZE) as u64);
            if (pages - i) >= 512
                && (cur_va & HUGE_PAGE_MASK) == 0
                && self.unmap_2m_page(cur_va).is_some()
            {
                i += 512;
                continue;
            }
            if self.try_unmap_page(cur_va).is_err() {
                let _ = self.unmap_2m_page(cur_va & !HUGE_PAGE_MASK);
            }
            i += 1;
        }
    }

    /// Translates a lower-half virtual address through this page table without mutating it.
    pub fn translate(&self, va: u64) -> Option<PhysAddr> {
        self.translate_with_flags(va).map(|(pa, _)| pa)
    }

    /// Translates `va` and returns both its physical address and decoded leaf [`MapFlags`].
    pub fn translate_with_flags(&self, va: u64) -> Option<(PhysAddr, MapFlags)> {
        let mode = active_mode();
        if va >= mode.user_va_limit() {
            return None;
        }
        let (pa, entry, _) = pt_walk::translate_entry::<RiscvPtConfig, _>(
            &KernelPtMem,
            self.root_phys.0,
            mode.levels(),
            va,
        )?;
        Some((PhysAddr(pa), Self::decode_leaf_flags(entry)))
    }

    /// Activates this `VSpace` on the current hart by loading `satp`.
    /// When hardware ASIDs are supported and `self.asid != 0`, skips the full `sfence.vma`
    /// because ASID rollover and unmaps already issue targeted `sfence.vma` / SBI RFNC flushes.
    pub fn activate(&self) {
        let mode = active_mode().satp_mode_bits();
        let satp = (mode << 60)
            | ((self.asid as u64) << 44)
            | ((self.root_phys.0 >> 12) & SATP_PPN_MASK);
        if max_hw_asid() > 0 && self.asid != 0 {
            unsafe {
                asm!("csrw satp, {0}", in(reg) satp, options(nomem, nostack));
            }
        } else {
            unsafe {
                asm!(
                    "csrw satp, {0}",
                    "sfence.vma",
                    in(reg) satp,
                    options(nomem, nostack),
                );
            }
        }
    }

    /// Switches `satp` back to the kernel's permanent boot root page table so this hart never
    /// holds a reference to a user page-table root while idle or running S-mode scheduler code.
    pub fn activate_kernel() {
        let kroot = kernel_root_phys();
        if kroot.is_null() {
            return;
        }
        let cur_pa = (read_satp() & SATP_PPN_MASK) << 12;
        if cur_pa != kroot.0 {
            let mode = active_mode().satp_mode_bits();
            let satp = (mode << 60) | ((kroot.0 >> 12) & SATP_PPN_MASK);
            if max_hw_asid() > 0 {
                unsafe {
                    asm!("csrw satp, {0}", in(reg) satp, options(nomem, nostack));
                }
            } else {
                unsafe {
                    asm!(
                        "csrw satp, {0}",
                        "sfence.vma",
                        in(reg) satp,
                        options(nomem, nostack),
                    );
                }
            }
        }
    }

    /// Invalidates all TLB entries tagged with `asid`.
    pub fn flush_asid(asid: u16) {
        unsafe {
            if asid == 0 {
                asm!("sfence.vma", options(nomem, nostack));
            } else {
                asm!(
                    "sfence.vma zero, {0}",
                    in(reg) asid as u64,
                    options(nomem, nostack),
                );
            }
        }
    }

    /// Releases all lower-half (`0..256`) user intermediate page-table frames and the root frame
    /// without touching the shared kernel upper-half (`256..512`) tables or mapped data frames.
    pub fn free_page_tables(&mut self) {
        if self.root_phys.is_null() {
            return;
        }
        if ((read_satp() & SATP_PPN_MASK) << 12) == self.root_phys.0 {
            Self::activate_kernel();
        }

        pt_walk::free_tables_range::<RiscvPtConfig, _>(
            &mut KernelPtMem,
            self.root_phys.0,
            active_mode().levels(),
            0,
            256,
        );
        self.root_phys = PhysAddr::ZERO;
    }
}
