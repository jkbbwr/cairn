#![allow(dead_code)]
//! x86_64 4-level PML4 address-space manager (`VSpace`).
//!
//! Manages 47-bit canonical lower-half user virtual address spaces
//! (`0x0000_0000_0000_0000 .. 0x0000_8000_0000_0000`, PML4 entries `0..256`)
//! while cloning the kernel's upper-half PML4 entries (`256..512`) so the higher-half
//! kernel image and Limine HHDM remain mapped across `CR3` switches.

use core::arch::asm;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use cairn_abi::errno;

use super::cpu::{EFER_NXE, IA32_EFER, rdmsr, read_cr3, write_cr3, wrmsr};
use crate::arch::pt_walk::{self, KernelPtMem, PtConfig, PtMem, Unmap4kOutcome};
use crate::arch::{MAX_CPUS, MapFlags};
use crate::mm::frame::{self, PAGE_SIZE, PhysAddr};

/// Exclusive upper bound of canonical 4-level lower-half user virtual addresses (PML4 0..256).
pub const USER_VA_LIMIT: u64 = 1u64 << 47;

/// Hardware 2 MiB huge/large page size (`PDE` with `PS = 1`, 512 * 4 KiB pages).
pub const HUGE_PAGE_SIZE: usize = 2 * 1024 * 1024;
const HUGE_PAGE_MASK: u64 = (HUGE_PAGE_SIZE as u64) - 1;
const HUGE_PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFE0_0000;

/// `CR3` bit 63 (`NOFLUSH`) when `CR4.PCIDE = 1`: skip flushing cached TLB entries for the target PCID.
pub const CR3_NOFLUSH: u64 = 1u64 << 63;
/// Maximum non-zero 12-bit user PCID (`0` is reserved for the kernel PML4).
const MAX_PCID: u16 = 4095;

/// Per-CPU 4096-bit clean-PCID bitmap (`64 * 64 = 4096` bits = 512 B per CPU).
///
/// Bit `p` is `1` iff CPU `c` has loaded PCID `p` with a flush since the last invalidation
/// affecting PCID `p`, making `CR3 | p | CR3_NOFLUSH` safe on subsequent context switches.
static CPU_PCID_CLEAN: [[AtomicU64; 64]; MAX_CPUS] =
    [const { [const { AtomicU64::new(0) }; 64] }; MAX_CPUS];

/// Default PML4 slot (384 -> `0xffff_c000_0000_0000`, 512 GiB) reserved for dynamic kernel MMIO.
const MMIO_PML4_START: usize = 384;
const MMIO_PML4_END: usize = 510;
const PML4_ENTRY_SPAN: u64 = 1u64 << 39;

const PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const PAGE_OFFSET_MASK: u64 = (PAGE_SIZE as u64) - 1;

const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_PWT: u64 = 1 << 3;
const PTE_PCD: u64 = 1 << 4;
const PTE_PS: u64 = 1 << 7;
const PTE_NX: u64 = 1 << 63;

#[repr(C, align(4096))]
struct PageTable([u64; 512]);

/// Static PDPT pre-installed into `kernel_pml4[MMIO_PML4_SLOT]` during `vspace::init()`
/// so every user `VSpace::new()` automatically inherits all future dynamic MMIO mappings.
static mut MMIO_PDPT: PageTable = PageTable([0; 512]);

/// Kernel boot PML4 physical address captured during `early_init`.
static KERNEL_PML4_PHYS: AtomicU64 = AtomicU64::new(0);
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

/// Ensures `IA32_EFER.NXE` is enabled, records the boot kernel PML4 root, and pre-populates
/// a dedicated upper-half PML4 slot (`384` -> `0xffff_c000_0000_0000`) with `MMIO_PDPT` so
/// dynamic kernel MMIO mappings are automatically shared across all future user `VSpace`s.
pub fn init(hhdm_offset: u64, kernel_phys_base: u64, kernel_virt_base: u64) {
    ensure_nxe();
    let cr3_phys = read_cr3() & PHYS_ADDR_MASK;
    KERNEL_PML4_PHYS.store(cr3_phys, Ordering::Release);

    let pml4 = (hhdm_offset + cr3_phys) as *mut u64;
    let pdpt_virt = &raw const MMIO_PDPT as u64;
    let pdpt_phys = kernel_phys_base + (pdpt_virt - kernel_virt_base);

    for slot in MMIO_PML4_START..MMIO_PML4_END {
        let entry = unsafe { pml4.add(slot).read_volatile() };
        if (entry & PTE_PRESENT) == 0 {
            let desc = (pdpt_phys & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE;
            unsafe {
                pml4.add(slot).write_volatile(desc);
            }
            let base = 0xffff_0000_0000_0000u64 | ((slot as u64) << 39);
            MMIO_DYN_NEXT.store(base, Ordering::Release);
            MMIO_DYN_END.store(base.wrapping_add(PML4_ENTRY_SPAN), Ordering::Release);
            break;
        }
    }
}

/// Maps `[phys, phys + size)` into the dedicated shared kernel MMIO virtual window
/// (`PML4[384]`, uncacheable `P | W | PCD | PWT | NX`), preserving sub-page offset.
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

    for i in 0..pages {
        let va = va_base + (i as u64) * (PAGE_SIZE as u64);
        let pa = PhysAddr(phys_aligned + (i as u64) * (PAGE_SIZE as u64));
        map_kernel_mmio_page(va, pa)?;
    }

    MMIO_DYN_NEXT.store(va_end, Ordering::Release);
    Ok((va_base + offset as u64) as *mut u8)
}

/// Ensures `IA32_EFER.NXE` (bit 11) is set so setting bit 63 (`PTE_NX`) never causes `#PF(RSVD)`.
#[inline]
pub fn ensure_nxe() {
    unsafe {
        let efer = rdmsr(IA32_EFER);
        if (efer & EFER_NXE) == 0 {
            wrmsr(IA32_EFER, efer | EFER_NXE);
        }
    }
}

struct X86UserPtConfig;

impl PtConfig for X86UserPtConfig {
    #[inline]
    fn is_valid(entry: u64) -> bool {
        (entry & PTE_PRESENT) != 0
    }
    #[inline]
    fn is_branch(entry: u64, level: usize) -> bool {
        level > 0 && (entry & PTE_PRESENT) != 0 && (entry & PTE_PS) == 0
    }
    #[inline]
    fn is_leaf(entry: u64, level: usize) -> bool {
        match level {
            0 => (entry & PTE_PRESENT) != 0,
            1 => (entry & (PTE_PRESENT | PTE_PS)) == (PTE_PRESENT | PTE_PS),
            _ => false,
        }
    }
    #[inline]
    fn entry_addr(entry: u64, level: usize) -> u64 {
        if level == 1 && (entry & PTE_PS) != 0 {
            entry & HUGE_PHYS_ADDR_MASK
        } else {
            entry & PHYS_ADDR_MASK
        }
    }
    #[inline]
    fn make_branch(next_pa: u64) -> u64 {
        (next_pa & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER
    }
    #[inline]
    fn split_2m_leaf(pde: u64, sub_pa: u64) -> u64 {
        let leaf_flags =
            pde & (PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_PWT | PTE_PCD | PTE_NX);
        (sub_pa & PHYS_ADDR_MASK) | leaf_flags
    }
}

struct X86KernelPtConfig;

impl PtConfig for X86KernelPtConfig {
    #[inline]
    fn is_valid(entry: u64) -> bool {
        (entry & PTE_PRESENT) != 0
    }
    #[inline]
    fn is_branch(entry: u64, level: usize) -> bool {
        level > 0 && (entry & PTE_PRESENT) != 0 && (entry & PTE_PS) == 0
    }
    #[inline]
    fn is_leaf(entry: u64, level: usize) -> bool {
        level == 0 && (entry & PTE_PRESENT) != 0
    }
    #[inline]
    fn entry_addr(entry: u64, _level: usize) -> u64 {
        entry & PHYS_ADDR_MASK
    }
    #[inline]
    fn make_branch(next_pa: u64) -> u64 {
        (next_pa & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE
    }
}

/// Maps a single 4 KiB kernel-only uncacheable MMIO page (`P | W | PCD | PWT | NX`)
/// into the active kernel PML4 at higher-half virtual address `va`.
///
/// If Limine already mapped `va` via a 1 GiB or 2 MiB large page, leaves the existing
/// mapping in place. Must be called after `mm::frame::init` and before creating user `VSpace`s
/// so all subsequent user address spaces inherit the upper-half MMIO mapping.
pub fn map_kernel_mmio_page(va: u64, pa: PhysAddr) -> Result<(), i64> {
    ensure_nxe();
    let va_aligned = va & !PAGE_OFFSET_MASK;
    let pa_aligned = pa.align_down();
    let mut mem = KernelPtMem;
    let pt_pa = match pt_walk::walk_to_level_alloc::<X86KernelPtConfig, _>(
        &mut mem,
        kernel_pml4_phys().0,
        4,
        0,
        va_aligned,
    ) {
        Ok(pa) => pa,
        // Already mapped by a 1 GiB or 2 MiB large page.
        Err(errno::ERR_BUSY) => return Ok(()),
        Err(e) => return Err(e),
    };

    let pte = (pa_aligned.0 & PHYS_ADDR_MASK)
        | PTE_PRESENT
        | PTE_WRITABLE
        | PTE_PCD
        | PTE_PWT
        | PTE_NX;
    mem.write_entry(pt_pa, pt_walk::va_level_index(va_aligned, 0), pte);
    invlpg(va_aligned);
    Ok(())
}

/// Returns the physical address of the kernel PML4 root suitable for loading into `CR3`.
#[inline]
pub fn kernel_cr3() -> u64 {
    kernel_pml4_phys().0 & PHYS_ADDR_MASK
}

#[inline]
fn kernel_pml4_phys() -> PhysAddr {
    let saved = KERNEL_PML4_PHYS.load(Ordering::Acquire);
    if saved != 0 {
        PhysAddr(saved)
    } else {
        PhysAddr(read_cr3() & PHYS_ADDR_MASK)
    }
}

#[inline]
fn invlpg(va: u64) {
    unsafe {
        asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
    }
}

/// Maps a logical user ASID to a non-zero 12-bit hardware PCID (`1..=4095`; `0` is kernel-only).
#[inline]
pub const fn pcid_for_asid(asid: u16) -> u16 {
    if asid == 0 {
        1
    } else if asid <= MAX_PCID {
        asid
    } else {
        ((asid - 1) % MAX_PCID) + 1
    }
}

/// Marks `pcid` dirty on every CPU so the next `VSpace::activate` for `pcid` flushes its TLB.
#[inline]
pub fn invalidate_pcid_all_cpus(pcid: u16) {
    let p = (pcid & 0x0FFF) as usize;
    let word = p >> 6;
    let mask = !(1u64 << (p & 63));
    for cpu_bits in &CPU_PCID_CLEAN {
        cpu_bits[word].fetch_and(mask, Ordering::AcqRel);
    }
}

/// Marks all 4096 PCIDs dirty on every CPU.
#[inline]
pub fn invalidate_all_pcids_all_cpus() {
    for cpu_bits in &CPU_PCID_CLEAN {
        for word in cpu_bits {
            word.store(0, Ordering::Release);
        }
    }
}

/// Marks all 4096 PCIDs dirty on the calling CPU.
#[inline]
pub fn clear_local_cpu_pcids() {
    let cpu_idx = (super::cpu::current_cpu().cpu_id as usize).min(MAX_CPUS - 1);
    for word in &CPU_PCID_CLEAN[cpu_idx] {
        word.store(0, Ordering::Release);
    }
}

/// Executes `invpcid` type 1 (Single-Context Invalidation) for `pcid` when `INVPCID` is supported.
#[inline]
pub unsafe fn invpcid_single_context(pcid: u16) {
    #[repr(C, align(16))]
    struct InvpcidDesc {
        pcid: u64,
        addr: u64,
    }
    let desc = InvpcidDesc {
        pcid: (pcid & 0x0FFF) as u64,
        addr: 0,
    };
    let kind: u64 = 1;
    unsafe {
        asm!(
            "invpcid {kind}, [{desc}]",
            kind = in(reg) kind,
            desc = in(reg) &desc,
            options(readonly, nostack, preserves_flags)
        );
    }
}

/// Executes `invpcid` type 2 (All-Context Invalidation) when `INVPCID` is supported.
#[inline]
pub unsafe fn invpcid_all_context() {
    #[repr(C, align(16))]
    struct InvpcidDesc {
        pcid: u64,
        addr: u64,
    }
    let desc = InvpcidDesc { pcid: 0, addr: 0 };
    let kind: u64 = 2;
    unsafe {
        asm!(
            "invpcid {kind}, [{desc}]",
            kind = in(reg) kind,
            desc = in(reg) &desc,
            options(readonly, nostack, preserves_flags)
        );
    }
}

/// Returns the maximum non-zero hardware ASID/PCID supported on this CPU.
#[inline]
pub fn max_hw_asid() -> u16 {
    if super::user::is_pcid_enabled() {
        MAX_PCID
    } else {
        u16::MAX
    }
}

/// Allocates the next non-zero logical ASID (bounded to 12-bit PCIDs `1..=4095` when
/// `CR4.PCIDE` is active), flushing TLBs on generation rollover.
#[allow(dead_code)]
pub fn alloc_asid(next_asid: &mut u16) -> u16 {
    let max_asid = max_hw_asid();
    if *next_asid == 0 || *next_asid > max_asid {
        super::smp::tlb_shootdown_all();
        *next_asid = 1;
    }
    let asid = *next_asid;
    *next_asid = if asid >= max_asid { 0 } else { asid + 1 };
    asid
}

/// 4-level x86_64 address space (`CR3` PML4 root + logical ASID tag).
pub struct VSpace {
    pub root_phys: PhysAddr,
    pub asid: u16,
}

impl VSpace {
    /// Allocates a fresh PML4 frame and copies the kernel upper half (entries `256..512`)
    /// from the active kernel PML4 so higher-half kernel code and HHDM stay mapped.
    pub fn new(asid: u16) -> Option<Self> {
        ensure_nxe();
        let root_phys = frame::alloc_frame()?;
        let src_pa = kernel_pml4_phys().0;
        let mut mem = KernelPtMem;
        for idx in 256..512 {
            let entry = mem.read_entry(src_pa, idx);
            mem.write_entry(root_phys.0, idx, entry);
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

    #[inline]
    fn encode_leaf_flags(flags: MapFlags) -> u64 {
        let mut bits = PTE_PRESENT;
        if flags.contains(MapFlags::WRITE) {
            bits |= PTE_WRITABLE;
        }
        if flags.contains(MapFlags::USER) {
            bits |= PTE_USER;
        }
        if !flags.contains(MapFlags::EXEC) {
            bits |= PTE_NX;
        }
        if flags.contains(MapFlags::DEVICE) {
            bits |= PTE_PCD | PTE_PWT;
        }
        bits
    }

    #[inline]
    fn decode_leaf_flags(entry: u64) -> MapFlags {
        let mut flags = MapFlags::READ;
        if (entry & PTE_WRITABLE) != 0 {
            flags |= MapFlags::WRITE;
        }
        if (entry & PTE_USER) != 0 {
            flags |= MapFlags::USER;
        }
        if (entry & PTE_NX) == 0 {
            flags |= MapFlags::EXEC;
        }
        if (entry & (PTE_PCD | PTE_PWT)) == (PTE_PCD | PTE_PWT) {
            flags |= MapFlags::DEVICE;
        }
        flags
    }

    #[inline]
    fn invalidate_self_pcid(&self) {
        if super::user::is_pcid_enabled() {
            let pcid = pcid_for_asid(self.asid);
            invalidate_pcid_all_cpus(pcid);
            if super::user::is_invpcid_enabled() {
                unsafe { invpcid_single_context(pcid) };
            }
        }
    }

    /// False on x86_64 because cross-CPU TLB shootdowns require APIC IPIs via `shootdown_domain_tlb`.
    pub const UNMAP_RANGE_BROADCASTS_TLB: bool = false;

    /// Returns `true` iff the 2 MiB PD slot covering 2 MiB-aligned `va` is completely unmapped.
    pub fn is_2m_slot_empty(&self, va: u64) -> bool {
        if (va & HUGE_PAGE_MASK) != 0 || va >= USER_VA_LIMIT {
            return false;
        }
        let mem = KernelPtMem;
        let mut table_pa = self.root_phys.0;
        for level in (2..4).rev() {
            let entry = mem.read_entry(table_pa, pt_walk::va_level_index(va, level));
            if !X86UserPtConfig::is_branch(entry, level) {
                return (entry & PTE_PRESENT) == 0;
            }
            table_pa = X86UserPtConfig::entry_addr(entry, level);
        }
        let pd_entry = mem.read_entry(table_pa, pt_walk::va_level_index(va, 1));
        (pd_entry & PTE_PRESENT) == 0
    }

    /// Maps up to `count` contiguous 4 KiB pages starting at `(base_va, base_pa)` within a
    /// single PT page table, stopping before any already-present PTE.
    pub fn map_4k_batch_unmapped(
        &mut self,
        base_va: u64,
        base_pa: PhysAddr,
        count: usize,
        flags: MapFlags,
    ) -> Result<usize, i64> {
        if count == 0
            || (base_va & PAGE_OFFSET_MASK) != 0
            || !base_pa.is_aligned()
            || base_va.checked_add((count * PAGE_SIZE) as u64).is_none_or(|e| e > USER_VA_LIMIT)
        {
            return Err(errno::ERR_INVAL);
        }
        let start_idx = pt_walk::va_level_index(base_va, 0);
        let max_in_pt = (512 - start_idx).min(count);
        let va_2m_base = base_va & !HUGE_PAGE_MASK;
        let mut mem = KernelPtMem;
        let pt_pa = pt_walk::walk_to_l0_alloc::<X86UserPtConfig, _>(
            &mut mem,
            self.root_phys.0,
            4,
            base_va,
            false,
            || {
                invlpg(va_2m_base);
                self.invalidate_self_pcid();
            },
        )?;
        let leaf_flags = Self::encode_leaf_flags(flags);
        let mut mapped = 0usize;
        while mapped < max_in_pt {
            let idx = start_idx + mapped;
            if (mem.read_entry(pt_pa, idx) & PTE_PRESENT) != 0 {
                break;
            }
            let pa = base_pa.0 + (mapped * PAGE_SIZE) as u64;
            mem.write_entry(pt_pa, idx, (pa & PHYS_ADDR_MASK) | leaf_flags);
            mapped += 1;
        }
        Ok(mapped)
    }

    /// Maps a single 4 KiB physical frame `pa` at lower-half virtual address `va` with `flags`.
    ///
    /// Allocates intermediate PDPT/PD/PT tables on demand (cleanly splitting a 2 MiB PDE
    /// if `va` falls within a huge page), enforces `PTE_PRESENT`, `PTE_WRITABLE`, `PTE_USER`,
    /// `PTE_NX`, and `PTE_PCD | PTE_PWT` for `DEVICE`, and invalidates TLB/PCID on overwrite.
    pub fn map_page(&mut self, va: u64, pa: PhysAddr, flags: MapFlags) -> Result<(), i64> {
        if va >= USER_VA_LIMIT || (va & PAGE_OFFSET_MASK) != 0 || !pa.is_aligned() {
            return Err(errno::ERR_INVAL);
        }

        let va_2m_base = va & !HUGE_PAGE_MASK;
        let mut mem = KernelPtMem;
        let pt_pa = pt_walk::walk_to_l0_alloc::<X86UserPtConfig, _>(
            &mut mem,
            self.root_phys.0,
            4,
            va,
            false,
            || {
                invlpg(va_2m_base);
                self.invalidate_self_pcid();
            },
        )?;

        let pte = (pa.0 & PHYS_ADDR_MASK) | Self::encode_leaf_flags(flags);
        let pt_idx = pt_walk::va_level_index(va, 0);
        let old = mem.read_entry(pt_pa, pt_idx);
        mem.write_entry(pt_pa, pt_idx, pte);
        if (old & PTE_PRESENT) != 0 {
            invlpg(va);
            self.invalidate_self_pcid();
        }

        Ok(())
    }

    /// Maps a 2 MiB physically contiguous, 2 MiB-aligned block `pa` at 2 MiB-aligned `va`
    /// using an x86_64 PDE leaf (`PTE_PS = 1`).
    ///
    /// If an empty L0 page table was detached from the PDE slot, returns `Ok(Some(old_l0_pa))`
    /// so the caller can retire it via QSBR after cross-CPU TLB shootdown completes.
    pub fn map_2m_page(&mut self, va: u64, pa: PhysAddr, flags: MapFlags) -> Result<Option<PhysAddr>, i64> {
        if (va & HUGE_PAGE_MASK) != 0
            || (pa.0 & HUGE_PAGE_MASK) != 0
            || va.checked_add(HUGE_PAGE_SIZE as u64).is_none_or(|end| end > USER_VA_LIMIT)
        {
            return Err(errno::ERR_INVAL);
        }

        let mut mem = KernelPtMem;
        let pd_pa =
            pt_walk::walk_to_level_alloc::<X86UserPtConfig, _>(&mut mem, self.root_phys.0, 4, 1, va)?;
        let pd_idx = pt_walk::va_level_index(va, 1);
        let old = mem.read_entry(pd_pa, pd_idx);
        let reclaimed_l0 = pt_walk::try_reclaim_empty_l0::<X86UserPtConfig, _>(
            &mut mem,
            pd_pa,
            pd_idx,
            old,
            || {
                invlpg(va);
                self.invalidate_self_pcid();
            },
        )?;

        let pde = (pa.0 & HUGE_PHYS_ADDR_MASK) | PTE_PS | Self::encode_leaf_flags(flags);
        mem.write_entry(pd_pa, pd_idx, pde);
        if reclaimed_l0.is_none() && (old & PTE_PRESENT) != 0 {
            invlpg(va);
            self.invalidate_self_pcid();
        }
        Ok(reclaimed_l0.map(PhysAddr))
    }

    /// Unmaps a 2 MiB PDE leaf (`PTE_PS = 1`) at 2 MiB-aligned `va`, invalidates TLB/PCID,
    /// and returns the previously mapped 2 MiB physical base address.
    pub fn unmap_2m_page(&mut self, va: u64) -> Option<PhysAddr> {
        if va >= USER_VA_LIMIT || (va & HUGE_PAGE_MASK) != 0 {
            return None;
        }
        let pa = pt_walk::unmap_2m_walk::<X86UserPtConfig, _>(
            &mut KernelPtMem,
            self.root_phys.0,
            4,
            va,
        )?;
        invlpg(va);
        self.invalidate_self_pcid();
        Some(PhysAddr(pa))
    }

    /// Unmaps the 4 KiB page at `va`, propagating `Err(ERR_NOMEM)` if splitting an enclosing
    /// 2 MiB PDE fails under physical memory exhaustion.
    pub fn try_unmap_page(&mut self, va: u64) -> Result<Option<PhysAddr>, i64> {
        if va >= USER_VA_LIMIT || (va & PAGE_OFFSET_MASK) != 0 {
            return Ok(None);
        }
        let va_2m_base = va & !HUGE_PAGE_MASK;
        match pt_walk::unmap_4k_walk_fallible::<X86UserPtConfig, _>(
            &mut KernelPtMem,
            self.root_phys.0,
            4,
            va,
            false,
            || {
                invlpg(va_2m_base);
                self.invalidate_self_pcid();
            },
        )? {
            None => Ok(None),
            Some(Unmap4kOutcome::Split2m(pa)) => Ok(Some(PhysAddr(pa))),
            Some(Unmap4kOutcome::Cleared4k(pa)) => {
                invlpg(va);
                self.invalidate_self_pcid();
                Ok(Some(PhysAddr(pa)))
            }
        }
    }

    /// Unmaps the 4 KiB page at `va`, invalidates TLB/PCID, and returns the previously mapped
    /// `PhysAddr`. Cleanly splits a 2 MiB PDE leaf if `va` targets a 4 KiB sub-page within it.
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
        let mut mem = KernelPtMem;
        if ((va & HUGE_PAGE_MASK) != 0 || pages < 512) && va < USER_VA_LIMIT {
            let va_2m_base = va & !HUGE_PAGE_MASK;
            let _ = pt_walk::ensure_split_2m::<X86UserPtConfig, _>(
                &mut mem,
                self.root_phys.0,
                4,
                va,
                false,
                || {
                    invlpg(va_2m_base);
                    self.invalidate_self_pcid();
                },
            )?;
        }
        let end_va = va.wrapping_add((pages * PAGE_SIZE) as u64);
        let last_va = va.wrapping_add(((pages - 1) * PAGE_SIZE) as u64);
        if (end_va & HUGE_PAGE_MASK) != 0
            && (last_va & !HUGE_PAGE_MASK) != (va & !HUGE_PAGE_MASK)
            && last_va < USER_VA_LIMIT
        {
            let last_2m_base = last_va & !HUGE_PAGE_MASK;
            let _ = pt_walk::ensure_split_2m::<X86UserPtConfig, _>(
                &mut mem,
                self.root_phys.0,
                4,
                last_va,
                false,
                || {
                    invlpg(last_2m_base);
                    self.invalidate_self_pcid();
                },
            )?;
        }
        let mut any_cleared = false;
        let mut i = 0usize;
        while i < pages {
            let cur_va = va.wrapping_add((i * PAGE_SIZE) as u64);
            if cur_va >= USER_VA_LIMIT {
                break;
            }
            if (pages - i) >= 512 && (cur_va & HUGE_PAGE_MASK) == 0 {
                if pt_walk::unmap_2m_walk::<X86UserPtConfig, _>(
                    &mut mem,
                    self.root_phys.0,
                    4,
                    cur_va,
                )
                .is_some()
                {
                    invlpg(cur_va);
                    any_cleared = true;
                    i += 512;
                    continue;
                }
            }
            let va_2m_base = cur_va & !HUGE_PAGE_MASK;
            if let Some(Unmap4kOutcome::Cleared4k(_)) =
                pt_walk::unmap_4k_walk_fallible::<X86UserPtConfig, _>(
                    &mut mem,
                    self.root_phys.0,
                    4,
                    cur_va,
                    false,
                    || {
                        invlpg(va_2m_base);
                        self.invalidate_self_pcid();
                    },
                )?
            {
                invlpg(cur_va);
                any_cleared = true;
            }
            i += 1;
        }
        if any_cleared {
            self.invalidate_self_pcid();
        }
        Ok(())
    }

    /// Unmaps `pages` contiguous 4 KiB virtual pages starting at `va`, fast-pathing aligned
    /// 2 MiB PDE huge pages via [`Self::unmap_2m_page`] without splitting. For non-failable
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

    /// Translates a lower-half virtual address through this page table (supporting both
    /// 4 KiB PT entries and 2 MiB `PTE_PS` PDE huge pages) without mutating it.
    pub fn translate(&self, va: u64) -> Option<PhysAddr> {
        self.translate_with_flags(va).map(|(pa, _)| pa)
    }

    /// Translates `va` and returns both its physical address and decoded leaf [`MapFlags`].
    pub fn translate_with_flags(&self, va: u64) -> Option<(PhysAddr, MapFlags)> {
        if va >= USER_VA_LIMIT {
            return None;
        }
        let (pa, entry, _) =
            pt_walk::translate_entry::<X86UserPtConfig, _>(&KernelPtMem, self.root_phys.0, 4, va)?;
        Some((PhysAddr(pa), Self::decode_leaf_flags(entry)))
    }

    /// Activates this `VSpace` on the current CPU by loading its PML4 root (and non-zero
    /// 12-bit PCID with `CR3_NOFLUSH` when clean and `CR4.PCIDE` is enabled) into `CR3`.
    ///
    /// Masks local interrupts across the `CPU_PCID_CLEAN` check and `write_cr3` so a
    /// concurrent `TLB_SHOOTDOWN_VECTOR` IPI cannot invalidate `pcid` between `fetch_or`
    /// and `CR3` load and leave stale TLB entries alive.
    pub fn activate(&self) {
        if super::user::is_pcid_enabled() {
            let pcid = pcid_for_asid(self.asid);
            let word = (pcid as usize) >> 6;
            let bit = 1u64 << (pcid & 63);
            let saved_irq = super::cpu::save_and_disable_interrupts();
            let cpu_idx = (super::cpu::current_cpu().cpu_id as usize).min(MAX_CPUS - 1);
            let was_clean =
                (CPU_PCID_CLEAN[cpu_idx][word].fetch_or(bit, Ordering::AcqRel) & bit) != 0;
            let cr3 = (self.root_phys.0 & PHYS_ADDR_MASK)
                | (pcid as u64)
                | if was_clean { CR3_NOFLUSH } else { 0 };
            unsafe {
                write_cr3(cr3);
            }
            super::cpu::restore_interrupts(saved_irq);
        } else {
            unsafe {
                write_cr3(self.root_phys.0 & PHYS_ADDR_MASK);
            }
        }
    }

    /// Switches `CR3` back to the kernel's permanent boot PML4 (PCID `0`, setting `CR3_NOFLUSH`
    /// when `CR4.PCIDE` is enabled and PCID `0` is clean) so this CPU never holds a reference to
    /// a user PML4 while idle or running Ring-0 scheduler code.
    pub fn activate_kernel() {
        let kroot = kernel_pml4_phys();
        if !kroot.is_null() && (read_cr3() & PHYS_ADDR_MASK) != kroot.0 {
            if super::user::is_pcid_enabled() {
                let saved_irq = super::cpu::save_and_disable_interrupts();
                if (read_cr3() & PHYS_ADDR_MASK) != kroot.0 {
                    let cpu_idx = (super::cpu::current_cpu().cpu_id as usize).min(MAX_CPUS - 1);
                    let was_clean =
                        (CPU_PCID_CLEAN[cpu_idx][0].fetch_or(1u64, Ordering::AcqRel) & 1u64) != 0;
                    let cr3 = (kroot.0 & PHYS_ADDR_MASK) | if was_clean { CR3_NOFLUSH } else { 0 };
                    unsafe {
                        write_cr3(cr3);
                    }
                }
                super::cpu::restore_interrupts(saved_irq);
            } else {
                unsafe {
                    write_cr3(kroot.0 & PHYS_ADDR_MASK);
                }
            }
        }
    }

    /// Flushes TLB entries for `asid` on the current CPU (PCID-aware when `CR4.PCIDE` is enabled).
    pub fn flush_asid(asid: u16) {
        if super::user::is_pcid_enabled() {
            let pcid = pcid_for_asid(asid);
            invalidate_pcid_all_cpus(pcid);
            if super::user::is_invpcid_enabled() {
                unsafe { invpcid_single_context(pcid) };
                return;
            }
            let cr3 = read_cr3();
            if (cr3 & 0xFFF) == (pcid as u64) {
                unsafe {
                    write_cr3(cr3 & !CR3_NOFLUSH);
                }
            }
        } else {
            let cr3 = read_cr3();
            unsafe {
                write_cr3(cr3);
            }
        }
    }

    /// Frees all lower-half user page-table frames (PT, PD, PDPT, and PML4 itself)
    /// without touching the shared kernel upper half (PML4 entries `256..512`) or leaf data frames.
    pub fn free_page_tables(&mut self) {
        if self.root_phys.is_null() {
            return;
        }

        // Invalidate this domain's PCID across all CPUs before releasing its page tables.
        self.invalidate_self_pcid();

        // If this VSpace is currently loaded in CR3, switch back to the kernel PML4 first.
        if (read_cr3() & PHYS_ADDR_MASK) == self.root_phys.0 {
            Self::activate_kernel();
        }

        pt_walk::free_tables_range::<X86UserPtConfig, _>(
            &mut KernelPtMem,
            self.root_phys.0,
            4,
            0,
            256,
        );
        self.root_phys = PhysAddr::ZERO;
    }
}
