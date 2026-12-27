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
    let idxs = va_indices(va_aligned);
    let mut table_pa = kernel_pml4_phys();

    for &idx in &idxs[..3] {
        let table = table_slice_mut(table_pa);
        let entry = unsafe { (&raw const table[idx]).read_volatile() };
        if (entry & PTE_PRESENT) == 0 {
            let next_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
            let desc = (next_pa.0 & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE;
            unsafe {
                (&raw mut table[idx]).write_volatile(desc);
            }
            table_pa = next_pa;
        } else if (entry & PTE_PS) != 0 {
            // Already mapped by a 1 GiB or 2 MiB page.
            return Ok(());
        } else {
            table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
        }
    }

    let pte = (pa_aligned.0 & PHYS_ADDR_MASK)
        | PTE_PRESENT
        | PTE_WRITABLE
        | PTE_PCD
        | PTE_PWT
        | PTE_NX;
    let pt = table_slice_mut(table_pa);
    unsafe {
        (&raw mut pt[idxs[3]]).write_volatile(pte);
    }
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
fn table_slice_mut(pa: PhysAddr) -> &'static mut [u64; 512] {
    unsafe { &mut *(frame::phys_to_virt(pa) as *mut [u64; 512]) }
}

#[inline]
fn table_slice(pa: PhysAddr) -> &'static [u64; 512] {
    unsafe { &*(frame::phys_to_virt(pa) as *const [u64; 512]) }
}

#[inline]
fn va_indices(va: u64) -> [usize; 4] {
    [
        ((va >> 39) & 0x1FF) as usize, // PML4
        ((va >> 30) & 0x1FF) as usize, // PDPT
        ((va >> 21) & 0x1FF) as usize, // PD
        ((va >> 12) & 0x1FF) as usize, // PT
    ]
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

/// Allocates the next non-zero logical ASID (bounded to 12-bit PCIDs `1..=4095` when
/// `CR4.PCIDE` is active), flushing TLBs on generation rollover.
pub fn alloc_asid(next_asid: &mut u16) -> u16 {
    let max_asid = if super::user::is_pcid_enabled() {
        MAX_PCID
    } else {
        u16::MAX
    };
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
        let src_pml4 = table_slice(kernel_pml4_phys());
        let dst_pml4 = table_slice_mut(root_phys);

        for idx in 256..512 {
            let entry = unsafe { (&raw const src_pml4[idx]).read_volatile() };
            unsafe {
                (&raw mut dst_pml4[idx]).write_volatile(entry);
            }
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
    fn invalidate_self_pcid(&self) {
        if super::user::is_pcid_enabled() {
            let pcid = pcid_for_asid(self.asid);
            invalidate_pcid_all_cpus(pcid);
            if super::user::is_invpcid_enabled() {
                unsafe { invpcid_single_context(pcid) };
            }
        }
    }

    /// Splits a 2 MiB PDE (`PTE_PS = 1`) at `(pd_pa, pd_idx)` into a 512-entry 4 KiB PT
    /// preserving all permissions/caching bits, optionally leaving `skip_pt_idx` unmapped.
    fn split_2m_page(
        &mut self,
        pd_pa: PhysAddr,
        pd_idx: usize,
        pde: u64,
        va_2m_base: u64,
        skip_pt_idx: Option<usize>,
    ) -> Result<PhysAddr, i64> {
        let pt_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let base_pa = pde & HUGE_PHYS_ADDR_MASK;
        // Preserve Present, Writable, User, PWT, PCD, and NX; clear PS (bit 7).
        let leaf_flags = pde & (PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_PWT | PTE_PCD | PTE_NX);
        let pt = table_slice_mut(pt_pa);
        for i in 0..512usize {
            if skip_pt_idx == Some(i) {
                continue;
            }
            let pte = (base_pa + (i * PAGE_SIZE) as u64) | leaf_flags;
            unsafe {
                (&raw mut pt[i]).write_volatile(pte);
            }
        }

        let pd = table_slice_mut(pd_pa);
        let desc = (pt_pa.0 & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        unsafe {
            (&raw mut pd[pd_idx]).write_volatile(desc);
        }
        invlpg(va_2m_base);
        self.invalidate_self_pcid();
        Ok(pt_pa)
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

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        // Walk PML4 -> PDPT -> PD, allocating missing intermediate tables (or splitting a 2 MiB PDE).
        for (level, &idx) in idxs[..3].iter().enumerate() {
            let table = table_slice_mut(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & PTE_PRESENT) == 0 {
                let next_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
                let desc = (next_pa.0 & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
                unsafe {
                    (&raw mut table[idx]).write_volatile(desc);
                }
                table_pa = next_pa;
            } else if (entry & PTE_PS) != 0 {
                if level == 2 {
                    table_pa =
                        self.split_2m_page(table_pa, idx, entry, va & !HUGE_PAGE_MASK, None)?;
                } else {
                    return Err(errno::ERR_BUSY);
                }
            } else {
                table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
            }
        }

        let pte = (pa.0 & PHYS_ADDR_MASK) | Self::encode_leaf_flags(flags);

        let pt = table_slice_mut(table_pa);
        let slot = &raw mut pt[idxs[3]];
        let old = unsafe { slot.read_volatile() };
        unsafe {
            slot.write_volatile(pte);
        }
        if (old & PTE_PRESENT) != 0 {
            invlpg(va);
            self.invalidate_self_pcid();
        }

        Ok(())
    }

    /// Maps a 2 MiB physically contiguous, 2 MiB-aligned block `pa` at 2 MiB-aligned `va`
    /// using an x86_64 PDE leaf (`PTE_PS = 1`).
    pub fn map_2m_page(&mut self, va: u64, pa: PhysAddr, flags: MapFlags) -> Result<(), i64> {
        if (va & HUGE_PAGE_MASK) != 0
            || (pa.0 & HUGE_PAGE_MASK) != 0
            || va.checked_add(HUGE_PAGE_SIZE as u64).is_none_or(|end| end > USER_VA_LIMIT)
        {
            return Err(errno::ERR_INVAL);
        }

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        // Walk PML4 -> PDPT to reach the PD table.
        for &idx in &idxs[..2] {
            let table = table_slice_mut(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & PTE_PRESENT) == 0 {
                let next_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
                let desc = (next_pa.0 & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
                unsafe {
                    (&raw mut table[idx]).write_volatile(desc);
                }
                table_pa = next_pa;
            } else if (entry & PTE_PS) != 0 {
                return Err(errno::ERR_BUSY);
            } else {
                table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
            }
        }

        let pd = table_slice_mut(table_pa);
        let slot = &raw mut pd[idxs[2]];
        let old = unsafe { slot.read_volatile() };
        if (old & PTE_PRESENT) != 0 && (old & PTE_PS) == 0 {
            let old_pt_pa = PhysAddr(old & PHYS_ADDR_MASK);
            let old_pt = table_slice(old_pt_pa);
            if old_pt.iter().any(|&e| (e & PTE_PRESENT) != 0) {
                return Err(errno::ERR_BUSY);
            }
            unsafe {
                slot.write_volatile(0);
            }
            invlpg(va);
            self.invalidate_self_pcid();
            frame::free_frame(old_pt_pa);
        }

        let pde = (pa.0 & HUGE_PHYS_ADDR_MASK) | PTE_PS | Self::encode_leaf_flags(flags);
        unsafe {
            slot.write_volatile(pde);
        }
        if (old & PTE_PRESENT) != 0 {
            invlpg(va);
            self.invalidate_self_pcid();
        }
        Ok(())
    }

    /// Unmaps a 2 MiB PDE leaf (`PTE_PS = 1`) at 2 MiB-aligned `va`, invalidates TLB/PCID,
    /// and returns the previously mapped 2 MiB physical base address.
    pub fn unmap_2m_page(&mut self, va: u64) -> Option<PhysAddr> {
        if va >= USER_VA_LIMIT || (va & HUGE_PAGE_MASK) != 0 {
            return None;
        }

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        for &idx in &idxs[..2] {
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & PTE_PRESENT) == 0 || (entry & PTE_PS) != 0 {
                return None;
            }
            table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
        }

        let pd = table_slice_mut(table_pa);
        let slot = &raw mut pd[idxs[2]];
        let entry = unsafe { slot.read_volatile() };
        if (entry & (PTE_PRESENT | PTE_PS)) != (PTE_PRESENT | PTE_PS) {
            return None;
        }

        let pa = PhysAddr(entry & HUGE_PHYS_ADDR_MASK);
        unsafe {
            slot.write_volatile(0);
        }
        invlpg(va);
        self.invalidate_self_pcid();
        Some(pa)
    }

    /// Unmaps the 4 KiB page at `va`, invalidates TLB/PCID, and returns the previously mapped
    /// `PhysAddr`. Cleanly splits a 2 MiB PDE leaf if `va` targets a 4 KiB sub-page within it.
    pub fn unmap_page(&mut self, va: u64) -> Option<PhysAddr> {
        if va >= USER_VA_LIMIT || (va & PAGE_OFFSET_MASK) != 0 {
            return None;
        }

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        for (level, &idx) in idxs[..3].iter().enumerate() {
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & PTE_PRESENT) == 0 {
                return None;
            }
            if (entry & PTE_PS) != 0 {
                if level == 2 {
                    let target_pa =
                        PhysAddr((entry & HUGE_PHYS_ADDR_MASK) + (idxs[3] * PAGE_SIZE) as u64);
                    self.split_2m_page(
                        table_pa,
                        idx,
                        entry,
                        va & !HUGE_PAGE_MASK,
                        Some(idxs[3]),
                    )
                    .ok()?;
                    return Some(target_pa);
                }
                return None;
            }
            table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
        }

        let pt = table_slice_mut(table_pa);
        let slot = &raw mut pt[idxs[3]];
        let entry = unsafe { slot.read_volatile() };
        if (entry & PTE_PRESENT) == 0 {
            return None;
        }

        let pa = PhysAddr(entry & PHYS_ADDR_MASK);
        unsafe {
            slot.write_volatile(0);
        }
        invlpg(va);
        self.invalidate_self_pcid();
        Some(pa)
    }

    /// Unmaps `pages` contiguous 4 KiB virtual pages starting at `va`, fast-pathing aligned
    /// 2 MiB PDE huge pages via [`Self::unmap_2m_page`] without splitting.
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
            let _ = self.unmap_page(cur_va);
            i += 1;
        }
    }

    /// Translates a lower-half virtual address through this page table (supporting both
    /// 4 KiB PT entries and 2 MiB `PTE_PS` PDE huge pages) without mutating it.
    pub fn translate(&self, va: u64) -> Option<PhysAddr> {
        if va >= USER_VA_LIMIT {
            return None;
        }

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        for (level, &idx) in idxs[..3].iter().enumerate() {
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & PTE_PRESENT) == 0 {
                return None;
            }
            if (entry & PTE_PS) != 0 {
                if level == 2 {
                    return Some(PhysAddr(
                        (entry & HUGE_PHYS_ADDR_MASK) | (va & HUGE_PAGE_MASK),
                    ));
                }
                return None;
            }
            table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
        }

        let pt = table_slice(table_pa);
        let entry = unsafe { (&raw const pt[idxs[3]]).read_volatile() };
        if (entry & PTE_PRESENT) == 0 {
            return None;
        }

        Some(PhysAddr((entry & PHYS_ADDR_MASK) | (va & PAGE_OFFSET_MASK)))
    }

    /// Activates this `VSpace` on the current CPU by loading its PML4 root (and non-zero
    /// 12-bit PCID with `CR3_NOFLUSH` when clean and `CR4.PCIDE` is enabled) into `CR3`.
    pub fn activate(&self) {
        if super::user::is_pcid_enabled() {
            let pcid = pcid_for_asid(self.asid);
            let cpu_idx = (super::cpu::current_cpu().cpu_id as usize).min(MAX_CPUS - 1);
            let word = (pcid as usize) >> 6;
            let bit = 1u64 << (pcid & 63);
            let was_clean =
                (CPU_PCID_CLEAN[cpu_idx][word].fetch_or(bit, Ordering::AcqRel) & bit) != 0;
            let cr3 = (self.root_phys.0 & PHYS_ADDR_MASK)
                | (pcid as u64)
                | if was_clean { CR3_NOFLUSH } else { 0 };
            unsafe {
                write_cr3(cr3);
            }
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
                let cpu_idx = (super::cpu::current_cpu().cpu_id as usize).min(MAX_CPUS - 1);
                let was_clean =
                    (CPU_PCID_CLEAN[cpu_idx][0].fetch_or(1u64, Ordering::AcqRel) & 1u64) != 0;
                let cr3 = (kroot.0 & PHYS_ADDR_MASK) | if was_clean { CR3_NOFLUSH } else { 0 };
                unsafe {
                    write_cr3(cr3);
                }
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

        let pml4 = table_slice(self.root_phys);
        for &pml4e in &pml4[0..256] {
            if (pml4e & PTE_PRESENT) == 0 || (pml4e & PTE_PS) != 0 {
                continue;
            }
            let pdpt_pa = PhysAddr(pml4e & PHYS_ADDR_MASK);
            let pdpt = table_slice(pdpt_pa);
            for &pdpte in pdpt.iter() {
                if (pdpte & PTE_PRESENT) == 0 || (pdpte & PTE_PS) != 0 {
                    continue;
                }
                let pd_pa = PhysAddr(pdpte & PHYS_ADDR_MASK);
                let pd = table_slice(pd_pa);
                for &pde in pd.iter() {
                    if (pde & PTE_PRESENT) == 0 || (pde & PTE_PS) != 0 {
                        continue;
                    }
                    let pt_pa = PhysAddr(pde & PHYS_ADDR_MASK);
                    frame::free_frame(pt_pa);
                }
                frame::free_frame(pd_pa);
            }
            frame::free_frame(pdpt_pa);
        }

        frame::free_frame(self.root_phys);
        self.root_phys = PhysAddr::ZERO;
    }
}
