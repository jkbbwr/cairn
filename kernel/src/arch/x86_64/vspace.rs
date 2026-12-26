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
use crate::arch::MapFlags;
use crate::mm::frame::{self, PAGE_SIZE, PhysAddr};

/// Exclusive upper bound of canonical 4-level lower-half user virtual addresses (PML4 0..256).
pub const USER_VA_LIMIT: u64 = 1u64 << 47;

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

/// Allocates the next non-zero logical ASID, flushing TLBs on generation rollover.
pub fn alloc_asid(next_asid: &mut u16) -> u16 {
    if *next_asid == 0 {
        super::smp::tlb_shootdown_all();
        *next_asid = 1;
    }
    let asid = *next_asid;
    *next_asid = asid.wrapping_add(1);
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

    /// Maps a single 4 KiB physical frame `pa` at lower-half virtual address `va` with `flags`.
    ///
    /// Allocates intermediate PDPT/PD/PT tables on demand, enforces `PTE_PRESENT`, `PTE_WRITABLE`,
    /// `PTE_USER`, `PTE_NX` (when `EXEC` is absent), and `PTE_PCD | PTE_PWT` for `DEVICE`,
    /// and executes `invlpg` when replacing an existing mapping.
    pub fn map_page(&mut self, va: u64, pa: PhysAddr, flags: MapFlags) -> Result<(), i64> {
        if va >= USER_VA_LIMIT || (va & PAGE_OFFSET_MASK) != 0 || !pa.is_aligned() {
            return Err(errno::ERR_INVAL);
        }

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        // Walk PML4 -> PDPT -> PD, allocating missing intermediate tables with permissive
        // P|W|U flags so exact access control is enforced at the PT leaf entry.
        for &idx in &idxs[..3] {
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

        let mut pte = (pa.0 & PHYS_ADDR_MASK) | PTE_PRESENT;
        if flags.contains(MapFlags::WRITE) {
            pte |= PTE_WRITABLE;
        }
        if flags.contains(MapFlags::USER) {
            pte |= PTE_USER;
        }
        if !flags.contains(MapFlags::EXEC) {
            pte |= PTE_NX;
        }
        if flags.contains(MapFlags::DEVICE) {
            pte |= PTE_PCD | PTE_PWT;
        }

        let pt = table_slice_mut(table_pa);
        let slot = &raw mut pt[idxs[3]];
        let old = unsafe { slot.read_volatile() };
        unsafe {
            slot.write_volatile(pte);
        }
        if (old & PTE_PRESENT) != 0 {
            invlpg(va);
        }

        Ok(())
    }

    /// Unmaps the 4 KiB page at `va`, executes `invlpg`, and returns the previously mapped `PhysAddr`.
    pub fn unmap_page(&mut self, va: u64) -> Option<PhysAddr> {
        if va >= USER_VA_LIMIT || (va & PAGE_OFFSET_MASK) != 0 {
            return None;
        }

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        for &idx in &idxs[..3] {
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & PTE_PRESENT) == 0 || (entry & PTE_PS) != 0 {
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
        Some(pa)
    }

    /// Translates a lower-half virtual address through this page table without mutating it.
    pub fn translate(&self, va: u64) -> Option<PhysAddr> {
        if va >= USER_VA_LIMIT {
            return None;
        }

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        for &idx in &idxs[..3] {
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & PTE_PRESENT) == 0 || (entry & PTE_PS) != 0 {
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

    /// Activates this `VSpace` on the current CPU by loading its PML4 root into `CR3`.
    pub fn activate(&self) {
        unsafe {
            write_cr3(self.root_phys.0 & PHYS_ADDR_MASK);
        }
    }

    /// Switches `CR3` back to the kernel's permanent boot PML4 so this CPU never holds
    /// a reference to a user PML4 while idle or running Ring-0 scheduler code.
    pub fn activate_kernel() {
        let kroot = kernel_pml4_phys();
        if !kroot.is_null() && (read_cr3() & PHYS_ADDR_MASK) != kroot.0 {
            unsafe {
                write_cr3(kroot.0 & PHYS_ADDR_MASK);
            }
        }
    }

    /// Flushes all non-global TLB entries on the current CPU by reloading `CR3`.
    pub fn flush_asid(_asid: u16) {
        let cr3 = read_cr3();
        unsafe {
            write_cr3(cr3);
        }
    }

    /// Frees all lower-half user page-table frames (PT, PD, PDPT, and PML4 itself)
    /// without touching the shared kernel upper half (PML4 entries `256..512`) or leaf data frames.
    pub fn free_page_tables(&mut self) {
        if self.root_phys.is_null() {
            return;
        }

        // If this VSpace is currently loaded in CR3, switch back to the kernel PML4 first.
        if (read_cr3() & PHYS_ADDR_MASK) == self.root_phys.0 {
            let kroot = kernel_pml4_phys();
            if !kroot.is_null() && kroot != self.root_phys {
                unsafe {
                    write_cr3(kroot.0 & PHYS_ADDR_MASK);
                }
            }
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
