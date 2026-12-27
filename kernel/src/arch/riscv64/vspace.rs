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

    let top_level = active_mode().levels() - 1;
    let root_pa = kernel_root_phys();
    let pte_flags = PTE_V | PTE_R | PTE_W | PTE_A | PTE_D;

    for i in 0..pages {
        let va = va_base + (i as u64) * (PAGE_SIZE as u64);
        let pa = PhysAddr(phys_aligned + (i as u64) * (PAGE_SIZE as u64));
        let mut table_pa = root_pa;

        for level in (1..=top_level).rev() {
            let idx = va_level_index(va, level);
            let table = table_slice_mut(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & PTE_V) == 0 {
                let next_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
                let branch = pa_to_pte_ppn(next_pa) | PTE_V;
                unsafe {
                    (&raw mut table[idx]).write_volatile(branch);
                }
                table_pa = next_pa;
            } else if is_branch(entry) {
                table_pa = pte_to_pa(entry);
            } else {
                return Err(errno::ERR_BUSY);
            }
        }

        let l0_idx = va_level_index(va, 0);
        let l0 = table_slice_mut(table_pa);
        let pte = pa_to_pte_ppn(pa) | pte_flags;
        unsafe {
            (&raw mut l0[l0_idx]).write_volatile(pte);
        }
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
fn table_slice_mut(pa: PhysAddr) -> &'static mut [u64; 512] {
    unsafe { &mut *(frame::phys_to_virt(pa) as *mut [u64; 512]) }
}

#[inline]
fn table_slice(pa: PhysAddr) -> &'static [u64; 512] {
    unsafe { &*(frame::phys_to_virt(pa) as *const [u64; 512]) }
}

#[inline]
fn pte_to_pa(pte: u64) -> PhysAddr {
    PhysAddr(((pte >> 10) & PTE_PPN_MASK) << 12)
}

#[inline]
fn pa_to_pte_ppn(pa: PhysAddr) -> u64 {
    ((pa.0 >> 12) & PTE_PPN_MASK) << 10
}

#[inline]
fn va_level_index(va: u64, level: usize) -> usize {
    ((va >> (12 + level * 9)) & 0x1FF) as usize
}

#[inline]
fn is_leaf(pte: u64) -> bool {
    (pte & PTE_V) != 0 && (pte & PTE_RWX) != 0
}

#[inline]
fn is_branch(pte: u64) -> bool {
    (pte & PTE_V) != 0 && (pte & PTE_RWX) == 0
}

/// Allocates the next non-zero 16-bit ASID, flushing all TLBs on generation rollover.
pub fn alloc_asid(next_asid: &mut u16) -> u16 {
    if *next_asid == 0 {
        super::smp::tlb_shootdown_all();
        *next_asid = 1;
    }
    let asid = *next_asid;
    *next_asid = asid.wrapping_add(1);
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
        let kernel_root = table_slice(kernel_root_phys());
        let new_root = table_slice_mut(root_phys);

        for i in 256..512 {
            let entry = unsafe { (&raw const kernel_root[i]).read_volatile() };
            unsafe {
                (&raw mut new_root[i]).write_volatile(entry);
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

    /// Splits a 2 MiB L1 megapage leaf PTE at `(l1_pa, l1_idx)` into a 512-entry 4 KiB L0
    /// page table preserving all PTE permissions, optionally leaving `skip_l0_idx` unmapped.
    fn split_2m_page(
        &mut self,
        l1_pa: PhysAddr,
        l1_idx: usize,
        leaf_pte: u64,
        skip_l0_idx: Option<usize>,
    ) -> Result<PhysAddr, i64> {
        let l0_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let base_pa = pte_to_pa(leaf_pte).0 & !HUGE_PAGE_MASK;
        let pte_flags = leaf_pte & 0x3FF;
        let l0 = table_slice_mut(l0_pa);
        for i in 0..512usize {
            if skip_l0_idx == Some(i) {
                continue;
            }
            let pte = pa_to_pte_ppn(PhysAddr(base_pa + (i * PAGE_SIZE) as u64)) | pte_flags;
            unsafe {
                (&raw mut l0[i]).write_volatile(pte);
            }
        }

        let l1 = table_slice_mut(l1_pa);
        let branch = pa_to_pte_ppn(l0_pa) | PTE_V;
        unsafe {
            (&raw mut l1[l1_idx]).write_volatile(branch);
            asm!(
                "sfence.vma zero, {asid}",
                asid = in(reg) self.asid as u64,
                options(nomem, nostack),
            );
        }
        Ok(l0_pa)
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
        let top_level = mode.levels() - 1;
        let mut table_pa = self.root_phys;

        // Walk from root level down to level 1, allocating missing intermediate tables.
        for level in (1..=top_level).rev() {
            let idx = va_level_index(va, level);
            let table = table_slice_mut(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };

            if (entry & PTE_V) == 0 {
                let next_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
                let branch = pa_to_pte_ppn(next_pa) | PTE_V;
                unsafe {
                    (&raw mut table[idx]).write_volatile(branch);
                }
                table_pa = next_pa;
            } else if is_branch(entry) {
                table_pa = pte_to_pa(entry);
            } else if level == 1 && is_leaf(entry) {
                table_pa = self.split_2m_page(table_pa, idx, entry, None)?;
            } else {
                // 1 GiB gigapage leaf encountered where a next-level table was expected.
                return Err(errno::ERR_BUSY);
            }
        }

        let l0_idx = va_level_index(va, 0);
        let l0 = table_slice_mut(table_pa);
        let pte = pa_to_pte_ppn(pa) | pte_flags;

        unsafe {
            (&raw mut l0[l0_idx]).write_volatile(pte);
            asm!(
                "sfence.vma {va}, {asid}",
                va = in(reg) va,
                asid = in(reg) self.asid as u64,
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
    pub fn map_2m_page(&mut self, va: u64, pa: PhysAddr, flags: MapFlags) -> Result<(), i64> {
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
        let top_level = mode.levels() - 1;
        let mut table_pa = self.root_phys;

        // Walk from root level down to level 2 to reach the L1 table.
        for level in (2..=top_level).rev() {
            let idx = va_level_index(va, level);
            let table = table_slice_mut(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & PTE_V) == 0 {
                let next_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
                let branch = pa_to_pte_ppn(next_pa) | PTE_V;
                unsafe {
                    (&raw mut table[idx]).write_volatile(branch);
                }
                table_pa = next_pa;
            } else if is_branch(entry) {
                table_pa = pte_to_pa(entry);
            } else {
                return Err(errno::ERR_BUSY);
            }
        }

        let l1_idx = va_level_index(va, 1);
        let l1 = table_slice_mut(table_pa);
        let slot = &raw mut l1[l1_idx];
        let old = unsafe { slot.read_volatile() };
        if is_branch(old) {
            let old_l0_pa = pte_to_pa(old);
            let old_l0 = table_slice(old_l0_pa);
            if old_l0.iter().any(|&e| (e & PTE_V) != 0) {
                return Err(errno::ERR_BUSY);
            }
            unsafe {
                slot.write_volatile(0);
                asm!(
                    "sfence.vma zero, {asid}",
                    asid = in(reg) self.asid as u64,
                    options(nomem, nostack),
                );
            }
            frame::free_frame(old_l0_pa);
        }

        let pte = pa_to_pte_ppn(pa) | pte_flags;
        unsafe {
            slot.write_volatile(pte);
            asm!(
                "sfence.vma zero, {asid}",
                asid = in(reg) self.asid as u64,
                options(nomem, nostack),
            );
            if flags.contains(MapFlags::EXEC) {
                asm!("fence.i", options(nomem, nostack));
            }
        }
        Ok(())
    }

    /// Unmaps a 2 MiB Sv39/Sv48 L1 megapage leaf PTE at 2 MiB-aligned `va`, flushes TLB,
    /// and returns its base physical address.
    pub fn unmap_2m_page(&mut self, va: u64) -> Option<PhysAddr> {
        let mode = active_mode();
        if va >= mode.user_va_limit() || (va & HUGE_PAGE_MASK) != 0 {
            return None;
        }

        let top_level = mode.levels() - 1;
        let mut table_pa = self.root_phys;

        for level in (2..=top_level).rev() {
            let idx = va_level_index(va, level);
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if !is_branch(entry) {
                return None;
            }
            table_pa = pte_to_pa(entry);
        }

        let l1_idx = va_level_index(va, 1);
        let l1 = table_slice_mut(table_pa);
        let slot = &raw mut l1[l1_idx];
        let entry = unsafe { slot.read_volatile() };
        if !is_leaf(entry) {
            return None;
        }

        let pa = PhysAddr(pte_to_pa(entry).0 & !HUGE_PAGE_MASK);
        unsafe {
            slot.write_volatile(0);
            asm!(
                "sfence.vma zero, {asid}",
                asid = in(reg) self.asid as u64,
                options(nomem, nostack),
            );
        }
        Some(pa)
    }

    /// Unmaps the 4 KiB page at `va`, issues `sfence.vma`, and returns the previous PA.
    /// Cleanly splits a 2 MiB L1 megapage if `va` targets a 4 KiB sub-page within it.
    pub fn unmap_page(&mut self, va: u64) -> Option<PhysAddr> {
        let mode = active_mode();
        if va >= mode.user_va_limit() || (va & PAGE_OFFSET_MASK) != 0 {
            return None;
        }

        let top_level = mode.levels() - 1;
        let mut table_pa = self.root_phys;

        for level in (1..=top_level).rev() {
            let idx = va_level_index(va, level);
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if is_branch(entry) {
                table_pa = pte_to_pa(entry);
            } else if level == 1 && is_leaf(entry) {
                let l0_idx = va_level_index(va, 0);
                let target_pa =
                    PhysAddr((pte_to_pa(entry).0 & !HUGE_PAGE_MASK) + (l0_idx * PAGE_SIZE) as u64);
                self.split_2m_page(table_pa, idx, entry, Some(l0_idx)).ok()?;
                return Some(target_pa);
            } else {
                return None;
            }
        }

        let l0_idx = va_level_index(va, 0);
        let l0 = table_slice_mut(table_pa);
        let slot = &raw mut l0[l0_idx];
        let entry = unsafe { slot.read_volatile() };
        if !is_leaf(entry) {
            return None;
        }

        let pa = pte_to_pa(entry);
        unsafe {
            slot.write_volatile(0);
            asm!(
                "sfence.vma {va}, {asid}",
                va = in(reg) va,
                asid = in(reg) self.asid as u64,
                options(nomem, nostack),
            );
        }
        Some(pa)
    }

    /// Unmaps `pages` contiguous 4 KiB virtual pages starting at `va`, fast-pathing aligned
    /// 2 MiB L1 megapages via [`Self::unmap_2m_page`] without splitting.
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

    /// Translates a lower-half virtual address through this page table without mutating it.
    pub fn translate(&self, va: u64) -> Option<PhysAddr> {
        let mode = active_mode();
        if va >= mode.user_va_limit() {
            return None;
        }

        let top_level = mode.levels() - 1;
        let mut table_pa = self.root_phys;

        for level in (0..=top_level).rev() {
            let idx = va_level_index(va, level);
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & PTE_V) == 0 {
                return None;
            }
            if is_leaf(entry) {
                let shift = 12 + level * 9;
                let offset_mask = (1u64 << shift) - 1;
                let base = pte_to_pa(entry).0 & !offset_mask;
                return Some(PhysAddr(base | (va & offset_mask)));
            }
            table_pa = pte_to_pa(entry);
        }

        None
    }

    /// Activates this `VSpace` on the current hart by loading `satp` and issuing `sfence.vma`.
    pub fn activate(&self) {
        let mode = active_mode().satp_mode_bits();
        let satp = (mode << 60)
            | ((self.asid as u64) << 44)
            | ((self.root_phys.0 >> 12) & SATP_PPN_MASK);
        unsafe {
            asm!(
                "csrw satp, {0}",
                "sfence.vma",
                in(reg) satp,
                options(nomem, nostack),
            );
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

        let top_level = active_mode().levels() - 1;
        let root = table_slice(self.root_phys);
        for &entry in &root[0..256] {
            if is_branch(entry) {
                free_subtree(pte_to_pa(entry), top_level - 1);
            }
        }

        frame::free_frame(self.root_phys);
        self.root_phys = PhysAddr::ZERO;
    }
}

/// Recursively frees non-leaf page-table frames below the root table down to level 0.
fn free_subtree(table_pa: PhysAddr, level: usize) {
    if level > 0 {
        let table = table_slice(table_pa);
        for &entry in table.iter() {
            if is_branch(entry) {
                free_subtree(pte_to_pa(entry), level - 1);
            }
        }
    }
    frame::free_frame(table_pa);
}
