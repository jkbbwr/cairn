#![allow(dead_code)]

//! Physical 4 KiB frame allocator backed by an intrusive free-list in HHDM RAM.
//!
//! Seeded from Limine's `MemmapResponse` (`USABLE` regions), this allocator stores the
//! next-frame physical pointer inside the first 8 bytes of each free frame via the
//! higher-half direct map (HHDM). It has zero static memory cap, O(1) single-frame
//! allocation and deallocation, and zeroes every allocated frame before returning.

use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

#[cfg(not(feature = "direct-boot"))]
use crate::boot::{MemmapResponse, memmap_kind};
use crate::boot::{MemRegion, MemRegionKind};

/// Hardware page / physical frame size (4 KiB).
pub const PAGE_SIZE: usize = 4096;
/// Bit shift corresponding to `PAGE_SIZE` (`1 << 12 == 4096`).
pub const PAGE_SHIFT: usize = 12;
const PAGE_MASK: u64 = (PAGE_SIZE as u64) - 1;

/// Physical memory address (byte-granular, with 4 KiB page-alignment helpers).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PhysAddr(pub u64);

impl PhysAddr {
    pub const ZERO: Self = Self(0);

    #[inline]
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn is_aligned(self) -> bool {
        (self.0 & PAGE_MASK) == 0
    }

    #[inline]
    pub const fn align_down(self) -> Self {
        Self(self.0 & !PAGE_MASK)
    }

    #[inline]
    pub const fn align_up(self) -> Self {
        Self((self.0.saturating_add(PAGE_MASK)) & !PAGE_MASK)
    }

    #[inline]
    pub const fn frame_index(self) -> u64 {
        self.0 >> PAGE_SHIFT
    }

    #[inline]
    pub const fn from_frame_index(idx: u64) -> Self {
        Self(idx << PAGE_SHIFT)
    }

    #[inline]
    pub const fn add(self, offset: u64) -> Self {
        Self(self.0 + offset)
    }
}

/// Minimal dependency-free IRQ-safe spinlock for kernel-internal mutual exclusion.
///
/// Masks local interrupts while held (re-enabling them while spinning under contention)
/// so interrupt handlers or cross-core IPIs cannot deadlock against the physical frame allocator.
struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    fn lock(&self) -> SpinLockGuard<'_, T> {
        loop {
            let saved_irq = crate::arch::irq_save_disable();
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return SpinLockGuard {
                    lock: self,
                    saved_irq,
                };
            }
            crate::arch::irq_restore(saved_irq);
            while self.locked.load(Ordering::Relaxed) {
                spin_loop();
            }
        }
    }
}

struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
    saved_irq: u64,
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        crate::arch::irq_restore(self.saved_irq);
    }
}

/// Intrusive free-list physical 4 KiB frame allocator.
///
/// Physical address `0` is never placed on the free-list and serves as the list
/// terminator sentinel.
/// Maximum number of disjoint `USABLE` physical RAM regions tracked for O(1) lazy bump
/// allocation (avoids pre-touching gigabytes of RAM at boot).
const MAX_BUMP_REGIONS: usize = 64;

/// Hybrid lazy bump-region + intrusive free-list physical 4 KiB frame allocator.
///
/// `USABLE` Limine memory regions are recorded in O(1) without touching guest RAM, so
/// multi-gigabyte machines (e.g. 4 GiB+) boot instantaneously and consume host RAM lazily.
/// Freed frames are recycled first in O(1) via an intrusive free-list anchored at `head`.
pub struct FrameAllocator {
    hhdm_offset: u64,
    /// Physical address of the head recycled free frame, or `0` when empty.
    head: u64,
    /// Untouched `[start, end)` page-aligned physical RAM regions for O(1) lazy allocation.
    regions: [(u64, u64); MAX_BUMP_REGIONS],
    region_count: usize,
    total_frames: usize,
    free_frames: usize,
}

impl FrameAllocator {
    /// Creates an empty, uninitialized allocator.
    pub const fn new() -> Self {
        Self {
            hhdm_offset: 0,
            head: 0,
            regions: [(0, 0); MAX_BUMP_REGIONS],
            region_count: 0,
            total_frames: 0,
            free_frames: 0,
        }
    }

    #[inline]
    fn frame_ptr(&self, pa: u64) -> *mut u8 {
        (self.hhdm_offset + pa) as *mut u8
    }

    #[inline]
    unsafe fn read_next(&self, pa: u64) -> u64 {
        unsafe { (self.frame_ptr(pa) as *const u64).read_volatile() }
    }

    #[inline]
    unsafe fn write_next(&self, pa: u64, next: u64) {
        unsafe { (self.frame_ptr(pa) as *mut u64).write_volatile(next) }
    }

    fn add_usable_region(&mut self, base: u64, length: u64) {
        if length == 0 {
            return;
        }
        let raw_end = base.saturating_add(length);
        let mut start = PhysAddr(base).align_up().0;
        let end = PhysAddr(raw_end).align_down().0;

        // Never hand out physical address 0 (reserved as free-list sentinel / null PA).
        if start == 0 {
            start = PAGE_SIZE as u64;
        }
        if start >= end {
            return;
        }

        let pages = ((end - start) / (PAGE_SIZE as u64)) as usize;
        if self.region_count < MAX_BUMP_REGIONS {
            self.regions[self.region_count] = (start, end);
            let idx = self.region_count;
            self.region_count += 1;
            USABLE_REGIONS[idx].0.store(start, Ordering::Relaxed);
            USABLE_REGIONS[idx].1.store(end, Ordering::Relaxed);
            USABLE_REGION_COUNT.store(self.region_count, Ordering::Release);
            self.total_frames += pages;
            self.free_frames += pages;
        } else {
            // Overflow fallback if a firmware map has > 64 usable regions.
            let mut addr = end;
            while addr > start {
                addr -= PAGE_SIZE as u64;
                unsafe {
                    self.write_next(addr, self.head);
                }
                self.head = addr;
                self.total_frames += 1;
                self.free_frames += 1;
            }
        }
    }

    /// Seeds the allocator from bootloader-neutral [`MemRegion`] slices in O(regions)
    /// time without touching physical memory pages until they are allocated.
    pub fn init_from_regions(&mut self, hhdm_offset: u64, regions: &[MemRegion]) {
        self.hhdm_offset = hhdm_offset;
        self.head = 0;
        self.regions = [(0, 0); MAX_BUMP_REGIONS];
        self.region_count = 0;
        USABLE_REGION_COUNT.store(0, Ordering::Release);
        self.total_frames = 0;
        self.free_frames = 0;

        for region in regions {
            if region.kind == MemRegionKind::Usable {
                self.add_usable_region(region.base, region.length);
            }
        }
    }

    /// Seeds the allocator from all `USABLE` regions in Limine's memory map in O(regions)
    /// time without touching physical memory pages until they are allocated.
    #[cfg(not(feature = "direct-boot"))]
    pub fn init_from_memmap(&mut self, hhdm_offset: u64, memmap: &MemmapResponse) {
        self.hhdm_offset = hhdm_offset;
        self.head = 0;
        self.regions = [(0, 0); MAX_BUMP_REGIONS];
        self.region_count = 0;
        USABLE_REGION_COUNT.store(0, Ordering::Release);
        self.total_frames = 0;
        self.free_frames = 0;

        for entry in memmap.entries() {
            if entry.kind != memmap_kind::USABLE || entry.length == 0 {
                continue;
            }
            self.add_usable_region(entry.base, entry.length);
        }
    }

    /// Allocates a single zeroed 4 KiB physical frame in O(1) time.
    pub fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if self.head != 0 {
            let pa = self.head;
            unsafe {
                self.head = self.read_next(pa);
                ptr::write_bytes(self.frame_ptr(pa), 0, PAGE_SIZE);
            }
            self.free_frames -= 1;
            return Some(PhysAddr(pa));
        }

        for i in 0..self.region_count {
            let (start, end) = self.regions[i];
            if start < end {
                self.regions[i].0 = start + PAGE_SIZE as u64;
                self.free_frames -= 1;
                unsafe {
                    ptr::write_bytes(self.frame_ptr(start), 0, PAGE_SIZE);
                }
                return Some(PhysAddr(start));
            }
        }

        None
    }

    /// Allocates `pages` physically contiguous, zeroed 4 KiB frames.
    pub fn alloc_contiguous(&mut self, pages: usize) -> Option<PhysAddr> {
        if pages == 0 {
            return None;
        }
        if pages == 1 {
            return self.alloc_frame();
        }
        if self.free_frames < pages {
            return None;
        }

        // Fast path: carve directly from an untouched bump region in O(1).
        let needed_bytes = (pages as u64).checked_mul(PAGE_SIZE as u64)?;
        for i in 0..self.region_count {
            let (start, end) = self.regions[i];
            if end.saturating_sub(start) >= needed_bytes {
                self.regions[i].0 = start + needed_bytes;
                self.free_frames -= pages;
                unsafe {
                    ptr::write_bytes(self.frame_ptr(start), 0, pages * PAGE_SIZE);
                }
                return Some(PhysAddr(start));
            }
        }

        if self.head == 0 {
            return None;
        }

        let mut run_prev: u64 = 0;
        let mut run_start: u64 = self.head;
        let mut cur: u64 = self.head;
        let mut run_len: usize = 1;

        loop {
            let next = unsafe { self.read_next(cur) };
            if next == cur + PAGE_SIZE as u64 {
                cur = next;
                run_len += 1;
                if run_len == pages {
                    let after = unsafe { self.read_next(cur) };
                    if run_prev == 0 {
                        self.head = after;
                    } else {
                        unsafe {
                            self.write_next(run_prev, after);
                        }
                    }
                    self.free_frames -= pages;
                    unsafe {
                        ptr::write_bytes(self.frame_ptr(run_start), 0, pages * PAGE_SIZE);
                    }
                    return Some(PhysAddr(run_start));
                }
            } else {
                if next == 0 {
                    return None;
                }
                run_prev = cur;
                run_start = next;
                cur = next;
                run_len = 1;
            }
        }
    }

    /// Returns a 4 KiB physical frame to the free-list in O(1) time.
    ///
    /// Ignores null or unaligned addresses defensively.
    pub fn free_frame(&mut self, pa: PhysAddr) {
        if pa.is_null() || !pa.is_aligned() {
            return;
        }
        unsafe {
            self.write_next(pa.0, self.head);
        }
        self.head = pa.0;
        self.free_frames += 1;
    }

    /// Returns `pages` physically contiguous 4 KiB frames to the free-list,
    /// preserving their ascending contiguous link order at the head.
    pub fn free_contiguous(&mut self, pa: PhysAddr, pages: usize) {
        if pages == 0 || pa.is_null() || !pa.is_aligned() {
            return;
        }
        for i in (0..pages).rev() {
            self.free_frame(pa.add((i * PAGE_SIZE) as u64));
        }
    }

    /// Returns `(total_frames, free_frames)`.
    #[inline]
    pub const fn stats(&self) -> (usize, usize) {
        (self.total_frames, self.free_frames)
    }

    #[inline]
    pub const fn total_frames(&self) -> usize {
        self.total_frames
    }

    #[inline]
    pub const fn free_frames(&self) -> usize {
        self.free_frames
    }
}

static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);
static GLOBAL_ALLOCATOR: SpinLock<FrameAllocator> = SpinLock::new(FrameAllocator::new());
/// Lock-free snapshot of initial `USABLE` RAM `[start, end)` intervals for O(regions)
/// validation that a physical address belongs to allocator-managed RAM (never MMIO).
static USABLE_REGIONS: [(AtomicU64, AtomicU64); MAX_BUMP_REGIONS] =
    [const { (AtomicU64::new(0), AtomicU64::new(0)) }; MAX_BUMP_REGIONS];
static USABLE_REGION_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Returns `true` iff `pa` lies within an allocator-managed `USABLE` physical RAM region.
#[inline]
pub fn is_usable_ram(pa: PhysAddr) -> bool {
    let addr = pa.0;
    if addr == 0 {
        return false;
    }
    let count = USABLE_REGION_COUNT.load(Ordering::Acquire).min(MAX_BUMP_REGIONS);
    for slot in &USABLE_REGIONS[..count] {
        let start = slot.0.load(Ordering::Relaxed);
        let end = slot.1.load(Ordering::Relaxed);
        if addr >= start && addr < end {
            return true;
        }
    }
    false
}

/// Initializes the global physical frame allocator from Limine boot information.
#[cfg(not(feature = "direct-boot"))]
pub fn init(hhdm_offset: u64, memmap: &MemmapResponse) {
    HHDM_OFFSET.store(hhdm_offset, Ordering::Release);
    GLOBAL_ALLOCATOR
        .lock()
        .init_from_memmap(hhdm_offset, memmap);
}

/// Initializes the global physical frame allocator from bootloader-neutral [`MemRegion`]s.
pub fn init_regions(hhdm_offset: u64, regions: &[MemRegion]) {
    HHDM_OFFSET.store(hhdm_offset, Ordering::Release);
    GLOBAL_ALLOCATOR
        .lock()
        .init_from_regions(hhdm_offset, regions);
}

/// Allocates a single zeroed 4 KiB physical frame from the global allocator.
#[inline]
pub fn alloc_frame() -> Option<PhysAddr> {
    GLOBAL_ALLOCATOR.lock().alloc_frame()
}

/// Allocates `pages` physically contiguous, zeroed 4 KiB frames from the global allocator.
#[inline]
pub fn alloc_contiguous(pages: usize) -> Option<PhysAddr> {
    GLOBAL_ALLOCATOR.lock().alloc_contiguous(pages)
}

/// Frees a single 4 KiB physical frame back to the global allocator.
#[inline]
pub fn free_frame(pa: PhysAddr) {
    GLOBAL_ALLOCATOR.lock().free_frame(pa);
}

/// Frees `pages` physically contiguous 4 KiB frames back to the global allocator.
#[inline]
pub fn free_contiguous(pa: PhysAddr, pages: usize) {
    GLOBAL_ALLOCATOR.lock().free_contiguous(pa, pages);
}

/// Returns the Limine Higher-Half Direct Map (HHDM) base offset.
#[inline]
pub fn hhdm_offset() -> u64 {
    HHDM_OFFSET.load(Ordering::Acquire)
}

/// Converts a physical address into a writable virtual pointer via the HHDM.
#[inline]
pub fn phys_to_virt(pa: PhysAddr) -> *mut u8 {
    (hhdm_offset() + pa.0) as *mut u8
}

/// Converts an HHDM virtual address back into its underlying physical address.
#[inline]
pub fn virt_to_phys(va: u64) -> PhysAddr {
    PhysAddr(va.wrapping_sub(hhdm_offset()))
}

/// Returns `(total_frames, free_frames)` tracked by the global frame allocator.
#[inline]
pub fn stats() -> (usize, usize) {
    GLOBAL_ALLOCATOR.lock().stats()
}
