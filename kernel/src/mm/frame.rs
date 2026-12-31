#![allow(dead_code)]

//! Physical 4 KiB frame allocator backed by an O(log N) binary buddy allocator.
//!
//! Supports orders `0..=10` (4 KiB up to 4 MiB naturally aligned contiguous blocks)
//! plus multi-4 MiB contiguous runs for early kernel allocations (e.g. initial heap).
//!
//! - Intrusive doubly linked `(prev, next)` free lists live in HHDM-mapped free frames
//!   for O(1) push, pop, and arbitrary buddy unlink.
//! - An out-of-band per-frame 1-byte metadata table carved from usable RAM during init
//!   records whether each frame is allocated (`TAG_ALLOCATED`), a non-head tail of a
//!   larger free block (`TAG_TAIL`), or the head of a free buddy block of order `0..=10`.
//!   Because this metadata is never mapped to userspace, O(1) XOR-buddy coalescing and
//!   double-free rejection cannot be spoofed by untrusted memory contents.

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

/// Maximum binary buddy order (`1 << 10 == 1024` pages == 4 MiB).
pub const MAX_ORDER: usize = 10;
const NUM_ORDERS: usize = MAX_ORDER + 1;
const MAX_BLOCK_PAGES: usize = 1usize << MAX_ORDER;
const MAX_BLOCK_BYTES: u64 = (PAGE_SIZE as u64) << MAX_ORDER;

/// Out-of-band per-page metadata tag values.
/// Values `0..=MAX_ORDER` identify the head frame of a free buddy block of that order.
const TAG_TAIL: u8 = 0xFD;
const TAG_ALLOCATED: u8 = 0xFE;

/// Maximum number of disjoint `USABLE` physical RAM regions tracked by the allocator.
const MAX_USABLE_REGIONS: usize = 64;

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

/// Intrusive doubly linked list node stored at offset 0 of each free buddy block via HHDM.
/// Physical address `0` serves as the `None` sentinel.
#[repr(C)]
#[derive(Clone, Copy)]
struct FreeNode {
    prev: u64,
    next: u64,
}

#[derive(Clone, Copy)]
struct UsableRegion {
    start: u64,
    end: u64,
    meta_offset: usize,
}

impl UsableRegion {
    const EMPTY: Self = Self {
        start: 0,
        end: 0,
        meta_offset: 0,
    };
}

/// O(log N) binary buddy physical frame allocator supporting orders `0..=10` (4 KiB .. 4 MiB).
pub struct FrameAllocator {
    hhdm_offset: u64,
    /// Per-order intrusive doubly linked free-list heads (`0..=MAX_ORDER`).
    free_lists: [Option<PhysAddr>; NUM_ORDERS],
    /// Managed page-aligned usable RAM regions paired with offsets into the out-of-band tag table.
    regions: [UsableRegion; MAX_USABLE_REGIONS],
    region_count: usize,
    /// Physical base address and byte length of the out-of-band per-frame metadata table.
    meta_phys: u64,
    meta_len: usize,
    total_frames: usize,
    free_frames: usize,
}

impl FrameAllocator {
    /// Creates an empty, uninitialized allocator.
    pub const fn new() -> Self {
        Self {
            hhdm_offset: 0,
            free_lists: [None; NUM_ORDERS],
            regions: [UsableRegion::EMPTY; MAX_USABLE_REGIONS],
            region_count: 0,
            meta_phys: 0,
            meta_len: 0,
            total_frames: 0,
            free_frames: 0,
        }
    }

    #[inline]
    fn frame_ptr(&self, pa: u64) -> *mut u8 {
        (self.hhdm_offset + pa) as *mut u8
    }

    #[inline]
    fn meta_ptr(&self) -> *mut u8 {
        (self.hhdm_offset + self.meta_phys) as *mut u8
    }

    #[inline]
    unsafe fn read_node(&self, pa: u64) -> FreeNode {
        unsafe { (self.frame_ptr(pa) as *const FreeNode).read_volatile() }
    }

    #[inline]
    unsafe fn write_node(&self, pa: u64, node: FreeNode) {
        unsafe { (self.frame_ptr(pa) as *mut FreeNode).write_volatile(node) }
    }

    #[inline]
    unsafe fn write_prev(&self, pa: u64, prev: u64) {
        let ptr = self.frame_ptr(pa) as *mut u64;
        unsafe { ptr.write_volatile(prev) }
    }

    #[inline]
    unsafe fn write_next(&self, pa: u64, next: u64) {
        let ptr = self.frame_ptr(pa) as *mut u64;
        unsafe { ptr.add(1).write_volatile(next) }
    }

    #[inline]
    fn find_region(&self, pa: u64) -> Option<usize> {
        for i in 0..self.region_count {
            let r = self.regions[i];
            if pa >= r.start && pa < r.end {
                return Some(i);
            }
        }
        None
    }

    #[inline]
    fn page_meta_idx(&self, region_idx: usize, pa: u64) -> usize {
        let r = self.regions[region_idx];
        r.meta_offset + (((pa - r.start) >> PAGE_SHIFT) as usize)
    }

    #[inline]
    fn read_tag(&self, idx: usize) -> u8 {
        debug_assert!(idx < self.meta_len);
        unsafe { self.meta_ptr().add(idx).read() }
    }

    #[inline]
    fn write_tag(&self, idx: usize, tag: u8) {
        debug_assert!(idx < self.meta_len);
        unsafe { self.meta_ptr().add(idx).write(tag) }
    }

    #[inline]
    fn fill_tags(&self, start_idx: usize, count: usize, tag: u8) {
        debug_assert!(start_idx + count <= self.meta_len);
        unsafe {
            ptr::write_bytes(self.meta_ptr().add(start_idx), tag, count);
        }
    }

    /// Pushes `pa` onto the head of `free_lists[order]` and stamps its head metadata tag.
    #[inline]
    fn push_head(&mut self, region_idx: usize, pa: u64, order: usize) {
        let old_head = self.free_lists[order].map_or(0, |p| p.0);
        unsafe {
            self.write_node(
                pa,
                FreeNode {
                    prev: 0,
                    next: old_head,
                },
            );
            if old_head != 0 {
                self.write_prev(old_head, pa);
            }
        }
        self.free_lists[order] = Some(PhysAddr(pa));
        let idx = self.page_meta_idx(region_idx, pa);
        self.write_tag(idx, order as u8);
    }

    /// Unlinks an arbitrary block `pa` from `free_lists[order]` in O(1) time.
    #[inline]
    fn unlink(&mut self, pa: u64, order: usize) {
        let node = unsafe { self.read_node(pa) };
        if node.prev != 0 {
            unsafe {
                self.write_next(node.prev, node.next);
            }
        } else {
            self.free_lists[order] = (node.next != 0).then_some(PhysAddr(node.next));
        }
        if node.next != 0 {
            unsafe {
                self.write_prev(node.next, node.prev);
            }
        }
    }

    /// Pops and returns the head block from `free_lists[order]` in O(1) time.
    #[inline]
    fn pop_head(&mut self, order: usize) -> Option<u64> {
        let head = self.free_lists[order]?.0;
        let node = unsafe { self.read_node(head) };
        self.free_lists[order] = (node.next != 0).then_some(PhysAddr(node.next));
        if node.next != 0 {
            unsafe {
                self.write_prev(node.next, 0);
            }
        }
        Some(head)
    }

    /// Decomposes a page-aligned range `[start, end)` within `region_idx` into maximal
    /// naturally aligned power-of-2 buddy blocks of orders `0..=MAX_ORDER` and pushes them
    /// onto the free lists. Caller guarantees all pages in `[start, end)` have `TAG_TAIL`.
    fn push_range_as_buddy_blocks(&mut self, region_idx: usize, mut cur: u64, end: u64) {
        while cur < end {
            let remaining_pages = ((end - cur) >> PAGE_SHIFT) as usize;
            let page_idx = cur >> PAGE_SHIFT;
            let align_order = page_idx.trailing_zeros() as usize;
            let size_order = (usize::BITS - 1 - remaining_pages.leading_zeros()) as usize;
            let order = align_order.min(size_order).min(MAX_ORDER);
            self.push_head(region_idx, cur, order);
            cur += (PAGE_SIZE as u64) << order;
        }
    }

    /// Coalesces an unlinked block `(pa, order)` (whose pages already have `TAG_TAIL`)
    /// with its XOR-address buddy up to `MAX_ORDER` and inserts the merged block.
    fn coalesce_and_push(&mut self, region_idx: usize, mut pa: u64, mut order: usize) {
        let region = self.regions[region_idx];
        while order < MAX_ORDER {
            let block_bytes = (PAGE_SIZE as u64) << order;
            let buddy = pa ^ block_bytes;
            if buddy < region.start
                || buddy
                    .checked_add(block_bytes)
                    .is_none_or(|b_end| b_end > region.end)
            {
                break;
            }
            let buddy_idx = self.page_meta_idx(region_idx, buddy);
            if self.read_tag(buddy_idx) != order as u8 {
                break;
            }
            self.unlink(buddy, order);
            self.write_tag(buddy_idx, TAG_TAIL);
            pa = pa.min(buddy);
            order += 1;
        }
        self.push_head(region_idx, pa, order);
    }

    fn reset(&mut self, hhdm_offset: u64) {
        self.hhdm_offset = hhdm_offset;
        self.free_lists = [None; NUM_ORDERS];
        self.regions = [UsableRegion::EMPTY; MAX_USABLE_REGIONS];
        self.region_count = 0;
        self.meta_phys = 0;
        self.meta_len = 0;
        self.total_frames = 0;
        self.free_frames = 0;
        USABLE_REGION_COUNT.store(0, Ordering::Release);
    }

    /// Finalizes initialization from collected raw `[start, end)` aligned usable intervals:
    /// carves the out-of-band per-page metadata table from the largest usable region,
    /// publishes `USABLE_REGIONS`, and decomposes every region into maximal buddy blocks.
    fn finalize_raw_regions(&mut self, raw: &mut [(u64, u64); MAX_USABLE_REGIONS], raw_count: usize) {
        if raw_count == 0 {
            return;
        }

        let mut total_raw_pages: usize = 0;
        let mut best_idx = 0usize;
        let mut best_bytes = 0u64;
        for (i, &(start, end)) in raw[..raw_count].iter().enumerate() {
            let bytes = end - start;
            total_raw_pages = total_raw_pages.saturating_add((bytes >> PAGE_SHIFT) as usize);
            if bytes > best_bytes {
                best_bytes = bytes;
                best_idx = i;
            }
        }
        if total_raw_pages == 0 {
            return;
        }

        // Carve 1 byte per usable page from the tail of the largest usable region.
        let meta_pages = total_raw_pages.div_ceil(PAGE_SIZE);
        let meta_bytes = (meta_pages as u64) * (PAGE_SIZE as u64);
        if best_bytes < meta_bytes {
            return;
        }
        let meta_phys = raw[best_idx].1 - meta_bytes;
        raw[best_idx].1 = meta_phys;

        self.meta_phys = meta_phys;

        let mut meta_cursor = 0usize;
        for &(start, end) in &raw[..raw_count] {
            if start >= end {
                continue;
            }
            let pages = ((end - start) >> PAGE_SHIFT) as usize;
            let idx = self.region_count;
            self.regions[idx] = UsableRegion {
                start,
                end,
                meta_offset: meta_cursor,
            };
            USABLE_REGIONS[idx].0.store(start, Ordering::Relaxed);
            USABLE_REGIONS[idx].1.store(end, Ordering::Relaxed);
            self.region_count += 1;
            meta_cursor += pages;
        }
        self.meta_len = meta_cursor;
        USABLE_REGION_COUNT.store(self.region_count, Ordering::Release);

        if self.meta_len == 0 {
            return;
        }

        // Pre-fill all metadata tags with TAG_TAIL; decomposing regions stamps each block's head.
        self.fill_tags(0, self.meta_len, TAG_TAIL);

        for r_idx in 0..self.region_count {
            let r = self.regions[r_idx];
            let pages = ((r.end - r.start) >> PAGE_SHIFT) as usize;
            self.push_range_as_buddy_blocks(r_idx, r.start, r.end);
            self.total_frames += pages;
            self.free_frames += pages;
        }
    }

    fn push_raw_region(
        raw: &mut [(u64, u64); MAX_USABLE_REGIONS],
        raw_count: &mut usize,
        base: u64,
        length: u64,
    ) {
        if length == 0 || *raw_count >= MAX_USABLE_REGIONS {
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

        raw[*raw_count] = (start, end);
        *raw_count += 1;
    }

    /// Seeds the buddy allocator from bootloader-neutral [`MemRegion`] slices.
    pub fn init_from_regions(&mut self, hhdm_offset: u64, regions: &[MemRegion]) {
        self.reset(hhdm_offset);
        let mut raw = [(0u64, 0u64); MAX_USABLE_REGIONS];
        let mut raw_count = 0usize;

        for region in regions {
            if region.kind == MemRegionKind::Usable {
                Self::push_raw_region(&mut raw, &mut raw_count, region.base, region.length);
            }
        }
        self.finalize_raw_regions(&mut raw, raw_count);
    }

    /// Seeds the buddy allocator from all `USABLE` regions in Limine's memory map.
    #[cfg(not(feature = "direct-boot"))]
    pub fn init_from_memmap(&mut self, hhdm_offset: u64, memmap: &MemmapResponse) {
        self.reset(hhdm_offset);
        let mut raw = [(0u64, 0u64); MAX_USABLE_REGIONS];
        let mut raw_count = 0usize;

        for entry in memmap.entries() {
            if entry.kind != memmap_kind::USABLE || entry.length == 0 {
                continue;
            }
            Self::push_raw_region(&mut raw, &mut raw_count, entry.base, entry.length);
        }
        self.finalize_raw_regions(&mut raw, raw_count);
    }

    /// Allocates a single unzeroed 4 KiB physical frame in O(log N) worst-case (O(1) amortized) time.
    /// Callers must zero the returned frame before exposing it to userspace or page tables.
    fn alloc_frame_raw(&mut self) -> Option<PhysAddr> {
        let mut order = 0usize;
        while order <= MAX_ORDER && self.free_lists[order].is_none() {
            order += 1;
        }
        if order > MAX_ORDER {
            return None;
        }

        let pa = self.pop_head(order)?;
        let r_idx = self.find_region(pa)?;
        let head_idx = self.page_meta_idx(r_idx, pa);
        self.write_tag(head_idx, TAG_TAIL);

        while order > 0 {
            order -= 1;
            let right = pa + ((PAGE_SIZE as u64) << order);
            self.push_head(r_idx, right, order);
        }

        self.write_tag(head_idx, TAG_ALLOCATED);
        self.free_frames -= 1;
        Some(PhysAddr(pa))
    }

    /// Allocates a single zeroed 4 KiB physical frame in O(log N) worst-case (O(1) amortized) time.
    pub fn alloc_frame(&mut self) -> Option<PhysAddr> {
        let pa = self.alloc_frame_raw()?;
        zero_pages_ptr(self.frame_ptr(pa.0), 1);
        Some(pa)
    }

    /// Allocates `pages` physically contiguous, unzeroed 4 KiB frames in O(log N) time.
    /// Callers must zero the returned frames before exposing them to userspace or page tables.
    fn alloc_contiguous_raw(&mut self, pages: usize) -> Option<PhysAddr> {
        if pages == 0 {
            return None;
        }
        if pages == 1 {
            return self.alloc_frame_raw();
        }
        if self.free_frames < pages {
            return None;
        }

        if pages <= MAX_BLOCK_PAGES {
            let target_order = pages.next_power_of_two().trailing_zeros() as usize;
            let mut order = target_order;
            while order <= MAX_ORDER && self.free_lists[order].is_none() {
                order += 1;
            }
            if order > MAX_ORDER {
                return None;
            }

            let pa = self.pop_head(order)?;
            let r_idx = self.find_region(pa)?;
            let head_idx = self.page_meta_idx(r_idx, pa);
            self.write_tag(head_idx, TAG_TAIL);

            while order > target_order {
                order -= 1;
                let right = pa + ((PAGE_SIZE as u64) << order);
                self.push_head(r_idx, right, order);
            }

            self.fill_tags(head_idx, pages, TAG_ALLOCATED);

            // Return exact excess trailing pages so non-power-of-2 requests waste 0 frames.
            let block_pages = 1usize << target_order;
            if block_pages > pages {
                let excess_start = pa + (pages as u64) * (PAGE_SIZE as u64);
                let excess_end = pa + (block_pages as u64) * (PAGE_SIZE as u64);
                self.push_range_as_buddy_blocks(r_idx, excess_start, excess_end);
            }

            self.free_frames -= pages;
            return Some(PhysAddr(pa));
        }

        // Large contiguous allocation (> 4 MiB): locate `needed_blocks` adjacent MAX_ORDER blocks.
        let needed_blocks = pages.div_ceil(MAX_BLOCK_PAGES);
        let total_run_bytes = (needed_blocks as u64).checked_mul(MAX_BLOCK_BYTES)?;
        let mut cursor = self.free_lists[MAX_ORDER].map_or(0, |p| p.0);

        while cursor != 0 {
            let next = unsafe { self.read_node(cursor).next };
            if let Some(r_idx) = self.find_region(cursor) {
                let region = self.regions[r_idx];
                if cursor
                    .checked_add(total_run_bytes)
                    .is_some_and(|run_end| run_end <= region.end)
                {
                    let mut all_free = true;
                    for k in 1..needed_blocks {
                        let blk_pa = cursor + (k as u64) * MAX_BLOCK_BYTES;
                        let blk_idx = self.page_meta_idx(r_idx, blk_pa);
                        if self.read_tag(blk_idx) != MAX_ORDER as u8 {
                            all_free = false;
                            break;
                        }
                    }
                    if all_free {
                        for k in 0..needed_blocks {
                            let blk_pa = cursor + (k as u64) * MAX_BLOCK_BYTES;
                            self.unlink(blk_pa, MAX_ORDER);
                            let blk_idx = self.page_meta_idx(r_idx, blk_pa);
                            self.write_tag(blk_idx, TAG_TAIL);
                        }

                        let head_idx = self.page_meta_idx(r_idx, cursor);
                        self.fill_tags(head_idx, pages, TAG_ALLOCATED);

                        let total_run_pages = needed_blocks * MAX_BLOCK_PAGES;
                        if total_run_pages > pages {
                            let excess_start = cursor + (pages as u64) * (PAGE_SIZE as u64);
                            let excess_end = cursor + total_run_bytes;
                            self.push_range_as_buddy_blocks(r_idx, excess_start, excess_end);
                        }

                        self.free_frames -= pages;
                        return Some(PhysAddr(cursor));
                    }
                }
            }
            cursor = next;
        }

        None
    }

    /// Allocates `pages` physically contiguous, zeroed 4 KiB frames in O(log N) time.
    ///
    /// For `pages <= 1024` (4 MiB), allocates from the smallest non-empty buddy order
    /// `>= ceil(log2(pages))`, splits down, and returns any exact excess trailing pages
    /// back to the buddy free lists so zero memory is wasted.
    ///
    /// For `pages > 1024` (e.g. initial 8 MiB kernel heap), locates a contiguous run of
    /// `MAX_ORDER` (4 MiB) free blocks and returns any excess trailing pages to the buddy lists.
    pub fn alloc_contiguous(&mut self, pages: usize) -> Option<PhysAddr> {
        let pa = self.alloc_contiguous_raw(pages)?;
        zero_pages_ptr(self.frame_ptr(pa.0), pages);
        Some(pa)
    }

    /// Returns a 4 KiB physical frame to the buddy allocator in O(log N) time,
    /// coalescing with adjacent XOR buddies up to `MAX_ORDER`.
    ///
    /// Defensively ignores null, unaligned, out-of-range, or already-free addresses (double-free guard).
    pub fn free_frame(&mut self, pa: PhysAddr) {
        if pa.is_null() || !pa.is_aligned() {
            return;
        }
        let Some(r_idx) = self.find_region(pa.0) else {
            return;
        };
        let idx = self.page_meta_idx(r_idx, pa.0);
        if self.read_tag(idx) != TAG_ALLOCATED {
            // Double-free or invalid state guard.
            return;
        }
        self.write_tag(idx, TAG_TAIL);
        self.coalesce_and_push(r_idx, pa.0, 0);
        self.free_frames += 1;
    }

    /// Returns `pages` physically contiguous 4 KiB frames to the buddy allocator,
    /// coalescing maximal naturally aligned blocks in O(log N) time with full double-free protection.
    pub fn free_contiguous(&mut self, pa: PhysAddr, pages: usize) {
        if pages == 0 || pa.is_null() || !pa.is_aligned() {
            return;
        }
        let Some(r_idx) = self.find_region(pa.0) else {
            return;
        };
        let Some(total_bytes) = (pages as u64).checked_mul(PAGE_SIZE as u64) else {
            return;
        };
        let Some(end) = pa.0.checked_add(total_bytes) else {
            return;
        };
        if end > self.regions[r_idx].end {
            for i in 0..pages {
                self.free_frame(pa.add((i * PAGE_SIZE) as u64));
            }
            return;
        }

        let mut cur = pa.0;
        while cur < end {
            let remaining_pages = ((end - cur) >> PAGE_SHIFT) as usize;
            let page_idx = cur >> PAGE_SHIFT;
            let align_order = page_idx.trailing_zeros() as usize;
            let size_order = (usize::BITS - 1 - remaining_pages.leading_zeros()) as usize;
            let order = align_order.min(size_order).min(MAX_ORDER);
            let block_pages = 1usize << order;
            let start_idx = self.page_meta_idx(r_idx, cur);

            let mut all_allocated = true;
            for offset in 0..block_pages {
                if self.read_tag(start_idx + offset) != TAG_ALLOCATED {
                    all_allocated = false;
                    break;
                }
            }

            if all_allocated {
                self.fill_tags(start_idx, block_pages, TAG_TAIL);
                self.coalesce_and_push(r_idx, cur, order);
                self.free_frames += block_pages;
            } else {
                // Fallback page-by-page so valid allocated frames are freed while skipping double-frees.
                for p in 0..block_pages {
                    self.free_frame(PhysAddr(cur + (p * PAGE_SIZE) as u64));
                }
            }

            cur += (PAGE_SIZE as u64) << order;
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
static USABLE_REGIONS: [(AtomicU64, AtomicU64); MAX_USABLE_REGIONS] =
    [const { (AtomicU64::new(0), AtomicU64::new(0)) }; MAX_USABLE_REGIONS];
static USABLE_REGION_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Returns `true` iff `pa` lies within an allocator-managed `USABLE` physical RAM region.
#[inline]
pub fn is_usable_ram(pa: PhysAddr) -> bool {
    let addr = pa.0;
    if addr == 0 {
        return false;
    }
    let count = USABLE_REGION_COUNT
        .load(Ordering::Acquire)
        .min(MAX_USABLE_REGIONS);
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

#[cfg(target_arch = "aarch64")]
static DCZVA_STRIDE: AtomicUsize = AtomicUsize::new(0);

/// Fast zeroing of `pages` page-aligned frames at HHDM pointer `ptr`, executed outside
/// `GLOBAL_ALLOCATOR.lock()` so SMP allocators and IRQs are never blocked by bulk memset.
/// Uses hardware `dc zva` on AArch64 when `DCZID_EL0.DZP == 0` to avoid write-allocate fills.
#[inline]
fn zero_pages_ptr(ptr: *mut u8, pages: usize) {
    let total_bytes = pages * PAGE_SIZE;
    #[cfg(target_arch = "aarch64")]
    {
        let mut stride = DCZVA_STRIDE.load(Ordering::Relaxed);
        if stride == 0 {
            let dczid: u64;
            unsafe {
                core::arch::asm!("mrs {0}, dczid_el0", out(reg) dczid, options(nomem, nostack));
            }
            // Bit 4 (DZP) == 1 means `dc zva` is prohibited; bits [3:0] encode log2(words).
            stride = if (dczid & (1 << 4)) != 0 {
                1
            } else {
                let bs = (dczid & 0xF) as usize;
                let bytes = 4usize.checked_shl(bs as u32).unwrap_or(0);
                if bytes >= 16 && bytes <= PAGE_SIZE && bytes.is_power_of_two() {
                    bytes
                } else {
                    1
                }
            };
            DCZVA_STRIDE.store(stride, Ordering::Relaxed);
        }
        if stride >= 16 {
            let mut cur = ptr as usize;
            let end = cur + total_bytes;
            while cur < end {
                unsafe {
                    core::arch::asm!("dc zva, {0}", in(reg) cur, options(nostack, preserves_flags));
                }
                cur += stride;
            }
            return;
        }
    }
    unsafe {
        ptr::write_bytes(ptr, 0, total_bytes);
    }
}

/// Allocates a single zeroed 4 KiB physical frame from the global allocator.
/// Zeroing runs outside `GLOBAL_ALLOCATOR.lock()` so IRQs stay enabled and SMP cores do not stall.
#[inline]
pub fn alloc_frame() -> Option<PhysAddr> {
    let pa = GLOBAL_ALLOCATOR.lock().alloc_frame_raw()?;
    zero_pages_ptr(phys_to_virt(pa), 1);
    Some(pa)
}

/// Allocates `pages` physically contiguous, zeroed 4 KiB frames from the global allocator.
/// Zeroing runs outside `GLOBAL_ALLOCATOR.lock()` so IRQs stay enabled and SMP cores do not stall.
#[inline]
pub fn alloc_contiguous(pages: usize) -> Option<PhysAddr> {
    let pa = GLOBAL_ALLOCATOR.lock().alloc_contiguous_raw(pages)?;
    zero_pages_ptr(phys_to_virt(pa), pages);
    Some(pa)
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
