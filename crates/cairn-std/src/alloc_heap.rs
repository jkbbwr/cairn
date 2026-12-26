//! Demand-zero [`GlobalAlloc`] heap allocator backed by `OP_ANON_RANGE_ADD`.
//!
//! [`DemandZeroHeap`] is const-constructible and touches **zero** bytes of heap memory
//! during construction or [`DemandZeroHeap::init`], allowing Cairn OS userspace domains
//! (`init`, `cairn-sh`, etc.) to reserve a large virtual address range via
//! `OP_ANON_RANGE_ADD` and fault physical RAM in lazily through the kernel's inline
//! demand-zero page-fault handler.
//!
//! Internally, allocations `<= 64 KiB` are served from 13 segregated power-of-two
//! size-class free-lists (`16` bytes through `65536` bytes) backed by an aligned bump
//! cursor, so `Vec`/`String`/`BTreeMap` growth and deallocation reuse memory cleanly
//! without leaking virtual or physical space. Oversized allocations (`> 64 KiB`) are
//! page-aligned (`>= 4 KiB`) and tracked in an inline address-sorted coalescing
//! free-list (with splitting on reuse and bump-cursor rewind when the tail frees), so
//! out-of-order large deallocations are immediately recycled instead of leaking.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use cairn_abi::{CapId, Sqe, opcode};
use cairn_rt::SystemRing;

/// Number of segregated power-of-two size classes (`16` ..= `65536` bytes).
pub const NUM_SIZE_CLASSES: usize = 13;

/// Smallest segregated size class (`16` bytes, guaranteed `>= size_of::<*mut ()>()`).
pub const MIN_CLASS_SIZE: usize = 1 << 4;

/// Largest segregated size class (`65536` bytes = 64 KiB).
pub const MAX_CLASS_SIZE: usize = 1 << (4 + NUM_SIZE_CLASSES - 1);

const MIN_CLASS_SHIFT: u32 = 4;

/// Minimum alignment and size granularity for oversized (`> 64 KiB`) allocations.
const LARGE_BLOCK_ALIGN: usize = 4096;

#[repr(C)]
struct FreeNode {
    next: *mut FreeNode,
}

#[repr(C)]
struct LargeFreeBlock {
    next: *mut LargeFreeBlock,
    size: usize,
}

const _: () = {
    assert!(core::mem::size_of::<FreeNode>() <= MIN_CLASS_SIZE);
    assert!(core::mem::align_of::<FreeNode>() <= MIN_CLASS_SIZE);
    assert!(core::mem::size_of::<LargeFreeBlock>() <= LARGE_BLOCK_ALIGN);
    assert!(core::mem::align_of::<LargeFreeBlock>() <= LARGE_BLOCK_ALIGN);
    assert!(MAX_CLASS_SIZE == 65536);
};

struct HeapInner {
    base: usize,
    cursor: usize,
    end: usize,
    live_bytes: usize,
    free_lists: [*mut FreeNode; NUM_SIZE_CLASSES],
    large_free_list: *mut LargeFreeBlock,
}

impl HeapInner {
    const fn new() -> Self {
        Self {
            base: 0,
            cursor: 0,
            end: 0,
            live_bytes: 0,
            free_lists: [ptr::null_mut(); NUM_SIZE_CLASSES],
            large_free_list: ptr::null_mut(),
        }
    }

    fn reset(&mut self, base_va: usize, size_bytes: usize) {
        if base_va == 0 || size_bytes == 0 {
            self.base = 0;
            self.cursor = 0;
            self.end = 0;
        } else if let Some(end) = base_va.checked_add(size_bytes) {
            self.base = base_va;
            self.cursor = base_va;
            self.end = end;
        } else {
            self.base = 0;
            self.cursor = 0;
            self.end = 0;
        }
        self.live_bytes = 0;
        self.free_lists = [ptr::null_mut(); NUM_SIZE_CLASSES];
        self.large_free_list = ptr::null_mut();
    }

    #[inline]
    fn bump_alloc(&mut self, size: usize, align: usize) -> *mut u8 {
        let Some(aligned) = align_up(self.cursor, align) else {
            return ptr::null_mut();
        };
        let Some(next_cursor) = aligned.checked_add(size) else {
            return ptr::null_mut();
        };
        if next_cursor > self.end || aligned < self.base {
            return ptr::null_mut();
        }
        self.cursor = next_cursor;
        aligned as *mut u8
    }

    fn alloc_large(&mut self, layout: Layout) -> *mut u8 {
        let Some((req_size, req_align)) = large_alloc_params(layout) else {
            return ptr::null_mut();
        };

        // First-fit search through the address-sorted large free-list.
        let mut prev: *mut LargeFreeBlock = ptr::null_mut();
        let mut curr = self.large_free_list;
        while !curr.is_null() {
            let addr = curr as usize;
            // SAFETY: Every node on `large_free_list` is page-aligned (`>= 4096`),
            // at least `LARGE_BLOCK_ALIGN` bytes, and exclusively owned inside `[base, end)`.
            let (block_size, next) = unsafe { ((*curr).size, (*curr).next) };
            if (addr % req_align) == 0 && block_size >= req_size {
                let replacement = if block_size > req_size {
                    let rem_addr = addr + req_size;
                    let rem_node = rem_addr as *mut LargeFreeBlock;
                    // SAFETY: Both `block_size` and `req_size` are multiples of
                    // `LARGE_BLOCK_ALIGN`, so `rem_addr` is page-aligned and
                    // `block_size - req_size >= LARGE_BLOCK_ALIGN >= size_of::<LargeFreeBlock>()`.
                    unsafe {
                        (*rem_node).size = block_size - req_size;
                        (*rem_node).next = next;
                    }
                    rem_node
                } else {
                    next
                };
                if prev.is_null() {
                    self.large_free_list = replacement;
                } else {
                    unsafe {
                        (*prev).next = replacement;
                    }
                }
                self.live_bytes = self.live_bytes.saturating_add(req_size);
                return addr as *mut u8;
            }
            prev = curr;
            curr = next;
        }

        let ptr = self.bump_alloc(req_size, req_align);
        if !ptr.is_null() {
            self.live_bytes = self.live_bytes.saturating_add(req_size);
        }
        ptr
    }

    fn dealloc_large(&mut self, ptr: *mut u8, layout: Layout) {
        let Some((block_size, _)) = large_alloc_params(layout) else {
            return;
        };
        let addr = ptr as usize;
        if addr < self.base || addr >= self.end || (addr % LARGE_BLOCK_ALIGN) != 0 {
            return;
        }
        self.live_bytes = self.live_bytes.saturating_sub(block_size);

        // Insert into `large_free_list` in ascending address order so adjacent
        // blocks coalesce immediately.
        let mut prev: *mut LargeFreeBlock = ptr::null_mut();
        let mut curr = self.large_free_list;
        while !curr.is_null() && (curr as usize) < addr {
            prev = curr;
            curr = unsafe { (*curr).next };
        }

        let node = addr as *mut LargeFreeBlock;
        // SAFETY: `addr` is page-aligned (`>= align_of::<LargeFreeBlock>()`),
        // `block_size >= LARGE_BLOCK_ALIGN >= size_of::<LargeFreeBlock>()`, and
        // exclusively owned by the allocator upon `dealloc`.
        unsafe {
            (*node).size = block_size;
            (*node).next = curr;
        }
        if prev.is_null() {
            self.large_free_list = node;
        } else {
            unsafe {
                (*prev).next = node;
            }
        }

        // Coalesce with the following block if contiguous.
        if !curr.is_null() && addr.checked_add(block_size) == Some(curr as usize) {
            unsafe {
                (*node).size = (*node).size.saturating_add((*curr).size);
                (*node).next = (*curr).next;
            }
        }

        // Coalesce with the preceding block if contiguous.
        let merged = if !prev.is_null()
            && (prev as usize).checked_add(unsafe { (*prev).size }) == Some(addr)
        {
            unsafe {
                (*prev).size = (*prev).size.saturating_add((*node).size);
                (*prev).next = (*node).next;
            }
            prev
        } else {
            node
        };

        // If the coalesced tail block sits directly at `self.cursor`, pop it and
        // rewind the bump cursor (reclaiming virtual address space cleanly).
        unsafe {
            if (*merged).next.is_null()
                && (merged as usize).checked_add((*merged).size) == Some(self.cursor)
            {
                if self.large_free_list == merged {
                    self.large_free_list = ptr::null_mut();
                } else {
                    let mut p = self.large_free_list;
                    while !p.is_null() && (*p).next != merged {
                        p = (*p).next;
                    }
                    if !p.is_null() {
                        (*p).next = ptr::null_mut();
                    }
                }
                self.cursor = merged as usize;
            }
        }
    }

    fn alloc_layout(&mut self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        if size == 0 || self.base == 0 {
            return ptr::null_mut();
        }

        if let Some((idx, class_size)) = size_class_for(layout) {
            let head = self.free_lists[idx];
            if !head.is_null() {
                // SAFETY: `head` came from a previously allocated block of `class_size >= 16`
                // aligned to `class_size >= align_of::<FreeNode>()` inside `[base, end)`.
                let next = unsafe { (*head).next };
                self.free_lists[idx] = next;
                self.live_bytes = self.live_bytes.saturating_add(class_size);
                return head as *mut u8;
            }

            let ptr = self.bump_alloc(class_size, class_size);
            if !ptr.is_null() {
                self.live_bytes = self.live_bytes.saturating_add(class_size);
            }
            ptr
        } else {
            self.alloc_large(layout)
        }
    }

    fn dealloc_layout(&mut self, ptr: *mut u8, layout: Layout) {
        let size = layout.size();
        if ptr.is_null() || size == 0 || self.base == 0 {
            return;
        }

        if let Some((idx, class_size)) = size_class_for(layout) {
            let node = ptr as *mut FreeNode;
            // SAFETY: `ptr` was allocated from class `idx`, so it has size `class_size >= 16`
            // and alignment `class_size >= align_of::<FreeNode>()`, and is exclusively owned.
            unsafe {
                (*node).next = self.free_lists[idx];
            }
            self.free_lists[idx] = node;
            self.live_bytes = self.live_bytes.saturating_sub(class_size);
        } else {
            self.dealloc_large(ptr, layout);
        }
    }
}

#[inline]
const fn large_alloc_params(layout: Layout) -> Option<(usize, usize)> {
    let align = if layout.align() > LARGE_BLOCK_ALIGN {
        layout.align()
    } else {
        LARGE_BLOCK_ALIGN
    };
    let min_size = if layout.size() > LARGE_BLOCK_ALIGN {
        layout.size()
    } else {
        LARGE_BLOCK_ALIGN
    };
    match align_up(min_size, LARGE_BLOCK_ALIGN) {
        Some(rounded) => Some((rounded, align)),
        None => None,
    }
}

#[inline]
const fn align_up(addr: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    match addr.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Returns `(class_index, class_size)` when `max(size, align) <= MAX_CLASS_SIZE`.
#[inline]
const fn size_class_for(layout: Layout) -> Option<(usize, usize)> {
    let size = layout.size();
    let align = layout.align();
    let mut required = if size > align { size } else { align };
    if required < MIN_CLASS_SIZE {
        required = MIN_CLASS_SIZE;
    }
    if required > MAX_CLASS_SIZE {
        return None;
    }
    let class_size = required.next_power_of_two();
    let idx = (class_size.trailing_zeros() - MIN_CLASS_SHIFT) as usize;
    Some((idx, class_size))
}

/// Builds an `OP_ANON_RANGE_ADD` SQE registering `[base_va, base_va + size_bytes)`
/// on `CapId::SELF_DOMAIN` for lazy demand-zero backing.
#[inline]
pub const fn anon_range_add_sqe(base_va: usize, size_bytes: usize, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_ANON_RANGE_ADD,
        flags: 0,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [base_va as u64, size_bytes as u64, 0, 0],
    }
}

/// Spinlock-guarded segregated-free-list heap allocator designed for Cairn OS
/// demand-zero virtual address ranges.
///
/// Construct statically as:
///
/// ```no_run
/// use cairn_std::DemandZeroHeap;
///
/// #[global_allocator]
/// static ALLOC: DemandZeroHeap = DemandZeroHeap::new();
/// ```
pub struct DemandZeroHeap {
    lock: AtomicBool,
    inner: UnsafeCell<HeapInner>,
}

// SAFETY: All interior state in `inner` is exclusively accessed while holding the
// `AtomicBool` spinlock with Acquire/Release ordering.
unsafe impl Sync for DemandZeroHeap {}

impl Default for DemandZeroHeap {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl DemandZeroHeap {
    /// Creates an uninitialized `DemandZeroHeap`.
    ///
    /// Touches no memory; allocations return null until [`Self::init`] or
    /// [`Self::init_via_system_ring`] is called.
    #[inline]
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(HeapInner::new()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut HeapInner) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }

        struct UnlockGuard<'a>(&'a AtomicBool);
        impl Drop for UnlockGuard<'_> {
            #[inline]
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }

        let _guard = UnlockGuard(&self.lock);
        // SAFETY: Spinlock provides exclusive mutable access to `self.inner`.
        let inner = unsafe { &mut *self.inner.get() };
        f(inner)
    }

    /// Configures the active heap backing region `[base_va, base_va + size_bytes)`.
    ///
    /// Does **not** touch any byte inside `[base_va, base_va + size_bytes)`, preserving
    /// lazy demand-zero page faulting until allocations actually access memory.
    ///
    /// # Safety
    /// - `[base_va, base_va + size_bytes)` must be valid, exclusively owned writable
    ///   (or kernel-authorized demand-zero) virtual memory for the lifetime of all
    ///   subsequent allocations from this heap.
    /// - Must not be called while live allocations from a previous region are still in use.
    pub unsafe fn init(&self, base_va: usize, size_bytes: usize) {
        self.with_lock(|inner| {
            inner.reset(base_va, size_bytes);
        });
    }

    /// Registers `[base_va, base_va + size_bytes)` as a kernel-approved demand-zero
    /// anonymous range on `CapId::SELF_DOMAIN` via `OP_ANON_RANGE_ADD`, then activates
    /// this heap over that region.
    pub fn init_via_system_ring(
        &self,
        sys: &mut SystemRing,
        base_va: usize,
        size_bytes: usize,
        user_data: u64,
    ) -> Result<(), i64> {
        let sqe = anon_range_add_sqe(base_va, size_bytes, user_data);
        let cqe = sys.submit_sync(sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        // SAFETY: Kernel approved `[base_va, base_va + size_bytes)` as a demand-zero
        // anonymous region in our own address space.
        unsafe {
            self.init(base_va, size_bytes);
        }
        Ok(())
    }

    /// Returns the number of currently live allocated bytes (including size-class rounding).
    #[inline]
    pub fn bytes_used(&self) -> usize {
        self.with_lock(|inner| inner.live_bytes)
    }

    /// Returns the bump high-water mark (virtual bytes carved from the backing region so far).
    #[inline]
    pub fn bytes_committed(&self) -> usize {
        self.with_lock(|inner| inner.cursor.saturating_sub(inner.base))
    }

    /// Returns the total configured capacity of the heap backing region in bytes.
    #[inline]
    pub fn bytes_capacity(&self) -> usize {
        self.with_lock(|inner| inner.end.saturating_sub(inner.base))
    }
}

// SAFETY: `DemandZeroHeap` upholds `GlobalAlloc` invariants for alignment, non-overlap,
// and lifetime within the configured backing region.
unsafe impl GlobalAlloc for DemandZeroHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.with_lock(|inner| inner.alloc_layout(layout))
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.with_lock(|inner| inner.dealloc_layout(ptr, layout));
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size == 0 {
            unsafe {
                self.dealloc(ptr, layout);
            }
            return ptr::null_mut();
        }
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return ptr::null_mut();
        };

        // Fast path: same segregated size class requires zero copy or pointer movement.
        if let (Some((old_idx, _)), Some((new_idx, _))) =
            (size_class_for(layout), size_class_for(new_layout))
            && old_idx == new_idx
        {
            return ptr;
        }

        let new_ptr = unsafe { self.alloc(new_layout) };
        if !new_ptr.is_null() {
            let copy_len = layout.size().min(new_size);
            unsafe {
                ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
                self.dealloc(ptr, layout);
            }
        }
        new_ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;
    use std::vec::Vec;

    #[repr(align(4096))]
    struct AlignedBacking<const N: usize>([u8; N]);

    fn make_heap<const N: usize>() -> (Box<AlignedBacking<N>>, DemandZeroHeap) {
        let mut backing = Box::new(AlignedBacking([0u8; N]));
        let heap = DemandZeroHeap::new();
        let base = backing.0.as_mut_ptr() as usize;
        unsafe {
            heap.init(base, N);
        }
        (backing, heap)
    }

    #[test]
    fn uninitialized_heap_returns_null_and_zero_stats() {
        let heap = DemandZeroHeap::new();
        assert_eq!(heap.bytes_used(), 0);
        assert_eq!(heap.bytes_committed(), 0);
        assert_eq!(heap.bytes_capacity(), 0);
        let layout = Layout::from_size_align(32, 8).unwrap();
        let p = unsafe { heap.alloc(layout) };
        assert!(p.is_null());
    }

    #[test]
    fn init_does_not_touch_backing_memory() {
        let mut backing = Box::new(AlignedBacking([0xA5u8; 8192]));
        let heap = DemandZeroHeap::new();
        let base = backing.0.as_mut_ptr() as usize;
        unsafe {
            heap.init(base, 8192);
        }
        assert_eq!(heap.bytes_capacity(), 8192);
        assert_eq!(heap.bytes_used(), 0);
        assert_eq!(heap.bytes_committed(), 0);
        // Backing bytes remain untouched until an allocation actually writes to them.
        assert!(backing.0.iter().all(|&b| b == 0xA5));
    }

    #[test]
    fn alloc_dealloc_reuse_across_size_classes_and_alignments() {
        let (_backing, heap) = make_heap::<{ 512 * 1024 }>();

        let layouts = [
            Layout::from_size_align(1, 1).unwrap(),
            Layout::from_size_align(16, 16).unwrap(),
            Layout::from_size_align(24, 8).unwrap(),
            Layout::from_size_align(12, 64).unwrap(),
            Layout::from_size_align(100, 16).unwrap(),
            Layout::from_size_align(512, 256).unwrap(),
            Layout::from_size_align(3000, 64).unwrap(),
            Layout::from_size_align(4096, 4096).unwrap(),
            Layout::from_size_align(20000, 32).unwrap(),
            Layout::from_size_align(65536, 4096).unwrap(),
        ];

        // Allocate all blocks, verify alignment & zero overlap by stamping unique patterns.
        let mut live: Vec<(*mut u8, Layout, u8)> = Vec::new();
        for (i, &layout) in layouts.iter().enumerate() {
            let ptr = unsafe { heap.alloc(layout) };
            assert!(!ptr.is_null(), "allocation failed for {layout:?}");
            assert_eq!(
                (ptr as usize) % layout.align(),
                0,
                "misaligned pointer for {layout:?}"
            );
            let tag = (i as u8).wrapping_add(1);
            unsafe {
                ptr::write_bytes(ptr, tag, layout.size());
            }
            live.push((ptr, layout, tag));
        }

        // Verify no allocation overwrote any other allocation.
        for &(ptr, layout, tag) in &live {
            let slice = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            assert!(
                slice.iter().all(|&b| b == tag),
                "overlap detected for {layout:?}"
            );
        }

        assert!(heap.bytes_used() > 0);
        let committed_after_first = heap.bytes_committed();

        // Free all blocks; bytes_used must drop back to 0.
        for &(ptr, layout, _) in &live {
            unsafe {
                heap.dealloc(ptr, layout);
            }
        }
        assert_eq!(heap.bytes_used(), 0);

        // Re-allocate the exact same layouts multiple rounds: every block must be reused
        // from the segregated free-lists with zero additional bump commitment!
        for _round in 0..8 {
            let mut round_ptrs = Vec::new();
            for &layout in &layouts {
                let ptr = unsafe { heap.alloc(layout) };
                assert!(!ptr.is_null());
                assert_eq!((ptr as usize) % layout.align(), 0);
                round_ptrs.push((ptr, layout));
            }
            assert_eq!(
                heap.bytes_committed(),
                committed_after_first,
                "expected 100% free-list reuse with zero bump growth"
            );
            for (ptr, layout) in round_ptrs {
                unsafe {
                    heap.dealloc(ptr, layout);
                }
            }
            assert_eq!(heap.bytes_used(), 0);
        }
    }

    #[test]
    fn oversized_alloc_and_lifo_rewind_and_realloc() {
        let (_backing, heap) = make_heap::<{ 256 * 1024 }>();

        // Oversized (> 64 KiB) allocation + LIFO rewind on dealloc.
        let big = Layout::from_size_align(80 * 1024, 4096).unwrap();
        let p1 = unsafe { heap.alloc(big) };
        assert!(!p1.is_null());
        assert_eq!((p1 as usize) % 4096, 0);
        assert_eq!(heap.bytes_used(), 80 * 1024);
        unsafe {
            heap.dealloc(p1, big);
        }
        assert_eq!(heap.bytes_used(), 0);
        assert_eq!(heap.bytes_committed(), 0);

        // Realloc within same class stays in-place; growing across classes preserves bytes.
        let l1 = Layout::from_size_align(20, 8).unwrap();
        let a = unsafe { heap.alloc(l1) };
        assert!(!a.is_null());
        unsafe {
            ptr::copy_nonoverlapping(b"0123456789abcdefghij".as_ptr(), a, 20);
        }
        let b = unsafe { heap.realloc(a, l1, 32) };
        assert_eq!(b, a, "same 32-byte size class should realloc in-place");

        let l2 = Layout::from_size_align(32, 8).unwrap();
        let c = unsafe { heap.realloc(b, l2, 128) };
        assert!(!c.is_null());
        assert_ne!(c, b);
        let preserved = unsafe { core::slice::from_raw_parts(c, 20) };
        assert_eq!(preserved, b"0123456789abcdefghij");
        unsafe {
            heap.dealloc(c, Layout::from_size_align(128, 8).unwrap());
        }
        assert_eq!(heap.bytes_used(), 0);
    }

    #[test]
    fn exhaustion_returns_null_cleanly() {
        let (_backing, heap) = make_heap::<4096>();
        let big = Layout::from_size_align(8192, 8).unwrap();
        assert!(unsafe { heap.alloc(big) }.is_null());
        assert_eq!(heap.bytes_used(), 0);
    }

    #[test]
    fn oversized_non_lifo_128k_cycles_reuse_without_bumping_cursor() {
        // Heap is only 512 KiB; 24 cycles of 128 KiB would be 3 MiB if leaking!
        let (_backing, heap) = make_heap::<{ 512 * 1024 }>();
        let l128 = Layout::from_size_align(128 * 1024, 1).unwrap();

        let mut a = unsafe { heap.alloc(l128) };
        let mut b = unsafe { heap.alloc(l128) };
        assert!(!a.is_null() && !b.is_null());
        assert_eq!((a as usize) % LARGE_BLOCK_ALIGN, 0);
        assert_eq!((b as usize) % LARGE_BLOCK_ALIGN, 0);

        let committed = heap.bytes_committed();
        assert_eq!(committed, 256 * 1024);

        // Repeatedly free the OLDER block first (non-LIFO!) and re-allocate 128 KiB.
        for round in 0u8..24 {
            unsafe {
                ptr::write_bytes(a, round.wrapping_add(1), 128 * 1024);
                ptr::write_bytes(b, round.wrapping_add(0x80), 128 * 1024);
                // Free `a` while `b` sits at the bump tip -> must recycle via large_free_list.
                heap.dealloc(a, l128);
            }
            assert_eq!(heap.bytes_used(), 128 * 1024);
            // Verify `b` remained intact.
            let b_slice = unsafe { core::slice::from_raw_parts(b, 128 * 1024) };
            assert!(b_slice.iter().all(|&x| x == round.wrapping_add(0x80)));

            let c = unsafe { heap.alloc(l128) };
            assert!(!c.is_null());
            assert_eq!(
                heap.bytes_committed(),
                committed,
                "out-of-order 128 KiB cycle must reuse large free-list without bumping cursor"
            );
            // Swap so the other block becomes the older non-LIFO block next round.
            a = b;
            b = c;
        }

        // Free both out of order (older first, then tip) -> coalescing must rewind cursor to 0!
        unsafe {
            heap.dealloc(a, l128);
            heap.dealloc(b, l128);
        }
        assert_eq!(heap.bytes_used(), 0);
        assert_eq!(heap.bytes_committed(), 0);

        // Also test splitting a 256 KiB freed block into two 128 KiB allocations.
        let l256 = Layout::from_size_align(256 * 1024, 4096).unwrap();
        let big = unsafe { heap.alloc(l256) };
        let anchor = unsafe { heap.alloc(l128) };
        assert!(!big.is_null() && !anchor.is_null());
        let committed_split = heap.bytes_committed();
        assert_eq!(committed_split, 384 * 1024);

        unsafe { heap.dealloc(big, l256) };
        let s1 = unsafe { heap.alloc(l128) };
        let s2 = unsafe { heap.alloc(l128) };
        assert!(!s1.is_null() && !s2.is_null());
        assert_eq!(heap.bytes_committed(), committed_split);

        unsafe {
            heap.dealloc(s1, l128);
            heap.dealloc(s2, l128);
            heap.dealloc(anchor, l128);
        }
        assert_eq!(heap.bytes_used(), 0);
        assert_eq!(heap.bytes_committed(), 0);
    }

    #[test]
    fn anon_range_add_sqe_encoding() {
        let sqe = anon_range_add_sqe(0x1000_0000, 0x0040_0000, 77);
        assert_eq!(sqe.opcode, opcode::OP_ANON_RANGE_ADD);
        assert_eq!(sqe.cap_or_grant, CapId::SELF_DOMAIN.raw());
        assert_eq!(sqe.user_data, 77);
        assert_eq!(sqe.args, [0x1000_0000, 0x0040_0000, 0, 0]);
    }
}
