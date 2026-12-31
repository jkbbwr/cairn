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
//! cursor, with a **per-VCore lock-free small-object magazine cache** (`16` ..= `2048`
//! bytes, [`MAX_CACHE_SLOTS`] 128-byte cache-line-aligned slots) eliminating central
//! lock contention on hot `Vec`/`String`/`Box` allocations. Oversized allocations
//! (`> 64 KiB`) are page-aligned (`>= 4 KiB`) and tracked in an inline address-sorted
//! coalescing free-list (with splitting on reuse and bump-cursor rewind when the tail
//! frees), so out-of-order large deallocations are immediately recycled instead of leaking.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use cairn_abi::{CapId, Sqe, opcode};
use cairn_rt::SystemRing;

pub use crate::alloc_cache::{
    MAX_CACHE_CLASS_SIZE, MAX_CACHE_SLOTS, NUM_CACHE_CLASSES, clear_contention_yield_fn,
    clear_vcore_slot_fn, set_contention_yield_fn, set_vcore_slot_fn,
};
use crate::alloc_cache::{
    FreeNode, NodeChain, PopResult, PushResult, SPIN_YIELD_THRESHOLD, VCoreMagazine,
    contention_yield, current_vcore_slot, refill_batch_size,
};

/// Canonical virtual base address for Cairn userspace demand-zero heaps (`128 GiB`).
///
/// Placed cleanly above ELF/stack/DMA/initrd/PIE-ASLR (`< 4 GiB`), kernel `AUTO_VA_BASE`
/// (`4 GiB`), and `RING_VA_POOL_BASE` (`64 GiB`), while remaining strictly below `MAX_USER_VA_END`
/// (`256 GiB`, compatible with `aarch64`, `x86_64`, and `riscv64` Sv39).
pub const DEFAULT_HEAP_BASE_VA: usize = 0x0000_0020_0000_0000;

/// Default demand-zero virtual address reservation (`4 GiB`).
///
/// Untouched pages consume **zero** physical frames and **zero** leaf page tables; actual
/// physical memory usage is bounded solely by the domain's kernel `MemoryQuota` capability.
pub const DEFAULT_HEAP_VA_SIZE: usize = 4 * 1024 * 1024 * 1024;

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
            if addr.is_multiple_of(req_align) && block_size >= req_size {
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
        if addr < self.base || addr >= self.end || !addr.is_multiple_of(LARGE_BLOCK_ALIGN) {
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

    fn reset_keep_region(&mut self) {
        self.cursor = self.base;
        self.live_bytes = 0;
        self.free_lists = [ptr::null_mut(); NUM_SIZE_CLASSES];
        self.large_free_list = ptr::null_mut();
    }

    #[inline]
    fn alloc_class_single(&mut self, idx: usize, class_size: usize) -> *mut u8 {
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
    }

    /// Allocates 1 block for immediate return plus up to `max_count - 1` extra blocks
    /// chained for deposit into a per-VCore magazine.
    fn refill_batch(
        &mut self,
        idx: usize,
        class_size: usize,
        max_count: usize,
    ) -> (*mut u8, NodeChain) {
        if self.base == 0 || max_count == 0 {
            return (ptr::null_mut(), NodeChain::EMPTY);
        }

        let first = self.alloc_class_single(idx, class_size);
        if first.is_null() {
            return (ptr::null_mut(), NodeChain::EMPTY);
        }

        let mut head: *mut FreeNode = ptr::null_mut();
        let mut tail: *mut FreeNode = ptr::null_mut();
        let mut count: usize = 0;

        for _ in 1..max_count {
            let blk = self.alloc_class_single(idx, class_size);
            if blk.is_null() {
                break;
            }
            let node = blk as *mut FreeNode;
            // SAFETY: `blk` was allocated from class `idx` (`>= 16` bytes, naturally aligned).
            unsafe {
                (*node).next = head;
            }
            if tail.is_null() {
                tail = node;
            }
            head = node;
            count += 1;
        }

        (first, NodeChain { head, tail, count })
    }

    /// Returns a chain of same-class blocks flushed from a per-VCore magazine in O(1).
    fn return_batch(&mut self, idx: usize, class_size: usize, chain: NodeChain) {
        if chain.count == 0 || chain.head.is_null() || self.base == 0 {
            return;
        }
        // SAFETY: `chain` contains `chain.count` valid, exclusively owned blocks of
        // `class_size` from this heap.
        unsafe {
            (*chain.tail).next = self.free_lists[idx];
        }
        self.free_lists[idx] = chain.head;
        self.live_bytes = self
            .live_bytes
            .saturating_sub(chain.count.saturating_mul(class_size));
    }

    fn alloc_layout(&mut self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        if size == 0 || self.base == 0 {
            return ptr::null_mut();
        }

        if let Some((idx, class_size)) = size_class_for(layout) {
            self.alloc_class_single(idx, class_size)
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

/// Read-mostly initialization flag isolated on its own 128-byte cache line so
/// fast-path checks never contend with central lock traffic.
#[repr(C, align(128))]
struct InitFlag(AtomicBool);

/// Central heap spinlock and metadata isolated on its own 128-byte-aligned region.
#[repr(C, align(128))]
struct GlobalState {
    lock: AtomicBool,
    inner: UnsafeCell<HeapInner>,
}

/// Demand-zero segregated-free-list heap allocator with lock-free per-VCore
/// small-object magazine caches designed for Cairn OS multi-VCore domains.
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
    initialized: InitFlag,
    global: GlobalState,
    magazines: [VCoreMagazine; MAX_CACHE_SLOTS],
}

// SAFETY: Central `HeapInner` state is exclusively accessed while holding
// `global.lock` with Acquire/Release ordering, and each `VCoreMagazine` is
// independently `Sync` via its non-blocking `AtomicBool` guard.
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
            initialized: InitFlag(AtomicBool::new(false)),
            global: GlobalState {
                lock: AtomicBool::new(false),
                inner: UnsafeCell::new(HeapInner::new()),
            },
            magazines: [const { VCoreMagazine::new() }; MAX_CACHE_SLOTS],
        }
    }

    /// Registers the lock-free function returning the calling VCore's magazine slot index.
    #[inline]
    pub fn set_vcore_slot_fn(f: fn() -> usize) {
        set_vcore_slot_fn(f);
    }

    /// Registers the contention-yield callback invoked when spinning on the central
    /// heap lock exceeds [`SPIN_YIELD_THRESHOLD`] iterations.
    #[inline]
    pub fn set_contention_yield_fn(f: fn()) {
        set_contention_yield_fn(f);
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut HeapInner) -> R) -> R {
        let mut spins: u32 = 0;
        while self
            .global
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // TTAS: spin on shared read-only loads while held, yielding after
            // `SPIN_YIELD_THRESHOLD` iterations so a preempted holder can run.
            loop {
                spins = spins.wrapping_add(1);
                if spins >= SPIN_YIELD_THRESHOLD {
                    spins = 0;
                    contention_yield();
                } else {
                    core::hint::spin_loop();
                }
                if !self.global.lock.load(Ordering::Relaxed) {
                    break;
                }
            }
        }

        struct UnlockGuard<'a>(&'a AtomicBool);
        impl Drop for UnlockGuard<'_> {
            #[inline]
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }

        let _guard = UnlockGuard(&self.global.lock);
        // SAFETY: Spinlock provides exclusive mutable access to `self.global.inner`.
        let inner = unsafe { &mut *self.global.inner.get() };
        f(inner)
    }

    #[cold]
    fn scavenge_one(&self, skip_slot: usize, idx: usize, class_size: usize) -> *mut u8 {
        for offset in 1..MAX_CACHE_SLOTS {
            let slot = (skip_slot + offset) & (MAX_CACHE_SLOTS - 1);
            let ptr = self.magazines[slot].try_steal_one(idx, class_size);
            if !ptr.is_null() {
                return ptr;
            }
        }
        self.magazines[skip_slot].try_steal_one(idx, class_size)
    }

    /// Configures the active heap backing region `[base_va, base_va + size_bytes)`.
    ///
    /// Clears all per-VCore magazines and central free-lists without touching any byte
    /// inside `[base_va, base_va + size_bytes)`, preserving lazy demand-zero faulting.
    ///
    /// # Safety
    /// - `[base_va, base_va + size_bytes)` must be valid, exclusively owned writable
    ///   (or kernel-authorized demand-zero) virtual memory for the lifetime of all
    ///   subsequent allocations from this heap.
    /// - Must not be called concurrently with allocations or while live allocations
    ///   from a previous region are still in use.
    pub unsafe fn init(&self, base_va: usize, size_bytes: usize) {
        self.initialized.0.store(false, Ordering::SeqCst);
        for mag in &self.magazines {
            mag.reset_blocking();
        }
        self.with_lock(|inner| {
            inner.reset(base_va, size_bytes);
            self.initialized
                .0
                .store(inner.base != 0, Ordering::Release);
        });
    }

    /// Resets the heap back to an empty state over its currently configured backing
    /// region, clearing all per-VCore magazines and central free-lists without
    /// touching backing memory.
    ///
    /// # Safety
    /// - Must not be called concurrently with allocations or while live allocations
    ///   from this heap are still in use.
    pub unsafe fn reset(&self) {
        self.initialized.0.store(false, Ordering::SeqCst);
        for mag in &self.magazines {
            mag.reset_blocking();
        }
        self.with_lock(|inner| {
            inner.reset_keep_region();
            self.initialized
                .0
                .store(inner.base != 0, Ordering::Release);
        });
    }

    /// Drains all idle blocks from per-VCore magazines back into the central free-lists.
    ///
    /// Safe to call concurrently with active allocations; any magazine momentarily
    /// held by another VCore is skipped without blocking.
    pub fn flush_caches(&self) {
        if !self.initialized.0.load(Ordering::Acquire) {
            return;
        }
        for mag in &self.magazines {
            for idx in 0..NUM_CACHE_CLASSES {
                let class_size = 1usize << (MIN_CLASS_SHIFT as usize + idx);
                if let Some(chain) = mag.try_drain_class(idx, class_size) {
                    self.with_lock(|inner| inner.return_batch(idx, class_size, chain));
                }
            }
        }
    }

    /// Registers Cairn's default lazy demand-zero virtual address reservation
    /// (`[DEFAULT_HEAP_BASE_VA .. +DEFAULT_HEAP_VA_SIZE)`) via `OP_ANON_RANGE_ADD` and
    /// activates this heap. Physical memory remains governed by the domain's `MemoryQuota`.
    pub fn init_default(&self, sys: &mut SystemRing) -> Result<(), i64> {
        self.init_via_system_ring(
            sys,
            DEFAULT_HEAP_BASE_VA,
            DEFAULT_HEAP_VA_SIZE,
            0x4845_4150_0000_0001,
        )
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

    /// Returns the number of currently live allocated bytes (including size-class rounding),
    /// excluding idle blocks cached in per-VCore magazines.
    #[inline]
    pub fn bytes_used(&self) -> usize {
        self.with_lock(|inner| {
            let mut cached: usize = 0;
            for mag in &self.magazines {
                cached = cached.saturating_add(mag.cached_bytes());
            }
            inner.live_bytes.saturating_sub(cached)
        })
    }

    /// Returns the total idle bytes currently held across all per-VCore small-object magazines.
    #[inline]
    pub fn bytes_cached(&self) -> usize {
        let mut cached: usize = 0;
        for mag in &self.magazines {
            cached = cached.saturating_add(mag.cached_bytes());
        }
        cached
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
        if layout.size() == 0 {
            return ptr::null_mut();
        }

        if let Some((idx, class_size)) = size_class_for(layout)
            && idx < NUM_CACHE_CLASSES
        {
            let slot = current_vcore_slot() & (MAX_CACHE_SLOTS - 1);
            let mag = &self.magazines[slot];
            match mag.try_pop(idx, class_size) {
                PopResult::Hit(ptr) => return ptr,
                PopResult::Empty => {
                    if !self.initialized.0.load(Ordering::Acquire) {
                        return ptr::null_mut();
                    }
                    let batch = refill_batch_size(idx);
                    let (first, extra) =
                        self.with_lock(|inner| inner.refill_batch(idx, class_size, batch));
                    if !first.is_null() {
                        if extra.count > 0
                            && let Err(returned) = mag.try_deposit(idx, class_size, extra)
                        {
                            self.with_lock(|inner| inner.return_batch(idx, class_size, returned));
                        }
                        return first;
                    }
                    return self.scavenge_one(slot, idx, class_size);
                }
                PopResult::Contended => {
                    let ptr = self.with_lock(|inner| inner.alloc_layout(layout));
                    if !ptr.is_null() {
                        return ptr;
                    }
                    return self.scavenge_one(slot, idx, class_size);
                }
            }
        }

        self.with_lock(|inner| inner.alloc_layout(layout))
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 || !self.initialized.0.load(Ordering::Acquire) {
            return;
        }

        if let Some((idx, class_size)) = size_class_for(layout)
            && idx < NUM_CACHE_CLASSES
        {
            let slot = current_vcore_slot() & (MAX_CACHE_SLOTS - 1);
            let mag = &self.magazines[slot];
            match mag.try_push(idx, class_size, ptr as *mut FreeNode) {
                PushResult::Cached => return,
                PushResult::Flush(chain) => {
                    self.with_lock(|inner| inner.return_batch(idx, class_size, chain));
                    return;
                }
                PushResult::Contended => {
                    self.with_lock(|inner| inner.dealloc_layout(ptr, layout));
                    return;
                }
            }
        }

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

        // Fast path 1: same segregated size class requires zero copy or pointer movement.
        let old_sc = size_class_for(layout);
        let new_sc = size_class_for(new_layout);
        if let (Some((old_idx, _)), Some((new_idx, _))) = (old_sc, new_sc)
            && old_idx == new_idx
        {
            return ptr;
        }

        // Fast path 2: oversized (> 64 KiB) allocation whose page-rounded block size and
        // alignment requirement did not change — no copy or lock needed.
        if old_sc.is_none()
            && new_sc.is_none()
            && let (Some((old_sz, old_align)), Some((new_sz, new_align))) =
                (large_alloc_params(layout), large_alloc_params(new_layout))
            && old_sz == new_sz
            && new_align <= old_align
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
    use crate::alloc_cache::high_water_mark;
    use core::cell::Cell;
    use core::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::boxed::Box;
    use std::sync::{Arc, Barrier, RwLock, mpsc};
    use std::thread;
    use std::time::Duration;
    use std::vec::Vec;

    /// Serializes tests that install custom global VCore-slot / contention-yield hooks
    /// against tests that expect the default slot-0 behavior.
    static HOOK_LOCK: RwLock<()> = RwLock::new(());

    std::thread_local! {
        static TEST_VCORE_SLOT: Cell<usize> = const { Cell::new(0) };
    }

    fn tls_vcore_slot() -> usize {
        TEST_VCORE_SLOT.with(Cell::get)
    }

    struct HookResetGuard;
    impl Drop for HookResetGuard {
        fn drop(&mut self) {
            clear_vcore_slot_fn();
            clear_contention_yield_fn();
        }
    }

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

    struct SharedHeap {
        _backing: Vec<u8>,
        heap: DemandZeroHeap,
    }

    // SAFETY: `SharedHeap` keeps `_backing` alive and never reallocates it while
    // `heap` (which is `Sync`) serves allocations out of its 4096-byte aligned interior.
    unsafe impl Send for SharedHeap {}
    unsafe impl Sync for SharedHeap {}

    fn make_shared_heap(size_bytes: usize) -> Arc<SharedHeap> {
        let mut backing = std::vec![0u8; size_bytes + LARGE_BLOCK_ALIGN];
        let raw_base = backing.as_mut_ptr() as usize;
        let aligned_base = align_up(raw_base, LARGE_BLOCK_ALIGN).unwrap();
        let heap = DemandZeroHeap::new();
        unsafe {
            heap.init(aligned_base, size_bytes);
        }
        Arc::new(SharedHeap {
            _backing: backing,
            heap,
        })
    }

    #[test]
    fn uninitialized_heap_returns_null_and_zero_stats() {
        let _hl = HOOK_LOCK.read().unwrap();
        let heap = DemandZeroHeap::new();
        assert_eq!(heap.bytes_used(), 0);
        assert_eq!(heap.bytes_cached(), 0);
        assert_eq!(heap.bytes_committed(), 0);
        assert_eq!(heap.bytes_capacity(), 0);
        let layout = Layout::from_size_align(32, 8).unwrap();
        let p = unsafe { heap.alloc(layout) };
        assert!(p.is_null());
    }

    #[test]
    fn init_does_not_touch_backing_memory() {
        let _hl = HOOK_LOCK.read().unwrap();
        let mut backing = Box::new(AlignedBacking([0xA5u8; 8192]));
        let heap = DemandZeroHeap::new();
        let base = backing.0.as_mut_ptr() as usize;
        unsafe {
            heap.init(base, 8192);
        }
        assert_eq!(heap.bytes_capacity(), 8192);
        assert_eq!(heap.bytes_used(), 0);
        assert_eq!(heap.bytes_cached(), 0);
        assert_eq!(heap.bytes_committed(), 0);
        // Backing bytes remain untouched until an allocation actually writes to them.
        assert!(backing.0.iter().all(|&b| b == 0xA5));
    }

    #[test]
    fn alloc_dealloc_reuse_across_size_classes_and_alignments() {
        let _hl = HOOK_LOCK.read().unwrap();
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
        // from the segregated free-lists / magazines with zero additional bump commitment.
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
                "expected 100% free-list/magazine reuse with zero bump growth"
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
        let _hl = HOOK_LOCK.read().unwrap();
        let (_backing, heap) = make_heap::<{ 256 * 1024 }>();

        // Oversized (> 64 KiB) allocation + LIFO rewind on dealloc.
        let big = Layout::from_size_align(80 * 1024, 4096).unwrap();
        let p1 = unsafe { heap.alloc(big) };
        assert!(!p1.is_null());
        assert_eq!((p1 as usize) % 4096, 0);
        assert_eq!(heap.bytes_used(), 80 * 1024);
        assert_eq!(heap.bytes_cached(), 0);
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
        let _hl = HOOK_LOCK.read().unwrap();
        let (_backing, heap) = make_heap::<4096>();
        let big = Layout::from_size_align(8192, 8).unwrap();
        assert!(unsafe { heap.alloc(big) }.is_null());
        assert_eq!(heap.bytes_used(), 0);
    }

    #[test]
    fn oversized_non_lifo_128k_cycles_reuse_without_bumping_cursor() {
        let _hl = HOOK_LOCK.read().unwrap();
        // Heap is only 512 KiB; 24 cycles of 128 KiB would be 3 MiB if leaking.
        let (_backing, heap) = make_heap::<{ 512 * 1024 }>();
        let l128 = Layout::from_size_align(128 * 1024, 1).unwrap();

        let mut a = unsafe { heap.alloc(l128) };
        let mut b = unsafe { heap.alloc(l128) };
        assert!(!a.is_null() && !b.is_null());
        assert_eq!((a as usize) % LARGE_BLOCK_ALIGN, 0);
        assert_eq!((b as usize) % LARGE_BLOCK_ALIGN, 0);

        let committed = heap.bytes_committed();
        assert_eq!(committed, 256 * 1024);

        // Repeatedly free the older block first (non-LIFO) and re-allocate 128 KiB.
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

        // Free both out of order (older first, then tip) -> coalescing must rewind cursor to 0.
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

    #[test]
    fn magazine_batch_refill_flush_and_bytes_used_accuracy() {
        let _hl = HOOK_LOCK.read().unwrap();
        let (_backing, heap) = make_heap::<{ 256 * 1024 }>();

        // 64-byte class (idx = 2): refill_batch = 8, high_water = 24 (flushes 12).
        let layout = Layout::from_size_align(64, 8).unwrap();
        let (idx, class_size) = size_class_for(layout).unwrap();
        assert_eq!(class_size, 64);
        let batch = refill_batch_size(idx);
        let hwm = high_water_mark(idx);
        assert_eq!(batch, 8);
        assert_eq!(hwm, 24);

        // First allocation refills a batch of `batch` blocks: 1 live, `batch - 1` cached.
        let mut ptrs = Vec::new();
        let first = unsafe { heap.alloc(layout) };
        assert!(!first.is_null());
        ptrs.push(first);
        assert_eq!(heap.bytes_used(), class_size);
        assert_eq!(heap.bytes_cached(), (batch - 1) * class_size);
        let committed_after_refill = heap.bytes_committed();

        // Next `batch - 1` allocations hit the magazine directly with zero bump growth.
        for i in 1..batch {
            let p = unsafe { heap.alloc(layout) };
            assert!(!p.is_null());
            ptrs.push(p);
            assert_eq!(heap.bytes_committed(), committed_after_refill);
            assert_eq!(heap.bytes_used(), (i + 1) * class_size);
            assert_eq!(heap.bytes_cached(), (batch - 1 - i) * class_size);
        }
        assert_eq!(heap.bytes_cached(), 0);

        // Allocate up to `hwm + 4` total live blocks so freeing triggers a high-water flush.
        let total = hwm + 4;
        while ptrs.len() < total {
            let p = unsafe { heap.alloc(layout) };
            assert!(!p.is_null());
            ptrs.push(p);
        }
        assert_eq!(heap.bytes_used(), total * class_size);

        // Free blocks one-by-one; verify `bytes_used()` is exact at every step and
        // `bytes_cached()` drops by half when hitting `high_water_mark`.
        let mut saw_flush = false;
        let mut prev_cached = heap.bytes_cached();
        for (freed, p) in ptrs.into_iter().enumerate() {
            unsafe {
                heap.dealloc(p, layout);
            }
            let remaining = total - (freed + 1);
            assert_eq!(heap.bytes_used(), remaining * class_size);
            let now_cached = heap.bytes_cached();
            if now_cached < prev_cached {
                saw_flush = true;
                assert_eq!(now_cached, (hwm - hwm / 2) * class_size);
            }
            prev_cached = now_cached;
        }
        assert!(saw_flush, "expected high-water mark flush during dealloc burst");
        assert_eq!(heap.bytes_used(), 0);
        assert!(heap.bytes_cached() > 0);

        // Explicit flush drains all remaining magazine entries back to central free-lists.
        heap.flush_caches();
        assert_eq!(heap.bytes_cached(), 0);
        assert_eq!(heap.bytes_used(), 0);
    }

    #[test]
    fn reset_clears_magazines_and_allows_clean_reuse() {
        let _hl = HOOK_LOCK.read().unwrap();
        let (_backing, heap) = make_heap::<{ 128 * 1024 }>();

        // Populate both small magazines and oversized/uncached paths.
        let small = Layout::from_size_align(128, 16).unwrap();
        let medium = Layout::from_size_align(4096, 4096).unwrap();
        let p_small = unsafe { heap.alloc(small) };
        let p_med = unsafe { heap.alloc(medium) };
        assert!(!p_small.is_null() && !p_med.is_null());
        assert!(heap.bytes_cached() > 0);
        assert!(heap.bytes_committed() > 0);

        unsafe {
            heap.dealloc(p_small, small);
            heap.dealloc(p_med, medium);
        }
        assert_eq!(heap.bytes_used(), 0);
        assert!(heap.bytes_cached() > 0);

        // Reset must clear every magazine and rewind committed back to 0, preserving capacity.
        unsafe {
            heap.reset();
        }
        assert_eq!(heap.bytes_used(), 0);
        assert_eq!(heap.bytes_cached(), 0);
        assert_eq!(heap.bytes_committed(), 0);
        assert_eq!(heap.bytes_capacity(), 128 * 1024);

        // Subsequent allocations start fresh from the beginning of the backing region.
        let p2 = unsafe { heap.alloc(small) };
        assert!(!p2.is_null());
        assert_eq!(p2, p_small, "expected bump cursor to restart at backing base");
        unsafe {
            ptr::write_bytes(p2, 0x5A, 128);
            heap.dealloc(p2, small);
        }
        assert_eq!(heap.bytes_used(), 0);
    }

    #[test]
    fn alignment_and_large_class_bypass_checks() {
        let _hl = HOOK_LOCK.read().unwrap();
        let (_backing, heap) = make_heap::<{ 512 * 1024 }>();

        // Uncached classes (>= 4096 bytes) must bypass per-VCore magazines completely.
        for &size in &[4096usize, 8192, 65536, 96 * 1024] {
            let layout = Layout::from_size_align(size, 64).unwrap();
            let p = unsafe { heap.alloc(layout) };
            assert!(!p.is_null());
            assert_eq!((p as usize) % layout.align(), 0);
            assert_eq!(heap.bytes_cached(), 0, "size {size} should bypass magazine");
            unsafe {
                heap.dealloc(p, layout);
            }
            assert_eq!(heap.bytes_cached(), 0);
            assert_eq!(heap.bytes_used(), 0);
        }

        // Strict alignment check across powers of two (including size < align).
        let mut live = Vec::new();
        for shift in 0..=13u32 {
            let align = 1usize << shift;
            let layout = Layout::from_size_align(1, align).unwrap();
            let p = unsafe { heap.alloc(layout) };
            assert!(!p.is_null(), "alloc failed for align={align}");
            assert_eq!((p as usize) % align, 0, "misaligned for align={align}");
            unsafe {
                *p = (shift as u8).wrapping_add(1);
            }
            live.push((p, layout));
        }
        for (p, layout) in live {
            unsafe {
                heap.dealloc(p, layout);
            }
        }
        assert_eq!(heap.bytes_used(), 0);
    }

    #[test]
    fn contention_yield_hook_is_called_under_lock_contention() {
        let _hl = HOOK_LOCK.write().unwrap();
        let _reset = HookResetGuard;

        static YIELD_CALLS: AtomicUsize = AtomicUsize::new(0);
        fn count_yield() {
            YIELD_CALLS.fetch_add(1, AtomicOrdering::Relaxed);
            thread::yield_now();
        }
        YIELD_CALLS.store(0, AtomicOrdering::SeqCst);
        set_contention_yield_fn(count_yield);

        let shared = make_shared_heap(64 * 1024);
        let entered = Arc::new(Barrier::new(2));

        let s2 = Arc::clone(&shared);
        let b2 = Arc::clone(&entered);
        let waiter = thread::spawn(move || {
            b2.wait();
            // 4096 B bypasses the magazine and contends directly on `global.lock`.
            let layout = Layout::from_size_align(4096, 4096).unwrap();
            let p = unsafe { s2.heap.alloc(layout) };
            assert!(!p.is_null());
            unsafe {
                s2.heap.dealloc(p, layout);
            }
        });

        shared.heap.with_lock(|_inner| {
            entered.wait();
            // Hold lock briefly so the waiter exceeds `SPIN_YIELD_THRESHOLD` iterations.
            thread::sleep(Duration::from_millis(5));
        });

        waiter.join().unwrap();
        assert!(
            YIELD_CALLS.load(AtomicOrdering::Relaxed) > 0,
            "expected contention yield hook to fire while global lock was held"
        );
        assert_eq!(shared.heap.bytes_used(), 0);
    }

    #[test]
    fn multithreaded_8_vcores_mixed_alloc_verify_dealloc_stress() {
        let _hl = HOOK_LOCK.write().unwrap();
        let _reset = HookResetGuard;

        set_vcore_slot_fn(tls_vcore_slot);
        set_contention_yield_fn(thread::yield_now);

        const NUM_THREADS: usize = 8;
        const ITERS_PER_THREAD: usize = 2_000;
        const WINDOW: usize = 32;

        let shared = make_shared_heap(8 * 1024 * 1024);
        let barrier = Arc::new(Barrier::new(NUM_THREADS));

        let mut handles = Vec::with_capacity(NUM_THREADS);
        for tid in 0..NUM_THREADS {
            let s = Arc::clone(&shared);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                TEST_VCORE_SLOT.with(|c| c.set(tid));
                b.wait();

                // Deterministic per-thread PRNG (xorshift64*).
                let mut rng = 0x9E37_79B9_7F4A_7C15u64 ^ ((tid as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
                let mut next_rand = || -> u64 {
                    rng ^= rng >> 12;
                    rng ^= rng << 25;
                    rng ^= rng >> 27;
                    rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
                };

                let sizes: [usize; 14] = [
                    8, 16, 24, 32, 48, 64, 128, 256, 512, 1024, 2048, 4096, 16384, 73728,
                ];
                let aligns: [usize; 5] = [1, 8, 16, 64, 4096];

                let mut live: Vec<(*mut u8, Layout, u8)> = Vec::with_capacity(WINDOW);

                for iter in 0..ITERS_PER_THREAD {
                    let r = next_rand() as usize;
                    // Bias ~85% toward hot cached small sizes, ~15% toward medium/large sizes.
                    let size = if (r & 7) == 0 {
                        sizes[11 + (r % 3)]
                    } else {
                        sizes[r % 11]
                    };
                    let align = if size >= 4096 {
                        aligns[r % aligns.len()]
                    } else {
                        aligns[r % 4]
                    };
                    let layout = Layout::from_size_align(size, align).unwrap();

                    let ptr = unsafe { s.heap.alloc(layout) };
                    assert!(
                        !ptr.is_null(),
                        "tid={tid} iter={iter} OOM for size={size} align={align}"
                    );
                    assert_eq!((ptr as usize) % align, 0, "misaligned pointer");

                    let tag = ((tid as u8) << 5) ^ ((iter as u8).wrapping_add(1));
                    unsafe {
                        ptr::write_bytes(ptr, tag, size);
                    }

                    // Occasionally exercise `realloc` across size classes.
                    let (final_ptr, final_layout) = if (iter & 31) == 0 && size <= 1024 {
                        let new_size = size * 2;
                        let new_layout = Layout::from_size_align(new_size, align).unwrap();
                        let grown = unsafe { s.heap.realloc(ptr, layout, new_size) };
                        assert!(!grown.is_null());
                        assert_eq!((grown as usize) % align, 0);
                        let prefix = unsafe { core::slice::from_raw_parts(grown, size) };
                        assert!(prefix.iter().all(|&b| b == tag), "realloc corrupted prefix");
                        unsafe {
                            ptr::write_bytes(grown, tag, new_size);
                        }
                        (grown, new_layout)
                    } else {
                        (ptr, layout)
                    };

                    live.push((final_ptr, final_layout, tag));

                    if live.len() >= WINDOW {
                        let victim = (next_rand() as usize) % live.len();
                        let (p, l, expected) = live.swap_remove(victim);
                        let slice = unsafe { core::slice::from_raw_parts(p, l.size()) };
                        assert!(
                            slice.iter().all(|&b| b == expected),
                            "memory corruption detected on tid={tid} iter={iter}"
                        );
                        unsafe {
                            s.heap.dealloc(p, l);
                        }
                    }
                }

                // Verify and release all remaining live allocations.
                for (p, l, expected) in live {
                    let slice = unsafe { core::slice::from_raw_parts(p, l.size()) };
                    assert!(
                        slice.iter().all(|&b| b == expected),
                        "memory corruption detected at teardown on tid={tid}"
                    );
                    unsafe {
                        s.heap.dealloc(p, l);
                    }
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(shared.heap.bytes_used(), 0);
    }

    #[test]
    fn slot_overflow_and_hash_collision_contention_safety() {
        let _hl = HOOK_LOCK.write().unwrap();
        let _reset = HookResetGuard;

        set_vcore_slot_fn(tls_vcore_slot);
        set_contention_yield_fn(thread::yield_now);

        const NUM_THREADS: usize = 8;
        let shared = make_shared_heap(2 * 1024 * 1024);
        let barrier = Arc::new(Barrier::new(NUM_THREADS));

        let mut handles = Vec::with_capacity(NUM_THREADS);
        for tid in 0..NUM_THREADS {
            let s = Arc::clone(&shared);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                // Force all 8 threads to return `>= MAX_CACHE_SLOTS` and collide on slots 0 & 1.
                let colliding_slot = MAX_CACHE_SLOTS * (tid + 1) + (tid & 1);
                TEST_VCORE_SLOT.with(|c| c.set(colliding_slot));
                b.wait();

                let layout = Layout::from_size_align(64, 16).unwrap();
                let mut batch = Vec::with_capacity(16);
                for round in 0..500usize {
                    let tag = ((tid as u8) << 4) ^ (round as u8);
                    for _ in 0..16 {
                        let p = unsafe { s.heap.alloc(layout) };
                        assert!(!p.is_null());
                        assert_eq!((p as usize) % 16, 0);
                        unsafe {
                            ptr::write_bytes(p, tag, 64);
                        }
                        batch.push(p);
                    }
                    for p in batch.drain(..) {
                        let slice = unsafe { core::slice::from_raw_parts(p, 64) };
                        assert!(slice.iter().all(|&b| b == tag));
                        unsafe {
                            s.heap.dealloc(p, layout);
                        }
                    }
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(shared.heap.bytes_used(), 0);
    }

    #[test]
    fn cross_thread_producer_consumer_flush_prevents_heap_exhaustion() {
        let _hl = HOOK_LOCK.write().unwrap();
        let _reset = HookResetGuard;

        set_vcore_slot_fn(tls_vcore_slot);
        set_contention_yield_fn(thread::yield_now);

        // Tight 256 KiB heap; we transfer > 4 MiB of cumulative small allocations
        // from Producer (slot 0) to Consumer (slot 1) (16x heap size).
        // Without high-water flush & OOM scavenging this would exhaust immediately.
        let shared = make_shared_heap(256 * 1024);
        let (tx, rx) = mpsc::sync_channel::<(usize, Layout, u8)>(32);

        let consumer_heap = Arc::clone(&shared);
        let consumer = thread::spawn(move || {
            TEST_VCORE_SLOT.with(|c| c.set(1));
            let mut count = 0usize;
            while let Ok((addr, layout, tag)) = rx.recv() {
                let ptr = addr as *mut u8;
                let slice = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
                assert!(
                    slice.iter().all(|&b| b == tag),
                    "cross-thread payload corrupted at packet {count}"
                );
                unsafe {
                    consumer_heap.heap.dealloc(ptr, layout);
                }
                count += 1;
            }
            count
        });

        let producer_heap = Arc::clone(&shared);
        let producer = thread::spawn(move || {
            TEST_VCORE_SLOT.with(|c| c.set(0));
            let layouts = [
                Layout::from_size_align(64, 8).unwrap(),
                Layout::from_size_align(256, 16).unwrap(),
                Layout::from_size_align(512, 32).unwrap(),
                Layout::from_size_align(1024, 64).unwrap(),
            ];
            let total_packets = 10_000usize; // ~4.6 MiB cumulative
            for i in 0..total_packets {
                let layout = layouts[i % layouts.len()];
                let ptr = unsafe { producer_heap.heap.alloc(layout) };
                assert!(
                    !ptr.is_null(),
                    "heap exhausted at packet {i} despite consumer freeing (used={}, cached={}, committed={})",
                    producer_heap.heap.bytes_used(),
                    producer_heap.heap.bytes_cached(),
                    producer_heap.heap.bytes_committed(),
                );
                let tag = (i as u8).wrapping_mul(37).wrapping_add(1);
                unsafe {
                    ptr::write_bytes(ptr, tag, layout.size());
                }
                tx.send((ptr as usize, layout, tag)).unwrap();
            }
            drop(tx);
            total_packets
        });

        let sent = producer.join().unwrap();
        let recv = consumer.join().unwrap();
        assert_eq!(sent, recv);
        assert_eq!(shared.heap.bytes_used(), 0);
    }
}
