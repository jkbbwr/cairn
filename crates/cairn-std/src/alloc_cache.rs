//! Per-VCore cache-line-isolated small-object magazine cache and runtime hooks for
//! [`crate::alloc_heap::DemandZeroHeap`].
//!
//! Each VCore indexes into a dedicated 128-byte-aligned [`VCoreMagazine`] slot via
//! a pluggable lock-free function pointer hook ([`set_vcore_slot_fn`]). On the fast
//! path, small allocations (`16` ..= `2048` bytes) pop from and push to the owning
//! VCore's magazine with **zero** global lock acquisitions and zero cross-core cache
//! line contention.
//!
//! Safety under arbitrary thread counts (`slot >= MAX_CACHE_SLOTS` hash collisions)
//! and reentrancy (e.g. signal/trap handlers) is guaranteed by a non-blocking
//! per-magazine `AtomicBool` try-lock: if a magazine is momentarily busy, callers
//! immediately fall back to the central heap lock without spinning or nesting locks.

use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

/// Number of cache-line-isolated per-VCore magazine slots.
///
/// Must remain a power of two so `slot & (MAX_CACHE_SLOTS - 1)` compiles to a
/// single bitwise AND instruction.
pub const MAX_CACHE_SLOTS: usize = 32;

/// Number of hot small-object size classes cached per VCore (`16` ..= `2048` bytes).
pub const NUM_CACHE_CLASSES: usize = 8;

/// Largest small-object size class cached in per-VCore magazines (`2048` bytes).
pub const MAX_CACHE_CLASS_SIZE: usize = 1 << (4 + NUM_CACHE_CLASSES - 1);

/// Number of spin iterations on the central heap lock before invoking the
/// registered contention-yield hook.
pub(crate) const SPIN_YIELD_THRESHOLD: u32 = 64;

/// Intrusive free-list node stored inside idle blocks (`>= 16` bytes, naturally aligned).
#[repr(C)]
pub(crate) struct FreeNode {
    pub(crate) next: *mut FreeNode,
}

/// Non-empty (or empty) singly-linked batch of same-class [`FreeNode`]s with O(1) splice.
pub(crate) struct NodeChain {
    pub(crate) head: *mut FreeNode,
    pub(crate) tail: *mut FreeNode,
    pub(crate) count: usize,
}

impl NodeChain {
    pub(crate) const EMPTY: Self = Self {
        head: ptr::null_mut(),
        tail: ptr::null_mut(),
        count: 0,
    };
}

/// Returns how many blocks to fetch from the central heap on a magazine miss
/// (1 returned immediately to the caller, up to `N - 1` cached in the magazine).
#[inline]
pub(crate) const fn refill_batch_size(class_idx: usize) -> usize {
    if class_idx < 4 {
        // 16, 32, 64, 128 bytes
        8
    } else {
        // 256, 512, 1024, 2048 bytes
        4
    }
}

/// Returns the per-class block count that triggers a half-bin flush back to the
/// central heap, bounding per-VCore memory hoarding under producer/consumer traffic.
#[inline]
pub(crate) const fn high_water_mark(class_idx: usize) -> usize {
    if class_idx < 4 {
        // 16, 32, 64, 128 bytes -> flushes 12 blocks
        24
    } else {
        // 256, 512, 1024, 2048 bytes -> flushes 8 blocks
        16
    }
}

// ---------------------------------------------------------------------------
// Pluggable VCore-slot & contention-yield atomic function-pointer hooks
// ---------------------------------------------------------------------------

static VCORE_SLOT_FN: AtomicPtr<()> = AtomicPtr::new(ptr::null_mut());
static CONTENTION_YIELD_FN: AtomicPtr<()> = AtomicPtr::new(ptr::null_mut());

const _: () = {
    assert!(core::mem::size_of::<fn() -> usize>() == core::mem::size_of::<*mut ()>());
    assert!(core::mem::size_of::<fn()>() == core::mem::size_of::<*mut ()>());
    assert!(MAX_CACHE_SLOTS.is_power_of_two());
    assert!(MAX_CACHE_CLASS_SIZE == 2048);
};

/// Registers the lock-free function returning the calling VCore's magazine slot index.
///
/// Defaults to slot `0` until registered (for example by `cairn::rt` wiring its
/// single-instruction TLS VCore ID lookup). Returned values `>= MAX_CACHE_SLOTS`
/// are safely sharded modulo [`MAX_CACHE_SLOTS`].
#[inline]
pub fn set_vcore_slot_fn(f: fn() -> usize) {
    VCORE_SLOT_FN.store(f as *mut (), Ordering::Release);
}

/// Resets the VCore-slot hook back to the default (always returning slot `0`).
#[inline]
pub fn clear_vcore_slot_fn() {
    VCORE_SLOT_FN.store(ptr::null_mut(), Ordering::Release);
}

/// Registers the yield callback invoked when spinning on the central heap lock
/// exceeds [`SPIN_YIELD_THRESHOLD`] iterations (e.g. preempted lock holder).
#[inline]
pub fn set_contention_yield_fn(f: fn()) {
    CONTENTION_YIELD_FN.store(f as *mut (), Ordering::Release);
}

/// Resets the contention-yield hook back to a plain `core::hint::spin_loop()`.
#[inline]
pub fn clear_contention_yield_fn() {
    CONTENTION_YIELD_FN.store(ptr::null_mut(), Ordering::Release);
}

#[inline]
pub(crate) fn current_vcore_slot() -> usize {
    let raw = VCORE_SLOT_FN.load(Ordering::Acquire);
    if raw.is_null() {
        0
    } else {
        // SAFETY: `VCORE_SLOT_FN` is only ever written with a valid `fn() -> usize`
        // via `set_vcore_slot_fn` (or null via `clear_vcore_slot_fn`).
        let f: fn() -> usize = unsafe { core::mem::transmute(raw) };
        f()
    }
}

#[inline]
pub(crate) fn contention_yield() {
    let raw = CONTENTION_YIELD_FN.load(Ordering::Acquire);
    if raw.is_null() {
        core::hint::spin_loop();
    } else {
        // SAFETY: `CONTENTION_YIELD_FN` is only ever written with a valid `fn()`
        // via `set_contention_yield_fn` (or null via `clear_contention_yield_fn`).
        let f: fn() = unsafe { core::mem::transmute(raw) };
        f();
    }
}

// ---------------------------------------------------------------------------
// Per-VCore 128-byte cache-line-aligned small-object magazine
// ---------------------------------------------------------------------------

struct MagazineBins {
    heads: [*mut FreeNode; NUM_CACHE_CLASSES],
    counts: [u16; NUM_CACHE_CLASSES],
}

impl MagazineBins {
    const fn new() -> Self {
        Self {
            heads: [ptr::null_mut(); NUM_CACHE_CLASSES],
            counts: [0u16; NUM_CACHE_CLASSES],
        }
    }
}

/// Outcome of a non-blocking fast-path pop from a [`VCoreMagazine`].
pub(crate) enum PopResult {
    /// Popped a cached block directly from the local magazine (0 global locks).
    Hit(*mut u8),
    /// Magazine was uncontended, but the bin for this size class was empty.
    Empty,
    /// Magazine was busy (slot collision or reentrancy); fall back to central heap.
    Contended,
}

/// Outcome of a non-blocking fast-path push into a [`VCoreMagazine`].
pub(crate) enum PushResult {
    /// Pushed into the local magazine below high-water mark (0 global locks).
    Cached,
    /// Pushed and detached a half-bin chain to flush back to the central heap.
    Flush(NodeChain),
    /// Magazine was busy (slot collision or reentrancy); fall back to central heap.
    Contended,
}

struct MagazineGuard<'a> {
    mag: &'a VCoreMagazine,
}

impl<'a> MagazineGuard<'a> {
    #[inline]
    fn bins_mut(&mut self) -> &mut MagazineBins {
        // SAFETY: Holding `mag.busy == true` grants exclusive mutable access to `mag.bins`.
        unsafe { &mut *self.mag.bins.get() }
    }
}

impl Drop for MagazineGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.mag.busy.store(false, Ordering::Release);
    }
}

/// Single-VCore small-object magazine fitting in exactly one 128-byte cache line
/// (eliminating false sharing on both 64-byte x86/ARM and 128-byte Apple/Neoverse CPUs).
#[repr(C, align(128))]
pub(crate) struct VCoreMagazine {
    busy: AtomicBool,
    cached_bytes: AtomicUsize,
    bins: UnsafeCell<MagazineBins>,
}

// SAFETY: `bins` is only accessed while holding `busy` with Acquire/Release ordering;
// `cached_bytes` is atomic for lock-free snapshot reads in `bytes_used()`.
unsafe impl Sync for VCoreMagazine {}

const _: () = {
    assert!(core::mem::align_of::<VCoreMagazine>() == 128);
    assert!(core::mem::size_of::<VCoreMagazine>() == 128);
};

impl VCoreMagazine {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            cached_bytes: AtomicUsize::new(0),
            bins: UnsafeCell::new(MagazineBins::new()),
        }
    }

    #[inline]
    fn try_lock(&self) -> Option<MagazineGuard<'_>> {
        // Strong CAS avoids spurious LL/SC failures on AArch64 so an uncontended
        // per-VCore magazine never falls back unnecessarily.
        if self
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(MagazineGuard { mag: self })
        } else {
            None
        }
    }

    /// Returns the total idle bytes currently cached in this magazine.
    #[inline]
    pub(crate) fn cached_bytes(&self) -> usize {
        self.cached_bytes.load(Ordering::Acquire)
    }

    /// Attempts a fast-path pop for `idx` (`< NUM_CACHE_CLASSES`).
    #[inline]
    pub(crate) fn try_pop(&self, idx: usize, class_size: usize) -> PopResult {
        let Some(mut guard) = self.try_lock() else {
            return PopResult::Contended;
        };
        let bins = guard.bins_mut();
        let head = bins.heads[idx];
        if head.is_null() {
            return PopResult::Empty;
        }
        // SAFETY: `head` was previously pushed from a valid block of `class_size >= 16`
        // aligned to `class_size >= align_of::<FreeNode>()`.
        let next = unsafe { (*head).next };
        bins.heads[idx] = next;
        bins.counts[idx] = bins.counts[idx].saturating_sub(1);

        // Exclusive access via `busy`, so plain load + store avoids an extra atomic RMW.
        let cur = self.cached_bytes.load(Ordering::Relaxed);
        self.cached_bytes
            .store(cur.saturating_sub(class_size), Ordering::Release);

        PopResult::Hit(head as *mut u8)
    }

    /// Attempts to deposit a freshly refilled `chain` into bin `idx`.
    ///
    /// Returns `Err(chain)` if the magazine is busy or already at/above its high-water
    /// mark so the caller can return `chain` to the central heap without leaking blocks.
    #[inline]
    pub(crate) fn try_deposit(
        &self,
        idx: usize,
        class_size: usize,
        chain: NodeChain,
    ) -> Result<(), NodeChain> {
        if chain.count == 0 || chain.head.is_null() {
            return Ok(());
        }
        let Some(mut guard) = self.try_lock() else {
            return Err(chain);
        };
        let bins = guard.bins_mut();
        if (bins.counts[idx] as usize) >= high_water_mark(idx) {
            return Err(chain);
        }

        // SAFETY: `chain` is a valid non-empty list whose tail is exclusively owned.
        unsafe {
            (*chain.tail).next = bins.heads[idx];
        }
        bins.heads[idx] = chain.head;
        bins.counts[idx] = bins.counts[idx].saturating_add(chain.count as u16);

        let cur = self.cached_bytes.load(Ordering::Relaxed);
        self.cached_bytes.store(
            cur.saturating_add(chain.count.saturating_mul(class_size)),
            Ordering::Release,
        );
        Ok(())
    }

    /// Attempts a fast-path push of `node` into bin `idx`, detaching a half-bin
    /// [`NodeChain`] if the bin reaches its high-water mark.
    #[inline]
    pub(crate) fn try_push(&self, idx: usize, class_size: usize, node: *mut FreeNode) -> PushResult {
        let Some(mut guard) = self.try_lock() else {
            return PushResult::Contended;
        };
        let bins = guard.bins_mut();

        // SAFETY: `node` is an exclusively owned freed block of `class_size >= 16`.
        unsafe {
            (*node).next = bins.heads[idx];
        }
        bins.heads[idx] = node;
        bins.counts[idx] = bins.counts[idx].saturating_add(1);

        let count = bins.counts[idx] as usize;
        if count >= high_water_mark(idx) {
            let flush_n = count / 2;
            let head = bins.heads[idx];
            let mut tail = head;
            for _ in 1..flush_n {
                // SAFETY: Bin holds `count >= flush_n` valid linked nodes.
                tail = unsafe { (*tail).next };
            }
            // SAFETY: `tail` is the `flush_n`-th valid node in the list.
            let remaining = unsafe { (*tail).next };
            unsafe {
                (*tail).next = ptr::null_mut();
            }
            bins.heads[idx] = remaining;
            bins.counts[idx] = (count - flush_n) as u16;

            let cur = self.cached_bytes.load(Ordering::Relaxed);
            let updated = cur
                .saturating_add(class_size)
                .saturating_sub(flush_n.saturating_mul(class_size));
            self.cached_bytes.store(updated, Ordering::Release);

            PushResult::Flush(NodeChain {
                head,
                tail,
                count: flush_n,
            })
        } else {
            let cur = self.cached_bytes.load(Ordering::Relaxed);
            self.cached_bytes
                .store(cur.saturating_add(class_size), Ordering::Release);
            PushResult::Cached
        }
    }

    /// Non-blocking OOM scavenge: steals 1 cached block of class `idx` if available.
    #[inline]
    pub(crate) fn try_steal_one(&self, idx: usize, class_size: usize) -> *mut u8 {
        match self.try_pop(idx, class_size) {
            PopResult::Hit(ptr) => ptr,
            PopResult::Empty | PopResult::Contended => ptr::null_mut(),
        }
    }

    /// Non-blocking drain of an entire size-class bin for [`crate::DemandZeroHeap::flush_caches`].
    pub(crate) fn try_drain_class(&self, idx: usize, class_size: usize) -> Option<NodeChain> {
        let mut guard = self.try_lock()?;
        let bins = guard.bins_mut();
        let count = bins.counts[idx] as usize;
        let head = bins.heads[idx];
        if count == 0 || head.is_null() {
            return None;
        }
        let mut tail = head;
        for _ in 1..count {
            // SAFETY: Bin holds `count` valid linked nodes.
            let next = unsafe { (*tail).next };
            if next.is_null() {
                break;
            }
            tail = next;
        }
        unsafe {
            (*tail).next = ptr::null_mut();
        }
        bins.heads[idx] = ptr::null_mut();
        bins.counts[idx] = 0;

        let cur = self.cached_bytes.load(Ordering::Relaxed);
        self.cached_bytes.store(
            cur.saturating_sub(count.saturating_mul(class_size)),
            Ordering::Release,
        );
        Some(NodeChain { head, tail, count })
    }

    /// Acquires this magazine and discards all cached pointers without dereferencing
    /// backing memory (used during [`crate::DemandZeroHeap::init`] and `reset`).
    pub(crate) fn reset_blocking(&self) {
        let mut spins: u32 = 0;
        while self
            .busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            loop {
                spins = spins.wrapping_add(1);
                if spins >= SPIN_YIELD_THRESHOLD {
                    spins = 0;
                    contention_yield();
                } else {
                    core::hint::spin_loop();
                }
                if !self.busy.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
        let mut guard = MagazineGuard { mag: self };
        let bins = guard.bins_mut();
        bins.heads = [ptr::null_mut(); NUM_CACHE_CLASSES];
        bins.counts = [0u16; NUM_CACHE_CLASSES];
        self.cached_bytes.store(0, Ordering::Release);
    }
}
