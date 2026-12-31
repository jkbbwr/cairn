use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::{RefCell, UnsafeCell};
use core::future::Future;
use core::pin::{Pin, pin};
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering, fence};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use cairn_abi::{CapId, errno};
use cairn_svc::{LifecycleMailbox, NetReadinessPage, lifecycle_flag};

use crate::error::{Error, Result};
use crate::rt::{
    MAX_VCORE_SLOTS, current_vcore_slot, has_vcore_local, lifecycle_mailbox, net_readiness,
    vcore_monotonic_ns_syscall, vcore_sleep_ns, with_vcore_sys,
};

/// Default `OP_WAIT_ANY` park horizon when waiting on capability events with no active timers.
const DEFAULT_PARK_TIMEOUT_NS: u64 = 5_000_000; // 5 ms

/// Shorter rotation slice when >3 distinct capabilities are waiting simultaneously so every
/// waiting capability is polled promptly across consecutive `OP_WAIT_ANY` ticks.
const CAP_ROTATE_TIMEOUT_NS: u64 = 1_000_000; // 1 ms

/// Unique identifier for a task scheduled on the Cairn Layer-0 async executor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(usize);

impl TaskId {
    /// Reserved identifier for the root future driven by [`block_on`].
    const ROOT: Self = Self(0);

    /// Raw numeric identifier of this task.
    #[inline]
    pub const fn raw(self) -> usize {
        self.0
    }
}

struct TaskSlot {
    future: Option<Pin<Box<dyn Future<Output = ()> + 'static>>>,
    queued: bool,
}

pub(super) struct TimerEntry {
    deadline_ns: u64,
    waker: Waker,
}

pub(super) struct CapWaitEntry {
    cap: CapId,
    waker: Waker,
}

pub(super) struct Executor {
    next_task_id: usize,
    next_timer_id: u64,
    next_cap_wait_id: u64,
    next_net_wait_id: u64,
    next_lifecycle_wait_id: u64,
    root_queued: bool,
    ready_queue: VecDeque<TaskId>,
    tasks: BTreeMap<usize, TaskSlot>,
    pub(super) timers: BTreeMap<u64, TimerEntry>,
    pub(super) cap_waits: BTreeMap<u64, CapWaitEntry>,
    completed_cap_waits: BTreeMap<u64, Result<()>>,
    /// Socket RX readiness waiters `(wait_id, conn_id, deadline_ns, waker)` stored flat
    /// (zero per-read `BTreeMap`/timer allocations on the async socket hot path).
    net_rx_waiters: Vec<(u64, u32, u64, Waker)>,
    /// Listener accept readiness waiters `(wait_id, waker)` stored flat.
    net_accept_waiters: Vec<(u64, Waker)>,
    /// Lifecycle event waiters `(wait_id, cancel_only, waker)` stored flat.
    lifecycle_waiters: Vec<(u64, bool, Waker)>,
    /// Rotating cursor across unique waiting capabilities so >3 concurrent `wait_cap` tasks never starve.
    cap_wait_cursor: usize,
    /// Virtual monotonic clock used only when running outside a live Cairn domain (e.g. host tests).
    sim_now_ns: u64,
}

impl Executor {
    const fn new() -> Self {
        Self {
            next_task_id: 1,
            next_timer_id: 1,
            next_cap_wait_id: 1,
            next_net_wait_id: 1,
            next_lifecycle_wait_id: 1,
            root_queued: false,
            ready_queue: VecDeque::new(),
            tasks: BTreeMap::new(),
            timers: BTreeMap::new(),
            cap_waits: BTreeMap::new(),
            completed_cap_waits: BTreeMap::new(),
            net_rx_waiters: Vec::new(),
            net_accept_waiters: Vec::new(),
            lifecycle_waiters: Vec::new(),
            cap_wait_cursor: 0,
            sim_now_ns: 0,
        }
    }

    /// Resets executor state and returns dropped collections so `BlockOnGuard::drop` can
    /// drop spawned task futures *after* releasing `EXECUTORS[slot].lock` (preventing
    /// self-deadlock when a task's `Sleep`/`WaitCap`/`WaitNetRx`/`NextEvent` `Drop` impl
    /// re-acquires the executor lock).
    fn reset_take_dropped(
        &mut self,
    ) -> (
        BTreeMap<usize, TaskSlot>,
        BTreeMap<u64, TimerEntry>,
        BTreeMap<u64, CapWaitEntry>,
        Vec<(u64, u32, u64, Waker)>,
        Vec<(u64, Waker)>,
        Vec<(u64, bool, Waker)>,
    ) {
        self.root_queued = false;
        self.ready_queue.clear();
        self.completed_cap_waits.clear();
        self.cap_wait_cursor = 0;
        self.sim_now_ns = 0;
        (
            core::mem::take(&mut self.tasks),
            core::mem::take(&mut self.timers),
            core::mem::take(&mut self.cap_waits),
            core::mem::take(&mut self.net_rx_waiters),
            core::mem::take(&mut self.net_accept_waiters),
            core::mem::take(&mut self.lifecycle_waiters),
        )
    }

    fn enqueue(&mut self, id: TaskId) {
        if id == TaskId::ROOT {
            if !self.root_queued {
                self.root_queued = true;
                self.ready_queue.push_back(TaskId::ROOT);
            }
            return;
        }
        if let Some(slot) = self.tasks.get_mut(&id.0)
            && !slot.queued
        {
            slot.queued = true;
            self.ready_queue.push_back(id);
        }
    }

    fn alloc_task_id(&mut self) -> TaskId {
        let mut id = self.next_task_id;
        if id == 0 {
            id = 1;
        }
        self.next_task_id = id.wrapping_add(1);
        if self.next_task_id == 0 {
            self.next_task_id = 1;
        }
        TaskId(id)
    }

    fn alloc_timer_id(&mut self) -> u64 {
        let id = self.next_timer_id;
        self.next_timer_id = id.wrapping_add(1).max(1);
        id
    }

    fn alloc_cap_wait_id(&mut self) -> u64 {
        let id = self.next_cap_wait_id;
        self.next_cap_wait_id = id.wrapping_add(1).max(1);
        id
    }

    fn alloc_net_wait_id(&mut self) -> u64 {
        let id = self.next_net_wait_id;
        self.next_net_wait_id = id.wrapping_add(1).max(1);
        id
    }

    fn alloc_lifecycle_wait_id(&mut self) -> u64 {
        let id = self.next_lifecycle_wait_id;
        self.next_lifecycle_wait_id = id.wrapping_add(1).max(1);
        id
    }

    fn has_net_waiters(&self) -> bool {
        !self.net_rx_waiters.is_empty() || !self.net_accept_waiters.is_empty()
    }

    /// Snapshots a lock-free readiness bitmask of all waiting `conn_id`s so `park_until_event`'s
    /// 512-iteration L1 spin never acquires `EXECUTORS[slot].lock` or allocates until a bit fires.
    fn net_wait_interest(
        &self,
        now_ns: u64,
    ) -> ([u64; cairn_svc::net::NET_READINESS_WORDS], bool, bool) {
        let mut mask = [0u64; cairn_svc::net::NET_READINESS_WORDS];
        let mut any_immediate = false;
        let max_bits = cairn_svc::net::NET_READINESS_WORDS * 64;
        for &(_, conn_id, deadline_ns, _) in &self.net_rx_waiters {
            if deadline_ns <= now_ns || (conn_id as usize) >= max_bits {
                any_immediate = true;
            } else {
                let idx = (conn_id as usize) / 64;
                let bit = (conn_id as usize) & 63;
                mask[idx] |= 1u64 << bit;
            }
        }
        (mask, !self.net_accept_waiters.is_empty(), any_immediate)
    }

    fn has_lifecycle_waiters(&self) -> bool {
        !self.lifecycle_waiters.is_empty()
    }

    fn take_ready_lifecycle_wakers(&mut self, mb: &LifecycleMailbox) -> Vec<Waker> {
        let mask = mb.pending_mask();
        if mask == 0 || self.lifecycle_waiters.is_empty() {
            return Vec::new();
        }
        let has_cancel = (mask & lifecycle_flag::CANCEL_MASK) != 0;
        let mut wakers = Vec::new();
        let mut i = 0;
        while i < self.lifecycle_waiters.len() {
            let cancel_only = self.lifecycle_waiters[i].1;
            if !cancel_only || has_cancel {
                let (_, _, w) = self.lifecycle_waiters.swap_remove(i);
                wakers.push(w);
            } else {
                i += 1;
            }
        }
        wakers
    }

    fn take_ready_net_wakers(&mut self, page: &NetReadinessPage, now_ns: u64) -> Vec<Waker> {
        let mut wakers = Vec::new();
        let mut i = 0;
        while i < self.net_rx_waiters.len() {
            let (_, conn_id, deadline_ns, _) = &self.net_rx_waiters[i];
            if page.is_rx_ready(*conn_id) || *deadline_ns <= now_ns {
                let (_, _, _, w) = self.net_rx_waiters.swap_remove(i);
                wakers.push(w);
            } else {
                i += 1;
            }
        }
        if !self.net_accept_waiters.is_empty() && page.is_accept_ready() {
            for (_, w) in self.net_accept_waiters.drain(..) {
                wakers.push(w);
            }
        }
        wakers
    }

    fn earliest_deadline(&self) -> Option<u64> {
        let t_min = self.timers.values().map(|t| t.deadline_ns).min();
        let r_min = self
            .net_rx_waiters
            .iter()
            .filter_map(|&(_, _, d, _)| (d != u64::MAX).then_some(d))
            .min();
        match (t_min, r_min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn take_expired_timer_wakers(&mut self, now_ns: u64) -> Vec<Waker> {
        let expired_ids: Vec<u64> = self
            .timers
            .iter()
            .filter_map(|(&id, entry)| (entry.deadline_ns <= now_ns).then_some(id))
            .collect();
        let mut wakers = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(entry) = self.timers.remove(&id) {
                wakers.push(entry.waker);
            }
        }
        wakers
    }

    #[cfg(test)]
    pub(super) fn collect_wait_caps(&mut self) -> ([CapId; 3], usize, bool) {
        self.collect_wait_caps_limit(3)
    }

    pub(super) fn collect_wait_caps_limit(&mut self, max_slots: usize) -> ([CapId; 3], usize, bool) {
        let mut unique: Vec<CapId> = Vec::new();
        for entry in self.cap_waits.values() {
            if entry.cap == CapId::INVALID {
                continue;
            }
            if !unique.contains(&entry.cap) {
                unique.push(entry.cap);
            }
        }
        if unique.is_empty() {
            self.cap_wait_cursor = 0;
            return ([CapId::INVALID; 3], 0, false);
        }

        let limit = max_slots.clamp(1, 3);
        let mut caps = [CapId::INVALID; 3];
        let total = unique.len();
        let start = self.cap_wait_cursor % total;
        let count = total.min(limit);
        for (i, slot) in caps.iter_mut().take(count).enumerate() {
            *slot = unique[(start + i) % total];
        }
        let has_more = total > limit;
        if has_more {
            self.cap_wait_cursor = (start + count) % total;
        } else {
            self.cap_wait_cursor = 0;
        }
        (caps, count, has_more)
    }

    fn complete_cap_waits_for(&mut self, cap: CapId, res: Result<()>) -> Vec<Waker> {
        let matched: Vec<u64> = self
            .cap_waits
            .iter()
            .filter_map(|(&id, entry)| (entry.cap == cap).then_some(id))
            .collect();
        let mut wakers = Vec::with_capacity(matched.len());
        for id in matched {
            if let Some(entry) = self.cap_waits.remove(&id) {
                self.completed_cap_waits.insert(id, res.clone());
                wakers.push(entry.waker);
            }
        }
        wakers
    }

    fn complete_all_cap_waits(&mut self, res: Result<()>) -> Vec<Waker> {
        let ids: Vec<u64> = self.cap_waits.keys().copied().collect();
        let mut wakers = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(entry) = self.cap_waits.remove(&id) {
                self.completed_cap_waits.insert(id, res.clone());
                wakers.push(entry.waker);
            }
        }
        wakers
    }
}

struct GlobalExecutor {
    lock: AtomicBool,
    cell: UnsafeCell<Executor>,
}

// SAFETY: Every access to `cell` is strictly serialized by `lock`, and `block_on` serializes
// execution so non-Send futures are created, polled, and dropped on the same execution thread.
unsafe impl Sync for GlobalExecutor {}

impl GlobalExecutor {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            cell: UnsafeCell::new(Executor::new()),
        }
    }
}

static EXECUTORS: [GlobalExecutor; MAX_VCORE_SLOTS] = [const { GlobalExecutor::new() }; MAX_VCORE_SLOTS];

/// Serializes `block_on` sessions per VCore slot (allowing multiple VCores to run independent
/// `block_on` event loops simultaneously while catching accidental nested `block_on` on one VCore).
static BLOCK_ON_ACTIVE: [AtomicBool; MAX_VCORE_SLOTS] = [const { AtomicBool::new(false) }; MAX_VCORE_SLOTS];

struct RemoteWakeQueue {
    pending: AtomicBool,
    lock: AtomicBool,
    ids: UnsafeCell<Vec<TaskId>>,
}

// SAFETY: Access to `ids` is strictly serialized by `lock`, and `lock` is never nested with
// `EXECUTORS[slot].lock` or held across user callbacks/syscalls.
unsafe impl Sync for RemoteWakeQueue {}

impl RemoteWakeQueue {
    const fn new() -> Self {
        Self {
            pending: AtomicBool::new(false),
            lock: AtomicBool::new(false),
            ids: UnsafeCell::new(Vec::new()),
        }
    }

    #[inline]
    fn has_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }

    #[inline]
    fn lock_guard(&self) -> RemoteQueueGuard<'_> {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        RemoteQueueGuard(&self.lock)
    }

    fn push(&self, id: TaskId) {
        let _guard = self.lock_guard();
        // SAFETY: `self.lock` guarantees exclusive access to `self.ids`.
        let ids = unsafe { &mut *self.ids.get() };
        if ids.last() != Some(&id) {
            ids.push(id);
        }
        self.pending.store(true, Ordering::Release);
    }

    fn drain_into(&self, dst: &mut Vec<TaskId>) {
        if !self.pending.load(Ordering::Acquire) {
            return;
        }
        let _guard = self.lock_guard();
        // SAFETY: `self.lock` guarantees exclusive access to `self.ids`.
        let ids = unsafe { &mut *self.ids.get() };
        if !ids.is_empty() {
            dst.append(ids);
        }
        self.pending.store(false, Ordering::Release);
    }

    fn clear(&self) {
        let _guard = self.lock_guard();
        // SAFETY: `self.lock` guarantees exclusive access to `self.ids`.
        let ids = unsafe { &mut *self.ids.get() };
        ids.clear();
        self.pending.store(false, Ordering::Release);
    }
}

struct RemoteQueueGuard<'a>(&'a AtomicBool);

impl Drop for RemoteQueueGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Per-VCore cross-VCore wake queues, strictly decoupled from `EXECUTORS[slot].lock` so a
/// sibling VCore can wake a task without ever contending on or deadlocking with the target
/// executor's internal lock.
static REMOTE_WAKES: [RemoteWakeQueue; MAX_VCORE_SLOTS] =
    [const { RemoteWakeQueue::new() }; MAX_VCORE_SLOTS];

#[cfg(test)]
host_std::thread_local! {
    static HOST_EXEC_SLOT: core::cell::Cell<usize> = const { core::cell::Cell::new(usize::MAX) };
}

#[cfg(test)]
mod host_park {
    use host_std::sync::{Condvar, Mutex, OnceLock};
    use host_std::time::{Duration, Instant};

    use super::{MAX_VCORE_SLOTS, REMOTE_WAKES};

    struct SlotPark {
        notified: Mutex<bool>,
        cv: Condvar,
    }

    static PARKS: OnceLock<[SlotPark; MAX_VCORE_SLOTS]> = OnceLock::new();

    fn parks() -> &'static [SlotPark; MAX_VCORE_SLOTS] {
        PARKS.get_or_init(|| {
            core::array::from_fn(|_| SlotPark {
                notified: Mutex::new(false),
                cv: Condvar::new(),
            })
        })
    }

    pub(super) fn notify(slot: usize) {
        let p = &parks()[slot.min(MAX_VCORE_SLOTS - 1)];
        let mut flag = p.notified.lock().unwrap();
        *flag = true;
        p.cv.notify_one();
    }

    pub(super) fn clear(slot: usize) {
        let p = &parks()[slot.min(MAX_VCORE_SLOTS - 1)];
        *p.notified.lock().unwrap() = false;
    }

    pub(super) fn wait(slot: usize) -> bool {
        let idx = slot.min(MAX_VCORE_SLOTS - 1);
        let p = &parks()[idx];
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut flag = p.notified.lock().unwrap();
        loop {
            if REMOTE_WAKES[idx].has_pending() {
                *flag = false;
                return true;
            }
            *flag = false;
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = p.cv.wait_timeout(flag, deadline - now).unwrap();
            flag = guard;
        }
    }
}

#[inline]
fn current_executor_slot() -> Option<usize> {
    #[cfg(test)]
    {
        if has_vcore_local() {
            return Some(current_vcore_slot().min(MAX_VCORE_SLOTS - 1));
        }
        let s = HOST_EXEC_SLOT.with(|c| c.get());
        (s < MAX_VCORE_SLOTS).then_some(s)
    }
    #[cfg(not(test))]
    {
        Some(current_vcore_slot().min(MAX_VCORE_SLOTS - 1))
    }
}

#[inline]
fn active_slot() -> usize {
    current_executor_slot().unwrap_or(0)
}

/// Drains all cross-VCore remote wakeups queued for `slot` into its executor's `ready_queue`.
/// Returns `true` if at least one task was enqueued from the remote queue.
fn drain_remote_wakes(slot: usize) -> bool {
    let idx = slot.min(MAX_VCORE_SLOTS - 1);
    if !REMOTE_WAKES[idx].has_pending() {
        return false;
    }
    let mut pending = Vec::new();
    REMOTE_WAKES[idx].drain_into(&mut pending);
    if pending.is_empty() {
        return false;
    }
    with_executor_slot(idx, |exec| {
        for id in pending {
            exec.enqueue(id);
        }
    });
    true
}

fn with_executor_slot<R>(slot: usize, f: impl FnOnce(&mut Executor) -> R) -> R {
    let g = &EXECUTORS[slot.min(MAX_VCORE_SLOTS - 1)];
    while g
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    struct Guard<'a>(&'a AtomicBool);
    impl Drop for Guard<'_> {
        #[inline]
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _guard = Guard(&g.lock);
    // SAFETY: `g.lock` guarantees exclusive access for the lifetime of `_guard`.
    let exec = unsafe { &mut *g.cell.get() };
    f(exec)
}

pub(super) fn with_executor<R>(f: impl FnOnce(&mut Executor) -> R) -> R {
    with_executor_slot(active_slot(), f)
}

#[inline]
fn has_live_runtime() -> bool {
    has_vcore_local()
}

/// Returns current monotonic time in nanoseconds (live Ring-0 vDSO/syscall clock inside a Cairn
/// domain, or deterministic virtual time during host unit tests).
#[inline]
pub(super) fn current_time_ns() -> u64 {
    if let Some(now) = crate::rt::read_vdso_mono_ns() {
        return now;
    }
    if has_vcore_local() {
        vcore_monotonic_ns_syscall()
    } else {
        with_executor(|exec| exec.sim_now_ns)
    }
}

#[inline]
fn encode_waker_token(slot: usize, id: TaskId) -> usize {
    ((slot & 0xFF) << 56) | (id.0 & 0x00FF_FFFF_FFFF_FFFF)
}

fn wake_encoded(token: usize) {
    let slot = ((token >> 56) & 0xFF).min(MAX_VCORE_SLOTS - 1);
    let id = TaskId(token & 0x00FF_FFFF_FFFF_FFFF);
    if current_executor_slot() == Some(slot) {
        with_executor_slot(slot, |exec| exec.enqueue(id));
        return;
    }
    // Cross-VCore wake with strict Dekker ordering:
    // 1. Push TaskId into the target slot's decoupled remote wake queue (never locks target's Executor).
    // 2. SeqCst fence orders the push before `OP_VCORE_WAKE` against the target's `drain_active_bitmap()`.
    // 3. Signal the target VCore via `OP_VCORE_WAKE(slot)` (or host Condvar in unit tests).
    REMOTE_WAKES[slot].push(id);
    fence(Ordering::SeqCst);
    #[cfg(target_os = "none")]
    if has_vcore_local() {
        crate::rt::wake_vcore(slot);
    }
    #[cfg(test)]
    host_park::notify(slot);
}

const TASK_WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(
    |data| RawWaker::new(data, &TASK_WAKER_VTABLE),
    |data| wake_encoded(data.addr()),
    |data| wake_encoded(data.addr()),
    |_data| {},
);

fn make_waker(slot: usize, id: TaskId) -> Waker {
    let raw = RawWaker::new(
        ptr::without_provenance(encode_waker_token(slot, id)),
        &TASK_WAKER_VTABLE,
    );
    // SAFETY: `TASK_WAKER_VTABLE` encodes the opaque `(slot, TaskId)` integer with no dereference.
    unsafe { Waker::from_raw(raw) }
}

struct BlockOnGuard {
    slot: usize,
    #[cfg(test)]
    prev_host_slot: usize,
}

impl BlockOnGuard {
    fn acquire() -> Self {
        #[cfg(test)]
        {
            if has_vcore_local() {
                let slot = current_vcore_slot().min(MAX_VCORE_SLOTS - 1);
                if BLOCK_ON_ACTIVE[slot]
                    .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_err()
                {
                    panic!("cairn::task::block_on cannot be called re-entrantly on the same VCore");
                }
                REMOTE_WAKES[slot].clear();
                return Self {
                    slot,
                    prev_host_slot: usize::MAX,
                };
            }
            // Host multi-threaded tests: allocate any free slot in `1..MAX_VCORE_SLOTS` so
            // multiple threads can run independent `block_on` executors concurrently (while
            // slot 0 remains undisturbed for post-`block_on` assertions).
            let slot = loop {
                let mut acquired = None;
                for s in 1..MAX_VCORE_SLOTS {
                    if BLOCK_ON_ACTIVE[s]
                        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
                    {
                        acquired = Some(s);
                        break;
                    }
                }
                if let Some(s) = acquired {
                    break s;
                }
                host_std::thread::yield_now();
            };
            REMOTE_WAKES[slot].clear();
            host_park::clear(slot);
            let prev_host_slot = HOST_EXEC_SLOT.with(|c| c.replace(slot));
            Self {
                slot,
                prev_host_slot,
            }
        }
        #[cfg(not(test))]
        {
            let slot = current_vcore_slot().min(MAX_VCORE_SLOTS - 1);
            if BLOCK_ON_ACTIVE[slot]
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                panic!("cairn::task::block_on cannot be called re-entrantly on the same VCore");
            }
            REMOTE_WAKES[slot].clear();
            Self { slot }
        }
    }
}

impl Drop for BlockOnGuard {
    fn drop(&mut self) {
        let dropped = with_executor_slot(self.slot, |exec| exec.reset_take_dropped());
        // Drop spawned task futures and waiters OUTSIDE `EXECUTORS[slot].lock` so any
        // future `Drop` impl (`Sleep`, `WaitCap`, `WaitNetRx`, `NextEvent`, etc.) can
        // safely acquire the executor lock without self-deadlocking.
        drop(dropped);
        REMOTE_WAKES[self.slot].clear();
        #[cfg(test)]
        {
            host_park::clear(self.slot);
            HOST_EXEC_SLOT.with(|c| c.set(self.prev_host_slot));
        }
        BLOCK_ON_ACTIVE[self.slot].store(false, Ordering::Release);
    }
}

/// Park the executor until a remote wakeup, lifecycle event, socket readiness event, timer,
/// or capability becomes ready.
fn park_until_event() {
    let slot = active_slot();

    // Fast check: drain any cross-VCore wakeups that arrived while polling.
    if drain_remote_wakes(slot) {
        return;
    }

    // 0. Check lock-free `LifecycleMailbox` first.
    if let Some(mb) = lifecycle_mailbox() {
        let ready = with_executor_slot(slot, |exec| exec.take_ready_lifecycle_wakers(mb));
        if !ready.is_empty() {
            for w in ready {
                w.wake();
            }
            return;
        }
    }

    // 1. Check lock-free socket readiness bitmap.
    let now = current_time_ns();
    if let Some(page) = net_readiness() {
        let ready = with_executor_slot(slot, |exec| exec.take_ready_net_wakers(page, now));
        if !ready.is_empty() {
            for w in ready {
                w.wake();
            }
            return;
        }
    }

    // 2. Check if any timers have already expired.
    let expired = with_executor_slot(slot, |exec| exec.take_expired_timer_wakers(now));
    if !expired.is_empty() {
        for w in expired {
            w.wake();
        }
        return;
    }

    let (
        next_deadline,
        wait_caps,
        user_cap_count,
        has_more_caps,
        has_net_wait,
        net_rx_mask,
        want_net_accept,
        net_immediate,
        has_lifecycle_wait,
    ) = with_executor_slot(slot, |exec| {
        // Reserve 1 of the 3 `OP_WAIT_ANY` slots for `CapId::SELF_SYSTEM_RING` so cross-VCore
        // `OP_VCORE_WAKE`, `net-svc` doorbells, and `LifecycleMailbox` wakeups are never masked
        // even when 3 or more distinct user capabilities are awaiting concurrently.
        let (caps, count, has_more) = exec.collect_wait_caps_limit(2);
        let has_net = exec.has_net_waiters();
        let (rx_mask, want_acc, imm) = if has_net {
            exec.net_wait_interest(now)
        } else {
            ([0u64; cairn_svc::net::NET_READINESS_WORDS], false, false)
        };
        (
            exec.earliest_deadline(),
            caps,
            count,
            has_more,
            has_net,
            rx_mask,
            want_acc,
            imm,
            exec.has_lifecycle_waiters(),
        )
    });

    if has_live_runtime() {
        // Short lock-free spin on `NetReadinessPage` catches cross-core
        // `net-svc` replies without acquiring `EXECUTORS[slot].lock` or allocating until a bit fires.
        let armed_net_page = if has_net_wait { net_readiness() } else { None };
        let active_mb = if has_lifecycle_wait {
            lifecycle_mailbox()
        } else {
            None
        };
        if let Some(page) = armed_net_page {
            for iter in 0..512u32 {
                if drain_remote_wakes(slot) {
                    return;
                }
                let mut net_hit = (iter == 0 && net_immediate)
                    || (want_net_accept && page.is_accept_ready());
                if !net_hit {
                    for (w, &m) in net_rx_mask.iter().enumerate() {
                        if m != 0 && (page.rx_ready[w].load(Ordering::Acquire) & m) != 0 {
                            net_hit = true;
                            break;
                        }
                    }
                }
                if net_hit {
                    let ready = with_executor_slot(slot, |exec| exec.take_ready_net_wakers(page, now));
                    if !ready.is_empty() {
                        for w in ready {
                            w.wake();
                        }
                        return;
                    }
                }
                if let Some(mb) = active_mb
                    && mb.has_pending()
                {
                    let ready_lc =
                        with_executor_slot(slot, |exec| exec.take_ready_lifecycle_wakers(mb));
                    if !ready_lc.is_empty() {
                        for w in ready_lc {
                            w.wake();
                        }
                        return;
                    }
                }
                core::hint::spin_loop();
            }
        }

        // Drain System CQ FIRST and clear edge-triggered `ActiveBitmap` bits SECOND on THIS
        // VCore's dedicated ring BEFORE Dekker checking remote wakeups, ready tasks,
        // `LifecycleMailbox`, and arming `NetReadinessPage`, so a wakeup arriving between the
        // two can never leave an `ActiveBitmap` bit latched at 1 with an empty System CQ.
        let _ = with_vcore_sys(|sys, vc| {
            let _ = sys.drain_cq(|_| {});
            vc.drain_active_bitmap();
        });

        // Strict Dekker barrier: pair with the SeqCst fence in `wake_encoded()` so either we
        // observe the remote wake in `REMOTE_WAKES[slot]` below (skipping `OP_WAIT_ANY`) OR the
        // remote VCore's `OP_VCORE_WAKE` sets our freshly drained ActiveBitmap bit.
        fence(Ordering::SeqCst);

        if drain_remote_wakes(slot)
            || with_executor_slot(slot, |exec| !exec.ready_queue.is_empty())
        {
            return;
        }

        // Dekker check on `LifecycleMailbox` after draining ActiveBitmap: if the supervisor
        // posted a lifecycle event before we cleared ActiveBitmap, handle it without parking.
        if let Some(mb) = active_mb
            && mb.has_pending()
        {
            let ready_lc = with_executor_slot(slot, |exec| exec.take_ready_lifecycle_wakers(mb));
            if !ready_lc.is_empty() {
                for w in ready_lc {
                    w.wake();
                }
                return;
            }
        }

        // Dekker arm on shared `NetReadinessPage` before entering Ring-0 `OP_WAIT_ANY`:
        // ensures `net-svc` rings our VCore-targeted doorbell on any subsequent packet or write.
        if let Some(page) = armed_net_page {
            page.arm_wait();
            let ready = with_executor_slot(slot, |exec| exec.take_ready_net_wakers(page, now));
            if !ready.is_empty() {
                page.disarm_wait();
                for w in ready {
                    w.wake();
                }
                return;
            }
        }

        let mut caps = wait_caps;
        let mut cap_count = user_cap_count;
        if cap_count < 3 && !caps[..cap_count].contains(&CapId::SELF_SYSTEM_RING) {
            caps[cap_count] = CapId::SELF_SYSTEM_RING;
            cap_count += 1;
        }

        let mut timeout_ns = match next_deadline {
            Some(deadline) => deadline.saturating_sub(now).max(1),
            None => DEFAULT_PARK_TIMEOUT_NS,
        };
        if has_more_caps {
            timeout_ns = timeout_ns.min(CAP_ROTATE_TIMEOUT_NS);
        }

        let wait_res = with_vcore_sys(|sys, vc| {
            let ud = vc.alloc_ud();
            let res = sys.wait_any(caps, timeout_ns, ud);
            let _ = sys.drain_cq(|_| {});
            vc.drain_active_bitmap();
            res
        });

        let mut woke_any_event = drain_remote_wakes(slot);
        if let Some(mb) = active_mb
            && mb.has_pending()
        {
            let ready_lc = with_executor_slot(slot, |exec| exec.take_ready_lifecycle_wakers(mb));
            if !ready_lc.is_empty() {
                woke_any_event = true;
                for w in ready_lc {
                    w.wake();
                }
            }
        }
        if let Some(page) = armed_net_page {
            page.disarm_wait();
            let wake_now = current_time_ns();
            let ready = with_executor_slot(slot, |exec| exec.take_ready_net_wakers(page, wake_now));
            if !ready.is_empty() {
                woke_any_event = true;
                for w in ready {
                    w.wake();
                }
            }
        }

        match wait_res {
            Some(Ok(mask)) => {
                let mut wakers = Vec::new();
                with_executor_slot(slot, |exec| {
                    for (i, &cap) in caps.iter().take(cap_count).enumerate() {
                        if (mask & (1u32 << i)) != 0 && cap != CapId::INVALID {
                            wakers.extend(exec.complete_cap_waits_for(cap, Ok(())));
                        }
                    }
                });
                if !wakers.is_empty() {
                    woke_any_event = true;
                    for w in wakers {
                        w.wake();
                    }
                }
            }
            Some(Err(e)) if e == errno::ERR_TIMEOUT || e == errno::ERR_AGAIN => {}
            Some(Err(e)) => {
                if user_cap_count > 0 {
                    let wakers = with_executor_slot(slot, |exec| {
                        exec.complete_all_cap_waits(Err(Error::Errno(e)))
                    });
                    if !wakers.is_empty() {
                        woke_any_event = true;
                        for w in wakers {
                            w.wake();
                        }
                    }
                }
            }
            None => {}
        }

        let after = current_time_ns();
        let expired_after = with_executor_slot(slot, |exec| exec.take_expired_timer_wakers(after));
        if !expired_after.is_empty() {
            for w in expired_after {
                w.wake();
            }
            return;
        }

        // Re-drain remote wakes one more time before handling a spurious self-ring wakeup.
        if drain_remote_wakes(slot) {
            return;
        }

        // If `OP_WAIT_ANY` returned `Ok` early with no ready tasks/caps/net/lifecycle/timers
        // (for instance a delayed `OP_VCORE_WAKE` for an already-polled task, or level-triggered
        // console RX on a System-tier VCore 0), retry `OP_WAIT_ANY` once after properly draining
        // CQ-then-ActiveBitmap. Never enter unbounded `vcore_sleep_ns(rem)` (which uses
        // `OP_TIMER_ARM` and is deaf to `wait_cap` and `OP_VCORE_WAKE`); cap any fallback backoff
        // to at most 1 ms and only when no user caps, net, or lifecycle waiters are active.
        if !woke_any_event
            && matches!(wait_res, Some(Ok(_)))
            && with_executor_slot(slot, |exec| exec.ready_queue.is_empty())
        {
            let retry_timeout = match next_deadline {
                Some(deadline) if after < deadline => {
                    let rem = deadline.saturating_sub(after).max(1);
                    if has_more_caps {
                        rem.min(CAP_ROTATE_TIMEOUT_NS)
                    } else {
                        rem
                    }
                }
                Some(_) => return,
                None => {
                    if has_more_caps {
                        CAP_ROTATE_TIMEOUT_NS
                    } else {
                        DEFAULT_PARK_TIMEOUT_NS
                    }
                }
            };

            let _ = with_vcore_sys(|sys, vc| {
                let _ = sys.drain_cq(|_| {});
                vc.drain_active_bitmap();
            });
            fence(Ordering::SeqCst);
            if drain_remote_wakes(slot)
                || with_executor_slot(slot, |exec| !exec.ready_queue.is_empty())
            {
                return;
            }
            if let Some(mb) = active_mb
                && mb.has_pending()
            {
                let ready_lc =
                    with_executor_slot(slot, |exec| exec.take_ready_lifecycle_wakers(mb));
                if !ready_lc.is_empty() {
                    for w in ready_lc {
                        w.wake();
                    }
                    return;
                }
            }
            if let Some(page) = armed_net_page {
                page.arm_wait();
                let check_now = current_time_ns();
                let ready =
                    with_executor_slot(slot, |exec| exec.take_ready_net_wakers(page, check_now));
                if !ready.is_empty() {
                    page.disarm_wait();
                    for w in ready {
                        w.wake();
                    }
                    return;
                }
            }

            let retry_res = with_vcore_sys(|sys, vc| {
                let ud = vc.alloc_ud();
                let res = sys.wait_any(caps, retry_timeout, ud);
                let _ = sys.drain_cq(|_| {});
                vc.drain_active_bitmap();
                res
            });

            let mut retry_woke = drain_remote_wakes(slot);
            if let Some(mb) = active_mb
                && mb.has_pending()
            {
                let ready_lc =
                    with_executor_slot(slot, |exec| exec.take_ready_lifecycle_wakers(mb));
                if !ready_lc.is_empty() {
                    retry_woke = true;
                    for w in ready_lc {
                        w.wake();
                    }
                }
            }
            if let Some(page) = armed_net_page {
                page.disarm_wait();
                let wake_now = current_time_ns();
                let ready =
                    with_executor_slot(slot, |exec| exec.take_ready_net_wakers(page, wake_now));
                if !ready.is_empty() {
                    retry_woke = true;
                    for w in ready {
                        w.wake();
                    }
                }
            }
            if let Some(Ok(mask)) = retry_res {
                let mut wakers = Vec::new();
                with_executor_slot(slot, |exec| {
                    for (i, &cap) in caps.iter().take(cap_count).enumerate() {
                        if (mask & (1u32 << i)) != 0 && cap != CapId::INVALID {
                            wakers.extend(exec.complete_cap_waits_for(cap, Ok(())));
                        }
                    }
                });
                if !wakers.is_empty() {
                    retry_woke = true;
                    for w in wakers {
                        w.wake();
                    }
                }
            }

            let after2 = current_time_ns();
            let expired2 =
                with_executor_slot(slot, |exec| exec.take_expired_timer_wakers(after2));
            if !expired2.is_empty() {
                for w in expired2 {
                    w.wake();
                }
                return;
            }

            if !retry_woke
                && matches!(retry_res, Some(Ok(_)))
                && user_cap_count == 0
                && !has_net_wait
                && !has_lifecycle_wait
                && !drain_remote_wakes(slot)
                && with_executor_slot(slot, |exec| exec.ready_queue.is_empty())
            {
                let backoff = match next_deadline {
                    Some(deadline) if after2 < deadline => {
                        deadline.saturating_sub(after2).min(CAP_ROTATE_TIMEOUT_NS)
                    }
                    Some(_) => 0,
                    None => CAP_ROTATE_TIMEOUT_NS,
                };
                if backoff > 0 {
                    vcore_sleep_ns(backoff);
                    let now3 = current_time_ns();
                    let expired3 =
                        with_executor_slot(slot, |exec| exec.take_expired_timer_wakers(now3));
                    for w in expired3 {
                        w.wake();
                    }
                }
            }
        }
        return;
    }

    // Host / test mode (no live Cairn runtime): advance virtual clock deterministically with
    // zero syscalls so unit tests complete in sub-millisecond wall-clock time.
    if let Some(deadline) = next_deadline {
        let wakers = with_executor_slot(slot, |exec| {
            if exec.sim_now_ns < deadline {
                exec.sim_now_ns = deadline;
            }
            let cur = exec.sim_now_ns;
            exec.take_expired_timer_wakers(cur)
        });
        for w in wakers {
            w.wake();
        }
        return;
    }

    if user_cap_count > 0 {
        let wakers = with_executor_slot(slot, |exec| exec.complete_all_cap_waits(Ok(())));
        for w in wakers {
            w.wake();
        }
        return;
    }

    #[cfg(test)]
    {
        if host_park::wait(slot) && drain_remote_wakes(slot) {
            return;
        }
    }

    panic!("cairn::task::block_on stalled with no ready tasks, timers, or capability waits");
}

/// Drive a root future and all spawned background tasks to completion on the Cairn executor.
///
/// Tasks are polled cooperatively in FIFO round-robin order. Whenever no tasks are immediately
/// runnable, the executor parks at 0% CPU via `OP_WAIT_ANY` (on live Cairn domains) or advances
/// virtual time deterministically (in host unit tests).
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let session = BlockOnGuard::acquire();
    let slot = session.slot;
    let mut root = pin!(fut);
    let root_waker = make_waker(slot, TaskId::ROOT);

    // Enqueue the root future so it participates in the same FIFO queue as spawned tasks.
    with_executor_slot(slot, |exec| exec.enqueue(TaskId::ROOT));

    loop {
        drain_remote_wakes(slot);

        enum NextWork {
            Empty,
            Root,
            Task(TaskId, Pin<Box<dyn Future<Output = ()>>>),
        }

        let work = with_executor_slot(slot, |exec| loop {
            let Some(id) = exec.ready_queue.pop_front() else {
                return NextWork::Empty;
            };
            if id == TaskId::ROOT {
                exec.root_queued = false;
                return NextWork::Root;
            }
            if let Some(slot_entry) = exec.tasks.get_mut(&id.0) {
                slot_entry.queued = false;
                if let Some(fut) = slot_entry.future.take() {
                    return NextWork::Task(id, fut);
                }
            }
        });

        let (id, mut task_fut) = match work {
            NextWork::Empty => {
                park_until_event();
                continue;
            }
            NextWork::Root => {
                let mut cx = Context::from_waker(&root_waker);
                if let Poll::Ready(output) = root.as_mut().poll(&mut cx) {
                    return output;
                }
                continue;
            }
            NextWork::Task(id, fut) => (id, fut),
        };

        let waker = make_waker(slot, id);
        let mut cx = Context::from_waker(&waker);
        match task_fut.as_mut().poll(&mut cx) {
            Poll::Ready(()) => {
                with_executor_slot(slot, |exec| {
                    exec.tasks.remove(&id.0);
                });
            }
            Poll::Pending => {
                with_executor_slot(slot, |exec| {
                    if let Some(slot_entry) = exec.tasks.get_mut(&id.0) {
                        slot_entry.future = Some(task_fut);
                    }
                });
            }
        }
    }
}

struct JoinInner<T> {
    result: Option<T>,
    waker: Option<Waker>,
    detached: bool,
}

/// Handle to a spawned task returned by [`spawn`].
///
/// Implements [`Future<Output = T>`] directly so callers can `.await` the spawned task's result.
/// Dropping a `JoinHandle` detaches the task, allowing it to continue running in the background.
pub struct JoinHandle<T> {
    id: TaskId,
    state: Rc<RefCell<JoinInner<T>>>,
}

impl<T> JoinHandle<T> {
    /// Returns the unique [`TaskId`] of the spawned task.
    #[inline]
    pub const fn task_id(&self) -> TaskId {
        self.id
    }

    /// Returns `true` if the spawned task has already completed.
    #[inline]
    pub fn is_finished(&self) -> bool {
        self.state.borrow().result.is_some()
    }
}

impl<T> Future for JoinHandle<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut inner = self.state.borrow_mut();
        if let Some(val) = inner.result.take() {
            return Poll::Ready(val);
        }
        inner.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl<T> Drop for JoinHandle<T> {
    fn drop(&mut self) {
        let mut inner = self.state.borrow_mut();
        inner.detached = true;
        inner.waker = None;
    }
}

/// Spawn a new concurrent task on the Cairn Layer-0 async executor.
///
/// Returns a [`JoinHandle`] that resolves to `F::Output` when awaited. Dropping the handle
/// detaches the task cleanly without cancelling it.
pub fn spawn<F>(fut: F) -> JoinHandle<F::Output>
where
    F: Future + 'static,
    F::Output: 'static,
{
    let state = Rc::new(RefCell::new(JoinInner {
        result: None,
        waker: None,
        detached: false,
    }));
    let state_clone = Rc::clone(&state);

    let wrapper = async move {
        let output = fut.await;
        let waker = {
            let mut inner = state_clone.borrow_mut();
            if !inner.detached {
                inner.result = Some(output);
                inner.waker.take()
            } else {
                None
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
    };

    let id = with_executor(|exec| {
        let id = exec.alloc_task_id();
        exec.tasks.insert(
            id.0,
            TaskSlot {
                future: Some(Box::pin(wrapper)),
                queued: true,
            },
        );
        exec.ready_queue.push_back(id);
        id
    });

    JoinHandle { id, state }
}

/// Future returned by [`yield_now`].
pub struct YieldNow {
    yielded: bool,
}

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// Cooperatively yield execution back to the executor so other ready tasks can run.
#[inline]
pub fn yield_now() -> YieldNow {
    YieldNow { yielded: false }
}

/// Future returned by [`sleep_ns`] and [`sleep_ms`].
pub struct Sleep {
    duration_ns: u64,
    deadline_ns: Option<u64>,
    timer_id: Option<u64>,
}

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.duration_ns == 0 {
            return Poll::Ready(());
        }
        let now = current_time_ns();
        let deadline = match self.deadline_ns {
            Some(d) => d,
            None => {
                let d = now.saturating_add(self.duration_ns);
                self.deadline_ns = Some(d);
                d
            }
        };
        if now >= deadline {
            if let Some(tid) = self.timer_id.take() {
                with_executor(|exec| {
                    exec.timers.remove(&tid);
                });
            }
            return Poll::Ready(());
        }

        let waker = cx.waker().clone();
        let tid = self.timer_id;
        let assigned = with_executor(|exec| {
            let id = tid.unwrap_or_else(|| exec.alloc_timer_id());
            exec.timers.insert(
                id,
                TimerEntry {
                    deadline_ns: deadline,
                    waker,
                },
            );
            id
        });
        self.timer_id = Some(assigned);
        Poll::Pending
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some(tid) = self.timer_id.take() {
            with_executor(|exec| {
                exec.timers.remove(&tid);
            });
        }
    }
}

/// Sleep asynchronously for `ns` nanoseconds without busy-spinning.
#[inline]
pub fn sleep_ns(ns: u64) -> Sleep {
    Sleep {
        duration_ns: ns,
        deadline_ns: None,
        timer_id: None,
    }
}

/// Sleep asynchronously for `ms` milliseconds without busy-spinning.
#[inline]
pub fn sleep_ms(ms: u64) -> Sleep {
    sleep_ns(ms.saturating_mul(1_000_000))
}

/// Future returned by [`wait_cap`], waiting asynchronously for a Cairn capability
/// (doorbell, IRQ, endpoint, or ring) via Ring-0's `OP_WAIT_ANY`.
pub struct WaitCap {
    cap: CapId,
    wait_id: Option<u64>,
}

impl Future for WaitCap {
    type Output = Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.cap == CapId::INVALID {
            return Poll::Ready(Err(Error::Errno(errno::ERR_BADCAP)));
        }

        if let Some(wid) = self.wait_id {
            let completed = with_executor(|exec| exec.completed_cap_waits.remove(&wid));
            if let Some(res) = completed {
                self.wait_id = None;
                return Poll::Ready(res);
            }
        }

        let waker = cx.waker().clone();
        let existing = self.wait_id;
        let cap = self.cap;
        let assigned = with_executor(|exec| {
            let id = existing.unwrap_or_else(|| exec.alloc_cap_wait_id());
            exec.cap_waits.insert(id, CapWaitEntry { cap, waker });
            id
        });
        self.wait_id = Some(assigned);
        Poll::Pending
    }
}

impl Drop for WaitCap {
    fn drop(&mut self) {
        if let Some(wid) = self.wait_id.take() {
            with_executor(|exec| {
                exec.cap_waits.remove(&wid);
                exec.completed_cap_waits.remove(&wid);
            });
        }
    }
}

/// Wait asynchronously until capability `cap` signals readiness via `OP_WAIT_ANY`.
#[inline]
pub fn wait_cap(cap: CapId) -> WaitCap {
    WaitCap { cap, wait_id: None }
}

/// Future waiting asynchronously for `conn_id` to have RX data or EOF in [`NetReadinessPage`].
pub(super) struct WaitNetRx {
    conn_id: u32,
    wait_id: Option<u64>,
    deadline_ns: u64,
}

impl Future for WaitNetRx {
    type Output = bool; // `true` = socket ready, `false` = deadline expired

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<bool> {
        if let Some(page) = net_readiness() {
            if page.is_rx_ready(self.conn_id) {
                self.cleanup();
                return Poll::Ready(true);
            }
        } else {
            self.cleanup();
            return Poll::Ready(true);
        }

        if self.deadline_ns != u64::MAX && current_time_ns() >= self.deadline_ns {
            self.cleanup();
            return Poll::Ready(false);
        }

        let waker = cx.waker().clone();
        let conn_id = self.conn_id;
        let existing_w = self.wait_id;
        let deadline = self.deadline_ns;
        let wid = with_executor(|exec| {
            let wid = existing_w.unwrap_or_else(|| exec.alloc_net_wait_id());
            if let Some(entry) = exec.net_rx_waiters.iter_mut().find(|e| e.0 == wid) {
                entry.1 = conn_id;
                entry.2 = deadline;
                entry.3 = waker;
            } else {
                exec.net_rx_waiters.push((wid, conn_id, deadline, waker));
            }
            wid
        });
        self.wait_id = Some(wid);
        Poll::Pending
    }
}

impl WaitNetRx {
    fn cleanup(&mut self) {
        if let Some(wid) = self.wait_id.take() {
            with_executor(|exec| {
                if let Some(pos) = exec.net_rx_waiters.iter().position(|e| e.0 == wid) {
                    exec.net_rx_waiters.swap_remove(pos);
                }
            });
        }
    }
}

impl Drop for WaitNetRx {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[inline]
pub(super) fn wait_net_rx(conn_id: u32, deadline_ns: Option<u64>) -> WaitNetRx {
    WaitNetRx {
        conn_id,
        wait_id: None,
        deadline_ns: deadline_ns.unwrap_or(u64::MAX),
    }
}

/// Future waiting asynchronously for any listening socket to have a pending incoming connection
/// in [`NetReadinessPage`].
pub(super) struct WaitNetAccept {
    wait_id: Option<u64>,
}

impl Future for WaitNetAccept {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(page) = net_readiness() {
            if page.is_accept_ready() {
                if let Some(wid) = self.wait_id.take() {
                    with_executor(|exec| {
                        if let Some(pos) = exec.net_accept_waiters.iter().position(|e| e.0 == wid) {
                            exec.net_accept_waiters.swap_remove(pos);
                        }
                    });
                }
                return Poll::Ready(());
            }
        } else {
            return Poll::Ready(());
        }

        let waker = cx.waker().clone();
        let existing = self.wait_id;
        let wid = with_executor(|exec| {
            let id = existing.unwrap_or_else(|| exec.alloc_net_wait_id());
            if let Some(entry) = exec.net_accept_waiters.iter_mut().find(|e| e.0 == id) {
                entry.1 = waker;
            } else {
                exec.net_accept_waiters.push((id, waker));
            }
            id
        });
        self.wait_id = Some(wid);
        Poll::Pending
    }
}

impl Drop for WaitNetAccept {
    fn drop(&mut self) {
        if let Some(wid) = self.wait_id.take() {
            with_executor(|exec| {
                if let Some(pos) = exec.net_accept_waiters.iter().position(|e| e.0 == wid) {
                    exec.net_accept_waiters.swap_remove(pos);
                }
            });
        }
    }
}

#[inline]
pub(super) fn wait_net_accept() -> WaitNetAccept {
    WaitNetAccept { wait_id: None }
}

/// Registers or updates a lifecycle event waiter on the active VCore's executor.
pub(crate) fn upsert_lifecycle_waiter(
    existing: Option<u64>,
    cancel_only: bool,
    waker: Waker,
) -> u64 {
    with_executor(|exec| {
        let id = existing.unwrap_or_else(|| exec.alloc_lifecycle_wait_id());
        if let Some(entry) = exec.lifecycle_waiters.iter_mut().find(|e| e.0 == id) {
            entry.1 = cancel_only;
            entry.2 = waker;
        } else {
            exec.lifecycle_waiters.push((id, cancel_only, waker));
        }
        id
    })
}

/// Removes a previously registered lifecycle event waiter from the active VCore's executor.
pub(crate) fn remove_lifecycle_waiter(wid: u64) {
    with_executor(|exec| {
        if let Some(pos) = exec.lifecycle_waiters.iter().position(|e| e.0 == wid) {
            exec.lifecycle_waiters.swap_remove(pos);
        }
    });
}
