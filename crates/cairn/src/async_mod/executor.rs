use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::{RefCell, UnsafeCell};
use core::future::Future;
use core::pin::{Pin, pin};
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use cairn_abi::{CapId, errno};

use crate::error::{Error, Result};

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
    root_queued: bool,
    ready_queue: VecDeque<TaskId>,
    tasks: BTreeMap<usize, TaskSlot>,
    pub(super) timers: BTreeMap<u64, TimerEntry>,
    pub(super) cap_waits: BTreeMap<u64, CapWaitEntry>,
    completed_cap_waits: BTreeMap<u64, Result<()>>,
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
            root_queued: false,
            ready_queue: VecDeque::new(),
            tasks: BTreeMap::new(),
            timers: BTreeMap::new(),
            cap_waits: BTreeMap::new(),
            completed_cap_waits: BTreeMap::new(),
            cap_wait_cursor: 0,
            sim_now_ns: 0,
        }
    }

    fn reset(&mut self) {
        self.root_queued = false;
        self.ready_queue.clear();
        self.tasks.clear();
        self.timers.clear();
        self.cap_waits.clear();
        self.completed_cap_waits.clear();
        self.cap_wait_cursor = 0;
        self.sim_now_ns = 0;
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

    fn earliest_deadline(&self) -> Option<u64> {
        self.timers.values().map(|t| t.deadline_ns).min()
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

    pub(super) fn collect_wait_caps(&mut self) -> ([CapId; 3], usize, bool) {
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

        let mut caps = [CapId::INVALID; 3];
        let total = unique.len();
        let start = self.cap_wait_cursor % total;
        let count = total.min(3);
        for (i, slot) in caps.iter_mut().take(count).enumerate() {
            *slot = unique[(start + i) % total];
        }
        let has_more = total > 3;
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

static EXECUTOR: GlobalExecutor = GlobalExecutor {
    lock: AtomicBool::new(false),
    cell: UnsafeCell::new(Executor::new()),
};

/// Serializes `block_on` sessions (prevents concurrent host `#[test]` threads from interleaving
/// on the single-domain global executor and catches accidental nested `block_on` in bare-metal).
static BLOCK_ON_ACTIVE: AtomicBool = AtomicBool::new(false);

pub(super) fn with_executor<R>(f: impl FnOnce(&mut Executor) -> R) -> R {
    while EXECUTOR
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    struct Guard;
    impl Drop for Guard {
        #[inline]
        fn drop(&mut self) {
            EXECUTOR.lock.store(false, Ordering::Release);
        }
    }
    let _guard = Guard;
    // SAFETY: `EXECUTOR.lock` guarantees exclusive access for the lifetime of `_guard`.
    let exec = unsafe { &mut *EXECUTOR.cell.get() };
    f(exec)
}

#[inline]
fn has_live_runtime() -> bool {
    crate::rt::with_runtime(|_| ()).is_some()
}

/// Returns current monotonic time in nanoseconds (live Ring-0 vDSO/syscall clock inside a Cairn
/// domain, or deterministic virtual time during host unit tests).
#[inline]
fn current_time_ns() -> u64 {
    if let Some(now) = crate::rt::read_vdso_mono_ns() {
        return now;
    }
    if let Some(now) = crate::rt::with_runtime(|rt| rt.monotonic_ns()) {
        now
    } else {
        with_executor(|exec| exec.sim_now_ns)
    }
}

fn wake_task(id: TaskId) {
    with_executor(|exec| exec.enqueue(id));
}

const TASK_WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(
    |data| RawWaker::new(data, &TASK_WAKER_VTABLE),
    |data| wake_task(TaskId(data.addr())),
    |data| wake_task(TaskId(data.addr())),
    |_data| {},
);

fn make_waker(id: TaskId) -> Waker {
    let raw = RawWaker::new(ptr::without_provenance(id.0), &TASK_WAKER_VTABLE);
    // SAFETY: `TASK_WAKER_VTABLE` encodes the opaque `TaskId` integer with no dereference or allocation.
    unsafe { Waker::from_raw(raw) }
}

struct BlockOnGuard;

impl BlockOnGuard {
    fn acquire() -> Self {
        #[cfg(test)]
        {
            while BLOCK_ON_ACTIVE
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
            }
        }
        #[cfg(not(test))]
        {
            if BLOCK_ON_ACTIVE
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                panic!("cairn::task::block_on cannot be called re-entrantly");
            }
        }
        Self
    }
}

impl Drop for BlockOnGuard {
    fn drop(&mut self) {
        with_executor(|exec| exec.reset());
        BLOCK_ON_ACTIVE.store(false, Ordering::Release);
    }
}

/// Park the executor until a timer expires or a monitored capability becomes ready.
fn park_until_event() {
    // First check if any timers have already expired.
    let now = current_time_ns();
    let expired = with_executor(|exec| exec.take_expired_timer_wakers(now));
    if !expired.is_empty() {
        for w in expired {
            w.wake();
        }
        return;
    }

    let (next_deadline, wait_caps, user_cap_count, has_more_caps) = with_executor(|exec| {
        let (caps, count, has_more) = exec.collect_wait_caps();
        (exec.earliest_deadline(), caps, count, has_more)
    });

    if has_live_runtime() {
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

        let wait_res = crate::rt::with_runtime(|rt| {
            // Drain any stale completions so `OP_WAIT_ANY` parks cleanly at 0% CPU.
            let _ = rt.sys.drain_cq(|_| {});
            let ud = rt.alloc_ud();
            rt.sys.wait_any(caps, timeout_ns, ud)
        });

        let mut woke_any_cap = false;
        match wait_res {
            Some(Ok(mask)) => {
                let mut wakers = Vec::new();
                with_executor(|exec| {
                    for (i, &cap) in caps.iter().take(cap_count).enumerate() {
                        if (mask & (1u32 << i)) != 0 && cap != CapId::INVALID {
                            wakers.extend(exec.complete_cap_waits_for(cap, Ok(())));
                        }
                    }
                });
                if !wakers.is_empty() {
                    woke_any_cap = true;
                    for w in wakers {
                        w.wake();
                    }
                }
            }
            Some(Err(e)) if e == errno::ERR_TIMEOUT || e == errno::ERR_AGAIN => {}
            Some(Err(e)) => {
                if user_cap_count > 0 {
                    let wakers =
                        with_executor(|exec| exec.complete_all_cap_waits(Err(Error::Errno(e))));
                    if !wakers.is_empty() {
                        woke_any_cap = true;
                        for w in wakers {
                            w.wake();
                        }
                    }
                }
            }
            None => {}
        }

        let after = current_time_ns();
        let expired_after = with_executor(|exec| exec.take_expired_timer_wakers(after));
        if !expired_after.is_empty() {
            for w in expired_after {
                w.wake();
            }
            return;
        }

        // If `OP_WAIT_ANY` returned early on a self-ring event with no registered cap waiters
        // and the next timer hasn't arrived yet, park via Ring-0's tickless deadline sleep.
        if !woke_any_cap {
            if let Some(deadline) = next_deadline
                && after < deadline
            {
                let rem = deadline.saturating_sub(after);
                let _ = crate::rt::with_runtime(|rt| rt.sleep_ns(rem));
                let now2 = current_time_ns();
                let expired2 = with_executor(|exec| exec.take_expired_timer_wakers(now2));
                for w in expired2 {
                    w.wake();
                }
            } else if user_cap_count == 0 {
                let _ = crate::rt::with_runtime(|rt| rt.sleep_ns(1_000_000));
            }
        }
        return;
    }

    // Host / test mode (no live Cairn runtime): advance virtual clock deterministically with
    // zero syscalls so unit tests complete in sub-millisecond wall-clock time.
    if let Some(deadline) = next_deadline {
        let wakers = with_executor(|exec| {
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
        let wakers = with_executor(|exec| exec.complete_all_cap_waits(Ok(())));
        for w in wakers {
            w.wake();
        }
        return;
    }

    panic!("cairn::task::block_on stalled with no ready tasks, timers, or capability waits");
}

/// Drive a root future and all spawned background tasks to completion on the Cairn executor.
///
/// Tasks are polled cooperatively in FIFO round-robin order. Whenever no tasks are immediately
/// runnable, the executor parks at 0% CPU via `OP_WAIT_ANY` (on live Cairn domains) or advances
/// virtual time deterministically (in host unit tests).
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let _session = BlockOnGuard::acquire();
    let mut root = pin!(fut);
    let root_waker = make_waker(TaskId::ROOT);

    // Enqueue the root future so it participates in the same FIFO queue as spawned tasks.
    with_executor(|exec| exec.enqueue(TaskId::ROOT));

    loop {
        let next_id = with_executor(|exec| {
            let id = exec.ready_queue.pop_front()?;
            if id == TaskId::ROOT {
                exec.root_queued = false;
            } else if let Some(slot) = exec.tasks.get_mut(&id.0) {
                slot.queued = false;
            }
            Some(id)
        });

        let Some(id) = next_id else {
            park_until_event();
            continue;
        };

        if id == TaskId::ROOT {
            let mut cx = Context::from_waker(&root_waker);
            if let Poll::Ready(output) = root.as_mut().poll(&mut cx) {
                return output;
            }
            continue;
        }

        // Take the spawned task future out of the executor before polling so it can freely
        // call `spawn`, `wake`, `sleep_ns`, or channel operations without re-locking issues.
        let maybe_task =
            with_executor(|exec| exec.tasks.get_mut(&id.0).and_then(|s| s.future.take()));

        let Some(mut task_fut) = maybe_task else {
            continue;
        };

        let waker = make_waker(id);
        let mut cx = Context::from_waker(&waker);
        match task_fut.as_mut().poll(&mut cx) {
            Poll::Ready(()) => {
                with_executor(|exec| {
                    exec.tasks.remove(&id.0);
                });
            }
            Poll::Pending => {
                with_executor(|exec| {
                    if let Some(slot) = exec.tasks.get_mut(&id.0) {
                        slot.future = Some(task_fut);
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
