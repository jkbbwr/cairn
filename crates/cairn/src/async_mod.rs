//! Native `#![no_std]` completion-driven `async`/`await` task runtime for Cairn OS Layer-0 apps.
//!
//! Provides a cooperative, zero-external-dependency multi-task executor (`cairn::task`) backed
//! by Cairn's completion rings and `OP_WAIT_ANY` so idle domains park at 0% CPU while concurrent
//! tasks, timers, channels, capability waits, and async network/console I/O multiplex cleanly
//! on a single VCore.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::{RefCell, UnsafeCell};
use core::fmt;
use core::future::Future;
use core::pin::{Pin, pin};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use cairn_abi::{CapId, errno};

use crate::error::{Error, Result};

/// Default `OP_WAIT_ANY` park horizon when waiting on capability events with no active timers.
const DEFAULT_PARK_TIMEOUT_NS: u64 = 5_000_000; // 5 ms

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

struct TimerEntry {
    deadline_ns: u64,
    waker: Waker,
}

struct CapWaitEntry {
    cap: CapId,
    waker: Waker,
}

struct Executor {
    next_task_id: usize,
    next_timer_id: u64,
    next_cap_wait_id: u64,
    root_queued: bool,
    ready_queue: VecDeque<TaskId>,
    tasks: BTreeMap<usize, TaskSlot>,
    timers: BTreeMap<u64, TimerEntry>,
    cap_waits: BTreeMap<u64, CapWaitEntry>,
    completed_cap_waits: BTreeMap<u64, Result<()>>,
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

    fn collect_wait_caps(&self) -> ([CapId; 3], usize) {
        let mut caps = [CapId::INVALID; 3];
        let mut count = 0usize;
        for entry in self.cap_waits.values() {
            if entry.cap == CapId::INVALID {
                continue;
            }
            if !caps[..count].contains(&entry.cap) {
                caps[count] = entry.cap;
                count += 1;
                if count == 3 {
                    break;
                }
            }
        }
        (caps, count)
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

fn with_executor<R>(f: impl FnOnce(&mut Executor) -> R) -> R {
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

/// Returns current monotonic time in nanoseconds (live Ring-0 clock inside a Cairn domain,
/// or deterministic virtual time during host unit tests).
#[inline]
fn current_time_ns() -> u64 {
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

    let (next_deadline, wait_caps, user_cap_count) = with_executor(|exec| {
        let (caps, count) = exec.collect_wait_caps();
        (exec.earliest_deadline(), caps, count)
    });

    if has_live_runtime() {
        let mut caps = wait_caps;
        let mut cap_count = user_cap_count;
        if cap_count < 3 && !caps[..cap_count].contains(&CapId::SELF_SYSTEM_RING) {
            caps[cap_count] = CapId::SELF_SYSTEM_RING;
            cap_count += 1;
        }

        let timeout_ns = match next_deadline {
            Some(deadline) => deadline.saturating_sub(now).max(1),
            None => DEFAULT_PARK_TIMEOUT_NS,
        };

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

// ---------------------------------------------------------------------------
// Zero-macro combinators: `join2` and `select2`
// ---------------------------------------------------------------------------

enum MaybeDone<F: Future> {
    Future(F),
    Done(F::Output),
    Taken,
}

impl<F: Future> MaybeDone<F> {
    fn poll_pinned(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> bool {
        // SAFETY: `Future(f)` is structurally pinned and never moved out; once ready, `Pin::set`
        // drops `f` in place before writing `Done(v)`.
        let ready = match unsafe { self.as_mut().get_unchecked_mut() } {
            Self::Future(f) => {
                // SAFETY: `f` is structurally pinned within `self`.
                match unsafe { Pin::new_unchecked(f) }.poll(cx) {
                    Poll::Ready(v) => Some(v),
                    Poll::Pending => return false,
                }
            }
            Self::Done(_) | Self::Taken => return true,
        };
        if let Some(v) = ready {
            self.set(Self::Done(v));
        }
        true
    }

    fn take_output(self: Pin<&mut Self>) -> F::Output {
        // SAFETY: Called only after `poll_pinned` transitioned this slot to `Done`,
        // so no pinned future exists inside `self`.
        match core::mem::replace(unsafe { self.get_unchecked_mut() }, Self::Taken) {
            Self::Done(v) => v,
            _ => panic!("Join2::take_output called before completion"),
        }
    }
}

/// Future returned by [`join2`].
pub struct Join2<A: Future, B: Future> {
    a: MaybeDone<A>,
    b: MaybeDone<B>,
}

impl<A: Future, B: Future> Future for Join2<A, B> {
    type Output = (A::Output, B::Output);

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `a` and `b` are structurally pinned fields of `Join2`.
        let this = unsafe { self.get_unchecked_mut() };
        let a_done = unsafe { Pin::new_unchecked(&mut this.a) }.poll_pinned(cx);
        let b_done = unsafe { Pin::new_unchecked(&mut this.b) }.poll_pinned(cx);
        if a_done && b_done {
            let a_out = unsafe { Pin::new_unchecked(&mut this.a) }.take_output();
            let b_out = unsafe { Pin::new_unchecked(&mut this.b) }.take_output();
            Poll::Ready((a_out, b_out))
        } else {
            Poll::Pending
        }
    }
}

/// Drive two futures concurrently and return both outputs once both have completed.
#[inline]
pub fn join2<A: Future, B: Future>(a: A, b: B) -> Join2<A, B> {
    Join2 {
        a: MaybeDone::Future(a),
        b: MaybeDone::Future(b),
    }
}

/// Outcome of [`select2`], identifying whichever future completed first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Either<A, B> {
    Left(A),
    Right(B),
}

/// Future returned by [`select2`].
pub struct Select2<A: Future, B: Future> {
    a: A,
    b: B,
    poll_b_first: bool,
}

impl<A: Future, B: Future> Future for Select2<A, B> {
    type Output = Either<A::Output, B::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `a` and `b` are structurally pinned fields of `Select2`.
        let this = unsafe { self.get_unchecked_mut() };
        let b_first = this.poll_b_first;
        this.poll_b_first = !b_first;

        if !b_first {
            if let Poll::Ready(v) = unsafe { Pin::new_unchecked(&mut this.a) }.poll(cx) {
                return Poll::Ready(Either::Left(v));
            }
            if let Poll::Ready(v) = unsafe { Pin::new_unchecked(&mut this.b) }.poll(cx) {
                return Poll::Ready(Either::Right(v));
            }
        } else {
            if let Poll::Ready(v) = unsafe { Pin::new_unchecked(&mut this.b) }.poll(cx) {
                return Poll::Ready(Either::Right(v));
            }
            if let Poll::Ready(v) = unsafe { Pin::new_unchecked(&mut this.a) }.poll(cx) {
                return Poll::Ready(Either::Left(v));
            }
        }
        Poll::Pending
    }
}

/// Race two futures concurrently, returning [`Either::Left`] or [`Either::Right`] for whichever
/// finishes first and dropping the other.
#[inline]
pub fn select2<A: Future, B: Future>(a: A, b: B) -> Select2<A, B> {
    Select2 {
        a,
        b,
        poll_b_first: false,
    }
}

// ---------------------------------------------------------------------------
// Variadic zero-alloc macros: `cairn::join!` and `cairn::select!`
// ---------------------------------------------------------------------------

/// Rotating branch-start counter used by [`select!`] so no branch starves across repeated polls.
#[doc(hidden)]
#[inline]
pub fn __select_next_start(branch_count: usize) -> usize {
    static SELECT_ROTATION: AtomicUsize = AtomicUsize::new(0);
    if branch_count <= 1 {
        return 0;
    }
    SELECT_ROTATION.fetch_add(1, Ordering::Relaxed) % branch_count
}

/// Poll any number of futures concurrently on the stack and return a tuple of their outputs once
/// every branch has completed.
///
/// Evaluates all future expressions once, pins each future on the stack via `core::pin::pin!`,
/// stores each result in an `Option<_>`, and polls all still-pending branches inside
/// `core::future::poll_fn` with zero heap allocation and zero `unsafe`.
///
/// # Example
/// ```ignore
/// let (a, b, c) = cairn::join!(fut1, fut2, fut3);
/// ```
#[macro_export]
macro_rules! join {
    () => {
        ()
    };
    (@bind [] [$(($fut:ident, $out:ident),)*]) => {{
        ::core::future::poll_fn(|cx| {
            let mut __all_done = true;
            $(
                if $out.is_none() {
                    match ::core::future::Future::poll($fut.as_mut(), cx) {
                        ::core::task::Poll::Ready(__val) => {
                            $out = ::core::option::Option::Some(__val);
                        }
                        ::core::task::Poll::Pending => {
                            __all_done = false;
                        }
                    }
                }
            )*
            if __all_done {
                ::core::task::Poll::Ready((
                    $(
                        $out.take().expect("cairn::join! completed branch missing output"),
                    )*
                ))
            } else {
                ::core::task::Poll::Pending
            }
        })
        .await
    }};
    (@bind [$head:expr $(, $tail:expr)*] [$($acc:tt)*]) => {{
        let mut fut = ::core::pin::pin!(::core::future::IntoFuture::into_future($head));
        let mut out = ::core::option::Option::None;
        $crate::join!(@bind [$($tail),*] [$($acc)* (fut, out),])
    }};
    ($($fut:expr),+ $(,)?) => {
        $crate::join!(@bind [$($fut),+] [])
    };
}

/// Race any number of futures concurrently on the stack and execute the handler for whichever
/// branch completes first, dropping all losing futures cleanly before running the handler.
///
/// Uses a rotating starting index across polls and invocations so no branch starves, with zero
/// heap allocation and zero `unsafe`.
///
/// # Example
/// ```ignore
/// cairn::select! {
///     res = fut1 => { handle_a(res); },
///     val = fut2 => handle_b(val),
///     _   = fut3 => { handle_timeout(); }
/// }
/// ```
#[macro_export]
macro_rules! select {
    () => {
        ::core::compile_error!("cairn::select! requires at least one branch")
    };

    // Internal parser: normalize `pat = expr => body` branches (braced or unbraced, optional commas).
    (@parse [$($acc:tt)*] $pat:pat = $fut:expr => $body:block, $($rest:tt)*) => {
        $crate::select!(@parse [$($acc)* ($pat, $fut, $body),] $($rest)*)
    };
    (@parse [$($acc:tt)*] $pat:pat = $fut:expr => $body:block $($rest:tt)*) => {
        $crate::select!(@parse [$($acc)* ($pat, $fut, $body),] $($rest)*)
    };
    (@parse [$($acc:tt)*] $pat:pat = $fut:expr => $body:expr, $($rest:tt)*) => {
        $crate::select!(@parse [$($acc)* ($pat, $fut, $body),] $($rest)*)
    };
    (@parse [$($acc:tt)*] $pat:pat = $fut:expr => $body:expr) => {
        $crate::select!(@parse [$($acc)* ($pat, $fut, $body),])
    };
    (@parse [$($acc:tt)+]) => {
        $crate::select!(@outer [0usize] [$($acc)+] [])
    };

    // Phase 1: allocate outer-scope branch indices and `Option<_>` output slots so that all
    // pinned branch futures drop cleanly before the winning branch handler runs.
    (@outer [$idx:expr] [($pat:pat, $fut:expr, $body:tt), $($rest:tt)*] [$($acc:tt)*]) => {{
        let idx: usize = $idx;
        let mut out = ::core::option::Option::None;
        $crate::select!(@outer [idx + 1usize] [$($rest)*] [$($acc)* (idx, out, $pat, $fut, $body),])
    }};
    (@outer [$count:expr] [] [$(($bidx:ident, $out:ident, $pat:pat, $fut:expr, $body:tt),)*]) => {{
        let __count: usize = $count;
        let __winner: usize = {
            $crate::select!(@poll [__count] [$(($bidx, $out, $fut),)*] [])
        };
        match __winner {
            $(
                __k if __k == $bidx => {
                    #[allow(irrefutable_let_patterns)]
                    let $pat = $out
                        .take()
                        .expect("cairn::select! winning branch missing output")
                    else {
                        ::core::panic!("cairn::select! pattern did not match winning branch output")
                    };
                    $body
                }
            )*
            _ => ::core::unreachable!("cairn::select! invalid winning branch index"),
        }
    }};

    // Phase 2: pin every branch future on the stack inside the inner scope and poll fairly.
    (@poll [$count:ident] [($bidx:ident, $out:ident, $fut:expr), $($rest:tt)*] [$($pinned:tt)*]) => {{
        let mut fut_pin = ::core::pin::pin!(::core::future::IntoFuture::into_future($fut));
        $crate::select!(@poll [$count] [$($rest)*] [$($pinned)* ($bidx, $out, fut_pin),])
    }};
    (@poll [$count:ident] [] [$(($bidx:ident, $out:ident, $fut_pin:ident),)*]) => {{
        let mut __poll_start: usize = $crate::task::__select_next_start($count);
        ::core::future::poll_fn(|cx| {
            let __start = __poll_start;
            __poll_start = __poll_start.wrapping_add(1);
            let mut __offset: usize = 0;
            while __offset < $count {
                let __idx = __start.wrapping_add(__offset) % $count;
                match __idx {
                    $(
                        __k if __k == $bidx => {
                            if let ::core::task::Poll::Ready(__val) =
                                ::core::future::Future::poll($fut_pin.as_mut(), cx)
                            {
                                $out = ::core::option::Option::Some(__val);
                                return ::core::task::Poll::Ready($bidx);
                            }
                        }
                    )*
                    _ => ::core::unreachable!("cairn::select! invalid branch index"),
                }
                __offset += 1;
            }
            ::core::task::Poll::Pending
        })
        .await
    }};

    // Public entry point.
    ($($tokens:tt)+) => {
        $crate::select!(@parse [] $($tokens)+)
    };
}

pub use crate::{join, select};

// ---------------------------------------------------------------------------
// Single-domain async MPSC channel (`AsyncChannel`, `channel`, `bounded_channel`)
// ---------------------------------------------------------------------------

/// Error returned by [`Sender::send`] when the receiving half has been dropped or closed.
#[derive(PartialEq, Eq)]
pub struct SendError<T>(pub T);

impl<T> fmt::Debug for SendError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SendError(..)")
    }
}

impl<T> fmt::Display for SendError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("channel closed")
    }
}

/// Error returned by [`Sender::try_send`].
#[derive(PartialEq, Eq)]
pub enum TrySendError<T> {
    /// Bounded channel is currently at capacity.
    Full(T),
    /// Receiver was dropped or closed.
    Closed(T),
}

impl<T> fmt::Debug for TrySendError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full(_) => f.write_str("TrySendError::Full(..)"),
            Self::Closed(_) => f.write_str("TrySendError::Closed(..)"),
        }
    }
}

struct ChannelInner<T> {
    queue: VecDeque<T>,
    capacity: Option<usize>,
    sender_count: usize,
    rx_closed: bool,
    rx_waker: Option<Waker>,
    tx_wakers: VecDeque<Waker>,
}

/// Single-domain bounded or unbounded async MPSC channel builder/container.
pub struct AsyncChannel<T> {
    inner: Rc<RefCell<ChannelInner<T>>>,
}

impl<T> AsyncChannel<T> {
    /// Create a new unbounded async MPSC channel.
    pub fn new() -> Self {
        Self {
            inner: Rc::new(RefCell::new(ChannelInner {
                queue: VecDeque::new(),
                capacity: None,
                sender_count: 1,
                rx_closed: false,
                rx_waker: None,
                tx_wakers: VecDeque::new(),
            })),
        }
    }

    /// Create a new bounded async MPSC channel holding at most `capacity` buffered messages
    /// (`capacity` is clamped to at least 1).
    pub fn bounded(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Rc::new(RefCell::new(ChannelInner {
                queue: VecDeque::with_capacity(cap),
                capacity: Some(cap),
                sender_count: 1,
                rx_closed: false,
                rx_waker: None,
                tx_wakers: VecDeque::new(),
            })),
        }
    }

    /// Split into a cloneable [`Sender`] and a single [`Receiver`].
    pub fn split(self) -> (Sender<T>, Receiver<T>) {
        let tx = Sender {
            inner: Rc::clone(&self.inner),
        };
        let rx = Receiver { inner: self.inner };
        (tx, rx)
    }
}

impl<T> Default for AsyncChannel<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Create an unbounded single-domain async MPSC channel `(Sender<T>, Receiver<T>)`.
#[inline]
pub fn channel<T>() -> (Sender<T>, Receiver<T>) {
    AsyncChannel::new().split()
}

/// Create a bounded single-domain async MPSC channel `(Sender<T>, Receiver<T>)`.
#[inline]
pub fn bounded_channel<T>(capacity: usize) -> (Sender<T>, Receiver<T>) {
    AsyncChannel::bounded(capacity).split()
}

/// Sending half of an [`AsyncChannel`]. Cloneable for multi-producer usage.
pub struct Sender<T> {
    inner: Rc<RefCell<ChannelInner<T>>>,
}

impl<T> Sender<T> {
    /// Attempt to send `value` immediately without awaiting.
    pub fn try_send(&self, value: T) -> core::result::Result<(), TrySendError<T>> {
        let rx_waker = {
            let mut inner = self.inner.borrow_mut();
            if inner.rx_closed {
                return Err(TrySendError::Closed(value));
            }
            if let Some(cap) = inner.capacity
                && inner.queue.len() >= cap
            {
                return Err(TrySendError::Full(value));
            }
            inner.queue.push_back(value);
            inner.rx_waker.take()
        };
        if let Some(w) = rx_waker {
            w.wake();
        }
        Ok(())
    }

    /// Send `value` asynchronously, waiting if a bounded channel is currently full.
    pub fn send(&self, value: T) -> SendFuture<'_, T> {
        SendFuture {
            sender: self,
            value: Some(value),
        }
    }

    /// Returns `true` if the receiving half has been dropped or closed.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.inner.borrow().rx_closed
    }
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        self.inner.borrow_mut().sender_count += 1;
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        let rx_waker = {
            let mut inner = self.inner.borrow_mut();
            inner.sender_count = inner.sender_count.saturating_sub(1);
            if inner.sender_count == 0 {
                inner.rx_waker.take()
            } else {
                None
            }
        };
        if let Some(w) = rx_waker {
            w.wake();
        }
    }
}

/// Future returned by [`Sender::send`].
pub struct SendFuture<'a, T> {
    sender: &'a Sender<T>,
    value: Option<T>,
}

impl<T> Unpin for SendFuture<'_, T> {}

impl<T> Future for SendFuture<'_, T> {
    type Output = core::result::Result<(), SendError<T>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let val = self
            .value
            .take()
            .expect("SendFuture polled after completion");
        match self.sender.try_send(val) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(TrySendError::Closed(v)) => Poll::Ready(Err(SendError(v))),
            Err(TrySendError::Full(v)) => {
                self.value = Some(v);
                let mut inner = self.sender.inner.borrow_mut();
                let waker = cx.waker();
                if !inner.tx_wakers.iter().any(|w| w.will_wake(waker)) {
                    inner.tx_wakers.push_back(waker.clone());
                }
                Poll::Pending
            }
        }
    }
}

/// Receiving half of an [`AsyncChannel`].
pub struct Receiver<T> {
    inner: Rc<RefCell<ChannelInner<T>>>,
}

impl<T> Receiver<T> {
    /// Attempt to receive the next queued message without awaiting.
    pub fn try_recv(&mut self) -> Option<T> {
        let (item, tx_waker) = {
            let mut inner = self.inner.borrow_mut();
            let item = inner.queue.pop_front()?;
            let tx_waker = inner.tx_wakers.pop_front();
            (item, tx_waker)
        };
        if let Some(w) = tx_waker {
            w.wake();
        }
        Some(item)
    }

    /// Receive the next message asynchronously, or `None` once all senders have been dropped
    /// and the queue is drained.
    pub fn recv(&mut self) -> RecvFuture<'_, T> {
        RecvFuture { receiver: self }
    }

    /// Close the channel to further sends; queued items can still be drained via `recv`.
    pub fn close(&mut self) {
        let wakers: Vec<Waker> = {
            let mut inner = self.inner.borrow_mut();
            inner.rx_closed = true;
            inner.tx_wakers.drain(..).collect()
        };
        for w in wakers {
            w.wake();
        }
    }

    /// Number of buffered items waiting in the channel.
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.borrow().queue.len()
    }

    /// Returns `true` if the channel currently has no buffered items.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.borrow().queue.is_empty()
    }
}

impl<T> Drop for Receiver<T> {
    fn drop(&mut self) {
        self.close();
    }
}

/// Future returned by [`Receiver::recv`].
pub struct RecvFuture<'a, T> {
    receiver: &'a mut Receiver<T>,
}

impl<T> Future for RecvFuture<'_, T> {
    type Output = Option<T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(item) = self.receiver.try_recv() {
            return Poll::Ready(Some(item));
        }
        let mut inner = self.receiver.inner.borrow_mut();
        if inner.sender_count == 0 {
            return Poll::Ready(None);
        }
        inner.rx_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

// ---------------------------------------------------------------------------
// Cooperative Async I/O Futures (`cairn::task::io`)
// ---------------------------------------------------------------------------

/// Cooperative async I/O wrappers over Cairn's TCP sockets and console stdin.
pub mod io {
    use cairn_abi::errno;

    use crate::error::{Error, Result};
    use crate::std_mod::net::{Ipv4Addr, TcpListener, TcpStream};

    /// Maximum bytes written per chunk before yielding to sibling async tasks.
    const ASYNC_WRITE_CHUNK: usize = 4096;

    /// Accept an incoming TCP connection asynchronously without blocking sibling tasks.
    ///
    /// Polls [`TcpListener::accept_timeout`] with a minimal budget (`1`) and yields/sleeps
    /// cooperatively between polls so concurrent connections and timers stay responsive.
    pub async fn accept_nonblocking(listener: &TcpListener) -> Result<(TcpStream, Ipv4Addr, u16)> {
        loop {
            match listener.accept_timeout(1) {
                Ok(conn) => return Ok(conn),
                Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                    super::yield_now().await;
                    super::sleep_ms(2).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Read bytes asynchronously from a [`TcpStream`], yielding cooperatively when the peer has
    /// not yet delivered data (`ERR_AGAIN`/`ERR_TIMEOUT`). Returns `Ok(0)` on EOF.
    pub async fn read_async(stream: &mut TcpStream, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match stream.read(buf) {
                Ok(n) => return Ok(n),
                Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                    super::yield_now().await;
                    super::sleep_ms(1).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Write an entire buffer asynchronously to a [`TcpStream`], yielding between 4 KiB chunks
    /// so large transfers never starve sibling async tasks.
    pub async fn write_all_async(stream: &mut TcpStream, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            let chunk = &buf[..buf.len().min(ASYNC_WRITE_CHUNK)];
            match stream.write(chunk) {
                Ok(0) => {
                    super::yield_now().await;
                    super::sleep_ms(1).await;
                }
                Ok(n) => {
                    buf = &buf[n..];
                    if !buf.is_empty() {
                        super::yield_now().await;
                    }
                }
                Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                    super::yield_now().await;
                    super::sleep_ms(1).await;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// Read a single byte asynchronously from console stdin, yielding and parking cooperatively
    /// until input arrives.
    pub async fn stdin_read_byte() -> u8 {
        loop {
            if let Some(b) = crate::std_mod::io::read_byte() {
                return b;
            }
            super::yield_now().await;
            super::sleep_ms(2).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    async fn double_async(x: u32) -> u32 {
        yield_now().await;
        x * 2
    }

    async fn add_doubled(a: u32, b: u32) -> u32 {
        let da = double_async(a).await;
        let db = double_async(b).await;
        da + db
    }

    #[test]
    fn block_on_nested_await() {
        let sum = block_on(async {
            let inner = add_doubled(7, 14).await;
            double_async(inner).await
        });
        assert_eq!(sum, 84);
    }

    #[test]
    fn spawn_and_join_interleaving_via_yield_now() {
        let trace = Rc::new(RefCell::new(Vec::new()));
        let t1 = Rc::clone(&trace);
        let t2 = Rc::clone(&trace);

        let (r1, r2) = block_on(async move {
            let h1 = spawn(async move {
                t1.borrow_mut().push("A1");
                yield_now().await;
                t1.borrow_mut().push("A2");
                yield_now().await;
                t1.borrow_mut().push("A3");
                10u32
            });
            let h2 = spawn(async move {
                t2.borrow_mut().push("B1");
                yield_now().await;
                t2.borrow_mut().push("B2");
                yield_now().await;
                t2.borrow_mut().push("B3");
                32u32
            });
            let v1 = h1.await;
            let v2 = h2.await;
            (v1, v2)
        });

        assert_eq!(r1 + r2, 42);
        assert_eq!(
            *trace.borrow(),
            vec!["A1", "B1", "A2", "B2", "A3", "B3"]
        );
    }

    #[test]
    fn detached_spawn_runs_in_background() {
        let done = Rc::new(RefCell::new(false));
        let done_bg = Rc::clone(&done);

        block_on(async move {
            // Drop JoinHandle immediately (detached background task).
            let _ = spawn(async move {
                yield_now().await;
                *done_bg.borrow_mut() = true;
            });
            yield_now().await;
            yield_now().await;
        });

        assert!(*done.borrow());
    }

    #[test]
    fn join2_runs_concurrently_and_returns_both() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let l1 = Rc::clone(&log);
        let l2 = Rc::clone(&log);

        let (a, b) = block_on(async move {
            join2(
                async move {
                    l1.borrow_mut().push(1);
                    yield_now().await;
                    l1.borrow_mut().push(2);
                    "left"
                },
                async move {
                    l2.borrow_mut().push(10);
                    yield_now().await;
                    l2.borrow_mut().push(20);
                    99usize
                },
            )
            .await
        });

        assert_eq!((a, b), ("left", 99));
        assert_eq!(*log.borrow(), vec![1, 10, 2, 20]);
    }

    #[test]
    fn select2_returns_whichever_completes_first() {
        let left_win = block_on(async {
            select2(
                async {
                    yield_now().await;
                    "fast_left"
                },
                async {
                    yield_now().await;
                    yield_now().await;
                    yield_now().await;
                    "slow_right"
                },
            )
            .await
        });
        assert_eq!(left_win, Either::Left("fast_left"));

        let right_win = block_on(async {
            select2(
                async {
                    sleep_ms(50).await;
                    "slow_left"
                },
                async {
                    sleep_ms(10).await;
                    "fast_right"
                },
            )
            .await
        });
        assert_eq!(right_win, Either::Right("fast_right"));
    }

    #[test]
    fn sleep_ms_orders_timers_deterministically() {
        let order = Rc::new(RefCell::new(Vec::new()));
        let o1 = Rc::clone(&order);
        let o2 = Rc::clone(&order);
        let o3 = Rc::clone(&order);

        block_on(async move {
            let h1 = spawn(async move {
                sleep_ms(30).await;
                o1.borrow_mut().push(30u64);
            });
            let h2 = spawn(async move {
                sleep_ms(10).await;
                o2.borrow_mut().push(10u64);
            });
            let h3 = spawn(async move {
                sleep_ms(20).await;
                o3.borrow_mut().push(20u64);
            });
            let _ = join2(h1, join2(h2, h3)).await;
        });

        assert_eq!(*order.borrow(), vec![10, 20, 30]);
    }

    #[test]
    fn channel_producer_consumer_across_multiple_yields() {
        let received = block_on(async {
            let (tx1, mut rx) = channel::<u32>();
            let tx2 = tx1.clone();

            let p1 = spawn(async move {
                for v in [1u32, 3, 5] {
                    tx1.send(v).await.expect("send p1");
                    yield_now().await;
                }
            });

            let p2 = spawn(async move {
                for v in [2u32, 4, 6] {
                    tx2.send(v).await.expect("send p2");
                    yield_now().await;
                }
            });

            let consumer = spawn(async move {
                let mut out = Vec::new();
                while let Some(v) = rx.recv().await {
                    out.push(v);
                    yield_now().await;
                }
                out
            });

            let _ = join2(p1, p2).await;
            consumer.await
        });

        let mut sorted = received.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn bounded_channel_backpressure_and_close() {
        let items = block_on(async {
            let (tx, mut rx) = bounded_channel::<u32>(2);

            let producer = spawn(async move {
                for v in 1..=5u32 {
                    tx.send(v).await.expect("bounded send");
                }
            });

            let mut collected = Vec::new();
            while let Some(v) = rx.recv().await {
                collected.push(v);
                yield_now().await;
            }
            producer.await;
            collected
        });

        assert_eq!(items, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn wait_cap_and_timer_cancellation_cleanup() {
        let (bad_res, ok_res, sel_res) = block_on(async {
            let bad = wait_cap(CapId::INVALID).await;
            let good = wait_cap(CapId(7)).await;
            let sel = select2(sleep_ms(5_000), yield_now()).await;
            (bad, good, sel)
        });

        assert_eq!(bad_res, Err(Error::Errno(errno::ERR_BADCAP)));
        assert_eq!(ok_res, Ok(()));
        assert_eq!(sel_res, Either::Right(()));
        assert!(with_executor(|e| e.timers.is_empty() && e.cap_waits.is_empty()));
    }

    #[test]
    fn join_macro_two_three_four_futures_interleaving() {
        // 0 and 1 branch edge cases.
        let (empty, single) = block_on(async {
            let e = crate::join!();
            let s = crate::join!(async {
                yield_now().await;
                7u8
            },);
            (e, s)
        });
        assert_eq!(empty, ());
        assert_eq!(single, (7u8,));

        // 2 branches interleaving across yield_now().
        let log2 = Rc::new(RefCell::new(Vec::new()));
        let l2a = Rc::clone(&log2);
        let l2b = Rc::clone(&log2);
        let res2 = block_on(async move {
            crate::join!(
                async move {
                    l2a.borrow_mut().push("a1");
                    yield_now().await;
                    l2a.borrow_mut().push("a2");
                    10u32
                },
                async move {
                    l2b.borrow_mut().push("b1");
                    yield_now().await;
                    l2b.borrow_mut().push("b2");
                    "two"
                },
            )
        });
        assert_eq!(res2, (10u32, "two"));
        assert_eq!(*log2.borrow(), vec!["a1", "b1", "a2", "b2"]);

        // 3 branches with heterogeneous output types and staggered yields.
        let log3 = Rc::new(RefCell::new(Vec::new()));
        let l3a = Rc::clone(&log3);
        let l3b = Rc::clone(&log3);
        let l3c = Rc::clone(&log3);
        let res3 = block_on(async move {
            crate::join!(
                async move {
                    l3a.borrow_mut().push(1);
                    yield_now().await;
                    l3a.borrow_mut().push(4);
                    100i32
                },
                async move {
                    l3b.borrow_mut().push(2);
                    yield_now().await;
                    l3b.borrow_mut().push(5);
                    yield_now().await;
                    l3b.borrow_mut().push(7);
                    true
                },
                async move {
                    l3c.borrow_mut().push(3);
                    yield_now().await;
                    l3c.borrow_mut().push(6);
                    "three"
                }
            )
        });
        assert_eq!(res3, (100i32, true, "three"));
        assert_eq!(*log3.borrow(), vec![1, 2, 3, 4, 5, 6, 7]);

        // 4 branches interleaving across multiple yields.
        let log4 = Rc::new(RefCell::new(Vec::new()));
        let a = Rc::clone(&log4);
        let b = Rc::clone(&log4);
        let c = Rc::clone(&log4);
        let d = Rc::clone(&log4);
        let res4 = block_on(async move {
            crate::join!(
                async move {
                    a.borrow_mut().push(1);
                    yield_now().await;
                    a.borrow_mut().push(5);
                    1u8
                },
                async move {
                    b.borrow_mut().push(2);
                    yield_now().await;
                    b.borrow_mut().push(6);
                    2u16
                },
                async move {
                    c.borrow_mut().push(3);
                    yield_now().await;
                    c.borrow_mut().push(7);
                    3u32
                },
                async move {
                    d.borrow_mut().push(4);
                    yield_now().await;
                    d.borrow_mut().push(8);
                    4u64
                },
            )
        });
        assert_eq!(res4, (1u8, 2u16, 3u32, 4u64));
        assert_eq!(*log4.borrow(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn select_macro_two_three_four_branches_and_drops_losers() {
        struct DropFlag(Rc<core::cell::Cell<bool>>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        // 2 branches: earliest wins, losing future is dropped BEFORE handler executes.
        let loser_dropped = Rc::new(core::cell::Cell::new(false));
        let ld = Rc::clone(&loser_dropped);
        let win2 = block_on(async move {
            let ld_check = Rc::clone(&ld);
            crate::select! {
                v = async {
                    yield_now().await;
                    42u32
                } => {
                    assert!(ld_check.get(), "losing future must be dropped before handler runs");
                    v + 1
                }
                _ = async move {
                    let _guard = DropFlag(ld);
                    sleep_ms(5_000).await;
                    0u32
                } => 0u32,
            }
        });
        assert_eq!(win2, 43u32);
        assert!(loser_dropped.get());
        assert!(with_executor(|e| e.timers.is_empty()));

        // 3 branches: middle branch finishes earliest (mixed braced/unbraced syntax, optional commas).
        let win3 = block_on(async {
            crate::select! {
                _ = sleep_ms(100) => "slow_a",
                v = async {
                    sleep_ms(10).await;
                    "fast_b"
                } => {
                    v
                }
                _ = sleep_ms(50) => "slow_c"
            }
        });
        assert_eq!(win3, "fast_b");
        assert!(with_executor(|e| e.timers.is_empty()));

        // 4 branches: 4th branch completes first and all 3 losing futures drop cleanly.
        let d1 = Rc::new(core::cell::Cell::new(false));
        let d2 = Rc::new(core::cell::Cell::new(false));
        let d3 = Rc::new(core::cell::Cell::new(false));
        let d1c = Rc::clone(&d1);
        let d2c = Rc::clone(&d2);
        let d3c = Rc::clone(&d3);
        let win4 = block_on(async move {
            crate::select! {
                _ = async move { let _g = DropFlag(d1c); sleep_ms(40).await; } => 1,
                _ = async move { let _g = DropFlag(d2c); sleep_ms(30).await; } => 2,
                _ = async move { let _g = DropFlag(d3c); sleep_ms(20).await; } => 3,
                val = async { sleep_ms(5).await; 400usize } => val + 4,
            }
        });
        assert_eq!(win4, 404);
        assert!(d1.get() && d2.get() && d3.get());
        assert!(with_executor(|e| e.timers.is_empty()));
    }

    #[test]
    fn select_macro_pattern_destructuring_and_borrow_release() {
        #[derive(Debug, PartialEq, Eq)]
        struct Pair {
            left: u32,
            right: &'static str,
        }

        let mut counter = 10u32;
        let out = block_on(async {
            let res = crate::select! {
                (a, mut b) = async {
                    yield_now().await;
                    (3u32, 4u32)
                } => {
                    b += a;
                    counter += b;
                    b
                }
                Pair { left, right } = async {
                    sleep_ms(100).await;
                    Pair { left: 1, right: "late" }
                } => {
                    let _ = right;
                    left
                }
            };

            let res2 = crate::select! {
                Pair { left, right } = async {
                    Pair { left: counter, right: "ok" }
                } => (left, right),
                _ = sleep_ms(100) => (0, "timeout"),
            };
            (res, res2)
        });

        assert_eq!(out, (7, (17, "ok")));
    }

    #[test]
    fn select_macro_races_sleep_ms_vs_channel_recv() {
        // Case 1: channel message arrives before timeout -> recv wins.
        let recv_won = block_on(async {
            let (tx, mut rx) = channel::<&'static str>();
            let _producer = spawn(async move {
                sleep_ms(10).await;
                let _ = tx.send("hello").await;
            });

            crate::select! {
                Some(msg) = rx.recv() => msg,
                _ = sleep_ms(100) => "timeout",
            }
        });
        assert_eq!(recv_won, "hello");
        assert!(with_executor(|e| e.timers.is_empty()));

        // Case 2: sender is slower than timeout -> sleep_ms wins, rx borrow released afterward.
        let (timeout_won, late_msg) = block_on(async {
            let (tx, mut rx) = channel::<&'static str>();
            let _producer = spawn(async move {
                sleep_ms(80).await;
                let _ = tx.send("late").await;
            });

            let first = crate::select! {
                msg = rx.recv() => msg.unwrap_or("closed"),
                _ = sleep_ms(15) => "timeout",
            };
            // Losing `rx.recv()` future was dropped, so `rx` can be used again immediately.
            let second = rx.recv().await;
            (first, second)
        });
        assert_eq!(timeout_won, "timeout");
        assert_eq!(late_msg, Some("late"));
        assert!(with_executor(|e| e.timers.is_empty()));
    }

    #[test]
    fn select_macro_fair_rotation_prevents_starvation() {
        let counts = block_on(async {
            // Also verify 1-branch select! and prelude/task re-export paths.
            let single = crate::prelude::select! {
                v = async { 41u32 } => v + 1
            };
            assert_eq!(single, 42u32);
            let joined = crate::prelude::join!(core::future::ready(1u8), core::future::ready(2u8));
            assert_eq!(joined, (1u8, 2u8));

            let mut wins = [0usize; 3];
            for _ in 0..30 {
                let idx = crate::task::select! {
                    _ = core::future::ready(()) => 0usize,
                    _ = core::future::ready(()) => 1usize,
                    _ = core::future::ready(()) => 2usize,
                };
                wins[idx] += 1;
            }
            wins
        });

        assert_eq!(counts, [10, 10, 10]);
    }
}
