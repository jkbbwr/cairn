//! Single-VCore, zero-allocation ring-driven `async/await` executor.
//!
//! Designed for bare-metal Cairn userspace domains without a global heap allocator:
//!
//! - [`Executor<N>`] drives pinned futures on a single VCore using a no-op / ring-aware
//!   [`Waker`] and an optional fixed-capacity `N`-slot CQE stash for out-of-order completions.
//! - [`Executor::block_on`] and [`Executor::poll_until_ready`] drive any `Future` to
//!   completion, invoking an `on_idle` hook (e.g., `ring_enter(WAIT, ...)` or a host test
//!   mock pump) whenever `Poll::Pending` is returned.
//! - [`yield_once`] returns [`YieldOnce`] for cooperative multiplexing.
//! - [`join2`] returns [`Join2`] to concurrently drive two pinned futures without heap allocation.
//! - [`SystemOpFuture`] submits a single [`Sqe`] onto a [`SystemRing`] on first poll and
//!   resolves when the matching [`Cqe`] arrives.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use cairn_abi::{Cqe, Sqe, cqe_flags, errno};
use cairn_rt::SystemRing;

const NOOP_VTABLE: RawWakerVTable = RawWakerVTable::new(
    |data| RawWaker::new(data, &NOOP_VTABLE),
    |_data| {},
    |_data| {},
    |_data| {},
);

#[inline]
fn noop_waker() -> Waker {
    let raw = RawWaker::new(core::ptr::null(), &NOOP_VTABLE);
    // SAFETY: `NOOP_VTABLE` functions are all no-ops that never dereference `data`.
    unsafe { Waker::from_raw(raw) }
}

/// Zero-allocation, fixed-capacity cooperative executor for a single VCore.
///
/// The const generic `N` sets the capacity of the built-in out-of-order CQE stash
/// (`[Option<Cqe>; N]`) for ring-driven async multiplexing.
pub struct Executor<const N: usize> {
    polls: u64,
    cqe_stash: [Option<Cqe>; N],
}

impl<const N: usize> Executor<N> {
    /// Creates a new empty single-VCore executor.
    #[inline]
    pub const fn new() -> Self {
        Self {
            polls: 0,
            cqe_stash: [None; N],
        }
    }

    /// Returns the total number of top-level `poll` calls executed so far.
    #[inline]
    pub const fn poll_count(&self) -> u64 {
        self.polls
    }

    /// Stashes an out-of-order [`Cqe`] into the fixed-capacity stash.
    ///
    /// Returns `false` if all `N` stash slots are occupied.
    #[inline]
    pub fn stash_cqe(&mut self, cqe: Cqe) -> bool {
        for slot in &mut self.cqe_stash {
            if slot.is_none() {
                *slot = Some(cqe);
                return true;
            }
        }
        false
    }

    /// Removes and returns the first stashed [`Cqe`] matching `user_data`.
    #[inline]
    pub fn take_cqe(&mut self, user_data: u64) -> Option<Cqe> {
        for slot in &mut self.cqe_stash {
            if let Some(cqe) = *slot
                && cqe.user_data == user_data
            {
                *slot = None;
                return Some(cqe);
            }
        }
        None
    }

    /// Drives `fut` to completion, calling `on_idle()` whenever `Poll::Pending` is returned.
    ///
    /// In real Cairn userspace domains, `on_idle` typically calls
    /// `ring_enter(enter_flags::WAIT, 1, 0)` or `ring_enter(enter_flags::YIELD, 0, 0)`.
    /// In host unit tests, `on_idle` can pump a mock consumer ring.
    pub fn poll_until_ready<F: Future>(&mut self, fut: F, mut on_idle: impl FnMut()) -> F::Output {
        let mut fut = core::pin::pin!(fut);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        loop {
            self.polls = self.polls.saturating_add(1);
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(output) => return output,
                Poll::Pending => on_idle(),
            }
        }
    }

    /// Drives `fut` to completion synchronously on the current VCore, spinning with
    /// [`core::hint::spin_loop`] on `Poll::Pending`.
    pub fn block_on<F: Future>(&mut self, fut: F) -> F::Output {
        self.poll_until_ready(fut, core::hint::spin_loop)
    }
}

impl<const N: usize> Default for Executor<N> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Future returned by [`yield_once`] that yields `Poll::Pending` once before completing.
#[derive(Debug, Default)]
pub struct YieldOnce {
    yielded: bool,
}

/// Returns a [`Future`] that yields `Poll::Pending` once, then resolves to `()`.
#[inline]
pub const fn yield_once() -> YieldOnce {
    YieldOnce { yielded: false }
}

impl Future for YieldOnce {
    type Output = ();

    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

enum MaybeDone<F: Future> {
    Future(F),
    Done(F::Output),
    Taken,
}

impl<F: Future> MaybeDone<F> {
    #[inline]
    fn poll_step(self: Pin<&mut Self>, cx: &mut Context<'_>) -> bool {
        // SAFETY: We never move the inner `Future` while it is in the `Future` state.
        // Upon `Poll::Ready(out)`, assigning `*this = MaybeDone::Done(out)` drops the
        // completed `Future` in place before replacing the enum variant.
        unsafe {
            let this = self.get_unchecked_mut();
            match this {
                MaybeDone::Future(fut) => match Pin::new_unchecked(fut).poll(cx) {
                    Poll::Ready(out) => {
                        *this = MaybeDone::Done(out);
                        true
                    }
                    Poll::Pending => false,
                },
                MaybeDone::Done(_) => true,
                MaybeDone::Taken => panic!("Join2 polled after completion"),
            }
        }
    }

    #[inline]
    fn take_output(self: Pin<&mut Self>) -> F::Output {
        // SAFETY: Only called once the variant is `MaybeDone::Done`, so no pinned
        // `Future` exists in this slot.
        unsafe {
            let this = self.get_unchecked_mut();
            match core::mem::replace(this, MaybeDone::Taken) {
                MaybeDone::Done(out) => out,
                _ => panic!("Join2 output taken before completion"),
            }
        }
    }
}

/// Future returned by [`join2`] that polls two pinned futures concurrently to completion
/// without heap allocation.
pub struct Join2<A: Future, B: Future> {
    a: MaybeDone<A>,
    b: MaybeDone<B>,
}

/// Concurrently drives two futures `a` and `b` to completion on the stack.
#[inline]
pub const fn join2<A: Future, B: Future>(a: A, b: B) -> Join2<A, B> {
    Join2 {
        a: MaybeDone::Future(a),
        b: MaybeDone::Future(b),
    }
}

impl<A: Future, B: Future> Future for Join2<A, B> {
    type Output = (A::Output, B::Output);

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `a` and `b` are structurally pinned fields of `Join2`.
        let (mut a, mut b) = unsafe {
            let this = self.get_unchecked_mut();
            (Pin::new_unchecked(&mut this.a), Pin::new_unchecked(&mut this.b))
        };

        let a_done = a.as_mut().poll_step(cx);
        let b_done = b.as_mut().poll_step(cx);

        if a_done && b_done {
            Poll::Ready((a.take_output(), b.take_output()))
        } else {
            Poll::Pending
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SystemOpState {
    Unsubmitted,
    Pending,
    Done,
}

/// Future representing a single asynchronous [`SystemRing`] SQE submission.
///
/// On first poll, stages `sqe` onto `sys` and flushes/submits it. On each poll
/// (including the first), checks the System CQ for a non-watch [`Cqe`] whose
/// `user_data` matches `sqe.user_data`, resolving to `Ok(cqe)` (or `Err(errno)`
/// if submission fails).
pub struct SystemOpFuture<'a> {
    sys: &'a mut SystemRing,
    sqe: Sqe,
    state: SystemOpState,
}

impl<'a> SystemOpFuture<'a> {
    /// Creates a new `SystemOpFuture` that will submit `sqe` onto `sys` on first poll.
    #[inline]
    pub fn new(sys: &'a mut SystemRing, sqe: Sqe) -> Self {
        Self {
            sys,
            sqe,
            state: SystemOpState::Unsubmitted,
        }
    }

    /// Returns the `user_data` correlation token of this operation.
    #[inline]
    pub const fn user_data(&self) -> u64 {
        self.sqe.user_data
    }
}

impl Future for SystemOpFuture<'_> {
    type Output = Result<Cqe, i64>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        match this.state {
            SystemOpState::Done => panic!("SystemOpFuture polled after completion"),
            SystemOpState::Unsubmitted => {
                if this.sys.push_sqe(this.sqe).is_err() {
                    return Poll::Ready(Err(errno::ERR_AGAIN));
                }
                let rc = this.sys.submit();
                if rc < 0 && rc != errno::ERR_NOSYS {
                    this.state = SystemOpState::Done;
                    return Poll::Ready(Err(rc));
                }
                this.state = SystemOpState::Pending;
            }
            SystemOpState::Pending => {}
        }

        let target_ud = this.sqe.user_data;
        let mut found = None;
        let mut popped = false;
        while let Some(cqe) = this.sys.pop_cqe() {
            popped = true;
            if (cqe.flags & cqe_flags::WATCH) == 0 && cqe.user_data == target_ud {
                found = Some(cqe);
                break;
            }
        }
        if popped {
            this.sys.commit_cq();
        }

        if let Some(cqe) = found {
            this.state = SystemOpState::Done;
            Poll::Ready(Ok(cqe))
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer, RingProducer, opcode};
    use core::cell::Cell;
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::vec;

    #[test]
    fn block_on_and_yield_once() {
        let mut exec = Executor::<8>::new();
        let res = exec.block_on(async {
            let mut sum = 10u32;
            yield_once().await;
            sum += 32;
            sum
        });
        assert_eq!(res, 42);
        assert_eq!(exec.poll_count(), 2);
    }

    #[test]
    fn join2_interleaves_two_async_tasks() {
        let mut exec = Executor::<8>::new();
        let log = Cell::new(0u32);

        let a = async {
            log.set(log.get() * 10 + 1);
            yield_once().await;
            log.set(log.get() * 10 + 3);
            "alpha"
        };
        let b = async {
            log.set(log.get() * 10 + 2);
            yield_once().await;
            log.set(log.get() * 10 + 4);
            99u64
        };

        let mut idles = 0u32;
        let (ra, rb) = exec.poll_until_ready(join2(a, b), || {
            idles += 1;
        });
        assert_eq!(ra, "alpha");
        assert_eq!(rb, 99);
        assert_eq!(idles, 1);
        // Both futures ran their first step before yielding, then both resumed.
        assert_eq!(log.get(), 1234);
    }

    #[test]
    fn executor_cqe_stash_roundtrip() {
        let mut exec = Executor::<2>::new();
        assert!(exec.stash_cqe(Cqe::simple(10, 100, 0)));
        assert!(exec.stash_cqe(Cqe::simple(20, 200, 0)));
        assert!(!exec.stash_cqe(Cqe::simple(30, 300, 0)));

        let c20 = exec.take_cqe(20).unwrap();
        assert_eq!(c20.result, 200);
        assert!(exec.take_cqe(20).is_none());

        assert!(exec.stash_cqe(Cqe::simple(30, 300, 0)));
        assert_eq!(exec.take_cqe(10).unwrap().result, 100);
        assert_eq!(exec.take_cqe(30).unwrap().result, 300);
    }

    #[test]
    fn system_op_future_submits_and_resolves_via_poll_until_ready() {
        let prod_ctrl = Box::into_raw(Box::new(ProducerControl::new()));
        let cons_ctrl = Box::into_raw(Box::new(ConsumerControl::new()));
        let mut sq = vec![Sqe::default(); 8].into_boxed_slice();
        let mut cq = vec![Cqe::default(); 8].into_boxed_slice();
        let prod_nn = NonNull::new(prod_ctrl).unwrap();
        let cons_nn = NonNull::new(cons_ctrl).unwrap();
        let sq_nn = NonNull::new(sq.as_mut_ptr()).unwrap();
        let cq_nn = NonNull::new(cq.as_mut_ptr()).unwrap();

        let producer = unsafe { RingProducer::new(prod_nn, cons_nn, sq_nn, 8, cq_nn, 8) };
        let mut mock_kernel = unsafe { RingConsumer::new(prod_nn, cons_nn, sq_nn, 8, cq_nn, 8) };
        let mut sys = SystemRing::new(producer);

        let mut exec = Executor::<4>::new();
        let mut ticks = 0u32;

        let fut = SystemOpFuture::new(&mut sys, Sqe::nop(0xBEEF));
        assert_eq!(fut.user_data(), 0xBEEF);

        let res = exec.poll_until_ready(fut, || {
            ticks += 1;
            // First idle: emit a WATCH wakeup (should be skipped) and process the SQE on tick 2.
            if ticks == 1 {
                mock_kernel
                    .push_cqe(Cqe::watch(0xBEEF, 0, 0, 0, 1))
                    .unwrap();
                mock_kernel.flush_cq();
            } else if let Some(sqe) = mock_kernel.pop_sqe() {
                assert_eq!(sqe.opcode, opcode::OP_NOP);
                assert_eq!(sqe.user_data, 0xBEEF);
                mock_kernel.commit_sq();
                mock_kernel
                    .push_cqe(Cqe::simple(sqe.user_data, 777, 0))
                    .unwrap();
                mock_kernel.flush_cq();
            }
        });

        let cqe = res.expect("SystemOpFuture should resolve with matching Cqe");
        assert_eq!(cqe.user_data, 0xBEEF);
        assert_eq!(cqe.result, 777);
        assert_eq!(ticks, 2);

        unsafe {
            drop(Box::from_raw(prod_ctrl));
            drop(Box::from_raw(cons_ctrl));
        }
    }

    #[test]
    fn join2_handles_asymmetric_completion_counts() {
        let mut exec = Executor::<4>::new();
        let fast = async { 7u32 };
        let slow = async {
            yield_once().await;
            yield_once().await;
            yield_once().await;
            13u32
        };

        let mut idles = 0u32;
        let (a, b) = exec.poll_until_ready(join2(fast, slow), || {
            idles += 1;
        });
        assert_eq!((a, b), (7, 13));
        assert_eq!(idles, 3);
    }
}
