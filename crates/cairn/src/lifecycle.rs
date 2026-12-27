//! Capability-native supervisor-to-application lifecycle events (`cairn::lifecycle`).
//!
//! Backed by the cache-line-aligned [`LifecycleMailbox`] at the tail of `BufferSlab` slot 15
//! and woken instantaneously via the process's existing `Doorbell` + `OP_WAIT_ANY` reactor.
//!
//! Applications never need to poll stdin or timers to detect `Ctrl+C`, graceful `stop`,
//! live `reload`, hot-swap `upgrade`, `memory_pressure`, or host `shutdown`:
//!
//! ```ignore
//! use cairn::lifecycle::{self, LifecycleEvent, LifecycleState};
//!
//! match cairn::select! {
//!     conn = listener.accept() => { /* handle connection */ }
//!     ev = lifecycle::next() => match ev.event() {
//!         LifecycleEvent::Interrupt | LifecycleEvent::Stop { .. } => {
//!             ev.ack(LifecycleState::Draining);
//!             break;
//!         }
//!         LifecycleEvent::Reload { .. } => ev.ack(LifecycleState::Running),
//!         _ => ev.ack(LifecycleState::Running),
//!     }
//! }
//! ```

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::{Context, Poll};

pub use cairn_svc::{
    LifecycleEvent, LifecycleEventKind, LifecycleMailbox, LifecycleState, lifecycle_flag,
};

use crate::async_mod::executor::{remove_lifecycle_waiter, upsert_lifecycle_waiter};
use crate::rt::lifecycle_mailbox;

/// Latches `true` once any cancellation event (`Interrupt | Stop | Shutdown`) is consumed
/// so [`is_cancelled`] and subsequent [`cancelled`] calls remain tripped.
static CANCELLED_OBSERVED: AtomicBool = AtomicBool::new(false);
static LAST_CANCEL_BIT: AtomicU32 = AtomicU32::new(lifecycle_flag::INTERRUPT);
static LAST_CANCEL_GRACE_MS: AtomicU32 = AtomicU32::new(0);

#[inline]
fn record_cancel(ev: LifecycleEvent) {
    let (bit, grace_ms, _) = ev.to_parts();
    LAST_CANCEL_GRACE_MS.store(grace_ms, Ordering::Relaxed);
    LAST_CANCEL_BIT.store(bit, Ordering::Relaxed);
    CANCELLED_OBSERVED.store(true, Ordering::Release);
}

#[inline]
fn last_cancel_event() -> LifecycleEvent {
    let bit = LAST_CANCEL_BIT.load(Ordering::Acquire);
    let grace_ms = LAST_CANCEL_GRACE_MS.load(Ordering::Acquire);
    LifecycleEvent::from_parts(bit, grace_ms, 0).unwrap_or(LifecycleEvent::Interrupt)
}

#[cfg(test)]
pub(crate) fn reset_observed_cancel() {
    CANCELLED_OBSERVED.store(false, Ordering::Release);
    LAST_CANCEL_BIT.store(lifecycle_flag::INTERRUPT, Ordering::Relaxed);
    LAST_CANCEL_GRACE_MS.store(0, Ordering::Relaxed);
}

/// A received lifecycle event paired with its supervisor-assigned sequence number.
///
/// Call [`ReceivedEvent::ack`] once the application has handled or begun draining for the event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceivedEvent {
    seq: u32,
    event: LifecycleEvent,
}

impl ReceivedEvent {
    /// Returns the monotonic sequence number assigned by the supervisor.
    #[inline]
    pub const fn seq(&self) -> u32 {
        self.seq
    }

    /// Returns the typed [`LifecycleEvent`] payload.
    #[inline]
    pub const fn event(&self) -> LifecycleEvent {
        self.event
    }

    /// Acknowledges this event in the shared [`LifecycleMailbox`] and publishes `state`.
    #[inline]
    pub fn ack(&self, state: LifecycleState) {
        if let Some(mb) = lifecycle_mailbox() {
            mb.ack(self.seq, state);
        }
    }
}

/// Publishes the application's current [`LifecycleState`] into its [`LifecycleMailbox`].
#[inline]
pub fn set_state(state: LifecycleState) {
    if let Some(mb) = lifecycle_mailbox() {
        mb.set_state(state);
    }
}

/// Non-blocking poll for the highest-priority pending lifecycle event.
///
/// Returns `None` if no lifecycle mailbox is mapped or no events are pending.
#[inline]
pub fn try_next() -> Option<ReceivedEvent> {
    let mb = lifecycle_mailbox()?;
    let (seq, event) = mb.take_next()?;
    if event.is_cancel() {
        record_cancel(event);
    }
    Some(ReceivedEvent { seq, event })
}

/// Returns `true` if a cancellation lifecycle event (`Interrupt`, `Stop`, or `Shutdown`)
/// is currently pending in the mailbox or has already been observed by this domain.
#[inline]
pub fn is_cancelled() -> bool {
    if CANCELLED_OBSERVED.load(Ordering::Acquire) {
        return true;
    }
    lifecycle_mailbox().is_some_and(|mb| mb.has_cancel_pending())
}

/// Future returned by [`next`], resolving when any lifecycle event arrives.
pub struct NextEvent {
    wait_id: Option<u64>,
}

impl NextEvent {
    fn cleanup(&mut self) {
        if let Some(wid) = self.wait_id.take() {
            remove_lifecycle_waiter(wid);
        }
    }
}

impl Future for NextEvent {
    type Output = ReceivedEvent;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(ev) = try_next() {
            self.cleanup();
            return Poll::Ready(ev);
        }
        let wid = upsert_lifecycle_waiter(self.wait_id, false, cx.waker().clone());
        self.wait_id = Some(wid);
        // Re-check once after registering to avoid missing a concurrent post.
        if let Some(ev) = try_next() {
            self.cleanup();
            return Poll::Ready(ev);
        }
        Poll::Pending
    }
}

impl Drop for NextEvent {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Asynchronously waits for the next [`ReceivedEvent`] of any kind (`Interrupt`, `Stop`,
/// `Reload`, `Upgrade`, `MemoryPressure`, or `Shutdown`).
#[inline]
pub fn next() -> NextEvent {
    NextEvent { wait_id: None }
}

/// Future returned by [`cancelled`], resolving when a cancellation event
/// (`Interrupt`, `Stop`, or `Shutdown`) is received or has already been observed.
pub struct Cancelled {
    wait_id: Option<u64>,
}

impl Cancelled {
    fn cleanup(&mut self) {
        if let Some(wid) = self.wait_id.take() {
            remove_lifecycle_waiter(wid);
        }
    }

    fn try_take_cancel() -> Option<LifecycleEvent> {
        if let Some(mb) = lifecycle_mailbox()
            && let Some((seq, ev)) = mb.take_cancel()
        {
            record_cancel(ev);
            // Publish Draining acknowledgement automatically for simple `cancelled().await` callers.
            mb.ack(seq, LifecycleState::Draining);
            return Some(ev);
        }
        if CANCELLED_OBSERVED.load(Ordering::Acquire) {
            return Some(last_cancel_event());
        }
        None
    }
}

impl Future for Cancelled {
    type Output = LifecycleEvent;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(ev) = Self::try_take_cancel() {
            self.cleanup();
            return Poll::Ready(ev);
        }
        let wid = upsert_lifecycle_waiter(self.wait_id, true, cx.waker().clone());
        self.wait_id = Some(wid);
        if let Some(ev) = Self::try_take_cancel() {
            self.cleanup();
            return Poll::Ready(ev);
        }
        Poll::Pending
    }
}

impl Drop for Cancelled {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Asynchronously waits until a cancellation lifecycle event (`Interrupt`, `Stop`, or
/// `Shutdown`) arrives (leaving non-cancel events such as `Reload` pending for [`next`]).
#[inline]
pub fn cancelled() -> Cancelled {
    Cancelled { wait_id: None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::{self, Either};

    static TEST_MAILBOX_LOCK: host_std::sync::Mutex<()> = host_std::sync::Mutex::new(());

    struct TestMailboxGuard(#[allow(dead_code)] host_std::sync::MutexGuard<'static, ()>);

    impl TestMailboxGuard {
        fn install(mb: &LifecycleMailbox) -> Self {
            let guard = TEST_MAILBOX_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            reset_observed_cancel();
            crate::rt::set_test_lifecycle_mailbox(Some(mb as *const LifecycleMailbox));
            Self(guard)
        }
    }

    impl Drop for TestMailboxGuard {
        fn drop(&mut self) {
            crate::rt::set_test_lifecycle_mailbox(None);
            reset_observed_cancel();
        }
    }

    #[test]
    fn try_next_ack_state_and_is_cancelled() {
        let mb = LifecycleMailbox::new();
        // Run inside `block_on` so global test mailbox state is serialized across host tests.
        task::block_on(async {
            let _guard = TestMailboxGuard::install(&mb);

            assert!(!is_cancelled());
            assert!(try_next().is_none());

            // Non-cancel event does not trip `is_cancelled()`.
            let seq_reload = mb.post(LifecycleEvent::Reload { generation: 3 });
            assert!(!is_cancelled());
            let ev = try_next().expect("reload event");
            assert_eq!(ev.seq(), seq_reload);
            assert_eq!(ev.event(), LifecycleEvent::Reload { generation: 3 });
            ev.ack(LifecycleState::Reloading);
            assert_eq!(mb.state(), LifecycleState::Reloading);
            assert!(mb.is_acked(seq_reload));
            set_state(LifecycleState::Running);
            assert_eq!(mb.state(), LifecycleState::Running);
            assert!(!is_cancelled());

            // Cancel event trips `is_cancelled()` both before and after `try_next()`.
            let seq_stop = mb.post(LifecycleEvent::Stop { grace_ms: 2000 });
            assert!(is_cancelled());
            let ev2 = try_next().expect("stop event");
            assert_eq!(ev2.seq(), seq_stop);
            assert_eq!(ev2.event(), LifecycleEvent::Stop { grace_ms: 2000 });
            assert!(is_cancelled());
            ev2.ack(LifecycleState::Draining);
            assert_eq!(mb.state(), LifecycleState::Draining);
            assert!(mb.is_acked(seq_stop));
        });
    }

    #[test]
    fn async_next_and_cancelled_wake_via_executor() {
        let mb = alloc::boxed::Box::new(LifecycleMailbox::new());
        let mb_ptr = (&*mb as *const LifecycleMailbox) as usize;

        task::block_on(async {
            let _guard = TestMailboxGuard::install(&mb);

            // Spawn a task that posts Reload after 5 ms and Interrupt after 10 ms.
            let poster = task::spawn(async move {
                task::sleep_ms(5).await;
                let mb_ref = unsafe { &*(mb_ptr as *const LifecycleMailbox) };
                mb_ref.post(LifecycleEvent::Reload { generation: 11 });
                task::sleep_ms(5).await;
                mb_ref.post(LifecycleEvent::Interrupt);
            });

            // `next()` wakes on Reload first.
            let first = match task::select2(next(), task::sleep_ms(500)).await {
                Either::Left(ev) => ev,
                Either::Right(()) => panic!("timed out waiting for Reload"),
            };
            assert_eq!(first.event(), LifecycleEvent::Reload { generation: 11 });
            first.ack(LifecycleState::Running);

            // `cancelled()` wakes on Interrupt next.
            let cancel_ev = match task::select2(cancelled(), task::sleep_ms(500)).await {
                Either::Left(ev) => ev,
                Either::Right(()) => panic!("timed out waiting for Interrupt"),
            };
            assert_eq!(cancel_ev, LifecycleEvent::Interrupt);
            assert!(is_cancelled());
            assert_eq!(mb.state(), LifecycleState::Draining);

            poster.await;
        });
    }

    #[test]
    fn cancelled_ignores_reload_and_leaves_it_for_next() {
        let mb = alloc::boxed::Box::new(LifecycleMailbox::new());
        let mb_ptr = (&*mb as *const LifecycleMailbox) as usize;

        task::block_on(async {
            let _guard = TestMailboxGuard::install(&mb);

            let poster = task::spawn(async move {
                let mb_ref = unsafe { &*(mb_ptr as *const LifecycleMailbox) };
                mb_ref.post(LifecycleEvent::Reload { generation: 5 });
                task::sleep_ms(5).await;
                mb_ref.post(LifecycleEvent::Shutdown { deadline_ms: 250 });
            });

            let cancel_ev = cancelled().await;
            assert_eq!(cancel_ev, LifecycleEvent::Shutdown { deadline_ms: 250 });

            // Reload must still be pending for `try_next()`.
            let reload = try_next().expect("Reload should remain pending");
            assert_eq!(reload.event(), LifecycleEvent::Reload { generation: 5 });

            poster.await;
        });
    }
}
