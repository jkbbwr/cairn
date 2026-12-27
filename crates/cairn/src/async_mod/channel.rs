use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use crate::std_mod::sync::Mutex;

// ============================================================================
// Cross-VCore async one-shot channel (`cairn::task::oneshot`)
// ============================================================================

/// Cross-VCore `Send` asynchronous one-shot channel for delivering a single value
/// (such as an instant shutdown signal or RPC completion) between tasks on the same
/// or sibling VCores.
pub mod oneshot {
    use super::*;

    /// Error returned by [`Receiver`] when the [`Sender`] was dropped without sending a value.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RecvError;

    impl fmt::Display for RecvError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("oneshot channel closed")
        }
    }

    /// Error returned by [`Receiver::try_recv`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TryRecvError {
        /// No value has been sent yet and the sender is still alive.
        Empty,
        /// The sender was dropped without sending a value.
        Closed,
    }

    impl fmt::Display for TryRecvError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Empty => f.write_str("oneshot channel empty"),
                Self::Closed => f.write_str("oneshot channel closed"),
            }
        }
    }

    struct Inner<T> {
        value: Option<T>,
        tx_closed: bool,
        rx_closed: bool,
        rx_waker: Option<Waker>,
    }

    /// Create a new cross-VCore asynchronous one-shot channel `(Sender<T>, Receiver<T>)`.
    pub fn channel<T>() -> (Sender<T>, Receiver<T>) {
        let inner = Arc::new(Mutex::new(Inner {
            value: None,
            tx_closed: false,
            rx_closed: false,
            rx_waker: None,
        }));
        let tx = Sender {
            inner: Arc::clone(&inner),
            sent: false,
        };
        let rx = Receiver { inner };
        (tx, rx)
    }

    /// Sending half of a one-shot channel.
    pub struct Sender<T> {
        inner: Arc<Mutex<Inner<T>>>,
        sent: bool,
    }

    impl<T> Sender<T> {
        /// Deliver `val` to the awaiting [`Receiver`], waking it immediately (same-VCore or
        /// cross-VCore via `OP_VCORE_WAKE`).
        ///
        /// Returns `Err(val)` if the [`Receiver`] has already been dropped or closed.
        pub fn send(mut self, val: T) -> core::result::Result<(), T> {
            self.sent = true;
            let waker = {
                let mut inner = self.inner.lock();
                if inner.rx_closed {
                    return Err(val);
                }
                inner.value = Some(val);
                inner.tx_closed = true;
                inner.rx_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
            Ok(())
        }

        /// Returns `true` if the receiving half has been dropped or closed.
        #[inline]
        pub fn is_closed(&self) -> bool {
            self.inner.lock().rx_closed
        }
    }

    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            if self.sent {
                return;
            }
            let waker = {
                let mut inner = self.inner.lock();
                inner.tx_closed = true;
                inner.rx_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
    }

    /// Receiving half of a one-shot channel.
    ///
    /// Implements [`Future<Output = Result<T, RecvError>>`] directly and is `Unpin` + `Send`
    /// (whenever `T: Send`).
    pub struct Receiver<T> {
        inner: Arc<Mutex<Inner<T>>>,
    }

    impl<T> Unpin for Receiver<T> {}

    impl<T> Receiver<T> {
        /// Attempt to receive the value without awaiting.
        pub fn try_recv(&mut self) -> core::result::Result<T, TryRecvError> {
            let mut inner = self.inner.lock();
            if let Some(val) = inner.value.take() {
                return Ok(val);
            }
            if inner.tx_closed {
                Err(TryRecvError::Closed)
            } else {
                Err(TryRecvError::Empty)
            }
        }

        /// Prevent the sender from delivering a value and discard any buffered value.
        pub fn close(&mut self) {
            let dropped = {
                let mut inner = self.inner.lock();
                inner.rx_closed = true;
                inner.rx_waker = None;
                inner.value.take()
            };
            drop(dropped);
        }
    }

    impl<T> Drop for Receiver<T> {
        fn drop(&mut self) {
            self.close();
        }
    }

    impl<T> Future for Receiver<T> {
        type Output = core::result::Result<T, RecvError>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let mut inner = self.inner.lock();
            if let Some(val) = inner.value.take() {
                return Poll::Ready(Ok(val));
            }
            if inner.tx_closed {
                return Poll::Ready(Err(RecvError));
            }
            match &inner.rx_waker {
                Some(existing) if existing.will_wake(cx.waker()) => {}
                _ => inner.rx_waker = Some(cx.waker().clone()),
            }
            Poll::Pending
        }
    }
}

// ============================================================================
// Cross-VCore async bounded/unbounded MPSC channel (`cairn::task::mpsc`)
// ============================================================================

/// Cross-VCore `Send` multi-producer, single-consumer asynchronous channel with backpressure.
pub mod mpsc {
    use super::*;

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

    impl<T> fmt::Display for TrySendError<T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Full(_) => f.write_str("channel full"),
                Self::Closed(_) => f.write_str("channel closed"),
            }
        }
    }

    pub(super) struct ChannelInner<T> {
        queue: VecDeque<T>,
        capacity: Option<usize>,
        sender_count: usize,
        rx_closed: bool,
        rx_waker: Option<Waker>,
        next_waiter_id: u64,
        tx_wakers: VecDeque<(u64, Waker)>,
    }

    impl<T> ChannelInner<T> {
        pub(super) fn new_unbounded() -> Self {
            Self {
                queue: VecDeque::new(),
                capacity: None,
                sender_count: 1,
                rx_closed: false,
                rx_waker: None,
                next_waiter_id: 1,
                tx_wakers: VecDeque::new(),
            }
        }

        pub(super) fn new_bounded(capacity: usize) -> Self {
            let cap = capacity.max(1);
            Self {
                queue: VecDeque::with_capacity(cap),
                capacity: Some(cap),
                sender_count: 1,
                rx_closed: false,
                rx_waker: None,
                next_waiter_id: 1,
                tx_wakers: VecDeque::new(),
            }
        }

        #[inline]
        fn alloc_waiter_id(&mut self) -> u64 {
            let id = self.next_waiter_id;
            self.next_waiter_id = id.wrapping_add(1).max(1);
            id
        }

        #[inline]
        fn is_full(&self) -> bool {
            self.capacity.is_some_and(|cap| self.queue.len() >= cap)
        }
    }

    /// Create a bounded cross-VCore async MPSC channel holding at most `capacity` buffered
    /// messages (`capacity` is clamped to `>= 1`).
    pub fn channel<T>(capacity: usize) -> (Sender<T>, Receiver<T>) {
        let inner = Arc::new(Mutex::new(ChannelInner::new_bounded(capacity)));
        (
            Sender {
                inner: Arc::clone(&inner),
            },
            Receiver { inner },
        )
    }

    /// Create an unbounded cross-VCore async MPSC channel `(Sender<T>, Receiver<T>)`.
    pub fn unbounded_channel<T>() -> (Sender<T>, Receiver<T>) {
        let inner = Arc::new(Mutex::new(ChannelInner::new_unbounded()));
        (
            Sender {
                inner: Arc::clone(&inner),
            },
            Receiver { inner },
        )
    }

    /// Sending half of a cross-VCore async MPSC channel. Cloneable for multi-producer usage.
    pub struct Sender<T> {
        pub(super) inner: Arc<Mutex<ChannelInner<T>>>,
    }

    impl<T> Sender<T> {
        /// Attempt to send `value` immediately without awaiting.
        pub fn try_send(&self, value: T) -> core::result::Result<(), TrySendError<T>> {
            let rx_waker = {
                let mut inner = self.inner.lock();
                if inner.rx_closed {
                    return Err(TrySendError::Closed(value));
                }
                if inner.is_full() {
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

        /// Send `value` asynchronously, parking if a bounded channel is currently full until
        /// the receiver frees a slot or closes.
        pub fn send(&self, value: T) -> SendFuture<'_, T> {
            SendFuture {
                sender: self,
                value: Some(value),
                waiter_id: None,
            }
        }

        /// Returns `true` if the receiving half has been dropped or closed.
        #[inline]
        pub fn is_closed(&self) -> bool {
            self.inner.lock().rx_closed
        }
    }

    impl<T> Clone for Sender<T> {
        fn clone(&self) -> Self {
            self.inner.lock().sender_count += 1;
            Self {
                inner: Arc::clone(&self.inner),
            }
        }
    }

    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            let rx_waker = {
                let mut inner = self.inner.lock();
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
        waiter_id: Option<u64>,
    }

    impl<T> Unpin for SendFuture<'_, T> {}

    impl<T> Future for SendFuture<'_, T> {
        type Output = core::result::Result<(), SendError<T>>;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let (poll_res, rx_waker) = {
                let mut inner = self.sender.inner.lock();
                if inner.rx_closed {
                    self.waiter_id = None;
                    let val = self
                        .value
                        .take()
                        .expect("SendFuture polled after completion");
                    (Poll::Ready(Err(SendError(val))), None)
                } else if inner.is_full() {
                    let wid = match self.waiter_id {
                        Some(id) => id,
                        None => {
                            let id = inner.alloc_waiter_id();
                            self.waiter_id = Some(id);
                            id
                        }
                    };
                    if let Some((_, existing)) = inner.tx_wakers.iter_mut().find(|(id, _)| *id == wid)
                    {
                        if !existing.will_wake(cx.waker()) {
                            *existing = cx.waker().clone();
                        }
                    } else {
                        inner.tx_wakers.push_back((wid, cx.waker().clone()));
                    }
                    (Poll::Pending, None)
                } else {
                    if let Some(wid) = self.waiter_id.take()
                        && let Some(pos) = inner.tx_wakers.iter().position(|(id, _)| *id == wid)
                    {
                        inner.tx_wakers.remove(pos);
                    }
                    let val = self
                        .value
                        .take()
                        .expect("SendFuture polled after completion");
                    inner.queue.push_back(val);
                    (Poll::Ready(Ok(())), inner.rx_waker.take())
                }
            };
            if let Some(w) = rx_waker {
                w.wake();
            }
            poll_res
        }
    }

    impl<T> Drop for SendFuture<'_, T> {
        fn drop(&mut self) {
            let Some(wid) = self.waiter_id.take() else {
                return;
            };
            if self.value.is_none() {
                return;
            }
            // Remove our waiter entry; if we were already popped (woken) by a receiver but
            // cancelled before sending, forward the wakeup to the next waiting sender so no
            // free slot notification is ever lost.
            let next_waker = {
                let mut inner = self.sender.inner.lock();
                if let Some(pos) = inner.tx_wakers.iter().position(|(id, _)| *id == wid) {
                    inner.tx_wakers.remove(pos);
                    None
                } else if !inner.rx_closed && !inner.is_full() {
                    inner.tx_wakers.pop_front().map(|(_, w)| w)
                } else {
                    None
                }
            };
            if let Some(w) = next_waker {
                w.wake();
            }
        }
    }

    /// Receiving half of a cross-VCore async MPSC channel.
    pub struct Receiver<T> {
        pub(super) inner: Arc<Mutex<ChannelInner<T>>>,
    }

    impl<T> Receiver<T> {
        /// Attempt to receive the next queued message without awaiting.
        pub fn try_recv(&mut self) -> Option<T> {
            let (item, tx_waker) = {
                let mut inner = self.inner.lock();
                let item = inner.queue.pop_front()?;
                let tx_waker = inner.tx_wakers.pop_front().map(|(_, w)| w);
                (item, tx_waker)
            };
            if let Some(w) = tx_waker {
                w.wake();
            }
            Some(item)
        }

        /// Receive the next message asynchronously, or `None` once all senders have been
        /// dropped and the queue is drained.
        pub fn recv(&mut self) -> RecvFuture<'_, T> {
            RecvFuture { receiver: self }
        }

        /// Close the channel to further sends; queued items can still be drained via `recv`.
        pub fn close(&mut self) {
            let wakers: Vec<Waker> = {
                let mut inner = self.inner.lock();
                inner.rx_closed = true;
                inner.rx_waker = None;
                inner.tx_wakers.drain(..).map(|(_, w)| w).collect()
            };
            for w in wakers {
                w.wake();
            }
        }

        /// Number of buffered items waiting in the channel.
        #[inline]
        pub fn len(&self) -> usize {
            self.inner.lock().queue.len()
        }

        /// Returns `true` if the channel currently has no buffered items.
        #[inline]
        pub fn is_empty(&self) -> bool {
            self.inner.lock().queue.is_empty()
        }
    }

    impl<T> Drop for Receiver<T> {
        fn drop(&mut self) {
            let (wakers, drained): (Vec<Waker>, VecDeque<T>) = {
                let mut inner = self.inner.lock();
                inner.rx_closed = true;
                inner.rx_waker = None;
                let wakers = inner.tx_wakers.drain(..).map(|(_, w)| w).collect();
                let drained = core::mem::take(&mut inner.queue);
                (wakers, drained)
            };
            drop(drained);
            for w in wakers {
                w.wake();
            }
        }
    }

    /// Future returned by [`Receiver::recv`].
    pub struct RecvFuture<'a, T> {
        receiver: &'a mut Receiver<T>,
    }

    impl<T> Future for RecvFuture<'_, T> {
        type Output = Option<T>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let (poll_res, tx_waker) = {
                let mut inner = self.receiver.inner.lock();
                if let Some(item) = inner.queue.pop_front() {
                    let tx_waker = inner.tx_wakers.pop_front().map(|(_, w)| w);
                    (Poll::Ready(Some(item)), tx_waker)
                } else if inner.sender_count == 0 {
                    (Poll::Ready(None), None)
                } else {
                    match &inner.rx_waker {
                        Some(existing) if existing.will_wake(cx.waker()) => {}
                        _ => inner.rx_waker = Some(cx.waker().clone()),
                    }
                    (Poll::Pending, None)
                }
            };
            if let Some(w) = tx_waker {
                w.wake();
            }
            poll_res
        }
    }
}

// ============================================================================
// Backwards-compatible `AsyncChannel`, `channel`, and `bounded_channel`
// ============================================================================

pub use mpsc::{Receiver, RecvFuture, SendError, SendFuture, Sender, TrySendError};

/// Bounded or unbounded cross-VCore async MPSC channel builder/container.
pub struct AsyncChannel<T> {
    inner: Arc<Mutex<mpsc::ChannelInner<T>>>,
}

impl<T> AsyncChannel<T> {
    /// Create a new unbounded async MPSC channel.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(mpsc::ChannelInner::new_unbounded())),
        }
    }

    /// Create a new bounded async MPSC channel holding at most `capacity` buffered messages
    /// (`capacity` is clamped to at least 1).
    pub fn bounded(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(mpsc::ChannelInner::new_bounded(capacity))),
        }
    }

    /// Split into a cloneable [`Sender`] and a single [`Receiver`].
    pub fn split(self) -> (Sender<T>, Receiver<T>) {
        let tx = Sender {
            inner: Arc::clone(&self.inner),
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

/// Create an unbounded cross-VCore async MPSC channel `(Sender<T>, Receiver<T>)`.
#[inline]
pub fn channel<T>() -> (Sender<T>, Receiver<T>) {
    mpsc::unbounded_channel()
}

/// Create a bounded cross-VCore async MPSC channel `(Sender<T>, Receiver<T>)`.
#[inline]
pub fn bounded_channel<T>(capacity: usize) -> (Sender<T>, Receiver<T>) {
    mpsc::channel(capacity)
}
