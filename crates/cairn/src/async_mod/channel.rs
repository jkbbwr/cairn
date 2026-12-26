use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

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
