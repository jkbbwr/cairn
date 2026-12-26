use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};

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
