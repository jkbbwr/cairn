//! Native `#![no_std]` completion-driven `async`/`await` task runtime for Cairn OS Layer-0 apps.
//!
//! Provides a cooperative, zero-external-dependency per-VCore multi-task executor (`cairn::task`)
//! backed by Cairn's completion rings, `OP_WAIT_ANY`, and cross-VCore `OP_VCORE_WAKE` so idle
//! VCores park at 0% CPU while concurrent tasks, timers, cross-VCore `oneshot`/`mpsc` channels,
//! capability waits, and async network/console I/O multiplex cleanly across SMP cores.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;

use crate::error::{Error, Result};

/// Cross-VCore `Send` asynchronous channels (`oneshot`, `mpsc`, and `AsyncChannel`).
pub mod channel;
mod combinators;
pub(crate) mod executor;
/// Cooperative async I/O wrappers over Cairn's TCP sockets and console stdin.
pub mod io;
#[cfg(test)]
mod tests;

pub use channel::{
    AsyncChannel, Receiver, RecvFuture, SendError, SendFuture, Sender, TrySendError,
    bounded_channel, mpsc, oneshot,
};
pub use combinators::{Either, Join2, Select2, __select_next_start, join2, select2};
pub use crate::{join, select};
pub use executor::{
    JoinHandle, Sleep, TaskId, WaitCap, YieldNow, block_on, sleep_ms, sleep_ns, spawn, wait_cap,
    yield_now,
};
pub use io::{AsyncBufReader, AsyncTcpListener, AsyncTcpStream};

/// Create an unbounded cross-VCore async MPSC channel `(Sender<T>, Receiver<T>)`.
#[inline]
pub fn channel<T>() -> (Sender<T>, Receiver<T>) {
    channel::channel()
}

/// Run a thread-per-core asynchronous workload across `workers` SMP VCores.
///
/// Clamps `workers` to at least `1`, spawns `workers - 1` secondary VCore threads
/// (`worker_id` in `1..workers`) each running `block_on(make_worker(worker_id))`,
/// drives `block_on(make_worker(0))` on the calling VCore, joins all spawned worker
/// handles cleanly, and returns the first error encountered (if any) or `Ok(())`.
pub fn run_workers<F, Fut>(workers: usize, make_worker: F) -> Result<()>
where
    F: Fn(usize) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + 'static,
{
    let workers = workers.max(1);
    if workers == 1 {
        return block_on(make_worker(0));
    }

    let factory = Arc::new(make_worker);
    let mut handles = Vec::with_capacity(workers - 1);
    let mut spawn_err: Option<Error> = None;

    for worker_id in 1..workers {
        let f = Arc::clone(&factory);
        match crate::std_mod::thread::spawn(move || block_on(f(worker_id))) {
            Ok(h) => handles.push(h),
            Err(e) => {
                if spawn_err.is_none() {
                    spawn_err = Some(e);
                }
                break;
            }
        }
    }

    let mut first_err = block_on(factory(0)).err();
    if first_err.is_none() {
        first_err = spawn_err;
    }

    for h in handles {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) | Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
