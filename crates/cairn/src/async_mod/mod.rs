//! Native `#![no_std]` completion-driven `async`/`await` task runtime for Cairn OS Layer-0 apps.
//!
//! Provides a cooperative, zero-external-dependency multi-task executor (`cairn::task`) backed
//! by Cairn's completion rings and `OP_WAIT_ANY` so idle domains park at 0% CPU while concurrent
//! tasks, timers, channels, capability waits, and async network/console I/O multiplex cleanly
//! on a single VCore.


mod channel;
mod combinators;
pub(crate) mod executor;
/// Cooperative async I/O wrappers over Cairn's TCP sockets and console stdin.
pub mod io;
#[cfg(test)]
mod tests;

pub use channel::{
    AsyncChannel, Receiver, RecvFuture, SendError, SendFuture, Sender, TrySendError,
    bounded_channel, channel,
};
pub use combinators::{Either, Join2, Select2, __select_next_start, join2, select2};
pub use crate::{join, select};
pub use executor::{
    JoinHandle, Sleep, TaskId, WaitCap, YieldNow, block_on, sleep_ms, sleep_ns, spawn, wait_cap,
    yield_now,
};
pub use io::{AsyncBufReader, AsyncTcpListener, AsyncTcpStream};
