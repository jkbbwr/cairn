//! Cache-line-aligned, zero-syscall supervisor-to-child lifecycle event mailbox
//! placed in the trailing 64 bytes of shared `BufferSlab` slot 15 (`LAUNCH_SLAB_SLOT_IDX`).
//!
//! Delivery uses Cairn's existing shared `BufferSlab` and `Doorbell` capabilities with
//! zero kernel ABI changes:
//! 1. Supervisor writes event parameters (`grace_ms`, `arg`), increments `seq`, and sets
//!    the event bit in `pending_mask` (`SeqCst`).
//! 2. Supervisor rings the child's existing `Doorbell` (`OP_DOORBELL_RING`), immediately
//!    waking the child's `OP_WAIT_ANY` reactor.
//! 3. Child atomically claims the highest-priority pending event via [`LifecycleMailbox::take_next`],
//!    handles it, and calls [`LifecycleMailbox::ack`] to update `state` and `ack_seq`.

use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

use cairn_rt::SlabView;

use super::launch::LAUNCH_SLAB_SLOT_IDX;

/// Magic number identifying an initialized [`LifecycleMailbox`] (`"LIFE"` in big-endian ASCII).
pub const LIFECYCLE_MAGIC: u32 = 0x4C49_4645;

/// Fixed byte size of [`LifecycleMailbox`] (one 64-byte cache line).
pub const LIFECYCLE_MAILBOX_SIZE: usize = 64;

/// Minimum slot 15 length required for [`super::encode_launch_block_with_props`] to carve out
/// and initialize a trailing [`LifecycleMailbox`].
pub const LIFECYCLE_MIN_SLOT_LEN: usize = 512;

/// Exit status reported by the supervisor (`init`) when a child domain is forcibly torn down
/// via capability revocation after an interactive `Ctrl+C` (`LifecycleEvent::Interrupt`) —
/// either on a second `Ctrl+C` or once its cooperative drain grace period expires.
///
/// Uses a distinct non-zero exit code (`130`) outside normal application error codes (`1..=125`)
/// and supervisor fault/timeout codes (`-1`, `-2`).
pub const EXIT_INTERRUPTED: i64 = 130;

/// Bitmask flags stored in [`LifecycleMailbox::pending_mask`].
pub mod lifecycle_flag {
    /// Interactive `Ctrl+C` / cancellation request.
    pub const INTERRUPT: u32 = 1 << 0;
    /// Graceful stop request with bounded drain grace period.
    pub const STOP: u32 = 1 << 1;
    /// Reload configuration, certificates, or store state without restarting.
    pub const RELOAD: u32 = 1 << 2;
    /// Binary-defined upgrade/migration notification (analogous to `SIGHUP`): the receiving
    /// process decides how to react (e.g. reload configuration, re-open store snapshots,
    /// migrate state in-place, or optionally drain).
    pub const UPGRADE: u32 = 1 << 3;
    /// System memory pressure advisory (shed non-essential caches).
    pub const MEMORY_PRESSURE: u32 = 1 << 4;
    /// Host reboot or poweroff deadline notice.
    pub const SHUTDOWN: u32 = 1 << 5;
    /// Bitmask covering cancellation/termination lifecycle events (`Interrupt | Stop | Shutdown`).
    pub const CANCEL_MASK: u32 = INTERRUPT | STOP | SHUTDOWN;
}

/// Discriminant and bitmask kind for capability-native lifecycle events.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleEventKind {
    Interrupt = lifecycle_flag::INTERRUPT,
    Stop = lifecycle_flag::STOP,
    Reload = lifecycle_flag::RELOAD,
    Upgrade = lifecycle_flag::UPGRADE,
    MemoryPressure = lifecycle_flag::MEMORY_PRESSURE,
    Shutdown = lifecycle_flag::SHUTDOWN,
}

impl LifecycleEventKind {
    pub const INTERRUPT: u32 = lifecycle_flag::INTERRUPT;
    pub const STOP: u32 = lifecycle_flag::STOP;
    pub const RELOAD: u32 = lifecycle_flag::RELOAD;
    pub const UPGRADE: u32 = lifecycle_flag::UPGRADE;
    pub const MEMORY_PRESSURE: u32 = lifecycle_flag::MEMORY_PRESSURE;
    pub const SHUTDOWN: u32 = lifecycle_flag::SHUTDOWN;

    /// Returns the single-bit mask corresponding to this event kind.
    #[inline]
    pub const fn bit(self) -> u32 {
        self as u32
    }

    /// Converts a single-bit flag mask into a [`LifecycleEventKind`].
    #[inline]
    pub const fn from_bit(bit: u32) -> Option<Self> {
        match bit {
            lifecycle_flag::INTERRUPT => Some(Self::Interrupt),
            lifecycle_flag::STOP => Some(Self::Stop),
            lifecycle_flag::RELOAD => Some(Self::Reload),
            lifecycle_flag::UPGRADE => Some(Self::Upgrade),
            lifecycle_flag::MEMORY_PRESSURE => Some(Self::MemoryPressure),
            lifecycle_flag::SHUTDOWN => Some(Self::Shutdown),
            _ => None,
        }
    }
}

/// Typed lifecycle event delivered through a domain's [`LifecycleMailbox`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleEvent {
    /// Interactive `Ctrl+C` / cancellation request.
    Interrupt,
    /// Graceful stop request with bounded `grace_ms` drain window.
    Stop { grace_ms: u32 },
    /// Live configuration/certificate/store reload for `generation`.
    Reload { generation: u64 },
    /// Binary-defined upgrade/migration hook (analogous to `SIGHUP`) for `generation`.
    ///
    /// Unlike cancellation events (`Interrupt`, `Stop`, `Shutdown`), `Upgrade` does not
    /// mandate exiting: each binary defines its own behavior (such as reloading config,
    /// refreshing credentials or store snapshots, migrating state in-place, or draining
    /// within the optional advisory `grace_ms` window).
    Upgrade { generation: u64, grace_ms: u32 },
    /// Advisory memory pressure level (higher = more urgent cache shedding).
    MemoryPressure { level: u32 },
    /// Host shutdown/reboot notice with `deadline_ms` remaining before teardown.
    Shutdown { deadline_ms: u32 },
}

impl LifecycleEvent {
    /// Returns the [`LifecycleEventKind`] of this event.
    #[inline]
    pub const fn kind(self) -> LifecycleEventKind {
        match self {
            Self::Interrupt => LifecycleEventKind::Interrupt,
            Self::Stop { .. } => LifecycleEventKind::Stop,
            Self::Reload { .. } => LifecycleEventKind::Reload,
            Self::Upgrade { .. } => LifecycleEventKind::Upgrade,
            Self::MemoryPressure { .. } => LifecycleEventKind::MemoryPressure,
            Self::Shutdown { .. } => LifecycleEventKind::Shutdown,
        }
    }

    /// Returns the bitmask flag for this event.
    #[inline]
    pub const fn bit(self) -> u32 {
        self.kind().bit()
    }

    /// Returns `true` if this event requests cancellation/termination (`Interrupt`, `Stop`, or `Shutdown`).
    #[inline]
    pub const fn is_cancel(self) -> bool {
        matches!(self, Self::Interrupt | Self::Stop { .. } | Self::Shutdown { .. })
    }

    /// Encodes this event into wire parts `(event_bit, grace_ms, arg)`.
    #[inline]
    pub const fn to_parts(self) -> (u32, u32, u64) {
        match self {
            Self::Interrupt => (lifecycle_flag::INTERRUPT, 0, 0),
            Self::Stop { grace_ms } => (lifecycle_flag::STOP, grace_ms, 0),
            Self::Reload { generation } => (lifecycle_flag::RELOAD, 0, generation),
            Self::Upgrade { generation, grace_ms } => {
                (lifecycle_flag::UPGRADE, grace_ms, generation)
            }
            Self::MemoryPressure { level } => (lifecycle_flag::MEMORY_PRESSURE, 0, level as u64),
            Self::Shutdown { deadline_ms } => (lifecycle_flag::SHUTDOWN, deadline_ms, 0),
        }
    }

    /// Decodes wire parts `(event_bit, grace_ms, arg)` into a typed [`LifecycleEvent`].
    #[inline]
    pub const fn from_parts(bit: u32, grace_ms: u32, arg: u64) -> Option<Self> {
        match bit {
            lifecycle_flag::INTERRUPT => Some(Self::Interrupt),
            lifecycle_flag::STOP => Some(Self::Stop { grace_ms }),
            lifecycle_flag::RELOAD => Some(Self::Reload { generation: arg }),
            lifecycle_flag::UPGRADE => Some(Self::Upgrade {
                generation: arg,
                grace_ms,
            }),
            lifecycle_flag::MEMORY_PRESSURE => Some(Self::MemoryPressure { level: arg as u32 }),
            lifecycle_flag::SHUTDOWN => Some(Self::Shutdown {
                deadline_ms: grace_ms,
            }),
            _ => None,
        }
    }
}

/// Child-reported lifecycle state published in [`LifecycleMailbox::state`].
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LifecycleState {
    #[default]
    Running = 0,
    Reloading = 1,
    Draining = 2,
    ReadyToExit = 3,
}

impl LifecycleState {
    /// Decodes a raw `u32` state value (unknown values default to [`Self::Running`]).
    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Running,
            1 => Self::Reloading,
            2 => Self::Draining,
            3 => Self::ReadyToExit,
            _ => Self::Running,
        }
    }
}

/// Returns the byte offset of [`LifecycleMailbox`] at the tail of slot 15 (`slot_size - 64`),
/// or `None` if `slot_size < LIFECYCLE_MIN_SLOT_LEN`.
#[inline]
pub const fn lifecycle_mailbox_offset(slot_size: usize) -> Option<usize> {
    if slot_size < LIFECYCLE_MIN_SLOT_LEN {
        None
    } else {
        Some(slot_size - LIFECYCLE_MAILBOX_SIZE)
    }
}

/// Cache-line-aligned 64-byte shared lifecycle mailbox located at the tail of `BufferSlab` slot 15.
#[repr(C, align(64))]
pub struct LifecycleMailbox {
    pub magic: u32,
    pub pending_mask: AtomicU32,
    pub seq: AtomicU32,
    pub grace_ms: AtomicU32,
    pub arg: AtomicU64,
    pub ack_seq: AtomicU32,
    pub state: AtomicU32,
    /// Monotonic kernel timestamp (`ns`) of the child's latest main-loop heartbeat
    /// (`0` until the child opts in via [`LifecycleMailbox::beat`]). Read lock-free by the
    /// supervisor watchdog to detect hung-but-alive system services.
    pub heartbeat_ns: AtomicU64,
    pub _reserved: [u32; 6],
}

const _: () = {
    assert!(size_of::<LifecycleMailbox>() == LIFECYCLE_MAILBOX_SIZE);
    assert!(align_of::<LifecycleMailbox>() == 64);
};

/// Priority order used by [`LifecycleMailbox::take_next`] when multiple events are pending.
const TAKE_PRIORITY: [u32; 6] = [
    lifecycle_flag::SHUTDOWN,
    lifecycle_flag::INTERRUPT,
    lifecycle_flag::STOP,
    lifecycle_flag::UPGRADE,
    lifecycle_flag::RELOAD,
    lifecycle_flag::MEMORY_PRESSURE,
];

/// Priority order used by [`LifecycleMailbox::take_cancel`] for cancellation-only waiters.
const CANCEL_PRIORITY: [u32; 3] = [
    lifecycle_flag::SHUTDOWN,
    lifecycle_flag::INTERRUPT,
    lifecycle_flag::STOP,
];

impl Default for LifecycleMailbox {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl LifecycleMailbox {
    /// Creates an initialized, empty [`LifecycleMailbox`] in [`LifecycleState::Running`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            magic: LIFECYCLE_MAGIC,
            pending_mask: AtomicU32::new(0),
            seq: AtomicU32::new(0),
            grace_ms: AtomicU32::new(0),
            arg: AtomicU64::new(0),
            ack_seq: AtomicU32::new(0),
            state: AtomicU32::new(LifecycleState::Running as u32),
            heartbeat_ns: AtomicU64::new(0),
            _reserved: [0; 6],
        }
    }

    /// Initializes or resets this mailbox in place with [`LIFECYCLE_MAGIC`], zeroed counters,
    /// and [`LifecycleState::Running`].
    #[inline]
    pub fn init(&mut self) {
        self.pending_mask.store(0, Ordering::Relaxed);
        self.seq.store(0, Ordering::Relaxed);
        self.grace_ms.store(0, Ordering::Relaxed);
        self.arg.store(0, Ordering::Relaxed);
        self.ack_seq.store(0, Ordering::Relaxed);
        self.state
            .store(LifecycleState::Running as u32, Ordering::Relaxed);
        self.heartbeat_ns.store(0, Ordering::Relaxed);
        self._reserved = [0; 6];
        self.magic = LIFECYCLE_MAGIC;
        fence(Ordering::Release);
    }

    /// Returns `true` if the mailbox carries [`LIFECYCLE_MAGIC`].
    #[inline]
    pub fn is_valid(&self) -> bool {
        // SAFETY: `self.magic` is an initialized 4-byte field within `&self`.
        let magic = unsafe { core::ptr::read_volatile(&self.magic) };
        fence(Ordering::Acquire);
        magic == LIFECYCLE_MAGIC
    }

    /// Supervisor side: posts `event` into the mailbox and returns the monotonic non-zero
    /// sequence number assigned to this post.
    ///
    /// Callers should ring the child's `Doorbell` immediately after `post` so any parked
    /// `OP_WAIT_ANY` reactor wakes immediately.
    pub fn post(&self, event: LifecycleEvent) -> u32 {
        let (bit, grace_ms, arg) = event.to_parts();
        if matches!(
            event,
            LifecycleEvent::Stop { .. }
                | LifecycleEvent::Upgrade { .. }
                | LifecycleEvent::Shutdown { .. }
        ) {
            self.grace_ms.store(grace_ms, Ordering::Relaxed);
        }
        if matches!(
            event,
            LifecycleEvent::Reload { .. }
                | LifecycleEvent::Upgrade { .. }
                | LifecycleEvent::MemoryPressure { .. }
        ) {
            self.arg.store(arg, Ordering::Relaxed);
        }

        // Advance `seq` before setting `pending_mask` so any child observing the bit with
        // Acquire/AcqRel is guaranteed to see the updated `seq`, `grace_ms`, and `arg`.
        let mut new_seq = self.seq.fetch_add(1, Ordering::Release).wrapping_add(1);
        if new_seq == 0 {
            new_seq = self.seq.fetch_add(1, Ordering::Release).wrapping_add(1);
        }
        self.pending_mask.fetch_or(bit, Ordering::SeqCst);
        new_seq
    }

    /// Supervisor side: returns the latest sequence number acknowledged by the child.
    #[inline]
    pub fn ack_seq(&self) -> u32 {
        self.ack_seq.load(Ordering::Acquire)
    }

    /// Supervisor side: returns the child's latest reported [`LifecycleState`].
    #[inline]
    pub fn state(&self) -> LifecycleState {
        LifecycleState::from_u32(self.state.load(Ordering::Acquire))
    }

    /// Supervisor side: returns `true` if the child has acknowledged at least `seq`.
    #[inline]
    pub fn is_acked(&self, seq: u32) -> bool {
        if seq == 0 {
            return true;
        }
        let ack = self.ack_seq.load(Ordering::Acquire);
        ack != 0 && ack.wrapping_sub(seq) < 0x8000_0000
    }

    /// Child side: returns the raw pending bitmask (`0` when no lifecycle events are queued).
    #[inline]
    pub fn pending_mask(&self) -> u32 {
        self.pending_mask.load(Ordering::Acquire)
    }

    /// Child side: returns `true` if any lifecycle event bit is currently pending.
    #[inline]
    pub fn has_pending(&self) -> bool {
        self.pending_mask.load(Ordering::Acquire) != 0
    }

    /// Child side: returns `true` if any cancellation event (`Interrupt | Stop | Shutdown`) is pending.
    #[inline]
    pub fn has_cancel_pending(&self) -> bool {
        (self.pending_mask.load(Ordering::Acquire) & lifecycle_flag::CANCEL_MASK) != 0
    }

    /// Child side: atomically claims and clears the highest-priority pending lifecycle event
    /// (`Shutdown > Interrupt > Stop > Upgrade > Reload > MemoryPressure`), returning `(seq, event)`.
    pub fn take_next(&self) -> Option<(u32, LifecycleEvent)> {
        self.take_from_priority(&TAKE_PRIORITY)
    }

    /// Child side: atomically claims and clears the highest-priority pending cancellation event
    /// (`Shutdown > Interrupt > Stop`), leaving non-cancel events (`Reload`, `Upgrade`,
    /// `MemoryPressure`) pending for `next()` consumers.
    pub fn take_cancel(&self) -> Option<(u32, LifecycleEvent)> {
        self.take_from_priority(&CANCEL_PRIORITY)
    }

    fn take_from_priority(&self, priority: &[u32]) -> Option<(u32, LifecycleEvent)> {
        loop {
            let mask = self.pending_mask.load(Ordering::Acquire);
            if mask == 0 {
                return None;
            }
            let Some(&bit) = priority.iter().find(|&&b| (mask & b) != 0) else {
                return None;
            };
            if self
                .pending_mask
                .compare_exchange_weak(mask, mask & !bit, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let seq = self.seq.load(Ordering::Acquire);
                let grace_ms = self.grace_ms.load(Ordering::Acquire);
                let arg = self.arg.load(Ordering::Acquire);
                if let Some(ev) = LifecycleEvent::from_parts(bit, grace_ms, arg) {
                    return Some((seq, ev));
                }
            }
        }
    }

    /// Child side: updates reported [`LifecycleState`] without modifying `ack_seq`.
    #[inline]
    pub fn set_state(&self, state: LifecycleState) {
        self.state.store(state as u32, Ordering::Release);
    }

    /// Child side: stamps a monotonic liveness heartbeat timestamp (clamped to `>= 1`) so
    /// the supervisor watchdog can detect hung-but-alive service loops without blocking IPC.
    #[inline]
    pub fn beat(&self, now_ns: u64) {
        self.heartbeat_ns.store(now_ns.max(1), Ordering::Release);
    }

    /// Supervisor side: returns the child's latest monotonic heartbeat timestamp (`0` if the
    /// child has not opted into heartbeat reporting yet).
    #[inline]
    pub fn heartbeat_ns(&self) -> u64 {
        self.heartbeat_ns.load(Ordering::Acquire)
    }

    /// Child side: acknowledges receipt/handling of `seq` and publishes `state`.
    #[inline]
    pub fn ack(&self, seq: u32, state: LifecycleState) {
        self.state.store(state as u32, Ordering::Release);
        if seq != 0 {
            self.ack_seq.store(seq, Ordering::Release);
        }
    }
}

/// Borrows the validated [`LifecycleMailbox`] at the tail of `BufferSlab` slot 15, if present
/// and properly 64-byte aligned.
#[inline]
pub fn lifecycle_mailbox_from_slab(slab: &SlabView) -> Option<&LifecycleMailbox> {
    let slot_size = slab.slot_size() as usize;
    let off = lifecycle_mailbox_offset(slot_size)?;
    let slice = slab.slot_slice(
        LAUNCH_SLAB_SLOT_IDX,
        off as u32,
        LIFECYCLE_MAILBOX_SIZE as u32,
    )?;
    let ptr = slice.as_ptr();
    if !(ptr as usize).is_multiple_of(align_of::<LifecycleMailbox>()) {
        return None;
    }
    // SAFETY: `slice` spans 64 valid bytes inside slot 15, pointer alignment is verified to be
    // 64 bytes, and `LifecycleMailbox` uses interior atomics + validated `LIFECYCLE_MAGIC`.
    let mb = unsafe { &*ptr.cast::<LifecycleMailbox>() };
    if mb.is_valid() { Some(mb) } else { None }
}

/// Initializes a fresh [`LifecycleMailbox`] at the tail of `BufferSlab` slot 15 and returns
/// its virtual address in the caller's address space, if slot 15 is present and 64-byte aligned.
#[inline]
pub fn init_lifecycle_mailbox_in_slab(slab: &mut SlabView) -> Option<usize> {
    let slot_size = slab.slot_size() as usize;
    let off = lifecycle_mailbox_offset(slot_size)?;
    let slice = slab.slot_slice_mut(
        LAUNCH_SLAB_SLOT_IDX,
        off as u32,
        LIFECYCLE_MAILBOX_SIZE as u32,
    )?;
    let ptr = slice.as_mut_ptr();
    if !(ptr as usize).is_multiple_of(align_of::<LifecycleMailbox>()) {
        return None;
    }
    // SAFETY: `slice` spans 64 writable bytes inside slot 15 with verified 64-byte alignment.
    let mb = unsafe { &mut *ptr.cast::<LifecycleMailbox>() };
    mb.init();
    Some(ptr as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_mailbox_heartbeat_roundtrip() {
        let mut mb = LifecycleMailbox::new();
        mb.init();
        assert!(mb.is_valid());
        assert_eq!(mb.heartbeat_ns(), 0);
        mb.beat(0);
        assert_eq!(mb.heartbeat_ns(), 1);
        mb.beat(42_000_000_000);
        assert_eq!(mb.heartbeat_ns(), 42_000_000_000);
    }
}
