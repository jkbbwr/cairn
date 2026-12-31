//! Cairn-style concurrent child spawn & zero-copy SPSC IPC channels (`cairn::ipc`).
//!
//! Provides high-level, safe, `#![no_std]` wrappers over `cairn.proc.v1`
//! (`PROC_SPAWN_IPC` / `PROC_WAIT_IPC`) and direct kernel-mediated zero-copy SPSC
//! rings paired with a 16-slot shared `BufferSlab` and wakeup `Doorbell`:
//!
//! - [`ChildChannel`]: Parent-side handle for spawning an isolated child domain,
//!   performing synchronous RPCs ([`ChildChannel::call`]) or pipelined multi-slot
//!   asynchronous messaging across slab slots `0..15` ([`ChildChannel::send_async`]
//!   + [`ChildChannel::poll_reply`] / [`ChildChannel::wait_reply`]), and reaping or
//!   terminating the child ([`ChildChannel::wait`], [`ChildChannel::try_wait`],
//!   [`ChildChannel::kill`], plus `Drop` safety).
//! - [`ParentChannel`]: Child-side handle attached from `IPC_*` `LaunchBlock`
//!   properties ([`ParentChannel::attach`]) for receiving parent requests
//!   ([`ParentChannel::recv`], [`ParentChannel::try_recv`]) and replying zero-copy
//!   to any in-flight request tag ([`ParentChannel::reply`]).

use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, Ordering};

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingConsumer, RingProducer, Sqe,
    errno,
};
use cairn_rt::SlabView;
use cairn_svc::proc::{
    IPC_CHANNEL_DEFAULT_VA, LaunchPropValue, PROC_WAIT_FLAG_KILL, PROC_WAIT_FLAG_NONBLOCK,
};

use crate::error::{Error, Result};
use crate::rt::{try_with_runtime, with_runtime, with_vcore_sys};
use crate::std::time;

/// Number of shared `BufferSlab` slots managed per direct SPSC IPC channel (`0..15`).
pub const IPC_SLAB_SLOTS: usize = 16;

const IPC_RING_VA_STRIDE: u64 = 0x0010_0000;
const IPC_RING_VA_SLOTS: u8 = 4;
const IPC_TAG_MASK: u64 = 0x7FFF_FFFF_FFFF_FFFF;

/// Bitmask tracking which of the 4 parent-side IPC VA windows (`0..4`) are currently mapped.
static IPC_VA_SLOT_MASK: AtomicU8 = AtomicU8::new(0);

fn claim_va_slot() -> Option<u8> {
    let mut cur = IPC_VA_SLOT_MASK.load(Ordering::Acquire);
    loop {
        let free = (0..IPC_RING_VA_SLOTS).find(|&idx| (cur & (1u8 << idx)) == 0)?;
        let next = cur | (1u8 << free);
        match IPC_VA_SLOT_MASK.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Some(free),
            Err(observed) => cur = observed,
        }
    }
}

fn release_va_slot(slot: u8) {
    if slot < IPC_RING_VA_SLOTS {
        IPC_VA_SLOT_MASK.fetch_and(!(1u8 << slot), Ordering::Release);
    }
}

/// Exit status of a reaped concurrent IPC child domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildExit {
    /// Exit status code reported by the child (or fault code if `faulted` is true).
    pub code: i32,
    /// `true` if the child domain faulted or was forcibly terminated.
    pub faulted: bool,
}

impl ChildExit {
    /// Returns `true` if the child exited cleanly with status code `0`.
    #[inline]
    pub const fn is_clean(&self) -> bool {
        !self.faulted && self.code == 0
    }
}

/// Metadata for a request received on [`ParentChannel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceivedMsg {
    /// Application-defined request opcode (`Sqe::opcode`).
    pub op: u16,
    /// Opaque request correlation tag to echo back in [`ParentChannel::reply`].
    pub tag: u64,
    /// Number of payload bytes copied into the caller's receive buffer.
    pub len: usize,
}

/// Completion metadata for an asynchronous request received via [`ChildChannel::poll_reply`]
/// or [`ChildChannel::wait_reply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// Correlation tag originally returned by [`ChildChannel::send_async`].
    pub tag: u64,
    /// Raw completion result (`>= 0` = reply byte length produced by child; `< 0` = Cairn errno).
    pub result: i64,
    /// Number of reply bytes copied into the caller's response buffer (`0` when `result < 0`).
    pub len: usize,
}

impl Reply {
    /// Returns `true` if the child completed the request without a negative error status.
    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.result >= 0
    }

    /// Converts the raw result into `Ok(copied_len)` or `Err(Error::Errno(status))`.
    #[inline]
    pub const fn status(&self) -> Result<usize> {
        if self.result < 0 {
            Err(Error::Errno(self.result))
        } else {
            Ok(self.len)
        }
    }
}

/// Shared 16-slot tracking table used on both producer (parent) and consumer (child) ends.
#[derive(Clone, Copy, Debug)]
struct SlotTracker {
    in_flight_mask: u16,
    next_slot: u16,
    last_slot_idx: u16,
    next_tag: u64,
    slot_tags: [u64; IPC_SLAB_SLOTS],
}

impl SlotTracker {
    const fn new() -> Self {
        Self {
            in_flight_mask: 0,
            next_slot: 0,
            last_slot_idx: 0,
            next_tag: 1,
            slot_tags: [0; IPC_SLAB_SLOTS],
        }
    }

    #[inline]
    fn find_free_slot(&self) -> Option<usize> {
        let start = (self.next_slot as usize) % IPC_SLAB_SLOTS;
        for off in 0..IPC_SLAB_SLOTS {
            let idx = (start + off) % IPC_SLAB_SLOTS;
            if (self.in_flight_mask & (1u16 << idx)) == 0 {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    fn peek_next_tag(&self) -> u64 {
        let masked = self.next_tag & IPC_TAG_MASK;
        if masked == 0 { 1 } else { masked }
    }

    #[inline]
    fn commit_send(&mut self, slot_idx: usize, tag: u64) {
        self.in_flight_mask |= 1u16 << slot_idx;
        self.slot_tags[slot_idx] = tag;
        self.next_slot = ((slot_idx + 1) % IPC_SLAB_SLOTS) as u16;
        let next = tag.wrapping_add(1) & IPC_TAG_MASK;
        self.next_tag = if next == 0 { 1 } else { next };
    }

    #[inline]
    fn release_for_cqe(&mut self, cqe: &Cqe) -> Option<usize> {
        for idx in 0..IPC_SLAB_SLOTS {
            if (self.in_flight_mask & (1u16 << idx)) != 0 && self.slot_tags[idx] == cqe.user_data {
                self.in_flight_mask &= !(1u16 << idx);
                self.slot_tags[idx] = 0;
                return Some(idx);
            }
        }
        let hinted = (cqe.aux64 & 0xFFFF_FFFF) as usize;
        if hinted < IPC_SLAB_SLOTS {
            self.in_flight_mask &= !(1u16 << hinted);
            self.slot_tags[hinted] = 0;
            return Some(hinted);
        }
        None
    }

    #[inline]
    fn record_received(&mut self, tag: u64, slot_idx: u32) {
        self.last_slot_idx = slot_idx as u16;
        let idx = slot_idx as usize;
        if idx < IPC_SLAB_SLOTS {
            self.in_flight_mask |= 1u16 << idx;
            self.slot_tags[idx] = tag;
        }
    }

    #[inline]
    fn take_received_slot(&mut self, tag: u64) -> u32 {
        for idx in 0..IPC_SLAB_SLOTS {
            if (self.in_flight_mask & (1u16 << idx)) != 0 && self.slot_tags[idx] == tag {
                self.in_flight_mask &= !(1u16 << idx);
                self.slot_tags[idx] = 0;
                return idx as u32;
            }
        }
        self.last_slot_idx as u32
    }

    #[inline]
    const fn in_flight_count(&self) -> usize {
        self.in_flight_mask.count_ones() as usize
    }
}

#[inline]
fn ring_peer_doorbell(db_cap: CapId) {
    if db_cap == CapId::INVALID {
        return;
    }
    let _ = with_vcore_sys(|sys, vc| {
        let ud = vc.alloc_ud();
        if sys.push_doorbell_ring(db_cap, ud).is_ok() {
            let _ = sys.submit();
            let _ = sys.drain_cq(|_| {});
        }
    });
}

#[inline]
unsafe fn build_slab(ring_va: u64, slab_slot: u16, slab_gen: u16, slot_size: u32) -> Option<SlabView> {
    if ring_va == 0 || slot_size < PAGE_SIZE as u32 {
        return None;
    }
    let slab_va = (ring_va + (2 * PAGE_SIZE) as u64) as usize as *mut u8;
    Some(unsafe {
        SlabView::new(
            slab_va,
            slab_slot,
            slab_gen,
            slot_size,
            IPC_SLAB_SLOTS as u32,
        )
    })
}

#[inline]
unsafe fn build_producer(ring_va: u64, ring_len: u32) -> Option<RingProducer> {
    if ring_va == 0 || ring_len < 2 || !ring_len.is_power_of_two() {
        return None;
    }
    Some(unsafe {
        RingProducer::new(
            NonNull::new(ring_va as usize as *mut ProducerControl)?,
            NonNull::new((ring_va + PAGE_SIZE as u64) as usize as *mut ConsumerControl)?,
            NonNull::new((ring_va + 64) as usize as *mut Sqe)?,
            ring_len,
            NonNull::new((ring_va + PAGE_SIZE as u64 + 64) as usize as *mut Cqe)?,
            ring_len,
        )
    })
}

#[inline]
unsafe fn build_consumer(ring_va: u64, ring_len: u32) -> Option<RingConsumer> {
    if ring_va == 0 || ring_len < 2 || !ring_len.is_power_of_two() {
        return None;
    }
    Some(unsafe {
        RingConsumer::new(
            NonNull::new(ring_va as usize as *mut ProducerControl)?,
            NonNull::new((ring_va + PAGE_SIZE as u64) as usize as *mut ConsumerControl)?,
            NonNull::new((ring_va + 64) as usize as *mut Sqe)?,
            ring_len,
            NonNull::new((ring_va + PAGE_SIZE as u64 + 64) as usize as *mut Cqe)?,
            ring_len,
        )
    })
}

/// Parent-side handle to a concurrently running child domain paired with a direct
/// zero-copy SPSC ring and 16-slot shared `BufferSlab`.
///
/// Dropping an active `ChildChannel` without calling [`Self::wait`] or [`Self::kill`]
/// automatically terminates and reaps the child via `PROC_WAIT_IPC(KILL)` so neither
/// the child domain nor supervisor handle is leaked.
pub struct ChildChannel {
    ring_va: u64,
    va_slot: Option<u8>,
    child_handle: u32,
    peer_domain_id: u32,
    db_cap: CapId,
    ring_len: u32,
    slot_size: u32,
    slab_slot: u16,
    slab_gen: u16,
    active: bool,
    slots: SlotTracker,
}

impl ChildChannel {
    /// Spawns child program `prog` with arguments `args` and a dedicated zero-copy
    /// SPSC IPC channel.
    pub fn spawn(prog: &str, args: &[&str]) -> Result<Self> {
        Self::spawn_with_env(prog, args, &[])
    }

    /// Spawns child program `prog` with arguments `args` and scoped environment
    /// key/value pairs `env` plus a dedicated zero-copy SPSC IPC channel.
    pub fn spawn_with_env(prog: &str, args: &[&str], env: &[(&str, &str)]) -> Result<Self> {
        if prog.is_empty() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }

        let (va_slot, parent_ring_va, rep) = try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let va_slot = claim_va_slot().ok_or(Error::Errno(errno::ERR_BUSY))?;
            let parent_ring_va = IPC_CHANNEL_DEFAULT_VA + (va_slot as u64) * IPC_RING_VA_STRIDE;
            match proc.proc_spawn_ipc(rt.sys, prog, args, env, parent_ring_va) {
                Ok(rep) => Ok((va_slot, parent_ring_va, rep)),
                Err(e) => {
                    release_va_slot(va_slot);
                    Err(Error::Errno(e))
                }
            }
        })?;

        Ok(Self {
            ring_va: parent_ring_va,
            va_slot: Some(va_slot),
            child_handle: rep.child_handle,
            peer_domain_id: rep.child_domain_id,
            db_cap: CapId(rep.parent_db_cap),
            ring_len: rep.ring_len,
            slot_size: rep.slot_size,
            slab_slot: rep.slab_slot,
            slab_gen: rep.slab_gen,
            active: true,
            slots: SlotTracker::new(),
        })
    }

    /// Constructs a `ChildChannel` directly over an already-mapped SPSC region (for unit tests).
    #[cfg(test)]
    pub(crate) unsafe fn from_raw_parts(
        ring_va: u64,
        ring_len: u32,
        slot_size: u32,
        slab_slot: u16,
        slab_gen: u16,
    ) -> Self {
        Self {
            ring_va,
            va_slot: None,
            child_handle: 0,
            peer_domain_id: 2,
            db_cap: CapId::INVALID,
            ring_len,
            slot_size,
            slab_slot,
            slab_gen,
            active: true,
            slots: SlotTracker::new(),
        }
    }

    /// Child domain ID assigned by Ring-0.
    #[inline]
    pub const fn peer_domain_id(&self) -> u32 {
        self.peer_domain_id
    }

    /// Supervisor handle identifying this child (`1..=4`).
    #[inline]
    pub const fn child_handle(&self) -> u32 {
        self.child_handle
    }

    /// Power-of-two capacity of the direct SPSC submission and completion queues.
    #[inline]
    pub const fn ring_len(&self) -> u32 {
        self.ring_len
    }

    /// Maximum byte payload size of a single shared `BufferSlab` slot.
    #[inline]
    pub const fn slot_size(&self) -> usize {
        self.slot_size as usize
    }

    /// Number of currently in-flight slab slots (`0..=16`).
    #[inline]
    pub const fn in_flight(&self) -> usize {
        self.slots.in_flight_count()
    }

    /// Returns `true` while the channel has not yet been reaped.
    #[inline]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    fn send_internal(&mut self, op: u16, req: &[u8], resp_hint_cap: usize) -> Result<(u64, usize)> {
        if !self.active {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        if req.len() > self.slot_size as usize {
            return Err(Error::Errno(errno::ERR_OVERFLOW));
        }

        let mut prod = unsafe { build_producer(self.ring_va, self.ring_len) }
            .ok_or(Error::Errno(errno::ERR_INVAL))?;
        let mut slab = unsafe {
            build_slab(self.ring_va, self.slab_slot, self.slab_gen, self.slot_size)
        }
        .ok_or(Error::Errno(errno::ERR_INVAL))?;

        let slot_idx = self
            .slots
            .find_free_slot()
            .ok_or(Error::Errno(errno::ERR_AGAIN))?;

        if !req.is_empty() && !slab.write_from(slot_idx as u32, 0, req) {
            return Err(Error::Errno(errno::ERR_INVAL));
        }

        let tag = self.slots.peek_next_tag();
        let sqe = Sqe {
            opcode: op,
            flags: 0,
            cap_or_grant: 0,
            user_data: tag,
            slab_slot: self.slab_slot,
            slab_gen: self.slab_gen,
            slot_idx: slot_idx as u32,
            slab_offset: 0,
            len: req.len() as u32,
            args: [resp_hint_cap.min(self.slot_size as usize) as u64, 0, 0, 0],
        };

        if prod.push_sqe(sqe).is_err() {
            return Err(Error::Errno(errno::ERR_AGAIN));
        }
        self.slots.commit_send(slot_idx, tag);
        if prod.flush_sq() {
            ring_peer_doorbell(self.db_cap);
        }
        Ok((tag, slot_idx))
    }

    /// Non-blocking zero-copy send across shared `BufferSlab` slots `0..15`.
    ///
    /// Allocates the next free slab slot round-robin, copies `req` into it, pushes an SQE,
    /// and wakes the child if needed. Returns the positive request `tag` (`>= 1`) to match
    /// against [`Self::poll_reply`] / [`Self::wait_reply`], or `Err(Error::Errno(ERR_AGAIN))`
    /// when the SQ ring or all 16 slab slots are currently in flight.
    pub fn send_async(&mut self, op: u16, req: &[u8]) -> Result<u64> {
        let (tag, _) = self.send_internal(op, req, self.slot_size as usize)?;
        Ok(tag)
    }

    /// Non-blocking poll for any completed reply CQE.
    ///
    /// Returns `Ok(None)` when no completion is queued yet, or `Ok(Some(Reply))` after
    /// releasing the request's slab slot and copying up to `resp.len()` reply bytes into `resp`.
    pub fn poll_reply(&mut self, resp: &mut [u8]) -> Result<Option<Reply>> {
        self.wait_reply(resp, 0)
    }

    /// Waits up to `timeout_ms` milliseconds (`0` = non-blocking) for any completed reply CQE,
    /// releases its slab slot, and copies up to `resp.len()` bytes into `resp`.
    pub fn wait_reply(&mut self, resp: &mut [u8], timeout_ms: u32) -> Result<Option<Reply>> {
        if !self.active {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        let mut prod = unsafe { build_producer(self.ring_va, self.ring_len) }
            .ok_or(Error::Errno(errno::ERR_INVAL))?;
        let slab = unsafe {
            build_slab(self.ring_va, self.slab_slot, self.slab_gen, self.slot_size)
        }
        .ok_or(Error::Errno(errno::ERR_INVAL))?;

        let cqe = if timeout_ms == 0 {
            match prod.pop_cqe() {
                Some(c) => {
                    prod.commit_cq();
                    c
                }
                None => return Ok(None),
            }
        } else {
            let deadline_ns =
                time::now_ns().saturating_add((timeout_ms as u64).saturating_mul(1_000_000));
            let mut spins = 0u32;
            loop {
                if let Some(c) = prod.pop_cqe() {
                    prod.commit_cq();
                    break c;
                }
                spins = spins.wrapping_add(1);
                if spins < 32 {
                    core::hint::spin_loop();
                } else {
                    let now = time::now_ns();
                    if now >= deadline_ns {
                        return Ok(None);
                    }
                    let polled = with_vcore_sys(|sys, vc| {
                        if let Some(c) = prod.pop_cqe() {
                            prod.commit_cq();
                            return Some(c);
                        }
                        if spins < 64 {
                            let _ = sys.yield_now();
                            return None;
                        }
                        vc.drain_active_bitmap();
                        sys.drain_wakeups();
                        if let Some(c) = prod.pop_cqe() {
                            prod.commit_cq();
                            return Some(c);
                        }
                        let rem = deadline_ns.saturating_sub(now).min(20_000_000);
                        let ud = vc.alloc_ud();
                        let _ = sys.wait_any(
                            [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                            rem,
                            ud,
                        );
                        let _ = sys.drain_cq(|_| {});
                        None
                    });
                    match polled {
                        Some(Some(c)) => break c,
                        Some(None) => {}
                        None => return Ok(None),
                    }
                }
            }
        };

        let slot_idx = self.slots.release_for_cqe(&cqe);
        if cqe.result < 0 {
            return Ok(Some(Reply {
                tag: cqe.user_data,
                result: cqe.result,
                len: 0,
            }));
        }

        let n = (cqe.result as usize)
            .min(resp.len())
            .min(self.slot_size as usize);
        if n > 0 {
            let slot_idx = slot_idx.ok_or(Error::Errno(errno::ERR_INVAL))?;
            if !slab.read_into(slot_idx as u32, 0, &mut resp[..n]) {
                return Err(Error::Errno(errno::ERR_INVAL));
            }
        }
        Ok(Some(Reply {
            tag: cqe.user_data,
            result: cqe.result,
            len: n,
        }))
    }

    /// Synchronous zero-copy RPC: sends `(op, req)` using the next free slab slot, waits for
    /// the matching reply CQE, copies up to `resp.len()` bytes into `resp`, and returns the
    /// number of bytes written to `resp` (or `Err(Error::Errno(status))` on negative reply).
    pub fn call(&mut self, op: u16, req: &[u8], resp: &mut [u8]) -> Result<usize> {
        let (tag, sent_slot) = self.send_internal(op, req, resp.len())?;

        let mut prod = unsafe { build_producer(self.ring_va, self.ring_len) }
            .ok_or(Error::Errno(errno::ERR_INVAL))?;
        let slab = unsafe {
            build_slab(self.ring_va, self.slab_slot, self.slab_gen, self.slot_size)
        }
        .ok_or(Error::Errno(errno::ERR_INVAL))?;

        let cqe = loop {
            let mut spins = 0u32;
            let next = loop {
                if let Some(c) = prod.pop_cqe() {
                    prod.commit_cq();
                    break c;
                }
                spins = spins.wrapping_add(1);
                if spins < 32 {
                    core::hint::spin_loop();
                } else {
                    let polled = with_vcore_sys(|sys, vc| {
                        if let Some(c) = prod.pop_cqe() {
                            prod.commit_cq();
                            return Some(c);
                        }
                        if spins < 64 {
                            let _ = sys.yield_now();
                            return None;
                        }
                        vc.drain_active_bitmap();
                        sys.drain_wakeups();
                        if let Some(c) = prod.pop_cqe() {
                            prod.commit_cq();
                            return Some(c);
                        }
                        let ud = vc.alloc_ud();
                        let _ = sys.wait_any(
                            [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                            5_000_000,
                            ud,
                        );
                        let _ = sys.drain_cq(|_| {});
                        None
                    });
                    match polled {
                        Some(Some(c)) => break c,
                        Some(None) if spins <= 2_000 => {}
                        _ => return Err(Error::Errno(errno::ERR_TIMEOUT)),
                    }
                }
            };
            let _ = self.slots.release_for_cqe(&next);
            if next.user_data == tag {
                break next;
            }
        };

        if cqe.result < 0 {
            return Err(Error::Errno(cqe.result));
        }
        let n = (cqe.result as usize)
            .min(resp.len())
            .min(self.slot_size as usize);
        if n > 0 && !slab.read_into(sent_slot as u32, 0, &mut resp[..n]) {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        Ok(n)
    }

    fn wait_inner(&mut self, flags: u64) -> Result<ChildExit> {
        if !self.active || self.child_handle == 0 {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        let handle = self.child_handle;
        let (code, faulted) = try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            proc.proc_wait_ipc(rt.sys, handle, flags)
                .map_err(Error::Errno)
        })?;
        self.active = false;
        self.child_handle = 0;
        if let Some(va_slot) = self.va_slot.take() {
            release_va_slot(va_slot);
        }
        Ok(ChildExit { code, faulted })
    }

    /// Blocks until the child domain exits and reaps its supervisor handle.
    pub fn wait(mut self) -> Result<ChildExit> {
        self.wait_inner(0)
    }

    /// Non-blocking check for child exit; returns `Ok(None)` if the child is still running.
    pub fn try_wait(&mut self) -> Result<Option<ChildExit>> {
        match self.wait_inner(PROC_WAIT_FLAG_NONBLOCK) {
            Ok(exit) => Ok(Some(exit)),
            Err(Error::Errno(errno::ERR_AGAIN)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Forcibly terminates and reaps the child domain (`PROC_WAIT_FLAG_KILL`).
    pub fn kill(mut self) -> Result<ChildExit> {
        self.wait_inner(PROC_WAIT_FLAG_KILL)
    }
}

impl Drop for ChildChannel {
    fn drop(&mut self) {
        if self.active && self.child_handle != 0 {
            let handle = self.child_handle;
            let _ = with_runtime(|rt| {
                if let Some(proc) = rt.proc.as_mut() {
                    let _ = proc.proc_wait_ipc(rt.sys, handle, PROC_WAIT_FLAG_KILL);
                }
            });
            self.active = false;
            self.child_handle = 0;
        }
        if let Some(va_slot) = self.va_slot.take() {
            release_va_slot(va_slot);
        }
    }
}

/// Child-side handle attached to the parent-provisioned direct zero-copy SPSC IPC ring.
pub struct ParentChannel {
    ring_va: u64,
    peer_domain_id: u32,
    db_cap: CapId,
    ring_len: u32,
    slot_size: u32,
    slab_slot: u16,
    slab_gen: u16,
    slots: SlotTracker,
}

impl ParentChannel {
    /// Attaches to the parent<->child IPC channel described by `IPC_*` `LaunchBlock` properties.
    pub fn attach() -> Result<Self> {
        try_with_runtime(|rt| {
            let meta = rt
                .proc_meta()
                .ok_or(Error::NotAvailable("launch metadata"))?;
            let view = meta
                .launch_view()
                .ok_or(Error::NotAvailable("launch block"))?;
            let prop_u64 = |k: &str| match view.prop_by_key(k)? {
                LaunchPropValue::Int(v) if v >= 0 => Some(v as u64),
                _ => None,
            };
            let ring_va = prop_u64("IPC_RING_VA").ok_or(Error::NotAvailable("parent IPC channel"))?;
            let slab_slot = prop_u64("IPC_SLAB_SLOT").ok_or(Error::Errno(errno::ERR_INVAL))? as u16;
            let slab_gen = prop_u64("IPC_SLAB_GEN").ok_or(Error::Errno(errno::ERR_INVAL))? as u16;
            let slot_size =
                prop_u64("IPC_SLAB_SLOT_SIZE").ok_or(Error::Errno(errno::ERR_INVAL))? as u32;
            let ring_len = prop_u64("IPC_RING_LEN").ok_or(Error::Errno(errno::ERR_INVAL))? as u32;
            let db_cap = prop_u64("IPC_DB_CAP").ok_or(Error::Errno(errno::ERR_INVAL))? as u32;
            let is_producer = prop_u64("IPC_IS_PRODUCER").unwrap_or(0);
            let parent_dom = prop_u64("IPC_PARENT_DOM_ID").unwrap_or(0) as u32;

            if is_producer != 0
                || ring_va == 0
                || ring_len < 2
                || !ring_len.is_power_of_two()
                || slot_size < PAGE_SIZE as u32
            {
                return Err(Error::Errno(errno::ERR_INVAL));
            }

            Ok(Self {
                ring_va,
                peer_domain_id: parent_dom,
                db_cap: CapId(db_cap),
                ring_len,
                slot_size,
                slab_slot,
                slab_gen,
                slots: SlotTracker::new(),
            })
        })
    }

    /// Constructs a `ParentChannel` directly over an already-mapped SPSC region (for unit tests).
    #[cfg(test)]
    pub(crate) unsafe fn from_raw_parts(
        ring_va: u64,
        ring_len: u32,
        slot_size: u32,
        slab_slot: u16,
        slab_gen: u16,
    ) -> Self {
        Self {
            ring_va,
            peer_domain_id: 1,
            db_cap: CapId::INVALID,
            ring_len,
            slot_size,
            slab_slot,
            slab_gen,
            slots: SlotTracker::new(),
        }
    }

    /// Parent domain ID that spawned this child.
    #[inline]
    pub const fn peer_domain_id(&self) -> u32 {
        self.peer_domain_id
    }

    /// Power-of-two capacity of the direct SPSC submission and completion queues.
    #[inline]
    pub const fn ring_len(&self) -> u32 {
        self.ring_len
    }

    /// Maximum byte payload size of a single shared `BufferSlab` slot.
    #[inline]
    pub const fn slot_size(&self) -> usize {
        self.slot_size as usize
    }

    /// Non-blocking receive of the next parent request into `buf`.
    ///
    /// Returns `Ok(None)` if no request is queued.
    pub fn try_recv(&mut self, buf: &mut [u8]) -> Result<Option<ReceivedMsg>> {
        self.recv(buf, 0)
    }

    /// Waits up to `timeout_ms` milliseconds (`0` = non-blocking) for a parent request and
    /// copies up to `buf.len()` payload bytes into `buf`.
    ///
    /// Returns `Ok(None)` if `timeout_ms` elapses with no incoming request.
    pub fn recv(&mut self, buf: &mut [u8], timeout_ms: u32) -> Result<Option<ReceivedMsg>> {
        let mut cons = unsafe { build_consumer(self.ring_va, self.ring_len) }
            .ok_or(Error::Errno(errno::ERR_INVAL))?;
        let slab = unsafe {
            build_slab(self.ring_va, self.slab_slot, self.slab_gen, self.slot_size)
        }
        .ok_or(Error::Errno(errno::ERR_INVAL))?;

        let deadline_ns = if timeout_ms == 0 {
            0u64
        } else {
            time::now_ns().saturating_add((timeout_ms as u64).saturating_mul(1_000_000))
        };

        let sqe = loop {
            cons.clear_notify_on_empty();
            if let Some(sqe) = cons.pop_sqe() {
                cons.commit_sq();
                break sqe;
            }
            if timeout_ms == 0 {
                return Ok(None);
            }
            let now = time::now_ns();
            if now >= deadline_ns {
                return Ok(None);
            }
            let waited = with_vcore_sys(|sys, vc| {
                vc.drain_active_bitmap();
                sys.drain_wakeups();
                if cons.arm_notify_and_check_empty() {
                    let rem = deadline_ns.saturating_sub(now).min(20_000_000);
                    let ud = vc.alloc_ud();
                    let _ = sys.wait_any(
                        [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                        rem,
                        ud,
                    );
                    let _ = sys.drain_cq(|_| {});
                }
            });
            if waited.is_none() {
                return Ok(None);
            }
        };

        self.slots.record_received(sqe.user_data, sqe.slot_idx);
        let n = (sqe.len as usize)
            .min(buf.len())
            .min(self.slot_size as usize);
        if n > 0 && !slab.read_into(sqe.slot_idx, sqe.slab_offset, &mut buf[..n]) {
            return Err(Error::Errno(errno::ERR_INVAL));
        }

        Ok(Some(ReceivedMsg {
            op: sqe.opcode,
            tag: sqe.user_data,
            len: n,
        }))
    }

    /// Sends a zero-copy reply for `tag` (received from [`Self::recv`] or [`Self::try_recv`]).
    ///
    /// If `status < 0`, `status` is delivered as the negative CQE error result and `resp`
    /// is not written; otherwise `resp` is copied into the request's slab slot and `resp.len()`
    /// is delivered as the CQE result.
    pub fn reply(&mut self, tag: u64, status: i64, resp: &[u8]) -> Result<()> {
        if resp.len() > self.slot_size as usize {
            return Err(Error::Errno(errno::ERR_OVERFLOW));
        }
        let mut cons = unsafe { build_consumer(self.ring_va, self.ring_len) }
            .ok_or(Error::Errno(errno::ERR_INVAL))?;
        let mut slab = unsafe {
            build_slab(self.ring_va, self.slab_slot, self.slab_gen, self.slot_size)
        }
        .ok_or(Error::Errno(errno::ERR_INVAL))?;

        let slot_idx = self.slots.take_received_slot(tag);
        if status >= 0 && !resp.is_empty() && !slab.write_from(slot_idx, 0, resp) {
            return Err(Error::Errno(errno::ERR_INVAL));
        }

        let result = if status < 0 {
            status
        } else {
            resp.len() as i64
        };
        let cqe = Cqe::slab(tag, result, 0, self.slab_slot, self.slab_gen, slot_idx, 0);
        if cons.push_cqe(cqe).is_err() {
            return Err(Error::Errno(errno::ERR_AGAIN));
        }
        cons.flush_cq();
        ring_peer_doorbell(self.db_cap);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;

    use super::*;

    #[repr(C, align(4096))]
    struct TestIpcRegion([u8; (2 + IPC_SLAB_SLOTS) * PAGE_SIZE]);

    fn make_channel_pair(ring_len: u32) -> (Box<TestIpcRegion>, ChildChannel, ParentChannel) {
        let mut region = Box::new(TestIpcRegion([0u8; (2 + IPC_SLAB_SLOTS) * PAGE_SIZE]));
        let base = region.0.as_mut_ptr();
        unsafe {
            base.cast::<ProducerControl>().write(ProducerControl::new());
            base.add(PAGE_SIZE)
                .cast::<ConsumerControl>()
                .write(ConsumerControl::new());
        }
        let va = base as usize as u64;
        let child = unsafe { ChildChannel::from_raw_parts(va, ring_len, PAGE_SIZE as u32, 3, 7) };
        let parent = unsafe { ParentChannel::from_raw_parts(va, ring_len, PAGE_SIZE as u32, 3, 7) };
        (region, child, parent)
    }

    #[test]
    fn uninitialized_runtime_returns_not_available() {
        assert!(matches!(
            ChildChannel::spawn("ipc-pong", &[]),
            Err(Error::NotAvailable(_))
        ));
        assert!(matches!(
            ParentChannel::attach(),
            Err(Error::NotAvailable(_))
        ));
    }

    #[test]
    fn multi_slot_pipelined_async_send_out_of_order_reply_and_rotation() {
        // 32-entry ring so all 16 slab slots can be in flight simultaneously.
        let (_region, mut child, mut parent) = make_channel_pair(32);

        // Send all 16 slots without waiting for replies.
        let mut tags = Vec::new();
        for i in 0..IPC_SLAB_SLOTS {
            let payload = [i as u8; 8];
            let tag = child.send_async(100 + i as u16, &payload).unwrap();
            assert_eq!(tag, (i as u64) + 1);
            tags.push(tag);
        }
        assert_eq!(child.in_flight(), IPC_SLAB_SLOTS);

        // 17th send must fail with ERR_AGAIN because all 16 slab slots are busy.
        assert_eq!(
            child.send_async(999, b"full"),
            Err(Error::Errno(errno::ERR_AGAIN))
        );

        // Child receives all 16 messages before replying to any.
        let mut received = Vec::new();
        for i in 0..IPC_SLAB_SLOTS {
            let mut rx = [0u8; 32];
            let msg = parent.try_recv(&mut rx).unwrap().expect("expected message");
            assert_eq!(msg.op, 100 + i as u16);
            assert_eq!(msg.tag, tags[i]);
            assert_eq!(msg.len, 8);
            assert_eq!(&rx[..8], &[i as u8; 8]);
            received.push(msg);
        }
        assert_eq!(parent.try_recv(&mut [0u8; 8]).unwrap(), None);

        // Child replies in REVERSE order to verify per-tag slot tracking (not just last_slot_idx!).
        for (idx, msg) in received.iter().enumerate().rev() {
            if idx == 3 {
                parent.reply(msg.tag, errno::ERR_NOSYS, &[]).unwrap();
            } else {
                let body = [(0xA0 + idx) as u8; 4];
                parent.reply(msg.tag, 0, &body).unwrap();
            }
        }

        // Parent polls all 16 replies and verifies every payload & error status matches its tag.
        let mut resp = [0u8; 32];
        for idx in (0..IPC_SLAB_SLOTS).rev() {
            let rep = child
                .poll_reply(&mut resp)
                .unwrap()
                .expect("expected reply");
            assert_eq!(rep.tag, tags[idx]);
            if idx == 3 {
                assert!(!rep.is_ok());
                assert_eq!(rep.status(), Err(Error::Errno(errno::ERR_NOSYS)));
                assert_eq!(rep.len, 0);
            } else {
                assert!(rep.is_ok());
                assert_eq!(rep.status(), Ok(4));
                assert_eq!(&resp[..4], &[(0xA0 + idx) as u8; 4]);
            }
        }
        assert_eq!(child.in_flight(), 0);
        assert_eq!(child.poll_reply(&mut resp).unwrap(), None);

        // Verify sending again works cleanly after all slots are released.
        let tag_next = child.send_async(7, b"again").unwrap();
        assert_eq!(tag_next, (IPC_SLAB_SLOTS as u64) + 1);
        assert_eq!(child.in_flight(), 1);

        let mut rx = [0u8; 16];
        let msg = parent.try_recv(&mut rx).unwrap().unwrap();
        assert_eq!(msg.op, 7);
        assert_eq!(msg.tag, tag_next);
        assert_eq!(&rx[..msg.len], b"again");
        parent.reply(msg.tag, 0, b"ok").unwrap();

        let rep = child.poll_reply(&mut resp).unwrap().unwrap();
        assert_eq!(rep.tag, tag_next);
        assert_eq!(&resp[..rep.len], b"ok");
        assert_eq!(child.in_flight(), 0);
    }

    #[test]
    fn overflow_guards_and_va_slot_pool() {
        let (_region, mut child, mut parent) = make_channel_pair(16);
        let too_big = [0u8; PAGE_SIZE + 1];
        assert_eq!(
            child.send_async(1, &too_big),
            Err(Error::Errno(errno::ERR_OVERFLOW))
        );
        assert_eq!(
            parent.reply(1, 0, &too_big),
            Err(Error::Errno(errno::ERR_OVERFLOW))
        );

        // Claim and release all 4 VA slots.
        let s0 = claim_va_slot().unwrap();
        let s1 = claim_va_slot().unwrap();
        let s2 = claim_va_slot().unwrap();
        let s3 = claim_va_slot().unwrap();
        assert_eq!(claim_va_slot(), None);
        release_va_slot(s1);
        assert_eq!(claim_va_slot(), Some(s1));
        release_va_slot(s0);
        release_va_slot(s1);
        release_va_slot(s2);
        release_va_slot(s3);
        assert_eq!(IPC_VA_SLOT_MASK.load(Ordering::Acquire), 0);
    }
}
