//! Generic `#![no_std]` SPSC RPC transport for Cairn out-of-process services.
//!
//! Encapsulates the shared SPSC client and server plumbing used across `blk-svc`,
//! `tty-svc`, `net-svc`, `broker-svc`, `cairn.proc.v1`, and `cairn.sh.v1`:
//! - [`RpcClient`]: manages `RingProducer`, `SlabView`, peer `Doorbell`, monotonic
//!   `user_data` allocation, Dekker `flush_sq()` wakeup, CQE matching, slab CQE validation,
//!   and universal `SVC_OP_DESCRIBE` introspection.
//! - [`RpcServer`]: manages `RingConsumer`, `SlabView`, `InflightSlotSet`, batch SQE
//!   polling (anti-TOCTOU), `SVC_OP_DESCRIBE` handling, CQE retry/flush, peer doorbell
//!   notification, and Dekker `arm_notify_and_check_empty()` idle parking.

#[cfg(feature = "alloc")]
use alloc::collections::VecDeque;

#[cfg(feature = "alloc")]
use cairn_abi::{ErrorDetail, ErrorSubsys};
use cairn_abi::{ActiveBitmap, CapId, Cqe, RingConsumer, RingProducer, Sqe, cqe_flags, enter_flags, errno};
use cairn_rt::{ACTIVE_BITMAP_WORDS, InflightSlotSet, SlabView, SystemRing, UserBootstrap, ring_enter};

#[cfg(feature = "alloc")]
use crate::error::CairnError;

/// Default high-bit tag applied to client `OP_DOORBELL_RING` `user_data` values when no
/// external `sys_ud` counter is supplied.
pub const DEFAULT_CLIENT_DOORBELL_TAG: u64 = 0x52C0_0000_0000_0000;

/// Default high-bit tag applied to server `OP_DOORBELL_RING` `user_data` values.
pub const DEFAULT_SERVER_DOORBELL_TAG: u64 = 0x5250_0000_0000_0000;

/// Default maximum SQE batch size popped per service loop iteration.
pub const DEFAULT_MAX_BATCH: usize = 8;

/// Default maximum byte length written by [`RpcServer::handle_describe`].
pub const DEFAULT_DESCRIBE_MAX_LEN: u32 = 512;

/// Default bounded poll/yield iteration cap for [`RpcClient`] waits before returning
/// [`errno::ERR_TIMEOUT`] (prevents permanent deadlock if a peer service dies).
pub const DEFAULT_RPC_MAX_WAIT_ITERS: u32 = 200_000;

/// Default bounded yield retry cap for [`RpcServer::push_cqe_retry`] /
/// [`RpcServer::push_cqe_retry_with_sys`] when the peer CQ is full so a dead or wedged
/// client cannot permanently hang a single-threaded service daemon.
pub const DEFAULT_CQE_PUSH_MAX_RETRIES: u32 = 8192;

/// Maximum number of out-of-order CQEs buffered inside [`RpcClient::pending_cqes`].
#[cfg(feature = "alloc")]
const MAX_PENDING_CQES: usize = 64;

/// Fixed fallback capacity when built with `--no-default-features` (no `alloc`).
#[cfg(not(feature = "alloc"))]
const MAX_PENDING_CQES_NO_ALLOC: usize = 16;

/// Short user-space spin iterations before yielding/parking on cross-core SPSC replies
/// to avoid kernel yield traps during multi-KiB slab IPCs.
const CLIENT_SPIN_ITERS: u32 = 8192;

/// Short user-space spin iterations in [`RpcServer::run_loop`] before arming Dekker idle park.
const SERVER_SPIN_ITERS: u32 = 64;

/// Yield stride between periodic `OP_WAIT_ANY` kernel parks on bare-metal Cairn targets.
#[cfg(target_os = "none")]
const WAIT_ANY_YIELD_STRIDE: u32 = 8;

/// Per-park timeout (`5 ms`) used by periodic `OP_WAIT_ANY` in [`RpcClient`].
#[cfg(target_os = "none")]
const WAIT_ANY_TIMEOUT_NS: u64 = 5_000_000;

/// Minimal Ring-0 `SystemRing` operations needed by [`RpcClient`] on slow paths
/// (doorbell wakeup, cooperative yield, and periodic `OP_WAIT_ANY` park).
///
/// Implemented directly for [`SystemRing`], and also implementable by lazy/on-demand wrappers
/// so multi-VCore clients avoid acquiring any shared `SystemRing` lock on the zero-trap fast path.
pub trait SysRingOps {
    fn drain_cq_discard(&mut self);
    /// Prepares the VCore's wakeup state before arming Dekker CQ notification and parking in
    /// [`Self::wait_any_self`] (drains stale System CQ entries first, then clears `ActiveBitmap`).
    #[inline]
    fn prepare_wait_any(&mut self) {
        self.drain_cq_discard();
    }
    fn ring_doorbell(&mut self, doorbell: CapId, user_data: u64);
    fn yield_vcore(&mut self);
    fn wait_any_self(&mut self, timeout_ns: u64, user_data: u64);
}

impl SysRingOps for SystemRing {
    #[inline]
    fn drain_cq_discard(&mut self) {
        let _ = self.drain_cq(|_| {});
    }

    #[inline]
    fn prepare_wait_any(&mut self) {
        self.drain_wakeups();
    }

    #[inline]
    fn ring_doorbell(&mut self, doorbell: CapId, user_data: u64) {
        if self.push_doorbell_ring(doorbell, user_data).is_ok() {
            let _ = self.submit();
            let _ = self.drain_cq(|_| {});
        }
    }

    #[inline]
    fn yield_vcore(&mut self) {
        let _ = self.yield_now();
    }

    #[inline]
    fn wait_any_self(&mut self, timeout_ns: u64, user_data: u64) {
        let _ = self.wait_any(
            [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
            timeout_ns,
            user_data,
        );
    }
}

/// Generic `#![no_std]` SPSC RPC client over a Cairn peer ring, shared `BufferSlab`,
/// and peer wakeup `Doorbell`.
pub struct RpcClient {
    ring: RingProducer,
    slab: SlabView,
    doorbell: CapId,
    next_ud: u64,
    doorbell_ud_tag: u64,
    max_wait_iters: u32,
    #[cfg(feature = "alloc")]
    pending_cqes: VecDeque<Cqe>,
    #[cfg(feature = "alloc")]
    last_error: Option<ErrorDetail>,
    #[cfg(not(feature = "alloc"))]
    pending_cqes: [Option<Cqe>; MAX_PENDING_CQES_NO_ALLOC],
}

impl RpcClient {
    /// Creates a new [`RpcClient`] over an established peer SPSC ring, shared `BufferSlab`,
    /// and peer wakeup `Doorbell` capability.
    #[inline]
    pub const fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            ring,
            slab,
            doorbell,
            next_ud: 0,
            doorbell_ud_tag: DEFAULT_CLIENT_DOORBELL_TAG,
            max_wait_iters: DEFAULT_RPC_MAX_WAIT_ITERS,
            #[cfg(feature = "alloc")]
            pending_cqes: VecDeque::new(),
            #[cfg(feature = "alloc")]
            last_error: None,
            #[cfg(not(feature = "alloc"))]
            pending_cqes: [None; MAX_PENDING_CQES_NO_ALLOC],
        }
    }

    /// Returns the structured [`ErrorDetail`] decoded from the most recent error CQE carrying
    /// `cqe_flags::ERROR_DETAIL`, if any.
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn last_error(&self) -> Option<&ErrorDetail> {
        self.last_error.as_ref()
    }

    /// Takes and clears the most recently decoded structured [`ErrorDetail`].
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn take_last_error(&mut self) -> Option<ErrorDetail> {
        self.last_error.take()
    }

    /// Decodes a slab-backed [`ErrorDetail`] attached to `cqe` when `cqe_flags::ERROR_DETAIL`
    /// and `cqe_flags::SLAB` are both set.
    #[cfg(feature = "alloc")]
    pub fn decode_error_detail(&self, cqe: &Cqe) -> Option<ErrorDetail> {
        if (cqe.flags & cqe_flags::ERROR_DETAIL) == 0 || (cqe.flags & cqe_flags::SLAB) == 0 {
            return None;
        }
        if cqe.slab_slot() != self.slab.slab_slot() || cqe.slab_gen() != self.slab.slab_gen() {
            return None;
        }
        let len = cqe.slab_extra();
        if len == 0 {
            return None;
        }
        let slice = self.slab.slot_slice(cqe.slot_idx(), 0, len)?;
        ErrorDetail::decode(slice)
    }

    /// Converts an error [`Cqe`] into a structured [`CairnError`], automatically decoding
    /// [`ErrorDetail`] from the shared `BufferSlab` when `cqe_flags::ERROR_DETAIL` is set
    /// and synthesizing a clean `(subsys, cqe.result)` error otherwise.
    #[cfg(feature = "alloc")]
    pub fn decode_cairn_error(&self, subsys: ErrorSubsys, cqe: &Cqe) -> CairnError {
        match self.decode_error_detail(cqe) {
            Some(detail) => CairnError::new(detail),
            None => CairnError::from_errno(subsys, cqe.result),
        }
    }

    /// Submits `sqe` and returns `Ok(cqe)` if `cqe.result >= 0`, or automatically decodes a
    /// structured [`CairnError`] (using slab `ErrorDetail` when present, else synthesizing
    /// from `(subsys, cqe.result)`).
    #[cfg(feature = "alloc")]
    pub fn submit_sqe_checked<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        subsys: ErrorSubsys,
        sqe: Sqe,
    ) -> Result<Cqe, CairnError> {
        let cqe = self
            .submit_sqe(sys, sqe)
            .map_err(|e| CairnError::from_errno(subsys, e))?;
        if cqe.result < 0 {
            Err(self.decode_cairn_error(subsys, &cqe))
        } else {
            Ok(cqe)
        }
    }

    /// Customizes the high-bit tag OR'd into internal `OP_DOORBELL_RING` `user_data` values.
    #[inline]
    pub const fn with_doorbell_tag(mut self, tag: u64) -> Self {
        self.doorbell_ud_tag = tag;
        self
    }

    /// Customizes the bounded wait iteration limit before returning `Err(errno::ERR_TIMEOUT)`.
    #[inline]
    pub const fn with_max_wait_iters(mut self, max_iters: u32) -> Self {
        self.max_wait_iters = if max_iters == 0 { 1 } else { max_iters };
        self
    }

    /// Returns the current bounded wait iteration limit.
    #[inline]
    pub const fn max_wait_iters(&self) -> u32 {
        self.max_wait_iters
    }

    /// Updates the bounded wait iteration limit in place (e.g. `u32::MAX` for long-running
    /// foreground interactive commands).
    #[inline]
    pub fn set_max_wait_iters(&mut self, max_iters: u32) {
        self.max_wait_iters = if max_iters == 0 { 1 } else { max_iters };
    }

    /// Returns the number of out-of-order CQEs currently buffered in this client.
    #[inline]
    pub fn pending_cqe_count(&self) -> usize {
        #[cfg(feature = "alloc")]
        {
            self.pending_cqes.len()
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.pending_cqes.iter().filter(|e| e.is_some()).count()
        }
    }

    /// Pops a previously buffered out-of-order CQE matching `user_data`, if any.
    #[inline]
    pub fn pop_pending_cqe(&mut self, user_data: u64) -> Option<Cqe> {
        #[cfg(feature = "alloc")]
        {
            let pos = self
                .pending_cqes
                .iter()
                .position(|c| c.user_data == user_data)?;
            self.pending_cqes.remove(pos)
        }
        #[cfg(not(feature = "alloc"))]
        {
            for slot in &mut self.pending_cqes {
                if let Some(c) = *slot
                    && c.user_data == user_data
                {
                    *slot = None;
                    return Some(c);
                }
            }
            None
        }
    }

    #[inline]
    fn push_pending_cqe(&mut self, cqe: Cqe) {
        #[cfg(feature = "alloc")]
        {
            if self.pending_cqes.len() >= MAX_PENDING_CQES {
                let _ = self.pending_cqes.pop_front();
            }
            self.pending_cqes.push_back(cqe);
        }
        #[cfg(not(feature = "alloc"))]
        {
            for slot in &mut self.pending_cqes {
                if slot.is_none() {
                    *slot = Some(cqe);
                    return;
                }
            }
            self.pending_cqes[0] = Some(cqe);
        }
    }

    /// Constructs an [`RpcClient`] from a producer domain's [`UserBootstrap`] descriptor.
    ///
    /// Returns `None` if `boot.is_producer == 0`, any peer ring / slab pointer is zero,
    /// or `boot.slab_slot_count < min_slots`.
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and shared slab virtual
    /// addresses in `boot` must be valid, properly aligned mappings.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap, min_slots: u32) -> Option<Self> {
        if boot.is_producer == 0
            || boot.peer_prod_va == 0
            || boot.peer_cons_va == 0
            || boot.peer_sq_va == 0
            || boot.peer_cq_va == 0
            || boot.peer_ring_len == 0
            || boot.slab_va == 0
            || boot.slab_slot_size == 0
            || boot.slab_slot_count < min_slots
        {
            return None;
        }
        let ring = unsafe { boot.peer_producer() };
        let slab = unsafe { boot.slab_view() };
        Some(Self::new(ring, slab, CapId(boot.peer_doorbell_cap)))
    }

    /// Shared reference to the underlying peer `RingProducer`.
    #[inline]
    pub const fn ring(&self) -> &RingProducer {
        &self.ring
    }

    /// Mutable reference to the underlying peer `RingProducer`.
    #[inline]
    pub fn ring_mut(&mut self) -> &mut RingProducer {
        &mut self.ring
    }

    /// Shared reference to the underlying shared `SlabView`.
    #[inline]
    pub const fn slab(&self) -> &SlabView {
        &self.slab
    }

    /// Mutable reference to the underlying shared `SlabView`.
    #[inline]
    pub fn slab_mut(&mut self) -> &mut SlabView {
        &mut self.slab
    }

    /// Peer wakeup `Doorbell` capability handle.
    #[inline]
    pub const fn doorbell(&self) -> CapId {
        self.doorbell
    }

    /// Allocates the next non-zero monotonic `user_data` correlation ID.
    #[inline]
    pub fn next_user_data(&mut self) -> u64 {
        self.next_ud = self.next_ud.wrapping_add(1);
        if self.next_ud == 0 {
            self.next_ud = 1;
        }
        self.next_ud
    }

    /// Builds a `BufferSlab`-backed [`Sqe`] bound to this client's `(slab_slot, slab_gen)`.
    #[inline]
    pub fn slab_sqe(
        &self,
        opcode: u16,
        user_data: u64,
        slot_idx: u32,
        slab_offset: u32,
        len: u32,
        args: [u64; 4],
    ) -> Sqe {
        Sqe {
            opcode,
            user_data,
            slab_slot: self.slab.slab_slot(),
            slab_gen: self.slab.slab_gen(),
            slot_idx,
            slab_offset,
            len,
            args,
            ..Sqe::default()
        }
    }

    /// Verifies that `cqe` carries `cqe_flags::SLAB` matching this client's slab and `expected_slot`.
    #[inline]
    pub fn verify_slab_cqe(&self, cqe: &Cqe, expected_slot: u32) -> Result<(), i64> {
        if (cqe.flags & cqe_flags::SLAB) == 0
            || cqe.slab_slot() != self.slab.slab_slot()
            || cqe.slab_gen() != self.slab.slab_gen()
            || cqe.slot_idx() != expected_slot
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(())
    }

    /// Waits with a bounded yield + periodic `OP_WAIT_ANY` loop for the CQE matching
    /// `target_ud`, checking [`Self::pending_cqes`] first and buffering any out-of-order
    /// CQEs instead of dropping them. Returns `Err(errno::ERR_TIMEOUT)` if the peer fails
    /// to respond within `self.max_wait_iters`.
    fn wait_for_cqe_inner<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        mut sys_ud: Option<&mut u64>,
        target_ud: u64,
        rang_doorbell: bool,
    ) -> Result<Cqe, i64> {
        if let Some(cqe) = self.pop_pending_cqe(target_ud) {
            if rang_doorbell {
                sys.drain_cq_discard();
            }
            return Ok(cqe);
        }

        let max_iters = self.max_wait_iters.max(1);
        let mut iter = 0u32;
        #[allow(unused_mut)]
        let mut did_sys_op = rang_doorbell;
        #[allow(unused_mut)]
        let mut did_arm = false;
        while iter < max_iters {
            // Fast zero-trap cross-core poll burst before entering the kernel.
            let spin_limit = if iter == 0 { CLIENT_SPIN_ITERS } else { 1 };
            for spin in 0..spin_limit {
                let mut matched = None;
                let mut popped = false;
                while let Some(cqe) = self.ring.pop_cqe() {
                    popped = true;
                    if cqe.user_data == target_ud {
                        matched = Some(cqe);
                        break;
                    }
                    self.push_pending_cqe(cqe);
                }
                if popped {
                    self.ring.commit_cq();
                }
                if let Some(cqe) = matched {
                    if did_arm {
                        self.ring.clear_cq_notify_on_empty();
                    }
                    if did_sys_op {
                        sys.drain_cq_discard();
                    }
                    return Ok(cqe);
                }
                if spin + 1 < spin_limit {
                    core::hint::spin_loop();
                }
            }

            #[cfg(target_os = "none")]
            if iter > 0 && (iter % WAIT_ANY_YIELD_STRIDE) == 0 {
                // Drain stale System CQ entries & ActiveBitmap bits BEFORE arming Dekker CQ
                // notify so any server doorbell WATCH CQE raised after arming is preserved for
                // `OP_WAIT_ANY(SELF_SYSTEM_RING)`.
                did_sys_op = true;
                sys.prepare_wait_any();
                if !self.ring.arm_cq_notify_and_check_empty() {
                    iter += 1;
                    continue;
                }
                did_arm = true;
                let wait_ud = match sys_ud.as_deref_mut() {
                    Some(seq) => {
                        *seq = seq.wrapping_add(1);
                        if *seq == 0 {
                            *seq = 1;
                        }
                        *seq
                    }
                    None => (self.doorbell_ud_tag ^ 0x0000_8000_0000_0000) | (iter as u64),
                };
                sys.wait_any_self(WAIT_ANY_TIMEOUT_NS, wait_ud);
                self.ring.clear_cq_notify_on_empty();
                iter += 1;
                continue;
            }

            #[cfg(not(target_os = "none"))]
            let _ = &mut sys_ud;

            sys.yield_vcore();
            #[cfg(test)]
            std::thread::yield_now();
            iter += 1;
        }

        self.ring.clear_cq_notify_on_empty();
        Err(errno::ERR_TIMEOUT)
    }

    /// Waits for a completion with `target_ud` (checking buffered out-of-order CQEs first).
    #[inline]
    pub fn wait_for_cqe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        target_ud: u64,
    ) -> Result<Cqe, i64> {
        self.wait_for_cqe_inner(sys, None, target_ud, false)
    }

    /// Core SPSC submission, Dekker doorbell ring, and bounded CQE wait loop.
    fn submit_sqe_inner<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        mut sys_ud: Option<&mut u64>,
        sqe: Sqe,
    ) -> Result<Cqe, i64> {
        let target_ud = sqe.user_data;

        let mut pushed = false;
        let max_push_iters = self.max_wait_iters.max(1);
        for _ in 0..max_push_iters {
            if self.ring.push_sqe(sqe).is_ok() {
                pushed = true;
                break;
            }
            sys.yield_vcore();
            #[cfg(test)]
            std::thread::yield_now();
        }
        if !pushed {
            return Err(errno::ERR_TIMEOUT);
        }

        // Dekker SeqCst flush: only ring peer doorbell when consumer armed SQ_NOTIFY_ON_EMPTY.
        let mut rang_doorbell = false;
        if self.ring.flush_sq() && self.doorbell != CapId::INVALID {
            let db_ud = match sys_ud.as_deref_mut() {
                Some(seq) => {
                    *seq = seq.wrapping_add(1);
                    if *seq == 0 {
                        *seq = 1;
                    }
                    *seq
                }
                None => self.doorbell_ud_tag | target_ud,
            };
            sys.ring_doorbell(self.doorbell, db_ud);
            rang_doorbell = true;
        }

        self.wait_for_cqe_inner(sys, sys_ud, target_ud, rang_doorbell)
    }

    /// Submits a pre-built [`Sqe`] (including optional slab descriptors) and waits for its [`Cqe`].
    #[inline]
    pub fn submit_sqe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        sqe: Sqe,
    ) -> Result<Cqe, i64> {
        let cqe = self.submit_sqe_inner(sys, None, sqe)?;
        #[cfg(feature = "alloc")]
        {
            if cqe.result < 0 && (cqe.flags & cqe_flags::ERROR_DETAIL) != 0 {
                self.last_error = self.decode_error_detail(&cqe);
            } else {
                self.last_error = None;
            }
        }
        Ok(cqe)
    }

    /// Allocates a `user_data` token, submits `(opcode, flags, cap_slot, args)`, rings the
    /// peer doorbell when Dekker `flush_sq()` requires wakeup (allocating from `sys_ud`),
    /// and waits for the matching [`Cqe`].
    pub fn submit_and_wait<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        sys_ud: &mut u64,
        opcode: u16,
        flags: u16,
        cap_slot: u32,
        args: [u64; 4],
    ) -> Result<Cqe, i64> {
        let ud = self.next_user_data();
        let sqe = Sqe {
            opcode,
            flags,
            cap_or_grant: cap_slot,
            user_data: ud,
            args,
            ..Sqe::default()
        };
        self.submit_sqe_inner(sys, Some(sys_ud), sqe)
    }

    fn describe_inner<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        sys_ud: Option<&mut u64>,
        slot_idx: u32,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let req_len = out.len().min(self.slab.slot_size() as usize) as u32;
        if req_len == 0 || self.slab.validate_range(slot_idx, 0, req_len).is_none() {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.next_user_data();
        let sqe = self.slab_sqe(crate::SVC_OP_DESCRIBE, ud, slot_idx, 0, req_len, [0; 4]);
        let cqe = self.submit_sqe_inner(sys, sys_ud, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.verify_slab_cqe(&cqe, slot_idx)?;

        let len = (cqe.result as usize).min(req_len as usize);
        if len > 0 && !self.slab.read_into(slot_idx, 0, &mut out[..len]) {
            return Err(errno::ERR_INVAL);
        }
        Ok(len)
    }

    /// Queries the service's universal self-description (`SVC_OP_DESCRIBE`) into `out`
    /// using shared `BufferSlab` slot `slot_idx`, returning the number of UTF-8 bytes written.
    pub fn describe_service<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        sys_ud: &mut u64,
        slot_idx: u16,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.describe_inner(sys, Some(sys_ud), slot_idx as u32, out)
    }

    /// Convenience [`Self::describe_service`] variant using the client's internal doorbell tag.
    pub fn describe_slot<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        slot_idx: u32,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.describe_inner(sys, None, slot_idx, out)
    }
}

/// Control decision returned by a daemon's SQE handler in [`RpcServer::run_loop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerAction {
    /// Enqueue `cqe` and keep serving subsequent requests.
    Reply(Cqe),
    /// Enqueue `cqe`, commit/flush/notify the peer, and exit the server loop cleanly.
    Shutdown(Cqe),
}

/// Generic `#![no_std]` SPSC RPC server transport for out-of-process Cairn service daemons.
///
/// Owns the peer [`RingConsumer`], shared [`SlabView`], and private [`InflightSlotSet`],
/// providing anti-TOCTOU batch polling, universal `SVC_OP_DESCRIBE` handling, peer doorbell
/// notification, and Dekker idle parking.
pub struct RpcServer {
    peer: RingConsumer,
    slab: SlabView,
    inflight: InflightSlotSet,
    doorbell: CapId,
    doorbell_ud_tag: u64,
    doorbell_seq: u64,
    watch_words: usize,
    max_cqe_push_retries: u32,
}

impl RpcServer {
    /// Creates a new [`RpcServer`] over an established peer consumer ring, shared `BufferSlab`,
    /// peer wakeup `Doorbell`, and `ActiveBitmap` watch word count.
    #[inline]
    pub const fn new(
        peer: RingConsumer,
        slab: SlabView,
        doorbell: CapId,
        watch_words: usize,
    ) -> Self {
        Self {
            peer,
            slab,
            inflight: InflightSlotSet::new(),
            doorbell,
            doorbell_ud_tag: DEFAULT_SERVER_DOORBELL_TAG,
            doorbell_seq: 0,
            watch_words,
            max_cqe_push_retries: DEFAULT_CQE_PUSH_MAX_RETRIES,
        }
    }

    /// Constructs an [`RpcServer`] from a consumer service domain's [`UserBootstrap`].
    ///
    /// `extra_max_watch_idx` lets services that arm additional watches (such as `tty-svc`
    /// claiming a console IRQ on watch index `1`) cover all active watch bits in `ActiveBitmap`.
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and shared slab virtual
    /// addresses in `boot` must be valid, properly aligned mappings.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap, extra_max_watch_idx: u32) -> Self {
        let peer = unsafe { boot.peer_consumer() };
        let slab = unsafe { boot.slab_view() };
        let max_idx = if boot.peer_watch_idx > extra_max_watch_idx {
            boot.peer_watch_idx
        } else {
            extra_max_watch_idx
        };
        let watch_words = ((max_idx as usize) / 64 + 1).min(ACTIVE_BITMAP_WORDS);
        Self::new(peer, slab, CapId(boot.peer_doorbell_cap), watch_words)
    }

    /// Customizes the high-bit tag OR'd into server `OP_DOORBELL_RING` `user_data` values.
    #[inline]
    pub const fn with_doorbell_tag(mut self, tag: u64) -> Self {
        self.doorbell_ud_tag = tag;
        self
    }

    /// Customizes the bounded retry cap used by [`Self::push_cqe_retry`] and
    /// [`Self::push_cqe_retry_with_sys`] when the peer CQ is full.
    #[inline]
    pub const fn with_max_cqe_push_retries(mut self, max_retries: u32) -> Self {
        self.max_cqe_push_retries = max_retries;
        self
    }

    /// Shared reference to the peer [`RingConsumer`].
    #[inline]
    pub const fn peer(&self) -> &RingConsumer {
        &self.peer
    }

    /// Mutable reference to the peer [`RingConsumer`].
    #[inline]
    pub fn peer_mut(&mut self) -> &mut RingConsumer {
        &mut self.peer
    }

    /// Shared reference to the shared [`SlabView`].
    #[inline]
    pub const fn slab(&self) -> &SlabView {
        &self.slab
    }

    /// Mutable reference to the shared [`SlabView`].
    #[inline]
    pub fn slab_mut(&mut self) -> &mut SlabView {
        &mut self.slab
    }

    /// Shared reference to the server's [`InflightSlotSet`].
    #[inline]
    pub const fn inflight(&self) -> &InflightSlotSet {
        &self.inflight
    }

    /// Mutable reference to the server's [`InflightSlotSet`].
    #[inline]
    pub fn inflight_mut(&mut self) -> &mut InflightSlotSet {
        &mut self.inflight
    }

    /// Number of 64-bit `ActiveBitmap` words scanned for wakeups.
    #[inline]
    pub const fn watch_words(&self) -> usize {
        self.watch_words
    }

    /// Checks that `sqe`'s `(slab_slot, slab_gen)` matches this server's mapped `BufferSlab`.
    #[inline]
    pub const fn matches_slab(&self, sqe: &Sqe) -> bool {
        sqe.slab_slot == self.slab.slab_slot() && sqe.slab_gen == self.slab.slab_gen()
    }

    /// Validates `(slab_slot, slab_gen, slot_idx, slab_offset, len)` and marks `sqe.slot_idx`
    /// in-flight in `inflight`.
    ///
    /// Returns `errno::OK` on success, `errno::ERR_INVAL` on invalid slab coordinates/bounds,
    /// or `errno::ERR_DUP_SLOT` if `sqe.slot_idx` is already in-flight.
    pub fn acquire_slab_range(
        slab: &SlabView,
        inflight: &mut InflightSlotSet,
        sqe: &Sqe,
        require_nonzero_len: bool,
    ) -> i64 {
        if sqe.slab_slot != slab.slab_slot()
            || sqe.slab_gen != slab.slab_gen()
            || (require_nonzero_len && sqe.len == 0)
            || slab
                .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                .is_none()
        {
            errno::ERR_INVAL
        } else if !inflight.acquire(sqe.slot_idx) {
            errno::ERR_DUP_SLOT
        } else {
            errno::OK
        }
    }

    /// Releases a previously acquired `BufferSlab` slot from `self.inflight`.
    #[inline]
    pub fn release_slot(&mut self, slot_idx: u32) -> bool {
        self.inflight.release(slot_idx)
    }

    /// Handles a universal [`SVC_OP_DESCRIBE`](crate::SVC_OP_DESCRIBE) request:
    /// checks `acquire_err`, writes up to `sqe.len.min(max_len)` bytes via `write_desc`,
    /// releases `sqe.slot_idx`, and builds the slab completion [`Cqe`].
    pub fn handle_describe(
        &mut self,
        sqe: &Sqe,
        acquire_err: i64,
        max_len: u32,
        write_desc: impl FnOnce(&mut [u8]) -> usize,
    ) -> Cqe {
        if acquire_err != errno::OK {
            return Cqe::slab(
                sqe.user_data,
                acquire_err,
                0,
                sqe.slab_slot,
                sqe.slab_gen,
                sqe.slot_idx,
                0,
            );
        }
        let limit = sqe.len.min(max_len);
        let result = match self
            .slab
            .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, limit)
        {
            Some(dst) => write_desc(dst) as i64,
            None => errno::ERR_INVAL,
        };
        let _ = self.inflight.release(sqe.slot_idx);
        Cqe::slab(
            sqe.user_data,
            result,
            0,
            sqe.slab_slot,
            sqe.slab_gen,
            sqe.slot_idx,
            0,
        )
    }

    /// Convenience [`Self::handle_describe`] variant writing a static byte slice `desc`.
    pub fn handle_describe_static(&mut self, sqe: &Sqe, acquire_err: i64, desc: &[u8]) -> Cqe {
        self.handle_describe(sqe, acquire_err, DEFAULT_DESCRIBE_MAX_LEN, |dst| {
            let n = desc.len().min(dst.len());
            dst[..n].copy_from_slice(&desc[..n]);
            n
        })
    }

    /// Encodes a structured [`ErrorDetail`] into shared `BufferSlab` slot `slot_idx` and
    /// builds a backwards-compatible negative-errno [`Cqe`] carrying
    /// `cqe_flags::SLAB | cqe_flags::ERROR_DETAIL`.
    ///
    /// Falls back gracefully to `Cqe::simple(user_data, detail.errno, 0)` if `slot_idx` is
    /// out of range or too small for the encoded diagnostic.
    #[cfg(feature = "alloc")]
    pub fn reply_error_detail(&mut self, user_data: u64, slot_idx: u32, detail: &ErrorDetail) -> Cqe {
        Self::reply_error_detail_on_slab(&mut self.slab, user_data, slot_idx, detail)
    }

    /// Static variant of [`Self::reply_error_detail`] operating directly on a [`SlabView`].
    #[cfg(feature = "alloc")]
    pub fn reply_error_detail_on_slab(
        slab: &mut SlabView,
        user_data: u64,
        slot_idx: u32,
        detail: &ErrorDetail,
    ) -> Cqe {
        let encoded = detail.encode_vec();
        let errno_val = if detail.errno < 0 {
            detail.errno
        } else {
            detail.kind.default_errno()
        };
        if encoded.len() <= (slab.slot_size() as usize)
            && slab.write_from(slot_idx, 0, &encoded)
        {
            Cqe::slab(
                user_data,
                errno_val,
                cqe_flags::ERROR_DETAIL,
                slab.slab_slot(),
                slab.slab_gen(),
                slot_idx,
                encoded.len() as u32,
            )
        } else {
            Cqe::simple(user_data, errno_val, 0)
        }
    }

    /// Pushes `cqe` onto the peer CQ, flushing, ringing the peer doorbell if the client armed
    /// `PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY`, and yielding up to `self.max_cqe_push_retries` times
    /// before returning `Err(errno::ERR_TIMEOUT)` so a dead/wedged client cannot hang the daemon.
    pub fn push_cqe_retry_with_sys(
        &mut self,
        sys: &mut SystemRing,
        cqe: Cqe,
    ) -> Result<(), i64> {
        let mut retries = 0u32;
        while self.peer.push_cqe(cqe).is_err() {
            if self.peer.flush_cq_needs_notify() && self.doorbell != CapId::INVALID {
                self.doorbell_seq = self.doorbell_seq.wrapping_add(1);
                if sys
                    .push_doorbell_ring(self.doorbell, self.doorbell_ud_tag | self.doorbell_seq)
                    .is_ok()
                {
                    let _ = sys.submit();
                    let _ = sys.drain_cq(|_| {});
                }
            }
            if retries >= self.max_cqe_push_retries {
                return Err(errno::ERR_TIMEOUT);
            }
            retries += 1;
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
            #[cfg(test)]
            std::thread::yield_now();
        }
        Ok(())
    }

    /// Bounded variant of [`Self::push_cqe_retry`] without a [`SystemRing`] handle, returning
    /// `Err(errno::ERR_TIMEOUT)` if the peer CQ remains full past `self.max_cqe_push_retries`.
    pub fn try_push_cqe_retry(&mut self, cqe: Cqe) -> Result<(), i64> {
        let mut retries = 0u32;
        while self.peer.push_cqe(cqe).is_err() {
            let _ = self.peer.flush_cq_needs_notify();
            if retries >= self.max_cqe_push_retries {
                return Err(errno::ERR_TIMEOUT);
            }
            retries += 1;
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
            #[cfg(test)]
            std::thread::yield_now();
        }
        Ok(())
    }

    /// Pushes `cqe` onto the peer CQ, flushing and yielding up to a bounded retry limit so a
    /// dead/wedged client cannot hang the service indefinitely.
    ///
    /// Prefer [`Self::push_cqe_retry_with_sys`] when a [`SystemRing`] is available so a parked
    /// client can also be woken via its doorbell while waiting for CQ space.
    pub fn push_cqe_retry(&mut self, cqe: Cqe) {
        let _ = self.try_push_cqe_retry(cqe);
    }

    /// Commits consumed SQEs, flushes produced CQEs, and rings the peer wakeup doorbell
    /// only when the producer armed `PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY` (Dekker fast path).
    pub fn commit_and_notify(&mut self, sys: &mut SystemRing) {
        self.peer.commit_sq();
        let needs_notify = self.peer.flush_cq_needs_notify();

        if needs_notify && self.doorbell != CapId::INVALID {
            self.doorbell_seq = self.doorbell_seq.wrapping_add(1);
            if sys
                .push_doorbell_ring(self.doorbell, self.doorbell_ud_tag | self.doorbell_seq)
                .is_ok()
            {
                let _ = sys.submit();
                let _ = sys.drain_cq(|_| {});
            }
        }
    }

    /// Drains coalesced System CQ entries and `ActiveBitmap` watch bits, then clears
    /// `SQ_NOTIFY_ON_EMPTY` before polling SQEs.
    #[inline]
    pub fn drain_wakeups(
        &mut self,
        sys: &mut SystemRing,
        active_bitmap: &ActiveBitmap,
        on_watch: impl FnMut(usize),
    ) {
        let _ = sys.drain_cq(|_| {});
        let _ = active_bitmap.drain_range(self.watch_words, on_watch);
        self.peer.clear_notify_on_empty();
    }

    /// Pops up to `N` SQEs by value (anti-TOCTOU), validating and acquiring slab slots
    /// up-front. `SVC_OP_DESCRIBE` is validated and acquired automatically; other opcodes
    /// delegate to `prepare_sqe`. Stops the batch immediately after any opcode where
    /// `is_shutdown(sqe.opcode)` is true.
    pub fn poll_batch<const N: usize>(
        &mut self,
        is_shutdown: impl Fn(u16) -> bool,
        mut prepare_sqe: impl FnMut(&Sqe, &SlabView, &mut InflightSlotSet) -> i64,
    ) -> ([(Sqe, i64); N], usize) {
        let mut batch = [(Sqe::default(), errno::OK); N];
        let mut len = 0usize;

        while len < N {
            let Some(sqe) = self.peer.pop_sqe() else {
                break;
            };
            let err = if sqe.opcode == crate::SVC_OP_DESCRIBE {
                Self::acquire_slab_range(&self.slab, &mut self.inflight, &sqe, true)
            } else {
                prepare_sqe(&sqe, &self.slab, &mut self.inflight)
            };
            batch[len] = (sqe, err);
            len += 1;
            if is_shutdown(sqe.opcode) {
                break;
            }
        }
        (batch, len)
    }

    /// Dekker idle park protocol: spins briefly in userspace for burst traffic, then arms
    /// `SQ_NOTIFY_ON_EMPTY` with a `SeqCst` fence, re-checks `sq_tail` and `active_bitmap`,
    /// and parks in `sys.wait(1, 0)` when truly idle.
    #[inline]
    pub fn park_if_idle(&mut self, sys: &mut SystemRing, active_bitmap: &ActiveBitmap) {
        for _ in 0..SERVER_SPIN_ITERS {
            if self.peer.has_pending_sq() || active_bitmap.any_pending(self.watch_words) {
                return;
            }
            core::hint::spin_loop();
        }
        if self.peer.arm_notify_and_check_empty() && !active_bitmap.any_pending(self.watch_words) {
            let _ = sys.wait(1, 0);
            #[cfg(test)]
            std::thread::yield_now();
        }
    }

    /// Runs the standard SPSC daemon service loop until `handle_sqe` returns
    /// [`ServerAction::Shutdown`].
    ///
    /// On each iteration:
    /// 1. Drains `sys` CQ and `active_bitmap` watch bits via `on_watch`, then clears
    ///    `SQ_NOTIFY_ON_EMPTY`.
    /// 2. Calls `on_poll` for per-iteration work (e.g. draining UART RX FIFO or polling NIC).
    /// 3. Pops up to `N` SQEs via [`Self::poll_batch`].
    /// 4. Dispatches each `(sqe, err)` to `handle_sqe` and enqueues every reply via
    ///    [`Self::push_cqe_retry`].
    /// 5. Commits SQ, flushes CQ, and rings the peer doorbell via [`Self::commit_and_notify`].
    /// 6. Returns if shutdown was triggered; otherwise parks via [`Self::park_if_idle`].
    #[allow(clippy::too_many_arguments)]
    pub fn run_loop<const N: usize, S>(
        &mut self,
        sys: &mut SystemRing,
        active_bitmap: &ActiveBitmap,
        state: &mut S,
        mut on_watch: impl FnMut(&mut S, usize),
        mut on_poll: impl FnMut(&mut S, &mut SystemRing),
        mut prepare_sqe: impl FnMut(&Sqe, &SlabView, &mut InflightSlotSet) -> i64,
        is_shutdown: impl Fn(u16) -> bool,
        mut handle_sqe: impl FnMut(&mut S, &mut Self, &mut SystemRing, Sqe, i64) -> ServerAction,
    ) {
        loop {
            self.drain_wakeups(sys, active_bitmap, |idx| on_watch(state, idx));
            on_poll(state, sys);

            let (batch, batch_len) = self.poll_batch::<N>(&is_shutdown, &mut prepare_sqe);

            if batch_len > 0 {
                let mut should_shutdown = false;
                for &(sqe, err) in &batch[..batch_len] {
                    let reply = match handle_sqe(state, self, sys, sqe, err) {
                        ServerAction::Reply(cqe) => cqe,
                        ServerAction::Shutdown(cqe) => {
                            should_shutdown = true;
                            cqe
                        }
                    };
                    let _ = self.push_cqe_retry_with_sys(sys, reply);
                }

                self.commit_and_notify(sys);
                if should_shutdown {
                    return;
                }
                continue;
            }

            self.park_if_idle(sys, active_bitmap);
        }
    }

    /// Emits `marker` via `OP_NOP` and parks the calling VCore forever.
    pub fn shutdown_and_park(sys: &mut SystemRing, marker: u64) -> ! {
        let _ = sys.nop(marker);
        Self::park_forever()
    }

    /// Parks the calling VCore forever in `ring_enter(WAIT, 1, 0)`.
    pub fn park_forever() -> ! {
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, ProducerControl};
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::thread;
    use std::vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 2;
    const SLAB_GEN: u16 = 7;
    const SLAB_SLOT_SIZE: u32 = 1024;
    const SLAB_SLOT_COUNT: u32 = 4;
    const OP_ECHO_ADD: u16 = 1;
    const OP_SHUTDOWN: u16 = 99;

    struct RingBacking {
        prod: *mut ProducerControl,
        cons: *mut ConsumerControl,
        sq: Box<[Sqe]>,
        cq: Box<[Cqe]>,
    }

    impl RingBacking {
        fn new() -> Self {
            Self {
                prod: Box::into_raw(Box::new(ProducerControl::new())),
                cons: Box::into_raw(Box::new(ConsumerControl::new())),
                sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
                cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            let prod_nn = NonNull::new(self.prod).unwrap();
            let cons_nn = NonNull::new(self.cons).unwrap();
            let sq_nn = NonNull::new(self.sq.as_mut_ptr()).unwrap();
            let cq_nn = NonNull::new(self.cq.as_mut_ptr()).unwrap();
            unsafe {
                (
                    RingProducer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                    RingConsumer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                )
            }
        }
    }

    impl Drop for RingBacking {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.prod));
                drop(Box::from_raw(self.cons));
            }
        }
    }

    #[test]
    fn rpc_client_and_server_roundtrip_and_describe() {
        let mut client_sys_backing = RingBacking::new();
        let (client_sys_prod, mut client_sys_cons) = client_sys_backing.split();
        let mut client_sys = SystemRing::new(client_sys_prod);

        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, mut srv_sys_cons) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        let server_thread = thread::spawn(move || {
            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let bitmap = ActiveBitmap::new();
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId(55), 1);
            let mut count = 0u64;

            server.run_loop::<DEFAULT_MAX_BATCH, u64>(
                &mut srv_sys,
                &bitmap,
                &mut count,
                |_st, _idx| {},
                |_st, _sys| {},
                |_sqe, _slab, _inflight| errno::OK,
                |op| op == OP_SHUTDOWN,
                |st, srv, _sys, sqe, err| {
                    *st += 1;
                    match sqe.opcode {
                        OP_ECHO_ADD => ServerAction::Reply(Cqe::simple(
                            sqe.user_data,
                            (sqe.args[0] + sqe.args[1]) as i64,
                            0,
                        )),
                        crate::SVC_OP_DESCRIBE => ServerAction::Reply(
                            srv.handle_describe_static(
                                &sqe,
                                err,
                                b"service: test-rpc\nprotocol: cairn.test.v1\n",
                            ),
                        ),
                        OP_SHUTDOWN => {
                            ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
                        }
                        _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
                    }
                },
            );
            assert_eq!(count, 4);
        });

        let mut client = RpcClient::new(peer_prod, client_slab, CapId(42));
        assert_eq!(client.doorbell(), CapId(42));
        assert_eq!(client.slab().slab_slot(), SLAB_SLOT);
        let _ = client.ring();
        let _ = client.ring_mut();

        let mut sys_ud = 100u64;
        let cqe = client
            .submit_and_wait(&mut client_sys, &mut sys_ud, OP_ECHO_ADD, 0, 0, [19, 23, 0, 0])
            .expect("submit_and_wait failed");
        assert_eq!(cqe.result, 42);

        // Unknown opcode returns ERR_NOSYS cleanly.
        let nosys = client
            .submit_and_wait(&mut client_sys, &mut sys_ud, 777, 0, 0, [0; 4])
            .expect("nosys failed");
        assert_eq!(nosys.result, errno::ERR_NOSYS);

        // Universal SVC_OP_DESCRIBE on slot 2.
        let mut desc_buf = [0u8; 128];
        let n = client
            .describe_service(&mut client_sys, &mut sys_ud, 2, &mut desc_buf)
            .expect("describe_service failed");
        assert_eq!(
            &desc_buf[..n],
            b"service: test-rpc\nprotocol: cairn.test.v1\n"
        );

        // Empty output buffer rejected before hitting ring.
        assert_eq!(
            client.describe_service(&mut client_sys, &mut sys_ud, 0, &mut []),
            Err(errno::ERR_INVAL)
        );

        let shut = client
            .submit_and_wait(&mut client_sys, &mut sys_ud, OP_SHUTDOWN, 0, 0, [0; 4])
            .expect("shutdown failed");
        assert_eq!(shut.result, errno::OK);

        server_thread.join().expect("rpc server thread panicked");

        while let Some(sqe) = client_sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 42);
        }
        client_sys_cons.commit_sq();
        while let Some(sqe) = srv_sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 55);
        }
        srv_sys_cons.commit_sq();
    }

    #[test]
    fn rpc_server_acquire_slab_range_checks_bounds_and_duplicates() {
        let mut slab_mem = [0u8; 512];
        let slab = unsafe { SlabView::new(slab_mem.as_mut_ptr(), 3, 9, 128, 4) };
        let mut inflight = InflightSlotSet::new();

        let valid_sqe = Sqe {
            opcode: crate::SVC_OP_DESCRIBE,
            slab_slot: 3,
            slab_gen: 9,
            slot_idx: 1,
            slab_offset: 0,
            len: 64,
            ..Sqe::default()
        };
        assert_eq!(
            RpcServer::acquire_slab_range(&slab, &mut inflight, &valid_sqe, true),
            errno::OK
        );
        // Duplicate slot rejected with ERR_DUP_SLOT.
        assert_eq!(
            RpcServer::acquire_slab_range(&slab, &mut inflight, &valid_sqe, true),
            errno::ERR_DUP_SLOT
        );
        assert!(inflight.release(1));

        // Zero len rejected when require_nonzero_len = true, allowed when false.
        let zero_sqe = Sqe { len: 0, ..valid_sqe };
        assert_eq!(
            RpcServer::acquire_slab_range(&slab, &mut inflight, &zero_sqe, true),
            errno::ERR_INVAL
        );
        assert_eq!(
            RpcServer::acquire_slab_range(&slab, &mut inflight, &zero_sqe, false),
            errno::OK
        );
        assert!(inflight.release(1));

        // Mismatched slab_gen or out-of-range length rejected.
        let bad_gen = Sqe { slab_gen: 10, ..valid_sqe };
        assert_eq!(
            RpcServer::acquire_slab_range(&slab, &mut inflight, &bad_gen, true),
            errno::ERR_INVAL
        );
        let oob = Sqe { len: 256, ..valid_sqe };
        assert_eq!(
            RpcServer::acquire_slab_range(&slab, &mut inflight, &oob, true),
            errno::ERR_INVAL
        );
    }

    #[test]
    fn rpc_client_times_out_when_peer_is_dead() {
        let mut sys_backing = RingBacking::new();
        let (sys_prod, _sys_cons) = sys_backing.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, _dead_peer_cons) = peer_backing.split();

        let mut slab_mem = [0u8; 512];
        let slab = unsafe { SlabView::new(slab_mem.as_mut_ptr(), 1, 1, 128, 4) };
        let mut client = RpcClient::new(peer_prod, slab, CapId::INVALID).with_max_wait_iters(32);

        let mut sys_ud = 1u64;
        let res = client.submit_and_wait(&mut sys, &mut sys_ud, OP_ECHO_ADD, 0, 0, [1, 2, 0, 0]);
        assert_eq!(res, Err(errno::ERR_TIMEOUT));
    }

    #[test]
    fn rpc_client_buffers_out_of_order_cqes_without_dropping() {
        let mut sys_backing = RingBacking::new();
        let (sys_prod, _sys_cons) = sys_backing.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, mut peer_cons) = peer_backing.split();

        let mut slab_mem = [0u8; 512];
        let slab = unsafe { SlabView::new(slab_mem.as_mut_ptr(), 1, 1, 128, 4) };
        let mut client = RpcClient::new(peer_prod, slab, CapId::INVALID).with_max_wait_iters(64);

        // Pre-populate CQ with out-of-order replies: ud=200 arrives before ud=100.
        peer_cons.push_cqe(Cqe::simple(200, 2222, 0)).unwrap();
        peer_cons.push_cqe(Cqe::simple(100, 1111, 0)).unwrap();
        peer_cons.flush_cq();

        // Waiting for ud=100 must return 1111 and buffer ud=200 in pending_cqes.
        let c1 = client.wait_for_cqe(&mut sys, 100).expect("ud=100");
        assert_eq!(c1.result, 1111);
        assert_eq!(client.pending_cqe_count(), 1);

        // Subsequent wait for ud=200 must immediately retrieve the buffered CQE.
        let c2 = client.wait_for_cqe(&mut sys, 200).expect("ud=200");
        assert_eq!(c2.result, 2222);
        assert_eq!(client.pending_cqe_count(), 0);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn error_detail_roundtrips_over_spsc_rings_with_rights_diff_and_causal_chain() {
        use cairn_abi::{ErrorDetail, ErrorKind, ErrorSubsys};

        const OP_RICH_ERR: u16 = 0x0041;
        const OP_PLAIN_ERR: u16 = 0x0042;
        const RESP_SLOT: u32 = 1;

        let mut sys_backing = RingBacking::new();
        let (sys_prod, _sys_cons) = sys_backing.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();

        let mut slab_mem = alloc::vec![0u8; 4096 * 4];
        let slab_addr = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe { SlabView::new(slab_addr as *mut u8, 3, 1, 4096, 4) };

        let mut client = RpcClient::new(peer_prod, client_slab, CapId::INVALID);

        let expected = ErrorDetail::new(
            ErrorSubsys::Audio,
            ErrorKind::CapMissingRight,
            errno::ERR_PERM,
            "capture stream denied on PLAY-only channel",
        )
        .with_subject("mic-in")
        .with_rights(1 << 1, 1 << 0)
        .with_hint("attach to audio-svc with audio_rights::CAPTURE")
        .with_cause(
            ErrorDetail::new(
                ErrorSubsys::Cdt,
                ErrorKind::CapDenied,
                errno::ERR_PERM,
                "attenuated endpoint lacks CAPTURE bit",
            )
            .with_subject("@11"),
        );

        let srv_expected = expected.clone();
        let srv_thread = std::thread::spawn(move || {
            let server_slab = unsafe { SlabView::new(slab_addr as *mut u8, 3, 1, 4096, 4) };
            let mut server = RpcServer::new(peer_cons, server_slab, CapId::INVALID, 1);
            let mut served = 0u32;
            while served < 2 {
                let (batch, len) = server.poll_batch::<4>(|_| false, |_, _, _| errno::OK);
                if len == 0 {
                    std::thread::yield_now();
                    continue;
                }
                for &(sqe, _) in &batch[..len] {
                    let cqe = match sqe.opcode {
                        OP_RICH_ERR => {
                            server.reply_error_detail(sqe.user_data, RESP_SLOT, &srv_expected)
                        }
                        OP_PLAIN_ERR => Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0),
                        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                    };
                    server.push_cqe_retry(cqe);
                    served += 1;
                }
                server.peer_mut().commit_sq();
                server.peer_mut().flush_cq();
            }
        });

        // 1. Rich ErrorDetail round-trips over SPSC ring with rights diff & causal chain preserved.
        let ud1 = client.next_user_data();
        let rich_err = client
            .submit_sqe_checked(
                &mut sys,
                ErrorSubsys::Audio,
                Sqe {
                    opcode: OP_RICH_ERR,
                    user_data: ud1,
                    ..Sqe::default()
                },
            )
            .expect_err("OP_RICH_ERR must return structured CairnError");
        assert_eq!(rich_err.errno(), errno::ERR_PERM);
        assert_eq!(rich_err.kind(), ErrorKind::CapMissingRight);
        assert_eq!(rich_err.subsys(), ErrorSubsys::Audio);
        assert_eq!(rich_err.detail(), &expected);
        assert_eq!(client.last_error(), Some(&expected));
        let rendered = alloc::format!("{rich_err}");
        assert!(rendered.contains("rights: missing CAPTURE (held: PLAY)"));
        assert!(rendered.contains("caused by: [cdt] capability denied: attenuated endpoint lacks CAPTURE bit (@11)"));

        // 2. Plain Cqe::simple negative errno synthesizes a CairnError fallback.
        let ud2 = client.next_user_data();
        let plain_err = client
            .submit_sqe_checked(
                &mut sys,
                ErrorSubsys::Store,
                Sqe {
                    opcode: OP_PLAIN_ERR,
                    user_data: ud2,
                    ..Sqe::default()
                },
            )
            .expect_err("OP_PLAIN_ERR must synthesize CairnError");
        assert_eq!(plain_err.errno(), errno::ERR_BUSY);
        assert_eq!(plain_err.kind(), ErrorKind::Busy);
        assert_eq!(plain_err.subsys(), ErrorSubsys::Store);
        assert_eq!(client.last_error(), None);

        srv_thread.join().expect("server thread cleanly joined");
    }

    #[test]
    fn rpc_server_push_cqe_retry_bounds_full_cq_and_rings_doorbell() {
        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, mut srv_sys_cons) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (mut peer_prod, peer_cons) = peer_backing.split();

        let mut slab_mem = [0u8; 512];
        let slab = unsafe { SlabView::new(slab_mem.as_mut_ptr(), 1, 1, 128, 4) };
        let mut server =
            RpcServer::new(peer_cons, slab, CapId(77), 1).with_max_cqe_push_retries(8);

        // Arm client CQ notify before filling the peer CQ so flush_cq_needs_notify() returns true.
        assert!(peer_prod.arm_cq_notify_and_check_empty());
        for i in 0..RING_LEN {
            assert_eq!(
                server.push_cqe_retry_with_sys(&mut srv_sys, Cqe::simple(i as u64 + 1, 0, 0)),
                Ok(())
            );
        }

        // Peer CQ is now full and no client drains it: push_cqe_retry_with_sys must ring the
        // client doorbell and return ERR_TIMEOUT instead of looping forever.
        assert_eq!(
            server.push_cqe_retry_with_sys(&mut srv_sys, Cqe::simple(999, 0, 0)),
            Err(errno::ERR_TIMEOUT)
        );

        let mut db_rings = 0usize;
        while let Some(sqe) = srv_sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 77);
            db_rings += 1;
        }
        srv_sys_cons.commit_sq();
        assert!(db_rings >= 1, "expected doorbell wakeup while peer CQ was full");

        // Legacy push_cqe_retry must also terminate cleanly on a full CQ.
        server.push_cqe_retry(Cqe::simple(1000, 0, 0));
    }
}
