//! Typed zero-copy SPSC channels layered over `RingProducer`/`RingConsumer` and `BufferSlab`.
//!
//! - [`ZeroCopySender`] consumes a [`SlabLease`] on send (returning it intact on
//!   [`RingFull`]), publishes the SQE with the Dekker StoreLoad fence, and automatically
//!   reclaims completed slab slots in [`ZeroCopySender::poll_completion`].
//! - [`ZeroCopyReceiver`] pops SQEs by value (anti-TOCTOU), enforces private
//!   [`InflightSlotSet`] anti-duplicate-slot validation (`errno::ERR_DUP_SLOT`), validates
//!   slab bounds, and releases slots on [`ZeroCopyReceiver::complete`].

use cairn_abi::{CapId, Cqe, RingConsumer, RingFull, RingProducer, Sqe, cqe_flags, errno};
use cairn_rt::{InflightSlotSet, SlabView, SystemRing};

use crate::slab::{SlabLease, SlabPool};

/// Producer-side zero-copy SPSC channel handle.
pub struct ZeroCopySender<'a> {
    ring: &'a mut RingProducer,
    slab_pool: &'a SlabPool,
    peer_doorbell: Option<CapId>,
}

impl<'a> ZeroCopySender<'a> {
    /// Creates a new zero-copy sender over `ring` and `slab_pool`.
    #[inline]
    pub fn new(
        ring: &'a mut RingProducer,
        slab_pool: &'a SlabPool,
        peer_doorbell: Option<CapId>,
    ) -> Self {
        Self {
            ring,
            slab_pool,
            peer_doorbell,
        }
    }

    /// Returns the optional peer doorbell capability used to wake a parked consumer.
    #[inline]
    pub const fn peer_doorbell(&self) -> Option<CapId> {
        self.peer_doorbell
    }

    /// Returns a reference to the backing [`SlabPool`].
    #[inline]
    pub const fn slab_pool(&self) -> &'a SlabPool {
        self.slab_pool
    }

    /// Direct mutable access to the underlying [`RingProducer`].
    #[inline]
    pub fn ring_mut(&mut self) -> &mut RingProducer {
        self.ring
    }

    /// Convenience helper to acquire a fresh [`SlabLease`] from the channel's pool.
    #[inline]
    pub fn try_acquire(&self) -> Option<SlabLease<'a>> {
        self.slab_pool.try_acquire()
    }

    /// Sends a leased slab slot to the peer consumer.
    ///
    /// On success, consumes `lease` via [`SlabLease::into_inflight_slot`], flushes the SQ
    /// with the Dekker StoreLoad barrier, and returns `Ok(needs_wakeup)` (`true` if the
    /// consumer has `SQ_NOTIFY_ON_EMPTY` set and should be woken via doorbell).
    ///
    /// If the SQ is full, returns `Err((RingFull, lease))` with `lease` intact so the
    /// caller can retry or drop it to return the slot to the pool.
    #[inline]
    pub fn send_lease<'b>(
        &mut self,
        opcode: u16,
        user_data: u64,
        lease: SlabLease<'b>,
        len: u32,
        args: [u64; 4],
    ) -> Result<bool, (RingFull, SlabLease<'b>)> {
        self.send_lease_at(opcode, 0, 0, user_data, lease, 0, len, args)
    }

    /// Extended variant of [`Self::send_lease`] allowing custom SQE `flags`,
    /// `cap_or_grant`, and `slab_offset`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_lease_at<'b>(
        &mut self,
        opcode: u16,
        flags: u16,
        cap_or_grant: u32,
        user_data: u64,
        lease: SlabLease<'b>,
        slab_offset: u32,
        len: u32,
        args: [u64; 4],
    ) -> Result<bool, (RingFull, SlabLease<'b>)> {
        debug_assert_eq!(lease.slab_slot(), self.slab_pool.slab_slot());
        debug_assert_eq!(lease.slab_gen(), self.slab_pool.slab_gen());

        let sqe = Sqe {
            opcode,
            flags,
            cap_or_grant,
            user_data,
            slab_slot: lease.slab_slot(),
            slab_gen: lease.slab_gen(),
            slot_idx: lease.slot_idx(),
            slab_offset,
            len,
            args,
        };

        if let Err(full) = self.ring.push_sqe(sqe) {
            return Err((full, lease));
        }

        let _ = lease.into_inflight_slot();
        let needs_wakeup = self.ring.flush_sq();
        Ok(needs_wakeup)
    }

    /// Rings the configured `peer_doorbell` via `sys` if `needs_wakeup` is `true`.
    pub fn notify_if_needed(
        &self,
        sys: &mut SystemRing,
        needs_wakeup: bool,
        user_data: u64,
    ) -> Result<(), i64> {
        if !needs_wakeup {
            return Ok(());
        }
        if let Some(doorbell) = self.peer_doorbell {
            let cqe = sys.doorbell_ring(doorbell, user_data)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
        }
        Ok(())
    }

    /// Pops one completion CQE from the peer ring and publishes `cq_head`.
    ///
    /// When `cqe.flags & cqe_flags::SLAB != 0` and the CQE references this channel's slab,
    /// the returned `slot_idx` is automatically reclaimed back into [`SlabPool`].
    #[inline]
    pub fn poll_completion(&mut self) -> Option<Cqe> {
        let cqe = self.ring.pop_cqe()?;
        self.ring.commit_cq();
        if (cqe.flags & cqe_flags::SLAB) != 0
            && cqe.slab_slot() == self.slab_pool.slab_slot()
            && cqe.slab_gen() == self.slab_pool.slab_gen()
        {
            let _ = self.slab_pool.reclaim_slot(cqe.slot_idx());
        }
        Some(cqe)
    }
}

/// Consumer-side zero-copy SPSC channel handle with anti-duplicate-slot enforcement.
pub struct ZeroCopyReceiver<'a> {
    ring: &'a mut RingConsumer,
    slab: SlabView,
    inflight: InflightSlotSet,
}

impl<'a> ZeroCopyReceiver<'a> {
    /// Creates a new zero-copy receiver over `ring` and `slab`.
    #[inline]
    pub fn new(ring: &'a mut RingConsumer, slab: SlabView) -> Self {
        Self {
            ring,
            slab,
            inflight: InflightSlotSet::new(),
        }
    }

    /// Direct mutable access to the underlying [`RingConsumer`].
    #[inline]
    pub fn ring_mut(&mut self) -> &mut RingConsumer {
        self.ring
    }

    /// Returns a reference to the backing [`SlabView`].
    #[inline]
    pub const fn slab(&self) -> &SlabView {
        &self.slab
    }

    /// Returns the consumer's private [`InflightSlotSet`].
    #[inline]
    pub const fn inflight(&self) -> &InflightSlotSet {
        &self.inflight
    }

    /// Pops the next SQE by value (anti-TOCTOU) and validates slab ownership & bounds.
    ///
    /// - Returns `None` if the SQ is currently empty.
    /// - Returns `Some(Err((sqe, errno::ERR_DUP_SLOT)))` if `sqe.slot_idx` is already in-flight.
    /// - Returns `Some(Err((sqe, errno::ERR_INVAL)))` if the slab tag/gen mismatches or
    ///   `(slot_idx, slab_offset, len)` is out of bounds.
    /// - Returns `Some(Ok((sqe, payload_slice)))` on success, marking `sqe.slot_idx`
    ///   in-flight until [`Self::complete`] is called.
    pub fn recv_next(&mut self) -> Option<Result<(Sqe, &[u8]), (Sqe, i64)>> {
        let sqe = self.ring.pop_sqe()?;
        self.ring.commit_sq();

        if sqe.slab_slot != self.slab.slab_slot() || sqe.slab_gen != self.slab.slab_gen() {
            return Some(Err((sqe, errno::ERR_INVAL)));
        }
        if self.inflight.is_inflight(sqe.slot_idx) {
            return Some(Err((sqe, errno::ERR_DUP_SLOT)));
        }
        if self
            .slab
            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
            .is_none()
        {
            return Some(Err((sqe, errno::ERR_INVAL)));
        }
        if !self.inflight.acquire(sqe.slot_idx) {
            return Some(Err((sqe, errno::ERR_INVAL)));
        }

        let slice = self
            .slab
            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
            .expect("slab range already validated");
        Some(Ok((sqe, slice)))
    }

    /// Returns mutable access to an actively in-flight SQE's slab slice (e.g. for
    /// in-place response writing before calling [`Self::complete`]).
    #[inline]
    pub fn inflight_slice_mut(&mut self, sqe: &Sqe) -> Option<&mut [u8]> {
        if sqe.slab_slot != self.slab.slab_slot()
            || sqe.slab_gen != self.slab.slab_gen()
            || !self.inflight.is_inflight(sqe.slot_idx)
        {
            return None;
        }
        self.slab
            .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len)
    }

    /// Completes an in-flight SQE, releasing its slot from [`InflightSlotSet`] and
    /// publishing a `Cqe::slab(...)` back to the producer.
    ///
    /// If the CQ is full, returns `Err(RingFull)` without releasing the in-flight bit
    /// so the caller can retry once space frees up.
    pub fn complete(&mut self, sqe: &Sqe, result: i64) -> Result<(), RingFull> {
        let cqe = Cqe::slab(
            sqe.user_data,
            result,
            0,
            sqe.slab_slot,
            sqe.slab_gen,
            sqe.slot_idx,
            0,
        );
        self.ring.push_cqe(cqe)?;
        self.ring.flush_cq();
        self.inflight.release(sqe.slot_idx);
        Ok(())
    }

    /// Pushes a non-slab error completion CQE for a rejected SQE (e.g. `ERR_DUP_SLOT`
    /// or `ERR_INVAL`) *without* releasing any existing legitimate in-flight slot.
    pub fn reject(&mut self, sqe: &Sqe, err: i64) -> Result<(), RingFull> {
        let cqe = Cqe::simple(sqe.user_data, err, 0);
        self.ring.push_cqe(cqe)?;
        self.ring.flush_cq();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, ProducerControl};
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::vec;

    struct LoopbackRing {
        prod_ctrl: *mut ProducerControl,
        cons_ctrl: *mut ConsumerControl,
        _sq: Box<[Sqe]>,
        _cq: Box<[Cqe]>,
        producer: RingProducer,
        consumer: RingConsumer,
    }

    impl LoopbackRing {
        fn new(len: u32) -> Self {
            let prod_ctrl = Box::into_raw(Box::new(ProducerControl::new()));
            let cons_ctrl = Box::into_raw(Box::new(ConsumerControl::new()));
            let mut sq = vec![Sqe::default(); len as usize].into_boxed_slice();
            let mut cq = vec![Cqe::default(); len as usize].into_boxed_slice();
            let prod_nn = NonNull::new(prod_ctrl).unwrap();
            let cons_nn = NonNull::new(cons_ctrl).unwrap();
            let sq_nn = NonNull::new(sq.as_mut_ptr()).unwrap();
            let cq_nn = NonNull::new(cq.as_mut_ptr()).unwrap();
            let producer = unsafe { RingProducer::new(prod_nn, cons_nn, sq_nn, len, cq_nn, len) };
            let consumer = unsafe { RingConsumer::new(prod_nn, cons_nn, sq_nn, len, cq_nn, len) };
            Self {
                prod_ctrl,
                cons_ctrl,
                _sq: sq,
                _cq: cq,
                producer,
                consumer,
            }
        }
    }

    impl Drop for LoopbackRing {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.prod_ctrl));
                drop(Box::from_raw(self.cons_ctrl));
            }
        }
    }

    #[test]
    fn loopback_send_recv_complete_and_auto_reclaim() {
        let mut ring = LoopbackRing::new(4);
        let mut backing = vec![0u8; 64 * 4];
        let view = unsafe { SlabView::new(backing.as_mut_ptr(), 2, 5, 64, 4) };
        let pool = SlabPool::new(view);

        let mut sender = ZeroCopySender::new(&mut ring.producer, &pool, Some(CapId(9)));
        let mut receiver = ZeroCopyReceiver::new(&mut ring.consumer, view);

        assert_eq!(sender.peer_doorbell(), Some(CapId(9)));

        // Arm consumer notify so flush_sq reports needs_wakeup == true.
        assert!(receiver.ring_mut().arm_notify_and_check_empty());

        let mut lease = sender.try_acquire().unwrap();
        let slot_idx = lease.slot_idx();
        assert!(lease.write_bytes(0, b"zero-copy payload"));
        assert_eq!(pool.available_count(), 3);

        let needs_wakeup = sender
            .send_lease(0x100, 42, lease, 17, [1, 2, 3, 4])
            .expect("send should succeed");
        assert!(needs_wakeup);
        // Slot stays out of pool while in-flight.
        assert_eq!(pool.available_count(), 3);
        assert!(!pool.is_available(slot_idx));

        let (sqe, payload) = receiver
            .recv_next()
            .expect("sqe expected")
            .expect("valid sqe expected");
        assert_eq!(sqe.opcode, 0x100);
        assert_eq!(sqe.user_data, 42);
        assert_eq!(sqe.args, [1, 2, 3, 4]);
        assert_eq!(payload, b"zero-copy payload");
        assert!(receiver.inflight().is_inflight(slot_idx));

        receiver.complete(&sqe, 17).expect("complete should succeed");
        assert!(!receiver.inflight().is_inflight(slot_idx));

        let cqe = sender.poll_completion().expect("cqe expected");
        assert_eq!(cqe.user_data, 42);
        assert_eq!(cqe.result, 17);
        assert_ne!(cqe.flags & cqe_flags::SLAB, 0);
        assert_eq!(cqe.slot_idx(), slot_idx);
        // Slot is automatically reclaimed back into pool.
        assert_eq!(pool.available_count(), 4);
        assert!(pool.is_available(slot_idx));
    }

    #[test]
    fn send_returns_lease_intact_on_ring_full() {
        let mut ring = LoopbackRing::new(2);
        let mut backing = vec![0u8; 32 * 4];
        let view = unsafe { SlabView::new(backing.as_mut_ptr(), 1, 1, 32, 4) };
        let pool = SlabPool::new(view);

        let mut sender = ZeroCopySender::new(&mut ring.producer, &pool, None);

        let l0 = pool.try_acquire().unwrap();
        let l1 = pool.try_acquire().unwrap();
        let mut l2 = pool.try_acquire().unwrap();
        assert!(l2.write_bytes(0, b"keep-me"));

        assert!(sender.send_lease(1, 10, l0, 0, [0; 4]).is_ok());
        assert!(sender.send_lease(1, 11, l1, 0, [0; 4]).is_ok());
        assert_eq!(pool.available_count(), 1);

        let (err, returned_lease) = sender
            .send_lease(1, 12, l2, 7, [0; 4])
            .expect_err("ring of len 2 must be full");
        assert_eq!(err, RingFull);
        assert_eq!(&returned_lease.as_slice()[..7], b"keep-me");
        assert_eq!(returned_lease.slot_idx(), 2);

        // Dropping the returned lease restores slot 2 to the pool.
        drop(returned_lease);
        assert!(pool.is_available(2));
        assert_eq!(pool.available_count(), 2);
    }

    #[test]
    fn receiver_rejects_duplicate_inflight_slot_and_oob() {
        let mut ring = LoopbackRing::new(8);
        let mut backing = vec![0u8; 32 * 4];
        let view = unsafe { SlabView::new(backing.as_mut_ptr(), 4, 7, 32, 4) };

        let mut receiver = ZeroCopyReceiver::new(&mut ring.consumer, view);

        // Forge two SQEs referencing the exact same slot_idx = 1 simultaneously.
        let valid_sqe = Sqe {
            opcode: 0x200,
            user_data: 1,
            slab_slot: 4,
            slab_gen: 7,
            slot_idx: 1,
            slab_offset: 0,
            len: 16,
            ..Sqe::default()
        };
        let dup_sqe = Sqe {
            user_data: 2,
            ..valid_sqe
        };
        let oob_sqe = Sqe {
            user_data: 3,
            slot_idx: 2,
            slab_offset: 24,
            len: 16,
            ..valid_sqe
        };
        let bad_gen_sqe = Sqe {
            user_data: 4,
            slot_idx: 3,
            slab_gen: 99,
            ..valid_sqe
        };

        ring.producer.push_sqe(valid_sqe).unwrap();
        ring.producer.push_sqe(dup_sqe).unwrap();
        ring.producer.push_sqe(oob_sqe).unwrap();
        ring.producer.push_sqe(bad_gen_sqe).unwrap();
        let _ = ring.producer.flush_sq();

        // First SQE succeeds and marks slot 1 in-flight.
        let (first, slice) = receiver.recv_next().unwrap().unwrap();
        assert_eq!(first.user_data, 1);
        assert_eq!(slice.len(), 16);

        // Second SQE with duplicate slot 1 is rejected with ERR_DUP_SLOT.
        let (dup, err) = receiver.recv_next().unwrap().unwrap_err();
        assert_eq!(dup.user_data, 2);
        assert_eq!(err, errno::ERR_DUP_SLOT);
        receiver.reject(&dup, err).unwrap();
        // Original slot 1 must remain in-flight.
        assert!(receiver.inflight().is_inflight(1));

        // Third SQE out-of-bounds is rejected with ERR_INVAL.
        let (oob, err) = receiver.recv_next().unwrap().unwrap_err();
        assert_eq!(oob.user_data, 3);
        assert_eq!(err, errno::ERR_INVAL);

        // Fourth SQE with mismatched slab_gen is rejected with ERR_INVAL.
        let (bad_gen, err) = receiver.recv_next().unwrap().unwrap_err();
        assert_eq!(bad_gen.user_data, 4);
        assert_eq!(err, errno::ERR_INVAL);

        // Completing the original slot 1 releases it.
        receiver.complete(&first, 0).unwrap();
        assert!(!receiver.inflight().is_inflight(1));
    }

    #[test]
    fn streaming_loopback_in_place_reply_and_slot_reuse() {
        let mut ring = LoopbackRing::new(4);
        let mut backing = vec![0u8; 32 * 2]; // 2 slots reused across 20 messages
        let view = unsafe { SlabView::new(backing.as_mut_ptr(), 1, 3, 32, 2) };
        let pool = SlabPool::new(view);

        let mut sender = ZeroCopySender::new(&mut ring.producer, &pool, None);
        let mut receiver = ZeroCopyReceiver::new(&mut ring.consumer, view);

        for seq in 0..20u64 {
            let mut lease = sender.try_acquire().expect("slot should be reclaimed");
            assert!(lease.write_bytes(0, &seq.to_le_bytes()));
            sender.send_lease(0x42, seq, lease, 8, [0; 4]).unwrap();

            let (sqe, data) = receiver.recv_next().unwrap().unwrap();
            let val = u64::from_le_bytes(data.try_into().unwrap());
            assert_eq!(val, seq);

            // Mutate payload in-place before completing.
            let reply = (val * 3 + 1).to_le_bytes();
            receiver
                .inflight_slice_mut(&sqe)
                .unwrap()
                .copy_from_slice(&reply);
            receiver.complete(&sqe, 8).unwrap();

            let cqe = sender.poll_completion().unwrap();
            assert_eq!(cqe.user_data, seq);
            assert_eq!(cqe.result, 8);
            assert_eq!(pool.available_count(), 2);

            let mut out = [0u8; 8];
            assert!(view.read_into(cqe.slot_idx(), 0, &mut out));
            assert_eq!(u64::from_le_bytes(out), seq * 3 + 1);
        }
    }

    #[test]
    fn forged_cqe_cannot_reclaim_active_local_lease() {
        let mut ring = LoopbackRing::new(4);
        let mut backing = vec![0u8; 64 * 2];
        let view = unsafe { SlabView::new(backing.as_mut_ptr(), 3, 7, 64, 2) };
        let pool = SlabPool::new(view);

        let mut sender = ZeroCopySender::new(&mut ring.producer, &pool, None);

        // Hold both slots locally as active SlabLeases (neither is in-flight).
        let mut lease0 = sender.try_acquire().unwrap();
        let lease1 = sender.try_acquire().unwrap();
        assert_eq!(lease0.slot_idx(), 0);
        assert_eq!(lease1.slot_idx(), 1);
        assert!(sender.try_acquire().is_none());

        // Malicious peer forges a SLAB completion CQE for locally leased slot 0.
        let forged = Cqe::slab(999, 0, 0, 3, 7, 0, 0);
        ring.consumer.push_cqe(forged).unwrap();
        ring.consumer.flush_cq();

        let popped = sender.poll_completion().unwrap();
        assert_eq!(popped.user_data, 999);
        // Slot 0 must remain unavailable while lease0 is still alive.
        assert!(!pool.is_available(0));
        assert!(sender.try_acquire().is_none());
        lease0.as_mut_slice()[0] = 0xAB;
        assert_eq!(lease0.as_slice()[0], 0xAB);

        drop(lease0);
        drop(lease1);
        assert_eq!(pool.available_count(), 2);
    }
}
