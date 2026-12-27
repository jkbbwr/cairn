#![no_std]
#![no_main]

//! Cairn OS userspace IPC consumer domain (`pong`).
//!
//! Exercises:
//! - Event-driven `ActiveBitmap` drain (`swap(0)` + `trailing_zeros()`)
//! - Anti-TOCTOU by-value `Sqe` pop, `slab_gen` validation, and private `InflightSlotSet`
//!   duplicate-slot rejection (`ERR_DUP_SLOT`)
//! - `OP_CAP_RECV` when `sqe.cap_or_grant != 0` into a receiver-chosen `CapId` slot
//! - Zero-copy in-place payload transformation in the shared `BufferSlab`
//! - `Cqe::slab(...)` replies + `OP_DOORBELL_RING` wakeup of `ping`
//! - Dekker `arm_notify_and_check_empty()` + `ring_enter(WAIT, ...)` idle parking
//! - Final `OP_NOP` completion marker (`0xCAFE_BABE_0000_0002`) on the System SQ

use core::panic::PanicInfo;

use cairn_rt::{
    ACTIVE_BITMAP_WORDS, CapId, Cqe, InflightSlotSet, NullAlloc, Sqe, SystemRing, UserBootstrap,
    enter_flags, errno, ring_enter,
};

#[global_allocator]
static ALLOC: NullAlloc = NullAlloc;

const MSG_COUNT: usize = 8;
const PAYLOAD_LEN: u32 = 64;
const PEER_OP_TRANSFORM: u16 = 0x0001;
const RECV_CAP_SLOT_BASE: u32 = 64;
const MAX_BATCH: usize = 8;
const SYS_UD_CAP_RECV_BASE: u64 = 0x3000_0000_0000_0000;
const SYS_UD_DOORBELL_BASE: u64 = 0x3000_0000_0000_0100;
const PONG_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0002;
const PONG_FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0200;

#[inline]
fn checksum32(bytes: &[u8]) -> u32 {
    let mut sum = 0x811C_9DC5u32;
    let mut i = 0;
    while i < bytes.len() {
        sum ^= bytes[i] as u32;
        sum = sum.wrapping_mul(0x0100_0193);
        i += 1;
    }
    sum
}

/// Validates the incoming `PING` payload and transforms it in-place into a `PONG` reply.
fn transform_in_place(buf: &mut [u8], expected_seq: u32) -> bool {
    if buf.len() != PAYLOAD_LEN as usize {
        return false;
    }
    if &buf[0..4] != b"PING" {
        return false;
    }
    if u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) != expected_seq {
        return false;
    }
    let expected_csum = checksum32(&buf[0..60]);
    let actual_csum = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]);
    if actual_csum != expected_csum {
        return false;
    }

    // In-place zero-copy transform: PING -> PONG, XOR body bytes with 0x5A, recompute checksum.
    buf[0..4].copy_from_slice(b"PONG");
    let mut i = 8;
    while i < 60 {
        buf[i] ^= 0x5A;
        i += 1;
    }
    let new_csum = checksum32(&buf[0..60]);
    buf[60..64].copy_from_slice(&new_csum.to_le_bytes());
    true
}

fn push_cqe_retry(peer: &mut cairn_rt::RingConsumer, cqe: Cqe) {
    while peer.push_cqe(cqe).is_err() {
        peer.flush_cq();
        let _ = ring_enter(enter_flags::YIELD, 0, 0);
    }
}

fn fail_and_park(sys: &mut SystemRing, code: u64) -> ! {
    let _ = sys.nop(PONG_FAIL_MARKER_BASE | code);
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut peer = unsafe { boot.peer_consumer() };
    let mut slab = unsafe { boot.slab_view() };

    let watch_words = ((boot.peer_watch_idx as usize) / 64 + 1).min(ACTIVE_BITMAP_WORDS);
    let mut inflight = InflightSlotSet::new();

    let mut completed: usize = 0;
    let mut cap_recv_count: u32 = 0;
    let mut doorbell_seq: u64 = 0;
    let mut marker_sent = false;

    loop {
        // Drain coalesced wakeups via atomic swap(0) + trailing_zeros().
        let _ = sys.drain_cq(|_| {});
        let _ = active_bitmap.drain_range(watch_words, |_ring_idx| {});

        // Clear SQ_NOTIFY_ON_EMPTY while actively draining bursts.
        peer.clear_notify_on_empty();

        // Pop a burst of SQEs by value (anti-TOCTOU) and acquire in-flight slot ownership
        // up-front so duplicate concurrent slots in the same burst are caught with ERR_DUP_SLOT.
        let mut batch: [Sqe; MAX_BATCH] = [Sqe::default(); MAX_BATCH];
        let mut batch_err: [i64; MAX_BATCH] = [errno::OK; MAX_BATCH];
        let mut batch_len: usize = 0;

        while batch_len < MAX_BATCH {
            let Some(sqe) = peer.pop_sqe() else {
                break;
            };
            let mut err = errno::OK;
            if sqe.opcode != PEER_OP_TRANSFORM
                || sqe.slab_slot != boot.slab_slot
                || sqe.slab_gen != boot.slab_gen
                || sqe.len != PAYLOAD_LEN
                || slab.validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len).is_none()
            {
                err = errno::ERR_INVAL;
            } else if !inflight.acquire(sqe.slot_idx) {
                err = errno::ERR_DUP_SLOT;
            }

            batch[batch_len] = sqe;
            batch_err[batch_len] = err;
            batch_len += 1;
        }

        if batch_len > 0 {
            for i in 0..batch_len {
                let sqe = batch[i];
                let err = batch_err[i];
                if err != errno::OK {
                    let cqe = Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    );
                    push_cqe_retry(&mut peer, cqe);
                    continue;
                }

                // If the sender attached an escrow capability grant, receive it via System SQ.
                let mut cap_received_flag = 0u32;
                if sqe.cap_or_grant != 0 {
                    let dst_slot = CapId(RECV_CAP_SLOT_BASE + cap_recv_count);
                    cap_recv_count = cap_recv_count.wrapping_add(1);
                    match sys.cap_recv(
                        CapId(boot.cap_endpoint_cap),
                        sqe.cap_or_grant,
                        dst_slot,
                        SYS_UD_CAP_RECV_BASE | (cap_recv_count as u64),
                    ) {
                        Ok(_) => {
                            cap_received_flag = 1;
                        }
                        Err(e) => {
                            let _ = inflight.release(sqe.slot_idx);
                            let cqe = Cqe::slab(
                                sqe.user_data,
                                e,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            );
                            push_cqe_retry(&mut peer, cqe);
                            peer.commit_sq();
                            peer.flush_cq();
                            fail_and_park(&mut sys, 1);
                        }
                    }
                }

                // Zero-copy in-place transformation in the shared BufferSlab.
                let transformed = match slab.slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len)
                {
                    Some(buf) => transform_in_place(buf, sqe.args[0] as u32),
                    None => false,
                };

                // Release private in-flight slot bit before handing slot back via CQE.
                let _ = inflight.release(sqe.slot_idx);

                let reply = if transformed {
                    completed += 1;
                    Cqe::slab(
                        sqe.user_data,
                        sqe.len as i64,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        cap_received_flag,
                    )
                } else {
                    Cqe::slab(
                        sqe.user_data,
                        errno::ERR_INVAL,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                };
                push_cqe_retry(&mut peer, reply);
            }

            peer.commit_sq();
            peer.flush_cq();

            // Wake producer via its doorbell so parked ping sees the new CQEs immediately.
            doorbell_seq = doorbell_seq.wrapping_add(1);
            if sys
                .push_doorbell_ring(
                    CapId(boot.peer_doorbell_cap),
                    SYS_UD_DOORBELL_BASE | doorbell_seq,
                )
                .is_ok()
            {
                let _ = sys.submit();
            }

            if !marker_sent && completed >= MSG_COUNT {
                if cap_recv_count == 0 {
                    fail_and_park(&mut sys, 2);
                }
                if sys.nop(PONG_SUCCESS_MARKER).is_err() {
                    fail_and_park(&mut sys, 3);
                }
                marker_sent = true;
            }
            continue;
        }

        // Dekker idle park protocol: arm SQ_NOTIFY_ON_EMPTY + SeqCst fence + re-check sq_tail.
        if peer.arm_notify_and_check_empty() {
            if !active_bitmap.any_pending(watch_words) {
                let _ = sys.wait(1, 0);
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
