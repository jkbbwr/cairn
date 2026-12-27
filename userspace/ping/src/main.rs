#![no_std]
#![no_main]

//! Cairn OS userspace IPC producer domain (`ping`).
//!
//! Exercises:
//! - Direct zero-copy SPSC IPC over a shared `BufferSlab` (8 messages, 64-byte payload)
//! - Dekker `SeqCst` wakeup protocol + `OP_DOORBELL_RING` when `SQ_NOTIFY_ON_EMPTY` is set
//! - Two-phase capability transfer (`OP_CAP_SEND` attaching `grant_id` inside `Sqe.cap_or_grant`)
//! - In-place payload verification of `pong`'s transformation
//! - Final `OP_NOP` completion marker (`0xCAFE_BABE_0000_0001`) on the System SQ

use core::panic::PanicInfo;

use cairn_rt::{
    ACTIVE_BITMAP_WORDS, CapId, InflightSlotSet, NullAlloc, Sqe, SystemRing, UserBootstrap,
    cap_rights, cqe_flags, enter_flags, ring_enter,
};

#[global_allocator]
static ALLOC: NullAlloc = NullAlloc;

const MSG_COUNT: usize = 8;
const PAYLOAD_LEN: u32 = 64;
const PEER_OP_TRANSFORM: u16 = 0x0001;
const CAP_MSG_SEQ: usize = 1;
const USER_DATA_BASE: u64 = 0x1000_0000_0000_0000;
const SYS_UD_CAP_SEND: u64 = 0x2000_0000_0000_0001;
const SYS_UD_DOORBELL_BASE: u64 = 0x2000_0000_0000_0100;
const PING_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0001;
const PING_FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0100;

#[inline]
const fn pattern_byte(seq: u32, idx: usize) -> u8 {
    ((seq as u8).wrapping_mul(17)).wrapping_add(idx as u8) ^ 0xA5
}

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

fn fill_request_payload(buf: &mut [u8], seq: u32) {
    buf[0..4].copy_from_slice(b"PING");
    buf[4..8].copy_from_slice(&seq.to_le_bytes());
    let mut i = 8;
    while i < 60 {
        buf[i] = pattern_byte(seq, i);
        i += 1;
    }
    let csum = checksum32(&buf[0..60]);
    buf[60..64].copy_from_slice(&csum.to_le_bytes());
}

fn verify_reply_payload(buf: &[u8], seq: u32) -> bool {
    if buf.len() != PAYLOAD_LEN as usize {
        return false;
    }
    if &buf[0..4] != b"PONG" {
        return false;
    }
    if u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) != seq {
        return false;
    }
    let mut i = 8;
    while i < 60 {
        if buf[i] != (pattern_byte(seq, i) ^ 0x5A) {
            return false;
        }
        i += 1;
    }
    let expected_csum = checksum32(&buf[0..60]);
    let actual_csum = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]);
    actual_csum == expected_csum
}

fn fail_and_park(sys: &mut SystemRing, code: u64) -> ! {
    let _ = sys.nop(PING_FAIL_MARKER_BASE | code);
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
    let mut peer = unsafe { boot.peer_producer() };
    let mut slab = unsafe { boot.slab_view() };

    let slot_count = slab.slot_count().min(InflightSlotSet::MAX_SLOTS);
    if slot_count == 0 || slab.slot_size() < PAYLOAD_LEN {
        fail_and_park(&mut sys, 1);
    }

    let watch_words = ((boot.peer_watch_idx as usize) / 64 + 1).min(ACTIVE_BITMAP_WORDS);
    let mut inflight_slots = InflightSlotSet::new();
    let mut msg_slot: [u32; MSG_COUNT] = [0; MSG_COUNT];
    let mut msg_done: [bool; MSG_COUNT] = [false; MSG_COUNT];

    let mut next_send: usize = 0;
    let mut completed: usize = 0;
    let mut doorbell_seq: u64 = 0;

    while completed < MSG_COUNT {
        let mut pushed_any = false;

        while next_send < MSG_COUNT {
            let slot_idx = (next_send as u32) % slot_count;
            if inflight_slots.is_inflight(slot_idx) {
                break;
            }

            let grant_id = if next_send == CAP_MSG_SEQ {
                match sys.cap_send(
                    CapId(boot.cap_endpoint_cap),
                    CapId(boot.peer_doorbell_cap),
                    cap_rights::SIGNAL,
                    SYS_UD_CAP_SEND,
                ) {
                    Ok(gid) => gid,
                    Err(_) => fail_and_park(&mut sys, 2),
                }
            } else {
                0
            };

            let Some(buf) = slab.slot_slice_mut(slot_idx, 0, PAYLOAD_LEN) else {
                fail_and_park(&mut sys, 3);
            };
            fill_request_payload(buf, next_send as u32);

            let sqe = Sqe {
                opcode: PEER_OP_TRANSFORM,
                flags: 0,
                cap_or_grant: grant_id,
                user_data: USER_DATA_BASE | (next_send as u64),
                slab_slot: boot.slab_slot,
                slab_gen: boot.slab_gen,
                slot_idx,
                slab_offset: 0,
                len: PAYLOAD_LEN,
                args: [next_send as u64, 0, 0, 0],
            };

            if peer.push_sqe(sqe).is_err() {
                break;
            }
            if !inflight_slots.acquire(slot_idx) {
                fail_and_park(&mut sys, 4);
            }
            msg_slot[next_send] = slot_idx;
            next_send += 1;
            pushed_any = true;
        }

        // Dekker SeqCst flush: only kick peer doorbell when consumer armed SQ_NOTIFY_ON_EMPTY.
        if pushed_any && peer.flush_sq() {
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
        }

        // Drain System CQ + ActiveBitmap before checking peer CQ so no wakeup races past wait().
        let _ = sys.drain_cq(|_| {});
        let _ = active_bitmap.drain_range(watch_words, |_| {});

        let mut popped_any = false;
        while let Some(cqe) = peer.pop_cqe() {
            popped_any = true;

            if cqe.result != PAYLOAD_LEN as i64 {
                fail_and_park(&mut sys, 5);
            }
            if (cqe.flags & cqe_flags::SLAB) == 0 {
                fail_and_park(&mut sys, 6);
            }
            if cqe.slab_slot() != boot.slab_slot || cqe.slab_gen() != boot.slab_gen {
                fail_and_park(&mut sys, 7);
            }
            if (cqe.user_data & !0xFFFF_FFFF) != USER_DATA_BASE {
                fail_and_park(&mut sys, 8);
            }
            let seq = (cqe.user_data & 0xFFFF_FFFF) as usize;
            if seq >= MSG_COUNT || msg_done[seq] {
                fail_and_park(&mut sys, 9);
            }
            let expected_slot = msg_slot[seq];
            if cqe.slot_idx() != expected_slot {
                fail_and_park(&mut sys, 10);
            }
            if seq == CAP_MSG_SEQ && cqe.slab_extra() != 1 {
                fail_and_park(&mut sys, 11);
            }

            let Some(buf) = slab.slot_slice(expected_slot, 0, PAYLOAD_LEN) else {
                fail_and_park(&mut sys, 12);
            };
            if !verify_reply_payload(buf, seq as u32) {
                fail_and_park(&mut sys, 13);
            }

            let _ = inflight_slots.release(expected_slot);
            msg_done[seq] = true;
            completed += 1;
        }
        if popped_any {
            peer.commit_cq();
            continue;
        }

        if completed < MSG_COUNT && !active_bitmap.any_pending(watch_words) {
            let _ = sys.wait(1, 0);
        }
    }

    // All 8 zero-copy messages + capability transfer verified: report success to kernel.
    if sys.nop(PING_SUCCESS_MARKER).is_err() {
        fail_and_park(&mut sys, 14);
    }

    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
