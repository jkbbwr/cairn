#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process service registry & capability broker (`brokerd.elf`).
//!
//! Runs as `IPC_CONSUMER` (`is_producer == 0`) in its own isolated `VSpace` serving
//! zero-copy SPSC service registry RPCs (`REGISTER`, `LOOKUP`, `LIST`, `UNREGISTER`,
//! `SHUTDOWN`, `SVC_OP_DESCRIBE`) over protocol `cairn.broker.v1` using a shared
//! `BufferSlab` and Dekker `Doorbell`/`ActiveBitmap` wakeup channel.

use core::panic::PanicInfo;

use cairn_rt::{
    ACTIVE_BITMAP_WORDS, CapId, Cqe, InflightSlotSet, RingConsumer, Sqe, UserBootstrap,
    enter_flags, errno, ring_enter,
};
use cairn_svc::{
    BROKER_NAME_MAX, BROKER_RECORD_SIZE, BROKER_SHUTDOWN_MARKER, BrokerRecord, SVC_OP_DESCRIBE,
    broker_op,
};

const MAX_SERVICES: usize = 32;
const MAX_BATCH: usize = 8;
const DESCRIBE_MAX_LEN: u32 = 512;
const SYS_UD_DOORBELL_BASE: u64 = 0x7200_0000_0000_0000;

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
    }

    fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    fn write_u64(&mut self, mut n: u64) {
        let mut tmp = [0u8; 20];
        let mut idx = tmp.len();
        loop {
            idx -= 1;
            tmp[idx] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.write_bytes(&tmp[idx..]);
    }

    fn written(&self) -> usize {
        self.pos
    }
}

fn write_describe(dst: &mut [u8], service_count: usize) -> usize {
    let mut w = SliceWriter::new(dst);
    w.write_str("service: brokerd\n");
    w.write_str("protocol: cairn.broker.v1\n");
    w.write_str("ops: REGISTER(1) LOOKUP(2) LIST(3) UNREGISTER(4) SHUTDOWN(5) DESCRIBE(65535)\n");
    w.write_str("services: ");
    w.write_u64(service_count as u64);
    w.write_str("\n");
    w.written()
}

fn push_cqe_retry(peer: &mut RingConsumer, cqe: Cqe) {
    while peer.push_cqe(cqe).is_err() {
        peer.flush_cq();
        let _ = ring_enter(enter_flags::YIELD, 0, 0);
    }
}

fn live_count(services: &[Option<BrokerRecord>; MAX_SERVICES]) -> usize {
    let mut count = 0usize;
    for entry in services.iter() {
        if entry.is_some() {
            count += 1;
        }
    }
    count
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut peer = unsafe { boot.peer_consumer() };
    let mut slab = unsafe { boot.slab_view() };
    let mut inflight = InflightSlotSet::new();

    let watch_words = ((boot.peer_watch_idx as usize) / 64 + 1).min(ACTIVE_BITMAP_WORDS);
    let mut doorbell_seq: u64 = 0;

    let mut services: [Option<BrokerRecord>; MAX_SERVICES] = [None; MAX_SERVICES];

    loop {
        // Drain coalesced System CQ / ActiveBitmap wakeups and clear SQ_NOTIFY_ON_EMPTY.
        let _ = sys.drain_cq(|_| {});
        let _ = active_bitmap.drain_range(watch_words, |_| {});
        peer.clear_notify_on_empty();

        // Pop a burst of SQEs by value (anti-TOCTOU) and acquire in-flight BufferSlab
        // slots up-front so duplicate concurrent submissions receive ERR_DUP_SLOT.
        let mut batch = [Sqe::default(); MAX_BATCH];
        let mut batch_err = [errno::OK; MAX_BATCH];
        let mut batch_len = 0usize;

        while batch_len < MAX_BATCH {
            let Some(sqe) = peer.pop_sqe() else {
                break;
            };
            let mut err = errno::OK;
            let uses_slab = matches!(
                sqe.opcode,
                broker_op::REGISTER
                    | broker_op::LOOKUP
                    | broker_op::LIST
                    | broker_op::UNREGISTER
                    | SVC_OP_DESCRIBE
            );

            if uses_slab {
                let valid = if sqe.slab_slot != boot.slab_slot || sqe.slab_gen != boot.slab_gen {
                    false
                } else {
                    match sqe.opcode {
                        broker_op::REGISTER => {
                            (sqe.len as usize) >= BROKER_RECORD_SIZE
                                && slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_some()
                        }
                        broker_op::LOOKUP => {
                            sqe.len > 0
                                && (sqe.len as usize) <= BROKER_NAME_MAX
                                && slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_some()
                                && slab
                                    .validate_range(sqe.slot_idx, 0, BROKER_RECORD_SIZE as u32)
                                    .is_some()
                        }
                        broker_op::LIST => slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_some(),
                        broker_op::UNREGISTER => {
                            sqe.len > 0
                                && (sqe.len as usize) <= BROKER_NAME_MAX
                                && slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_some()
                        }
                        SVC_OP_DESCRIBE => {
                            sqe.len > 0
                                && slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_some()
                        }
                        _ => false,
                    }
                };

                if !valid {
                    err = errno::ERR_INVAL;
                } else if !inflight.acquire(sqe.slot_idx) {
                    err = errno::ERR_DUP_SLOT;
                }
            }

            batch[batch_len] = sqe;
            batch_err[batch_len] = err;
            batch_len += 1;
            if sqe.opcode == broker_op::SHUTDOWN {
                break;
            }
        }

        if batch_len > 0 {
            let mut should_shutdown = false;

            for i in 0..batch_len {
                let sqe = batch[i];
                let err = batch_err[i];

                let reply = match sqe.opcode {
                    broker_op::REGISTER => {
                        if err != errno::OK {
                            Cqe::simple(sqe.user_data, err, 0)
                        } else {
                            let res = match slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(BrokerRecord::from_bytes)
                            {
                                Some(rec) => {
                                    let target_name = rec.name_str();
                                    let mut updated = false;
                                    let mut free_idx: Option<usize> = None;

                                    for (idx, slot) in services.iter_mut().enumerate() {
                                        if let Some(existing) = slot {
                                            if existing.name_str() == target_name {
                                                *existing = rec;
                                                updated = true;
                                                break;
                                            }
                                        } else if free_idx.is_none() {
                                            free_idx = Some(idx);
                                        }
                                    }

                                    if updated {
                                        errno::OK
                                    } else if let Some(idx) = free_idx {
                                        services[idx] = Some(rec);
                                        errno::OK
                                    } else {
                                        errno::ERR_NOMEM
                                    }
                                }
                                None => errno::ERR_INVAL,
                            };
                            let _ = inflight.release(sqe.slot_idx);
                            Cqe::simple(sqe.user_data, res, 0)
                        }
                    }

                    broker_op::LOOKUP => {
                        if err != errno::OK {
                            Cqe::simple(sqe.user_data, err, 0)
                        } else {
                            let mut name_buf = [0u8; BROKER_NAME_MAX];
                            let name_len = (sqe.len as usize).min(BROKER_NAME_MAX);
                            let matched = slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, name_len as u32)
                                .and_then(|src| {
                                    name_buf[..name_len].copy_from_slice(src);
                                    core::str::from_utf8(&name_buf[..name_len]).ok()
                                })
                                .and_then(|name| {
                                    services
                                        .iter()
                                        .flatten()
                                        .copied()
                                        .find(|rec| rec.name_str() == name)
                                });

                            let cqe = match matched {
                                Some(rec) => {
                                    let wire = rec.to_bytes();
                                    if slab.write_from(sqe.slot_idx, 0, &wire) {
                                        Cqe::slab(
                                            sqe.user_data,
                                            BROKER_RECORD_SIZE as i64,
                                            0,
                                            sqe.slab_slot,
                                            sqe.slab_gen,
                                            sqe.slot_idx,
                                            0,
                                        )
                                    } else {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    }
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            };
                            let _ = inflight.release(sqe.slot_idx);
                            cqe
                        }
                    }

                    broker_op::LIST => {
                        if err != errno::OK {
                            Cqe::simple(sqe.user_data, err, 0)
                        } else {
                            let max_fit = (sqe.len as usize) / BROKER_RECORD_SIZE;
                            let cqe = match slab.slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                sqe.len,
                            ) {
                                Some(dst) => {
                                    let mut count = 0usize;
                                    for rec in services.iter().flatten() {
                                        if count >= max_fit {
                                            break;
                                        }
                                        let start = count * BROKER_RECORD_SIZE;
                                        dst[start..start + BROKER_RECORD_SIZE]
                                            .copy_from_slice(&rec.to_bytes());
                                        count += 1;
                                    }
                                    let byte_len = (count * BROKER_RECORD_SIZE) as u32;
                                    Cqe::slab(
                                        sqe.user_data,
                                        count as i64,
                                        0,
                                        sqe.slab_slot,
                                        sqe.slab_gen,
                                        sqe.slot_idx,
                                        byte_len,
                                    )
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            };
                            let _ = inflight.release(sqe.slot_idx);
                            cqe
                        }
                    }

                    broker_op::UNREGISTER => {
                        if err != errno::OK {
                            Cqe::simple(sqe.user_data, err, 0)
                        } else {
                            let res = match slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|bytes| core::str::from_utf8(bytes).ok())
                            {
                                Some(name) => {
                                    let mut removed = false;
                                    for slot in services.iter_mut() {
                                        if let Some(rec) = slot {
                                            if rec.name_str() == name {
                                                *slot = None;
                                                removed = true;
                                                break;
                                            }
                                        }
                                    }
                                    if removed { errno::OK } else { errno::ERR_INVAL }
                                }
                                None => errno::ERR_INVAL,
                            };
                            let _ = inflight.release(sqe.slot_idx);
                            Cqe::simple(sqe.user_data, res, 0)
                        }
                    }

                    SVC_OP_DESCRIBE => {
                        if err != errno::OK {
                            Cqe::slab(
                                sqe.user_data,
                                err,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        } else {
                            let max_len = sqe.len.min(DESCRIBE_MAX_LEN);
                            let count = live_count(&services);
                            let result = match slab.slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                max_len,
                            ) {
                                Some(dst) => write_describe(dst, count) as i64,
                                None => errno::ERR_INVAL,
                            };
                            let _ = inflight.release(sqe.slot_idx);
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
                    }

                    broker_op::SHUTDOWN => {
                        should_shutdown = true;
                        Cqe::simple(sqe.user_data, errno::OK, 0)
                    }

                    _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                };

                push_cqe_retry(&mut peer, reply);
            }

            peer.commit_sq();
            peer.flush_cq();

            // Wake peer producer via its doorbell.
            if boot.peer_doorbell_cap != CapId::INVALID.raw() {
                doorbell_seq = doorbell_seq.wrapping_add(1);
                if sys
                    .push_doorbell_ring(
                        CapId(boot.peer_doorbell_cap),
                        SYS_UD_DOORBELL_BASE | doorbell_seq,
                    )
                    .is_ok()
                {
                    let _ = sys.submit();
                    let _ = sys.drain_cq(|_| {});
                }
            }

            if should_shutdown {
                let _ = sys.nop(BROKER_SHUTDOWN_MARKER);
                loop {
                    let _ = ring_enter(enter_flags::WAIT, 1, 0);
                }
            }
            continue;
        }

        // Dekker idle park protocol: arm SQ_NOTIFY_ON_EMPTY + SeqCst fence + re-check sq_tail.
        if peer.arm_notify_and_check_empty() && !active_bitmap.any_pending(watch_words) {
            let _ = sys.wait(1, 0);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
