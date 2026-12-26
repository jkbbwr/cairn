//! Zero-copy SPSC TTY / serial console service protocol (`tty-svc`).
//!
//! Connects a client domain to an isolated out-of-process console/UART service
//! domain (`tty-svc`, protocol `cairn.tty.v1`) over a direct SPSC
//! `RingProducer`/`RingConsumer` pair, shared `BufferSlab`, and Dekker
//! `Doorbell`/`ActiveBitmap` wakeup channel.

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, cqe_flags, errno};
use cairn_rt::{SlabView, SystemRing};

/// Completion marker emitted via `OP_NOP` by `tty-svc` after cleanly unwatching
/// and closing its claimed console IRQ capability on `TTY_OP_SHUTDOWN`.
pub const TTY_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0007;

/// Default shared `BufferSlab` slot index used by synchronous [`TtyServiceClient`] I/O.
pub const DEFAULT_IO_SLOT_IDX: u32 = 0;

/// Default byte offset within the shared `BufferSlab` slot for TTY transfers.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0x7710_0000_0000_0000;

/// Wire opcodes for the Cairn out-of-process TTY service (`tty-svc`, `cairn.tty.v1`).
pub mod tty_op {
    /// Claim the platform console IRQ via `OP_IRQ_CLAIM(0)` and arm a multishot
    /// watch via `OP_WATCH_ADD(irq_cap, 1)`.
    ///
    /// Completion: `Cqe.result = hw_irq as i64`.
    pub const ATTACH_IRQ: u16 = 1;

    /// Transmit `sqe.len` bytes from shared `BufferSlab`
    /// `(slab_slot, slab_gen, slot_idx, slab_offset, len)` to the platform console.
    ///
    /// Completion: `Cqe::slab(user_data, written_bytes, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const WRITE: u16 = 2;

    /// Non-blocking drain of up to `sqe.len` received bytes into shared `BufferSlab`
    /// `(slab_slot, slab_gen, slot_idx, slab_offset, len)` (and `OP_IRQ_ACK` if claimed).
    ///
    /// Completion: `Cqe::slab(user_data, read_bytes, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const READ: u16 = 3;

    /// Unwatch and close any claimed console IRQ capability, reply `OK`, emit
    /// `TTY_SVC_SHUTDOWN_MARKER`, and park cleanly.
    pub const SHUTDOWN: u16 = 4;
}

/// Client handle for an out-of-process Cairn TTY service (`tty-svc`).
pub struct TtyServiceClient {
    ring: RingProducer,
    slab: SlabView,
    doorbell: CapId,
    hw_irq: Option<u32>,
    next_ud: u64,
}

impl TtyServiceClient {
    /// Creates a new [`TtyServiceClient`] over an established peer SPSC ring,
    /// shared `BufferSlab`, and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            ring,
            slab,
            doorbell,
            hw_irq: None,
            next_ud: 0,
        }
    }

    /// Returns the claimed hardware console IRQ number after [`Self::attach_irq`], if any.
    #[inline]
    pub fn hw_irq(&self) -> Option<u32> {
        self.hw_irq
    }

    #[inline]
    fn alloc_ud(&mut self) -> u64 {
        self.next_ud = self.next_ud.wrapping_add(1);
        if self.next_ud == 0 {
            self.next_ud = 1;
        }
        self.next_ud
    }

    /// Submits one SQE over the peer SPSC ring, rings the peer doorbell if the
    /// Dekker `flush_sq()` check reports `SQ_NOTIFY_ON_EMPTY`, and polls the CQ
    /// (yielding via `sys.yield_now()`) until the matching CQE arrives.
    fn submit_and_wait(&mut self, sys: &mut SystemRing, sqe: Sqe) -> Result<Cqe, i64> {
        let target_ud = sqe.user_data;

        while self.ring.push_sqe(sqe).is_err() {
            let _ = sys.yield_now();
            #[cfg(test)]
            std::thread::yield_now();
        }

        // Dekker SeqCst flush: only ring peer doorbell when consumer armed SQ_NOTIFY_ON_EMPTY.
        if self.ring.flush_sq() && self.doorbell != CapId::INVALID {
            let db_ud = SYS_DOORBELL_UD_TAG | target_ud;
            if sys.push_doorbell_ring(self.doorbell, db_ud).is_ok() {
                let _ = sys.submit();
                let _ = sys.drain_cq(|_| {});
            }
        }

        loop {
            let mut matched = None;
            let mut popped = false;
            while let Some(cqe) = self.ring.pop_cqe() {
                popped = true;
                if cqe.user_data == target_ud {
                    matched = Some(cqe);
                    break;
                }
            }
            if popped {
                self.ring.commit_cq();
            }
            if let Some(cqe) = matched {
                // Keep the System CQ drained of coalesced peer watch notifications.
                let _ = sys.drain_cq(|_| {});
                return Ok(cqe);
            }
            let _ = sys.yield_now();
            #[cfg(test)]
            std::thread::yield_now();
        }
    }

    /// Instructs `tty-svc` to claim the platform console IRQ and arm its multishot watch.
    ///
    /// Returns the claimed hardware IRQ number on success.
    pub fn attach_irq(&mut self, sys: &mut SystemRing) -> Result<u32, i64> {
        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: tty_op::ATTACH_IRQ,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let irq = cqe.result as u32;
        self.hw_irq = Some(irq);
        Ok(irq)
    }

    /// Writes `bytes` to `tty-svc` via shared `BufferSlab` slot 0 (chunked to slab slot size
    /// if `bytes` exceeds one slot), returning total bytes written.
    pub fn write(&mut self, sys: &mut SystemRing, bytes: &[u8]) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let max_chunk = self.slab.slot_size() as usize;
        if max_chunk == 0 {
            return Err(errno::ERR_INVAL);
        }

        let mut total_written = 0usize;
        for chunk in bytes.chunks(max_chunk) {
            if !self
                .slab
                .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, chunk)
            {
                return Err(errno::ERR_INVAL);
            }

            let ud = self.alloc_ud();
            let cqe = self.submit_and_wait(
                sys,
                Sqe {
                    opcode: tty_op::WRITE,
                    user_data: ud,
                    slab_slot: self.slab.slab_slot(),
                    slab_gen: self.slab.slab_gen(),
                    slot_idx: DEFAULT_IO_SLOT_IDX,
                    slab_offset: DEFAULT_IO_SLAB_OFFSET,
                    len: chunk.len() as u32,
                    ..Sqe::default()
                },
            )?;

            if cqe.result < 0 {
                return Err(cqe.result);
            }
            if (cqe.flags & cqe_flags::SLAB) == 0
                || cqe.slab_slot() != self.slab.slab_slot()
                || cqe.slab_gen() != self.slab.slab_gen()
                || cqe.slot_idx() != DEFAULT_IO_SLOT_IDX
            {
                return Err(errno::ERR_INVAL);
            }

            let written = (cqe.result as usize).min(chunk.len());
            total_written += written;
            if written < chunk.len() {
                break;
            }
        }
        Ok(total_written)
    }

    /// Reads up to `out.len()` available bytes from `tty-svc` via shared `BufferSlab` slot 0,
    /// returning the number of bytes read (`0` when no input is queued).
    pub fn read(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let req_len = out.len().min(self.slab.slot_size() as usize) as u32;
        if req_len == 0
            || self
                .slab
                .validate_range(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: tty_op::READ,
                user_data: ud,
                slab_slot: self.slab.slab_slot(),
                slab_gen: self.slab.slab_gen(),
                slot_idx: DEFAULT_IO_SLOT_IDX,
                slab_offset: DEFAULT_IO_SLAB_OFFSET,
                len: req_len,
                ..Sqe::default()
            },
        )?;

        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if (cqe.flags & cqe_flags::SLAB) == 0
            || cqe.slab_slot() != self.slab.slab_slot()
            || cqe.slab_gen() != self.slab.slab_gen()
            || cqe.slot_idx() != DEFAULT_IO_SLOT_IDX
        {
            return Err(errno::ERR_INVAL);
        }

        let count = (cqe.result as usize).min(req_len as usize);
        if count > 0
            && !self.slab.read_into(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                &mut out[..count],
            )
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Queries the service's universal self-description (`SVC_OP_DESCRIBE`) into
    /// `out` via shared `BufferSlab` slot 0, returning the number of UTF-8 bytes written.
    pub fn describe(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        let req_len = out.len().min(self.slab.slot_size() as usize) as u32;
        if req_len == 0
            || self
                .slab
                .validate_range(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: crate::SVC_OP_DESCRIBE,
                user_data: ud,
                slab_slot: self.slab.slab_slot(),
                slab_gen: self.slab.slab_gen(),
                slot_idx: DEFAULT_IO_SLOT_IDX,
                slab_offset: DEFAULT_IO_SLAB_OFFSET,
                len: req_len,
                ..Sqe::default()
            },
        )?;

        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if (cqe.flags & cqe_flags::SLAB) == 0
            || cqe.slab_slot() != self.slab.slab_slot()
            || cqe.slab_gen() != self.slab.slab_gen()
            || cqe.slot_idx() != DEFAULT_IO_SLOT_IDX
        {
            return Err(errno::ERR_INVAL);
        }

        let len = (cqe.result as usize).min(req_len as usize);
        if len > 0
            && !self.slab.read_into(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                &mut out[..len],
            )
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(len)
    }

    /// Unwatches and closes `tty-svc`'s claimed IRQ and parks the service cleanly.
    pub fn shutdown_service(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: tty_op::SHUTDOWN,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer};
    use cairn_rt::InflightSlotSet;
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::format;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 4;
    const SLAB_GEN: u16 = 11;
    const SLAB_SLOT_SIZE: u32 = 1024;
    const SLAB_SLOT_COUNT: u32 = 4;
    const MOCK_CONSOLE_IRQ: u32 = 33;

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
    fn tty_service_client_loopback() {
        let mut sys_backing = RingBacking::new();
        let (sys_prod, mut sys_cons) = sys_backing.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, mut peer_cons) = peer_backing.split();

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

        let tx_log: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let rx_queue: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(b"hello from uart\n".to_vec()));
        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let tx_srv = Arc::clone(&tx_log);
        let rx_srv = Arc::clone(&rx_queue);
        let shutdown_srv = Arc::clone(&shutdown_seen);

        let server_thread = thread::spawn(move || {
            let mut server_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let mut inflight = InflightSlotSet::new();
            let mut irq_num: u32 = 0;
            let mut bytes_tx: u64 = 0;
            let mut bytes_rx: u64 = 0;

            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut done = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let reply = match sqe.opcode {
                        tty_op::ATTACH_IRQ => {
                            irq_num = MOCK_CONSOLE_IRQ;
                            Cqe::simple(sqe.user_data, irq_num as i64, 0)
                        }
                        tty_op::WRITE => {
                            if sqe.slab_slot != SLAB_SLOT
                                || sqe.slab_gen != SLAB_GEN
                                || server_slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_none()
                            {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_INVAL,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else if !inflight.acquire(sqe.slot_idx) {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_DUP_SLOT,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                let res = match server_slab.slot_slice(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    sqe.len,
                                ) {
                                    Some(src) => {
                                        tx_srv.lock().unwrap().extend_from_slice(src);
                                        bytes_tx += src.len() as u64;
                                        src.len() as i64
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                let _ = inflight.release(sqe.slot_idx);
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                        }
                        tty_op::READ => {
                            if sqe.slab_slot != SLAB_SLOT
                                || sqe.slab_gen != SLAB_GEN
                                || server_slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_none()
                            {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_INVAL,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else if !inflight.acquire(sqe.slot_idx) {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_DUP_SLOT,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                let res = match server_slab.slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    sqe.len,
                                ) {
                                    Some(dst) => {
                                        let mut q = rx_srv.lock().unwrap();
                                        let n = q.len().min(dst.len());
                                        dst[..n].copy_from_slice(&q[..n]);
                                        q.drain(..n);
                                        bytes_rx += n as u64;
                                        n as i64
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                let _ = inflight.release(sqe.slot_idx);
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                        }
                        crate::SVC_OP_DESCRIBE => {
                            if sqe.slab_slot != SLAB_SLOT
                                || sqe.slab_gen != SLAB_GEN
                                || sqe.len == 0
                                || server_slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_none()
                            {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_INVAL,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else if !inflight.acquire(sqe.slot_idx) {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_DUP_SLOT,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                let desc = format!(
                                    "service: tty-svc\nprotocol: cairn.tty.v1\nops: ATTACH_IRQ(1) WRITE(2) READ(3) SHUTDOWN(4) DESCRIBE(65535)\nirq: {}\nbytes_tx: {}\nbytes_rx: {}\n",
                                    irq_num, bytes_tx, bytes_rx
                                );
                                let res = match server_slab.slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    sqe.len,
                                ) {
                                    Some(dst) => {
                                        let n = desc.len().min(dst.len());
                                        dst[..n].copy_from_slice(&desc.as_bytes()[..n]);
                                        n as i64
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                let _ = inflight.release(sqe.slot_idx);
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                        }
                        tty_op::SHUTDOWN => {
                            shutdown_srv.store(true, Ordering::SeqCst);
                            done = true;
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                    };

                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                    if done {
                        break;
                    }
                }

                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                    if done {
                        break;
                    }
                    continue;
                }

                if peer_cons.arm_notify_and_check_empty() {
                    thread::yield_now();
                }
            }
        });

        let mut client = TtyServiceClient::new(peer_prod, client_slab, CapId(77));

        let irq = client.attach_irq(&mut sys).expect("attach_irq failed");
        assert_eq!(irq, MOCK_CONSOLE_IRQ);
        assert_eq!(client.hw_irq(), Some(MOCK_CONSOLE_IRQ));

        let payload = b"cairn tty-svc loopback tx\n";
        let written = client.write(&mut sys, payload).expect("write failed");
        assert_eq!(written, payload.len());
        assert_eq!(tx_log.lock().unwrap().as_slice(), payload);

        let mut rx_buf = [0u8; 64];
        let n1 = client.read(&mut sys, &mut rx_buf[..5]).expect("read 1 failed");
        assert_eq!(&rx_buf[..n1], b"hello");
        let n2 = client.read(&mut sys, &mut rx_buf).expect("read 2 failed");
        assert_eq!(&rx_buf[..n2], b" from uart\n");
        let n3 = client.read(&mut sys, &mut rx_buf).expect("read empty failed");
        assert_eq!(n3, 0);

        let mut desc_buf = [0u8; 512];
        let desc_len = client.describe(&mut sys, &mut desc_buf).expect("describe failed");
        let desc_str = core::str::from_utf8(&desc_buf[..desc_len]).expect("describe non-utf8");
        assert!(desc_str.contains("service: tty-svc\n"));
        assert!(desc_str.contains("protocol: cairn.tty.v1\n"));
        assert!(desc_str.contains("ops: ATTACH_IRQ(1) WRITE(2) READ(3) SHUTDOWN(4) DESCRIBE(65535)\n"));
        assert!(desc_str.contains("irq: 33\n"));
        assert!(desc_str.contains("bytes_tx: 26\n"));
        assert!(desc_str.contains("bytes_rx: 16\n"));

        client
            .shutdown_service(&mut sys)
            .expect("shutdown_service failed");

        server_thread.join().expect("mock tty-svc panicked");
        assert!(shutdown_seen.load(Ordering::SeqCst));

        // Drain any doorbell notifications staged on the System SQ when consumer armed notify.
        while let Some(sqe) = sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 77);
        }
        sys_cons.commit_sq();
    }
}
