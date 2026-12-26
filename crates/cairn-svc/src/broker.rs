//! Zero-copy SPSC out-of-process service registry / capability broker protocol
//! (`brokerd.elf`, `cairn.broker.v1`).
//!
//! Connects a client or supervisor domain to an isolated service broker domain
//! over a direct SPSC `RingProducer`/`RingConsumer` pair, shared `BufferSlab`,
//! and Dekker `Doorbell`/`ActiveBitmap` wakeup channel.

use core::mem::size_of;

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, cqe_flags, errno};
use cairn_rt::{SlabView, SystemRing};

/// Completion marker emitted via `OP_NOP` by `brokerd.elf` after cleanly parking
/// on [`broker_op::SHUTDOWN`].
pub const BROKER_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0009;

/// Default shared `BufferSlab` slot index used by synchronous [`BrokerClient`] RPCs.
pub const DEFAULT_IO_SLOT_IDX: u32 = 0;

/// Default byte offset within the shared `BufferSlab` slot for broker transfers.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Maximum UTF-8 byte length of a service name stored in [`BrokerRecord`].
pub const BROKER_NAME_MAX: usize = 24;

/// Maximum UTF-8 byte length of a protocol identifier stored in [`BrokerRecord`].
pub const BROKER_PROTO_MAX: usize = 32;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0xB20C_0000_0000_0000;

/// Wire opcodes for the Cairn out-of-process service broker (`brokerd.elf`, `cairn.broker.v1`).
pub mod broker_op {
    /// Register or update a service record: payload in slab slot 0 is a 96-byte
    /// [`BrokerRecord`](super::BrokerRecord).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (updates existing name in place or inserts new).
    pub const REGISTER: u16 = 1;

    /// Look up a service by name: UTF-8 name in slab slot 0 (`len = name_len`).
    ///
    /// Broker writes matching 96-byte [`BrokerRecord`](super::BrokerRecord) into slab slot 0
    /// and replies `Cqe::slab(ud, size_of::<BrokerRecord>() as i64, 0, slab_slot, slab_gen, 0, 0)`
    /// (or `ERR_INVAL` if not found).
    pub const LOOKUP: u16 = 2;

    /// List all registered services: broker writes packed [`BrokerRecord`](super::BrokerRecord)
    /// entries into slab slot 0 (up to `sqe.len` bytes) and replies with `result = count as i64`
    /// and `aux32 = byte_len` (or `Cqe::slab(ud, count as i64, 0, slab_slot, slab_gen, 0, byte_len)`).
    pub const LIST: u16 = 3;

    /// Unregister a service by name: UTF-8 name in slab slot 0 (`len = name_len`).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` or `ERR_INVAL` if not found.
    pub const UNREGISTER: u16 = 4;

    /// Reply `OK`, emit [`BROKER_SHUTDOWN_MARKER`](super::BROKER_SHUTDOWN_MARKER), and park cleanly.
    pub const SHUTDOWN: u16 = 5;
}

/// Fixed 96-byte wire record describing a registered Cairn userspace service.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrokerRecord {
    pub name: [u8; BROKER_NAME_MAX],
    pub name_len: u8,
    pub proto_len: u8,
    pub tier: u8,
    pub state: u8,
    pub ipc_group: u32,
    pub domain_id: u32,
    pub cap_hint: u32,
    pub protocol: [u8; BROKER_PROTO_MAX],
    pub _reserved: [u8; 24],
}

/// Wire byte size of [`BrokerRecord`] (96 bytes).
pub const BROKER_RECORD_SIZE: usize = size_of::<BrokerRecord>();

const _: () = assert!(BROKER_RECORD_SIZE == 96);

impl Default for BrokerRecord {
    fn default() -> Self {
        Self {
            name: [0; BROKER_NAME_MAX],
            name_len: 0,
            proto_len: 0,
            tier: 0,
            state: 0,
            ipc_group: 0,
            domain_id: 0,
            cap_hint: 0,
            protocol: [0; BROKER_PROTO_MAX],
            _reserved: [0; 24],
        }
    }
}

/// Truncates `s` to at most `max_bytes` on a valid UTF-8 character boundary.
#[inline]
fn utf8_prefix_len(s: &str, max_bytes: usize) -> usize {
    let mut n = s.len().min(max_bytes);
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    n
}

impl BrokerRecord {
    /// Constructs a new [`BrokerRecord`], truncating `name` to [`BROKER_NAME_MAX`] bytes
    /// and `protocol` to [`BROKER_PROTO_MAX`] bytes on UTF-8 boundaries.
    pub fn new(
        name: &str,
        protocol: &str,
        ipc_group: u32,
        domain_id: u32,
        tier: u8,
        state: u8,
    ) -> Self {
        let mut rec = Self {
            tier,
            state,
            ipc_group,
            domain_id,
            ..Self::default()
        };
        let nlen = utf8_prefix_len(name, BROKER_NAME_MAX);
        rec.name[..nlen].copy_from_slice(&name.as_bytes()[..nlen]);
        rec.name_len = nlen as u8;

        let plen = utf8_prefix_len(protocol, BROKER_PROTO_MAX);
        rec.protocol[..plen].copy_from_slice(&protocol.as_bytes()[..plen]);
        rec.proto_len = plen as u8;
        rec
    }

    /// Builder helper setting `cap_hint` on this record.
    #[inline]
    pub const fn with_cap_hint(mut self, cap_hint: u32) -> Self {
        self.cap_hint = cap_hint;
        self
    }

    /// Returns the service name as a UTF-8 string slice (empty string if malformed).
    #[inline]
    pub fn name_str(&self) -> &str {
        let len = (self.name_len as usize).min(BROKER_NAME_MAX);
        core::str::from_utf8(&self.name[..len]).unwrap_or("")
    }

    /// Returns the protocol identifier as a UTF-8 string slice (empty string if malformed).
    #[inline]
    pub fn protocol_str(&self) -> &str {
        let len = (self.proto_len as usize).min(BROKER_PROTO_MAX);
        core::str::from_utf8(&self.protocol[..len]).unwrap_or("")
    }

    /// Serializes this record into its fixed 96-byte wire representation.
    #[inline]
    pub fn to_bytes(&self) -> [u8; BROKER_RECORD_SIZE] {
        let mut out = [0u8; BROKER_RECORD_SIZE];
        // SAFETY: `BrokerRecord` is `#[repr(C)]` with 0 padding bytes (96 bytes verified
        // at compile time).
        unsafe {
            core::ptr::copy_nonoverlapping(
                (self as *const Self).cast::<u8>(),
                out.as_mut_ptr(),
                BROKER_RECORD_SIZE,
            );
        }
        out
    }

    /// Deserializes a [`BrokerRecord`] from the first 96 bytes of `bytes`,
    /// validating length and internal `name_len`/`proto_len` bounds.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < BROKER_RECORD_SIZE {
            return None;
        }
        // SAFETY: `bytes.len() >= BROKER_RECORD_SIZE` and `read_unaligned` handles
        // arbitrary slice alignment.
        let rec = unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<Self>()) };
        if (rec.name_len as usize) > BROKER_NAME_MAX
            || (rec.proto_len as usize) > BROKER_PROTO_MAX
        {
            return None;
        }
        Some(rec)
    }
}

/// Client handle for the out-of-process Cairn service broker (`brokerd.elf`, `cairn.broker.v1`).
pub struct BrokerClient {
    ring: RingProducer,
    slab: SlabView,
    doorbell: CapId,
    next_ud: u64,
}

impl BrokerClient {
    /// Creates a new [`BrokerClient`] over an established peer SPSC ring,
    /// shared `BufferSlab`, and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            ring,
            slab,
            doorbell,
            next_ud: 0,
        }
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
    /// until the matching CQE arrives.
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
                let _ = sys.drain_cq(|_| {});
                return Ok(cqe);
            }
            let _ = sys.yield_now();
            #[cfg(test)]
            std::thread::yield_now();
        }
    }

    /// Registers or updates `record` in the broker registry via shared `BufferSlab` slot 0.
    pub fn register(&mut self, sys: &mut SystemRing, record: &BrokerRecord) -> Result<(), i64> {
        let wire = record.to_bytes();
        if !self
            .slab
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &wire)
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: broker_op::REGISTER,
                user_data: ud,
                slab_slot: self.slab.slab_slot(),
                slab_gen: self.slab.slab_gen(),
                slot_idx: DEFAULT_IO_SLOT_IDX,
                slab_offset: DEFAULT_IO_SLAB_OFFSET,
                len: BROKER_RECORD_SIZE as u32,
                ..Sqe::default()
            },
        )?;

        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Looks up a registered service by `name`, returning its [`BrokerRecord`].
    pub fn lookup(&mut self, sys: &mut SystemRing, name: &str) -> Result<BrokerRecord, i64> {
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty()
            || name_bytes.len() > BROKER_NAME_MAX
            || (self.slab.slot_size() as usize) < BROKER_RECORD_SIZE
        {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .slab
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, name_bytes)
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: broker_op::LOOKUP,
                user_data: ud,
                slab_slot: self.slab.slab_slot(),
                slab_gen: self.slab.slab_gen(),
                slot_idx: DEFAULT_IO_SLOT_IDX,
                slab_offset: DEFAULT_IO_SLAB_OFFSET,
                len: name_bytes.len() as u32,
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
            || (cqe.result as usize) < BROKER_RECORD_SIZE
        {
            return Err(errno::ERR_INVAL);
        }

        let mut buf = [0u8; BROKER_RECORD_SIZE];
        if !self
            .slab
            .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        BrokerRecord::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Lists registered services into `out`, returning the number of [`BrokerRecord`]s written.
    pub fn list(&mut self, sys: &mut SystemRing, out: &mut [BrokerRecord]) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let max_records = out
            .len()
            .min((self.slab.slot_size() as usize) / BROKER_RECORD_SIZE);
        if max_records == 0 {
            return Err(errno::ERR_INVAL);
        }
        let req_len = (max_records * BROKER_RECORD_SIZE) as u32;
        if self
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
                opcode: broker_op::LIST,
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
        let count = cqe.result as usize;
        if count > max_records {
            return Err(errno::ERR_INVAL);
        }
        let expected_bytes = count
            .checked_mul(BROKER_RECORD_SIZE)
            .ok_or(errno::ERR_INVAL)?;

        if (cqe.flags & cqe_flags::SLAB) != 0 {
            if cqe.slab_slot() != self.slab.slab_slot()
                || cqe.slab_gen() != self.slab.slab_gen()
                || cqe.slot_idx() != DEFAULT_IO_SLOT_IDX
            {
                return Err(errno::ERR_INVAL);
            }
            let extra = cqe.slab_extra() as usize;
            if extra != 0 && extra != expected_bytes {
                return Err(errno::ERR_INVAL);
            }
        } else if (cqe.aux32 as usize) != expected_bytes {
            return Err(errno::ERR_INVAL);
        }

        if count == 0 {
            return Ok(0);
        }

        let raw = self
            .slab
            .slot_slice(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                expected_bytes as u32,
            )
            .ok_or(errno::ERR_INVAL)?;

        for (i, dst) in out[..count].iter_mut().enumerate() {
            let start = i * BROKER_RECORD_SIZE;
            *dst = BrokerRecord::from_bytes(&raw[start..start + BROKER_RECORD_SIZE])
                .ok_or(errno::ERR_INVAL)?;
        }
        Ok(count)
    }

    /// Removes the service named `name` from the broker registry.
    pub fn unregister(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > BROKER_NAME_MAX {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .slab
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, name_bytes)
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: broker_op::UNREGISTER,
                user_data: ud,
                slab_slot: self.slab.slab_slot(),
                slab_gen: self.slab.slab_gen(),
                slot_idx: DEFAULT_IO_SLOT_IDX,
                slab_offset: DEFAULT_IO_SLAB_OFFSET,
                len: name_bytes.len() as u32,
                ..Sqe::default()
            },
        )?;

        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Queries the broker's universal self-description (`SVC_OP_DESCRIBE`) into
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

    /// Instructs `brokerd.elf` to emit [`BROKER_SHUTDOWN_MARKER`] and park cleanly.
    pub fn shutdown_service(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: broker_op::SHUTDOWN,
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
    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer, TrustTier};
    use cairn_rt::InflightSlotSet;
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::format;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 6;
    const SLAB_GEN: u16 = 23;
    const SLAB_SLOT_SIZE: u32 = 1024;
    const SLAB_SLOT_COUNT: u32 = 4;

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
    fn broker_record_roundtrip_and_truncation() {
        let rec = BrokerRecord::new(
            "tty-svc",
            "cairn.tty.v1",
            3,
            12,
            TrustTier::System as u8,
            1,
        )
        .with_cap_hint(9);
        assert_eq!(rec.name_str(), "tty-svc");
        assert_eq!(rec.protocol_str(), "cairn.tty.v1");
        assert_eq!(rec.ipc_group, 3);
        assert_eq!(rec.domain_id, 12);
        assert_eq!(rec.cap_hint, 9);

        let wire = rec.to_bytes();
        assert_eq!(wire.len(), 96);
        let decoded = BrokerRecord::from_bytes(&wire).expect("from_bytes failed");
        assert_eq!(decoded, rec);

        // Overlong name & protocol truncate cleanly on UTF-8 boundary.
        let long_name = "abcdefghijklmnopqrstuvwxyz0123456789";
        let long_proto = "cairn.very.long.protocol.identifier.v999999999999";
        let trunc = BrokerRecord::new(long_name, long_proto, 1, 2, 2, 1);
        assert_eq!(trunc.name_str().len(), BROKER_NAME_MAX);
        assert_eq!(trunc.protocol_str().len(), BROKER_PROTO_MAX);

        // Short slice or corrupted lengths rejected.
        assert!(BrokerRecord::from_bytes(&wire[..95]).is_none());
        let mut corrupt = wire;
        corrupt[24] = (BROKER_NAME_MAX as u8) + 1;
        assert!(BrokerRecord::from_bytes(&corrupt).is_none());
    }

    #[test]
    fn broker_client_full_protocol_loopback() {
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

        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown_seen);

        let broker_thread = thread::spawn(move || {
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
            let mut records: Vec<BrokerRecord> = Vec::new();

            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut done = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let reply = match sqe.opcode {
                        broker_op::REGISTER => {
                            if sqe.slab_slot != SLAB_SLOT
                                || sqe.slab_gen != SLAB_GEN
                                || (sqe.len as usize) < BROKER_RECORD_SIZE
                                || server_slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_none()
                            {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            } else if !inflight.acquire(sqe.slot_idx) {
                                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                            } else {
                                let res = match server_slab
                                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .and_then(BrokerRecord::from_bytes)
                                {
                                    Some(rec) => {
                                        if let Some(existing) = records
                                            .iter_mut()
                                            .find(|r| r.name_str() == rec.name_str())
                                        {
                                            *existing = rec;
                                        } else {
                                            records.push(rec);
                                        }
                                        errno::OK
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                let _ = inflight.release(sqe.slot_idx);
                                Cqe::simple(sqe.user_data, res, 0)
                            }
                        }
                        broker_op::LOOKUP => {
                            let name_copy = server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .map(std::string::ToString::to_string);
                            match name_copy.and_then(|n| {
                                records.iter().copied().find(|r| r.name_str() == n)
                            }) {
                                Some(rec) => {
                                    let wire = rec.to_bytes();
                                    if server_slab.write_from(
                                        sqe.slot_idx,
                                        sqe.slab_offset,
                                        &wire,
                                    ) {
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
                            }
                        }
                        broker_op::LIST => {
                            let max_fit = (sqe.len as usize) / BROKER_RECORD_SIZE;
                            let count = records.len().min(max_fit);
                            let byte_len = count * BROKER_RECORD_SIZE;
                            if let Some(dst) = server_slab.slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                byte_len as u32,
                            ) {
                                for (i, rec) in records[..count].iter().enumerate() {
                                    let start = i * BROKER_RECORD_SIZE;
                                    dst[start..start + BROKER_RECORD_SIZE]
                                        .copy_from_slice(&rec.to_bytes());
                                }
                                Cqe {
                                    user_data: sqe.user_data,
                                    result: count as i64,
                                    flags: 0,
                                    aux32: byte_len as u32,
                                    aux64: 0,
                                }
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        broker_op::UNREGISTER => {
                            let name_copy = server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .map(std::string::ToString::to_string);
                            let res = match name_copy {
                                Some(n) => {
                                    if let Some(pos) =
                                        records.iter().position(|r| r.name_str() == n)
                                    {
                                        records.remove(pos);
                                        errno::OK
                                    } else {
                                        errno::ERR_INVAL
                                    }
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::simple(sqe.user_data, res, 0)
                        }
                        crate::SVC_OP_DESCRIBE => {
                            let desc = format!(
                                "service: brokerd\nprotocol: cairn.broker.v1\nops: REGISTER(1) LOOKUP(2) LIST(3) UNREGISTER(4) SHUTDOWN(5) DESCRIBE(65535)\nrecords: {}\n",
                                records.len()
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
                        broker_op::SHUTDOWN => {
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

        let mut client = BrokerClient::new(peer_prod, client_slab, CapId(99));

        // 1. REGISTER two services + update one in place.
        let tty_rec = BrokerRecord::new(
            "tty-svc",
            "cairn.tty.v1",
            1,
            4,
            TrustTier::System as u8,
            1,
        )
        .with_cap_hint(10);
        let blk_rec = BrokerRecord::new(
            "blk-svc",
            "cairn.blk.v1",
            2,
            5,
            TrustTier::System as u8,
            1,
        )
        .with_cap_hint(11);

        client.register(&mut sys, &tty_rec).expect("register tty");
        client.register(&mut sys, &blk_rec).expect("register blk");

        let tty_updated = BrokerRecord::new(
            "tty-svc",
            "cairn.tty.v1",
            1,
            4,
            TrustTier::System as u8,
            2,
        )
        .with_cap_hint(12);
        client
            .register(&mut sys, &tty_updated)
            .expect("update tty in place");

        // 2. LOOKUP existing & missing.
        let found = client.lookup(&mut sys, "tty-svc").expect("lookup tty");
        assert_eq!(found, tty_updated);
        assert_eq!(client.lookup(&mut sys, "no-such"), Err(errno::ERR_INVAL));

        // 3. LIST returns both records.
        let mut list_buf = [BrokerRecord::default(); 8];
        let count = client.list(&mut sys, &mut list_buf).expect("list failed");
        assert_eq!(count, 2);
        assert_eq!(list_buf[0], tty_updated);
        assert_eq!(list_buf[1], blk_rec);

        // 4. DESCRIBE.
        let mut desc_buf = [0u8; 512];
        let desc_len = client
            .describe(&mut sys, &mut desc_buf)
            .expect("describe failed");
        let desc_str = core::str::from_utf8(&desc_buf[..desc_len]).expect("describe utf8");
        assert!(desc_str.contains("service: brokerd\n"));
        assert!(desc_str.contains("protocol: cairn.broker.v1\n"));
        assert!(desc_str.contains("records: 2\n"));

        // 5. UNREGISTER & verify removal.
        client
            .unregister(&mut sys, "blk-svc")
            .expect("unregister blk");
        assert_eq!(
            client.unregister(&mut sys, "blk-svc"),
            Err(errno::ERR_INVAL)
        );
        assert_eq!(client.lookup(&mut sys, "blk-svc"), Err(errno::ERR_INVAL));

        let count_after = client
            .list(&mut sys, &mut list_buf)
            .expect("list after unregister");
        assert_eq!(count_after, 1);
        assert_eq!(list_buf[0], tty_updated);

        // 6. SHUTDOWN.
        client
            .shutdown_service(&mut sys)
            .expect("shutdown_service failed");

        broker_thread.join().expect("mock brokerd panicked");
        assert!(shutdown_seen.load(Ordering::SeqCst));

        // Drain any doorbell notifications staged on the System SQ.
        while let Some(sqe) = sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 99);
        }
        sys_cons.commit_sq();
    }
}
