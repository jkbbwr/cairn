//! Zero-copy SPSC out-of-process service registry / capability broker protocol
//! (`broker-svc.elf`, `cairn.broker.v1`).
//!
//! Connects a client or supervisor domain to an isolated service broker domain
//! over a direct SPSC `RingProducer`/`RingConsumer` pair, shared `BufferSlab`,
//! and Dekker `Doorbell`/`ActiveBitmap` wakeup channel.

use core::mem::size_of;

use cairn_abi::{CapId, RingProducer, Sqe, TrustTier, cqe_flags, errno};
use cairn_rt::{SlabView, SystemRing};

use crate::rpc::RpcClient;

/// Completion marker emitted via `OP_NOP` by `broker-svc.elf` after cleanly parking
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

/// Wire opcodes for the Cairn out-of-process service broker (`broker-svc.elf`, `cairn.broker.v1`).
pub mod broker_op {
    /// Register or update a service record: payload in slab slot 0 is a 96-byte
    /// [`BrokerRecord`](super::BrokerRecord).
    /// - `args[0]`: non-zero `owner_domain_id` (`u32`, `0` rejected with `ERR_INVAL`)
    /// - `args[1]`: `max_client_tier` (`TrustTier` as `u64`, `0=Kernel..3=Untrusted`)
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (updates existing name in place when
    /// `owner_domain_id` matches existing owner or `record.domain_id`, else `ERR_PERM`;
    /// or inserts new).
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
    /// - `args[0]`: non-zero `caller_domain_id` (`u32`, `0` rejected with `ERR_INVAL`)
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`, `ERR_PERM` on owner mismatch, or `ERR_INVAL` if
    /// not found / invalid arguments.
    pub const UNREGISTER: u16 = 4;

    /// Reply `OK`, emit [`BROKER_SHUTDOWN_MARKER`](super::BROKER_SHUTDOWN_MARKER), and park cleanly.
    pub const SHUTDOWN: u16 = 5;

    /// Request connection metadata and a capability escrow sequence token for a service:
    /// - UTF-8 service name in slab slot 0 (`len = name_len`)
    /// - `args[0]`: caller [`TrustTier`](cairn_abi::TrustTier) (`0=Kernel..3=Untrusted`)
    ///
    /// Broker enforces `caller_tier <= service.max_client_tier` (returning `ERR_PERM` on
    /// ACL denial or `ERR_INVAL` if not found) and replies with:
    /// - `Cqe.result`: `service_domain_id as i64`
    /// - `Cqe.aux32`: `endpoint_id`
    /// - `Cqe.aux64`: unique `endpoint_token`
    pub const GRANT_CONNECT: u16 = 6;

    /// Return the current count of registered services without touching the shared slab.
    ///
    /// Completion: `Cqe::simple(ud, count as i64, max_capacity as u32)`.
    pub const LIST_COUNT: u16 = 7;
}

/// Connection metadata and capability escrow token returned by [`broker_op::GRANT_CONNECT`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BrokerConnectGrant {
    /// Owning service domain identifier.
    pub service_domain_id: u32,
    /// Capability endpoint identifier for the service's channel.
    pub endpoint_id: u32,
    /// Unique broker-minted capability escrow / connection sequence token.
    pub endpoint_token: u64,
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
    pub endpoint_id: u32,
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
            endpoint_id: 0,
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
        endpoint_id: u32,
        domain_id: u32,
        tier: u8,
        state: u8,
    ) -> Self {
        let mut rec = Self {
            tier,
            state,
            endpoint_id,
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

/// Client handle for the out-of-process Cairn service broker (`broker-svc.elf`, `cairn.broker.v1`).
pub struct BrokerClient {
    rpc: RpcClient,
}

impl BrokerClient {
    /// Creates a new [`BrokerClient`] over an established peer SPSC ring,
    /// shared `BufferSlab`, and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Registers or updates `record` with an explicit non-zero `owner_domain_id` and
    /// `max_client_tier` connection ACL policy (`caller_tier <= max_client_tier`).
    ///
    /// Returns `Err(errno::ERR_INVAL)` if `owner_domain_id == 0`. If a service with the
    /// same name already exists and `owner_domain_id` does not match the existing owner,
    /// `broker-svc` rejects the hijack with `ERR_PERM`.
    pub fn register(
        &mut self,
        sys: &mut SystemRing,
        record: &BrokerRecord,
        owner_domain_id: u32,
        max_client_tier: TrustTier,
    ) -> Result<(), i64> {
        if owner_domain_id == 0 {
            return Err(errno::ERR_INVAL);
        }
        let wire = record.to_bytes();
        if !self
            .rpc
            .slab_mut()
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &wire)
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            broker_op::REGISTER,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            BROKER_RECORD_SIZE as u32,
            [owner_domain_id as u64, max_client_tier as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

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
            || (self.rpc.slab().slot_size() as usize) < BROKER_RECORD_SIZE
        {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, name_bytes)
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            broker_op::LOOKUP,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            name_bytes.len() as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        if (cqe.result as usize) < BROKER_RECORD_SIZE {
            return Err(errno::ERR_INVAL);
        }

        let mut buf = [0u8; BROKER_RECORD_SIZE];
        if !self
            .rpc
            .slab()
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
            .min((self.rpc.slab().slot_size() as usize) / BROKER_RECORD_SIZE);
        if max_records == 0 {
            return Err(errno::ERR_INVAL);
        }
        let req_len = (max_records * BROKER_RECORD_SIZE) as u32;
        if self
            .rpc
            .slab()
            .validate_range(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            broker_op::LIST,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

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
            self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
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
            .rpc
            .slab()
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

    /// Removes the service named `name` on behalf of explicit non-zero `caller_domain_id`.
    ///
    /// Returns `Err(errno::ERR_INVAL)` if `caller_domain_id == 0` or `name` is invalid/missing,
    /// and `Err(errno::ERR_PERM)` if `caller_domain_id` does not match the service's registered
    /// owner domain.
    pub fn unregister(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        caller_domain_id: u32,
    ) -> Result<(), i64> {
        let name_bytes = name.as_bytes();
        if caller_domain_id == 0 || name_bytes.is_empty() || name_bytes.len() > BROKER_NAME_MAX {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, name_bytes)
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            broker_op::UNREGISTER,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            name_bytes.len() as u32,
            [caller_domain_id as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Requests connection metadata and an escrow sequence token for `name` on behalf of a
    /// client at `caller_tier` ([`broker_op::GRANT_CONNECT`]).
    ///
    /// Returns `Err(errno::ERR_PERM)` if `caller_tier` is less privileged than the service's
    /// configured `max_client_tier` ACL, or `Err(errno::ERR_INVAL)` if `name` is unknown.
    pub fn grant_connect(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        caller_tier: TrustTier,
    ) -> Result<BrokerConnectGrant, i64> {
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > BROKER_NAME_MAX {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, name_bytes)
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            broker_op::GRANT_CONNECT,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            name_bytes.len() as u32,
            [caller_tier as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(BrokerConnectGrant {
                service_domain_id: cqe.result as u32,
                endpoint_id: cqe.aux32,
                endpoint_token: cqe.aux64,
            })
        }
    }

    /// Queries the number of currently registered services ([`broker_op::LIST_COUNT`]).
    pub fn list_count(&mut self, sys: &mut SystemRing) -> Result<usize, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: broker_op::LIST_COUNT,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Queries the broker's universal self-description (`SVC_OP_DESCRIBE`) into
    /// `out` via shared `BufferSlab` slot 0, returning the number of UTF-8 bytes written.
    pub fn describe(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, DEFAULT_IO_SLOT_IDX, out)
    }

    /// Instructs `broker-svc.elf` to emit [`BROKER_SHUTDOWN_MARKER`] and park cleanly.
    pub fn shutdown_service(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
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
    use cairn_abi::{ConsumerControl, Cqe, ProducerControl, RingConsumer};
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
        assert_eq!(rec.endpoint_id, 3);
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
                            let owner_dom = u32::try_from(sqe.args[0]).unwrap_or(0);
                            let max_tier = sqe.args[1];
                            if sqe.slab_slot != SLAB_SLOT
                                || sqe.slab_gen != SLAB_GEN
                                || owner_dom == 0
                                || max_tier > (TrustTier::Untrusted as u64)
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
                            let caller_dom = u32::try_from(sqe.args[0]).unwrap_or(0);
                            let name_copy = server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .map(std::string::ToString::to_string);
                            let res = if caller_dom == 0 {
                                errno::ERR_INVAL
                            } else {
                                match name_copy {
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
                                }
                            };
                            Cqe::simple(sqe.user_data, res, 0)
                        }
                        crate::SVC_OP_DESCRIBE => {
                            let desc = format!(
                                "service: broker-svc\nprotocol: cairn.broker.v1\nops: REGISTER(1) LOOKUP(2) LIST(3) UNREGISTER(4) SHUTDOWN(5) DESCRIBE(65535)\nrecords: {}\n",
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

        assert_eq!(
            client.register(&mut sys, &tty_rec, 0, TrustTier::User),
            Err(errno::ERR_INVAL)
        );
        client
            .register(&mut sys, &tty_rec, 1, TrustTier::User)
            .expect("register tty");
        client
            .register(&mut sys, &blk_rec, 1, TrustTier::System)
            .expect("register blk");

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
            .register(&mut sys, &tty_updated, 1, TrustTier::User)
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
        assert!(desc_str.contains("service: broker-svc\n"));
        assert!(desc_str.contains("protocol: cairn.broker.v1\n"));
        assert!(desc_str.contains("records: 2\n"));

        // 5. UNREGISTER & verify removal.
        assert_eq!(
            client.unregister(&mut sys, "blk-svc", 0),
            Err(errno::ERR_INVAL)
        );
        client
            .unregister(&mut sys, "blk-svc", 1)
            .expect("unregister blk");
        assert_eq!(
            client.unregister(&mut sys, "blk-svc", 1),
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

        broker_thread.join().expect("mock broker-svc panicked");
        assert!(shutdown_seen.load(Ordering::SeqCst));

        // Drain any doorbell notifications staged on the System SQ.
        while let Some(sqe) = sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 99);
        }
        sys_cons.commit_sq();
    }

    #[test]
    fn broker_acl_hijack_rejection_and_grant_connect_roundtrip() {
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

        struct MockEntry {
            record: BrokerRecord,
            owner_domain_id: u32,
            max_client_tier: u8,
        }

        let broker_thread = thread::spawn(move || {
            let server_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let mut entries: Vec<MockEntry> = Vec::new();
            let mut token_seq: u64 = 0;

            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut done = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let reply = match sqe.opcode {
                        broker_op::REGISTER => {
                            let owner_dom = u32::try_from(sqe.args[0]).unwrap_or(0);
                            let max_tier_raw = sqe.args[1];
                            let res = if owner_dom == 0
                                || max_tier_raw > (TrustTier::Untrusted as u64)
                            {
                                errno::ERR_INVAL
                            } else {
                                match server_slab
                                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .and_then(BrokerRecord::from_bytes)
                                {
                                    Some(rec) if rec.name_len > 0 => {
                                        let max_tier = max_tier_raw as u8;
                                        if let Some(existing) = entries
                                            .iter_mut()
                                            .find(|e| e.record.name_str() == rec.name_str())
                                        {
                                            if owner_dom != existing.owner_domain_id
                                                && owner_dom != existing.record.domain_id
                                            {
                                                errno::ERR_PERM
                                            } else {
                                                existing.record = rec;
                                                existing.owner_domain_id = owner_dom;
                                                existing.max_client_tier = max_tier;
                                                errno::OK
                                            }
                                        } else {
                                            entries.push(MockEntry {
                                                owner_domain_id: owner_dom,
                                                record: rec,
                                                max_client_tier: max_tier,
                                            });
                                            errno::OK
                                        }
                                    }
                                    _ => errno::ERR_INVAL,
                                }
                            };
                            Cqe::simple(sqe.user_data, res, 0)
                        }
                        broker_op::UNREGISTER => {
                            let caller_dom = u32::try_from(sqe.args[0]).unwrap_or(0);
                            let name_copy = server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .map(std::string::ToString::to_string);
                            let res = if caller_dom == 0 {
                                errno::ERR_INVAL
                            } else {
                                match name_copy {
                                    Some(n) => {
                                        if let Some(pos) =
                                            entries.iter().position(|e| e.record.name_str() == n)
                                        {
                                            if caller_dom != entries[pos].owner_domain_id
                                                && caller_dom != entries[pos].record.domain_id
                                            {
                                                errno::ERR_PERM
                                            } else {
                                                entries.remove(pos);
                                                errno::OK
                                            }
                                        } else {
                                            errno::ERR_INVAL
                                        }
                                    }
                                    None => errno::ERR_INVAL,
                                }
                            };
                            Cqe::simple(sqe.user_data, res, 0)
                        }
                        broker_op::GRANT_CONNECT => {
                            let name_copy = server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .map(std::string::ToString::to_string);
                            let caller_tier = sqe.args[0];
                            match name_copy.and_then(|n| {
                                entries.iter().find(|e| e.record.name_str() == n)
                            }) {
                                Some(entry) => {
                                    if caller_tier > (TrustTier::Untrusted as u64) {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    } else if (caller_tier as u8) > entry.max_client_tier {
                                        Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                                    } else {
                                        token_seq = token_seq.wrapping_add(1).max(1);
                                        let token =
                                            ((entry.record.endpoint_id as u64 & 0xFFFF) << 48)
                                                | ((entry.record.domain_id as u64 & 0xFFFF) << 32)
                                                | (token_seq & 0xFFFF_FFFF);
                                        Cqe {
                                            user_data: sqe.user_data,
                                            result: entry.record.domain_id as i64,
                                            flags: 0,
                                            aux32: entry.record.endpoint_id,
                                            aux64: token,
                                        }
                                    }
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        broker_op::LIST_COUNT => {
                            Cqe::simple(sqe.user_data, entries.len() as i64, 128)
                        }
                        broker_op::SHUTDOWN => {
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
        assert_eq!(client.list_count(&mut sys), Ok(0));

        // Register a System-only service owned by domain 10, and a User-accessible service owned by domain 11.
        let blk_rec = BrokerRecord::new("blk0", "cairn.blk.v1", 2, 10, TrustTier::System as u8, 1);
        let fb_rec = BrokerRecord::new("fb0", "cairn.fb.v1", 7, 11, TrustTier::System as u8, 1);
        assert_eq!(
            client.register(&mut sys, &blk_rec, 0, TrustTier::System),
            Err(errno::ERR_INVAL)
        );
        client
            .register(&mut sys, &blk_rec, 10, TrustTier::System)
            .expect("register blk0");
        client
            .register(&mut sys, &fb_rec, 11, TrustTier::User)
            .expect("register fb0");
        assert_eq!(client.list_count(&mut sys), Ok(2));

        // Unauthorized hijack attempt on blk0 by domain 99 must be rejected with ERR_PERM.
        let spoof = BrokerRecord::new("blk0", "cairn.evil.v1", 99, 99, TrustTier::User as u8, 1);
        assert_eq!(
            client.register(&mut sys, &spoof, 99, TrustTier::Untrusted),
            Err(errno::ERR_PERM)
        );
        // Legitimate owner (domain 10) can update blk0 cleanly.
        let blk_v2 = BrokerRecord::new("blk0", "cairn.blk.v1", 2, 10, TrustTier::System as u8, 2);
        client
            .register(&mut sys, &blk_v2, 10, TrustTier::System)
            .expect("owner update blk0");

        // Zero domain ID and unauthorized unregister by domain 99 must be rejected.
        assert_eq!(client.unregister(&mut sys, "blk0", 0), Err(errno::ERR_INVAL));
        assert_eq!(client.unregister(&mut sys, "blk0", 99), Err(errno::ERR_PERM));

        // GRANT_CONNECT ACL checks:
        // blk0 (System-only): System & Kernel allowed, User & Untrusted denied.
        let g_sys = client
            .grant_connect(&mut sys, "blk0", TrustTier::System)
            .expect("System grant_connect blk0");
        assert_eq!(g_sys.service_domain_id, 10);
        assert_eq!(g_sys.endpoint_id, 2);
        assert_ne!(g_sys.endpoint_token, 0);
        assert_eq!(
            client.grant_connect(&mut sys, "blk0", TrustTier::User),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.grant_connect(&mut sys, "blk0", TrustTier::Untrusted),
            Err(errno::ERR_PERM)
        );

        // fb0 (User-accessible): User allowed, Untrusted denied, tokens are unique.
        let g_fb1 = client
            .grant_connect(&mut sys, "fb0", TrustTier::User)
            .expect("User grant_connect fb0 #1");
        let g_fb2 = client
            .grant_connect(&mut sys, "fb0", TrustTier::User)
            .expect("User grant_connect fb0 #2");
        assert_eq!(g_fb1.service_domain_id, 11);
        assert_eq!(g_fb1.endpoint_id, 7);
        assert_ne!(g_fb1.endpoint_token, 0);
        assert_ne!(g_fb1.endpoint_token, g_fb2.endpoint_token);
        assert_eq!(
            client.grant_connect(&mut sys, "fb0", TrustTier::Untrusted),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.grant_connect(&mut sys, "missing", TrustTier::Kernel),
            Err(errno::ERR_INVAL)
        );

        // Legitimate owner can unregister blk0.
        client
            .unregister(&mut sys, "blk0", 10)
            .expect("owner unregister blk0");
        assert_eq!(client.list_count(&mut sys), Ok(1));

        client.shutdown_service(&mut sys).expect("shutdown");
        broker_thread.join().expect("mock broker-svc panicked");
        while sys_cons.pop_sqe().is_some() {}
        sys_cons.commit_sq();
    }
}
