//! Out-of-process `cairn-store` SPSC service protocol (`cairn.store.v1`) with zero-copy
//! immutable read-only memory capability handles for sealed objects.
//!
//! Connects a client or supervisor domain to an isolated `store-svc` domain over a direct
//! SPSC `RingProducer`/`RingConsumer` pair, shared `BufferSlab`, Dekker `Doorbell`/`ActiveBitmap`
//! wakeup channel, and IPC-group `CapEndpoint` escrow channel (for `MAP_SEALED`).

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::mem::size_of;

use cairn_abi::{
    CapId, PAGE_SIZE, RingProducer, Sqe, cap_rights, errno, opcode, sqe_flags,
};
use cairn_rt::{SlabView, SystemRing, UserBootstrap};

use crate::rpc::RpcClient;
use crate::wire::{WireReader, WireWriter};

/// Wire protocol identifier advertised by `store-svc` in `broker-svc` and `SVC_OP_DESCRIBE`.
pub const STORE_SVC_PROTOCOL: &str = "cairn.store.v1";

/// Completion marker emitted via `OP_NOP` by `store-svc` after cleanly parking
/// on [`store_svc_op::SHUTDOWN`].
pub const STORE_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_000B;

/// Default shared `BufferSlab` slot used for outbound client RPC requests.
pub const STORE_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot used for inbound server RPC responses.
pub const STORE_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Strictly attenuated rights granted by [`store_svc_op::MAP_SEALED`]:
/// read-only and mappable (`READ | MAP`), with no `WRITE`, `EXEC`, `GRANT`, or `REVOKE`.
pub const SEALED_MAP_RIGHTS: u32 = cap_rights::READ | cap_rights::MAP;

/// Maximum object payload size supported by chunked `PUT_BEGIN`/`PUT_CHUNK`/`PUT_COMMIT` (128 MiB).
pub const STORE_MAX_STAGED_PUT_BYTES: usize = 128 * 1024 * 1024;

/// Error code returned when an unqualified bare `name` matches more than one object across
/// distinct `(owner, space, kind)` scopes (matches `cairn_store::ERR_AMBIGUOUS`).
pub const ERR_AMBIGUOUS: i64 = -15;

/// Optional `sqe.args[1]` flag on [`store_svc_op::PUT_BEGIN`] requesting strict scoped
/// policy enforcement on [`store_svc_op::PUT_COMMIT`].
pub const PUT_BEGIN_FLAG_SCOPED_STRICT: u64 = 1;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0x570E_0000_0000_0000;

/// Wire opcodes for the Cairn out-of-process `cairn-store` service (`cairn.store.v1`).
pub mod store_svc_op {
    /// Query volume metadata and telemetry into a [`StoreSvcInfo`](super::StoreSvcInfo)
    /// record written to `sqe.slot_idx`.
    pub const INFO: u16 = 1;

    /// Read full CRC32C-verified payload of a named object:
    /// - Request (`slot_idx = 0`): `encode_name_req(name)`, `args[0] = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): raw object bytes (`result = copied_len`, `extra = total_len`).
    pub const GET: u16 = 2;

    /// Create or atomically overwrite a named object with optional tags:
    /// - Request (`slot_idx = 0`): `encode_put_req(name, tags, data)`.
    /// - Response: `Cqe::simple(ud, obj_id as i64, 0)`.
    pub const PUT: u16 = 3;

    /// Query objects matching `(key, val)` tag filters:
    /// - Request (`slot_idx = 0`): `encode_query_req(filters)`, `args[0] = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): `[count: u16][obj_record...]` (`result = byte_len`).
    pub const QUERY: u16 = 4;

    /// Seal a named object immutable:
    /// - Request (`slot_idx = 0`): `encode_name_req(name)`.
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const SEAL: u16 = 5;

    /// Delete an unsealed named object (returns `ERR_PERM` if sealed):
    /// - Request (`slot_idx = 0`): `encode_name_req(name)`.
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const DELETE: u16 = 6;

    /// Create a named O(1) CoW snapshot:
    /// - Request (`slot_idx = 0`): `encode_name_req(label)`.
    /// - Response: `Cqe::simple(ud, txg as i64, 0)`.
    pub const SNAP_CREATE: u16 = 7;

    /// List all CoW snapshots:
    /// - Request (`slot_idx = 1`): `len = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): `[count: u16][snap_record...]` (`result = byte_len`).
    pub const SNAP_LIST: u16 = 8;

    /// Roll back atomically to a named CoW snapshot:
    /// - Request (`slot_idx = 0`): `encode_name_req(label)`.
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const ROLLBACK: u16 = 9;

    /// Request a zero-copy immutable read-only `MemoryObject` capability for a **sealed**
    /// object via `OP_CAP_SEND` escrow:
    /// - Request (`slot_idx = 0`): `encode_name_req(name)`, `args[0] = escrow_seq_token`.
    /// - Server allocates/caches a page-aligned `MemoryObject`, populates it once from
    ///   storage, attenuates to `cap_rights::READ | cap_rights::MAP`, and transfers it via
    ///   `OP_CAP_SEND(endpoint, mem_cap, READ | MAP, seq_token)`.
    /// - Response: `Cqe { result: byte_len as i64, aux32: grant_id, aux64: page_count }`.
    ///   Returns `ERR_PERM` if the target object is not sealed.
    pub const MAP_SEALED: u16 = 10;

    /// Shut down `store-svc`, release cached memory caps and block device cleanly,
    /// emit [`STORE_SVC_SHUTDOWN_MARKER`](super::STORE_SVC_SHUTDOWN_MARKER), and park.
    pub const SHUTDOWN: u16 = 11;

    /// Append bytes transactionally to an unsealed named object:
    /// - Request (`slot_idx = 0`): `encode_append_req(name, data)`.
    /// - Response: `Cqe::simple(ud, errno::OK, 0)` (returns `ERR_PERM` if sealed).
    pub const APPEND: u16 = 12;

    /// Add and/or remove `(key, val)` tags on an unsealed named object:
    /// - Request (`slot_idx = 0`): `encode_tag_edit_req(name, add, remove)`,
    ///   `args[0] = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): `kv_list` of the object's updated tags
    ///   (`result = byte_len`, returns `ERR_PERM` if sealed).
    pub const TAG_EDIT: u16 = 13;

    /// Read a CRC32C-verified slice of a named object at arbitrary byte offset:
    /// - Request (`slot_idx = 0`): `encode_name_req(name)`,
    ///   `args[0] = byte_offset`, `args[1] = max_resp_bytes` (`0` = full slab slot).
    /// - Response (`slot_idx = 1`): raw slice bytes (`result = written_bytes`,
    ///   `slab_extra() = total_object_size_u32`).
    pub const GET_CHUNK: u16 = 14;

    /// Begin a multi-chunk staged object write (for payloads > single slab slot, up to 4 MiB):
    /// - Request (`slot_idx = 0`): `encode_put_begin_req(name, tags)`,
    ///   `args[0] = expected_total_bytes`.
    /// - Response: `Cqe::simple(ud, stage_id as i64, 0)`.
    pub const PUT_BEGIN: u16 = 15;

    /// Append a raw byte chunk to an active staged `PUT_BEGIN` upload:
    /// - Request (`slot_idx = 0`): raw payload bytes (`len <= slab.slot_size()`),
    ///   `args[0] = stage_id`, `args[1] = byte_offset` (must equal current staged length).
    /// - Response: `Cqe::simple(ud, new_staged_len as i64, 0)`.
    pub const PUT_CHUNK: u16 = 16;

    /// Atomically commit a staged multi-chunk upload into `CairnStore`:
    /// - Request (no slab payload): `args[0] = stage_id`.
    /// - Response: `Cqe::simple(ud, obj_id as i64, 0)`.
    pub const PUT_COMMIT: u16 = 17;

    /// Unseal a previously sealed object (Admin / `TrustTier::System` operation), revoking
    /// any cached zero-copy `MAP_SEALED` read-only `MemoryObject` mappings first:
    /// - Request (`slot_idx = 0`): `encode_name_req(name)`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const UNSEAL: u16 = 18;

    /// Scoped, policy-enforced upsert keyed by `(owner, space, kind, name)` with mandatory
    /// unspoofable automatic KV stamping:
    /// - Request (`slot_idx = 0`): `encode_scoped_put_req(owner, space, kind, name, tags, data)`.
    /// - Response: `Cqe::simple(ud, obj_id as i64, 0)`.
    pub const PUT_SCOPED: u16 = 19;

    /// Read full CRC32C-verified payload of an object uniquely addressed by `(owner, space, kind, name)`:
    /// - Request (`slot_idx = 0`): `encode_scoped_key_req(owner, space, kind, name)`,
    ///   `args[0] = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): raw object bytes (`result = copied_len`, `slab_extra = total_len`).
    pub const GET_SCOPED: u16 = 20;

    /// Read CRC32C-verified payload (or slice at `byte_offset`) directly by `ObjId`:
    /// - Request (no slab payload): `args[0] = obj_id`, `args[1] = byte_offset`,
    ///   `args[2] = max_resp_bytes` (`0` = full slab slot).
    /// - Response (`slot_idx = 1`): raw object bytes (`result = copied_len`, `slab_extra = total_len`).
    pub const GET_BY_ID: u16 = 21;

    /// Read object metadata record (`encode_obj_record`) directly by `ObjId`:
    /// - Request (no slab payload): `args[0] = obj_id`, `args[1] = max_resp_bytes` (`0` = full slab slot).
    /// - Response (`slot_idx = 1`): single `encode_obj_record(...)` (`result = byte_len`).
    pub const META_BY_ID: u16 = 22;

    /// Delete an unsealed object directly by `ObjId`:
    /// - Request (no slab payload): `args[0] = obj_id`.
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const DELETE_BY_ID: u16 = 23;

    /// List all `(ObjId, owner, space, kind, name)` candidates matching a bare `name`:
    /// - Request (`slot_idx = 0`): `encode_name_req(name)`, `args[0] = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): `[count: u16][candidate_record...]`
    ///   (`result = byte_len`, `slab_extra = total_matches as u32`).
    pub const FIND_AMBIGUOUS: u16 = 24;
}

/// Convenience alias for [`store_svc_op`].
pub use store_svc_op as store_op;

/// Fixed 48-byte volume metadata and telemetry summary returned by [`store_svc_op::INFO`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreSvcInfo {
    pub txg: u64,
    pub total_blocks: u64,
    pub used_blocks: u64,
    pub object_count: u32,
    pub snapshot_count: u32,
    pub cached_sealed_maps: u32,
    pub iommu_kind: u32,
    pub checksum_reads: u64,
}

/// Wire byte size of [`StoreSvcInfo`] (48 bytes).
pub const STORE_INFO_SIZE: usize = size_of::<StoreSvcInfo>();

const _: () = assert!(STORE_INFO_SIZE == 48);

impl StoreSvcInfo {
    /// Serializes this struct into its 48-byte little-endian wire representation.
    pub fn to_bytes(&self) -> [u8; STORE_INFO_SIZE] {
        let mut out = [0u8; STORE_INFO_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_u64(self.txg);
        let _ = w.write_u64(self.total_blocks);
        let _ = w.write_u64(self.used_blocks);
        let _ = w.write_u32(self.object_count);
        let _ = w.write_u32(self.snapshot_count);
        let _ = w.write_u32(self.cached_sealed_maps);
        let _ = w.write_u32(self.iommu_kind);
        let _ = w.write_u64(self.checksum_reads);
        out
    }

    /// Deserializes a [`StoreSvcInfo`] from at least 48 wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < STORE_INFO_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Some(Self {
            txg: r.read_u64()?,
            total_blocks: r.read_u64()?,
            used_blocks: r.read_u64()?,
            object_count: r.read_u32()?,
            snapshot_count: r.read_u32()?,
            cached_sealed_maps: r.read_u32()?,
            iommu_kind: r.read_u32()?,
            checksum_reads: r.read_u64()?,
        })
    }
}

/// Decoded header of an object summary record in a [`store_svc_op::QUERY`] response.
///
/// Followed immediately in the [`WireReader`] by `tag_count` `(key: str16, val: str16)` pairs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreSvcObjHeader<'a> {
    pub id: u64,
    pub name: &'a str,
    pub size: u64,
    pub generation: u64,
    pub sealed: bool,
    pub tag_count: u16,
}

/// Decoded snapshot entry in a [`store_svc_op::SNAP_LIST`] response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreSvcSnapRecord<'a> {
    pub name: &'a str,
    pub txg: u64,
    pub object_count: u32,
}

/// Decoded scope candidate entry in a [`store_svc_op::FIND_AMBIGUOUS`] response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreSvcCandidate<'a> {
    pub id: u64,
    pub owner: &'a str,
    pub space: &'a str,
    pub kind: &'a str,
    pub name: &'a str,
}

/// Escrow grant descriptor returned by [`StoreServiceClient::map_sealed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedMapGrant {
    /// Kernel escrow `GrantId` to pass to `OP_CAP_RECV`.
    pub grant_id: u32,
    /// Exact immutable byte length of the sealed object.
    pub byte_len: usize,
    /// Number of 4 KiB pages backing the read-only `MemoryObject`.
    pub page_count: usize,
}

/// Live zero-copy read-only mapping of a sealed `cairn-store` object in the caller's `VSpace`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappedSealedObject {
    /// Local CSpace slot holding the attenuated `READ | MAP` `MemoryObject` capability.
    pub cap_id: CapId,
    /// Kernel auto-allocated virtual address (`OP_MEM_MAP` with `dst_va == 0`).
    pub va: u64,
    /// Exact immutable byte length of the sealed object.
    pub byte_len: usize,
    /// Total page-aligned mapped bytes (`page_count * PAGE_SIZE`).
    pub mapped_bytes: u64,
}

impl MappedSealedObject {
    /// Returns a read-only byte slice pointing directly at the zero-copy mapped object bytes.
    ///
    /// # Safety
    /// The mapping must still be live (i.e. [`Self::unmap_and_close`] has not been called)
    /// and `self.va` must be mapped readable for at least `self.byte_len` bytes in the current
    /// domain's `VSpace`.
    #[inline]
    pub unsafe fn as_bytes(&self) -> &[u8] {
        if self.byte_len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.va as *const u8, self.byte_len) }
        }
    }

    /// Unmaps the zero-copy VMA via `OP_MEM_UNMAP` and closes the local capability slot via
    /// `OP_CAP_CLOSE`.
    pub fn unmap_and_close(
        self,
        sys: &mut SystemRing,
        sys_ud: &mut u64,
    ) -> Result<(), i64> {
        let ud_unmap = bump_ud(sys_ud);
        let unmap_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_UNMAP,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: ud_unmap,
            args: [self.va, self.mapped_bytes, 0, 0],
            ..Sqe::default()
        })?;
        let ud_close = bump_ud(sys_ud);
        let close_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: self.cap_id.raw(),
            flags: sqe_flags::FORCE_CASCADE,
            user_data: ud_close,
            ..Sqe::default()
        })?;
        if unmap_cqe.result < 0 {
            return Err(unmap_cqe.result);
        }
        if close_cqe.result < 0 {
            return Err(close_cqe.result);
        }
        Ok(())
    }
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

// ---------------------------------------------------------------------------
// Zero-Allocation Wire Encode / Decode Helpers
// ---------------------------------------------------------------------------

/// Encodes a single-name request (`GET`, `SEAL`, `DELETE`, `SNAP_CREATE`, `ROLLBACK`, `MAP_SEALED`).
pub fn encode_name_req(dst: &mut [u8], name: &str) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(name) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a single-name request produced by [`encode_name_req`].
pub fn decode_name_req(src: &[u8]) -> Option<&str> {
    let mut r = WireReader::new(src);
    let name = r.read_str16()?;
    if name.is_empty() {
        return None;
    }
    Some(name)
}

/// Encodes a [`store_svc_op::PUT`] request: `(name: str16, tags: kv_list, data: bytes16)`.
pub fn encode_put_req(
    dst: &mut [u8],
    name: &str,
    tags: &[(&str, &str)],
    data: &[u8],
) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(name) || !w.write_kv_list(tags) || !w.write_bytes16(data) {
        return None;
    }
    Some(w.finish())
}

/// Decodes the header of a [`store_svc_op::PUT`] request, returning `(name, tag_count, reader)`
/// positioned at the first `(key, val)` tag pair, followed by `data: bytes16`.
pub fn decode_put_req_header(src: &[u8]) -> Option<(&str, u16, WireReader<'_>)> {
    let mut r = WireReader::new(src);
    let name = r.read_str16()?;
    if name.is_empty() {
        return None;
    }
    let tag_count = r.read_u16()?;
    Some((name, tag_count, r))
}

/// Encodes a [`store_svc_op::PUT_BEGIN`] header request: `(name: str16, tags: kv_list)`.
pub fn encode_put_begin_req(
    dst: &mut [u8],
    name: &str,
    tags: &[(&str, &str)],
) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(name) || !w.write_kv_list(tags) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`store_svc_op::PUT_BEGIN`] header request, returning `(name, tag_count, reader)`
/// positioned at the first `(key, val)` tag pair.
pub fn decode_put_begin_req_header(src: &[u8]) -> Option<(&str, u16, WireReader<'_>)> {
    decode_put_req_header(src)
}

/// Encodes a [`store_svc_op::APPEND`] request: `(name: str16, data: bytes16)`.
pub fn encode_append_req(dst: &mut [u8], name: &str, data: &[u8]) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(name) || !w.write_bytes16(data) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`store_svc_op::APPEND`] request into `(name, data)`.
pub fn decode_append_req(src: &[u8]) -> Option<(&str, &[u8])> {
    let mut r = WireReader::new(src);
    let name = r.read_str16()?;
    if name.is_empty() {
        return None;
    }
    let data = r.read_bytes16()?;
    Some((name, data))
}

/// Encodes a [`store_svc_op::TAG_EDIT`] request: `(name: str16, add: kv_list, remove: kv_list)`.
pub fn encode_tag_edit_req(
    dst: &mut [u8],
    name: &str,
    add: &[(&str, &str)],
    remove: &[(&str, &str)],
) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(name) || !w.write_kv_list(add) || !w.write_kv_list(remove) {
        return None;
    }
    Some(w.finish())
}

/// Decodes the header of a [`store_svc_op::TAG_EDIT`] request, returning
/// `(name, add_count, reader)` positioned at the first `add` `(key, val)` pair,
/// followed by `remove: kv_list`.
pub fn decode_tag_edit_req_header(src: &[u8]) -> Option<(&str, u16, WireReader<'_>)> {
    let mut r = WireReader::new(src);
    let name = r.read_str16()?;
    if name.is_empty() {
        return None;
    }
    let add_count = r.read_u16()?;
    Some((name, add_count, r))
}

/// Encodes a [`store_svc_op::QUERY`] filter list (`kv_list`).
pub fn encode_query_req(dst: &mut [u8], filters: &[(&str, &str)]) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_kv_list(filters) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a single `(key, val)` pair from `reader`.
#[inline]
pub fn decode_kv_pair<'a>(r: &mut WireReader<'a>) -> Option<(&'a str, &'a str)> {
    let k = r.read_str16()?;
    let v = r.read_str16()?;
    Some((k, v))
}

/// Encodes one object summary record into `w`, rewinding cleanly if buffer space runs out.
pub fn encode_obj_record(
    w: &mut WireWriter<'_>,
    id: u64,
    name: &str,
    size: u64,
    generation: u64,
    sealed: bool,
    tags: &[(&str, &str)],
) -> bool {
    let mark = w.checkpoint();
    if !w.write_u64(id)
        || !w.write_str16(name)
        || !w.write_u64(size)
        || !w.write_u64(generation)
        || !w.write_bool(sealed)
        || !w.write_kv_list(tags)
    {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes the header of one object summary record from `r`.
///
/// The caller must read `header.tag_count` pairs via [`decode_kv_pair`] before decoding
/// the next record.
pub fn decode_obj_record_header<'a>(r: &mut WireReader<'a>) -> Option<StoreSvcObjHeader<'a>> {
    let id = r.read_u64()?;
    let name = r.read_str16()?;
    let size = r.read_u64()?;
    let generation = r.read_u64()?;
    let sealed = r.read_bool()?;
    let tag_count = r.read_u16()?;
    Some(StoreSvcObjHeader {
        id,
        name,
        size,
        generation,
        sealed,
        tag_count,
    })
}

/// Encodes one snapshot summary record into `w`, rewinding cleanly on overflow.
pub fn encode_snap_record(
    w: &mut WireWriter<'_>,
    name: &str,
    txg: u64,
    object_count: u32,
) -> bool {
    let mark = w.checkpoint();
    if !w.write_str16(name) || !w.write_u64(txg) || !w.write_u32(object_count) {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes one snapshot summary record from `r`.
pub fn decode_snap_record<'a>(r: &mut WireReader<'a>) -> Option<StoreSvcSnapRecord<'a>> {
    let name = r.read_str16()?;
    let txg = r.read_u64()?;
    let object_count = r.read_u32()?;
    Some(StoreSvcSnapRecord {
        name,
        txg,
        object_count,
    })
}

/// Encodes a scoped object key `(owner, space, kind, name)` for [`store_svc_op::GET_SCOPED`].
///
/// `owner`, `space`, and `kind` may be `""` (empty) to default to the authenticated caller's
/// owner, unscoped space, or wildcard kind respectively; `name` must be non-empty.
pub fn encode_scoped_key_req(
    dst: &mut [u8],
    owner: &str,
    space: &str,
    kind: &str,
    name: &str,
) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(owner)
        || !w.write_str16(space)
        || !w.write_str16(kind)
        || !w.write_str16(name)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes a scoped object key `(owner, space, kind, name)` encoded by [`encode_scoped_key_req`].
pub fn decode_scoped_key_req(src: &[u8]) -> Option<(&str, &str, &str, &str)> {
    let mut r = WireReader::new(src);
    let owner = r.read_str16()?;
    let space = r.read_str16()?;
    let kind = r.read_str16()?;
    let name = r.read_str16()?;
    if name.is_empty() {
        return None;
    }
    Some((owner, space, kind, name))
}

/// Encodes a [`store_svc_op::PUT_SCOPED`] request:
/// `(owner, space, kind, name, tags: kv_list, data: bytes16)`.
pub fn encode_scoped_put_req(
    dst: &mut [u8],
    owner: &str,
    space: &str,
    kind: &str,
    name: &str,
    tags: &[(&str, &str)],
    data: &[u8],
) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(owner)
        || !w.write_str16(space)
        || !w.write_str16(kind)
        || !w.write_str16(name)
        || !w.write_kv_list(tags)
        || !w.write_bytes16(data)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes the header of a [`store_svc_op::PUT_SCOPED`] request, returning
/// `(owner, space, kind, name, tag_count, reader)` positioned at the first `(key, val)` tag
/// pair, followed by `data: bytes16`.
pub fn decode_scoped_put_req_header(
    src: &[u8],
) -> Option<(&str, &str, &str, &str, u16, WireReader<'_>)> {
    let mut r = WireReader::new(src);
    let owner = r.read_str16()?;
    let space = r.read_str16()?;
    let kind = r.read_str16()?;
    let name = r.read_str16()?;
    if name.is_empty() {
        return None;
    }
    let tag_count = r.read_u16()?;
    Some((owner, space, kind, name, tag_count, r))
}

/// Encodes one ambiguity candidate record `(id, owner, space, kind, name)` into `w`,
/// rewinding cleanly if buffer space runs out.
pub fn encode_candidate_record(
    w: &mut WireWriter<'_>,
    id: u64,
    owner: &str,
    space: &str,
    kind: &str,
    name: &str,
) -> bool {
    let mark = w.checkpoint();
    if !w.write_u64(id)
        || !w.write_str16(owner)
        || !w.write_str16(space)
        || !w.write_str16(kind)
        || !w.write_str16(name)
    {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes one ambiguity candidate record from `r`.
pub fn decode_candidate_record<'a>(r: &mut WireReader<'a>) -> Option<StoreSvcCandidate<'a>> {
    let id = r.read_u64()?;
    let owner = r.read_str16()?;
    let space = r.read_str16()?;
    let kind = r.read_str16()?;
    let name = r.read_str16()?;
    Some(StoreSvcCandidate {
        id,
        owner,
        space,
        kind,
        name,
    })
}

// ---------------------------------------------------------------------------
// SPSC Client Handle (`StoreServiceClient`)
// ---------------------------------------------------------------------------

/// Client handle for the out-of-process Cairn object store service (`store-svc`, `cairn.store.v1`).
pub struct StoreServiceClient {
    rpc: RpcClient,
}

impl StoreServiceClient {
    /// Creates a new [`StoreServiceClient`] over an established peer SPSC ring,
    /// shared `BufferSlab`, and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`StoreServiceClient`] from a producer domain's [`UserBootstrap`].
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and slab mappings in `boot`
    /// must be valid and properly aligned.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 2)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self { rpc })
    }

    /// Shared reference to the underlying [`RpcClient`].
    #[inline]
    pub const fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    /// Mutable reference to the underlying [`RpcClient`].
    #[inline]
    pub fn rpc_mut(&mut self) -> &mut RpcClient {
        &mut self.rpc
    }

    /// Queries volume metadata and sealed-map cache telemetry (`store_svc_op::INFO`).
    pub fn info(&mut self, sys: &mut SystemRing) -> Result<StoreSvcInfo, i64> {
        if (self.rpc.slab().slot_size() as usize) < STORE_INFO_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            store_svc_op::INFO,
            ud,
            STORE_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            STORE_INFO_SIZE as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, STORE_RESP_SLOT_IDX)?;
        if (cqe.result as usize) < STORE_INFO_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let mut buf = [0u8; STORE_INFO_SIZE];
        if !self
            .rpc
            .slab()
            .read_into(STORE_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        StoreSvcInfo::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Reads up to `out.len()` CRC32C-verified bytes of named object `name`.
    ///
    /// Uses single-RPC [`store_svc_op::GET`] when `out.len() <= slab.slot_size()`, and
    /// automatically streams via [`store_svc_op::GET_CHUNK`] when `out.len()` exceeds one slab slot.
    /// Returns the number of bytes written into `out`.
    pub fn get(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        if out.len() > slot_size && slot_size > 0 {
            let mut written = 0usize;
            while written < out.len() {
                let want = (out.len() - written).min(slot_size);
                let (copied, total_size) =
                    self.get_chunk(sys, name, written as u64, &mut out[written..written + want])?;
                written += copied;
                if copied == 0 || written >= total_size.min(out.len()) {
                    break;
                }
            }
            return Ok(written);
        }

        let req_len = self.write_name_into_req_slot(name)?;
        let max_resp = out.len().min(slot_size);
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            store_svc_op::GET,
            ud,
            STORE_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len as u32,
            [max_resp as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, STORE_RESP_SLOT_IDX)?;
        let copied = (cqe.result as usize).min(max_resp);
        if copied > 0
            && !self
                .rpc
                .slab()
                .read_into(STORE_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..copied])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(copied)
    }

    /// Reads one chunk of named object `name` starting at byte `offset` (`store_svc_op::GET_CHUNK`),
    /// returning `(bytes_written, total_object_size)`.
    pub fn get_chunk(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(usize, usize), i64> {
        let req_len = self.write_name_into_req_slot(name)?;
        let max_resp = out.len().min(self.rpc.slab().slot_size() as usize);
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            store_svc_op::GET_CHUNK,
            ud,
            STORE_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len as u32,
            [offset, max_resp as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, STORE_RESP_SLOT_IDX)?;
        let copied = (cqe.result as usize).min(max_resp);
        if copied > 0
            && !self
                .rpc
                .slab()
                .read_into(STORE_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..copied])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok((copied, cqe.slab_extra() as usize))
    }

    /// Reads arbitrarily large named object `name` (up to `max_len` bytes) into a `Vec<u8>`,
    /// streaming across 4 KiB slab chunks via [`store_svc_op::GET_CHUNK`].
    #[cfg(feature = "alloc")]
    pub fn get_vec(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        if name.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        if max_len == 0 {
            return Ok(Vec::new());
        }
        let slot_size = self.rpc.slab().slot_size() as usize;
        if slot_size == 0 {
            return Err(errno::ERR_INVAL);
        }

        let mut out = Vec::new();
        let mut offset = 0usize;
        while offset < max_len {
            let want = (max_len - offset).min(slot_size);
            let prev = out.len();
            out.resize(prev + want, 0);
            let (copied, total_size) =
                self.get_chunk(sys, name, offset as u64, &mut out[prev..prev + want])?;
            out.truncate(prev + copied);
            offset += copied;
            let target = total_size.min(max_len);
            if copied == 0 || offset >= target {
                break;
            }
        }
        Ok(out)
    }

    /// Creates or atomically overwrites named object `name` with `tags` and `data`,
    /// returning its assigned `ObjId`.
    ///
    /// Automatically uses single-RPC [`store_svc_op::PUT`] when the encoded request fits in one
    /// slab slot, and seamlessly upgrades to chunked `PUT_BEGIN`/`PUT_CHUNK`/`PUT_COMMIT` when
    /// `data` exceeds single-slot capacity (up to [`STORE_MAX_STAGED_PUT_BYTES`]).
    pub fn put(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        if name.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let slot_size = self.rpc.slab().slot_size();
        let single_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(STORE_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
                .ok_or(errno::ERR_INVAL)?;
            encode_put_req(dst, name, tags, data)
        };
        if let Some(req_len) = single_len {
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                store_svc_op::PUT,
                ud,
                STORE_REQ_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                req_len as u32,
                [0; 4],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                Err(cqe.result)
            } else {
                Ok(cqe.result as u64)
            }
        } else {
            self.put_chunked(sys, name, tags, data)
        }
    }

    /// Scoped, policy-enforced upsert keyed by `(owner, space="", kind, name)`
    /// (`store_svc_op::PUT_SCOPED`).
    pub fn put_scoped(
        &mut self,
        sys: &mut SystemRing,
        owner: &str,
        kind: &str,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        self.put_scoped_in_space(sys, owner, "", kind, name, tags, data)
    }

    /// Scoped, policy-enforced upsert keyed by `(owner, space, kind, name)`
    /// (`store_svc_op::PUT_SCOPED`, upgrading seamlessly to strict chunked `PUT_BEGIN`/`PUT_CHUNK`/`PUT_COMMIT`
    /// when `data` exceeds single-slot capacity).
    #[allow(clippy::too_many_arguments)]
    pub fn put_scoped_in_space(
        &mut self,
        sys: &mut SystemRing,
        owner: &str,
        space: &str,
        kind: &str,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        if name.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let slot_size = self.rpc.slab().slot_size();
        let single_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(STORE_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
                .ok_or(errno::ERR_INVAL)?;
            encode_scoped_put_req(dst, owner, space, kind, name, tags, data)
        };
        if let Some(req_len) = single_len {
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                store_svc_op::PUT_SCOPED,
                ud,
                STORE_REQ_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                req_len as u32,
                [0; 4],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                Err(cqe.result)
            } else {
                Ok(cqe.result as u64)
            }
        } else {
            self.put_chunked_with_flags(
                sys,
                name,
                owner,
                space,
                kind,
                tags,
                data,
                PUT_BEGIN_FLAG_SCOPED_STRICT,
            )
        }
    }

    /// Reads an object addressed by `(owner, space="", kind, name)` (`store_svc_op::GET_SCOPED`).
    pub fn get_scoped(
        &mut self,
        sys: &mut SystemRing,
        owner: &str,
        kind: &str,
        name: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.get_scoped_in_space(sys, owner, "", kind, name, out)
    }

    /// Reads an object addressed by `(owner, space, kind, name)` (`store_svc_op::GET_SCOPED`).
    pub fn get_scoped_in_space(
        &mut self,
        sys: &mut SystemRing,
        owner: &str,
        space: &str,
        kind: &str,
        name: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size();
        let req_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(STORE_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
                .ok_or(errno::ERR_INVAL)?;
            encode_scoped_key_req(dst, owner, space, kind, name).ok_or(errno::ERR_INVAL)?
        };
        let max_resp = out.len().min(slot_size as usize);
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            store_svc_op::GET_SCOPED,
            ud,
            STORE_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len as u32,
            [max_resp as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, STORE_RESP_SLOT_IDX)?;
        let copied = (cqe.result as usize).min(max_resp);
        if copied > 0
            && !self
                .rpc
                .slab()
                .read_into(STORE_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..copied])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(copied)
    }

    /// Reads up to `out.len()` CRC32C-verified bytes of object `id` (`store_svc_op::GET_BY_ID`),
    /// automatically streaming across chunks when `out.len() > slab.slot_size()`.
    pub fn get_by_id(
        &mut self,
        sys: &mut SystemRing,
        id: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        if slot_size == 0 {
            return Err(errno::ERR_INVAL);
        }
        let mut written = 0usize;
        while written < out.len() {
            let want = (out.len() - written).min(slot_size);
            let (copied, total_size) =
                self.get_by_id_chunk(sys, id, written as u64, &mut out[written..written + want])?;
            written += copied;
            if copied == 0 || written >= total_size.min(out.len()) {
                break;
            }
        }
        Ok(written)
    }

    /// Reads one chunk of object `id` starting at `offset` (`store_svc_op::GET_BY_ID`),
    /// returning `(bytes_written, total_object_size)`.
    pub fn get_by_id_chunk(
        &mut self,
        sys: &mut SystemRing,
        id: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(usize, usize), i64> {
        let max_resp = out.len().min(self.rpc.slab().slot_size() as usize);
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: store_svc_op::GET_BY_ID,
            user_data: ud,
            args: [id, offset, max_resp as u64, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, STORE_RESP_SLOT_IDX)?;
        let copied = (cqe.result as usize).min(max_resp);
        if copied > 0
            && !self
                .rpc
                .slab()
                .read_into(STORE_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..copied])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok((copied, cqe.slab_extra() as usize))
    }

    /// Reads the wire-encoded `encode_obj_record` metadata for object `id`
    /// (`store_svc_op::META_BY_ID`) into `out`, returning its byte length.
    pub fn meta_by_id_raw(
        &mut self,
        sys: &mut SystemRing,
        id: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let max_resp = out.len().min(self.rpc.slab().slot_size() as usize);
        if max_resp < 8 {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: store_svc_op::META_BY_ID,
            user_data: ud,
            args: [id, max_resp as u64, 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, STORE_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_resp);
        if len > 0
            && !self
                .rpc
                .slab()
                .read_into(STORE_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..len])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(len)
    }

    /// Deletes an unsealed object directly by `ObjId` (`store_svc_op::DELETE_BY_ID`).
    pub fn delete_by_id(&mut self, sys: &mut SystemRing, id: u64) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: store_svc_op::DELETE_BY_ID,
            user_data: ud,
            args: [id, 0, 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Lists all `(ObjId, owner, space, kind, name)` candidates matching bare `name`
    /// (`store_svc_op::FIND_AMBIGUOUS`), writing `[count: u16][candidate_record...]` into `out`
    /// and returning `(byte_len, total_matches)`.
    pub fn find_ambiguous_raw(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        out: &mut [u8],
    ) -> Result<(usize, u32), i64> {
        let req_len = self.write_name_into_req_slot(name)?;
        let max_resp = out.len().min(self.rpc.slab().slot_size() as usize);
        if max_resp < 2 {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            store_svc_op::FIND_AMBIGUOUS,
            ud,
            STORE_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len as u32,
            [max_resp as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, STORE_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_resp);
        if len > 0
            && !self
                .rpc
                .slab()
                .read_into(STORE_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..len])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok((len, cqe.slab_extra()))
    }

    /// Streams a multi-chunk `PUT_BEGIN` / `PUT_CHUNK` / `PUT_COMMIT` write into `store-svc`,
    /// supporting payloads up to [`STORE_MAX_STAGED_PUT_BYTES`] (128 MiB).
    pub fn put_chunked(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        self.put_chunked_with_flags(sys, name, "", "", "", tags, data, 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn put_chunked_with_flags(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        owner: &str,
        space: &str,
        kind: &str,
        tags: &[(&str, &str)],
        data: &[u8],
        begin_flags: u64,
    ) -> Result<u64, i64> {
        if name.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        if data.len() > STORE_MAX_STAGED_PUT_BYTES {
            return Err(errno::ERR_OVERFLOW);
        }
        let slot_size = self.rpc.slab().slot_size();
        let slot_cap = slot_size as usize;
        if slot_cap == 0 {
            return Err(errno::ERR_INVAL);
        }

        // 1. PUT_BEGIN(name, tags, expected_total_len, begin_flags)
        let begin_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(STORE_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
                .ok_or(errno::ERR_INVAL)?;
            if owner.is_empty() && space.is_empty() && kind.is_empty() {
                encode_put_begin_req(dst, name, tags).ok_or(errno::ERR_OVERFLOW)?
            } else {
                let mut w = WireWriter::new(dst);
                let extra = usize::from(!owner.is_empty())
                    + usize::from(!space.is_empty())
                    + usize::from(!kind.is_empty());
                let total_tags = u16::try_from(tags.len() + extra).map_err(|_| errno::ERR_OVERFLOW)?;
                if !w.write_str16(name) || !w.write_u16(total_tags) {
                    return Err(errno::ERR_OVERFLOW);
                }
                if !owner.is_empty() && (!w.write_str16("owner") || !w.write_str16(owner)) {
                    return Err(errno::ERR_OVERFLOW);
                }
                if !space.is_empty() && (!w.write_str16("space") || !w.write_str16(space)) {
                    return Err(errno::ERR_OVERFLOW);
                }
                if !kind.is_empty() && (!w.write_str16("kind") || !w.write_str16(kind)) {
                    return Err(errno::ERR_OVERFLOW);
                }
                for &(k, v) in tags {
                    if !w.write_str16(k) || !w.write_str16(v) {
                        return Err(errno::ERR_OVERFLOW);
                    }
                }
                w.finish()
            }
        };
        let ud = self.rpc.next_user_data();
        let begin_sqe = self.rpc.slab_sqe(
            store_svc_op::PUT_BEGIN,
            ud,
            STORE_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            begin_len as u32,
            [data.len() as u64, begin_flags, 0, 0],
        );
        let begin_cqe = self.rpc.submit_sqe(sys, begin_sqe)?;
        if begin_cqe.result < 0 {
            return Err(begin_cqe.result);
        }
        let stage_id = begin_cqe.result as u64;

        // 2. PUT_CHUNK(stage_id, byte_offset) for each slab-sized slice
        let mut offset = 0usize;
        for chunk in data.chunks(slot_cap) {
            if !self.rpc.slab_mut().write_from(
                STORE_REQ_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                chunk,
            ) {
                return Err(errno::ERR_INVAL);
            }
            let ud = self.rpc.next_user_data();
            let chunk_sqe = self.rpc.slab_sqe(
                store_svc_op::PUT_CHUNK,
                ud,
                STORE_REQ_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                chunk.len() as u32,
                [stage_id, offset as u64, 0, 0],
            );
            let chunk_cqe = self.rpc.submit_sqe(sys, chunk_sqe)?;
            if chunk_cqe.result < 0 {
                return Err(chunk_cqe.result);
            }
            offset += chunk.len();
        }

        // 3. PUT_COMMIT(stage_id)
        let ud = self.rpc.next_user_data();
        let commit_sqe = Sqe {
            opcode: store_svc_op::PUT_COMMIT,
            user_data: ud,
            args: [stage_id, 0, 0, 0],
            ..Sqe::default()
        };
        let commit_cqe = self.rpc.submit_sqe(sys, commit_sqe)?;
        if commit_cqe.result < 0 {
            Err(commit_cqe.result)
        } else {
            Ok(commit_cqe.result as u64)
        }
    }

    /// Appends `data` to an unsealed named object `name` (`store_svc_op::APPEND`).
    pub fn append(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size();
        let req_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(STORE_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
                .ok_or(errno::ERR_INVAL)?;
            encode_append_req(dst, name, data).ok_or(errno::ERR_OVERFLOW)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            store_svc_op::APPEND,
            ud,
            STORE_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Adds `add` tags and removes `remove` tags on unsealed object `name`
    /// (`store_svc_op::TAG_EDIT`), writing the updated `kv_list` into `out`
    /// and returning its byte length.
    pub fn tag_edit_raw(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size();
        let req_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(STORE_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
                .ok_or(errno::ERR_INVAL)?;
            encode_tag_edit_req(dst, name, add, remove).ok_or(errno::ERR_OVERFLOW)?
        };
        let max_resp = out.len().min(slot_size as usize);
        if max_resp < 2 {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            store_svc_op::TAG_EDIT,
            ud,
            STORE_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len as u32,
            [max_resp as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, STORE_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_resp);
        if len > 0
            && !self
                .rpc
                .slab()
                .read_into(STORE_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..len])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(len)
    }

    /// Queries objects matching `filters` (`store_svc_op::QUERY`), writing the wire-encoded
    /// `[count: u16][obj_record...]` payload into `out` and returning its byte length.
    pub fn query_raw(
        &mut self,
        sys: &mut SystemRing,
        filters: &[(&str, &str)],
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size();
        let req_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(STORE_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
                .ok_or(errno::ERR_INVAL)?;
            encode_query_req(dst, filters).ok_or(errno::ERR_OVERFLOW)?
        };
        if out.len() < 2 {
            return Err(errno::ERR_INVAL);
        }
        let max_page = out.len().min(slot_size as usize);
        if max_page < 2 {
            return Err(errno::ERR_INVAL);
        }

        let mut total_count: u16 = 0;
        let mut out_pos: usize = 2;
        out[0..2].copy_from_slice(&0u16.to_le_bytes());
        let mut cursor: u64 = 0;

        loop {
            let remaining = out.len().saturating_sub(out_pos);
            let page_cap = max_page.min(remaining.saturating_add(2));
            if page_cap < 2 {
                break;
            }
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                store_svc_op::QUERY,
                ud,
                STORE_REQ_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                req_len as u32,
                [page_cap as u64, cursor, 0, 0],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.rpc.verify_slab_cqe(&cqe, STORE_RESP_SLOT_IDX)?;
            let len = (cqe.result as usize).min(page_cap);
            if len < 2 {
                return Err(errno::ERR_INVAL);
            }
            let mut hdr = [0u8; 2];
            if !self
                .rpc
                .slab()
                .read_into(STORE_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut hdr)
            {
                return Err(errno::ERR_INVAL);
            }
            let page_count = u16::from_le_bytes(hdr);
            let payload_len = len - 2;
            if payload_len > out.len().saturating_sub(out_pos) {
                break;
            }
            if payload_len > 0
                && !self.rpc.slab().read_into(
                    STORE_RESP_SLOT_IDX,
                    DEFAULT_IO_SLAB_OFFSET + 2,
                    &mut out[out_pos..out_pos + payload_len],
                )
            {
                return Err(errno::ERR_INVAL);
            }
            out_pos += payload_len;
            total_count = total_count.saturating_add(page_count);
            let next_cursor = (cqe.aux64 >> 32) as u64;
            if next_cursor == 0 || next_cursor <= cursor || page_count == 0 {
                break;
            }
            cursor = next_cursor;
        }
        out[0..2].copy_from_slice(&total_count.to_le_bytes());
        Ok(out_pos)
    }

    /// Seals named object `name` immutable (`store_svc_op::SEAL`).
    pub fn seal(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.simple_name_op(sys, store_svc_op::SEAL, name).map(|_| ())
    }

    /// Unseals named object `name` (`store_svc_op::UNSEAL`), revoking any cached zero-copy
    /// `MAP_SEALED` read-only `MemoryObject` capabilities before unlocking mutation/deletion.
    pub fn unseal(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.simple_name_op(sys, store_svc_op::UNSEAL, name).map(|_| ())
    }

    /// Deletes unsealed named object `name` (`store_svc_op::DELETE`).
    pub fn delete(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.simple_name_op(sys, store_svc_op::DELETE, name).map(|_| ())
    }

    /// Creates a named CoW snapshot (`store_svc_op::SNAP_CREATE`), returning its `txg`.
    pub fn snap_create(&mut self, sys: &mut SystemRing, label: &str) -> Result<u64, i64> {
        self.simple_name_op(sys, store_svc_op::SNAP_CREATE, label)
            .map(|r| r as u64)
    }

    /// Lists all snapshots (`store_svc_op::SNAP_LIST`), writing the wire-encoded
    /// `[count: u16][snap_record...]` payload into `out` and returning its byte length.
    pub fn snap_list_raw(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        let max_resp = out.len().min(self.rpc.slab().slot_size() as usize);
        if max_resp < 2 {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            store_svc_op::SNAP_LIST,
            ud,
            STORE_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_resp as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, STORE_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_resp);
        if len > 0
            && !self
                .rpc
                .slab()
                .read_into(STORE_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..len])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(len)
    }

    /// Rolls back atomically to snapshot `label` (`store_svc_op::ROLLBACK`).
    pub fn rollback(&mut self, sys: &mut SystemRing, label: &str) -> Result<(), i64> {
        self.simple_name_op(sys, store_svc_op::ROLLBACK, label)
            .map(|_| ())
    }

    /// Requests a zero-copy read-only `MemoryObject` capability escrow grant for sealed
    /// object `name` (`store_svc_op::MAP_SEALED`), returning [`SealedMapGrant`].
    ///
    /// The caller subsequently claims the capability via `OP_CAP_RECV(endpoint_cap, grant_id, dst_cap, seq_token)`
    /// and maps it read-only via `OP_MEM_MAP(dst_cap, SELF_DOMAIN, 0, cap_rights::READ)`.
    pub fn map_sealed(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        seq_token: u64,
    ) -> Result<SealedMapGrant, i64> {
        let req_len = self.write_name_into_req_slot(name)?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            store_svc_op::MAP_SEALED,
            ud,
            STORE_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len as u32,
            [seq_token, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let byte_len = cqe.result as usize;
        let grant_id = cqe.aux32;
        let page_count = if cqe.aux64 > 0 {
            cqe.aux64 as usize
        } else {
            byte_len.div_ceil(PAGE_SIZE).max(1)
        };
        if grant_id == 0 {
            return Err(errno::ERR_BADCAP);
        }
        Ok(SealedMapGrant {
            grant_id,
            byte_len,
            page_count,
        })
    }

    /// End-to-end helper: issues [`Self::map_sealed`], claims the attenuated read-only
    /// `MemoryObject` capability from `endpoint_cap` into `dst_cap` via `OP_CAP_RECV`, and
    /// maps it zero-copy read-only at a kernel auto-allocated VA (`OP_MEM_MAP` with `dst_va = 0`).
    pub fn claim_and_map_sealed(
        &mut self,
        sys: &mut SystemRing,
        sys_ud: &mut u64,
        endpoint_cap: CapId,
        dst_cap: CapId,
        name: &str,
        seq_token: u64,
    ) -> Result<MappedSealedObject, i64> {
        let grant = self.map_sealed(sys, name, seq_token)?;

        let recv_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_RECV,
            cap_or_grant: endpoint_cap.raw(),
            user_data: bump_ud(sys_ud),
            args: [grant.grant_id as u64, dst_cap.raw() as u64, seq_token, 0],
            ..Sqe::default()
        })?;
        if recv_cqe.result < 0 {
            return Err(recv_cqe.result);
        }

        let map_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_MAP,
            cap_or_grant: dst_cap.raw(),
            user_data: bump_ud(sys_ud),
            args: [
                CapId::SELF_DOMAIN.raw() as u64,
                0, // auto-allocated VMA
                cap_rights::READ as u64,
                (grant.page_count as u64) << 32,
            ],
            ..Sqe::default()
        })?;
        if map_cqe.result < 0 {
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: dst_cap.raw(),
                flags: sqe_flags::FORCE_CASCADE,
                user_data: bump_ud(sys_ud),
                ..Sqe::default()
            });
            return Err(map_cqe.result);
        }

        Ok(MappedSealedObject {
            cap_id: dst_cap,
            va: map_cqe.aux64,
            byte_len: grant.byte_len,
            mapped_bytes: map_cqe.result as u64,
        })
    }

    /// Queries the universal `SVC_OP_DESCRIBE` service self-description into `out`.
    pub fn describe(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, STORE_RESP_SLOT_IDX, out)
    }

    /// Requests a clean service shutdown (`store_svc_op::SHUTDOWN`).
    pub fn shutdown_service(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: store_svc_op::SHUTDOWN,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    fn write_name_into_req_slot(&mut self, name: &str) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size();
        let dst = self
            .rpc
            .slab_mut()
            .slot_slice_mut(STORE_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
            .ok_or(errno::ERR_INVAL)?;
        encode_name_req(dst, name).ok_or(errno::ERR_INVAL)
    }

    fn simple_name_op(
        &mut self,
        sys: &mut SystemRing,
        op: u16,
        name: &str,
    ) -> Result<i64, i64> {
        let req_len = self.write_name_into_req_slot(name)?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            op,
            ud,
            STORE_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result)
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
    use std::string::{String, ToString};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 4;
    const SLAB_GEN: u16 = 9;
    const SLAB_SLOT_SIZE: u32 = 4096;
    const SLAB_SLOT_COUNT: u32 = 4;

    struct RingBacking {
        prod: Box<ProducerControl>,
        cons: Box<ConsumerControl>,
        sq: Box<[Sqe; RING_LEN as usize]>,
        cq: Box<[Cqe; RING_LEN as usize]>,
    }

    impl RingBacking {
        fn new() -> Self {
            Self {
                prod: Box::new(ProducerControl::new()),
                cons: Box::new(ConsumerControl::new()),
                sq: Box::new([Sqe::default(); RING_LEN as usize]),
                cq: Box::new([Cqe::default(); RING_LEN as usize]),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            let prod_ptr = NonNull::from(&mut *self.prod);
            let cons_ptr = NonNull::from(&mut *self.cons);
            let sq_ptr = NonNull::new(self.sq.as_mut_ptr()).unwrap();
            let cq_ptr = NonNull::new(self.cq.as_mut_ptr()).unwrap();
            let producer =
                unsafe { RingProducer::new(prod_ptr, cons_ptr, sq_ptr, RING_LEN, cq_ptr, RING_LEN) };
            let consumer =
                unsafe { RingConsumer::new(prod_ptr, cons_ptr, sq_ptr, RING_LEN, cq_ptr, RING_LEN) };
            (producer, consumer)
        }
    }

    #[test]
    fn store_svc_info_and_wire_codecs_roundtrip() {
        let info = StoreSvcInfo {
            txg: 17,
            total_blocks: 1024,
            used_blocks: 42,
            object_count: 9,
            snapshot_count: 3,
            cached_sealed_maps: 2,
            iommu_kind: 1,
            checksum_reads: 128,
        };
        let bytes = info.to_bytes();
        assert_eq!(bytes.len(), STORE_INFO_SIZE);
        assert_eq!(StoreSvcInfo::from_bytes(&bytes), Some(info));
        assert_eq!(StoreSvcInfo::from_bytes(&bytes[..47]), None);

        // Name request roundtrip and empty rejection.
        let mut buf = [0u8; 256];
        assert!(encode_name_req(&mut buf, "").is_none());
        let n = encode_name_req(&mut buf, "boot.tree").unwrap();
        assert_eq!(decode_name_req(&buf[..n]), Some("boot.tree"));

        // PUT request roundtrip.
        let n = encode_put_req(
            &mut buf,
            "config.toml",
            &[("tag", "config"), ("env", "prod")],
            b"mode = 'strict'\n",
        )
        .unwrap();
        let (name, tag_count, mut r) = decode_put_req_header(&buf[..n]).unwrap();
        assert_eq!(name, "config.toml");
        assert_eq!(tag_count, 2);
        assert_eq!(decode_kv_pair(&mut r), Some(("tag", "config")));
        assert_eq!(decode_kv_pair(&mut r), Some(("env", "prod")));
        assert_eq!(r.read_bytes16(), Some(&b"mode = 'strict'\n"[..]));
        assert_eq!(r.remaining(), 0);

        // PUT_BEGIN header codec roundtrip.
        assert!(encode_put_begin_req(&mut buf, "", &[]).is_none());
        let pbn = encode_put_begin_req(
            &mut buf,
            "large.blob",
            &[("kind", "model"), ("ver", "1")],
        )
        .unwrap();
        let (pb_name, pb_tc, mut pbr) = decode_put_begin_req_header(&buf[..pbn]).unwrap();
        assert_eq!(pb_name, "large.blob");
        assert_eq!(pb_tc, 2);
        assert_eq!(decode_kv_pair(&mut pbr), Some(("kind", "model")));
        assert_eq!(decode_kv_pair(&mut pbr), Some(("ver", "1")));
        assert_eq!(pbr.remaining(), 0);

        // APPEND request roundtrip.
        assert!(encode_append_req(&mut buf, "", b"x").is_none());
        let an = encode_append_req(&mut buf, "notes.txt", b"++more").unwrap();
        assert_eq!(decode_append_req(&buf[..an]), Some(("notes.txt", &b"++more"[..])));

        // TAG_EDIT request roundtrip.
        assert!(encode_tag_edit_req(&mut buf, "", &[], &[]).is_none());
        let tn = encode_tag_edit_req(
            &mut buf,
            "notes.txt",
            &[("env", "prod"), ("tag", "pinned")],
            &[("tag", "draft")],
        )
        .unwrap();
        let (tname, add_c, mut tr) = decode_tag_edit_req_header(&buf[..tn]).unwrap();
        assert_eq!(tname, "notes.txt");
        assert_eq!(add_c, 2);
        assert_eq!(decode_kv_pair(&mut tr), Some(("env", "prod")));
        assert_eq!(decode_kv_pair(&mut tr), Some(("tag", "pinned")));
        assert_eq!(tr.read_u16(), Some(1));
        assert_eq!(decode_kv_pair(&mut tr), Some(("tag", "draft")));
        assert_eq!(tr.remaining(), 0);

        // Object & snapshot records roundtrip.
        let mut out = [0u8; 256];
        let mut w = WireWriter::new(&mut out);
        assert!(encode_obj_record(
            &mut w,
            7,
            "kernel.cfg",
            1024,
            3,
            true,
            &[("tag", "sys")],
        ));
        let obj_len = w.finish();
        let mut or = WireReader::new(&out[..obj_len]);
        let hdr = decode_obj_record_header(&mut or).unwrap();
        assert_eq!(hdr.id, 7);
        assert_eq!(hdr.name, "kernel.cfg");
        assert_eq!(hdr.size, 1024);
        assert_eq!(hdr.generation, 3);
        assert!(hdr.sealed);
        assert_eq!(hdr.tag_count, 1);
        assert_eq!(decode_kv_pair(&mut or), Some(("tag", "sys")));

        let mut sw = WireWriter::new(&mut out);
        assert!(encode_snap_record(&mut sw, "pre-upgrade", 12, 5));
        let snap_len = sw.finish();
        let mut sr = WireReader::new(&out[..snap_len]);
        let srec = decode_snap_record(&mut sr).unwrap();
        assert_eq!(srec.name, "pre-upgrade");
        assert_eq!(srec.txg, 12);
        assert_eq!(srec.object_count, 5);

        // Scoped key, scoped PUT, and candidate record codecs roundtrip.
        assert!(encode_scoped_key_req(&mut buf, "sshd", "", "config", "").is_none());
        let sk_len = encode_scoped_key_req(&mut buf, "alice", "myproject", "doc", "notes").unwrap();
        assert_eq!(
            decode_scoped_key_req(&buf[..sk_len]),
            Some(("alice", "myproject", "doc", "notes"))
        );

        let sp_len = encode_scoped_put_req(
            &mut buf,
            "sshd",
            "",
            "config",
            "config",
            &[("schema", "1")],
            b"port=22",
        )
        .unwrap();
        let (sp_owner, sp_space, sp_kind, sp_name, sp_tc, mut spr) =
            decode_scoped_put_req_header(&buf[..sp_len]).unwrap();
        assert_eq!((sp_owner, sp_space, sp_kind, sp_name, sp_tc), ("sshd", "", "config", "config", 1));
        assert_eq!(decode_kv_pair(&mut spr), Some(("schema", "1")));
        assert_eq!(spr.read_bytes16(), Some(&b"port=22"[..]));
        assert_eq!(spr.remaining(), 0);

        let mut cw = WireWriter::new(&mut out);
        assert!(encode_candidate_record(&mut cw, 42, "alice", "myproject", "doc", "notes"));
        let clen = cw.finish();
        let mut cr = WireReader::new(&out[..clen]);
        let cand = decode_candidate_record(&mut cr).unwrap();
        assert_eq!(
            cand,
            StoreSvcCandidate {
                id: 42,
                owner: "alice",
                space: "myproject",
                kind: "doc",
                name: "notes",
            }
        );
    }

    #[test]
    fn store_service_client_full_protocol_loopback() {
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

        struct MockObj {
            id: u64,
            owner: String,
            space: String,
            kind: String,
            name: String,
            tags: Vec<(String, String)>,
            data: Vec<u8>,
            sealed: bool,
        }

        let srv_thread = thread::spawn(move || {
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
            let mut objects: Vec<MockObj> = Vec::new();
            let mut snaps: Vec<(String, u64, Vec<String>)> = Vec::new();
            let mut next_id = 1u64;
            let mut txg = 1u64;
            let mut cached_maps = 0u32;
            let mut staged: Option<(u64, String, Vec<(String, String)>, usize, Vec<u8>)> = None;
            let mut next_stage_id = 1u64;

            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut done = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let req_copy: Vec<u8> = if sqe.len > 0
                        && sqe.slab_slot == SLAB_SLOT
                        && sqe.slab_gen == SLAB_GEN
                        && let Some(slice) =
                            server_slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    {
                        slice.to_vec()
                    } else {
                        Vec::new()
                    };

                    let reply = match sqe.opcode {
                        store_svc_op::INFO => {
                            let info = StoreSvcInfo {
                                txg,
                                total_blocks: 512,
                                used_blocks: 16,
                                object_count: objects.len() as u32,
                                snapshot_count: snaps.len() as u32,
                                cached_sealed_maps: cached_maps,
                                iommu_kind: 1,
                                checksum_reads: 4,
                            };
                            let wire = info.to_bytes();
                            assert!(server_slab.write_from(sqe.slot_idx, 0, &wire));
                            Cqe::slab(
                                sqe.user_data,
                                STORE_INFO_SIZE as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        store_svc_op::PUT => {
                            assert!(inflight.acquire(sqe.slot_idx));
                            let cqe = match decode_put_req_header(&req_copy) {
                                Some((name, tc, mut r)) => {
                                    let mut tags = Vec::new();
                                    for _ in 0..tc {
                                        let (k, v) = decode_kv_pair(&mut r).unwrap();
                                        tags.push((k.to_string(), v.to_string()));
                                    }
                                    let data = r.read_bytes16().unwrap().to_vec();
                                    let id = next_id;
                                    next_id += 1;
                                    txg += 1;
                                    objects.retain(|o| o.name != name || !o.owner.is_empty());
                                    objects.push(MockObj {
                                        id,
                                        owner: String::new(),
                                        space: String::new(),
                                        kind: String::new(),
                                        name: name.to_string(),
                                        tags,
                                        data,
                                        sealed: false,
                                    });
                                    Cqe::simple(sqe.user_data, id as i64, 0)
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            };
                            assert!(inflight.release(sqe.slot_idx));
                            cqe
                        }
                        store_svc_op::GET => match decode_name_req(&req_copy)
                            .and_then(|n| objects.iter().find(|o| o.name == n))
                        {
                            Some(obj) => {
                                let max_len = (sqe.args[0] as usize).min(SLAB_SLOT_SIZE as usize);
                                let copy_len = obj.data.len().min(max_len);
                                assert!(server_slab.write_from(
                                    STORE_RESP_SLOT_IDX,
                                    0,
                                    &obj.data[..copy_len]
                                ));
                                Cqe::slab(
                                    sqe.user_data,
                                    copy_len as i64,
                                    0,
                                    SLAB_SLOT,
                                    SLAB_GEN,
                                    STORE_RESP_SLOT_IDX,
                                    obj.data.len() as u32,
                                )
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        store_svc_op::QUERY => {
                            let mut out = vec![0u8; SLAB_SLOT_SIZE as usize];
                            let mut w = WireWriter::new(&mut out);
                            let _ = w.write_u16(objects.len() as u16);
                            for o in &objects {
                                let refs: Vec<(&str, &str)> = o
                                    .tags
                                    .iter()
                                    .map(|(k, v)| (k.as_str(), v.as_str()))
                                    .collect();
                                assert!(encode_obj_record(
                                    &mut w,
                                    o.id,
                                    &o.name,
                                    o.data.len() as u64,
                                    1,
                                    o.sealed,
                                    &refs,
                                ));
                            }
                            let len = w.finish();
                            assert!(server_slab.write_from(STORE_RESP_SLOT_IDX, 0, &out[..len]));
                            Cqe::slab(
                                sqe.user_data,
                                len as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                STORE_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        store_svc_op::SEAL => match decode_name_req(&req_copy)
                            .and_then(|n| objects.iter_mut().find(|o| o.name == n))
                        {
                            Some(obj) => {
                                obj.sealed = true;
                                Cqe::simple(sqe.user_data, errno::OK, 0)
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        store_svc_op::MAP_SEALED => {
                            let seq = sqe.args[0];
                            match decode_name_req(&req_copy)
                                .and_then(|n| objects.iter().find(|o| o.name == n))
                            {
                                Some(obj) if obj.sealed => {
                                    cached_maps += 1;
                                    let pages = obj.data.len().div_ceil(PAGE_SIZE).max(1);
                                    Cqe {
                                        user_data: sqe.user_data,
                                        result: obj.data.len() as i64,
                                        flags: 0,
                                        aux32: (seq as u32) ^ 0x100,
                                        aux64: pages as u64,
                                    }
                                }
                                Some(_) => Cqe::simple(sqe.user_data, errno::ERR_PERM, 0),
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        store_svc_op::DELETE => match decode_name_req(&req_copy) {
                            Some(n) => match objects.iter().position(|o| o.name == n) {
                                Some(pos) if objects[pos].sealed => {
                                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                                }
                                Some(pos) => {
                                    objects.remove(pos);
                                    Cqe::simple(sqe.user_data, errno::OK, 0)
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        store_svc_op::SNAP_CREATE => match decode_name_req(&req_copy) {
                            Some(label) => {
                                txg += 1;
                                let names = objects.iter().map(|o| o.name.clone()).collect();
                                snaps.push((label.to_string(), txg, names));
                                Cqe::simple(sqe.user_data, txg as i64, 0)
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        store_svc_op::SNAP_LIST => {
                            let mut out = vec![0u8; SLAB_SLOT_SIZE as usize];
                            let mut w = WireWriter::new(&mut out);
                            let _ = w.write_u16(snaps.len() as u16);
                            for (name, stxg, names) in &snaps {
                                assert!(encode_snap_record(&mut w, name, *stxg, names.len() as u32));
                            }
                            let len = w.finish();
                            assert!(server_slab.write_from(sqe.slot_idx, 0, &out[..len]));
                            Cqe::slab(
                                sqe.user_data,
                                len as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        store_svc_op::ROLLBACK => match decode_name_req(&req_copy) {
                            Some(label) if snaps.iter().any(|s| s.0 == label) => {
                                Cqe::simple(sqe.user_data, errno::OK, 0)
                            }
                            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        store_svc_op::APPEND => match decode_append_req(&req_copy) {
                            Some((name, extra)) => {
                                match objects.iter_mut().find(|o| o.name == name) {
                                    Some(obj) if obj.sealed => {
                                        Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                                    }
                                    Some(obj) => {
                                        obj.data.extend_from_slice(extra);
                                        txg += 1;
                                        Cqe::simple(sqe.user_data, errno::OK, 0)
                                    }
                                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        store_svc_op::TAG_EDIT => match decode_tag_edit_req_header(&req_copy) {
                            Some((name, add_c, mut r)) => {
                                let mut adds = Vec::new();
                                for _ in 0..add_c {
                                    let (k, v) = decode_kv_pair(&mut r).unwrap();
                                    adds.push((k.to_string(), v.to_string()));
                                }
                                let rem_c = r.read_u16().unwrap();
                                let mut rems = Vec::new();
                                for _ in 0..rem_c {
                                    let (k, v) = decode_kv_pair(&mut r).unwrap();
                                    rems.push((k.to_string(), v.to_string()));
                                }
                                match objects.iter_mut().find(|o| o.name == name) {
                                    Some(obj) if obj.sealed => {
                                        Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                                    }
                                    Some(obj) => {
                                        for kv in adds {
                                            if !obj.tags.contains(&kv) {
                                                obj.tags.push(kv);
                                            }
                                        }
                                        for kv in &rems {
                                            obj.tags.retain(|t| t != kv);
                                        }
                                        let max_resp =
                                            (sqe.args[0] as usize).clamp(2, SLAB_SLOT_SIZE as usize);
                                        let mut out = vec![0u8; max_resp];
                                        let mut w = WireWriter::new(&mut out);
                                        let refs: Vec<(&str, &str)> = obj
                                            .tags
                                            .iter()
                                            .map(|(k, v)| (k.as_str(), v.as_str()))
                                            .collect();
                                        assert!(w.write_kv_list(&refs));
                                        let len = w.finish();
                                        assert!(server_slab.write_from(
                                            STORE_RESP_SLOT_IDX,
                                            0,
                                            &out[..len]
                                        ));
                                        Cqe::slab(
                                            sqe.user_data,
                                            len as i64,
                                            0,
                                            SLAB_SLOT,
                                            SLAB_GEN,
                                            STORE_RESP_SLOT_IDX,
                                            0,
                                        )
                                    }
                                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        store_svc_op::GET_CHUNK => match decode_name_req(&req_copy)
                            .and_then(|n| objects.iter().find(|o| o.name == n))
                        {
                            Some(obj) => {
                                let offset = sqe.args[0] as usize;
                                let max_len = if sqe.args[1] == 0 {
                                    SLAB_SLOT_SIZE as usize
                                } else {
                                    (sqe.args[1] as usize).min(SLAB_SLOT_SIZE as usize)
                                };
                                let avail = obj.data.len().saturating_sub(offset);
                                let copy_len = avail.min(max_len);
                                if copy_len > 0 {
                                    assert!(server_slab.write_from(
                                        STORE_RESP_SLOT_IDX,
                                        0,
                                        &obj.data[offset..offset + copy_len]
                                    ));
                                }
                                Cqe::slab(
                                    sqe.user_data,
                                    copy_len as i64,
                                    0,
                                    SLAB_SLOT,
                                    SLAB_GEN,
                                    STORE_RESP_SLOT_IDX,
                                    obj.data.len() as u32,
                                )
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        store_svc_op::PUT_BEGIN => match decode_put_begin_req_header(&req_copy) {
                            Some((name, tc, mut r)) => {
                                let expected = sqe.args[0] as usize;
                                if expected > STORE_MAX_STAGED_PUT_BYTES {
                                    Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                                } else {
                                    let mut tags = Vec::new();
                                    for _ in 0..tc {
                                        let (k, v) = decode_kv_pair(&mut r).unwrap();
                                        tags.push((k.to_string(), v.to_string()));
                                    }
                                    let sid = next_stage_id;
                                    next_stage_id += 1;
                                    staged = Some((
                                        sid,
                                        name.to_string(),
                                        tags,
                                        expected,
                                        Vec::new(),
                                    ));
                                    Cqe::simple(sqe.user_data, sid as i64, 0)
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        store_svc_op::PUT_CHUNK => {
                            let sid = sqe.args[0];
                            let offset = sqe.args[1] as usize;
                            match staged.as_mut() {
                                Some((cur_sid, _, _, _, buf))
                                    if *cur_sid == sid && buf.len() == offset =>
                                {
                                    buf.extend_from_slice(&req_copy);
                                    Cqe::simple(sqe.user_data, buf.len() as i64, 0)
                                }
                                _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        store_svc_op::PUT_COMMIT => {
                            let sid = sqe.args[0];
                            match staged.take() {
                                Some((cur_sid, name, tags, expected, data))
                                    if cur_sid == sid
                                        && (expected == 0 || data.len() == expected) =>
                                {
                                    let id = next_id;
                                    next_id += 1;
                                    txg += 1;
                                    objects.retain(|o| o.name != name || !o.owner.is_empty());
                                    objects.push(MockObj {
                                        id,
                                        owner: String::new(),
                                        space: String::new(),
                                        kind: String::new(),
                                        name,
                                        tags,
                                        data,
                                        sealed: false,
                                    });
                                    Cqe::simple(sqe.user_data, id as i64, 0)
                                }
                                _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        store_svc_op::PUT_SCOPED => {
                            match decode_scoped_put_req_header(&req_copy) {
                                Some((owner, space, kind, name, tc, mut r)) => {
                                    let mut tags = Vec::new();
                                    for _ in 0..tc {
                                        let (k, v) = decode_kv_pair(&mut r).unwrap();
                                        tags.push((k.to_string(), v.to_string()));
                                    }
                                    let data = r.read_bytes16().unwrap().to_vec();
                                    txg += 1;
                                    if let Some(ex) = objects.iter_mut().find(|o| {
                                        o.owner == owner
                                            && o.space == space
                                            && o.kind == kind
                                            && o.name == name
                                    }) {
                                        ex.tags = tags;
                                        ex.data = data;
                                        Cqe::simple(sqe.user_data, ex.id as i64, 0)
                                    } else {
                                        let id = next_id;
                                        next_id += 1;
                                        objects.push(MockObj {
                                            id,
                                            owner: owner.to_string(),
                                            space: space.to_string(),
                                            kind: kind.to_string(),
                                            name: name.to_string(),
                                            tags,
                                            data,
                                            sealed: false,
                                        });
                                        Cqe::simple(sqe.user_data, id as i64, 0)
                                    }
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        store_svc_op::GET_SCOPED => match decode_scoped_key_req(&req_copy)
                            .and_then(|(owner, space, kind, name)| {
                                objects.iter().find(|o| {
                                    o.owner == owner
                                        && o.space == space
                                        && o.kind == kind
                                        && o.name == name
                                })
                            }) {
                            Some(obj) => {
                                let max_len = (sqe.args[0] as usize).min(SLAB_SLOT_SIZE as usize);
                                let copy_len = obj.data.len().min(max_len);
                                assert!(server_slab.write_from(
                                    STORE_RESP_SLOT_IDX,
                                    0,
                                    &obj.data[..copy_len]
                                ));
                                Cqe::slab(
                                    sqe.user_data,
                                    copy_len as i64,
                                    0,
                                    SLAB_SLOT,
                                    SLAB_GEN,
                                    STORE_RESP_SLOT_IDX,
                                    obj.data.len() as u32,
                                )
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        store_svc_op::GET_BY_ID => {
                            let id = sqe.args[0];
                            let offset = sqe.args[1] as usize;
                            let max_len = if sqe.args[2] == 0 {
                                SLAB_SLOT_SIZE as usize
                            } else {
                                (sqe.args[2] as usize).min(SLAB_SLOT_SIZE as usize)
                            };
                            match objects.iter().find(|o| o.id == id) {
                                Some(obj) => {
                                    let avail = obj.data.len().saturating_sub(offset);
                                    let copy_len = avail.min(max_len);
                                    if copy_len > 0 {
                                        assert!(server_slab.write_from(
                                            STORE_RESP_SLOT_IDX,
                                            0,
                                            &obj.data[offset..offset + copy_len]
                                        ));
                                    }
                                    Cqe::slab(
                                        sqe.user_data,
                                        copy_len as i64,
                                        0,
                                        SLAB_SLOT,
                                        SLAB_GEN,
                                        STORE_RESP_SLOT_IDX,
                                        obj.data.len() as u32,
                                    )
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        store_svc_op::META_BY_ID => {
                            let id = sqe.args[0];
                            match objects.iter().find(|o| o.id == id) {
                                Some(o) => {
                                    let mut out = vec![0u8; SLAB_SLOT_SIZE as usize];
                                    let mut w = WireWriter::new(&mut out);
                                    let refs: Vec<(&str, &str)> = o
                                        .tags
                                        .iter()
                                        .map(|(k, v)| (k.as_str(), v.as_str()))
                                        .collect();
                                    assert!(encode_obj_record(
                                        &mut w,
                                        o.id,
                                        &o.name,
                                        o.data.len() as u64,
                                        1,
                                        o.sealed,
                                        &refs,
                                    ));
                                    let len = w.finish();
                                    assert!(server_slab.write_from(
                                        STORE_RESP_SLOT_IDX,
                                        0,
                                        &out[..len]
                                    ));
                                    Cqe::slab(
                                        sqe.user_data,
                                        len as i64,
                                        0,
                                        SLAB_SLOT,
                                        SLAB_GEN,
                                        STORE_RESP_SLOT_IDX,
                                        0,
                                    )
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        store_svc_op::DELETE_BY_ID => {
                            let id = sqe.args[0];
                            match objects.iter().position(|o| o.id == id) {
                                Some(pos) if objects[pos].sealed => {
                                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                                }
                                Some(pos) => {
                                    objects.remove(pos);
                                    Cqe::simple(sqe.user_data, errno::OK, 0)
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        store_svc_op::FIND_AMBIGUOUS => match decode_name_req(&req_copy) {
                            Some(name) => {
                                let matches: Vec<&MockObj> =
                                    objects.iter().filter(|o| o.name == name).collect();
                                let mut out = vec![0u8; SLAB_SLOT_SIZE as usize];
                                let mut w = WireWriter::new(&mut out);
                                let _ = w.write_u16(matches.len() as u16);
                                for m in &matches {
                                    assert!(encode_candidate_record(
                                        &mut w,
                                        m.id,
                                        &m.owner,
                                        &m.space,
                                        &m.kind,
                                        &m.name,
                                    ));
                                }
                                let len = w.finish();
                                assert!(server_slab.write_from(
                                    STORE_RESP_SLOT_IDX,
                                    0,
                                    &out[..len]
                                ));
                                Cqe::slab(
                                    sqe.user_data,
                                    len as i64,
                                    0,
                                    SLAB_SLOT,
                                    SLAB_GEN,
                                    STORE_RESP_SLOT_IDX,
                                    matches.len() as u32,
                                )
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        },
                        crate::SVC_OP_DESCRIBE => {
                            let desc = b"service  : store-svc\nprotocol : cairn.store.v1\n";
                            assert!(server_slab.write_from(sqe.slot_idx, 0, desc));
                            Cqe::slab(
                                sqe.user_data,
                                desc.len() as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        store_svc_op::SHUTDOWN => {
                            shutdown_srv.store(true, Ordering::Release);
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
                }
                if done {
                    break;
                }
                thread::yield_now();
            }
        });

        let mut client = StoreServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        let id = client
            .put(
                &mut sys,
                "alpha.bin",
                &[("tag", "pkg")],
                b"immutable-zero-copy-payload",
            )
            .expect("PUT failed");
        assert_eq!(id, 1);

        let mut get_buf = [0u8; 64];
        let n = client.get(&mut sys, "alpha.bin", &mut get_buf).expect("GET failed");
        assert_eq!(&get_buf[..n], b"immutable-zero-copy-payload");

        // APPEND + TAG_EDIT before sealing.
        client
            .append(&mut sys, "alpha.bin", b"-v2")
            .expect("APPEND failed");
        let n2 = client.get(&mut sys, "alpha.bin", &mut get_buf).expect("GET after APPEND failed");
        assert_eq!(&get_buf[..n2], b"immutable-zero-copy-payload-v2");

        let mut tbuf = [0u8; 256];
        let tlen = client
            .tag_edit_raw(
                &mut sys,
                "alpha.bin",
                &[("env", "ci")],
                &[("tag", "pkg")],
                &mut tbuf,
            )
            .expect("TAG_EDIT failed");
        let mut tr = WireReader::new(&tbuf[..tlen]);
        assert_eq!(tr.read_u16(), Some(1));
        assert_eq!(decode_kv_pair(&mut tr), Some(("env", "ci")));

        // Unsealed object must be rejected by MAP_SEALED with ERR_PERM.
        assert_eq!(
            client.map_sealed(&mut sys, "alpha.bin", 0x55),
            Err(errno::ERR_PERM)
        );

        // Seal it, then MAP_SEALED succeeds and DELETE / APPEND / TAG_EDIT are rejected with ERR_PERM.
        client.seal(&mut sys, "alpha.bin").expect("SEAL failed");
        let grant = client
            .map_sealed(&mut sys, "alpha.bin", 0x55)
            .expect("MAP_SEALED failed");
        assert_eq!(grant.byte_len, b"immutable-zero-copy-payload-v2".len());
        assert_eq!(grant.page_count, 1);
        assert_eq!(grant.grant_id, 0x55 ^ 0x100);
        assert_eq!(client.delete(&mut sys, "alpha.bin"), Err(errno::ERR_PERM));
        assert_eq!(
            client.append(&mut sys, "alpha.bin", b"nope"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.tag_edit_raw(&mut sys, "alpha.bin", &[("k", "v")], &[], &mut tbuf),
            Err(errno::ERR_PERM)
        );

        // Query + Snapshots + Info + Describe + Shutdown.
        let mut qbuf = [0u8; 512];
        let qlen = client.query_raw(&mut sys, &[], &mut qbuf).expect("QUERY failed");
        let mut qr = WireReader::new(&qbuf[..qlen]);
        assert_eq!(qr.read_u16(), Some(1));
        let oh = decode_obj_record_header(&mut qr).unwrap();
        assert_eq!(oh.name, "alpha.bin");
        assert!(oh.sealed);

        let snap_txg = client.snap_create(&mut sys, "s1").expect("SNAP_CREATE failed");
        assert!(snap_txg >= 2);
        let mut sbuf = [0u8; 256];
        let slen = client.snap_list_raw(&mut sys, &mut sbuf).expect("SNAP_LIST failed");
        let mut sr = WireReader::new(&sbuf[..slen]);
        assert_eq!(sr.read_u16(), Some(1));
        assert_eq!(decode_snap_record(&mut sr).unwrap().name, "s1");

        client.rollback(&mut sys, "s1").expect("ROLLBACK failed");

        let info = client.info(&mut sys).expect("INFO failed");
        assert_eq!(info.object_count, 1);
        assert_eq!(info.snapshot_count, 1);
        assert_eq!(info.cached_sealed_maps, 1);

        let mut dbuf = [0u8; 256];
        let dlen = client.describe(&mut sys, &mut dbuf).expect("DESCRIBE failed");
        let dtext = core::str::from_utf8(&dbuf[..dlen]).unwrap();
        assert!(dtext.contains(STORE_SVC_PROTOCOL));

        // Chunked >4 KiB PUT (12 KiB across 3 slab chunks) + get_vec + large-slice get!
        let large_payload: Vec<u8> = (0..12_288usize).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        let big_id = client
            .put(&mut sys, "large.bin", &[("kind", "stream")], &large_payload)
            .expect("chunked PUT >4KiB failed");
        assert!(big_id >= 2);

        let fetched = client
            .get_vec(&mut sys, "large.bin", 64 * 1024)
            .expect("get_vec >4KiB failed");
        assert_eq!(fetched, large_payload);

        // Verify max_len cap on get_vec.
        let partial = client
            .get_vec(&mut sys, "large.bin", 5000)
            .expect("get_vec capped failed");
        assert_eq!(partial, &large_payload[..5000]);

        // Verify large-slice `get()` seamlessly uses chunked reads without 4 KiB truncation.
        let mut big_out = vec![0u8; 16_384];
        let big_n = client
            .get(&mut sys, "large.bin", &mut big_out)
            .expect("large get failed");
        assert_eq!(big_n, large_payload.len());
        assert_eq!(&big_out[..big_n], large_payload.as_slice());

        // Scoped PUT/GET, ObjId GET/META/DELETE, and FIND_AMBIGUOUS loopback verification!
        let sshd_cfg = client
            .put_scoped(&mut sys, "sshd", "config", "config", &[("schema", "1")], b"port=22")
            .expect("PUT_SCOPED sshd");
        let httpd_cfg = client
            .put_scoped(&mut sys, "httpd", "config", "config", &[("schema", "1")], b"port=80")
            .expect("PUT_SCOPED httpd");
        let proj_notes = client
            .put_scoped_in_space(&mut sys, "alice", "myproject", "doc", "config", &[], b"proj")
            .expect("PUT_SCOPED space");
        assert_ne!(sshd_cfg, httpd_cfg);
        assert_ne!(httpd_cfg, proj_notes);

        let mut s_out = [0u8; 64];
        let sn = client
            .get_scoped(&mut sys, "sshd", "config", "config", &mut s_out)
            .expect("GET_SCOPED sshd");
        assert_eq!(&s_out[..sn], b"port=22");

        let sn2 = client
            .get_scoped_in_space(&mut sys, "alice", "myproject", "doc", "config", &mut s_out)
            .expect("GET_SCOPED space");
        assert_eq!(&s_out[..sn2], b"proj");

        let bn = client
            .get_by_id(&mut sys, httpd_cfg, &mut s_out)
            .expect("GET_BY_ID");
        assert_eq!(&s_out[..bn], b"port=80");

        let mut mbuf = [0u8; 256];
        let mlen = client
            .meta_by_id_raw(&mut sys, httpd_cfg, &mut mbuf)
            .expect("META_BY_ID");
        let mut mr = WireReader::new(&mbuf[..mlen]);
        let mhdr = decode_obj_record_header(&mut mr).unwrap();
        assert_eq!(mhdr.id, httpd_cfg);
        assert_eq!(mhdr.name, "config");

        let mut amb_buf = [0u8; 512];
        let (amb_len, total) = client
            .find_ambiguous_raw(&mut sys, "config", &mut amb_buf)
            .expect("FIND_AMBIGUOUS");
        assert_eq!(total, 3);
        let mut ar = WireReader::new(&amb_buf[..amb_len]);
        assert_eq!(ar.read_u16(), Some(3));
        let c1 = decode_candidate_record(&mut ar).unwrap();
        let c2 = decode_candidate_record(&mut ar).unwrap();
        let c3 = decode_candidate_record(&mut ar).unwrap();
        assert_eq!((c1.owner, c2.owner, c3.owner), ("sshd", "httpd", "alice"));
        assert_eq!(c3.space, "myproject");

        client
            .delete_by_id(&mut sys, proj_notes)
            .expect("DELETE_BY_ID");
        let (_, total_after) = client
            .find_ambiguous_raw(&mut sys, "config", &mut amb_buf)
            .expect("FIND_AMBIGUOUS after delete");
        assert_eq!(total_after, 2);

        client.shutdown_service(&mut sys).expect("SHUTDOWN failed");
        srv_thread.join().unwrap();
        assert!(shutdown_seen.load(Ordering::Acquire));

        let _ = sys_cons.pop_sqe();
    }
}
