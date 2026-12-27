#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process `cairn-store` service (`store-svc`, protocol `cairn.store.v1`).
//!
//! Runs at `TrustTier::System` in its own isolated `VSpace` and hardware `IommuDomain`,
//! opening VirtIO-PCI block device #2 (falling back cleanly to an in-memory block volume if
//! disk #2 is absent) and serving SPSC object-store RPCs (`INFO`, `GET`, `PUT`, `QUERY`,
//! `SEAL`, `DELETE`, `SNAP_CREATE`, `SNAP_LIST`, `ROLLBACK`, `MAP_SEALED`, `SHUTDOWN`,
//! `SVC_OP_DESCRIBE`).
//!
//! For sealed immutable objects, `MAP_SEALED` allocates a page-aligned `MemoryObject` once,
//! caches it in memory, attenuates a read-only (`cap_rights::READ | cap_rights::MAP`) child
//! capability via `OP_CAP_SEND` escrow, and replies with its byte length so callers can map
//! sealed objects zero-copy read-only with `OP_MEM_MAP(va = 0)`.

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::ptr;

use cairn_abi::{ClockVdsoPage, ErrorDetail, ErrorKind, ErrorSubsys, cap_rights, iommu_kind};
use cairn_fs::{BlockDevice, BlockReader, SECTOR_SIZE, VirtioBlkDriver, virtio::DMA_LEN};
use cairn_rt::{
    CapId, Cqe, PAGE_SIZE, Sqe, SystemRing, UserBootstrap, errno, opcode, sqe_clock_vdso_map,
    sqe_flags,
};
use cairn_std::DemandZeroHeap;
use cairn_store::{
    AutoMetaContext, CairnStore, ERR_AMBIGUOUS, ObjId, ObjMeta, PolicyMode, ScopedCandidate,
    SnapshotInfo, StoreStats, is_reserved_sys_key, is_valid_space,
};
use cairn_svc::store_svc::{
    SEALED_MAP_RIGHTS, STORE_INFO_SIZE, STORE_MAX_STAGED_PUT_BYTES,
    STORE_RESP_SLOT_IDX, STORE_SVC_PROTOCOL, STORE_SVC_SHUTDOWN_MARKER, StoreSvcInfo,
    decode_append_req, decode_kv_pair, decode_name_req, decode_put_begin_req_header,
    decode_put_req_header, decode_scoped_key_req, decode_scoped_put_req_header,
    decode_tag_edit_req_header, encode_candidate_record, encode_obj_record, encode_snap_record,
    store_svc_op,
};
use cairn_svc::{
    DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE, ServerAction,
    TextWriter, WireReader, WireWriter,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const BAR_MAP_BASE_VA: u64 = 0x0000_0000_0700_0000;
const DMA_VA: u64 = 0x0000_0000_0A00_0000;
const DMA_IOVA: u64 = 0x0000_0000_2600_0000;
const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 16 * 1024 * 1024;

const STORE_DISK_INDEX: usize = 2;
const RAM_FALLBACK_SECTORS: usize = 1024; // 512 KiB (128 x 4 KiB blocks >= MIN_VOLUME_BLOCKS=64)
const MAX_SEALED_CACHE: usize = 32;
const MAX_MEM_ALLOC_PAGES: usize = 512;

const SYS_UD_DOORBELL_BASE: u64 = 0x5705_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0B00;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

fn iommu_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "SMMUv3",
        iommu_kind::INTEL_VTD => "VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V",
        _ => "identity",
    }
}

/// In-memory `BlockDevice` fallback used when VirtIO block disk #2 is absent.
struct RamBlockDevice {
    sectors: Vec<[u8; SECTOR_SIZE]>,
}

impl RamBlockDevice {
    fn new(sector_count: usize) -> Self {
        Self {
            sectors: vec![[0u8; SECTOR_SIZE]; sector_count],
        }
    }
}

impl BlockReader for RamBlockDevice {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        let idx = usize::try_from(lba).map_err(|_| errno::ERR_INVAL)?;
        let src = self.sectors.get(idx).ok_or(errno::ERR_INVAL)?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

impl BlockDevice for RamBlockDevice {
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        let idx = usize::try_from(lba).map_err(|_| errno::ERR_INVAL)?;
        let dst = self.sectors.get_mut(idx).ok_or(errno::ERR_INVAL)?;
        dst.copy_from_slice(buf);
        Ok(())
    }

    fn sector_count(&self) -> u64 {
        self.sectors.len() as u64
    }
}

enum StoreBackend {
    Disk(CairnStore<VirtioBlkDriver>),
    Ram(CairnStore<RamBlockDevice>),
}

impl StoreBackend {
    fn iommu_kind(&self) -> u32 {
        match self {
            Self::Disk(s) => s.block_device().iommu_kind(),
            Self::Ram(_) => iommu_kind::IDENTITY_FALLBACK,
        }
    }

    fn backend_label(&self) -> &'static str {
        match self {
            Self::Disk(_) => "virtio-blk (disk 2)",
            Self::Ram(_) => "ram-fallback",
        }
    }

    fn stats(&self) -> StoreStats {
        match self {
            Self::Disk(s) => s.stats(),
            Self::Ram(s) => s.stats(),
        }
    }

    fn resolve_id(&self, name: &str) -> Result<ObjId, i64> {
        let matches = self.find_all_by_name(name);
        match matches.len() {
            1 => return Ok(matches[0].id),
            n if n > 1 => return Err(ERR_AMBIGUOUS),
            _ => {}
        }
        if let Some(raw_id) = name.strip_prefix('#')
            && let Ok(id) = raw_id.parse::<u64>()
            && self.meta(id).is_ok()
        {
            return Ok(id);
        }
        Err(errno::ERR_INVAL)
    }

    fn find_all_by_name(&self, name: &str) -> Vec<&ObjMeta> {
        match self {
            Self::Disk(s) => s.find_all_by_name(name),
            Self::Ram(s) => s.find_all_by_name(name),
        }
    }

    fn find_candidates_by_name(&self, name: &str) -> Vec<ScopedCandidate> {
        match self {
            Self::Disk(s) => s.find_candidates_by_name(name),
            Self::Ram(s) => s.find_candidates_by_name(name),
        }
    }

    fn find_scoped_in_space(
        &self,
        owner: &str,
        space: Option<&str>,
        kind: &str,
        name: &str,
    ) -> Option<&ObjMeta> {
        match self {
            Self::Disk(s) => s.find_scoped_in_space(owner, space, kind, name),
            Self::Ram(s) => s.find_scoped_in_space(owner, space, kind, name),
        }
    }

    fn resolve_scoped(
        &self,
        owner: &str,
        space: Option<&str>,
        kind: &str,
        name: &str,
    ) -> Result<ObjId, i64> {
        let norm_space = space.filter(|s| !s.is_empty());
        if !kind.is_empty() {
            return self
                .find_scoped_in_space(owner, norm_space, kind, name)
                .map(|m| m.id)
                .ok_or(errno::ERR_INVAL);
        }
        let matches: Vec<&ObjMeta> = self
            .find_all_by_name(name)
            .into_iter()
            .filter(|m| m.owner() == Some(owner) && m.space() == norm_space)
            .collect();
        match matches.len() {
            0 => Err(errno::ERR_INVAL),
            1 => Ok(matches[0].id),
            _ => Err(ERR_AMBIGUOUS),
        }
    }

    fn meta(&self, id: ObjId) -> Result<&ObjMeta, i64> {
        match self {
            Self::Disk(s) => s.meta(id),
            Self::Ram(s) => s.meta(id),
        }
    }

    fn read_all(&mut self, id: ObjId) -> Result<Vec<u8>, i64> {
        match self {
            Self::Disk(s) => s.read_all(id),
            Self::Ram(s) => s.read_all(id),
        }
    }

    fn put_with_context(
        &mut self,
        ctx: &AutoMetaContext<'_>,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
        mode: PolicyMode,
    ) -> Result<ObjId, i64> {
        match self {
            Self::Disk(s) => s.put_with_context(ctx, name, tags, data, mode),
            Self::Ram(s) => s.put_with_context(ctx, name, tags, data, mode),
        }
    }

    fn append_with_ts(&mut self, id: ObjId, data: &[u8], now_ns: u64) -> Result<(), i64> {
        match self {
            Self::Disk(s) => s.append_with_ts(id, data, now_ns),
            Self::Ram(s) => s.append_with_ts(id, data, now_ns),
        }
    }

    fn edit_tags(
        &mut self,
        id: ObjId,
        adds: &[(&str, &str)],
        removes: &[(&str, &str)],
    ) -> Result<(), i64> {
        match self {
            Self::Disk(s) => s.edit_tags(id, adds, removes),
            Self::Ram(s) => s.edit_tags(id, adds, removes),
        }
    }

    fn query(&self, filters: &[(&str, &str)]) -> Vec<ObjMeta> {
        match self {
            Self::Disk(s) => s.query(filters),
            Self::Ram(s) => s.query(filters),
        }
    }

    fn seal(&mut self, id: ObjId) -> Result<(), i64> {
        match self {
            Self::Disk(s) => s.seal(id),
            Self::Ram(s) => s.seal(id),
        }
    }

    fn unseal(&mut self, id: ObjId) -> Result<(), i64> {
        match self {
            Self::Disk(s) => s.unseal(id),
            Self::Ram(s) => s.unseal(id),
        }
    }

    fn delete(&mut self, id: ObjId) -> Result<(), i64> {
        match self {
            Self::Disk(s) => s.delete(id),
            Self::Ram(s) => s.delete(id),
        }
    }

    fn snapshot(&mut self, label: &str) -> Result<u64, i64> {
        match self {
            Self::Disk(s) => s.snapshot(label),
            Self::Ram(s) => s.snapshot(label),
        }
    }

    fn list_snapshots(&self) -> Vec<SnapshotInfo> {
        match self {
            Self::Disk(s) => s.list_snapshots(),
            Self::Ram(s) => s.list_snapshots(),
        }
    }

    fn rollback(&mut self, label: &str) -> Result<(), i64> {
        match self {
            Self::Disk(s) => s.rollback(label),
            Self::Ram(s) => s.rollback(label),
        }
    }

    fn shutdown(self, sys: &mut SystemRing, next_ud: &mut u64) -> Result<(), i64> {
        match self {
            Self::Disk(s) => s.into_inner().shutdown_and_unmap(sys, next_ud),
            Self::Ram(_) => Ok(()),
        }
    }
}

/// Cached page-aligned `MemoryObject` backing a sealed immutable object for zero-copy grants.
struct SealedMapEntry {
    obj_id: ObjId,
    generation: u64,
    mem_cap: CapId,
    byte_len: usize,
    num_pages: usize,
}

/// Active multi-chunk staged write created by `store_svc_op::PUT_BEGIN`.
struct StagedPut {
    id: u64,
    name: String,
    tags: Vec<(String, String)>,
    expected_len: usize,
    data: Vec<u8>,
}

/// Authenticated peer identity bound to this SPSC channel.
struct ClientIdentity {
    owner: String,
    tier: &'static str,
    is_admin: bool,
}

impl ClientIdentity {
    /// Resolves an authenticated [`AutoMetaContext`] for a write request.
    ///
    /// Non-admin clients NEVER control `owner` or `default_tier`; only an Admin peer
    /// (such as the `init` supervisor) may stamp objects on behalf of a named service/owner.
    fn resolve_auto_ctx<'a>(
        &'a self,
        requested_owner: Option<&'a str>,
        default_space: Option<&'a str>,
        now_ns: u64,
    ) -> AutoMetaContext<'a> {
        let owner = if self.is_admin {
            match requested_owner {
                Some(o) if !o.is_empty() => o,
                _ => self.owner.as_str(),
            }
        } else {
            self.owner.as_str()
        };
        let mut ctx = AutoMetaContext::new(owner, now_ns, self.tier, false);
        if let Some(sp) = default_space
            && !sp.is_empty()
        {
            ctx = ctx.with_space(sp);
        }
        ctx
    }
}

struct StoreState {
    backend: Option<StoreBackend>,
    endpoint_cap: CapId,
    clock_vdso: Option<&'static ClockVdsoPage>,
    fallback_clock_ns: u64,
    client: ClientIdentity,
    sealed_cache: Vec<SealedMapEntry>,
    /// Single-object streaming read cache `(obj_id, generation, payload)` eliminating
    /// O(N^2) full-extent disk re-reads during chunked `GET_CHUNK` / `GET_BY_ID` transfers.
    last_read_cache: Option<(ObjId, u64, Vec<u8>)>,
    staged_put: Option<StagedPut>,
    next_stage_id: u64,
    next_ud: u64,
    requests_served: u64,
}

impl StoreState {
    /// Reads monotonic nanoseconds from the kernel-mapped read-only `ClockVdsoPage`,
    /// falling back to a monotonic local counter if vDSO direct timing is unavailable.
    fn now_ns(&mut self) -> u64 {
        if let Some(vdso) = self.clock_vdso
            && let Some(ns) = vdso.read_mono_ns()
            && ns > 0
        {
            if ns > self.fallback_clock_ns {
                self.fallback_clock_ns = ns;
            }
            return ns;
        }
        self.fallback_clock_ns = self.fallback_clock_ns.saturating_add(1);
        self.fallback_clock_ns
    }
    fn revoke_cap(&mut self, sys: &mut SystemRing, cap: CapId) {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_REVOKE,
            cap_or_grant: cap.raw(),
            flags: sqe_flags::FORCE_CASCADE,
            user_data: bump_ud(&mut self.next_ud),
            ..Sqe::default()
        });
    }

    fn clear_sealed_cache(&mut self, sys: &mut SystemRing) {
        self.last_read_cache = None;
        let entries = core::mem::take(&mut self.sealed_cache);
        for entry in entries {
            self.revoke_cap(sys, entry.mem_cap);
        }
    }

    /// Reads a slice `[offset..offset+dst.len())` of `(obj_id, generation)`, populating
    /// `last_read_cache` once per object so multi-chunk streaming reads do O(1) disk I/O.
    fn read_chunk_cached(
        &mut self,
        obj_id: ObjId,
        generation: u64,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<usize, i64> {
        let hit = self
            .last_read_cache
            .as_ref()
            .is_some_and(|(cid, cgen, _)| *cid == obj_id && *cgen == generation);
        if !hit {
            let data = match self.backend.as_mut() {
                Some(b) => b.read_all(obj_id)?,
                None => return Err(errno::ERR_INVAL),
            };
            self.last_read_cache = Some((obj_id, generation, data));
        }
        let Some((_, _, ref data)) = self.last_read_cache else {
            return Err(errno::ERR_INVAL);
        };
        if offset >= data.len() || dst.is_empty() {
            return Ok(0);
        }
        let avail = data.len() - offset;
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&data[offset..offset + n]);
        Ok(n)
    }

    /// Evicts and revokes any cached zero-copy `MAP_SEALED` capability for `obj_id` so
    /// all active read-only readers are atomically unmapped before `obj_id` is unsealed.
    fn evict_sealed_cache_for_obj(&mut self, sys: &mut SystemRing, obj_id: ObjId) {
        let mut stale_caps = Vec::new();
        self.sealed_cache.retain(|entry| {
            if entry.obj_id == obj_id {
                stale_caps.push(entry.mem_cap);
                false
            } else {
                true
            }
        });
        for cap in stale_caps {
            self.revoke_cap(sys, cap);
        }
    }

    /// Revalidates cached sealed objects after a snapshot rollback, revoking any invalidated caps.
    fn prune_sealed_cache_after_rollback(&mut self, sys: &mut SystemRing) {
        self.last_read_cache = None;
        let mut stale_caps = Vec::new();
        let backend = self.backend.as_ref();
        self.sealed_cache.retain(|entry| {
            let still_valid = backend
                .and_then(|b| b.meta(entry.obj_id).ok())
                .is_some_and(|m| m.sealed && m.generation == entry.generation);
            if !still_valid {
                stale_caps.push(entry.mem_cap);
            }
            still_valid
        });
        for cap in stale_caps {
            self.revoke_cap(sys, cap);
        }
    }

    /// Allocates (or fetches from cache) a page-aligned `MemoryObject` containing the immutable
    /// bytes of sealed object `name`, and escrows a read-only (`READ | MAP`) child cap to the
    /// caller via `OP_CAP_SEND`.
    fn handle_map_sealed(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        seq_token: u64,
    ) -> Result<(usize, u32, usize), i64> {
        if self.endpoint_cap == CapId::INVALID || self.endpoint_cap.raw() == 0 {
            return Err(errno::ERR_BADCAP);
        }

        let (obj_id, generation) = {
            let backend = self.backend.as_ref().ok_or(errno::ERR_INVAL)?;
            let id = backend.resolve_id(name)?;
            let meta = backend.meta(id)?;
            if !meta.sealed {
                return Err(errno::ERR_PERM);
            }
            (id, meta.generation)
        };

        // Fast path: reuse cached immutable MemoryObject with zero disk I/O and zero copy.
        let cached = self
            .sealed_cache
            .iter()
            .find(|e| e.obj_id == obj_id && e.generation == generation)
            .map(|e| (e.mem_cap, e.byte_len, e.num_pages));

        let (mem_cap, byte_len, num_pages) = if let Some(hit) = cached {
            hit
        } else {
            let data = {
                let backend = self.backend.as_mut().ok_or(errno::ERR_INVAL)?;
                backend.read_all(obj_id)?
            };
            let byte_len = data.len();
            let num_pages = byte_len.div_ceil(PAGE_SIZE).max(1);
            if num_pages > MAX_MEM_ALLOC_PAGES {
                return Err(errno::ERR_OVERFLOW);
            }

            // 1. Allocate zeroed page-aligned MemoryObject billed to store-svc's quota.
            let alloc_cqe = sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_ALLOC,
                cap_or_grant: CapId::SELF_QUOTA.raw(),
                user_data: bump_ud(&mut self.next_ud),
                args: [num_pages as u64, 0, 0, 0],
                ..Sqe::default()
            })?;
            if alloc_cqe.result < 0 {
                return Err(alloc_cqe.result);
            }
            let mem_cap = CapId(alloc_cqe.result as u32);

            // 2. Map RW transiently via auto-VMA (`dst_va = 0`) to populate immutable payload once.
            let map_cqe = sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_MAP,
                cap_or_grant: mem_cap.raw(),
                user_data: bump_ud(&mut self.next_ud),
                args: [
                    CapId::SELF_DOMAIN.raw() as u64,
                    0,
                    (cap_rights::READ | cap_rights::WRITE) as u64,
                    (num_pages as u64) << 32,
                ],
                ..Sqe::default()
            })?;
            if map_cqe.result < 0 {
                self.revoke_cap(sys, mem_cap);
                return Err(map_cqe.result);
            }
            let tmp_va = map_cqe.aux64;
            let mapped_bytes = map_cqe.result as u64;

            if byte_len > 0 {
                unsafe {
                    ptr::copy_nonoverlapping(data.as_ptr(), tmp_va as *mut u8, byte_len);
                }
            }

            // 3. Unmap the transient RW mapping so store-svc holds no writable alias.
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: bump_ud(&mut self.next_ud),
                args: [tmp_va, mapped_bytes, 0, 0],
                ..Sqe::default()
            });

            // 4. Evict oldest cache entry if full, then record immutable MemoryObject.
            if self.sealed_cache.len() >= MAX_SEALED_CACHE {
                let evicted = self.sealed_cache.remove(0);
                self.revoke_cap(sys, evicted.mem_cap);
            }
            self.sealed_cache.push(SealedMapEntry {
                obj_id,
                generation,
                mem_cap,
                byte_len,
                num_pages,
            });
            (mem_cap, byte_len, num_pages)
        };

        // 5. Attenuate strictly to READ | MAP and transfer to caller via OP_CAP_SEND escrow.
        let send_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: self.endpoint_cap.raw(),
            user_data: bump_ud(&mut self.next_ud),
            args: [
                mem_cap.raw() as u64,
                SEALED_MAP_RIGHTS as u64,
                seq_token,
                0,
            ],
            ..Sqe::default()
        })?;
        if send_cqe.result < 0 {
            return Err(send_cqe.result);
        }
        let grant_id = send_cqe.result as u32;
        Ok((byte_len, grant_id, num_pages))
    }
}

fn write_describe(dst: &mut [u8], state: &StoreState) -> usize {
    let mut w = TextWriter::new(dst);
    w.write_str("service  : store-svc\n");
    w.write_str("protocol : ");
    w.write_str(STORE_SVC_PROTOCOL);
    w.write_str("\n");
    w.write_str(
        "ops      : INFO(1) GET(2) PUT(3) QUERY(4) SEAL(5) DELETE(6) SNAP_CREATE(7) SNAP_LIST(8) ROLLBACK(9) MAP_SEALED(10) SHUTDOWN(11) APPEND(12) TAG_EDIT(13) GET_CHUNK(14) PUT_BEGIN(15) PUT_CHUNK(16) PUT_COMMIT(17) UNSEAL(18) PUT_SCOPED(19) GET_SCOPED(20) GET_BY_ID(21) META_BY_ID(22) DELETE_BY_ID(23) FIND_AMBIGUOUS(24) DESCRIBE(65535)\n",
    );
    if let Some(backend) = state.backend.as_ref() {
        let stats = backend.stats();
        w.write_str("backend  : ");
        w.write_str(backend.backend_label());
        w.write_str("\niommu    : ");
        w.write_str(iommu_name(backend.iommu_kind()));
        w.write_str("\nobjects  : ");
        w.write_u64(stats.object_count as u64);
        w.write_str("\nsnaps    : ");
        w.write_u64(stats.snapshot_count as u64);
        w.write_str("\nsealed_ro: ");
        w.write_u64(state.sealed_cache.len() as u64);
    } else {
        w.write_str("backend  : offline");
    }
    w.write_str("\nrequests : ");
    w.write_u64(state.requests_served);
    w.write_str("\n");
    w.written()
}

fn open_store_backend(sys: &mut SystemRing, next_ud: &mut u64) -> Option<StoreBackend> {
    if let Ok(drv) = VirtioBlkDriver::probe_nth(
        sys,
        next_ud,
        STORE_DISK_INDEX,
        BAR_MAP_BASE_VA,
        DMA_VA,
        DMA_IOVA,
    ) {
        if let Ok(store) = CairnStore::open_or_format(drv) {
            return Some(StoreBackend::Disk(store));
        }
    }

    let ram = RamBlockDevice::new(RAM_FALLBACK_SECTORS);
    CairnStore::format(ram).ok().map(StoreBackend::Ram)
}

fn store_error_cqe(srv: &mut RpcServer, user_data: u64, op: &str, name: &str, code: i64) -> Cqe {
    let (kind, summary, hint) = match code {
        ERR_AMBIGUOUS => (
            ErrorKind::Ambiguous,
            alloc::format!("{op}: object name matches multiple scopes"),
            "disambiguate using owner/kind/name or narrow scope via 'use space=...'",
        ),
        errno::ERR_PERM => (
            ErrorKind::CapDenied,
            alloc::format!("{op}: object is immutably sealed or permission denied"),
            "sealed objects are immutable; unseal with Admin privilege first",
        ),
        errno::ERR_INVAL => (
            ErrorKind::NotFound,
            alloc::format!("{op}: object not found"),
            "run 'store ls' to list available objects in cairn-store",
        ),
        _ => (ErrorKind::from_errno(code), alloc::format!("{op} failed"), ""),
    };
    let mut detail = ErrorDetail::new(ErrorSubsys::Store, kind, code, summary).with_subject(name);
    if !hint.is_empty() {
        detail = detail.with_hint(hint);
    }
    srv.reply_error_detail(user_data, STORE_RESP_SLOT_IDX, &detail)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, 0) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    let mut next_ud: u64 = 1;

    // 1. Initialize lazy demand-zero heap for CairnStore catalogs, extents, and sealed cache.
    if HEAP
        .init_via_system_ring(
            &mut sys,
            HEAP_BASE_VA,
            HEAP_SIZE_BYTES,
            bump_ud(&mut next_ud),
        )
        .is_err()
    {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    // 2. Register a 2-page (8 KiB) DMA region and touch every page before OP_IOMMU_MAP.
    match sys.submit_sync(Sqe {
        opcode: opcode::OP_ANON_RANGE_ADD,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: bump_ud(&mut next_ud),
        args: [DMA_VA, DMA_LEN, 0, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => {}
        _ => RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2),
    }

    let dma_pages = (DMA_LEN as usize) / PAGE_SIZE;
    for page in 0..dma_pages {
        unsafe {
            ptr::write_volatile((DMA_VA + (page * PAGE_SIZE) as u64) as *mut u64, 0);
        }
    }

    // 3. Map the kernel read-only ClockVdsoPage for zero-syscall monotonic timestamps.
    let clock_vdso: Option<&'static ClockVdsoPage> =
        match sys.submit_sync(sqe_clock_vdso_map(0, bump_ud(&mut next_ud))) {
            Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => {
                Some(unsafe { &*(cqe.aux64 as *const ClockVdsoPage) })
            }
            _ => None,
        };

    // 4. Open VirtIO-Blk disk 2 or fall back cleanly to an in-memory CairnStore volume.
    let backend = open_store_backend(&mut sys, &mut next_ud);

    // Bootstrap SPSC peer is the system supervisor (`init`, Admin tier).
    let client = ClientIdentity {
        owner: String::from("system"),
        tier: "admin",
        is_admin: true,
    };

    let mut state = StoreState {
        backend,
        endpoint_cap: CapId(boot.cap_endpoint_cap),
        clock_vdso,
        fallback_clock_ns: 0,
        client,
        sealed_cache: Vec::new(),
        last_read_cache: None,
        staged_put: None,
        next_stage_id: 1,
        next_ud,
        requests_served: 0,
    };

    server.run_loop::<DEFAULT_MAX_BATCH, StoreState>(
        &mut sys,
        active_bitmap,
        &mut state,
        |_st, _idx| {},
        |_st, _sys| {},
        |sqe, slab, inflight| match sqe.opcode {
            store_svc_op::INFO
            | store_svc_op::GET
            | store_svc_op::PUT
            | store_svc_op::QUERY
            | store_svc_op::SEAL
            | store_svc_op::UNSEAL
            | store_svc_op::DELETE
            | store_svc_op::SNAP_CREATE
            | store_svc_op::SNAP_LIST
            | store_svc_op::ROLLBACK
            | store_svc_op::MAP_SEALED
            | store_svc_op::APPEND
            | store_svc_op::TAG_EDIT
            | store_svc_op::GET_CHUNK
            | store_svc_op::PUT_BEGIN
            | store_svc_op::PUT_SCOPED
            | store_svc_op::GET_SCOPED
            | store_svc_op::FIND_AMBIGUOUS => {
                RpcServer::acquire_slab_range(slab, inflight, sqe, true)
            }
            store_svc_op::PUT_CHUNK => {
                RpcServer::acquire_slab_range(slab, inflight, sqe, false)
            }
            _ => errno::OK,
        },
        |op| op == store_svc_op::SHUTDOWN,
        |st, srv, sys, sqe, err| {
            let mut is_shutdown = false;
            let slot_size = srv.slab().slot_size() as usize;

            let reply = match sqe.opcode {
                store_svc_op::INFO => {
                    let cqe = if err != errno::OK || (sqe.len as usize) < STORE_INFO_SIZE {
                        Cqe::simple(sqe.user_data, if err != errno::OK { err } else { errno::ERR_INVAL }, 0)
                    } else if let Some(backend) = st.backend.as_ref() {
                        let stats = backend.stats();
                        let info = StoreSvcInfo {
                            txg: stats.txg,
                            total_blocks: stats.total_blocks,
                            used_blocks: stats.used_blocks,
                            object_count: stats.object_count as u32,
                            snapshot_count: stats.snapshot_count as u32,
                            cached_sealed_maps: st.sealed_cache.len() as u32,
                            iommu_kind: backend.iommu_kind(),
                            checksum_reads: stats.checksum_reads,
                        };
                        let wire = info.to_bytes();
                        if srv.slab_mut().write_from(sqe.slot_idx, sqe.slab_offset, &wire) {
                            Cqe::slab(
                                sqe.user_data,
                                STORE_INFO_SIZE as i64,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    } else {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::GET => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref().and_then(decode_name_req) {
                            Some(name) => {
                                let max_resp = (sqe.args[0] as usize).min(slot_size);
                                let read_res = match st.backend.as_mut() {
                                    Some(b) => b.resolve_id(name).and_then(|id| b.read_all(id)),
                                    None => Err(errno::ERR_INVAL),
                                };
                                match read_res {
                                    Ok(data) => {
                                        let copy_len = data.len().min(max_resp);
                                        if copy_len == 0
                                            || srv.slab_mut().write_from(
                                                STORE_RESP_SLOT_IDX,
                                                0,
                                                &data[..copy_len],
                                            )
                                        {
                                            Cqe::slab(
                                                sqe.user_data,
                                                copy_len as i64,
                                                0,
                                                sqe.slab_slot,
                                                sqe.slab_gen,
                                                STORE_RESP_SLOT_IDX,
                                                data.len().min(u32::MAX as usize) as u32,
                                            )
                                        } else {
                                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                        }
                                    }
                                    Err(e) => store_error_cqe(srv, sqe.user_data, "get", name, e),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::PUT => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref().and_then(decode_put_req_header) {
                            Some((name, tag_count, mut r)) => {
                                let mut tags: Vec<(String, String)> = Vec::new();
                                let mut ok = true;
                                for _ in 0..tag_count {
                                    if let Some((k, v)) = decode_kv_pair(&mut r) {
                                        tags.push((String::from(k), String::from(v)));
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                                match (ok, r.read_bytes16()) {
                                    (true, Some(data)) => {
                                        let now_ns = st.now_ns();
                                        let req_owner = tags
                                            .iter()
                                            .rev()
                                            .find(|(k, _)| k == "owner")
                                            .map(|(_, v)| v.as_str());
                                        let ctx = st.client.resolve_auto_ctx(req_owner, None, now_ns);
                                        let tag_refs: Vec<(&str, &str)> = tags
                                            .iter()
                                            .map(|(k, v)| (k.as_str(), v.as_str()))
                                            .collect();
                                        let put_res = match st.backend.as_mut() {
                                            Some(b) => b.put_with_context(
                                                &ctx,
                                                name,
                                                &tag_refs,
                                                data,
                                                PolicyMode::Strict,
                                            ),
                                            None => Err(errno::ERR_INVAL),
                                        };
                                        match put_res {
                                            Ok(id) => Cqe::simple(sqe.user_data, id as i64, 0),
                                            Err(e) => store_error_cqe(srv, sqe.user_data, "put", name, e),
                                        }
                                    }
                                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::QUERY => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref() {
                            Some(bytes) => {
                                let mut r = WireReader::new(bytes);
                                match r.read_u16() {
                                    Some(fc) => {
                                        let mut filters: Vec<(&str, &str)> = Vec::new();
                                        let mut ok = true;
                                        for _ in 0..fc {
                                            if let Some(pair) = decode_kv_pair(&mut r) {
                                                filters.push(pair);
                                            } else {
                                                ok = false;
                                                break;
                                            }
                                        }
                                        if !ok {
                                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                        } else if let Some(b) = st.backend.as_ref() {
                                            let objs = b.query(&filters);
                                            let max_resp =
                                                (sqe.args[0] as usize).clamp(2, slot_size);
                                            let mut out = vec![0u8; max_resp];
                                            let mut w = WireWriter::new(&mut out);
                                            let _ = w.write_u16(0);
                                            let mut count = 0u16;
                                            for o in &objs {
                                                let name_owned = o
                                                    .name()
                                                    .map(String::from)
                                                    .unwrap_or_else(|| alloc::format!("#{}", o.id));
                                                let tag_refs: Vec<(&str, &str)> = o
                                                    .tags
                                                    .iter()
                                                    .map(|t| (t.key.as_str(), t.val.as_str()))
                                                    .collect();
                                                if !encode_obj_record(
                                                    &mut w,
                                                    o.id,
                                                    &name_owned,
                                                    o.size,
                                                    o.generation,
                                                    o.sealed,
                                                    &tag_refs,
                                                ) {
                                                    break;
                                                }
                                                count = count.saturating_add(1);
                                            }
                                            let _ = w.patch_u16(0, count);
                                            let len = w.finish();
                                            if srv.slab_mut().write_from(
                                                STORE_RESP_SLOT_IDX,
                                                0,
                                                &out[..len],
                                            ) {
                                                Cqe::slab(
                                                    sqe.user_data,
                                                    len as i64,
                                                    0,
                                                    sqe.slab_slot,
                                                    sqe.slab_gen,
                                                    STORE_RESP_SLOT_IDX,
                                                    0,
                                                )
                                            } else {
                                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                            }
                                        } else {
                                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                        }
                                    }
                                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::SEAL => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        let res = match req.as_deref().and_then(decode_name_req) {
                            Some(name) => match st.backend.as_mut() {
                                Some(b) => b
                                    .resolve_id(name)
                                    .and_then(|id| b.seal(id))
                                    .err()
                                    .unwrap_or(errno::OK),
                                None => errno::ERR_INVAL,
                            },
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::UNSEAL => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        let res = match req.as_deref().and_then(decode_name_req) {
                            Some(name) => {
                                let resolved = st
                                    .backend
                                    .as_ref()
                                    .ok_or(errno::ERR_INVAL)
                                    .and_then(|b| b.resolve_id(name));
                                match resolved {
                                    Ok(id) => {
                                        // Revoke all zero-copy MAP_SEALED caps BEFORE unlocking mutation.
                                        st.evict_sealed_cache_for_obj(sys, id);
                                        match st.backend.as_mut() {
                                            Some(b) => b.unseal(id).err().unwrap_or(errno::OK),
                                            None => errno::ERR_INVAL,
                                        }
                                    }
                                    Err(e) => e,
                                }
                            }
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::DELETE => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        let cqe_inner = match req.as_deref().and_then(decode_name_req) {
                            Some(name) => match st.backend.as_mut() {
                                Some(b) => match b.resolve_id(name).and_then(|id| b.delete(id)) {
                                    Ok(()) => {
                                        st.last_read_cache = None;
                                        Cqe::simple(sqe.user_data, errno::OK, 0)
                                    }
                                    Err(e) => {
                                        store_error_cqe(srv, sqe.user_data, "delete", name, e)
                                    }
                                },
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        cqe_inner
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::SNAP_CREATE => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref().and_then(decode_name_req) {
                            Some(label) => match st.backend.as_mut() {
                                Some(b) => match b.snapshot(label) {
                                    Ok(txg) => Cqe::simple(sqe.user_data, txg as i64, 0),
                                    Err(e) => store_error_cqe(srv, sqe.user_data, "snap_create", label, e),
                                },
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::SNAP_LIST => {
                    let cqe = if err != errno::OK || sqe.len < 2 {
                        Cqe::simple(sqe.user_data, if err != errno::OK { err } else { errno::ERR_INVAL }, 0)
                    } else if let Some(b) = st.backend.as_ref() {
                        let snaps = b.list_snapshots();
                        let max_resp = (sqe.len as usize).min(slot_size);
                        let mut out = vec![0u8; max_resp];
                        let mut w = WireWriter::new(&mut out);
                        let _ = w.write_u16(0);
                        let mut count = 0u16;
                        for s in &snaps {
                            if !encode_snap_record(&mut w, &s.name, s.txg, s.object_count as u32) {
                                break;
                            }
                            count = count.saturating_add(1);
                        }
                        let _ = w.patch_u16(0, count);
                        let len = w.finish();
                        if srv.slab_mut().write_from(sqe.slot_idx, sqe.slab_offset, &out[..len]) {
                            Cqe::slab(
                                sqe.user_data,
                                len as i64,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    } else {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::ROLLBACK => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        let res = match req.as_deref().and_then(decode_name_req) {
                            Some(label) => match st.backend.as_mut() {
                                Some(b) => match b.rollback(label) {
                                    Ok(()) => {
                                        st.prune_sealed_cache_after_rollback(sys);
                                        errno::OK
                                    }
                                    Err(e) => e,
                                },
                                None => errno::ERR_INVAL,
                            },
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::MAP_SEALED => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref().and_then(decode_name_req) {
                            Some(name) => {
                                let seq_token = sqe.args[0];
                                match st.handle_map_sealed(sys, name, seq_token) {
                                    Ok((byte_len, grant_id, num_pages)) => Cqe {
                                        user_data: sqe.user_data,
                                        result: byte_len as i64,
                                        flags: 0,
                                        aux32: grant_id,
                                        aux64: num_pages as u64,
                                    },
                                    Err(e) => store_error_cqe(srv, sqe.user_data, "map_sealed", name, e),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::APPEND => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        let now_ns = st.now_ns();
                        let res = match req.as_deref().and_then(decode_append_req) {
                            Some((name, data)) => match st.backend.as_mut() {
                                Some(b) => b
                                    .resolve_id(name)
                                    .and_then(|id| b.append_with_ts(id, data, now_ns))
                                    .err()
                                    .unwrap_or(errno::OK),
                                None => errno::ERR_INVAL,
                            },
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::TAG_EDIT => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref().and_then(decode_tag_edit_req_header) {
                            Some((name, add_count, mut r)) => {
                                let mut adds: Vec<(String, String)> = Vec::new();
                                let mut ok = true;
                                for _ in 0..add_count {
                                    if let Some((k, v)) = decode_kv_pair(&mut r) {
                                        adds.push((String::from(k), String::from(v)));
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                                let mut rems: Vec<(String, String)> = Vec::new();
                                if ok {
                                    if let Some(rem_count) = r.read_u16() {
                                        for _ in 0..rem_count {
                                            if let Some((k, v)) = decode_kv_pair(&mut r) {
                                                rems.push((String::from(k), String::from(v)));
                                            } else {
                                                ok = false;
                                                break;
                                            }
                                        }
                                    } else {
                                        ok = false;
                                    }
                                }
                                if !ok {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                } else if adds.iter().any(|(k, _)| is_reserved_sys_key(k))
                                    || rems.iter().any(|(k, _)| is_reserved_sys_key(k))
                                {
                                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                                } else if adds
                                    .iter()
                                    .any(|(k, v)| k == "space" && !is_valid_space(v))
                                {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                } else if let Some(b) = st.backend.as_mut() {
                                    let edit_res: Result<Vec<(String, String)>, i64> = (|| {
                                        let id = b.resolve_id(name)?;
                                        let add_refs: Vec<(&str, &str)> = adds
                                            .iter()
                                            .map(|(k, v)| (k.as_str(), v.as_str()))
                                            .collect();
                                        let rem_refs: Vec<(&str, &str)> = rems
                                            .iter()
                                            .map(|(k, v)| (k.as_str(), v.as_str()))
                                            .collect();
                                        b.edit_tags(id, &add_refs, &rem_refs)?;
                                        let meta = b.meta(id)?;
                                        Ok(meta
                                            .tags
                                            .iter()
                                            .map(|t| (t.key.clone(), t.val.clone()))
                                            .collect())
                                    })();
                                    match edit_res {
                                        Ok(updated) => {
                                            let max_resp =
                                                (sqe.args[0] as usize).clamp(2, slot_size);
                                            let mut out = vec![0u8; max_resp];
                                            let mut w = WireWriter::new(&mut out);
                                            let refs: Vec<(&str, &str)> = updated
                                                .iter()
                                                .map(|(k, v)| (k.as_str(), v.as_str()))
                                                .collect();
                                            if w.write_kv_list(&refs) {
                                                let len = w.finish();
                                                if srv.slab_mut().write_from(
                                                    STORE_RESP_SLOT_IDX,
                                                    0,
                                                    &out[..len],
                                                ) {
                                                    Cqe::slab(
                                                        sqe.user_data,
                                                        len as i64,
                                                        0,
                                                        sqe.slab_slot,
                                                        sqe.slab_gen,
                                                        STORE_RESP_SLOT_IDX,
                                                        0,
                                                    )
                                                } else {
                                                    Cqe::simple(
                                                        sqe.user_data,
                                                        errno::ERR_INVAL,
                                                        0,
                                                    )
                                                }
                                            } else {
                                                Cqe::simple(
                                                    sqe.user_data,
                                                    errno::ERR_OVERFLOW,
                                                    0,
                                                )
                                            }
                                        }
                                        Err(e) => store_error_cqe(srv, sqe.user_data, "get", name, e),
                                    }
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::GET_CHUNK => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref().and_then(decode_name_req) {
                            Some(name) => {
                                let offset = sqe.args[0];
                                let max_resp = if sqe.args[1] == 0 {
                                    slot_size
                                } else {
                                    (sqe.args[1] as usize).min(slot_size)
                                };
                                let meta_res = match st.backend.as_ref() {
                                    Some(b) => b
                                        .resolve_id(name)
                                        .and_then(|id| b.meta(id).map(|m| (id, m.generation, m.size))),
                                    None => Err(errno::ERR_INVAL),
                                };
                                match meta_res {
                                    Ok((id, generation, total_size)) => {
                                        let total_u32 =
                                            total_size.min(u32::MAX as u64) as u32;
                                        let avail = total_size.saturating_sub(offset) as usize;
                                        let want = avail.min(max_resp);
                                        if want == 0 {
                                            Cqe::slab(
                                                sqe.user_data,
                                                0,
                                                0,
                                                sqe.slab_slot,
                                                sqe.slab_gen,
                                                STORE_RESP_SLOT_IDX,
                                                total_u32,
                                            )
                                        } else {
                                            match srv.slab_mut().slot_slice_mut(
                                                STORE_RESP_SLOT_IDX,
                                                0,
                                                want as u32,
                                            ) {
                                                Some(dst) => {
                                                    match st.read_chunk_cached(
                                                        id,
                                                        generation,
                                                        offset as usize,
                                                        dst,
                                                    ) {
                                                        Ok(n) => Cqe::slab(
                                                            sqe.user_data,
                                                            n as i64,
                                                            0,
                                                            sqe.slab_slot,
                                                            sqe.slab_gen,
                                                            STORE_RESP_SLOT_IDX,
                                                            total_u32,
                                                        ),
                                                        Err(e) => {
                                                            Cqe::simple(sqe.user_data, e, 0)
                                                        }
                                                    }
                                                }
                                                None => Cqe::simple(
                                                    sqe.user_data,
                                                    errno::ERR_INVAL,
                                                    0,
                                                ),
                                            }
                                        }
                                    }
                                    Err(e) => store_error_cqe(srv, sqe.user_data, "get", name, e),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::PUT_BEGIN => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref().and_then(decode_put_begin_req_header) {
                            Some((name, tag_count, mut r)) => {
                                let expected_len = sqe.args[0] as usize;
                                if expected_len > STORE_MAX_STAGED_PUT_BYTES {
                                    Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                                } else {
                                    let mut tags: Vec<(String, String)> = Vec::new();
                                    let mut ok = true;
                                    for _ in 0..tag_count {
                                        if let Some((k, v)) = decode_kv_pair(&mut r) {
                                            tags.push((String::from(k), String::from(v)));
                                        } else {
                                            ok = false;
                                            break;
                                        }
                                    }
                                    if !ok {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    } else {
                                        let stage_id = st.next_stage_id;
                                        st.next_stage_id =
                                            st.next_stage_id.wrapping_add(1).max(1);
                                        st.staged_put = Some(StagedPut {
                                            id: stage_id,
                                            name: String::from(name),
                                            tags,
                                            expected_len,
                                            data: Vec::with_capacity(expected_len),
                                        });
                                        Cqe::simple(sqe.user_data, stage_id as i64, 0)
                                    }
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::PUT_CHUNK => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let stage_id = sqe.args[0];
                        let offset = sqe.args[1] as usize;
                        let chunk_opt = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len);
                        match (st.staged_put.as_mut(), chunk_opt) {
                            (Some(staged), Some(chunk))
                                if staged.id == stage_id && staged.data.len() == offset =>
                            {
                                let next_len = staged.data.len().saturating_add(chunk.len());
                                if next_len > STORE_MAX_STAGED_PUT_BYTES {
                                    st.staged_put = None;
                                    Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                                } else {
                                    staged.data.extend_from_slice(chunk);
                                    Cqe::simple(sqe.user_data, staged.data.len() as i64, 0)
                                }
                            }
                            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::PUT_COMMIT => {
                    let stage_id = sqe.args[0];
                    match st.staged_put.take() {
                        Some(staged)
                            if staged.id == stage_id
                                && (staged.expected_len == 0
                                    || staged.data.len() == staged.expected_len) =>
                        {
                            let now_ns = st.now_ns();
                            let req_owner = staged
                                .tags
                                .iter()
                                .rev()
                                .find(|(k, _)| k == "owner")
                                .map(|(_, v)| v.as_str());
                            let ctx = st.client.resolve_auto_ctx(req_owner, None, now_ns);
                            let tag_refs: Vec<(&str, &str)> = staged
                                .tags
                                .iter()
                                .map(|(k, v)| (k.as_str(), v.as_str()))
                                .collect();
                            let res = match st.backend.as_mut() {
                                Some(b) => b.put_with_context(
                                    &ctx,
                                    &staged.name,
                                    &tag_refs,
                                    &staged.data,
                                    PolicyMode::Strict,
                                ),
                                None => Err(errno::ERR_INVAL),
                            };
                            match res {
                                Ok(id) => Cqe::simple(sqe.user_data, id as i64, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                }

                store_svc_op::PUT_SCOPED => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref().and_then(decode_scoped_put_req_header) {
                            Some((owner, space, kind, name, tag_count, mut r)) => {
                                let mut tags: Vec<(String, String)> = Vec::new();
                                let mut ok = true;
                                for _ in 0..tag_count {
                                    if let Some((k, v)) = decode_kv_pair(&mut r) {
                                        tags.push((String::from(k), String::from(v)));
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                                match (ok, r.read_bytes16()) {
                                    (true, Some(data)) => {
                                        let now_ns = st.now_ns();
                                        let space_opt = if space.is_empty() { None } else { Some(space) };
                                        let ctx = st.client.resolve_auto_ctx(
                                            if owner.is_empty() { None } else { Some(owner) },
                                            space_opt,
                                            now_ns,
                                        );
                                        let mut tag_refs: Vec<(&str, &str)> = tags
                                            .iter()
                                            .filter(|(k, _)| {
                                                (kind.is_empty() || k != "kind")
                                                    && (space_opt.is_none() || k != "space")
                                            })
                                            .map(|(k, v)| (k.as_str(), v.as_str()))
                                            .collect();
                                        if !kind.is_empty() {
                                            tag_refs.push(("kind", kind));
                                        }
                                        if let Some(sp) = space_opt {
                                            tag_refs.push(("space", sp));
                                        }
                                        let put_res = match st.backend.as_mut() {
                                            Some(b) => b.put_with_context(
                                                &ctx,
                                                name,
                                                &tag_refs,
                                                data,
                                                PolicyMode::Strict,
                                            ),
                                            None => Err(errno::ERR_INVAL),
                                        };
                                        match put_res {
                                            Ok(id) => Cqe::simple(sqe.user_data, id as i64, 0),
                                            Err(e) => store_error_cqe(srv, sqe.user_data, "put", name, e),
                                        }
                                    }
                                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::GET_SCOPED => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref().and_then(decode_scoped_key_req) {
                            Some((owner, space, kind, name)) => {
                                let eff_owner = if owner.is_empty() {
                                    st.client.owner.as_str()
                                } else {
                                    owner
                                };
                                let space_opt = if space.is_empty() { None } else { Some(space) };
                                let max_resp = (sqe.args[0] as usize).min(slot_size);
                                let read_res = match st.backend.as_mut() {
                                    Some(b) => b
                                        .resolve_scoped(eff_owner, space_opt, kind, name)
                                        .and_then(|id| b.read_all(id)),
                                    None => Err(errno::ERR_INVAL),
                                };
                                match read_res {
                                    Ok(data) => {
                                        let copy_len = data.len().min(max_resp);
                                        if copy_len == 0
                                            || srv.slab_mut().write_from(
                                                STORE_RESP_SLOT_IDX,
                                                0,
                                                &data[..copy_len],
                                            )
                                        {
                                            Cqe::slab(
                                                sqe.user_data,
                                                copy_len as i64,
                                                0,
                                                sqe.slab_slot,
                                                sqe.slab_gen,
                                                STORE_RESP_SLOT_IDX,
                                                data.len().min(u32::MAX as usize) as u32,
                                            )
                                        } else {
                                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                        }
                                    }
                                    Err(e) => store_error_cqe(srv, sqe.user_data, "get", name, e),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                store_svc_op::GET_BY_ID => {
                    let id = sqe.args[0];
                    let offset = sqe.args[1];
                    let max_resp = if sqe.args[2] == 0 {
                        slot_size
                    } else {
                        (sqe.args[2] as usize).min(slot_size)
                    };
                    let meta_res = match st.backend.as_ref() {
                        Some(b) => b.meta(id).map(|m| (m.generation, m.size)),
                        None => Err(errno::ERR_INVAL),
                    };
                    match meta_res {
                        Ok((generation, total_size)) => {
                            let total_u32 = total_size.min(u32::MAX as u64) as u32;
                            let avail = total_size.saturating_sub(offset) as usize;
                            let want = avail.min(max_resp);
                            if want == 0 {
                                Cqe::slab(
                                    sqe.user_data,
                                    0,
                                    0,
                                    srv.slab().slab_slot(),
                                    srv.slab().slab_gen(),
                                    STORE_RESP_SLOT_IDX,
                                    total_u32,
                                )
                            } else {
                                let slab_slot = srv.slab().slab_slot();
                                let slab_gen = srv.slab().slab_gen();
                                match srv.slab_mut().slot_slice_mut(
                                    STORE_RESP_SLOT_IDX,
                                    0,
                                    want as u32,
                                ) {
                                    Some(dst) => match st.read_chunk_cached(
                                        id,
                                        generation,
                                        offset as usize,
                                        dst,
                                    ) {
                                        Ok(n) => Cqe::slab(
                                            sqe.user_data,
                                            n as i64,
                                            0,
                                            slab_slot,
                                            slab_gen,
                                            STORE_RESP_SLOT_IDX,
                                            total_u32,
                                        ),
                                        Err(e) => store_error_cqe(srv, sqe.user_data, "read_chunk", "", e),
                                    },
                                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                                }
                            }
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                store_svc_op::META_BY_ID => {
                    let id = sqe.args[0];
                    let max_resp = if sqe.args[1] == 0 {
                        slot_size
                    } else {
                        (sqe.args[1] as usize).min(slot_size)
                    };
                    if max_resp < 8 {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if let Some(b) = st.backend.as_ref() {
                        match b.meta(id) {
                            Ok(o) => {
                                let name_owned = o
                                    .name()
                                    .map(String::from)
                                    .unwrap_or_else(|| alloc::format!("#{}", o.id));
                                let tag_refs: Vec<(&str, &str)> = o
                                    .tags
                                    .iter()
                                    .map(|t| (t.key.as_str(), t.val.as_str()))
                                    .collect();
                                let mut out = vec![0u8; max_resp];
                                let mut w = WireWriter::new(&mut out);
                                if encode_obj_record(
                                    &mut w,
                                    o.id,
                                    &name_owned,
                                    o.size,
                                    o.generation,
                                    o.sealed,
                                    &tag_refs,
                                ) {
                                    let len = w.finish();
                                    let slab_slot = srv.slab().slab_slot();
                                    let slab_gen = srv.slab().slab_gen();
                                    if srv.slab_mut().write_from(
                                        STORE_RESP_SLOT_IDX,
                                        0,
                                        &out[..len],
                                    ) {
                                        Cqe::slab(
                                            sqe.user_data,
                                            len as i64,
                                            0,
                                            slab_slot,
                                            slab_gen,
                                            STORE_RESP_SLOT_IDX,
                                            0,
                                        )
                                    } else {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    }
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    } else {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    }
                }

                store_svc_op::DELETE_BY_ID => {
                    let id = sqe.args[0];
                    let res = match st.backend.as_mut() {
                        Some(b) => match b.delete(id) {
                            Ok(()) => {
                                st.last_read_cache = None;
                                errno::OK
                            }
                            Err(e) => e,
                        },
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }

                store_svc_op::FIND_AMBIGUOUS => {
                    let cqe = if err != errno::OK {
                        Cqe::simple(sqe.user_data, err, 0)
                    } else {
                        let req = srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        match req.as_deref().and_then(decode_name_req) {
                            Some(name) => {
                                if let Some(b) = st.backend.as_ref() {
                                    let candidates = b.find_candidates_by_name(name);
                                    let total_matches =
                                        candidates.len().min(u32::MAX as usize) as u32;
                                    let max_resp = (sqe.args[0] as usize).clamp(2, slot_size);
                                    let mut out = vec![0u8; max_resp];
                                    let mut w = WireWriter::new(&mut out);
                                    let _ = w.write_u16(0);
                                    let mut count = 0u16;
                                    for c in &candidates {
                                        if !encode_candidate_record(
                                            &mut w,
                                            c.id,
                                            &c.owner,
                                            &c.space,
                                            &c.kind,
                                            &c.name,
                                        ) {
                                            break;
                                        }
                                        count = count.saturating_add(1);
                                    }
                                    let _ = w.patch_u16(0, count);
                                    let len = w.finish();
                                    if srv.slab_mut().write_from(
                                        STORE_RESP_SLOT_IDX,
                                        0,
                                        &out[..len],
                                    ) {
                                        Cqe::slab(
                                            sqe.user_data,
                                            len as i64,
                                            0,
                                            sqe.slab_slot,
                                            sqe.slab_gen,
                                            STORE_RESP_SLOT_IDX,
                                            total_matches,
                                        )
                                    } else {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    }
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    };
                    if err == errno::OK {
                        let _ = srv.release_slot(sqe.slot_idx);
                    }
                    cqe
                }

                SVC_OP_DESCRIBE => {
                    srv.handle_describe(&sqe, err, DEFAULT_DESCRIBE_MAX_LEN, |dst| {
                        write_describe(dst, st)
                    })
                }

                store_svc_op::SHUTDOWN => {
                    is_shutdown = true;
                    st.staged_put = None;
                    st.last_read_cache = None;
                    st.clear_sealed_cache(sys);
                    let res = match st.backend.take() {
                        Some(b) => match b.shutdown(sys, &mut st.next_ud) {
                            Ok(()) => errno::OK,
                            Err(e) => e,
                        },
                        None => errno::OK,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }

                _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
            };

            st.requests_served = st.requests_served.saturating_add(1);
            if is_shutdown {
                ServerAction::Shutdown(reply)
            } else {
                ServerAction::Reply(reply)
            }
        },
    );

    RpcServer::shutdown_and_park(&mut sys, STORE_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
