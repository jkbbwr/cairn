//! Core `ProcClient` handle, launch inspection, console I/O, and shared transport helpers.

use core::fmt;

use cairn_abi::{CapId, RingProducer, Sqe, errno, opcode};
use cairn_rt::{SlabView, SystemRing, UserBootstrap};

use crate::rpc::RpcClient;

use super::codec::proc_op;
use super::launch::{
    LAUNCH_SLAB_SLOT_IDX, LaunchGrant, LaunchProp, LaunchPropValue, LaunchView, PROC_DATA_SLOT_IDX,
    PROC_REQ_SLOT_IDX,
};
use super::lifecycle::{LifecycleMailbox, lifecycle_mailbox_from_slab};

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// child's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0x90C0_0000_0000_0000;

/// Pre-staged capability escrow grant handed to a launched program in [`LaunchHeader`].

/// Child-side client handle for the `cairn.proc.v1` standalone program protocol.
pub struct ProcClient {
    pub(super) rpc: RpcClient,
    endpoint: CapId,
}

impl ProcClient {
    /// Creates a new [`ProcClient`] over an established peer SPSC ring, shared
    /// `BufferSlab`, peer wakeup `Doorbell`, and capability transfer `CapEndpoint`.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId, endpoint: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
            endpoint,
        }
    }

    /// Constructs a [`ProcClient`] from a child domain's [`UserBootstrap`] descriptor.
    ///
    /// Returns `None` if the domain was not spawned as `SPAWN_ROLE_IPC_PRODUCER`
    /// (`is_producer != 1`) or if the peer ring / shared slab pointers are unpopulated.
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and shared slab virtual
    /// addresses in `boot` must be valid, properly aligned mappings.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 1)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self {
            rpc,
            endpoint: CapId(boot.cap_endpoint_cap),
        })
    }

    /// Returns the capability transfer endpoint associated with this process.
    #[inline]
    pub fn endpoint(&self) -> CapId {
        self.endpoint
    }

    /// Returns a read-only reference to the underlying shared `SlabView`.
    #[inline]
    pub fn slab(&self) -> &SlabView {
        self.rpc.slab()
    }

    /// Borrows the shared [`LifecycleMailbox`] at the tail of `BufferSlab` slot 15, if present.
    #[inline]
    pub fn lifecycle_mailbox(&self) -> Option<&LifecycleMailbox> {
        lifecycle_mailbox_from_slab(self.rpc.slab())
    }

    /// Returns a raw pointer to the shared [`LifecycleMailbox`] at the tail of slot 15
    /// (valid for the lifetime of the mapped process slab) so async runtimes can inspect
    /// lifecycle events lock-free without holding any client lock.
    #[inline]
    pub fn lifecycle_mailbox_ptr(&self) -> Option<*const LifecycleMailbox> {
        self.lifecycle_mailbox().map(|mb| mb as *const LifecycleMailbox)
    }

    /// Parses and returns the launch block view from shared `BufferSlab` slot 15.
    #[inline]
    pub fn launch_view(&self) -> Option<LaunchView<'_>> {
        let slice = self
            .rpc
            .slab()
            .slot_slice(LAUNCH_SLAB_SLOT_IDX, 0, self.rpc.slab().slot_size())?;
        LaunchView::parse(slice)
    }

    /// Returns the `idx`-th launch argument from slab slot 15, if present.
    #[inline]
    pub fn arg(&self, idx: usize) -> Option<&str> {
        self.launch_view()?.arg(idx)
    }

    /// Returns the number of launch arguments in slab slot 15 (0 if no launch block).
    #[inline]
    pub fn argc(&self) -> usize {
        self.launch_view().map_or(0, |v| v.argc())
    }

    /// Returns the launch flags bitmask from slab slot 15 (0 if no launch block).
    #[inline]
    pub fn launch_flags(&self) -> u32 {
        self.launch_view().map_or(0, |v| v.flags())
    }

    /// Returns the number of pre-staged capability grants in slab slot 15.
    #[inline]
    pub fn grant_count(&self) -> usize {
        self.launch_view().map_or(0, |v| v.grant_count())
    }

    /// Returns the `idx`-th pre-staged capability grant from slab slot 15, if present.
    #[inline]
    pub fn grant(&self, idx: usize) -> Option<LaunchGrant> {
        self.launch_view()?.grant(idx)
    }

    /// Returns the number of typed launch properties in slab slot 15.
    #[inline]
    pub fn prop_count(&self) -> usize {
        self.launch_view().map_or(0, |v| v.prop_count())
    }

    /// Returns the `idx`-th typed launch property from slab slot 15, if present.
    #[inline]
    pub fn prop(&self, idx: usize) -> Option<LaunchProp<'_>> {
        self.launch_view()?.prop(idx)
    }

    /// Returns the first typed launch property value matching `key` from slab slot 15.
    #[inline]
    pub fn prop_by_key(&self, key: &str) -> Option<LaunchPropValue<'_>> {
        self.launch_view()?.prop_by_key(key)
    }

    /// Returns the string value of launch property `key` from slab slot 15.
    #[inline]
    pub fn prop_str(&self, key: &str) -> Option<&str> {
        self.launch_view()?.prop_str(key)
    }

    /// Returns the `i64` value of launch property `key` from slab slot 15.
    #[inline]
    pub fn prop_int(&self, key: &str) -> Option<i64> {
        self.launch_view()?.prop_int(key)
    }

    /// Returns the `bool` value of launch property `key` from slab slot 15.
    #[inline]
    pub fn prop_bool(&self, key: &str) -> Option<bool> {
        self.launch_view()?.prop_bool(key)
    }

    /// Returns the [`CapId`] value of launch property `key` from slab slot 15.
    #[inline]
    pub fn prop_cap(&self, key: &str) -> Option<CapId> {
        self.launch_view()?.prop_cap(key)
    }

    /// Borrows this client and `sys` as a [`ProcStdout`] implementing [`core::fmt::Write`].
    #[inline]
    pub fn stdout<'a, 'b>(&'a mut self, sys: &'b mut SystemRing) -> ProcStdout<'a, 'b> {
        ProcStdout { client: self, sys }
    }

    /// Claims a pre-staged capability grant via `OP_CAP_RECV` on `self.endpoint`
    /// into receiver-chosen `dst_slot`, passing `grant.seq_token`.
    pub fn claim_grant(
        &self,
        sys: &mut SystemRing,
        grant: LaunchGrant,
        dst_slot: CapId,
        ud: u64,
    ) -> Result<CapId, i64> {
        if self.endpoint == CapId::INVALID {
            return Err(errno::ERR_BADCAP);
        }
        let cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_RECV,
            cap_or_grant: self.endpoint.raw(),
            user_data: ud,
            args: [
                grant.grant_id as u64,
                dst_slot.raw() as u64,
                grant.seq_token,
                0,
            ],
            ..Sqe::default()
        })?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(CapId(cqe.result as u32))
        }
    }

    /// Writes `bytes` to supervisor stdout via shared `BufferSlab` slot 0 (chunked to
    /// `slab.slot_size()`), returning total bytes written.
    pub fn write_stdout(&mut self, sys: &mut SystemRing, bytes: &[u8]) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let max_chunk = self.rpc.slab().slot_size() as usize;
        if max_chunk == 0 {
            return Err(errno::ERR_INVAL);
        }

        let mut total_written = 0usize;
        for chunk in bytes.chunks(max_chunk) {
            if !self.rpc.slab_mut().write_from(PROC_REQ_SLOT_IDX, 0, chunk) {
                return Err(errno::ERR_INVAL);
            }

            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                proc_op::WRITE_STDOUT,
                ud,
                PROC_REQ_SLOT_IDX,
                0,
                chunk.len() as u32,
                [0; 4],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;

            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.rpc.verify_slab_cqe(&cqe, PROC_REQ_SLOT_IDX)?;

            let written = (cqe.result as usize).min(chunk.len());
            total_written += written;
            if written < chunk.len() {
                break;
            }
        }
        Ok(total_written)
    }

    /// Writes a UTF-8 string slice to supervisor stdout, returning total bytes written.
    #[inline]
    pub fn write_str(&mut self, sys: &mut SystemRing, s: &str) -> Result<usize, i64> {
        self.write_stdout(sys, s.as_bytes())
    }

    /// Non-blocking read of up to `out.len()` bytes from supervisor stdin via slab slot 0,
    /// returning the number of bytes read (`0` if none queued).
    pub fn read_stdin(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let req_len = out.len().min(self.rpc.slab().slot_size() as usize) as u32;
        if req_len == 0
            || self
                .rpc
                .slab()
                .validate_range(PROC_REQ_SLOT_IDX, 0, req_len)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::READ_STDIN,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_REQ_SLOT_IDX)?;

        let count = (cqe.result as usize).min(req_len as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_REQ_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Shared two-slot read helper (`key` in slot 0, response bytes in slot 1, optional byte offset).
    pub(super) fn two_slot_read_at(
        &mut self,
        sys: &mut SystemRing,
        op: u16,
        key: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let key_bytes = key.as_bytes();
        let slot_size = self.rpc.slab().slot_size() as usize;
        if key_bytes.is_empty() || key_bytes.len() > slot_size {
            return Err(errno::ERR_INVAL);
        }
        let dst_max = out.len().min(slot_size) as u32;
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(PROC_REQ_SLOT_IDX, 0, key_bytes)
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            op,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            key_bytes.len() as u32,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, offset, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Shared two-slot write helper (`key` in slot 0, payload in slot 1, mode flags in `args[2]`,
    /// optional byte offset in `args[3]`).
    ///
    /// `mode_flags`: `0` = overwrite/truncate, `1` = append, `2` = write at `offset`.
    pub(super) fn two_slot_write_raw(
        &mut self,
        sys: &mut SystemRing,
        op: u16,
        key: &str,
        data: &[u8],
        mode_flags: u64,
        offset: u64,
    ) -> Result<(), i64> {
        let key_bytes = key.as_bytes();
        let slot_size = self.rpc.slab().slot_size() as usize;
        if key_bytes.is_empty() || key_bytes.len() > slot_size || data.len() > slot_size {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(PROC_REQ_SLOT_IDX, 0, key_bytes)
        {
            return Err(errno::ERR_INVAL);
        }
        if data.is_empty() {
            if self
                .rpc
                .slab()
                .validate_range(PROC_DATA_SLOT_IDX, 0, 0)
                .is_none()
            {
                return Err(errno::ERR_INVAL);
            }
        } else if !self.rpc.slab_mut().write_from(PROC_DATA_SLOT_IDX, 0, data) {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            op,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            key_bytes.len() as u32,
            [
                PROC_DATA_SLOT_IDX as u64,
                data.len() as u64,
                mode_flags,
                offset,
            ],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Shared two-slot write helper (`key` in slot 0, payload in slot 1, `append` flag in `args[2]`).
    pub(super) fn two_slot_write_flags(
        &mut self,
        sys: &mut SystemRing,
        op: u16,
        key: &str,
        data: &[u8],
        append: bool,
    ) -> Result<(), i64> {
        self.two_slot_write_raw(sys, op, key, data, u64::from(append), 0)
    }

    /// Helper: encodes a request payload into `PROC_REQ_SLOT_IDX` (slot 0) via `encode`
    /// and submits `op`, returning `cqe.result` when `>= 0`.
    pub(super) fn store_req_simple(
        &mut self,
        sys: &mut SystemRing,
        op: u16,
        encode: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<i64, i64> {
        let slot_cap = self.rpc.slab().slot_size();
        let req_len = {
            let Some(dst) = self.rpc.slab_mut().slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_cap)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = encode(dst) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self
            .rpc
            .slab_sqe(op, ud, PROC_REQ_SLOT_IDX, 0, req_len, [0; 4]);
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result)
        }
    }



    /// Triggers the `CAIRN TOPPLED` fatal screen test (`mode = 0` kernel, `mode = 1` init).
    /// Requires a `TrustTier::System` SAK admin channel.
    pub fn debug_topple(&mut self, sys: &mut SystemRing, mode: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::DEBUG_TOPPLE,
                user_data: ud,
                args: [mode as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Spawns a concurrent child domain paired with a direct zero-copy SPSC IPC ring mapped
    /// into the caller at `parent_ring_va`, returning [`super::ProcSpawnIpcReply`].
    pub fn proc_spawn_ipc(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        args: &[&str],
        env: &[(&str, &str)],
        parent_ring_va: u64,
    ) -> Result<super::ProcSpawnIpcReply, i64> {
        let slot_cap = self.rpc.slab().slot_size();
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, super::ProcSpawnIpcReply::WIRE_LEN as u32)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let req_len = {
            let Some(dst) = self.rpc.slab_mut().slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_cap)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = super::encode_proc_spawn_req(dst, name, args, env) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::PROC_SPAWN_IPC,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [parent_ring_va, PROC_DATA_SLOT_IDX as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;
        let mut raw = [0u8; super::ProcSpawnIpcReply::WIRE_LEN];
        if (cqe.result as usize) < raw.len()
            || !self.rpc.slab().read_into(PROC_DATA_SLOT_IDX, 0, &mut raw)
        {
            return Err(errno::ERR_INVAL);
        }
        super::ProcSpawnIpcReply::decode(&raw).ok_or(errno::ERR_INVAL)
    }

    /// Waits for (or terminates, when `flags & PROC_WAIT_FLAG_KILL != 0`) an async IPC child
    /// domain created by [`Self::proc_spawn_ipc`], returning `(exit_code, faulted)`.
    pub fn proc_wait_ipc(
        &mut self,
        sys: &mut SystemRing,
        child_handle: u32,
        flags: u64,
    ) -> Result<(i32, bool), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::PROC_WAIT_IPC,
                user_data: ud,
                args: [child_handle as u64, flags, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 && cqe.aux32 == 0 {
            Err(cqe.result)
        } else {
            Ok((cqe.result as i32, (cqe.aux32 & 1) != 0))
        }
    }

    /// Submits a capability or binary-attestation request to `init`'s SAK Inbox
    /// (`proc_op::PERM_REQUEST`), returning `(req_id, initial_state)`.
    pub fn perm_request(
        &mut self,
        sys: &mut SystemRing,
        cap_kind: u16,
        scope: u8,
        target: &str,
        reason: &str,
        binary_sha256: &[u8; 32],
    ) -> Result<(u64, u8), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let encoded_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            crate::perm::encode_perm_req(dst, target, reason, binary_sha256)
                .ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::PERM_REQUEST,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            encoded_len as u32,
            [cap_kind as u64, scope as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok((cqe.result as u64, cqe.aux32 as u8))
        }
    }

    /// Polls the SAK Inbox decision state for `req_id` (`proc_op::PERM_POLL`),
    /// returning `(perm_state, granted_scope)`.
    pub fn perm_poll(&mut self, sys: &mut SystemRing, req_id: u64) -> Result<(u8, u8), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::PERM_POLL,
                user_data: ud,
                args: [req_id, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok((cqe.result as u8, cqe.aux32 as u8))
        }
    }

    /// Queries pending SAK Inbox requests into `out` (`proc_op::SAK_INBOX_LIST`,
    /// requires `TrustTier::System` + `SYS_INSPECT`), returning the encoded byte length.
    ///
    /// Wire payload in `out[..len]`: `count: u16` followed by `count` records decodable via
    /// [`super::decode_sak_inbox_entry`].
    pub fn sak_inbox_list_raw(
        &mut self,
        sys: &mut SystemRing,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let dst_max = (out.len() as u32).min(self.rpc.slab().slot_size());
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::SAK_INBOX_LIST,
            ud,
            PROC_DATA_SLOT_IDX,
            0,
            0,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;
        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Approves or denies a pending SAK Inbox request (`proc_op::SAK_INBOX_DECIDE`,
    /// requires `TrustTier::System` + `SYS_INSPECT`).
    pub fn sak_inbox_decide(
        &mut self,
        sys: &mut SystemRing,
        req_id: u64,
        approve: bool,
        scope: u8,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::SAK_INBOX_DECIDE,
                user_data: ud,
                args: [req_id, u64::from(approve), scope as u64, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Requests a clean OS shutdown with `exit_code` (`proc_op::SHUTDOWN`,
    /// requires `TrustTier::System` + `SYS_INSPECT`).
    pub fn shutdown(&mut self, sys: &mut SystemRing, exit_code: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::SHUTDOWN,
                user_data: ud,
                args: [exit_code as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Notifies the supervisor of clean program termination with `code`.
    pub fn exit(&mut self, sys: &mut SystemRing, code: i64) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::EXIT,
                user_data: ud,
                args: [code as u64, 0, 0, 0],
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

/// [`core::fmt::Write`] adapter over [`ProcClient::write_str`] for `write!`/`writeln!` formatting.
pub struct ProcStdout<'a, 'b> {
    pub client: &'a mut ProcClient,
    pub sys: &'b mut SystemRing,
}

impl<'a, 'b> ProcStdout<'a, 'b> {
    #[inline]
    pub fn new(client: &'a mut ProcClient, sys: &'b mut SystemRing) -> Self {
        Self { client, sys }
    }
}

impl fmt::Write for ProcStdout<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.client
            .write_str(self.sys, s)
            .map(|_| ())
            .map_err(|_| fmt::Error)
    }
}
