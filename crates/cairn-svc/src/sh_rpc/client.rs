//! Client handle for the least-privilege Cairn user shell RPC protocol (`cairn.sh.v1`).

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, errno};
use cairn_rt::{SlabView, SystemRing, UserBootstrap};

use crate::rpc::RpcClient;
use crate::wire::WireWriter;

use super::codec::{
    DEFAULT_IO_SLAB_OFFSET, SH_EXEC_FLAG_CAPTURE_STDOUT, SH_HTTP_FLAG_TLS, SH_NET_INFO_SIZE,
    SH_REQ_SLOT_IDX, SH_RESP_SLOT_IDX, SH_SYS_INFO_SIZE, ShNetInfo, ShSysInfo,
    decode_exec_response, sh_op,
};

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0x5400_0000_0000_0000;


/// Client handle for the least-privilege Cairn user shell RPC protocol (`cairn.sh.v1`).
pub struct ShellRpcClient {
    rpc: RpcClient,
}

impl ShellRpcClient {
    /// Creates a new [`ShellRpcClient`] over an established peer SPSC ring,
    /// shared `BufferSlab`, and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`ShellRpcClient`] from a `TrustTier::User` shell domain's
    /// [`UserBootstrap`] descriptor (`is_producer == 1`).
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and shared slab virtual
    /// addresses in `boot` must be valid, properly aligned mappings.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 2)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self { rpc })
    }

    /// Byte capacity of one shared `BufferSlab` slot (typically 4096 bytes).
    #[inline]
    pub fn slab_slot_size(&self) -> usize {
        self.rpc.slab().slot_size() as usize
    }

    /// Parses the read-only [`crate::proc::LaunchView`] from shared slab slot 15 if populated.
    pub fn launch_view(&self) -> Option<crate::proc::LaunchView<'_>> {
        let slot_size = self.rpc.slab().slot_size();
        let bytes = self
            .rpc
            .slab()
            .slot_slice(crate::proc::LAUNCH_SLAB_SLOT_IDX, 0, slot_size)?;
        crate::proc::LaunchView::parse(bytes)
    }

    /// Helper: encodes request into slot 0 via `encode`, submits `opcode` with `args`,
    /// and returns the raw `Cqe` (erroring on negative `result`).
    fn call_req_simple(
        &mut self,
        sys: &mut SystemRing,
        opcode: u16,
        args: [u64; 4],
        encode: impl FnOnce(&mut WireWriter<'_>) -> bool,
    ) -> Result<Cqe, i64> {
        let slot_cap = self.rpc.slab().slot_size();
        let req_len = {
            let Some(dst) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(SH_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_cap)
            else {
                return Err(errno::ERR_INVAL);
            };
            let mut w = WireWriter::new(dst);
            if !encode(&mut w) {
                return Err(errno::ERR_OVERFLOW);
            }
            w.finish() as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            opcode,
            ud,
            SH_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            args,
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe)
    }

    /// Helper: encodes request into slot 0 via `encode`, submits `opcode` with `args`,
    /// validates the slot-1 response CQE, and copies the response bytes into `out`.
    fn call_req_resp(
        &mut self,
        sys: &mut SystemRing,
        opcode: u16,
        mut args: [u64; 4],
        resp_arg_idx: Option<usize>,
        out: &mut [u8],
        encode: impl FnOnce(&mut WireWriter<'_>) -> bool,
    ) -> Result<usize, i64> {
        let max_resp = out.len().min(self.rpc.slab().slot_size() as usize);
        if max_resp == 0
            || self
                .rpc
                .slab()
                .validate_range(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, max_resp as u32)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        if let Some(idx) = resp_arg_idx {
            args[idx] = max_resp as u64;
        }
        let cqe = self.call_req_simple(sys, opcode, args, encode)?;
        self.rpc.verify_slab_cqe(&cqe, SH_RESP_SLOT_IDX)?;
        let n = (cqe.result as usize).min(max_resp);
        if n > 0
            && !self
                .rpc
                .slab()
                .read_into(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Helper: submits a response-only slab RPC targeting slot 1 and copies reply bytes into `out`.
    fn call_resp_only(
        &mut self,
        sys: &mut SystemRing,
        opcode: u16,
        args: [u64; 4],
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let req_len = out.len().min(self.rpc.slab().slot_size() as usize) as u32;
        if req_len == 0
            || self
                .rpc
                .slab()
                .validate_range(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            opcode,
            ud,
            SH_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            args,
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, SH_RESP_SLOT_IDX)?;
        let n = (cqe.result as usize).min(req_len as usize);
        if n > 0
            && !self
                .rpc
                .slab()
                .read_into(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    // --- Console I/O ---

    /// Writes `bytes` to console output (automatically chunked to slab slot capacity).
    pub fn console_write(&mut self, sys: &mut SystemRing, bytes: &[u8]) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let max_chunk = self.rpc.slab().slot_size() as usize;
        if max_chunk == 0 {
            return Err(errno::ERR_INVAL);
        }
        let mut total = 0usize;
        for chunk in bytes.chunks(max_chunk) {
            if !self
                .rpc
                .slab_mut()
                .write_from(SH_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, chunk)
            {
                return Err(errno::ERR_INVAL);
            }
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                sh_op::CONSOLE_WRITE,
                ud,
                SH_REQ_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                chunk.len() as u32,
                [0; 4],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.rpc.verify_slab_cqe(&cqe, SH_REQ_SLOT_IDX)?;
            let written = (cqe.result as usize).min(chunk.len());
            total += written;
            if written < chunk.len() {
                break;
            }
        }
        Ok(total)
    }

    /// Non-blocking read of up to `out.len()` console input bytes.
    pub fn console_read(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        self.call_resp_only(sys, sh_op::CONSOLE_READ, [0; 4], out)
    }

    /// Parks in the supervisor up to `timeout_ms` waiting for console input, returning
    /// any ready bytes into `out`.
    pub fn console_wait(
        &mut self,
        sys: &mut SystemRing,
        timeout_ms: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        self.call_resp_only(sys, sh_op::CONSOLE_WAIT, [timeout_ms, 0, 0, 0], out)
    }

    // --- Clocks, Basic System Summary, Entropy, Initrd ---

    /// Queries monotonic uptime in nanoseconds.
    pub fn monotonic_ns(&mut self, sys: &mut SystemRing) -> Result<u64, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: sh_op::MONOTONIC_NS,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.aux64)
        }
    }

    /// Queries basic non-privileged system summary ([`ShSysInfo`]).
    pub fn sys_info(&mut self, sys: &mut SystemRing) -> Result<ShSysInfo, i64> {
        let mut buf = [0u8; SH_SYS_INFO_SIZE];
        let n = self.call_resp_only(sys, sh_op::SYS_INFO, [0; 4], &mut buf)?;
        if n < SH_SYS_INFO_SIZE {
            return Err(errno::ERR_INVAL);
        }
        ShSysInfo::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Queries hardware RTC UTC Unix timestamp in seconds (`Ok(None)` if unavailable).
    pub fn wall_clock_unix_secs(&mut self, sys: &mut SystemRing) -> Result<Option<u64>, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: sh_op::WALL_CLOCK,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else if cqe.result > 0 && cqe.aux64 > 0 {
            Ok(Some(cqe.aux64))
        } else {
            Ok(None)
        }
    }

    /// Fills `out` with hardware entropy bytes from the supervisor's VirtIO-RNG service.
    pub fn random_bytes(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        self.call_resp_only(sys, sh_op::RANDOM_BYTES, [0; 4], out)
    }

    /// Fetches the encoded `initrd.tar` file listing into `out`, returning byte length.
    pub fn list_initrd_raw(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::LIST_INITRD, [0; 4], out)
    }

    // --- `/boot` & `/ext4` Filesystem Ops ---

    /// Fetches the encoded directory listing for `path` into `out`, returning byte length.
    pub fn fs_ls_raw(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::FS_LS, [0; 4], Some(0), out, |w| {
            w.write_str16(path)
        })
    }

    /// Reads up to `out.len()` bytes from file `path` (`/boot/...` or `/ext4/...`).
    pub fn fs_cat(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::FS_CAT, [0; 4], Some(0), out, |w| {
            w.write_str16(path)
        })
    }

    /// Creates a directory at `path` under `/ext4/...`.
    pub fn ext4_mkdir(&mut self, sys: &mut SystemRing, path: &str) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::EXT4_MKDIR, [0; 4], |w| w.write_str16(path))?;
        Ok(())
    }

    /// Writes/overwrites a file at `path` under `/ext4/...`.
    pub fn ext4_write(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::EXT4_WRITE, [0; 4], |w| {
            w.write_str16(path) && w.write_bytes16(data)
        })?;
        Ok(())
    }

    /// Removes a file or empty directory at `path` under `/ext4/...`.
    pub fn ext4_rm(&mut self, sys: &mut SystemRing, path: &str) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::EXT4_RM, [0; 4], |w| w.write_str16(path))?;
        Ok(())
    }

    // --- `cairn-store` Queries, CRUD & O(1) CoW Snapshots ---

    /// Queries `cairn-store` objects matching `filters`, transparently paging across slab
    /// windows and writing the combined `[total_count: u16][records...]` into `out`.
    pub fn store_query_raw(
        &mut self,
        sys: &mut SystemRing,
        filters: &[(&str, &str)],
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_cap = self.rpc.slab().slot_size() as usize;
        if out.len() < 2 || slot_cap < 4 {
            return Err(errno::ERR_INVAL);
        }
        let req_len = {
            let Some(dst) = self.rpc.slab_mut().slot_slice_mut(
                SH_REQ_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                slot_cap as u32,
            ) else {
                return Err(errno::ERR_INVAL);
            };
            let mut w = WireWriter::new(dst);
            if !w.write_kv_list(filters) {
                return Err(errno::ERR_OVERFLOW);
            }
            w.finish() as u32
        };

        let mut total_count: u16 = 0;
        let mut out_pos: usize = 2;
        out[0..2].copy_from_slice(&0u16.to_le_bytes());
        let mut cursor: u64 = 0;

        loop {
            let remaining = out.len().saturating_sub(out_pos);
            let page_cap = slot_cap.min(remaining.saturating_add(2));
            if page_cap < 4 {
                break;
            }
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                sh_op::STORE_QUERY,
                ud,
                SH_REQ_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                req_len,
                [page_cap as u64, cursor, 0, 0],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.rpc.verify_slab_cqe(&cqe, SH_RESP_SLOT_IDX)?;
            let len = (cqe.result as usize).min(page_cap);
            if len < 2 {
                return Err(errno::ERR_INVAL);
            }
            let mut hdr = [0u8; 2];
            if !self.rpc.slab().read_into(
                SH_RESP_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                &mut hdr,
            ) {
                return Err(errno::ERR_INVAL);
            }
            let page_count = u16::from_le_bytes(hdr);
            let payload_len = len - 2;
            if payload_len > out.len().saturating_sub(out_pos) {
                break;
            }
            if payload_len > 0
                && !self.rpc.slab().read_into(
                    SH_RESP_SLOT_IDX,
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

    /// Creates or overwrites a named `cairn-store` object, returning its assigned object ID.
    pub fn store_put(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        let cqe = self.call_req_simple(sys, sh_op::STORE_PUT, [0; 4], |w| {
            w.write_str16(name) && w.write_kv_list(tags) && w.write_bytes16(data)
        })?;
        Ok(cqe.result as u64)
    }

    /// Appends `data` to an existing named `cairn-store` object.
    pub fn store_append(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::STORE_APPEND, [0; 4], |w| {
            w.write_str16(name) && w.write_bytes16(data)
        })?;
        Ok(())
    }

    /// Reads the payload of named `cairn-store` object `name` into `out`.
    pub fn store_get(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::STORE_GET, [0; 4], Some(0), out, |w| {
            w.write_str16(name)
        })
    }

    /// Edits tags on a named `cairn-store` object, writing updated `kv_list` into `out`.
    pub fn store_tag_edit_raw(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::STORE_TAG_EDIT, [0; 4], Some(0), out, |w| {
            w.write_str16(name) && w.write_kv_list(add) && w.write_kv_list(remove)
        })
    }

    /// Seals a named `cairn-store` object immutable.
    pub fn store_seal(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::STORE_SEAL, [0; 4], |w| w.write_str16(name))?;
        Ok(())
    }

    /// Deletes a named `cairn-store` object.
    pub fn store_delete(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::STORE_DELETE, [0; 4], |w| w.write_str16(name))?;
        Ok(())
    }

    /// Creates an O(1) CoW `cairn-store` snapshot, returning its `txg`.
    pub fn store_snap_create(&mut self, sys: &mut SystemRing, name: &str) -> Result<u64, i64> {
        let cqe =
            self.call_req_simple(sys, sh_op::STORE_SNAP_CREATE, [0; 4], |w| w.write_str16(name))?;
        Ok(cqe.result as u64)
    }

    /// Fetches the encoded `cairn-store` snapshot list into `out`, returning byte length.
    pub fn store_snap_list_raw(
        &mut self,
        sys: &mut SystemRing,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::STORE_SNAP_LIST, [0; 4], out)
    }

    /// Rolls back `cairn-store` atomically to snapshot `name`.
    pub fn store_rollback(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::STORE_ROLLBACK, [0; 4], |w| w.write_str16(name))?;
        Ok(())
    }

    // --- Networking (`info`, `dns`, `ping`, `http`, `https`) ---

    /// Queries VirtIO-net interface status ([`ShNetInfo`]).
    pub fn net_info(&mut self, sys: &mut SystemRing) -> Result<ShNetInfo, i64> {
        let mut buf = [0u8; SH_NET_INFO_SIZE];
        let n = self.call_resp_only(sys, sh_op::NET_INFO, [0; 4], &mut buf)?;
        if n < SH_NET_INFO_SIZE {
            return Err(errno::ERR_INVAL);
        }
        ShNetInfo::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Resolves `hostname` to an IPv4 address via DNS over UDP/53.
    pub fn net_dns_resolve(
        &mut self,
        sys: &mut SystemRing,
        hostname: &str,
    ) -> Result<[u8; 4], i64> {
        let cqe = self.call_req_simple(sys, sh_op::NET_DNS_RESOLVE, [0; 4], |w| {
            w.write_str16(hostname)
        })?;
        Ok(cqe.aux32.to_be_bytes())
    }

    /// Sends an ICMP Echo Request to `dst_ip` with `seq`, returning RTT in microseconds.
    pub fn net_ping(
        &mut self,
        sys: &mut SystemRing,
        dst_ip: [u8; 4],
        seq: u16,
    ) -> Result<u64, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: sh_op::NET_PING,
                user_data: ud,
                args: [u32::from_be_bytes(dst_ip) as u64, seq as u64, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u64)
        }
    }

    /// Executes an HTTP/1.0 (`use_tls = false`) or TLS 1.3 HTTPS (`use_tls = true`) GET request,
    /// writing up to `out.len()` response bytes into `out`.
    #[allow(clippy::too_many_arguments)]
    pub fn net_http_get(
        &mut self,
        sys: &mut SystemRing,
        dst_ip: [u8; 4],
        port: u16,
        use_tls: bool,
        host_hdr: &str,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let flags = if use_tls { SH_HTTP_FLAG_TLS } else { 0 };
        self.call_req_resp(
            sys,
            sh_op::NET_HTTP_GET,
            [u32::from_be_bytes(dst_ip) as u64, port as u64, flags, 0],
            Some(3),
            out,
            |w| w.write_str16(host_hdr) && w.write_str16(path),
        )
    }

    // --- User-Tier Standalone Program Execution ---

    /// Executes a standalone `TrustTier::User` program with `args` and explicit `launch_env`.
    ///
    /// When `capture_out` is `Some(buf)`, sets [`SH_EXEC_FLAG_CAPTURE_STDOUT`] and copies
    /// captured stdout bytes into `buf`.
    ///
    /// Returns:
    /// - `Ok(None)` if no matching User program exists
    /// - `Ok(Some((exit_code, captured_len)))` if the program ran
    /// - `Err(errno)` if launch failed or was denied
    pub fn exec_user_program(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        args: &[&str],
        launch_env: &[(&str, &str)],
        capture_out: Option<&mut [u8]>,
    ) -> Result<Option<(i64, usize)>, i64> {
        let slot_cap = self.rpc.slab().slot_size() as usize;
        if slot_cap < 16 {
            return Err(errno::ERR_INVAL);
        }
        let flags = if capture_out.is_some() {
            SH_EXEC_FLAG_CAPTURE_STDOUT
        } else {
            0
        };
        let prev_wait = self.rpc.max_wait_iters();
        self.rpc.set_max_wait_iters(u32::MAX);
        let cqe_res = self.call_req_simple(
            sys,
            sh_op::EXEC_USER_PROGRAM,
            [flags, slot_cap as u64, 0, 0],
            |w| {
                let Ok(argc) = u16::try_from(args.len()) else {
                    return false;
                };
                if !w.write_str16(name) || !w.write_u16(argc) {
                    return false;
                }
                for &arg in args {
                    if !w.write_str16(arg) {
                        return false;
                    }
                }
                w.write_kv_list(launch_env)
            },
        );
        self.rpc.set_max_wait_iters(prev_wait);
        let cqe = cqe_res?;
        self.rpc.verify_slab_cqe(&cqe, SH_RESP_SLOT_IDX)?;

        let resp_len = (cqe.result as usize).min(slot_cap);
        let Some(resp_slice) =
            self.rpc
                .slab()
                .slot_slice(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, resp_len as u32)
        else {
            return Err(errno::ERR_INVAL);
        };
        let (found, exit_code, captured) =
            decode_exec_response(resp_slice).ok_or(errno::ERR_INVAL)?;
        if !found {
            return Ok(None);
        }
        let copied = if let Some(dst) = capture_out {
            let n = captured.len().min(dst.len());
            dst[..n].copy_from_slice(&captured[..n]);
            n
        } else {
            0
        };
        Ok(Some((exit_code, copied)))
    }

    // --- SNTP Sync, Service Logs, and `boot.tree` Manifest ---

    /// Synchronizes wall-clock time via SNTP (UDP/123) against `server_ip`, returning
    /// the synchronized Unix timestamp in seconds.
    pub fn net_sntp_sync(&mut self, sys: &mut SystemRing, server_ip: [u8; 4]) -> Result<u64, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: sh_op::NET_SNTP_SYNC,
                user_data: ud,
                args: [u32::from_be_bytes(server_ip) as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.aux64)
        }
    }

    /// Reads up to `max_lines` recent log lines for `service` into `out` encoded as
    /// `(count: u16, line: str16*)`, returning total encoded byte length.
    pub fn read_service_logs_raw(
        &mut self,
        sys: &mut SystemRing,
        service: &str,
        max_lines: usize,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(
            sys,
            sh_op::READ_SERVICE_LOGS,
            [max_lines as u64, 0, 0, 0],
            Some(1),
            out,
            |w| w.write_str16(service),
        )
    }

    /// Fetches the active `boot.tree` supervisor manifest UTF-8 source into `out`.
    ///
    /// Returns `Ok(Some(len))` when present or `Ok(None)` when no `boot.tree` is available.
    pub fn boot_tree_source(
        &mut self,
        sys: &mut SystemRing,
        out: &mut [u8],
    ) -> Result<Option<usize>, i64> {
        let req_len = out.len().min(self.rpc.slab().slot_size() as usize) as u32;
        if req_len == 0
            || self
                .rpc
                .slab()
                .validate_range(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            sh_op::BOOT_TREE_SOURCE,
            ud,
            SH_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, SH_RESP_SLOT_IDX)?;
        if cqe.slab_extra() == 0 && cqe.result == 0 {
            return Ok(None);
        }
        let n = (cqe.result as usize).min(req_len as usize);
        if n > 0
            && !self
                .rpc
                .slab()
                .read_into(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(Some(n))
    }

    // --- Scoped Store Read By ObjId & Live Service Mesh Inspection ---

    /// Reads up to `out.len()` bytes of `cairn-store` object `id`, automatically streaming
    /// across slab-sized chunks via [`sh_op::STORE_GET_BY_ID`].
    pub fn store_get_by_id(
        &mut self,
        sys: &mut SystemRing,
        id: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        if slot_size == 0 {
            return Err(errno::ERR_INVAL);
        }
        if out.is_empty() {
            return Ok(0);
        }
        let mut written = 0usize;
        while written < out.len() {
            let want = (out.len() - written).min(slot_size);
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                sh_op::STORE_GET_BY_ID,
                ud,
                SH_RESP_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                want as u32,
                [id, want as u64, written as u64, 0],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.rpc.verify_slab_cqe(&cqe, SH_RESP_SLOT_IDX)?;
            let copied = (cqe.result as usize).min(want);
            if copied > 0
                && !self.rpc.slab().read_into(
                    SH_RESP_SLOT_IDX,
                    DEFAULT_IO_SLAB_OFFSET,
                    &mut out[written..written + copied],
                )
            {
                return Err(errno::ERR_INVAL);
            }
            written += copied;
            let total = cqe.slab_extra() as usize;
            if copied == 0 || written >= total.min(out.len()) {
                break;
            }
        }
        Ok(written)
    }

    /// Lists active `fs-svc` mounts as formatted UTF-8 text into `out`.
    pub fn fs_list_mounts(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::FS_LIST_MOUNTS, [0; 4], out)
    }

    /// Verifies `log-svc` SHA-256 hash-chained audit trail, writing UTF-8 text into `out`.
    pub fn audit_verify(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::AUDIT_VERIFY, [0; 4], out)
    }

    /// Reads up to `limit` recent audit records from `log-svc` into `out`.
    pub fn audit_tail(
        &mut self,
        sys: &mut SystemRing,
        limit: usize,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::AUDIT_TAIL, [limit as u64, 0, 0, 0], out)
    }

    /// Queries `time-svc` clock status and timezone into `out`.
    pub fn time_status(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::TIME_STATUS, [0; 4], out)
    }

    /// Lists active capability sessions from `session-svc` into `out`.
    pub fn session_list(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::SESSION_LIST, [0; 4], out)
    }

    /// Queries the current principal and active session from `session-svc` into `out`.
    pub fn session_who(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::SESSION_WHO, [0; 4], out)
    }

    /// Locks the current capability session via `session-svc`, writing status text into `out`.
    pub fn session_lock(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::SESSION_LOCK, [0; 4], out)
    }

    /// Switches the active `session-svc` space scope, writing status text into `out`.
    pub fn session_set_space(
        &mut self,
        sys: &mut SystemRing,
        space: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::SESSION_SET_SPACE, [0; 4], Some(0), out, |w| {
            w.write_str16(space)
        })
    }

    /// Queries `dns-svc` LRU cache statistics into `out`.
    pub fn dns_stats(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::DNS_STATS, [0; 4], out)
    }

    /// Lists static host overrides managed by `dns-svc` into `out`.
    pub fn dns_hosts(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::DNS_HOSTS, [0; 4], out)
    }

    /// Lists PCI/USB/Platform/VirtIO hardware topology from `dev-svc` into `out`.
    pub fn dev_list(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::DEV_LIST, [0; 4], out)
    }

    /// Reads recent hotplug events from `dev-svc` into `out`.
    pub fn dev_events(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::DEV_EVENTS, [0; 4], out)
    }

    /// Queries AC/battery/thermal/power state from `dev-svc` into `out`.
    pub fn dev_power(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::DEV_POWER, [0; 4], out)
    }

    /// Lists captured crash dumps from `crash-svc` into `out`.
    pub fn crash_list(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::CRASH_LIST, [0; 4], out)
    }

    /// Reads a detailed relative-PC crash dump by `crash_id` from `crash-svc` into `out`.
    pub fn crash_show(
        &mut self,
        sys: &mut SystemRing,
        crash_id: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::CRASH_SHOW, [crash_id, 0, 0, 0], out)
    }

    /// Executes an `audio` command line against `audio-svc`, writing UTF-8 output into `out`.
    pub fn audio_cmd(
        &mut self,
        sys: &mut SystemRing,
        args: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::AUDIO_CMD, [0; 4], Some(0), out, |w| {
            w.write_str16(args)
        })
    }

    /// Admin-only: triggers `CAIRN TOPPLED` (`sh_op::DEBUG_TOPPLE`, mode 0 = kernel, 1 = init).
    pub fn debug_topple(&mut self, sys: &mut SystemRing, mode: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: sh_op::DEBUG_TOPPLE,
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

    /// Admin-only: fetches supervisor-tracked domain records (`sh_op::LIST_DOMAINS`) into `out`.
    pub fn list_domains_raw(
        &mut self,
        sys: &mut SystemRing,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::LIST_DOMAINS, [0; 4], out)
    }

    /// Admin-only: graceful system poweroff (`reboot = false`) or reboot (`reboot = true`).
    pub fn system_shutdown(
        &mut self,
        sys: &mut SystemRing,
        exit_code: u32,
        reboot: bool,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: sh_op::SYSTEM_SHUTDOWN,
                user_data: ud,
                args: [exit_code as u64, u64::from(reboot), 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Admin-only (SAK): lists pending SAK Inbox requests into `out`.
    pub fn sak_inbox_list(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::SAK_INBOX_LIST, [0; 4], out)
    }

    /// Admin-only (SAK): approves or denies pending request `req_id` with ephemeral `scope`.
    pub fn sak_inbox_decide(
        &mut self,
        sys: &mut SystemRing,
        req_id: u64,
        approve: bool,
        scope: u8,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_resp_only(
            sys,
            sh_op::SAK_INBOX_DECIDE,
            [req_id, u64::from(approve), scope as u64, 0],
            out,
        )
    }

    /// Admin-only (SAK): lists active ephemeral grants on live domains into `out`.
    pub fn sak_grants_list(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::SAK_GRANTS_LIST, [0; 4], out)
    }

    /// Admin-only (SAK): lists and verifies signed `CapAttestation` records into `out`.
    pub fn sak_cap_list(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::SAK_CAP_LIST, [0; 4], out)
    }

    /// Admin-only (SAK): hashes `path` and signs a `CapAttestation` with `caps_spec`.
    pub fn sak_cap_set(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        caps_spec: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::SAK_CAP_SET, [0; 4], Some(0), out, |w| {
            w.write_str16(path) && w.write_str16(caps_spec)
        })
    }

    /// Admin-only (SAK): revokes the signed `CapAttestation` for `target`.
    pub fn sak_cap_revoke(
        &mut self,
        sys: &mut SystemRing,
        target: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::SAK_CAP_REVOKE, [0; 4], Some(0), out, |w| {
            w.write_str16(target)
        })
    }

    /// Submits a non-blocking `vouch` SAK Inbox capability request for `prog` + `args` +
    /// optional `extra_caps` (`sh_op::VOUCH_REQUEST`).
    ///
    /// Returns `(req_id, perm_state, missing_caps_summary)` where `req_id == 0` means no
    /// capabilities are missing and the caller can execute `prog` directly.
    pub fn vouch_request(
        &mut self,
        sys: &mut SystemRing,
        prog: &str,
        args: &[&str],
        scope: u8,
        extra_caps: &str,
        out: &mut [u8],
    ) -> Result<(u64, u8, usize), i64> {
        let n = self.call_req_resp(
            sys,
            sh_op::VOUCH_REQUEST,
            [scope as u64, 0, 0, 0],
            Some(0),
            out,
            |w| {
                if !w.write_str16(prog) || !w.write_u16(args.len() as u16) {
                    return false;
                }
                for a in args {
                    if !w.write_str16(a) {
                        return false;
                    }
                }
                w.write_str16(extra_caps)
            },
        )?;
        let mut r = crate::WireReader::new(&out[..n]);
        let req_id = r.read_u64().ok_or(errno::ERR_INVAL)?;
        let state = r.read_u8().ok_or(errno::ERR_INVAL)?;
        let caps_len = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let offset = 8 + 1 + 2;
        if offset + caps_len > n {
            return Err(errno::ERR_INVAL);
        }
        out.copy_within(offset..offset + caps_len, 0);
        Ok((req_id, state, caps_len))
    }

    /// Non-blocking poll for a `vouch` SAK Inbox request (`sh_op::VOUCH_POLL`).
    pub fn vouch_poll(&mut self, sys: &mut SystemRing, req_id: u64) -> Result<(u8, u8), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: sh_op::VOUCH_POLL,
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

    /// Cancels a pending `vouch` SAK Inbox request (`sh_op::VOUCH_CANCEL`).
    pub fn vouch_cancel(&mut self, sys: &mut SystemRing, req_id: u64) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: sh_op::VOUCH_CANCEL,
                user_data: ud,
                args: [req_id, 0, 0, 0],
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
