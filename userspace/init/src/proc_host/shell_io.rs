//! Interactive shell `ProcIo` adapter bridging child programs to `InitShellHost` resources.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::Ordering;

use cairn_ext4::Ext4Volume;
use cairn_fs::{FatVolume, VirtioBlkDriver};
use cairn_net::{Ipv4Addr, NetStack, VirtioNetDriver};
use cairn_store::CairnStore;
use cairn_svc::crash::{CrashReport, CrashServiceClient, CrashSymbols, crash_fault};
use cairn_svc::fs::FsServiceClient;
use cairn_svc::log_svc::{AuditKind, LogServiceClient};
use cairn_svc::pty::PtyClient;
use cairn_svc::store_svc::{
    DEFAULT_IO_SLAB_OFFSET, STORE_MAX_STAGED_PUT_BYTES, STORE_REQ_SLOT_IDX, StoreServiceClient,
    decode_kv_pair, decode_obj_record_header, decode_snap_record, encode_put_begin_req,
    store_svc_op,
};
use cairn_svc::{NetServiceClient, TtyServiceClient, WireReader};
use cairn_test::{
    CapId, Console, DomainTelemetry, PAGE_SIZE, SlabView, Sqe, SystemRing, domain_state,
    enter_flags, errno, ring_enter, sqe_cap_revoke, sqe_console_read_inline, sqe_flags,
    sqe_inspect_domain, sqe_sys_info, sqe_telemetry_map, sys_info_query,
};

use super::io_trait::{
    ProcCaps, ProcFsEntry, ProcFsStat, ProcIo, ProcSakInboxEntry, ProcStoreObj, ProcStoreSnap,
    fs_list_dir_ext4, fs_list_dir_fat, fs_stat_ext4, fs_stat_fat, store_query_objects,
    store_tag_object,
};
use super::sub_io::spawn_nested_child;
use crate::sh_host::current_crash_arch;
use crate::sh_host::sak_inbox::SakInbox;
use crate::sh_host::storage_ops::{
    is_forbidden_user_store_tag, is_fs_svc_mount_path, is_protected_caps_path,
    is_protected_system_store_object, is_system_owned_in_embedded_store,
    is_system_owned_in_store_svc,
};
use crate::supervisor::{
    TrackedDomain, ensure_blk_opt, ensure_ext4_opt, ensure_net_opt, ensure_store_opt,
    strip_ext4_prefix,
};
use crate::{SHELL_TELEMETRY_SCRATCH_VA, bump_ud, submit_checked};

/// Scratch buffer capacity for `store-svc` metadata RPC responses (`query`, `snap_list`).
const STORE_SVC_META_BUF_CAP: usize = 2 * 1024 * 1024;
/// Maximum payload budget for `store-svc` object reads (dynamically sized to actual object length).
const STORE_SVC_GET_BUF_CAP: usize = 128 * 1024 * 1024;
/// Upper bound on TCP receive poll iterations to prevent runaway stalls.
const MAX_TCP_RECV_POLLS: u32 = 200_000;
/// Maximum bytes buffered in `init`'s heap before promoting a multi-chunk `STORE_PUT` to
/// streaming `store-svc` `PUT_BEGIN`/`PUT_CHUNK`/`PUT_COMMIT` (prevents `SELF_QUOTA` OOM).
const PENDING_STORE_PUT_STREAM_THRESHOLD: usize = 64 * 1024;
/// Hard size cap (2 MiB) for embedded-store buffered `STORE_PUT` when `store-svc` is absent.
const MAX_EMBEDDED_STORE_PUT_BYTES: usize = 2 * 1024 * 1024;
/// Hard per-object upload ceiling (16 MiB) for untrusted `User`-tier `STORE_PUT` streams.
const MAX_USER_STORE_PUT_BYTES: usize = 16 * 1024 * 1024;

/// Multi-chunk `proc_op::STORE_PUT` state, bounded in `init`'s heap and streamed to
/// `store-svc` once above [`PENDING_STORE_PUT_STREAM_THRESHOLD`].
pub(crate) enum PendingStorePut {
    Buffered {
        name: String,
        buf: Vec<u8>,
    },
    Staged {
        name: String,
        stage_id: u64,
        offset: usize,
    },
}

fn store_svc_get_all(
    svc: &mut StoreServiceClient,
    sys: &mut SystemRing,
    name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, i64> {
    svc.get_vec(sys, name, max_bytes)
}

fn store_svc_put_begin(
    svc: &mut StoreServiceClient,
    sys: &mut SystemRing,
    name: &str,
    tags: &[(&str, &str)],
) -> Result<u64, i64> {
    let slot_size = svc.rpc().slab().slot_size();
    let req_len = {
        let dst = svc
            .rpc_mut()
            .slab_mut()
            .slot_slice_mut(STORE_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
            .ok_or(errno::ERR_INVAL)?;
        encode_put_begin_req(dst, name, tags).ok_or(errno::ERR_OVERFLOW)?
    };
    let ud = svc.rpc_mut().next_user_data();
    let sqe = svc.rpc().slab_sqe(
        store_svc_op::PUT_BEGIN,
        ud,
        STORE_REQ_SLOT_IDX,
        DEFAULT_IO_SLAB_OFFSET,
        req_len as u32,
        [0, 0, 0, 0],
    );
    let cqe = svc.rpc_mut().submit_sqe(sys, sqe)?;
    if cqe.result < 0 {
        Err(cqe.result)
    } else {
        Ok(cqe.result as u64)
    }
}

fn store_svc_put_chunk(
    svc: &mut StoreServiceClient,
    sys: &mut SystemRing,
    stage_id: u64,
    mut offset: usize,
    data: &[u8],
) -> Result<usize, i64> {
    let slot_cap = svc.rpc().slab().slot_size() as usize;
    if slot_cap == 0 {
        return Err(errno::ERR_INVAL);
    }
    for chunk in data.chunks(slot_cap) {
        if !svc
            .rpc_mut()
            .slab_mut()
            .write_from(STORE_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, chunk)
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = svc.rpc_mut().next_user_data();
        let sqe = svc.rpc().slab_sqe(
            store_svc_op::PUT_CHUNK,
            ud,
            STORE_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            chunk.len() as u32,
            [stage_id, offset as u64, 0, 0],
        );
        let cqe = svc.rpc_mut().submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        offset = offset.saturating_add(chunk.len());
    }
    Ok(offset)
}

fn store_svc_put_commit(
    svc: &mut StoreServiceClient,
    sys: &mut SystemRing,
    stage_id: u64,
) -> Result<u64, i64> {
    let ud = svc.rpc_mut().next_user_data();
    let sqe = Sqe {
        opcode: store_svc_op::PUT_COMMIT,
        user_data: ud,
        args: [stage_id, 0, 0, 0],
        ..Sqe::default()
    };
    let cqe = svc.rpc_mut().submit_sqe(sys, sqe)?;
    if cqe.result < 0 {
        Err(cqe.result)
    } else {
        Ok(cqe.result as u64)
    }
}

fn store_svc_append_chunked(
    svc: &mut StoreServiceClient,
    sys: &mut SystemRing,
    name: &str,
    data: &[u8],
) -> Result<(), i64> {
    let slot_cap = svc.rpc().slab().slot_size() as usize;
    // Wire overhead of `encode_append_req`: 2-byte name len + name + 2-byte data len.
    let overhead = name.len().saturating_add(4);
    if slot_cap <= overhead {
        return Err(errno::ERR_OVERFLOW);
    }
    let max_chunk = slot_cap - overhead;
    if data.is_empty() {
        return svc.append(sys, name, &[]);
    }
    for piece in data.chunks(max_chunk) {
        svc.append(sys, name, piece)?;
    }
    Ok(())
}

pub(crate) struct ShellProcIo<'a> {
    pub(crate) slab: SlabView,
    pub(crate) tty: &'a mut Option<(TtyServiceClient, CapId, CapId)>,
    pub(crate) rx_buf: &'a mut [u8; 64],
    pub(crate) rx_head: &'a mut usize,
    pub(crate) rx_len: &'a mut usize,
    pub(crate) blk: &'a mut Option<(VirtioBlkDriver, FatVolume)>,
    pub(crate) ext4: &'a mut Option<Ext4Volume<VirtioBlkDriver>>,
    pub(crate) store: &'a mut Option<CairnStore<VirtioBlkDriver>>,
    pub(crate) store_svc: &'a mut Option<(StoreServiceClient, CapId, CapId)>,
    pub(crate) fs_svc: &'a mut Option<(FsServiceClient, CapId, CapId, u32)>,
    pub(crate) fs_dir_cap: Option<u32>,
    pub(crate) net: &'a mut Option<NetStack<VirtioNetDriver>>,
    pub(crate) net_svc: &'a mut Option<(NetServiceClient, CapId, CapId)>,
    pub(crate) log_svc: &'a mut Option<(LogServiceClient, CapId, CapId)>,
    pub(crate) crash_svc: &'a mut Option<(CrashServiceClient, CapId, CapId)>,
    pub(crate) pty_svc: &'a mut Option<(PtyClient, CapId, CapId)>,
    pub(crate) pty_io: Option<(u32, u64)>,
    pub(crate) prog_name: &'a str,
    pub(crate) init_dom_id: u32,
    pub(crate) caller_dom_id: u32,
    pub(crate) caller_tier: cairn_test::TrustTier,
    pub(crate) sak_inbox: &'a mut SakInbox,
    pub(crate) tracked: &'a mut Vec<TrackedDomain>,
    pub(crate) allow_sys_ops: bool,
    pub(crate) nested_child_depth: u32,
    pub(crate) capture_stdout: Option<&'a mut String>,
    pub(crate) pending_store_put: Option<PendingStorePut>,
    /// Cumulative bitmask of capabilities denied to this program at runtime (`ERR_PERM`).
    pub(crate) denied_caps: ProcCaps,
    /// Set by an authorized `proc_op::SHUTDOWN` (`sys` cap) to trigger clean OS power-off.
    pub(crate) shutdown_requested: Option<u32>,
}

impl ShellProcIo<'_> {
    #[inline]
    fn allow_sys_ops_effective(&self) -> bool {
        self.allow_sys_ops && self.nested_child_depth == 0
    }

    #[inline]
    fn is_stone_privileged(&self) -> bool {
        self.prog_name == "stone" && self.nested_child_depth == 0
    }

    #[inline]
    fn default_put_tags(&self) -> &'static [(&'static str, &'static str)] {
        if self.allow_sys_ops_effective() {
            &[]
        } else if self.is_stone_privileged() {
            &[("owner", "stone")]
        } else {
            &[("owner", "user")]
        }
    }

    #[inline]
    fn max_store_put_bytes(&self) -> usize {
        if self.allow_sys_ops_effective() {
            STORE_MAX_STAGED_PUT_BYTES
        } else {
            MAX_USER_STORE_PUT_BYTES
        }
    }

    fn check_user_store_write_target(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
    ) -> Result<(), i64> {
        if self.allow_sys_ops_effective() {
            return Ok(());
        }
        if is_protected_system_store_object(name) {
            return Err(errno::ERR_PERM);
        }
        let allow_stone = self.is_stone_privileged();
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            if is_system_owned_in_store_svc(svc, sys, name, allow_stone) {
                return Err(errno::ERR_PERM);
            }
            return Ok(());
        }
        if let Some(store) = self.store.as_ref()
            && is_system_owned_in_embedded_store(store, name, allow_stone)
        {
            return Err(errno::ERR_PERM);
        }
        Ok(())
    }

    fn store_put_immediate(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let tags = self.default_put_tags();
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return svc.put(sys, name, tags, data).map(|_| ());
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.put_named(name, tags, data).map(|_| ())
    }
}

impl ProcIo for ShellProcIo<'_> {
    fn write_stdout(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bytes: &[u8],
    ) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if let Some(buf) = self.capture_stdout.as_mut() {
            buf.push_str(&String::from_utf8_lossy(bytes));
            return Ok(bytes.len());
        }
        if let Some((pty_id, slave_tok)) = self.pty_io
            && let Some((pty, _, _)) = self.pty_svc.as_mut()
        {
            let mut written = 0usize;
            let mut retries = 0u32;
            while written < bytes.len() {
                let chunk = &bytes[written..(written + 1024).min(bytes.len())];
                match pty.slave_write(sys, pty_id, slave_tok, chunk) {
                    Ok(n) if n > 0 => {
                        written += n;
                        retries = 0;
                    }
                    Ok(_) | Err(errno::ERR_AGAIN) if retries < 64 => {
                        retries += 1;
                        let _ = cairn_rt::ring_enter(cairn_abi::enter_flags::YIELD, 0, 0);
                    }
                    _ => break,
                }
            }
            return Ok(written.max(bytes.len()));
        }
        if let Some((tty, _, _)) = self.tty.as_mut() {
            if let Ok(n) = tty.write(sys, bytes) {
                return Ok(n);
            }
        }
        if let Ok(s) = core::str::from_utf8(bytes) {
            let mut console = Console::new(sys, self.slab, next_ud);
            let _ = console.write_str(s);
            console.flush();
        }
        Ok(bytes.len())
    }

    fn read_stdin(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        if let Some((pty_id, slave_tok)) = self.pty_io
            && let Some((pty, _, _)) = self.pty_svc.as_mut()
        {
            return Ok(pty.slave_read(sys, pty_id, slave_tok, out).unwrap_or(0));
        }
        let mut copied = 0usize;
        while copied < out.len() && *self.rx_head < *self.rx_len {
            out[copied] = self.rx_buf[*self.rx_head];
            *self.rx_head += 1;
            copied += 1;
        }
        if copied >= out.len() {
            return Ok(copied);
        }

        if let Some((tty, _, _)) = self.tty.as_mut() {
            if let Ok(n) = tty.read(sys, &mut out[copied..]) {
                return Ok(copied + n);
            }
        }

        match submit_checked(sys, sqe_console_read_inline(bump_ud(next_ud))) {
            Ok(cqe) if cqe.result > 0 => {
                let count = (cqe.result as usize).min(8);
                let raw = cqe.aux64.to_le_bytes();
                let take = count.min(out.len() - copied);
                out[copied..copied + take].copy_from_slice(&raw[..take]);
                copied += take;
                let rem = count - take;
                if rem > 0 {
                    self.rx_buf[..rem].copy_from_slice(&raw[take..count]);
                    *self.rx_head = 0;
                    *self.rx_len = rem;
                }
            }
            _ => {}
        }
        Ok(copied)
    }

    fn poll_ctrl_c(&mut self, sys: &mut SystemRing, next_ud: &mut u64) -> bool {
        if *self.rx_head > 0 {
            let rem = self.rx_len.saturating_sub(*self.rx_head);
            if rem > 0 {
                self.rx_buf.copy_within(*self.rx_head..*self.rx_len, 0);
            }
            *self.rx_head = 0;
            *self.rx_len = rem;
        }

        let avail = self.rx_buf.len().saturating_sub(*self.rx_len);
        if avail > 0 {
            let mut read_via_tty = false;
            if let Some((tty, _, _)) = self.tty.as_mut() {
                if let Ok(n) = tty.read(sys, &mut self.rx_buf[*self.rx_len..]) {
                    *self.rx_len += n;
                    read_via_tty = true;
                }
            }
            if !read_via_tty {
                if let Ok(cqe) = submit_checked(sys, sqe_console_read_inline(bump_ud(next_ud))) {
                    if cqe.result > 0 {
                        let count = (cqe.result as usize).min(8).min(avail);
                        let raw = cqe.aux64.to_le_bytes();
                        self.rx_buf[*self.rx_len..*self.rx_len + count]
                            .copy_from_slice(&raw[..count]);
                        *self.rx_len += count;
                    }
                }
            }
        } else {
            let mut tmp = [0u8; 8];
            let n = if let Some((tty, _, _)) = self.tty.as_mut() {
                tty.read(sys, &mut tmp).unwrap_or(0)
            } else if let Ok(cqe) = submit_checked(sys, sqe_console_read_inline(bump_ud(next_ud))) {
                if cqe.result > 0 {
                    let count = (cqe.result as usize).min(8);
                    tmp[..count].copy_from_slice(&cqe.aux64.to_le_bytes()[..count]);
                    count
                } else {
                    0
                }
            } else {
                0
            };
            if tmp[..n].contains(&0x03) {
                *self.rx_head = 0;
                *self.rx_len = 0;
                return true;
            }
        }

        if let Some(pos) = self.rx_buf[*self.rx_head..*self.rx_len]
            .iter()
            .position(|&b| b == 0x03)
        {
            *self.rx_head += pos + 1;
            return true;
        }
        false
    }

    fn write_interrupt_notice(&mut self, sys: &mut SystemRing, next_ud: &mut u64) {
        if let Some((tty, _, _)) = self.tty.as_mut() {
            if tty.write(sys, b"^C\r\n").is_ok() {
                return;
            }
        }
        let mut console = Console::new(sys, self.slab, next_ud);
        let _ = console.write_str("^C\r\n");
        console.flush();
    }

    fn store_get(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<Vec<u8>, i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return store_svc_get_all(svc, sys, name, STORE_SVC_GET_BUF_CAP);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = store.find_by_name(name).ok_or(errno::ERR_INVAL)?;
        let id = meta.id;
        store.read_all(id)
    }

    fn store_get_chunk(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        offset: usize,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        if max_len == 0 {
            return Ok(Vec::new());
        }
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; max_len];
            let (copied, _total) = svc.get_chunk(sys, name, offset as u64, &mut buf)?;
            buf.truncate(copied);
            return Ok(buf);
        }
        let data = self.store_get(sys, next_ud, name)?;
        if offset >= data.len() {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(max_len).min(data.len());
        Ok(data[offset..end].to_vec())
    }

    fn flush_pending_store_put(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        let Some(pending) = self.pending_store_put.take() else {
            return Ok(());
        };
        match pending {
            PendingStorePut::Buffered { name, buf } => {
                self.store_put_immediate(sys, next_ud, &name, &buf)
            }
            PendingStorePut::Staged { stage_id, .. } => {
                if let Some((svc, _, _)) = self.store_svc.as_mut() {
                    store_svc_put_commit(svc, sys, stage_id).map(|_| ())
                } else {
                    Err(errno::ERR_INVAL)
                }
            }
        }
    }

    fn store_put(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        self.check_user_store_write_target(sys, name)?;
        if data.len() > self.max_store_put_bytes() {
            return Err(errno::ERR_OVERFLOW);
        }
        self.store_put_immediate(sys, next_ud, name, data)
    }

    fn store_put_chunk(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        data: &[u8],
        append: bool,
    ) -> Result<(), i64> {
        self.check_user_store_write_target(sys, name)?;
        let max_total = self.max_store_put_bytes();
        let tags = self.default_put_tags();

        if !append {
            self.flush_pending_store_put(sys, next_ud)?;
            if data.len() > max_total {
                return Err(errno::ERR_OVERFLOW);
            }
            if data.len() >= PAGE_SIZE {
                if self.store_svc.is_some() && data.len() > PENDING_STORE_PUT_STREAM_THRESHOLD {
                    let (svc, _, _) = self.store_svc.as_mut().expect("store_svc checked");
                    let stage_id = store_svc_put_begin(svc, sys, name, tags)?;
                    let offset = store_svc_put_chunk(svc, sys, stage_id, 0, data)?;
                    self.pending_store_put = Some(PendingStorePut::Staged {
                        name: String::from(name),
                        stage_id,
                        offset,
                    });
                    return Ok(());
                }
                if self.store_svc.is_none() && data.len() > MAX_EMBEDDED_STORE_PUT_BYTES {
                    return Err(errno::ERR_OVERFLOW);
                }
                self.pending_store_put = Some(PendingStorePut::Buffered {
                    name: String::from(name),
                    buf: data.to_vec(),
                });
                return Ok(());
            }
            return self.store_put_immediate(sys, next_ud, name, data);
        }

        match self.pending_store_put.take() {
            Some(PendingStorePut::Buffered {
                name: pending_name,
                mut buf,
            }) if pending_name == name => {
                let new_len = buf.len().saturating_add(data.len());
                if new_len > max_total {
                    return Err(errno::ERR_OVERFLOW);
                }
                if self.store_svc.is_some() && new_len > PENDING_STORE_PUT_STREAM_THRESHOLD {
                    let (svc, _, _) = self.store_svc.as_mut().expect("store_svc checked");
                    let stage_id = store_svc_put_begin(svc, sys, &pending_name, tags)?;
                    let off1 = store_svc_put_chunk(svc, sys, stage_id, 0, &buf)?;
                    drop(buf);
                    let off2 = store_svc_put_chunk(svc, sys, stage_id, off1, data)?;
                    if data.len() < PAGE_SIZE {
                        return store_svc_put_commit(svc, sys, stage_id).map(|_| ());
                    }
                    self.pending_store_put = Some(PendingStorePut::Staged {
                        name: pending_name,
                        stage_id,
                        offset: off2,
                    });
                    return Ok(());
                }
                if self.store_svc.is_none() && new_len > MAX_EMBEDDED_STORE_PUT_BYTES {
                    return Err(errno::ERR_OVERFLOW);
                }
                buf.extend_from_slice(data);
                if data.len() < PAGE_SIZE {
                    return self.store_put_immediate(sys, next_ud, &pending_name, &buf);
                }
                self.pending_store_put = Some(PendingStorePut::Buffered {
                    name: pending_name,
                    buf,
                });
                return Ok(());
            }
            Some(PendingStorePut::Staged {
                name: pending_name,
                stage_id,
                offset,
            }) if pending_name == name => {
                let new_offset = offset.saturating_add(data.len());
                if new_offset > max_total {
                    return Err(errno::ERR_OVERFLOW);
                }
                let Some((svc, _, _)) = self.store_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let updated_offset = store_svc_put_chunk(svc, sys, stage_id, offset, data)?;
                if data.len() < PAGE_SIZE {
                    return store_svc_put_commit(svc, sys, stage_id).map(|_| ());
                }
                self.pending_store_put = Some(PendingStorePut::Staged {
                    name: pending_name,
                    stage_id,
                    offset: updated_offset,
                });
                return Ok(());
            }
            other => {
                self.pending_store_put = other;
            }
        }

        self.flush_pending_store_put(sys, next_ud)?;
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return store_svc_append_chunked(svc, sys, name, data);
        }
        let mut cur = self.store_get(sys, next_ud, name).unwrap_or_default();
        if cur.len().saturating_add(data.len()) > MAX_EMBEDDED_STORE_PUT_BYTES {
            return Err(errno::ERR_OVERFLOW);
        }
        cur.extend_from_slice(data);
        self.store_put_immediate(sys, next_ud, name, &cur)
    }

    fn store_query(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        filter: Option<&str>,
    ) -> Result<Vec<ProcStoreObj>, i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut kv_filters: Vec<(&str, &str)> = Vec::new();
            let mut bare_keys: Vec<&str> = Vec::new();
            if let Some(raw) = filter {
                for tok in raw.split_whitespace() {
                    if let Some((k, v)) = tok.split_once('=') {
                        if !k.is_empty() {
                            kv_filters.push((k, v));
                        }
                    } else if !tok.is_empty() {
                        bare_keys.push(tok);
                    }
                }
            }
            let mut buf = vec![0u8; STORE_SVC_META_BUF_CAP];
            let len = svc.query_raw(sys, &kv_filters, &mut buf)?;
            let mut r = WireReader::new(&buf[..len]);
            let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
            let mut out = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let hdr = decode_obj_record_header(&mut r).ok_or(errno::ERR_INVAL)?;
                let mut tags = Vec::with_capacity(hdr.tag_count as usize);
                for _ in 0..hdr.tag_count {
                    let (k, v) = decode_kv_pair(&mut r).ok_or(errno::ERR_INVAL)?;
                    tags.push((String::from(k), String::from(v)));
                }
                let matches_bare = bare_keys.iter().all(|bk| {
                    hdr.name == *bk || tags.iter().any(|(k, _)| k.as_str() == *bk)
                });
                if matches_bare {
                    out.push(ProcStoreObj {
                        id: hdr.id,
                        name: String::from(hdr.name),
                        size: hdr.size,
                        sealed: hdr.sealed,
                        tags,
                    });
                }
            }
            return Ok(out);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        Ok(store_query_objects(store, filter))
    }

    fn push_nested_child_scope(&mut self) {
        self.nested_child_depth = self.nested_child_depth.saturating_add(1);
    }

    fn pop_nested_child_scope(&mut self) {
        self.nested_child_depth = self.nested_child_depth.saturating_sub(1);
    }

    fn store_tag(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        self.check_user_store_write_target(sys, name)?;
        if !self.allow_sys_ops_effective()
            && is_forbidden_user_store_tag(key, value, self.is_stone_privileged())
        {
            return Err(errno::ERR_PERM);
        }
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut resp = [0u8; 512];
            return match value {
                Some(v) => svc
                    .tag_edit_raw(sys, name, &[(key, v)], &[], &mut resp)
                    .map(|_| ()),
                None => {
                    let mut qbuf = vec![0u8; STORE_SVC_META_BUF_CAP];
                    let qlen = svc.query_raw(sys, &[("name", name)], &mut qbuf)?;
                    let mut r = WireReader::new(&qbuf[..qlen]);
                    let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
                    let mut to_remove: Vec<String> = Vec::new();
                    let mut found = false;
                    for _ in 0..count {
                        let hdr = decode_obj_record_header(&mut r).ok_or(errno::ERR_INVAL)?;
                        let is_match = hdr.name == name;
                        for _ in 0..hdr.tag_count {
                            let (k, v) = decode_kv_pair(&mut r).ok_or(errno::ERR_INVAL)?;
                            if is_match && k == key {
                                to_remove.push(String::from(v));
                            }
                        }
                        if is_match {
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        return Err(errno::ERR_INVAL);
                    }
                    let rem_refs: Vec<(&str, &str)> = to_remove
                        .iter()
                        .map(|v| (key, v.as_str()))
                        .collect();
                    svc.tag_edit_raw(sys, name, &[], &rem_refs, &mut resp)
                        .map(|_| ())
                }
            };
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store_tag_object(store, name, key, value)
    }

    fn store_seal(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<(), i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        self.check_user_store_write_target(sys, name)?;
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return svc.seal(sys, name);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let id = store.find_by_name(name).ok_or(errno::ERR_INVAL)?.id;
        store.seal(id)
    }

    fn store_delete(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<(), i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        self.check_user_store_write_target(sys, name)?;
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return svc.delete(sys, name);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let id = store.find_by_name(name).ok_or(errno::ERR_INVAL)?.id;
        store.delete(id)
    }

    fn store_snap_create(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        label: &str,
    ) -> Result<u64, i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return svc.snap_create(sys, label);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.snapshot(label)
    }

    fn store_snap_list(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<Vec<ProcStoreSnap>, i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; STORE_SVC_META_BUF_CAP];
            let len = svc.snap_list_raw(sys, &mut buf)?;
            let mut r = WireReader::new(&buf[..len]);
            let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
            let mut out = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let s = decode_snap_record(&mut r).ok_or(errno::ERR_INVAL)?;
                out.push(ProcStoreSnap {
                    id: s.txg,
                    name: String::from(s.name),
                    object_count: s.object_count as u64,
                });
            }
            return Ok(out);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        Ok(store
            .list_snapshots()
            .into_iter()
            .map(|s| ProcStoreSnap {
                id: s.txg,
                name: s.name,
                object_count: s.object_count as u64,
            })
            .collect())
    }

    fn store_rollback(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        label: &str,
    ) -> Result<(), i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        if !self.allow_sys_ops_effective() && !self.is_stone_privileged() {
            return Err(errno::ERR_PERM);
        }
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return svc.rollback(sys, label);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.rollback(label)
    }

    fn fs_read(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        if let Some((fs, _, _, _)) = self.fs_svc.as_mut()
            && is_fs_svc_mount_path(path)
        {
            let cap_id = self.fs_dir_cap.ok_or(errno::ERR_PERM)?;
            let rel = path.trim_start_matches('/');
            return fs.read_file(sys, cap_id, rel, max_len);
        }
        if let Some(sub) = strip_ext4_prefix(path) {
            ensure_ext4_opt(self.ext4, sys, next_ud)?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let mut data = ext4.read_file(sub)?;
            if data.len() > max_len {
                data.truncate(max_len);
            }
            return Ok(data);
        }
        ensure_blk_opt(self.blk, sys, next_ud)?;
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = vol.stat(drv, path)?;
        if meta.is_dir {
            return Err(errno::ERR_INVAL);
        }
        let read_len = (meta.size as usize).min(max_len);
        let mut buf = vec![0u8; read_len];
        let n = vol.read_file(drv, path, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn fs_read_chunk(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        offset: usize,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        if max_len == 0 {
            return Ok(Vec::new());
        }
        if let Some((fs, _, _, _)) = self.fs_svc.as_mut()
            && is_fs_svc_mount_path(path)
        {
            let cap_id = self.fs_dir_cap.ok_or(errno::ERR_PERM)?;
            let rel = path.trim_start_matches('/');
            let mut buf = vec![0u8; max_len];
            let (copied, _total) = fs.read_chunk(sys, cap_id, rel, offset as u64, &mut buf)?;
            buf.truncate(copied);
            return Ok(buf);
        }
        let need = offset.saturating_add(max_len);
        let data = self.fs_read(sys, next_ud, path, need)?;
        if offset >= data.len() {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(max_len).min(data.len());
        Ok(data[offset..end].to_vec())
    }

    fn fs_write(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        if !self.allow_sys_ops_effective() && is_protected_caps_path(path) {
            return Err(errno::ERR_PERM);
        }
        if let Some((fs, _, _, _)) = self.fs_svc.as_mut()
            && is_fs_svc_mount_path(path)
        {
            let cap_id = self.fs_dir_cap.ok_or(errno::ERR_PERM)?;
            let rel = path.trim_start_matches('/');
            return fs.write_file(sys, cap_id, rel, data);
        }
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        ensure_ext4_opt(self.ext4, sys, next_ud)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.write_file(sub, data)
    }

    fn fs_list_dir(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<Vec<ProcFsEntry>, i64> {
        if let Some((fs, _, _, _)) = self.fs_svc.as_mut() {
            if is_fs_svc_mount_path(path) {
                let cap_id = self.fs_dir_cap.ok_or(errno::ERR_PERM)?;
                let rel = path.trim_start_matches('/');
                let raw = fs.list_dir(sys, cap_id, rel)?;
                return Ok(raw
                    .into_iter()
                    .map(|e| ProcFsEntry {
                        name: e.name,
                        is_dir: e.is_dir,
                        size: e.size,
                    })
                    .collect());
            }
            if path == "/" || path.is_empty() {
                let mounts = fs.list_mounts(sys).unwrap_or_default();
                let mut entries = Vec::new();
                if ensure_blk_opt(self.blk, sys, next_ud).is_ok()
                    && let Some((drv, vol)) = self.blk.as_mut()
                    && let Ok(fat_entries) = fs_list_dir_fat(drv, vol, path, false)
                {
                    entries = fat_entries;
                }
                for m in mounts {
                    let mp = m.mount_point.trim_start_matches('/');
                    if !mp.is_empty()
                        && !mp.contains('/')
                        && !entries.iter().any(|e| e.name == mp)
                    {
                        entries.push(ProcFsEntry {
                            name: String::from(mp),
                            is_dir: true,
                            size: 0,
                        });
                    }
                }
                return Ok(entries);
            }
        }
        if let Some(sub) = strip_ext4_prefix(path) {
            ensure_ext4_opt(self.ext4, sys, next_ud)?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            return fs_list_dir_ext4(ext4, sub);
        }
        ensure_blk_opt(self.blk, sys, next_ud)?;
        let has_ext4 = self.ext4.is_some();
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        fs_list_dir_fat(drv, vol, path, has_ext4)
    }

    fn fs_mkdir(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<(), i64> {
        if !self.allow_sys_ops_effective() && is_protected_caps_path(path) {
            return Err(errno::ERR_PERM);
        }
        if let Some((fs, _, _, _)) = self.fs_svc.as_mut()
            && is_fs_svc_mount_path(path)
        {
            let cap_id = self.fs_dir_cap.ok_or(errno::ERR_PERM)?;
            let rel = path.trim_start_matches('/');
            return fs.mkdir(sys, cap_id, rel);
        }
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        ensure_ext4_opt(self.ext4, sys, next_ud)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.mkdir(sub).map(|_| ())
    }

    fn fs_remove(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<(), i64> {
        if !self.allow_sys_ops_effective() && is_protected_caps_path(path) {
            return Err(errno::ERR_PERM);
        }
        if let Some((fs, _, _, _)) = self.fs_svc.as_mut()
            && is_fs_svc_mount_path(path)
        {
            let cap_id = self.fs_dir_cap.ok_or(errno::ERR_PERM)?;
            let rel = path.trim_start_matches('/');
            return fs.remove(sys, cap_id, rel);
        }
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        ensure_ext4_opt(self.ext4, sys, next_ud)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.unlink(sub)
    }

    fn fs_stat(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<ProcFsStat, i64> {
        if let Some((fs, _, _, _)) = self.fs_svc.as_mut()
            && is_fs_svc_mount_path(path)
        {
            let cap_id = self.fs_dir_cap.ok_or(errno::ERR_PERM)?;
            let rel = path.trim_start_matches('/');
            return match fs.stat(sys, cap_id, rel) {
                Ok(st) => Ok(ProcFsStat {
                    exists: true,
                    is_dir: st.is_dir,
                    size: st.size,
                }),
                Err(e) if e == errno::ERR_INVAL => Ok(ProcFsStat {
                    exists: false,
                    is_dir: false,
                    size: 0,
                }),
                Err(e) => Err(e),
            };
        }
        if let Some(sub) = strip_ext4_prefix(path) {
            ensure_ext4_opt(self.ext4, sys, next_ud)?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            return fs_stat_ext4(ext4, sub);
        }
        ensure_blk_opt(self.blk, sys, next_ud)?;
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        fs_stat_fat(drv, vol, path)
    }

    fn proc_spawn(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        args: &[String],
        env: &[(String, String)],
        parent_caps: ProcCaps,
    ) -> Result<(i32, Vec<u8>), i64> {
        self.flush_pending_store_put(sys, next_ud)?;
        spawn_nested_child(self, sys, next_ud, name, args, env, parent_caps)
    }

    fn debug_topple(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        mode: u32,
    ) -> Result<(), i64> {
        if !self.allow_sys_ops {
            return Err(errno::ERR_PERM);
        }
        if mode == 1 {
            panic!("intentional init supervisor topple test triggered by SAK admin");
        }
        let ud = bump_ud(next_ud);
        let cqe = sys.submit_sync(cairn_abi::Sqe {
            opcode: cairn_abi::opcode::OP_DEBUG_TOPPLE,
            user_data: ud,
            args: [0xC41A_7099, 0, 0, 0],
            ..cairn_abi::Sqe::default()
        })?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    fn list_domains(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<Vec<cairn_svc::proc::ProcDomainRecord>, i64> {
        if !self.allow_sys_ops {
            return Err(errno::ERR_PERM);
        }
        let mut out = Vec::with_capacity(self.tracked.len());
        for d in self.tracked.iter() {
            let state = if d.cap_id == CapId::INVALID {
                domain_state::EXITED
            } else {
                match submit_checked(sys, sqe_inspect_domain(d.cap_id, bump_ud(next_ud))) {
                    Ok(cqe) => cqe.result,
                    Err(_) => domain_state::EXITED,
                }
            };
            let mut ring_enters = 0u64;
            let mut sqes_processed = 0u64;
            let mut faults_inline = 0u64;
            let mut faults_pager = 0u64;
            let mut quota_used = 0u64;
            let mut quota_limit = 0u64;
            let mut tap_active = false;
            if d.cap_id != CapId::INVALID
                && submit_checked(
                    sys,
                    sqe_telemetry_map(d.cap_id, SHELL_TELEMETRY_SCRATCH_VA, bump_ud(next_ud)),
                )
                .is_ok()
            {
                let telem = unsafe { &*(SHELL_TELEMETRY_SCRATCH_VA as *const DomainTelemetry) };
                ring_enters = telem.ring_enters.load(Ordering::Acquire);
                sqes_processed = telem.sqes_processed.load(Ordering::Acquire);
                faults_inline = telem.page_faults_inline.load(Ordering::Acquire);
                faults_pager = telem.page_faults_pager.load(Ordering::Acquire);
                quota_used = telem.quota_used_bytes.load(Ordering::Acquire);
                quota_limit = telem.quota_limit_bytes.load(Ordering::Acquire);
                tap_active = telem.tap_active.load(Ordering::Acquire) != 0;
                let _ = submit_checked(
                    sys,
                    cairn_std::elf::sqe_mem_unmap(
                        CapId::SELF_DOMAIN,
                        SHELL_TELEMETRY_SCRATCH_VA,
                        PAGE_SIZE as u64,
                        bump_ud(next_ud),
                    ),
                );
            }
            let tier_u8 = d.trust_tier as u8;
            let mut rec = cairn_svc::proc::ProcDomainRecord {
                cap_id: d.cap_id.raw(),
                domain_id: d.domain_id,
                trust_tier: tier_u8,
                state: state.clamp(0, 255) as u8,
                tap_active: u8::from(tap_active),
                alias_len: 0,
                _pad: 0,
                ring_enters,
                sqes_processed,
                faults_inline,
                faults_pager,
                quota_used,
                quota_limit,
                alias: [0u8; 32],
            };
            rec.set_alias(&d.alias);
            out.push(rec);
        }
        Ok(out)
    }

    fn revoke_domain(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        cap_id: CapId,
    ) -> Result<u64, i64> {
        if !self.allow_sys_ops || cap_id == CapId::SELF_DOMAIN {
            return Err(errno::ERR_PERM);
        }
        if cap_id == CapId::INVALID {
            return Err(errno::ERR_BADCAP);
        }
        let pos = self
            .tracked
            .iter()
            .position(|d| d.cap_id == cap_id)
            .ok_or(errno::ERR_BADCAP)?;
        if self.tracked[pos].is_core_service {
            return Err(errno::ERR_PERM);
        }
        let cqe = submit_checked(
            sys,
            sqe_cap_revoke(cap_id, sqe_flags::FORCE_CASCADE, bump_ud(next_ud)),
        )?;
        let mut total = cqe.result.max(0) as u64;
        let removed = self.tracked.remove(pos);
        if let Some(qcap) = removed.quota_cap
            && let Ok(qcqe) = submit_checked(
                sys,
                sqe_cap_revoke(qcap, sqe_flags::FORCE_CASCADE, bump_ud(next_ud)),
            )
        {
            total = total.saturating_add(qcqe.result.max(0) as u64);
        }
        Ok(total)
    }

    fn post_lifecycle_event(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        cap_id: CapId,
        event: cairn_svc::LifecycleEvent,
    ) -> Result<u32, i64> {
        if !self.allow_sys_ops || cap_id == CapId::SELF_DOMAIN {
            return Err(errno::ERR_PERM);
        }
        let dom = self
            .tracked
            .iter()
            .find(|d| d.cap_id == cap_id)
            .ok_or(errno::ERR_BADCAP)?;
        dom.post_lifecycle_event(sys, next_ud, event)
    }

    fn net_dns_resolve(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        hostname: &str,
    ) -> Result<[u8; 4], i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.dns_resolve(sys, hostname, None);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let ip = stack.dns_resolve(Ipv4Addr::QEMU_DNS, hostname, 200_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(ip.octets())
    }

    fn net_tcp_connect(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        ip: [u8; 4],
        port: u16,
    ) -> Result<u32, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.tcp_connect(sys, ip, port, 200_000);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let cid = stack.tcp_connect(Ipv4Addr(ip), port, 200_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(cid as u32)
    }

    fn net_tcp_listen(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        port: u16,
    ) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.tcp_listen(sys, port);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_listen(port);
        Ok(())
    }

    fn net_tcp_accept(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        port: u16,
        max_polls: u32,
    ) -> Result<(u32, [u8; 4], u16), i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let polls = max_polls.min(200_000);
            return match svc.tcp_accept(sys, port, polls)? {
                Some(acc) => Ok((acc.conn_id, acc.peer_ip, acc.peer_port)),
                None => Err(errno::ERR_AGAIN),
            };
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let polls = (max_polls as usize).clamp(1, 200_000);
        for _ in 0..polls {
            let _ = stack.poll_once();
            if let Some(cid) = stack.tcp_accept(port) {
                let (peer_ip, peer_port) = stack
                    .tcp_peer_addr(cid)
                    .unwrap_or((Ipv4Addr::UNSPECIFIED, 0));
                return Ok((cid as u32, peer_ip.octets(), peer_port));
            }
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        }
        Err(errno::ERR_AGAIN)
    }

    fn net_tcp_send(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
        data: &[u8],
    ) -> Result<usize, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.tcp_send(sys, conn_id, data);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_send(conn_id as usize, data)
    }

    fn net_tcp_recv(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
        max_polls: u32,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let polls = max_polls.min(MAX_TCP_RECV_POLLS);
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return match svc.tcp_recv(sys, conn_id, polls, out) {
                Err(errno::ERR_TIMEOUT) if polls == 0 => Err(errno::ERR_AGAIN),
                other => other,
            };
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        match stack.tcp_recv_into(conn_id as usize, out, polls as usize, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        }) {
            Err(errno::ERR_TIMEOUT) if polls == 0 => Err(errno::ERR_AGAIN),
            other => other,
        }
    }

    fn net_tcp_close(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
    ) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.tcp_close(sys, conn_id);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_close(conn_id as usize)
    }

    fn net_udp_send(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        dst_ip: [u8; 4],
        dst_port: u16,
        src_port: u16,
        data: &[u8],
    ) -> Result<usize, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.udp_send(sys, dst_ip, dst_port, src_port, data);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.udp_send(Ipv4Addr(dst_ip), dst_port, src_port, data, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(data.len())
    }

    fn net_udp_recv(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        local_port: u16,
        out: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return match svc.udp_recv(sys, local_port, 50_000, out)? {
                Some((src_ip, src_port, n)) => Ok((n, src_ip, src_port)),
                None => Err(errno::ERR_AGAIN),
            };
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        for _ in 0..50_000 {
            let _ = stack.poll_once();
            if let Some((src_ip, src_port, payload)) = stack.udp_recv(local_port) {
                let n = payload.len().min(out.len());
                out[..n].copy_from_slice(&payload[..n]);
                return Ok((n, src_ip.octets(), src_port));
            }
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        }
        Err(errno::ERR_AGAIN)
    }

    fn attach_direct_net_client(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Option<(CapId, u32)> {
        let (svc, _, _) = self.net_svc.as_mut()?;
        let (ep_cap, _) = crate::supervisor::create_endpoint(sys, next_ud).ok()?;
        match svc.attach_client(sys, ep_cap, cairn_svc::NET_CLIENT_SLAB_SLOT_SIZE) {
            Ok(slot) => Some((ep_cap, slot)),
            Err(_) => {
                let _ = sys.submit_sync(cairn_test::sqe_cap_revoke(
                    ep_cap,
                    cairn_test::sqe_flags::FORCE_CASCADE,
                    crate::bump_ud(next_ud),
                ));
                None
            }
        }
    }

    fn detach_direct_net_client(&mut self, sys: &mut SystemRing, slot: u32) {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let _ = svc.detach_client(sys, slot);
        }
    }

    fn on_cap_denied(
        &mut self,
        sys: &mut SystemRing,
        _next_ud: &mut u64,
        opcode: u16,
        required: ProcCaps,
    ) {
        self.denied_caps = self.denied_caps | required;
        if let Some((log_svc, _, _)) = self.log_svc.as_mut() {
            let msg = format!(
                "denied proc_op={} (missing {})",
                opcode,
                required.format_summary()
            );
            let _ = log_svc.append_audit(
                sys,
                self.init_dom_id,
                0,
                AuditKind::CapDenied,
                self.prog_name,
                &msg,
            );
        }
    }

    fn perm_request(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        cap_kind: u16,
        scope: u8,
        target: &str,
        reason: &str,
        binary_sha256: &[u8; 32],
    ) -> Result<(u64, u8), i64> {
        let now_ns = match submit_checked(
            sys,
            sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, bump_ud(next_ud)),
        ) {
            Ok(cqe) => cqe.aux64,
            Err(_) => 0,
        };
        let res = self.sak_inbox.submit(
            self.caller_dom_id,
            self.prog_name,
            self.caller_tier,
            cap_kind,
            scope,
            target,
            reason,
            *binary_sha256,
            now_ns,
        );
        if let Ok((req_id, _)) = res
            && let Some((log_svc, _, _)) = self.log_svc.as_mut()
        {
            let msg = format!(
                "SAK inbox #{} from {} (dom {}): {} '{}'",
                req_id,
                self.prog_name,
                self.caller_dom_id,
                cairn_svc::perm::perm_cap_name(cap_kind),
                target
            );
            let _ = log_svc.append_audit(
                sys,
                self.caller_dom_id,
                0,
                AuditKind::SakEscalation,
                "sak-inbox",
                &msg,
            );
        }
        res
    }

    fn perm_poll(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        req_id: u64,
    ) -> Result<(u8, u8), i64> {
        self.sak_inbox.poll(self.caller_dom_id, req_id)
    }

    fn sak_inbox_list(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Result<Vec<ProcSakInboxEntry>, i64> {
        if !self.allow_sys_ops_effective() {
            return Err(errno::ERR_PERM);
        }
        Ok(self
            .sak_inbox
            .pending_requests()
            .into_iter()
            .map(|r| ProcSakInboxEntry {
                req_id: r.req_id,
                dom_id: r.dom_id,
                prog_name: r.alias.clone(),
                cap_kind: r.cap_kind,
                scope: r.requested_scope,
                target: r.target.clone(),
                reason: r.reason.clone(),
            })
            .collect())
    }

    fn sak_inbox_decide(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        req_id: u64,
        approve: bool,
        scope: u8,
    ) -> Result<(), i64> {
        if !self.allow_sys_ops_effective() {
            return Err(errno::ERR_PERM);
        }
        let now_ns = match submit_checked(
            sys,
            sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, bump_ud(next_ud)),
        ) {
            Ok(cqe) => cqe.aux64,
            Err(_) => 0,
        };
        let (req, granted_scope) = self
            .sak_inbox
            .decide_runtime(req_id, approve, scope, now_ns)?;
        if let Some((log_svc, _, _)) = self.log_svc.as_mut() {
            let (kind, verb) = if approve {
                (AuditKind::SakEscalation, "approved")
            } else {
                (AuditKind::CapDenied, "denied")
            };
            let msg = format!(
                "sak-ui {verb} #{} for {} (dom {}): {} '{}' [scope={}]",
                req.req_id,
                req.alias,
                req.dom_id,
                cairn_svc::perm::perm_cap_name(req.cap_kind),
                req.target,
                cairn_svc::perm::perm_scope_name(granted_scope),
            );
            let _ = log_svc.append_audit(sys, self.init_dom_id, 0, kind, "sak-inbox", &msg);
        }
        Ok(())
    }

    fn system_shutdown(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        exit_code: u32,
    ) -> Result<(), i64> {
        if !self.allow_sys_ops_effective() {
            self.denied_caps = self.denied_caps | ProcCaps::SYS_INSPECT;
            return Err(errno::ERR_PERM);
        }
        self.shutdown_requested = Some(exit_code);
        Ok(())
    }

    fn prog_name(&self) -> Option<&str> {
        Some(self.prog_name)
    }

    fn on_domain_fault(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        _dom_cap: CapId,
        dom_id: u32,
        fault: &super::io_trait::DomainFaultSnapshot,
        load_bias: u64,
        symbols: &CrashSymbols,
        flight_tail: &[u8],
    ) {
        if let Some((crash_svc, _, _)) = self.crash_svc.as_mut() {
            let mono_ns = match submit_checked(
                sys,
                sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, bump_ud(next_ud)),
            ) {
                Ok(cqe) => cqe.aux64,
                Err(_) => 0,
            };
            let report = CrashReport {
                crash_id: 0,
                domain_id: dom_id,
                vcore_id: 0,
                arch: current_crash_arch(),
                fault_kind: crash_fault::PAGE_FAULT,
                service_name: String::from(self.prog_name),
                mono_ns,
                load_bias,
                pc: fault.pc,
                sp: fault.sp,
                fp: fault.fp,
                lr: fault.lr,
                far: fault.far,
                esr: fault.esr,
                backtrace: fault.backtrace.clone(),
                flight_tail: flight_tail.to_vec(),
            };
            let _ = crash_svc.record_crash_with_symbols(sys, &report, symbols);
        }
    }
}
