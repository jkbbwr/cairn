//! `cairn.sh.v1` User-tier RPC dispatcher and upstream SAK console byte filter.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_sh::ShellHost;
use cairn_test::{Cqe, SlabView, Sqe, errno};

use super::InitShellHost;
use super::storage_ops::is_forbidden_user_store_tag;

/// Maximum byte length serviced for chunked `sh_op::FS_CAT` / `sh_op::STORE_GET` reads.
const MAX_SH_RPC_READ_BYTES: usize = 2 * 1024 * 1024;
/// Bit flag in `sh_op::NET_HTTP_GET` `args[2]` opting into insecure TLS verification.
const SH_HTTP_FLAG_INSECURE_BIT: u64 = 1 << 1;

impl InitShellHost {
    /// Read available console bytes upstream of `User sh`, intercepting `SAK_BYTE` (`Ctrl+]` / `0x1D`)
    /// so `sh` can never observe, forge, or suppress the Secure Attention Key.
    fn read_console_filtered(&mut self, max_bytes: usize, out: &mut [u8]) -> (usize, bool) {
        let limit = max_bytes.min(out.len());
        let mut copied = 0usize;
        let mut saw_sak = false;
        while copied < limit {
            let Some(b) = self.read_byte() else {
                break;
            };
            if b == cairn_sh::SAK_BYTE {
                saw_sak = true;
                break;
            }
            out[copied] = b;
            copied += 1;
        }
        (copied, saw_sak)
    }

    /// Handle one `cairn.sh.v1` User-tier RPC SQE from the isolated `sh` domain.
    /// Returns `(reply_cqe, sak_triggered)`.
    pub(super) fn handle_sh_rpc_sqe(&mut self, sqe: Sqe, slab: SlabView) -> (Cqe, bool) {
        let caller_id = self.boot.domain_id;
        self.handle_sh_rpc_sqe_with_priv(sqe, slab, false, caller_id)
    }

    /// Handle one `cairn.sh.v1` RPC SQE with explicit supervisor privilege (`is_admin = true`
    /// ONLY for supervisor-spawned `TrustTier::System` SAK Admin Console sessions).
    pub(crate) fn handle_sh_rpc_sqe_with_priv(
        &mut self,
        sqe: Sqe,
        mut slab: SlabView,
        is_admin: bool,
        caller_id: u32,
    ) -> (Cqe, bool) {
        use cairn_svc::sh_rpc::{
            SH_EXEC_FLAG_CAPTURE_STDOUT, SH_HTTP_FLAG_TLS, SH_REQ_SLOT_IDX, SH_RESP_SLOT_IDX,
            ShNetInfo, ShSysInfo, WireReader, WireWriter, encode_exec_response, encode_fs_entry,
            encode_initrd_entry, encode_snap_entry, encode_store_obj_record, sh_op,
        };

        let slot_size = slab.slot_size() as usize;
        let req_bytes: Vec<u8> = if sqe.len > 0
            && sqe.slab_slot == slab.slab_slot()
            && sqe.slab_gen == slab.slab_gen()
            && let Some(slice) = slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
        {
            slice.to_vec()
        } else {
            Vec::new()
        };

        let mut reply_slab_extra = |bytes: &[u8], extra: u32| -> Cqe {
            let n = bytes.len().min(slot_size);
            if n == 0 || slab.write_from(SH_RESP_SLOT_IDX, 0, &bytes[..n]) {
                Cqe::slab(
                    sqe.user_data,
                    n as i64,
                    0,
                    slab.slab_slot(),
                    slab.slab_gen(),
                    SH_RESP_SLOT_IDX,
                    extra,
                )
            } else {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            }
        };
        let mut reply_slab = |bytes: &[u8]| -> Cqe { reply_slab_extra(bytes, 0) };

        match sqe.opcode {
            sh_op::CONSOLE_WRITE => {
                if let Ok(s) = core::str::from_utf8(&req_bytes) {
                    self.write_str(s);
                }
                (
                    Cqe::slab(
                        sqe.user_data,
                        req_bytes.len() as i64,
                        0,
                        slab.slab_slot(),
                        slab.slab_gen(),
                        SH_REQ_SLOT_IDX,
                        0,
                    ),
                    false,
                )
            }
            sh_op::CONSOLE_READ => {
                let want = (sqe.len as usize).min(slot_size);
                let mut buf = vec![0u8; want];
                let (n, sak) = self.read_console_filtered(want, &mut buf);
                (reply_slab(&buf[..n]), sak)
            }
            sh_op::CONSOLE_WAIT => {
                let timeout_ms = sqe.args[0].min(100);
                let want = (sqe.len as usize).min(slot_size);
                let mut buf = vec![0u8; want];
                let (mut n, mut sak) = self.read_console_filtered(want, &mut buf);
                if n == 0 && !sak && timeout_ms > 0 {
                    self.wait_for_input_or_timeout(timeout_ms);
                    let (n2, sak2) = self.read_console_filtered(want, &mut buf);
                    n = n2;
                    sak = sak2;
                }
                (reply_slab(&buf[..n]), sak)
            }
            sh_op::MONOTONIC_NS => (
                Cqe {
                    user_data: sqe.user_data,
                    result: errno::OK,
                    flags: 0,
                    aux32: 0,
                    aux64: self.monotonic_ns(),
                },
                false,
            ),
            sh_op::SYS_INFO => {
                let info = self.sys_info();
                let wire = ShSysInfo {
                    online_cpus: info.online_cpus,
                    iommu_kind: info.iommu_kind,
                    total_frames: info.total_frames,
                    free_frames: info.free_frames,
                    sqpoll_serviced: info.sqpoll_serviced,
                };
                (reply_slab(&wire.to_bytes()), false)
            }
            sh_op::WALL_CLOCK => match self.wall_clock_unix_secs() {
                Some(secs) => (
                    Cqe {
                        user_data: sqe.user_data,
                        result: 1,
                        flags: 0,
                        aux32: 0,
                        aux64: secs,
                    },
                    false,
                ),
                None => (Cqe::simple(sqe.user_data, 0, 0), false),
            },
            sh_op::RANDOM_BYTES => {
                let want = (sqe.len as usize).min(slot_size);
                let mut buf = vec![0u8; want];
                match self.random_bytes(&mut buf) {
                    Ok(n) => (reply_slab(&buf[..n]), false),
                    Err(e) => (Cqe::simple(sqe.user_data, e, 0), false),
                }
            }
            sh_op::LIST_INITRD => {
                let list = self.list_initrd();
                let mut out = vec![0u8; slot_size];
                let mut w = WireWriter::new(&mut out);
                let _ = w.write_u16(0);
                let mut count = 0u16;
                for (name, size) in list {
                    if !encode_initrd_entry(&mut w, &name, size as u32) {
                        break;
                    }
                    count = count.saturating_add(1);
                }
                let _ = w.patch_u16(0, count);
                let len = w.finish();
                (reply_slab(&out[..len]), false)
            }
            sh_op::FS_LS => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_str16() {
                    Some(path) => match self.fs_ls(path) {
                        Ok(entries) => {
                            let max_resp = (sqe.args[0] as usize).clamp(4, slot_size);
                            let mut out = vec![0u8; max_resp];
                            let mut w = WireWriter::new(&mut out);
                            let _ = w.write_u16(0);
                            let mut count = 0u16;
                            for e in entries {
                                if !encode_fs_entry(&mut w, &e.name, e.size, e.is_dir) {
                                    break;
                                }
                                count = count.saturating_add(1);
                            }
                            let _ = w.patch_u16(0, count);
                            let len = w.finish();
                            reply_slab(&out[..len])
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::FS_CAT => {
                let mut r = WireReader::new(&req_bytes);
                let max_resp = (sqe.args[0] as usize).min(slot_size);
                let byte_offset = sqe.args[1] as usize;
                let need = byte_offset
                    .saturating_add(max_resp)
                    .min(MAX_SH_RPC_READ_BYTES);
                let cqe = match r.read_str16() {
                    Some(path) => match self.fs_cat(path, need) {
                        Ok(data) => {
                            let slice = data.get(byte_offset..).unwrap_or(&[]);
                            let total = data.len().min(u32::MAX as usize) as u32;
                            reply_slab_extra(&slice[..slice.len().min(max_resp)], total)
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::EXT4_MKDIR => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(p) => self.ext4_mkdir(p).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::EXT4_WRITE => {
                let mut r = WireReader::new(&req_bytes);
                let res = match (r.read_str16(), r.read_bytes16()) {
                    (Some(p), Some(d)) => self.ext4_write(p, d).err().unwrap_or(errno::OK),
                    _ => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::EXT4_RM => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(p) => self.ext4_rm(p).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_QUERY => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_u16() {
                    Some(fc) => {
                        let mut filters: Vec<(&str, &str)> = Vec::new();
                        let mut ok = true;
                        for _ in 0..fc {
                            if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                filters.push((k, v));
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        if !ok {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        } else {
                            match self.store_query(&filters) {
                                Ok(objs) => {
                                    let max_resp = (sqe.args[0] as usize).clamp(4, slot_size);
                                    let start_idx = sqe.args[1] as usize;
                                    let mut out = vec![0u8; max_resp];
                                    let mut w = WireWriter::new(&mut out);
                                    let _ = w.write_u16(0);
                                    let mut count = 0u16;
                                    for o in objs.iter().skip(start_idx) {
                                        let tag_refs: Vec<(&str, &str)> = o
                                            .tags
                                            .iter()
                                            .map(|(k, v)| (k.as_str(), v.as_str()))
                                            .collect();
                                        if !encode_store_obj_record(
                                            &mut w,
                                            o.id,
                                            &o.name,
                                            o.size as u64,
                                            o.generation,
                                            o.sealed,
                                            &tag_refs,
                                        ) {
                                            break;
                                        }
                                        count = count.saturating_add(1);
                                    }
                                    let consumed = start_idx.saturating_add(count as usize);
                                    let next_cursor = if count > 0 && consumed < objs.len() {
                                        consumed as u32
                                    } else {
                                        0
                                    };
                                    let _ = w.patch_u16(0, count);
                                    let len = w.finish();
                                    reply_slab_extra(&out[..len], next_cursor)
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_PUT => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match (r.read_str16(), r.read_u16()) {
                    (Some(name), Some(tc)) => {
                        let mut tags: Vec<(&str, &str)> = Vec::new();
                        let mut ok = true;
                        for _ in 0..tc {
                            if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                tags.push((k, v));
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        match (ok, r.read_bytes16()) {
                            (true, Some(data)) => {
                                let denied = !is_admin
                                    && (self.is_system_owned_store_object(name)
                                        || tags.iter().any(|&(k, v)| {
                                            is_forbidden_user_store_tag(k, Some(v), false)
                                        }));
                                if denied {
                                    self.record_audit_event(
                                        cairn_svc::log_svc::AuditKind::CapDenied,
                                        "sh",
                                        "User sh attempted privileged STORE_PUT",
                                    );
                                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                                } else {
                                    if !is_admin && !tags.iter().any(|&(k, _)| k == "owner") {
                                        tags.push(("owner", "user"));
                                    }
                                    match self.store_put(name, &tags, data) {
                                        Ok(id) => Cqe::simple(sqe.user_data, id as i64, 0),
                                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                    }
                                }
                            }
                            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_APPEND => {
                let mut r = WireReader::new(&req_bytes);
                let res = match (r.read_str16(), r.read_bytes16()) {
                    (Some(n), Some(d)) => {
                        if !is_admin && self.is_system_owned_store_object(n) {
                            self.record_audit_event(
                                cairn_svc::log_svc::AuditKind::CapDenied,
                                "sh",
                                "User sh attempted STORE_APPEND on system object",
                            );
                            errno::ERR_PERM
                        } else {
                            self.store_append(n, d).err().unwrap_or(errno::OK)
                        }
                    }
                    _ => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_GET => {
                let mut r = WireReader::new(&req_bytes);
                let max_resp = (sqe.args[0] as usize).min(slot_size);
                let byte_offset = sqe.args[1] as usize;
                let cqe = match r.read_str16() {
                    Some(name) => match self.store_get(name) {
                        Ok(data) => {
                            let slice = data.get(byte_offset..).unwrap_or(&[]);
                            let total = data.len().min(u32::MAX as usize) as u32;
                            reply_slab_extra(&slice[..slice.len().min(max_resp)], total)
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_TAG_EDIT => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match (r.read_str16(), r.read_u16()) {
                    (Some(name), Some(ac)) => {
                        let mut add = Vec::new();
                        let mut ok = true;
                        for _ in 0..ac {
                            if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                add.push((k, v));
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        let mut rem = Vec::new();
                        if ok {
                            if let Some(rc) = r.read_u16() {
                                for _ in 0..rc {
                                    if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                        rem.push((k, v));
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
                        } else if !is_admin
                            && (self.is_system_owned_store_object(name)
                                || add
                                    .iter()
                                    .any(|&(k, v)| is_forbidden_user_store_tag(k, Some(v), false))
                                || rem.iter().any(|&(k, _)| k == "owner"))
                        {
                            self.record_audit_event(
                                cairn_svc::log_svc::AuditKind::CapDenied,
                                "sh",
                                "User sh attempted privileged STORE_TAG_EDIT",
                            );
                            Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                        } else {
                            match self.store_tag_edit(name, &add, &rem) {
                                Ok(updated) => {
                                    let max_resp = (sqe.args[0] as usize).clamp(4, slot_size);
                                    let mut out = vec![0u8; max_resp];
                                    let mut w = WireWriter::new(&mut out);
                                    let refs: Vec<(&str, &str)> = updated
                                        .iter()
                                        .map(|(k, v)| (k.as_str(), v.as_str()))
                                        .collect();
                                    let _ = w.write_kv_list(&refs);
                                    let len = w.finish();
                                    reply_slab(&out[..len])
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_SEAL => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(n) => {
                        if !is_admin && self.is_system_owned_store_object(n) {
                            self.record_audit_event(
                                cairn_svc::log_svc::AuditKind::CapDenied,
                                "sh",
                                "User sh attempted STORE_SEAL on system object",
                            );
                            errno::ERR_PERM
                        } else {
                            self.store_seal(n).err().unwrap_or(errno::OK)
                        }
                    }
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_DELETE => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(n) => {
                        if !is_admin && self.is_system_owned_store_object(n) {
                            self.record_audit_event(
                                cairn_svc::log_svc::AuditKind::CapDenied,
                                "sh",
                                "User sh attempted STORE_DELETE on system object",
                            );
                            errno::ERR_PERM
                        } else {
                            self.store_delete(n).err().unwrap_or(errno::OK)
                        }
                    }
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_SNAP_CREATE => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_str16() {
                    Some(n) => match self.store_snap_create(n) {
                        Ok(txg) => Cqe::simple(sqe.user_data, txg as i64, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_SNAP_LIST => {
                let cqe = match self.store_snap_list() {
                    Ok(snaps) => {
                        let max_resp = (sqe.len as usize).clamp(4, slot_size);
                        let mut out = vec![0u8; max_resp];
                        let mut w = WireWriter::new(&mut out);
                        let _ = w.write_u16(0);
                        let mut count = 0u16;
                        for s in snaps {
                            if !encode_snap_entry(&mut w, &s.name, s.txg, s.object_count as u32) {
                                break;
                            }
                            count = count.saturating_add(1);
                        }
                        let _ = w.patch_u16(0, count);
                        let len = w.finish();
                        reply_slab(&out[..len])
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_ROLLBACK => {
                if !is_admin {
                    self.record_audit_event(
                        cairn_svc::log_svc::AuditKind::CapDenied,
                        "sh",
                        "User sh attempted Admin-gated STORE_ROLLBACK",
                    );
                    (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
                } else {
                    let mut r = WireReader::new(&req_bytes);
                    let res = match r.read_str16() {
                        Some(n) => self.store_rollback(n).err().unwrap_or(errno::OK),
                        None => errno::ERR_INVAL,
                    };
                    (Cqe::simple(sqe.user_data, res, 0), false)
                }
            }
            sh_op::NET_INFO => {
                let cqe = match self.net_info() {
                    Ok(ni) => {
                        let wire = ShNetInfo {
                            mac: ni.mac,
                            _pad: [0; 2],
                            ip: ni.ip,
                            mask: ni.mask,
                            gateway: ni.gateway,
                            iommu_kind: ni.iommu_kind,
                        };
                        reply_slab(&wire.to_bytes())
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::NET_DNS_RESOLVE => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_str16() {
                    Some(host) => match self.net_dns_resolve(host) {
                        Ok(ip) => Cqe {
                            user_data: sqe.user_data,
                            result: errno::OK,
                            flags: 0,
                            aux32: u32::from_be_bytes(ip),
                            aux64: 0,
                        },
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::NET_PING => {
                let ip = (sqe.args[0] as u32).to_be_bytes();
                let seq = sqe.args[1] as u16;
                let cqe = match self.net_ping(ip, seq) {
                    Ok(rtt_us) => Cqe::simple(sqe.user_data, rtt_us as i64, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::NET_HTTP_GET => {
                let mut r = WireReader::new(&req_bytes);
                let ip = (sqe.args[0] as u32).to_be_bytes();
                let port = sqe.args[1] as u16;
                let use_tls = (sqe.args[2] & SH_HTTP_FLAG_TLS) != 0;
                let insecure = (sqe.args[2] & SH_HTTP_FLAG_INSECURE_BIT) != 0;
                let max_resp = (sqe.args[3] as usize).min(slot_size);
                let cqe = match (r.read_str16(), r.read_str16()) {
                    (Some(host_hdr), Some(path)) => {
                        let res = if use_tls {
                            self.net_https_get_with_opts(ip, port, host_hdr, path, insecure)
                        } else {
                            self.net_http_get(ip, port, host_hdr, path)
                        };
                        match res {
                            Ok(bytes) => reply_slab(&bytes[..bytes.len().min(max_resp)]),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::EXEC_USER_PROGRAM => {
                let mut r = WireReader::new(&req_bytes);
                let capture = (sqe.args[0] & SH_EXEC_FLAG_CAPTURE_STDOUT) != 0;
                let max_resp = (sqe.args[1] as usize).clamp(16, slot_size);
                let cqe = match (r.read_str16(), r.read_u16()) {
                    (Some(name), Some(argc)) => {
                        let mut arg_strs: Vec<&str> = Vec::new();
                        let mut ok = true;
                        for _ in 0..argc {
                            if let Some(a) = r.read_str16() {
                                arg_strs.push(a);
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        let mut env_pairs: Vec<(&str, &str)> = Vec::new();
                        if ok {
                            if let Some(ec) = r.read_u16() {
                                for _ in 0..ec {
                                    if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                        env_pairs.push((k, v));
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
                        } else {
                            let mut cap_buf = String::new();
                            let exec_res = if is_admin {
                                if capture {
                                    self.exec_program_inner(
                                        name,
                                        &arg_strs,
                                        &env_pairs,
                                        Some(&mut cap_buf),
                                        true,
                                    )
                                } else {
                                    self.exec_program_inner(
                                        name,
                                        &arg_strs,
                                        &env_pairs,
                                        None,
                                        true,
                                    )
                                }
                            } else if capture {
                                self.exec_user_only_program(
                                    caller_id,
                                    name,
                                    &arg_strs,
                                    &env_pairs,
                                    Some(&mut cap_buf),
                                )
                            } else {
                                self.exec_user_only_program(
                                    caller_id,
                                    name,
                                    &arg_strs,
                                    &env_pairs,
                                    None,
                                )
                            };
                            match exec_res {
                                Ok(opt_code) => {
                                    let (found, code) = match opt_code {
                                        Some(c) => (true, c),
                                        None => (false, 0),
                                    };
                                    let mut out = vec![0u8; max_resp];
                                    let max_cap = max_resp.saturating_sub(16);
                                    let cap_slice = &cap_buf.as_bytes()[..cap_buf.len().min(max_cap)];
                                    match encode_exec_response(&mut out, found, code, cap_slice) {
                                        Some(len) => reply_slab(&out[..len]),
                                        None => Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0),
                                    }
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::NET_SNTP_SYNC => {
                let ip = (sqe.args[0] as u32).to_be_bytes();
                let cqe = match self.net_sntp_sync(ip) {
                    Ok(unix_secs) => Cqe {
                        user_data: sqe.user_data,
                        result: errno::OK,
                        flags: 0,
                        aux32: 0,
                        aux64: unix_secs,
                    },
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::READ_SERVICE_LOGS => {
                let mut r = WireReader::new(&req_bytes);
                let max_lines = (sqe.args[0] as usize).clamp(1, 256);
                let max_resp = (sqe.args[1] as usize).clamp(4, slot_size);
                let cqe = match r.read_str16() {
                    Some(service) => match self.read_service_logs(service, max_lines) {
                        Ok(lines) => {
                            let mut out = vec![0u8; max_resp];
                            let mut w = WireWriter::new(&mut out);
                            let _ = w.write_u16(0);
                            let mut count = 0u16;
                            for line in lines {
                                if !w.write_str16(&line) {
                                    break;
                                }
                                count = count.saturating_add(1);
                            }
                            let _ = w.patch_u16(0, count);
                            let len = w.finish();
                            reply_slab(&out[..len])
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::BOOT_TREE_SOURCE => {
                let max_resp = (sqe.len as usize).min(slot_size);
                let cqe = match self.boot_tree_source() {
                    Some(src) => {
                        let bytes = src.as_bytes();
                        let mut len = bytes.len().min(max_resp);
                        while len > 0 && !src.is_char_boundary(len) {
                            len -= 1;
                        }
                        reply_slab_extra(&bytes[..len], 1)
                    }
                    None => reply_slab_extra(&[], 0),
                };
                (cqe, false)
            }
            sh_op::STORE_GET_BY_ID => {
                let id = sqe.args[0];
                let max_resp = (sqe.args[1] as usize).min(slot_size);
                let byte_offset = sqe.args[2] as usize;
                let cqe = match self.store_get_by_id(id) {
                    Ok(data) => {
                        let slice = data.get(byte_offset..).unwrap_or(&[]);
                        let total = data.len().min(u32::MAX as usize) as u32;
                        reply_slab_extra(&slice[..slice.len().min(max_resp)], total)
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::FS_LIST_MOUNTS
            | sh_op::AUDIT_VERIFY
            | sh_op::AUDIT_TAIL
            | sh_op::TIME_STATUS
            | sh_op::SESSION_LIST
            | sh_op::SESSION_WHO
            | sh_op::SESSION_LOCK
            | sh_op::DNS_STATS
            | sh_op::DNS_HOSTS
            | sh_op::DEV_LIST
            | sh_op::DEV_EVENTS
            | sh_op::DEV_POWER
            | sh_op::CRASH_LIST
            | sh_op::CRASH_SHOW => {
                let max_resp = (sqe.len as usize).min(slot_size);
                let res = match sqe.opcode {
                    sh_op::FS_LIST_MOUNTS => self.fs_list_mounts(),
                    sh_op::AUDIT_VERIFY => self.audit_verify(),
                    sh_op::AUDIT_TAIL => self.audit_tail((sqe.args[0] as usize).clamp(1, 500)),
                    sh_op::TIME_STATUS => self.time_status(),
                    sh_op::SESSION_LIST => self.session_list(),
                    sh_op::SESSION_WHO => self.session_who(),
                    sh_op::SESSION_LOCK => self.session_lock(),
                    sh_op::DNS_STATS => self.dns_stats(),
                    sh_op::DNS_HOSTS => self.dns_hosts(),
                    sh_op::DEV_LIST => self.dev_list(),
                    sh_op::DEV_EVENTS => self.dev_events(),
                    sh_op::DEV_POWER => self.dev_power(),
                    sh_op::CRASH_LIST => self.crash_list(),
                    sh_op::CRASH_SHOW => self.crash_show(sqe.args[0]),
                    _ => Err(errno::ERR_NOSYS),
                };
                let cqe = match res {
                    Ok(text) => {
                        let bytes = text.as_bytes();
                        let mut len = bytes.len().min(max_resp);
                        while len > 0 && !text.is_char_boundary(len) {
                            len -= 1;
                        }
                        reply_slab(&bytes[..len])
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::SESSION_SET_SPACE => {
                let mut r = WireReader::new(&req_bytes);
                let max_resp = (sqe.args[0] as usize).min(slot_size);
                let cqe = match r.read_str16() {
                    Some(space) => match self.session_set_space(space) {
                        Ok(text) => {
                            let bytes = text.as_bytes();
                            let mut len = bytes.len().min(max_resp);
                            while len > 0 && !text.is_char_boundary(len) {
                                len -= 1;
                            }
                            reply_slab(&bytes[..len])
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::AUDIO_CMD => {
                let mut r = WireReader::new(&req_bytes);
                let max_resp = (sqe.args[0] as usize).min(slot_size);
                let cqe = match r.read_str16() {
                    Some(args) => match self.audio_cmd(args) {
                        Ok(text) => {
                            let bytes = text.as_bytes();
                            let mut len = bytes.len().min(max_resp);
                            while len > 0 && !text.is_char_boundary(len) {
                                len -= 1;
                            }
                            reply_slab(&bytes[..len])
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::DEBUG_TOPPLE => {
                if !is_admin {
                    self.record_audit_event(
                        cairn_svc::log_svc::AuditKind::CapDenied,
                        "sh",
                        "User sh attempted Admin-gated DEBUG_TOPPLE",
                    );
                    (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
                } else {
                    let mode = sqe.args[0] as u32;
                    let cqe = match self.trigger_topple(mode) {
                        Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    };
                    (cqe, false)
                }
            }
            sh_op::LIST_DOMAINS => {
                if !is_admin {
                    (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
                } else {
                    let domains = self.list_domains();
                    let rec_size = core::mem::size_of::<cairn_svc::proc::ProcDomainRecord>();
                    let req_max = if sqe.args[0] > 0 {
                        sqe.args[0] as usize
                    } else {
                        sqe.len as usize
                    };
                    let max_resp = req_max.min(slot_size);
                    let mut out = Vec::with_capacity(max_resp);
                    for d in domains {
                        if out.len() + rec_size > max_resp {
                            break;
                        }
                        let mut rec = cairn_svc::proc::ProcDomainRecord {
                            cap_id: d.cap_id,
                            domain_id: d.domain_id,
                            trust_tier: d.trust_tier as u8,
                            state: d.state.clamp(0, 255) as u8,
                            tap_active: u8::from(d.tap_active),
                            alias_len: 0,
                            _pad: 0,
                            ring_enters: d.ring_enters,
                            sqes_processed: d.sqes_processed,
                            faults_inline: d.faults_inline,
                            faults_pager: d.faults_pager,
                            quota_used: d.quota_used,
                            quota_limit: d.quota_limit,
                            alias: [0u8; 32],
                        };
                        let ab = d.alias.as_bytes();
                        let alen = ab.len().min(32);
                        rec.alias[..alen].copy_from_slice(&ab[..alen]);
                        rec.alias_len = alen as u8;
                        let bytes = unsafe {
                            core::slice::from_raw_parts(
                                (&rec as *const cairn_svc::proc::ProcDomainRecord) as *const u8,
                                rec_size,
                            )
                        };
                        out.extend_from_slice(bytes);
                    }
                    (reply_slab(&out), false)
                }
            }
            sh_op::SYSTEM_SHUTDOWN => {
                if !is_admin {
                    self.record_audit_event(
                        cairn_svc::log_svc::AuditKind::CapDenied,
                        "sh",
                        "User sh attempted Admin-gated SYSTEM_SHUTDOWN",
                    );
                    (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
                } else if sqe.args[1] != 0 {
                    self.reboot()
                } else {
                    self.shutdown(sqe.args[0] as u32)
                }
            }
            sh_op::SAK_INBOX_LIST => {
                if !is_admin {
                    self.record_audit_event(
                        cairn_svc::log_svc::AuditKind::CapDenied,
                        "sh",
                        "User sh attempted Admin-gated SAK_INBOX_LIST",
                    );
                    (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
                } else {
                    let txt = self.sak_inbox.format_inbox_text();
                    (reply_slab(txt.as_bytes()), false)
                }
            }
            sh_op::SAK_INBOX_DECIDE => {
                if !is_admin {
                    self.record_audit_event(
                        cairn_svc::log_svc::AuditKind::CapDenied,
                        "sh",
                        "User sh attempted Admin-gated SAK_INBOX_DECIDE",
                    );
                    (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
                } else {
                    let req_id = sqe.args[0];
                    let approve = sqe.args[1] != 0;
                    let scope = sqe.args[2] as u8;
                    match self.sak_inbox_decide(req_id, approve, scope) {
                        Ok(txt) => (reply_slab(txt.as_bytes()), false),
                        Err(e) => (Cqe::simple(sqe.user_data, e, 0), false),
                    }
                }
            }
            sh_op::SAK_GRANTS_LIST => {
                if !is_admin {
                    self.record_audit_event(
                        cairn_svc::log_svc::AuditKind::CapDenied,
                        "sh",
                        "User sh attempted Admin-gated SAK_GRANTS_LIST",
                    );
                    (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
                } else {
                    let txt = self.sak_inbox.format_grants_text();
                    (reply_slab(txt.as_bytes()), false)
                }
            }
            sh_op::SAK_CAP_LIST => {
                if !is_admin {
                    self.record_audit_event(
                        cairn_svc::log_svc::AuditKind::CapDenied,
                        "sh",
                        "User sh attempted Admin-gated SAK_CAP_LIST",
                    );
                    (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
                } else {
                    let txt = self.sak_cap_list_text();
                    (reply_slab(txt.as_bytes()), false)
                }
            }
            sh_op::SAK_CAP_SET => {
                if !is_admin {
                    self.record_audit_event(
                        cairn_svc::log_svc::AuditKind::CapDenied,
                        "sh",
                        "User sh attempted Admin-gated SAK_CAP_SET",
                    );
                    (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
                } else {
                    let parsed = (|| {
                        let mut r = WireReader::new(&req_bytes);
                        let path = String::from(r.read_str16()?);
                        let caps = String::from(r.read_str16()?);
                        Some((path, caps))
                    })();
                    match parsed {
                        Some((path, caps)) => match self.sak_cap_set(&path, &caps) {
                            Ok(txt) => (reply_slab(txt.as_bytes()), false),
                            Err(e) => (Cqe::simple(sqe.user_data, e, 0), false),
                        },
                        None => (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false),
                    }
                }
            }
            sh_op::SAK_CAP_REVOKE => {
                if !is_admin {
                    self.record_audit_event(
                        cairn_svc::log_svc::AuditKind::CapDenied,
                        "sh",
                        "User sh attempted Admin-gated SAK_CAP_REVOKE",
                    );
                    (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
                } else {
                    let target = (|| {
                        let mut r = WireReader::new(&req_bytes);
                        Some(String::from(r.read_str16()?))
                    })();
                    match target {
                        Some(t) => match self.sak_cap_revoke(&t) {
                            Ok(txt) => (reply_slab(txt.as_bytes()), false),
                            Err(e) => (Cqe::simple(sqe.user_data, e, 0), false),
                        },
                        None => (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false),
                    }
                }
            }
            sh_op::VOUCH_REQUEST => {
                let scope = sqe.args[0] as u8;
                let parsed = (|| {
                    let mut r = WireReader::new(&req_bytes);
                    let prog = String::from(r.read_str16()?);
                    let argc = r.read_u16()? as usize;
                    if argc > 64 {
                        return None;
                    }
                    let mut args = Vec::with_capacity(argc);
                    for _ in 0..argc {
                        args.push(String::from(r.read_str16()?));
                    }
                    let extra_caps = String::from(r.read_str16()?);
                    Some((prog, args, extra_caps))
                })();
                match parsed {
                    Some((prog, args, extra_caps)) => {
                        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                        match self.vouch_request_impl(
                            caller_id,
                            &prog,
                            &arg_refs,
                            scope,
                            &extra_caps,
                        ) {
                            Ok((req_id, state, caps_str)) => {
                                let mut out = vec![0u8; 256 + caps_str.len()];
                                let mut w = WireWriter::new(&mut out);
                                if w.write_u64(req_id)
                                    && w.write_u8(state)
                                    && w.write_str16(&caps_str)
                                {
                                    let len = w.finish();
                                    (reply_slab(&out[..len]), false)
                                } else {
                                    (Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0), false)
                                }
                            }
                            Err(e) => (Cqe::simple(sqe.user_data, e, 0), false),
                        }
                    }
                    None => (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false),
                }
            }
            sh_op::VOUCH_POLL => {
                let req_id = sqe.args[0];
                match self.vouch_poll_impl(caller_id, req_id) {
                    Ok((state, granted_scope)) => (
                        Cqe {
                            user_data: sqe.user_data,
                            result: state as i64,
                            flags: 0,
                            aux32: granted_scope as u32,
                            aux64: 0,
                        },
                        false,
                    ),
                    Err(e) => (Cqe::simple(sqe.user_data, e, 0), false),
                }
            }
            sh_op::VOUCH_CANCEL => {
                let req_id = sqe.args[0];
                self.vouch_cancel_impl(caller_id, req_id);
                (Cqe::simple(sqe.user_data, errno::OK, 0), false)
            }
            sh_op::FS_MOUNT
            | sh_op::FS_UMOUNT
            | sh_op::AUDIT_ROTATE
            | sh_op::TIME_SET_TZ
            | sh_op::DNS_ADD_HOST
            | sh_op::DNS_FLUSH
            | sh_op::CRASH_CLEAR => {
                self.record_audit_event(
                    cairn_svc::log_svc::AuditKind::CapDenied,
                    "sh",
                    "User sh attempted Admin-gated sh_rpc operation",
                );
                (Cqe::simple(sqe.user_data, errno::ERR_PERM, 0), false)
            }
            _ => (Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0), false),
        }
    }
}
