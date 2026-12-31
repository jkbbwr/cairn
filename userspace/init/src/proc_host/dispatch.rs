//! Top-level `cairn.proc.v1` SQE request dispatcher.

use alloc::string::String;
use alloc::vec::Vec;

use cairn_rt::InflightSlotSet;
use cairn_svc::proc::{
    decode_proc_spawn_arg, decode_proc_spawn_env_count, decode_proc_spawn_env_pair,
    decode_proc_spawn_header, encode_sak_inbox_entry,
};
use cairn_svc::{LAUNCH_MAX_ARGS, WireReader, WireWriter, proc_op};
use cairn_test::{CapId, Cqe, SlabView, Sqe, SystemRing, errno};

use super::dispatch_net::dispatch_net_sqe;
use super::dispatch_store_fs::dispatch_store_fs_sqe;
use super::io_trait::{ProcCaps, ProcIo};

const MAX_SPAWN_ENV: usize = 128;

/// Dispatches one `cairn.proc.v1` SQE from a child program and returns `(reply_cqe, exited)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_proc_sqe<IO: ProcIo>(
    sqe: Sqe,
    slab: &mut SlabView,
    inflight: &mut InflightSlotSet,
    expected_slab_slot: u16,
    expected_slab_gen: u16,
    interactive: bool,
    caps: ProcCaps,
    sys: &mut SystemRing,
    next_ud: &mut u64,
    io: &mut IO,
    exit_code: &mut i64,
) -> (Cqe, bool) {
    let mut exited = false;
    let reply = match sqe.opcode {
        proc_op::WRITE_STDOUT => {
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab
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
                let res = if sqe.len == 0 {
                    0
                } else {
                    match slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                        Some(src) => match io.write_stdout(sys, next_ud, src) {
                            Ok(n) => n as i64,
                            Err(e) => e,
                        },
                        None => errno::ERR_INVAL,
                    }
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

        proc_op::READ_STDIN => {
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab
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
                let res = if !interactive || sqe.len == 0 {
                    0
                } else {
                    match slab.slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                        Some(dst) => match io.read_stdin(sys, next_ud, dst) {
                            Ok(n) => n as i64,
                            Err(e) => e,
                        },
                        None => errno::ERR_INVAL,
                    }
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

        proc_op::STORE_GET | proc_op::FS_READ => {
            let req_cap = if sqe.opcode == proc_op::STORE_GET {
                ProcCaps::STORE_READ
            } else {
                ProcCaps::FS_READ
            };
            let dst_slot = sqe.args[0] as u32;
            let dst_max = sqe.args[1] as u32;
            let byte_offset = sqe.args[2] as usize;
            if !caps.contains(req_cap) {
                io.on_cap_denied(sys, next_ud, sqe.opcode, req_cap);
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || sqe.len == 0
                || slab
                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .is_none()
                || slab.validate_range(dst_slot, 0, dst_max).is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(sqe.slot_idx) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else if dst_slot != sqe.slot_idx && !inflight.acquire(dst_slot) {
                let _ = inflight.release(sqe.slot_idx);
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let key_opt = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(|b| core::str::from_utf8(b).ok())
                    .map(String::from);
                let cqe = match key_opt {
                    Some(key) => {
                        let read_res = if sqe.opcode == proc_op::STORE_GET {
                            io.store_get_chunk(sys, next_ud, &key, byte_offset, dst_max as usize)
                        } else {
                            io.fs_read_chunk(sys, next_ud, &key, byte_offset, dst_max as usize)
                        };
                        match read_res {
                            Ok(chunk) => {
                                let copy_len = chunk.len().min(dst_max as usize);
                                let ok = if copy_len == 0 {
                                    true
                                } else {
                                    slab.write_from(dst_slot, 0, &chunk[..copy_len])
                                };
                                if ok {
                                    Cqe::slab(
                                        sqe.user_data,
                                        copy_len as i64,
                                        0,
                                        sqe.slab_slot,
                                        sqe.slab_gen,
                                        dst_slot,
                                        0,
                                    )
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                if dst_slot != sqe.slot_idx {
                    let _ = inflight.release(dst_slot);
                }
                let _ = inflight.release(sqe.slot_idx);
                cqe
            }
        }

        proc_op::STORE_PUT | proc_op::FS_WRITE => {
            let req_cap = if sqe.opcode == proc_op::STORE_PUT {
                ProcCaps::STORE_WRITE
            } else {
                ProcCaps::FS_WRITE
            };
            let src_slot = sqe.args[0] as u32;
            let payload_len = sqe.args[1] as u32;
            let write_mode = sqe.args[2];
            let append = (write_mode & 1) != 0;
            let at_offset = (write_mode & 2) != 0;
            let byte_offset = sqe.args[3] as usize;
            if !caps.contains(req_cap) {
                io.on_cap_denied(sys, next_ud, sqe.opcode, req_cap);
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || sqe.len == 0
                || slab
                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .is_none()
                || slab.validate_range(src_slot, 0, payload_len).is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(sqe.slot_idx) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else if src_slot != sqe.slot_idx && !inflight.acquire(src_slot) {
                let _ = inflight.release(sqe.slot_idx);
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let key_opt = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(|b| core::str::from_utf8(b).ok())
                    .map(String::from);
                let payload_opt = if payload_len == 0 {
                    Some(Vec::new())
                } else {
                    slab.slot_slice(src_slot, 0, payload_len).map(<[u8]>::to_vec)
                };
                let res = match (key_opt, payload_opt) {
                    (Some(key), Some(payload)) => {
                        let write_res = if sqe.opcode == proc_op::STORE_PUT {
                            io.store_put_chunk(sys, next_ud, &key, &payload, append)
                        } else if at_offset {
                            match byte_offset.checked_add(payload.len()) {
                                None => Err(errno::ERR_OVERFLOW),
                                Some(end) if end > 128 * 1024 * 1024 => Err(errno::ERR_OVERFLOW),
                                Some(end) => {
                                    let mut cur = io
                                        .fs_read(sys, next_ud, &key, 128 * 1024 * 1024)
                                        .unwrap_or_default();
                                    if cur.len() < end {
                                        cur.resize(end, 0);
                                    }
                                    cur[byte_offset..end].copy_from_slice(&payload);
                                    io.fs_write(sys, next_ud, &key, &cur)
                                }
                            }
                        } else if append {
                            let mut cur = io
                                .fs_read(sys, next_ud, &key, 128 * 1024 * 1024)
                                .unwrap_or_default();
                            cur.extend_from_slice(&payload);
                            io.fs_write(sys, next_ud, &key, &cur)
                        } else {
                            io.fs_write(sys, next_ud, &key, &payload)
                        };
                        match write_res {
                            Ok(()) => errno::OK,
                            Err(e) => e,
                        }
                    }
                    _ => errno::ERR_INVAL,
                };
                if src_slot != sqe.slot_idx {
                    let _ = inflight.release(src_slot);
                }
                let _ = inflight.release(sqe.slot_idx);
                Cqe::simple(sqe.user_data, res, 0)
            }
        }

        proc_op::LIST_DOMAINS => {
            let dst_slot = sqe.args[0] as u32;
            let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
            if !caps.contains(ProcCaps::SYS_INSPECT) {
                io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::SYS_INSPECT);
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(dst_slot) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let reply = match io.list_domains(sys, next_ud) {
                    Ok(records) => {
                        let max_recs = dst_max / cairn_svc::proc::ProcDomainRecord::SIZE;
                        let count = records.len().min(max_recs);
                        let mut raw = [0u8; cairn_svc::proc::ProcDomainRecord::SIZE];
                        let mut ok = true;
                        for (i, rec) in records.iter().take(count).enumerate() {
                            rec.write_bytes(&mut raw);
                            let off = (i * cairn_svc::proc::ProcDomainRecord::SIZE) as u32;
                            if !slab.write_from(dst_slot, off, &raw) {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            let bytes = count * cairn_svc::proc::ProcDomainRecord::SIZE;
                            Cqe::slab(
                                sqe.user_data,
                                bytes as i64,
                                0,
                                expected_slab_slot,
                                expected_slab_gen,
                                dst_slot,
                                0,
                            )
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                let _ = inflight.release(dst_slot);
                reply
            }
        }

        proc_op::REVOKE_DOMAIN => {
            if !caps.contains(ProcCaps::SYS_INSPECT) {
                io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::SYS_INSPECT);
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                let target_cap = CapId(sqe.args[0] as u32);
                match io.revoke_domain(sys, next_ud, target_cap) {
                    Ok(count) => Cqe::simple(sqe.user_data, count as i64, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                }
            }
        }

        proc_op::LIFECYCLE_POST => {
            if !caps.contains(ProcCaps::SYS_INSPECT) {
                io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::SYS_INSPECT);
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                let target_cap = CapId(sqe.args[0] as u32);
                let event_bit = sqe.args[1] as u32;
                let grace_ms = sqe.args[2] as u32;
                let arg = sqe.args[3];
                match cairn_svc::LifecycleEvent::from_parts(event_bit, grace_ms, arg) {
                    Some(event) => match io.post_lifecycle_event(sys, next_ud, target_cap, event) {
                        Ok(seq) => Cqe::simple(sqe.user_data, seq as i64, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                }
            }
        }

        proc_op::NET_OPEN_CHANNEL => {
            if !caps.contains(ProcCaps::NET) {
                io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::NET);
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)
            }
        }

        proc_op::NET_DNS_RESOLVE
        | proc_op::NET_TCP_CONNECT
        | proc_op::NET_TCP_LISTEN
        | proc_op::NET_TCP_ACCEPT
        | proc_op::NET_TCP_SEND
        | proc_op::NET_TCP_RECV
        | proc_op::NET_TCP_CLOSE
        | proc_op::NET_UDP_SEND
        | proc_op::NET_UDP_RECV => dispatch_net_sqe(
            sqe,
            slab,
            inflight,
            expected_slab_slot,
            expected_slab_gen,
            caps,
            sys,
            next_ud,
            io,
        ),

        proc_op::STORE_QUERY
        | proc_op::STORE_TAG
        | proc_op::STORE_SEAL
        | proc_op::STORE_DELETE
        | proc_op::STORE_SNAP_CREATE
        | proc_op::STORE_ROLLBACK
        | proc_op::STORE_SNAP_LIST
        | proc_op::FS_LIST_DIR
        | proc_op::FS_MKDIR
        | proc_op::FS_REMOVE
        | proc_op::FS_STAT => dispatch_store_fs_sqe(
            sqe,
            slab,
            inflight,
            expected_slab_slot,
            expected_slab_gen,
            caps,
            sys,
            next_ud,
            io,
        ),

        proc_op::PROC_SPAWN => {
            let dst_slot = sqe.args[0] as u32;
            let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
            if !caps.contains(ProcCaps::PROC_SPAWN) {
                io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::PROC_SPAWN);
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab
                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .is_none()
                || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(sqe.slot_idx) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else if dst_slot != sqe.slot_idx && !inflight.acquire(dst_slot) {
                let _ = inflight.release(sqe.slot_idx);
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let parsed = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(|req| {
                        let mut r = WireReader::new(req);
                        let (name, argc) = decode_proc_spawn_header(&mut r)?;
                        if (argc as usize) > LAUNCH_MAX_ARGS {
                            return None;
                        }
                        let mut arg_list = Vec::with_capacity(argc as usize);
                        for _ in 0..argc {
                            arg_list.push(String::from(decode_proc_spawn_arg(&mut r)?));
                        }
                        let envc = decode_proc_spawn_env_count(&mut r)?;
                        if (envc as usize) > MAX_SPAWN_ENV {
                            return None;
                        }
                        let mut env_list = Vec::with_capacity(envc as usize);
                        for _ in 0..envc {
                            let (k, v) = decode_proc_spawn_env_pair(&mut r)?;
                            env_list.push((String::from(k), String::from(v)));
                        }
                        Some((String::from(name), arg_list, env_list))
                    });
                let reply = match parsed {
                    Some((name, arg_list, env_list)) => {
                        match io.proc_spawn(sys, next_ud, &name, &arg_list, &env_list, caps) {
                            Ok((code, stdout)) => {
                                let copy_len = stdout.len().min(dst_max);
                                if copy_len == 0
                                    || slab.write_from(dst_slot, 0, &stdout[..copy_len])
                                {
                                    Cqe::slab(
                                        sqe.user_data,
                                        copy_len as i64,
                                        0,
                                        expected_slab_slot,
                                        expected_slab_gen,
                                        dst_slot,
                                        code as u32,
                                    )
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                if dst_slot != sqe.slot_idx {
                    let _ = inflight.release(dst_slot);
                }
                let _ = inflight.release(sqe.slot_idx);
                reply
            }
        }

        proc_op::DEBUG_TOPPLE => {
            let mode = sqe.args[0] as u32;
            let res = match io.debug_topple(sys, next_ud, mode) {
                Ok(()) => errno::OK,
                Err(e) => e,
            };
            Cqe::simple(sqe.user_data, res, 0)
        }

        proc_op::PERM_REQUEST => {
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || sqe.len == 0
                || slab
                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(sqe.slot_idx) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let parsed = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(cairn_svc::perm::decode_perm_req)
                    .map(|d| (String::from(d.target), String::from(d.reason), d.binary_sha256));
                let _ = inflight.release(sqe.slot_idx);
                match parsed {
                    Some((target, reason, sha256)) => {
                        let cap_kind = sqe.args[0] as u16;
                        let scope = sqe.args[1] as u8;
                        match io.perm_request(sys, next_ud, cap_kind, scope, &target, &reason, &sha256) {
                            Ok((req_id, state)) => Cqe {
                                user_data: sqe.user_data,
                                result: req_id as i64,
                                flags: 0,
                                aux32: state as u32,
                                aux64: 0,
                            },
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                }
            }
        }

        proc_op::PERM_POLL => {
            let req_id = sqe.args[0];
            match io.perm_poll(sys, next_ud, req_id) {
                Ok((state, scope)) => Cqe {
                    user_data: sqe.user_data,
                    result: state as i64,
                    flags: 0,
                    aux32: scope as u32,
                    aux64: 0,
                },
                Err(e) => Cqe::simple(sqe.user_data, e, 0),
            }
        }

        proc_op::SAK_INBOX_LIST => {
            let dst_slot = sqe.args[0] as u32;
            let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
            if !caps.contains(ProcCaps::SYS_INSPECT) {
                io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::SYS_INSPECT);
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || dst_max < 2
                || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(dst_slot) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let reply = match io.sak_inbox_list(sys, next_ud) {
                    Ok(entries) => {
                        let mut buf = alloc::vec![0u8; dst_max];
                        let mut w = WireWriter::new(&mut buf);
                        let _ = w.write_u16(0);
                        let mut written = 0u16;
                        for entry in &entries {
                            if !encode_sak_inbox_entry(
                                &mut w,
                                entry.req_id,
                                entry.dom_id,
                                &entry.prog_name,
                                entry.cap_kind,
                                entry.scope,
                                &entry.target,
                                &entry.reason,
                            ) {
                                break;
                            }
                            written = written.saturating_add(1);
                        }
                        let total_len = w.finish();
                        buf[0..2].copy_from_slice(&written.to_le_bytes());
                        if slab.write_from(dst_slot, 0, &buf[..total_len]) {
                            Cqe::slab(
                                sqe.user_data,
                                total_len as i64,
                                0,
                                expected_slab_slot,
                                expected_slab_gen,
                                dst_slot,
                                0,
                            )
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                let _ = inflight.release(dst_slot);
                reply
            }
        }

        proc_op::SAK_INBOX_DECIDE => {
            if !caps.contains(ProcCaps::SYS_INSPECT) {
                io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::SYS_INSPECT);
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                let req_id = sqe.args[0];
                let approve = sqe.args[1] != 0;
                let scope = sqe.args[2] as u8;
                match io.sak_inbox_decide(sys, next_ud, req_id, approve, scope) {
                    Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                }
            }
        }

        proc_op::SHUTDOWN => {
            if !caps.contains(ProcCaps::SYS_INSPECT) {
                io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::SYS_INSPECT);
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                let code = sqe.args[0] as u32;
                match io.system_shutdown(sys, next_ud, code) {
                    Ok(()) => {
                        *exit_code = 0;
                        exited = true;
                        Cqe::simple(sqe.user_data, errno::OK, 0)
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                }
            }
        }

        proc_op::EXIT => {
            let _ = io.flush_pending_store_put(sys, next_ud);
            *exit_code = sqe.args[0] as i64;
            exited = true;
            Cqe::simple(sqe.user_data, errno::OK, 0)
        }

        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
    };
    (reply, exited)
}
