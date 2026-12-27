//! Extended `cairn-store` and filesystem metadata SQE handlers for `cairn.proc.v1`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_rt::InflightSlotSet;
use cairn_svc::proc::{
    FS_STAT_WIRE_LEN, FsStatSummary, decode_fs_path_req, encode_fs_dir_entry, encode_fs_stat_resp,
};
use cairn_svc::{
    WireWriter, decode_store_name_req, decode_store_query_req, decode_store_tag_req,
    encode_store_obj_summary, encode_store_snap_summary, proc_op,
};
use cairn_test::{Cqe, SlabView, Sqe, SystemRing, errno};

use super::io_trait::{ProcCaps, ProcIo};

#[inline]
const fn required_store_fs_cap(opcode: u16) -> Option<ProcCaps> {
    match opcode {
        proc_op::STORE_QUERY | proc_op::STORE_SNAP_LIST => Some(ProcCaps::STORE_READ),
        proc_op::STORE_TAG
        | proc_op::STORE_SEAL
        | proc_op::STORE_DELETE
        | proc_op::STORE_SNAP_CREATE
        | proc_op::STORE_ROLLBACK => Some(ProcCaps::STORE_WRITE),
        proc_op::FS_LIST_DIR | proc_op::FS_STAT => Some(ProcCaps::FS_READ),
        proc_op::FS_MKDIR | proc_op::FS_REMOVE => Some(ProcCaps::FS_WRITE),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_store_fs_sqe<IO: ProcIo>(
    sqe: Sqe,
    slab: &mut SlabView,
    inflight: &mut InflightSlotSet,
    expected_slab_slot: u16,
    expected_slab_gen: u16,
    caps: ProcCaps,
    sys: &mut SystemRing,
    next_ud: &mut u64,
    io: &mut IO,
) -> Cqe {
    if let Some(req) = required_store_fs_cap(sqe.opcode)
        && !caps.contains(req)
    {
        io.on_cap_denied(sys, next_ud, sqe.opcode, req);
        return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
    }
    match sqe.opcode {
        proc_op::STORE_QUERY => {
            let dst_slot = sqe.args[0] as u32;
            let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
            let start_idx = sqe.args[2] as usize;
            if sqe.slab_slot != expected_slab_slot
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
                let filter_opt = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(decode_store_query_req)
                    .map(|opt| opt.map(String::from));
                let reply = match filter_opt {
                    Some(filter) => match io.store_query(sys, next_ud, filter.as_deref()) {
                        Ok(objs) => {
                            let mut out = vec![0u8; dst_max];
                            let mut w = WireWriter::new(&mut out);
                            if !w.write_u16(0) {
                                Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                            } else {
                                let mut written: u16 = 0;
                                for obj in objs.iter().skip(start_idx) {
                                    let tag_refs: Vec<(&str, &str)> = obj
                                        .tags
                                        .iter()
                                        .map(|(k, v)| (k.as_str(), v.as_str()))
                                        .collect();
                                    if !encode_store_obj_summary(
                                        &mut w,
                                        obj.id,
                                        &obj.name,
                                        obj.size,
                                        obj.sealed,
                                        &tag_refs,
                                    ) {
                                        break;
                                    }
                                    written = written.saturating_add(1);
                                }
                                let consumed = start_idx.saturating_add(written as usize);
                                let next_cursor = if written > 0 && consumed < objs.len() {
                                    consumed as u32
                                } else {
                                    0
                                };
                                let byte_len = w.finish();
                                out[0..2].copy_from_slice(&written.to_le_bytes());
                                if slab.write_from(dst_slot, 0, &out[..byte_len]) {
                                    Cqe::slab(
                                        sqe.user_data,
                                        byte_len as i64,
                                        0,
                                        expected_slab_slot,
                                        expected_slab_gen,
                                        dst_slot,
                                        next_cursor,
                                    )
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                if dst_slot != sqe.slot_idx {
                    let _ = inflight.release(dst_slot);
                }
                let _ = inflight.release(sqe.slot_idx);
                reply
            }
        }

        proc_op::STORE_TAG => {
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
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
                    .and_then(decode_store_tag_req)
                    .map(|(n, k, v)| (String::from(n), String::from(k), v.map(String::from)));
                let reply = match parsed {
                    Some((name, key, val)) => {
                        match io.store_tag(sys, next_ud, &name, &key, val.as_deref()) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                let _ = inflight.release(sqe.slot_idx);
                reply
            }
        }

        proc_op::STORE_SEAL
        | proc_op::STORE_DELETE
        | proc_op::STORE_SNAP_CREATE
        | proc_op::STORE_ROLLBACK => {
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab
                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(sqe.slot_idx) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let name_opt = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(decode_store_name_req)
                    .map(String::from);
                let reply = match name_opt {
                    Some(name) => match sqe.opcode {
                        proc_op::STORE_SEAL => match io.store_seal(sys, next_ud, &name) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        proc_op::STORE_DELETE => match io.store_delete(sys, next_ud, &name) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        proc_op::STORE_SNAP_CREATE => {
                            match io.store_snap_create(sys, next_ud, &name) {
                                Ok(snap_id) => Cqe::simple(sqe.user_data, snap_id as i64, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                        _ => match io.store_rollback(sys, next_ud, &name) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                let _ = inflight.release(sqe.slot_idx);
                reply
            }
        }

        proc_op::STORE_SNAP_LIST => {
            let dst_slot = sqe.args[0] as u32;
            let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
            let start_idx = sqe.args[2] as usize;
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(dst_slot) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let reply = match io.store_snap_list(sys, next_ud) {
                    Ok(snaps) => {
                        let mut out = vec![0u8; dst_max];
                        let mut w = WireWriter::new(&mut out);
                        if !w.write_u16(0) {
                            Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                        } else {
                            let mut written: u16 = 0;
                            for s in snaps.iter().skip(start_idx) {
                                if !encode_store_snap_summary(
                                    &mut w,
                                    s.id,
                                    &s.name,
                                    s.object_count,
                                ) {
                                    break;
                                }
                                written = written.saturating_add(1);
                            }
                            let consumed = start_idx.saturating_add(written as usize);
                            let next_cursor = if written > 0 && consumed < snaps.len() {
                                consumed as u32
                            } else {
                                0
                            };
                            let byte_len = w.finish();
                            out[0..2].copy_from_slice(&written.to_le_bytes());
                            if slab.write_from(dst_slot, 0, &out[..byte_len]) {
                                Cqe::slab(
                                    sqe.user_data,
                                    byte_len as i64,
                                    0,
                                    expected_slab_slot,
                                    expected_slab_gen,
                                    dst_slot,
                                    next_cursor,
                                )
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                let _ = inflight.release(dst_slot);
                reply
            }
        }

        proc_op::FS_LIST_DIR => {
            let dst_slot = sqe.args[0] as u32;
            let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
            let start_idx = sqe.args[2] as usize;
            if sqe.slab_slot != expected_slab_slot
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
                let path_opt = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(decode_fs_path_req)
                    .map(String::from);
                let reply = match path_opt {
                    Some(path) => match io.fs_list_dir(sys, next_ud, &path) {
                        Ok(entries) => {
                            let mut out = vec![0u8; dst_max];
                            let mut w = WireWriter::new(&mut out);
                            if !w.write_u16(0) {
                                Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                            } else {
                                let mut written: u16 = 0;
                                for e in entries.iter().skip(start_idx) {
                                    if !encode_fs_dir_entry(&mut w, &e.name, e.is_dir, e.size) {
                                        break;
                                    }
                                    written = written.saturating_add(1);
                                }
                                let consumed = start_idx.saturating_add(written as usize);
                                let next_cursor = if written > 0 && consumed < entries.len() {
                                    consumed as u32
                                } else {
                                    0
                                };
                                let byte_len = w.finish();
                                out[0..2].copy_from_slice(&written.to_le_bytes());
                                if slab.write_from(dst_slot, 0, &out[..byte_len]) {
                                    Cqe::slab(
                                        sqe.user_data,
                                        byte_len as i64,
                                        0,
                                        expected_slab_slot,
                                        expected_slab_gen,
                                        dst_slot,
                                        next_cursor,
                                    )
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                if dst_slot != sqe.slot_idx {
                    let _ = inflight.release(dst_slot);
                }
                let _ = inflight.release(sqe.slot_idx);
                reply
            }
        }

        proc_op::FS_MKDIR | proc_op::FS_REMOVE => {
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab
                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(sqe.slot_idx) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let path_opt = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(decode_fs_path_req)
                    .map(String::from);
                let reply = match path_opt {
                    Some(path) => {
                        let res = if sqe.opcode == proc_op::FS_MKDIR {
                            io.fs_mkdir(sys, next_ud, &path)
                        } else {
                            io.fs_remove(sys, next_ud, &path)
                        };
                        match res {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                let _ = inflight.release(sqe.slot_idx);
                reply
            }
        }

        proc_op::FS_STAT => {
            let dst_slot = sqe.args[0] as u32;
            let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || dst_max < FS_STAT_WIRE_LEN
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
                let path_opt = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(decode_fs_path_req)
                    .map(String::from);
                let reply = match path_opt {
                    Some(path) => match io.fs_stat(sys, next_ud, &path) {
                        Ok(st) => {
                            let mut raw = [0u8; FS_STAT_WIRE_LEN];
                            let wire = FsStatSummary {
                                exists: st.exists,
                                is_dir: st.is_dir,
                                size: st.size,
                            };
                            match encode_fs_stat_resp(&mut raw, wire) {
                                Some(n) if slab.write_from(dst_slot, 0, &raw[..n]) => Cqe::slab(
                                    sqe.user_data,
                                    n as i64,
                                    0,
                                    expected_slab_slot,
                                    expected_slab_gen,
                                    dst_slot,
                                    0,
                                ),
                                _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                if dst_slot != sqe.slot_idx {
                    let _ = inflight.release(dst_slot);
                }
                let _ = inflight.release(sqe.slot_idx);
                reply
            }
        }

        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
    }
}
