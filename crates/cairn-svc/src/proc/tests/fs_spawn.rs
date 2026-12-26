use super::super::*;
use super::{RingBacking, SLAB_GEN, SLAB_SLOT, SLAB_SLOT_COUNT, SLAB_SLOT_SIZE};
use crate::wire::{WireReader, WireWriter};
use cairn_abi::{CapId, Cqe, errno};
use cairn_rt::{SlabView, SystemRing};
use std::collections::BTreeMap;
use std::string::{String, ToString};
use std::thread;
use std::vec;
use std::vec::Vec;

#[test]
fn fs_and_proc_spawn_wire_codecs_roundtrip_and_bounds() {
    let mut buf = [0u8; 256];

    // 1. FS path request codec
    let plen = encode_fs_path_req(&mut buf, "/ext4/docs").expect("encode_fs_path_req");
    assert_eq!(decode_fs_path_req(&buf[..plen]), Some("/ext4/docs"));
    assert_eq!(encode_fs_path_req(&mut buf, ""), None);
    assert_eq!(decode_fs_path_req(&[0, 0]), None);
    assert_eq!(encode_fs_path_req(&mut [0u8; 4], "/ext4/docs"), None);

    // 2. FS_LIST_DIR response codec + overflow rewind
    let mut w = WireWriter::new(&mut buf);
    assert!(w.write_u16(0));
    assert!(encode_fs_dir_entry(&mut w, "notes.txt", false, 128));
    assert!(encode_fs_dir_entry(&mut w, "sub", true, 0));
    assert!(w.patch_u16(0, 2));
    let dlen = w.finish();

    let mut r = WireReader::new(&buf[..dlen]);
    assert_eq!(r.read_u16(), Some(2));
    assert_eq!(
        decode_fs_dir_entry(&mut r),
        Some(FsDirEntrySummary {
            name: "notes.txt",
            is_dir: false,
            size: 128,
        })
    );
    assert_eq!(
        decode_fs_dir_entry(&mut r),
        Some(FsDirEntrySummary {
            name: "sub",
            is_dir: true,
            size: 0,
        })
    );
    assert_eq!(r.remaining(), 0);

    let mut tiny = [0u8; 8];
    let mut tw = WireWriter::new(&mut tiny);
    assert!(!encode_fs_dir_entry(&mut tw, "too-long.txt", false, 42));
    assert_eq!(tw.pos(), 0);

    // 3. FS_STAT response codec
    let stat = FsStatSummary {
        exists: true,
        is_dir: false,
        size: 4096,
    };
    let slen = encode_fs_stat_resp(&mut buf, stat).expect("encode_fs_stat_resp");
    assert_eq!(slen, FS_STAT_WIRE_LEN);
    assert_eq!(decode_fs_stat_resp(&buf[..slen]), Some(stat));
    assert_eq!(decode_fs_stat_resp(&buf[..slen - 1]), None);
    assert_eq!(encode_fs_stat_resp(&mut [0u8; 4], stat), None);

    // 4. PROC_SPAWN request codec
    let req_len = encode_proc_spawn_req(
        &mut buf,
        "stone",
        &["ls", "--sealed"],
        &[("THEME", "dark"), ("COLOR", "1")],
    )
    .expect("encode_proc_spawn_req");
    let mut sr = WireReader::new(&buf[..req_len]);
    assert_eq!(decode_proc_spawn_header(&mut sr), Some(("stone", 2)));
    assert_eq!(decode_proc_spawn_arg(&mut sr), Some("ls"));
    assert_eq!(decode_proc_spawn_arg(&mut sr), Some("--sealed"));
    assert_eq!(decode_proc_spawn_env_count(&mut sr), Some(2));
    assert_eq!(decode_proc_spawn_env_pair(&mut sr), Some(("THEME", "dark")));
    assert_eq!(decode_proc_spawn_env_pair(&mut sr), Some(("COLOR", "1")));
    assert_eq!(sr.remaining(), 0);

    assert_eq!(encode_proc_spawn_req(&mut buf, "", &[], &[]), None);
    assert_eq!(
        encode_proc_spawn_req(&mut buf, "app", &[], &[("", "v")]),
        None
    );
    assert_eq!(
        encode_proc_spawn_req(&mut [0u8; 6], "app", &["longarg"], &[]),
        None
    );
}

#[test]
fn proc_client_fs_extended_and_spawn_loopback() {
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

    let srv = thread::spawn(move || {
        let mut srv_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut dirs: Vec<String> = vec![String::from("/ext4")];

        loop {
            peer_cons.clear_notify_on_empty();
            let mut handled = false;
            let mut done = false;

            while let Some(sqe) = peer_cons.pop_sqe() {
                handled = true;
                let reply = match sqe.opcode {
                    proc_op::FS_MKDIR => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let path = decode_fs_path_req(req).unwrap().to_string();
                        if dirs.contains(&path) {
                            Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                        } else {
                            dirs.push(path);
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                    }
                    proc_op::FS_WRITE => {
                        let path = srv_slab
                            .slot_slice(sqe.slot_idx, 0, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .unwrap()
                            .to_string();
                        let data = srv_slab
                            .slot_slice(sqe.args[0] as u32, 0, sqe.args[1] as u32)
                            .unwrap()
                            .to_vec();
                        let mode = sqe.args[2];
                        let offset = sqe.args[3] as usize;
                        let entry = files.entry(path).or_default();
                        if mode == 2 {
                            let end = offset + data.len();
                            if entry.len() < end {
                                entry.resize(end, 0);
                            }
                            entry[offset..end].copy_from_slice(&data);
                        } else if (mode & 1) != 0 {
                            entry.extend_from_slice(&data);
                        } else {
                            *entry = data;
                        }
                        Cqe::simple(sqe.user_data, errno::OK, 0)
                    }
                    proc_op::FS_READ => {
                        let path = srv_slab
                            .slot_slice(sqe.slot_idx, 0, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .unwrap()
                            .to_string();
                        let dst_slot = sqe.args[0] as u32;
                        let dst_max = sqe.args[1] as usize;
                        let offset = sqe.args[2] as usize;
                        match files.get(&path) {
                            Some(data) => {
                                let slice = if offset >= data.len() {
                                    &[][..]
                                } else {
                                    &data[offset..]
                                };
                                let n = slice.len().min(dst_max);
                                if n > 0 {
                                    srv_slab.write_from(dst_slot, 0, &slice[..n]);
                                }
                                Cqe::slab(
                                    sqe.user_data,
                                    n as i64,
                                    0,
                                    SLAB_SLOT,
                                    SLAB_GEN,
                                    dst_slot,
                                    0,
                                )
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    }
                    proc_op::FS_STAT => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let path = decode_fs_path_req(req).unwrap();
                        let dst_slot = sqe.args[0] as u32;
                        let dst_max = sqe.args[1] as usize;
                        let stat = if dirs.iter().any(|d| d == path) {
                            FsStatSummary {
                                exists: true,
                                is_dir: true,
                                size: 0,
                            }
                        } else if let Some(f) = files.get(path) {
                            FsStatSummary {
                                exists: true,
                                is_dir: false,
                                size: f.len() as u64,
                            }
                        } else {
                            FsStatSummary::default()
                        };
                        let mut tmp = [0u8; FS_STAT_WIRE_LEN];
                        let n = encode_fs_stat_resp(&mut tmp, stat).unwrap().min(dst_max);
                        srv_slab.write_from(dst_slot, 0, &tmp[..n]);
                        Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            dst_slot,
                            0,
                        )
                    }
                    proc_op::FS_LIST_DIR => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let path = decode_fs_path_req(req).unwrap().trim_end_matches('/');
                        let dst_slot = sqe.args[0] as u32;
                        let dst_max = sqe.args[1] as usize;
                        let mut tmp = vec![0u8; dst_max];
                        let mut w = WireWriter::new(&mut tmp);
                        w.write_u16(0);
                        let mut count = 0u16;
                        for d in &dirs {
                            if let Some(rest) = d.strip_prefix(path).and_then(|s| s.strip_prefix('/')) {
                                if !rest.is_empty() && !rest.contains('/')
                                    && encode_fs_dir_entry(&mut w, rest, true, 0)
                                {
                                    count += 1;
                                }
                            }
                        }
                        for (p, data) in &files {
                            if let Some(rest) = p.strip_prefix(path).and_then(|s| s.strip_prefix('/')) {
                                if !rest.is_empty() && !rest.contains('/')
                                    && encode_fs_dir_entry(&mut w, rest, false, data.len() as u64)
                                {
                                    count += 1;
                                }
                            }
                        }
                        w.patch_u16(0, count);
                        let n = w.finish();
                        srv_slab.write_from(dst_slot, 0, &tmp[..n]);
                        Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            dst_slot,
                            0,
                        )
                    }
                    proc_op::FS_REMOVE => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let path = decode_fs_path_req(req).unwrap();
                        if files.remove(path).is_some() {
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        } else if let Some(pos) = dirs.iter().position(|d| d == path) {
                            dirs.remove(pos);
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    proc_op::PROC_SPAWN => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let dst_slot = sqe.args[0] as u32;
                        let dst_max = sqe.args[1] as usize;
                        let mut r = WireReader::new(req);
                        let (prog, argc) = decode_proc_spawn_header(&mut r).unwrap();
                        let mut arg_list = Vec::new();
                        for _ in 0..argc {
                            arg_list.push(decode_proc_spawn_arg(&mut r).unwrap().to_string());
                        }
                        let envc = decode_proc_spawn_env_count(&mut r).unwrap();
                        let mut env_list = Vec::new();
                        for _ in 0..envc {
                            let (k, v) = decode_proc_spawn_env_pair(&mut r).unwrap();
                            env_list.push((k.to_string(), v.to_string()));
                        }
                        let code: i32 = if prog == "fail" { 7 } else { 0 };
                        let out_text = std::format!(
                            "{prog}:{}:{}",
                            arg_list.join(","),
                            env_list
                                .iter()
                                .map(|(k, v)| std::format!("{k}={v}"))
                                .collect::<Vec<_>>()
                                .join(",")
                        );
                        let bytes = out_text.as_bytes();
                        let n = bytes.len().min(dst_max);
                        if n > 0 {
                            srv_slab.write_from(dst_slot, 0, &bytes[..n]);
                        }
                        Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            dst_slot,
                            code as u32,
                        )
                    }
                    proc_op::EXIT => {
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

    let mut client = ProcClient::new(peer_prod, client_slab, CapId(92), CapId::INVALID);

    client.fs_mkdir(&mut sys, "/ext4/work").unwrap();
    client.fs_write(&mut sys, "/ext4/work/a.txt", b"hello world").unwrap();
    client.fs_write_at(&mut sys, "/ext4/work/a.txt", 6, b"cairn").unwrap();

    let mut fbuf = [0u8; 32];
    let fn_len = client.fs_read(&mut sys, "/ext4/work/a.txt", &mut fbuf).unwrap();
    assert_eq!(&fbuf[..fn_len], b"hello cairn");

    let st_file = client.fs_stat(&mut sys, "/ext4/work/a.txt").unwrap();
    assert_eq!(
        st_file,
        FsStatSummary {
            exists: true,
            is_dir: false,
            size: 11,
        }
    );
    let st_dir = client.fs_stat(&mut sys, "/ext4/work").unwrap();
    assert_eq!(
        st_dir,
        FsStatSummary {
            exists: true,
            is_dir: true,
            size: 0,
        }
    );
    let st_missing = client.fs_stat(&mut sys, "/ext4/missing").unwrap();
    assert!(!st_missing.exists);

    let mut lbuf = [0u8; 256];
    let ln = client.fs_list_dir(&mut sys, "/ext4/work", &mut lbuf).unwrap();
    let mut lr = WireReader::new(&lbuf[..ln]);
    assert_eq!(lr.read_u16(), Some(1));
    assert_eq!(
        decode_fs_dir_entry(&mut lr),
        Some(FsDirEntrySummary {
            name: "a.txt",
            is_dir: false,
            size: 11,
        })
    );

    client.fs_remove(&mut sys, "/ext4/work/a.txt").unwrap();
    assert!(!client.fs_stat(&mut sys, "/ext4/work/a.txt").unwrap().exists);

    // PROC_SPAWN with args, env, and captured stdout + non-zero exit code.
    let mut out = [0u8; 256];
    let (code, n) = client
        .proc_spawn(
            &mut sys,
            "echo",
            &["hi", "cairn"],
            &[("MODE", "fast")],
            &mut out,
        )
        .unwrap();
    assert_eq!(code, 0);
    assert_eq!(&out[..n], b"echo:hi,cairn:MODE=fast");

    let (fail_code, _) = client
        .proc_spawn(&mut sys, "fail", &[], &[], &mut [])
        .unwrap();
    assert_eq!(fail_code, 7);

    client.exit(&mut sys, 0).unwrap();
    srv.join().unwrap();
    while sys_cons.pop_sqe().is_some() {}
}
