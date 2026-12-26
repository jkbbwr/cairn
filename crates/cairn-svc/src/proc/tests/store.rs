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
fn store_wire_codecs_roundtrip_and_bounds() {
    let mut buf = [0u8; 256];

    // 1. STORE_QUERY request (None vs Some filter)
    let n_all = encode_store_query_req(&mut buf, None).expect("encode None filter");
    assert_eq!(decode_store_query_req(&buf[..n_all]), Some(None));
    let n_empty = encode_store_query_req(&mut buf, Some("")).expect("encode empty filter");
    assert_eq!(decode_store_query_req(&buf[..n_empty]), Some(None));
    let n_flt =
        encode_store_query_req(&mut buf, Some("env=prod")).expect("encode Some filter");
    assert_eq!(decode_store_query_req(&buf[..n_flt]), Some(Some("env=prod")));
    assert_eq!(decode_store_query_req(&buf[..1]), None);

    // 2. STORE_QUERY response records (StoreObjSummary + tags + overflow rewind)
    let mut w = WireWriter::new(&mut buf);
    assert!(w.write_u16(0));
    assert!(encode_store_obj_summary(
        &mut w,
        7,
        "cfg/app",
        1024,
        false,
        &[("env", "prod"), ("tier", "web")],
    ));
    assert!(encode_store_obj_summary(&mut w, 8, "cert/root", 512, true, &[]));
    assert!(w.patch_u16(0, 2));
    let len = w.finish();

    let mut r = WireReader::new(&buf[..len]);
    assert_eq!(r.read_u16(), Some(2));
    let s1 = decode_store_obj_summary(&mut r).expect("decode s1");
    assert_eq!(
        s1,
        StoreObjSummary {
            id: 7,
            name: "cfg/app",
            size: 1024,
            sealed: false,
            tag_count: 2,
        }
    );
    assert_eq!(decode_store_tag_pair(&mut r), Some(("env", "prod")));
    assert_eq!(decode_store_tag_pair(&mut r), Some(("tier", "web")));
    let s2 = decode_store_obj_summary(&mut r).expect("decode s2");
    assert_eq!(
        s2,
        StoreObjSummary {
            id: 8,
            name: "cert/root",
            size: 512,
            sealed: true,
            tag_count: 0,
        }
    );
    assert_eq!(r.remaining(), 0);

    let mut tiny = [0u8; 16];
    let mut tw = WireWriter::new(&mut tiny);
    assert!(!encode_store_obj_summary(
        &mut tw,
        1,
        "too-long-for-tiny-buf",
        10,
        false,
        &[("k", "v")],
    ));
    assert_eq!(tw.pos(), 0);

    // 3. STORE_TAG request (set + remove + empty validation)
    let n_set =
        encode_store_tag_req(&mut buf, "cfg/app", "env", Some("staging")).expect("tag set");
    assert_eq!(
        decode_store_tag_req(&buf[..n_set]),
        Some(("cfg/app", "env", Some("staging")))
    );
    let n_del = encode_store_tag_req(&mut buf, "cfg/app", "env", None).expect("tag del");
    assert_eq!(
        decode_store_tag_req(&buf[..n_del]),
        Some(("cfg/app", "env", None))
    );
    assert_eq!(encode_store_tag_req(&mut buf, "", "k", Some("v")), None);
    assert_eq!(encode_store_tag_req(&mut buf, "n", "", Some("v")), None);
    assert_eq!(encode_store_tag_req(&mut [0u8; 4], "name", "key", None), None);

    // 4. Single-name request (STORE_SEAL / STORE_DELETE / STORE_SNAP_CREATE / STORE_ROLLBACK)
    let n_name = encode_store_name_req(&mut buf, "snap-v1").expect("encode name");
    assert_eq!(decode_store_name_req(&buf[..n_name]), Some("snap-v1"));
    assert_eq!(encode_store_name_req(&mut buf, ""), None);
    assert_eq!(decode_store_name_req(&[0, 0]), None);

    // 5. STORE_SNAP_LIST summary records + overflow rewind
    let mut sw = WireWriter::new(&mut buf);
    assert!(sw.write_u16(2));
    assert!(encode_store_snap_summary(&mut sw, 10, "baseline", 3));
    assert!(encode_store_snap_summary(&mut sw, 11, "release-1", 5));
    let slen = sw.finish();

    let mut sr = WireReader::new(&buf[..slen]);
    assert_eq!(sr.read_u16(), Some(2));
    assert_eq!(
        decode_store_snap_summary(&mut sr),
        Some(StoreSnapSummary {
            id: 10,
            name: "baseline",
            object_count: 3,
        })
    );
    assert_eq!(
        decode_store_snap_summary(&mut sr),
        Some(StoreSnapSummary {
            id: 11,
            name: "release-1",
            object_count: 5,
        })
    );
    assert_eq!(sr.remaining(), 0);

    let mut tiny_snap = [0u8; 10];
    let mut tsw = WireWriter::new(&mut tiny_snap);
    assert!(!encode_store_snap_summary(&mut tsw, 1, "baseline", 2));
    assert_eq!(tsw.pos(), 0);
}

#[test]
fn proc_client_store_extended_ops_loopback() {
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

        #[derive(Clone)]
        struct Obj {
            id: u64,
            data: Vec<u8>,
            sealed: bool,
            tags: BTreeMap<String, String>,
        }
        let mut objs: BTreeMap<String, Obj> = BTreeMap::new();
        let mut snaps: Vec<(u64, String, BTreeMap<String, Obj>)> = Vec::new();
        let mut next_id = 1u64;
        let mut next_snap_id = 100u64;

        loop {
            peer_cons.clear_notify_on_empty();
            let mut handled = false;
            let mut done = false;

            while let Some(sqe) = peer_cons.pop_sqe() {
                handled = true;
                let reply = match sqe.opcode {
                    proc_op::STORE_PUT => {
                        let name = srv_slab
                            .slot_slice(sqe.slot_idx, 0, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .map(ToString::to_string)
                            .unwrap();
                        let data = srv_slab
                            .slot_slice(sqe.args[0] as u32, 0, sqe.args[1] as u32)
                            .unwrap()
                            .to_vec();
                        let id = next_id;
                        next_id += 1;
                        objs.insert(
                            name,
                            Obj {
                                id,
                                data,
                                sealed: false,
                                tags: BTreeMap::new(),
                            },
                        );
                        Cqe::simple(sqe.user_data, errno::OK, 0)
                    }
                    proc_op::STORE_QUERY => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let filter = decode_store_query_req(req).unwrap().map(ToString::to_string);
                        let dst_slot = sqe.args[0] as u32;
                        let dst_max = sqe.args[1] as u32;
                        let dst = srv_slab.slot_slice_mut(dst_slot, 0, dst_max).unwrap();
                        let mut w = WireWriter::new(dst);
                        w.write_u16(0);
                        let mut count = 0u16;
                        for (name, obj) in &objs {
                            let matches = match filter.as_deref() {
                                None => true,
                                Some(flt) => match flt.split_once('=') {
                                    Some((k, v)) => {
                                        obj.tags.get(k).map(|s| s.as_str()) == Some(v)
                                    }
                                    None => obj.tags.contains_key(flt),
                                },
                            };
                            if matches {
                                let tag_refs: Vec<(&str, &str)> = obj
                                    .tags
                                    .iter()
                                    .map(|(k, v)| (k.as_str(), v.as_str()))
                                    .collect();
                                if encode_store_obj_summary(
                                    &mut w,
                                    obj.id,
                                    name,
                                    obj.data.len() as u64,
                                    obj.sealed,
                                    &tag_refs,
                                ) {
                                    count += 1;
                                }
                            }
                        }
                        w.patch_u16(0, count);
                        let n = w.finish();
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
                    proc_op::STORE_TAG => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let (name, key, val) = decode_store_tag_req(req).unwrap();
                        let res = match objs.get_mut(name) {
                            Some(o) if o.sealed => errno::ERR_PERM,
                            Some(o) => {
                                match val {
                                    Some(v) => {
                                        o.tags.insert(key.to_string(), v.to_string());
                                    }
                                    None => {
                                        o.tags.remove(key);
                                    }
                                }
                                errno::OK
                            }
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                    proc_op::STORE_SEAL => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let name = decode_store_name_req(req).unwrap();
                        let res = match objs.get_mut(name) {
                            Some(o) => {
                                o.sealed = true;
                                errno::OK
                            }
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                    proc_op::STORE_DELETE => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let name = decode_store_name_req(req).unwrap();
                        let res = match objs.get(name) {
                            Some(o) if o.sealed => errno::ERR_PERM,
                            Some(_) => {
                                objs.remove(name);
                                errno::OK
                            }
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                    proc_op::STORE_SNAP_CREATE => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let label = decode_store_name_req(req).unwrap().to_string();
                        let sid = next_snap_id;
                        next_snap_id += 1;
                        snaps.push((sid, label, objs.clone()));
                        Cqe::simple(sqe.user_data, sid as i64, 0)
                    }
                    proc_op::STORE_SNAP_LIST => {
                        let dst_slot = sqe.args[0] as u32;
                        let dst_max = sqe.args[1] as u32;
                        let dst = srv_slab.slot_slice_mut(dst_slot, 0, dst_max).unwrap();
                        let mut w = WireWriter::new(dst);
                        w.write_u16(0);
                        let mut count = 0u16;
                        for (sid, label, snap_objs) in &snaps {
                            if encode_store_snap_summary(
                                &mut w,
                                *sid,
                                label,
                                snap_objs.len() as u64,
                            ) {
                                count += 1;
                            }
                        }
                        w.patch_u16(0, count);
                        let n = w.finish();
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
                    proc_op::STORE_ROLLBACK => {
                        let req = srv_slab
                            .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let label = decode_store_name_req(req).unwrap();
                        let res = match snaps.iter().find(|(_, l, _)| l == label) {
                            Some((_, _, saved)) => {
                                objs = saved.clone();
                                errno::OK
                            }
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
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

    let mut client = ProcClient::new(peer_prod, client_slab, CapId(91), CapId::INVALID);

    client.store_put(&mut sys, "a.txt", b"hello").unwrap();
    client.store_put(&mut sys, "b.txt", b"world!").unwrap();
    client
        .store_tag(&mut sys, "a.txt", "env", Some("prod"))
        .unwrap();
    client
        .store_tag(&mut sys, "a.txt", "tmp", Some("1"))
        .unwrap();
    client.store_tag(&mut sys, "a.txt", "tmp", None).unwrap();

    // Snapshot before seal & delete.
    let sid = client.store_snap_create(&mut sys, "before-del").unwrap();
    assert_eq!(sid, 100);

    // Seal a.txt -> deleting it fails with ERR_PERM; deleting unsealed b.txt succeeds.
    client.store_seal(&mut sys, "a.txt").unwrap();
    assert_eq!(client.store_delete(&mut sys, "a.txt"), Err(errno::ERR_PERM));
    client.store_delete(&mut sys, "b.txt").unwrap();

    // Filtered query finds only a.txt (sealed, 1 tag).
    let mut qbuf = [0u8; 512];
    let qn = client
        .store_query(&mut sys, Some("env=prod"), &mut qbuf)
        .unwrap();
    let mut qr = WireReader::new(&qbuf[..qn]);
    assert_eq!(qr.read_u16(), Some(1));
    let summary = decode_store_obj_summary(&mut qr).unwrap();
    assert_eq!(summary.name, "a.txt");
    assert_eq!(summary.size, 5);
    assert!(summary.sealed);
    assert_eq!(summary.tag_count, 1);
    assert_eq!(decode_store_tag_pair(&mut qr), Some(("env", "prod")));

    // List snapshots.
    let sn = client.store_snap_list(&mut sys, &mut qbuf).unwrap();
    let mut sr = WireReader::new(&qbuf[..sn]);
    assert_eq!(sr.read_u16(), Some(1));
    assert_eq!(
        decode_store_snap_summary(&mut sr),
        Some(StoreSnapSummary {
            id: 100,
            name: "before-del",
            object_count: 2,
        })
    );

    // Rollback restores b.txt and unsealed a.txt.
    client.store_rollback(&mut sys, "before-del").unwrap();
    let qn2 = client.store_query(&mut sys, None, &mut qbuf).unwrap();
    let mut qr2 = WireReader::new(&qbuf[..qn2]);
    assert_eq!(qr2.read_u16(), Some(2));

    client.exit(&mut sys, 0).unwrap();
    srv.join().unwrap();
    while sys_cons.pop_sqe().is_some() {}
}

