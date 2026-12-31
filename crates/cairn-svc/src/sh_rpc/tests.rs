use super::*;
use cairn_abi::{CapId, ConsumerControl, Cqe, ProducerControl, RingConsumer, RingProducer, Sqe, errno, iommu_kind};
use cairn_rt::{InflightSlotSet, SlabView, SystemRing};
use core::ptr::NonNull;
use std::boxed::Box;
use std::format;
use std::string::String;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::vec;
use std::vec::Vec;

const RING_LEN: u32 = 16;
const SLAB_SLOT: u16 = 5;
const SLAB_GEN: u16 = 13;
const SLAB_SLOT_SIZE: u32 = 4096;
const SLAB_SLOT_COUNT: u32 = 4;

struct RingBacking {
    prod: *mut ProducerControl,
    cons: *mut ConsumerControl,
    sq: Box<[Sqe]>,
    cq: Box<[Cqe]>,
}

impl RingBacking {
    fn new() -> Self {
        Self {
            prod: Box::into_raw(Box::new(ProducerControl::new())),
            cons: Box::into_raw(Box::new(ConsumerControl::new())),
            sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
            cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
        }
    }

    fn split(&mut self) -> (RingProducer, RingConsumer) {
        let prod_nn = NonNull::new(self.prod).unwrap();
        let cons_nn = NonNull::new(self.cons).unwrap();
        let sq_nn = NonNull::new(self.sq.as_mut_ptr()).unwrap();
        let cq_nn = NonNull::new(self.cq.as_mut_ptr()).unwrap();
        unsafe {
            (
                RingProducer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                RingConsumer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
            )
        }
    }
}

impl Drop for RingBacking {
    fn drop(&mut self) {
        unsafe {
            drop(Box::from_raw(self.prod));
            drop(Box::from_raw(self.cons));
        }
    }
}

#[test]
fn wire_helpers_roundtrip_and_overflow_rewind() {
    let mut buf = [0u8; 32];
    let mut w = WireWriter::new(&mut buf);
    assert!(w.write_u16(0)); // count placeholder
    assert!(encode_initrd_entry(&mut w, "edit.elf", 12345));
    let mark_before_overflow = w.pos();
    // Exceeds remaining space: must return false and rewind cleanly.
    assert!(!encode_initrd_entry(
        &mut w,
        "this_filename_is_way_too_long_for_buffer.elf",
        999
    ));
    assert_eq!(w.pos(), mark_before_overflow);
    assert!(w.patch_u16(0, 1));
    let len = w.finish();

    let mut r = WireReader::new(&buf[..len]);
    assert_eq!(r.read_u16(), Some(1));
    assert_eq!(decode_initrd_entry(&mut r), Some(("edit.elf", 12345)));
    assert_eq!(r.remaining(), 0);
}

#[test]
fn sh_rpc_client_full_user_tier_loopback() {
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

    let console_tx: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let console_tx_srv = Arc::clone(&console_tx);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);

    let server = thread::spawn(move || {
        let mut srv_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };
        let mut inflight = InflightSlotSet::new();
        let mut rx_queue: Vec<u8> = b"ls /\r".to_vec();
        let mut ext4_files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut store_objs: Vec<(u64, String, Vec<u8>, bool, Vec<(String, String)>)> =
            Vec::new();
        let mut snaps: Vec<(String, u64, u32)> = Vec::new();
        let mut next_id: u64 = 1;

        while !stop_srv.load(Ordering::Acquire) {
            peer_cons.clear_notify_on_empty();
            let mut handled = false;
            while let Some(sqe) = peer_cons.pop_sqe() {
                handled = true;
                let reply = match sqe.opcode {
                    sh_op::CONSOLE_WRITE => {
                        let res = match srv_slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        {
                            Some(src) => {
                                console_tx_srv.lock().unwrap().extend_from_slice(src);
                                src.len() as i64
                            }
                            None => errno::ERR_INVAL,
                        };
                        Cqe::slab(sqe.user_data, res, 0, SLAB_SLOT, SLAB_GEN, SH_REQ_SLOT_IDX, 0)
                    }
                    sh_op::CONSOLE_READ | sh_op::CONSOLE_WAIT => {
                        let res = match srv_slab.slot_slice_mut(
                            SH_RESP_SLOT_IDX,
                            DEFAULT_IO_SLAB_OFFSET,
                            sqe.len,
                        ) {
                            Some(dst) => {
                                let n = rx_queue.len().min(dst.len());
                                dst[..n].copy_from_slice(&rx_queue[..n]);
                                rx_queue.drain(..n);
                                n as i64
                            }
                            None => errno::ERR_INVAL,
                        };
                        Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::MONOTONIC_NS => Cqe {
                        user_data: sqe.user_data,
                        result: errno::OK,
                        flags: 0,
                        aux32: 0,
                        aux64: 123_456_789,
                    },
                    sh_op::SYS_INFO => {
                        let info = ShSysInfo {
                            online_cpus: 4,
                            iommu_kind: iommu_kind::ARM_SMMUV3,
                            total_frames: 65536,
                            free_frames: 40000,
                            sqpoll_serviced: 77,
                        };
                        let bytes = info.to_bytes();
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, &bytes));
                        Cqe::slab(
                            sqe.user_data,
                            bytes.len() as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::WALL_CLOCK => Cqe {
                        user_data: sqe.user_data,
                        result: 1,
                        flags: 0,
                        aux32: 0,
                        aux64: 1_798_270_000,
                    },
                    sh_op::RANDOM_BYTES => {
                        let dst = srv_slab
                            .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        for (i, b) in dst.iter_mut().enumerate() {
                            *b = 0xA0u8.wrapping_add(i as u8);
                        }
                        Cqe::slab(
                            sqe.user_data,
                            sqe.len as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::LIST_INITRD => {
                        let dst = srv_slab
                            .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let mut w = WireWriter::new(dst);
                        w.write_u16(2);
                        encode_initrd_entry(&mut w, "edit.elf", 8192);
                        encode_initrd_entry(&mut w, "sh.elf", 16384);
                        let n = w.finish();
                        Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::FS_LS => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let path = String::from(r.read_str16().unwrap());
                        let dst = srv_slab
                            .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.args[0] as u32)
                            .unwrap();
                        let mut w = WireWriter::new(dst);
                        if path == "/ext4" {
                            w.write_u16(ext4_files.len() as u16);
                            for (p, data) in &ext4_files {
                                encode_fs_entry(&mut w, p, data.len() as u32, false);
                            }
                        } else {
                            w.write_u16(1);
                            encode_fs_entry(&mut w, "README.TXT", 12, false);
                        }
                        let n = w.finish();
                        Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::FS_CAT => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let path = String::from(r.read_str16().unwrap());
                        if let Some((_, data)) = ext4_files.iter().find(|(p, _)| *p == path) {
                            assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, data));
                            Cqe::slab(
                                sqe.user_data,
                                data.len() as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    sh_op::EXT4_MKDIR => Cqe::simple(sqe.user_data, errno::OK, 0),
                    sh_op::EXT4_WRITE => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let path = String::from(r.read_str16().unwrap());
                        let data = r.read_bytes16().unwrap().to_vec();
                        if let Some(slot) = ext4_files.iter_mut().find(|(p, _)| *p == path) {
                            slot.1 = data;
                        } else {
                            ext4_files.push((path, data));
                        }
                        Cqe::simple(sqe.user_data, errno::OK, 0)
                    }
                    sh_op::EXT4_RM => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let path = String::from(r.read_str16().unwrap());
                        ext4_files.retain(|(p, _)| *p != path);
                        Cqe::simple(sqe.user_data, errno::OK, 0)
                    }
                    sh_op::STORE_PUT => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let name = String::from(r.read_str16().unwrap());
                        let tcnt = r.read_u16().unwrap();
                        let mut tags = Vec::new();
                        for _ in 0..tcnt {
                            let k = String::from(r.read_str16().unwrap());
                            let v = String::from(r.read_str16().unwrap());
                            tags.push((k, v));
                        }
                        let data = r.read_bytes16().unwrap().to_vec();
                        let id = next_id;
                        next_id += 1;
                        store_objs.push((id, name, data, false, tags));
                        Cqe::simple(sqe.user_data, id as i64, 0)
                    }
                    sh_op::STORE_APPEND => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let name = String::from(r.read_str16().unwrap());
                        let data = r.read_bytes16().unwrap().to_vec();
                        if let Some(obj) = store_objs.iter_mut().find(|o| o.1 == name) {
                            obj.2.extend_from_slice(&data);
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    sh_op::STORE_GET => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let name = String::from(r.read_str16().unwrap());
                        if let Some(obj) = store_objs.iter().find(|o| o.1 == name) {
                            assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, &obj.2));
                            Cqe::slab(
                                sqe.user_data,
                                obj.2.len() as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    sh_op::STORE_QUERY => {
                        assert!(inflight.acquire(SH_RESP_SLOT_IDX));
                        let dst = srv_slab
                            .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.args[0] as u32)
                            .unwrap();
                        let mut w = WireWriter::new(dst);
                        w.write_u16(store_objs.len() as u16);
                        for (id, name, data, sealed, tags) in &store_objs {
                            let refs: Vec<(&str, &str)> = tags
                                .iter()
                                .map(|(k, v)| (k.as_str(), v.as_str()))
                                .collect();
                            encode_store_obj_record(
                                &mut w,
                                *id,
                                name,
                                data.len() as u64,
                                1,
                                *sealed,
                                &refs,
                            );
                        }
                        let n = w.finish();
                        let _ = inflight.release(SH_RESP_SLOT_IDX);
                        Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::STORE_TAG_EDIT => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let name = String::from(r.read_str16().unwrap());
                        let add_n = r.read_u16().unwrap();
                        let mut adds = Vec::new();
                        for _ in 0..add_n {
                            adds.push((
                                String::from(r.read_str16().unwrap()),
                                String::from(r.read_str16().unwrap()),
                            ));
                        }
                        let rem_n = r.read_u16().unwrap();
                        let mut rems = Vec::new();
                        for _ in 0..rem_n {
                            rems.push((
                                String::from(r.read_str16().unwrap()),
                                String::from(r.read_str16().unwrap()),
                            ));
                        }
                        if let Some(obj) = store_objs.iter_mut().find(|o| o.1 == name) {
                            for pair in adds {
                                obj.4.push(pair);
                            }
                            for pair in rems {
                                obj.4.retain(|t| *t != pair);
                            }
                            let refs: Vec<(&str, &str)> = obj
                                .4
                                .iter()
                                .map(|(k, v)| (k.as_str(), v.as_str()))
                                .collect();
                            let dst = srv_slab
                                .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.args[0] as u32)
                                .unwrap();
                            let mut w = WireWriter::new(dst);
                            w.write_kv_list(&refs);
                            let n = w.finish();
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    sh_op::STORE_SEAL => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let name = String::from(r.read_str16().unwrap());
                        if let Some(obj) = store_objs.iter_mut().find(|o| o.1 == name) {
                            obj.3 = true;
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    sh_op::STORE_DELETE => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let name = String::from(r.read_str16().unwrap());
                        if store_objs.iter().any(|o| o.1 == name && o.3) {
                            Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                        } else {
                            store_objs.retain(|o| o.1 != name);
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                    }
                    sh_op::STORE_SNAP_CREATE => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let name = String::from(r.read_str16().unwrap());
                        let txg = snaps.len() as u64 + 10;
                        snaps.push((name, txg, store_objs.len() as u32));
                        Cqe::simple(sqe.user_data, txg as i64, 0)
                    }
                    sh_op::STORE_SNAP_LIST => {
                        let dst = srv_slab
                            .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.len)
                            .unwrap();
                        let mut w = WireWriter::new(dst);
                        w.write_u16(snaps.len() as u16);
                        for (name, txg, cnt) in &snaps {
                            encode_snap_entry(&mut w, name, *txg, *cnt);
                        }
                        let n = w.finish();
                        Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::STORE_ROLLBACK => Cqe::simple(sqe.user_data, errno::OK, 0),
                    sh_op::NET_INFO => {
                        let ni = ShNetInfo {
                            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
                            _pad: [0; 2],
                            ip: [10, 0, 2, 15],
                            mask: [255, 255, 255, 0],
                            gateway: [10, 0, 2, 2],
                            iommu_kind: iommu_kind::ARM_SMMUV3,
                        };
                        let bytes = ni.to_bytes();
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, &bytes));
                        Cqe::slab(
                            sqe.user_data,
                            bytes.len() as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::NET_DNS_RESOLVE => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let host = r.read_str16().unwrap();
                        if host == "example.com" {
                            Cqe {
                                user_data: sqe.user_data,
                                result: errno::OK,
                                flags: 0,
                                aux32: u32::from_be_bytes([93, 184, 216, 34]),
                                aux64: 0,
                            }
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    sh_op::NET_PING => Cqe::simple(sqe.user_data, 250 + sqe.args[1] as i64, 0),
                    sh_op::NET_HTTP_GET => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let host_hdr = String::from(r.read_str16().unwrap());
                        let path = String::from(r.read_str16().unwrap());
                        let scheme = if (sqe.args[2] & SH_HTTP_FLAG_TLS) != 0 {
                            "HTTPS"
                        } else {
                            "HTTP"
                        };
                        let body = format!("{scheme} 200 {host_hdr}{path}");
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, body.as_bytes()));
                        Cqe::slab(
                            sqe.user_data,
                            body.len() as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::EXEC_USER_PROGRAM => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let name = String::from(r.read_str16().unwrap());
                        let argc = r.read_u16().unwrap();
                        let mut argv = Vec::new();
                        for _ in 0..argc {
                            argv.push(String::from(r.read_str16().unwrap()));
                        }
                        let envc = r.read_u16().unwrap();
                        let mut envp = Vec::new();
                        for _ in 0..envc {
                            envp.push((
                                String::from(r.read_str16().unwrap()),
                                String::from(r.read_str16().unwrap()),
                            ));
                        }
                        let capture = (sqe.args[0] & SH_EXEC_FLAG_CAPTURE_STDOUT) != 0;
                        let dst = srv_slab
                            .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.args[1] as u32)
                            .unwrap();
                        let written = if name == "edit" {
                            let out_str = format!(
                                "ran {name} args={argv:?} env={envp:?}"
                            );
                            let cap_bytes = if capture { out_str.as_bytes() } else { b"" };
                            encode_exec_response(dst, true, 0, cap_bytes).unwrap()
                        } else {
                            encode_exec_response(dst, false, 0, b"").unwrap()
                        };
                        Cqe::slab(
                            sqe.user_data,
                            written as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::NET_SNTP_SYNC => {
                        let ip = (sqe.args[0] as u32).to_be_bytes();
                        if ip == [216, 239, 35, 0] {
                            Cqe {
                                user_data: sqe.user_data,
                                result: errno::OK,
                                flags: 0,
                                aux32: 0,
                                aux64: 1_798_271_234,
                            }
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_TIMEOUT, 0)
                        }
                    }
                    sh_op::READ_SERVICE_LOGS => {
                        let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                        let mut r = WireReader::new(req);
                        let svc = String::from(r.read_str16().unwrap());
                        let dst = srv_slab
                            .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.args[1] as u32)
                            .unwrap();
                        let mut w = WireWriter::new(dst);
                        w.write_u16(2);
                        w.write_str16(&format!("[{svc}] booted ok"));
                        w.write_str16(&format!("[{svc}] ready"));
                        let n = w.finish();
                        Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    sh_op::BOOT_TREE_SOURCE => {
                        let src = b"service tty { restart = always; }\n";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, src));
                        Cqe::slab(
                            sqe.user_data,
                            src.len() as i64,
                            0,
                            SLAB_SLOT,
                            SLAB_GEN,
                            SH_RESP_SLOT_IDX,
                            1,
                        )
                    }
                    sh_op::STORE_GET_BY_ID => {
                        let id = sqe.args[0];
                        let max_resp = (sqe.args[1] as usize).min(SLAB_SLOT_SIZE as usize);
                        let offset = sqe.args[2] as usize;
                        match store_objs.iter().find(|o| o.0 == id) {
                            Some(o) => {
                                let slice = o.2.get(offset..).unwrap_or(&[]);
                                let n = slice.len().min(max_resp);
                                if n > 0 {
                                    assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, &slice[..n]));
                                }
                                Cqe::slab(
                                    sqe.user_data,
                                    n as i64,
                                    0,
                                    SLAB_SLOT,
                                    SLAB_GEN,
                                    SH_RESP_SLOT_IDX,
                                    o.2.len() as u32,
                                )
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    }
                    sh_op::FS_LIST_MOUNTS => {
                        let txt = b"/tmp mem:4M tmpfs rw\n";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::AUDIT_VERIFY => {
                        let txt = b"audit chain OK: 1 record(s) verified (valid=true)";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::AUDIT_TAIL => {
                        let txt = format!("[audit] tail limit={}", sqe.args[0]);
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt.as_bytes()));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::TIME_STATUS => {
                        let txt = b"time-svc: tz=UTC (+0s)";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::SESSION_LIST => {
                        let txt = b"#1 admin console default ACTIVE";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::SESSION_WHO => {
                        let txt = b"principal=admin sid=#1 space=default state=ACTIVE";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::SESSION_LOCK => {
                        let txt = b"session #1 locked";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::SESSION_SET_SPACE => {
                        let req = srv_slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len).unwrap().to_vec();
                        let mut r = WireReader::new(&req);
                        let space = r.read_str16().unwrap();
                        let txt = format!("session space={space}");
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt.as_bytes()));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::DNS_STATS => {
                        let txt = b"dns-svc: hits=1 misses=0";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::DNS_HOSTS => {
                        let txt = b"10.0.2.15 cairn.local";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::DEV_LIST => {
                        let txt = b"pci 00:01.0 virtio-blk";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::DEV_EVENTS => {
                        let txt = b"seq=1 Attached";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::DEV_POWER => {
                        let txt = b"power: AC=online";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::CRASH_LIST => {
                        let txt = b"#1 fault-probe";
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::LIST_DOMAINS => {
                        let max_resp = (sqe.len as usize).min(SLAB_SLOT_SIZE as usize);
                        assert!(max_resp >= core::mem::size_of::<crate::proc::ProcDomainRecord>());
                        let mut rec = crate::proc::ProcDomainRecord {
                            cap_id: 0,
                            domain_id: 1,
                            trust_tier: 1,
                            state: 0,
                            tap_active: 0,
                            alias_len: 4,
                            _pad: 0,
                            ring_enters: 7,
                            sqes_processed: 42,
                            faults_inline: 0,
                            faults_pager: 0,
                            quota_used: 4096,
                            quota_limit: 65536,
                            alias: [0u8; 32],
                        };
                        rec.alias[..4].copy_from_slice(b"init");
                        let bytes = unsafe {
                            core::slice::from_raw_parts(
                                (&rec as *const crate::proc::ProcDomainRecord) as *const u8,
                                core::mem::size_of::<crate::proc::ProcDomainRecord>(),
                            )
                        };
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, bytes));
                        Cqe::slab(sqe.user_data, bytes.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::CRASH_SHOW => {
                        let txt = format!("crash #{} rel +0x1234", sqe.args[0]);
                        assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, txt.as_bytes()));
                        Cqe::slab(sqe.user_data, txt.len() as i64, 0, SLAB_SLOT, SLAB_GEN, SH_RESP_SLOT_IDX, 0)
                    }
                    sh_op::FS_MOUNT
                    | sh_op::FS_UMOUNT
                    | sh_op::AUDIT_ROTATE
                    | sh_op::TIME_SET_TZ
                    | sh_op::DNS_ADD_HOST
                    | sh_op::DNS_FLUSH
                    | sh_op::CRASH_CLEAR => Cqe::simple(sqe.user_data, errno::ERR_PERM, 0),
                    _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                };

                while peer_cons.push_cqe(reply).is_err() {
                    peer_cons.flush_cq();
                    thread::yield_now();
                }
            }
            if handled {
                peer_cons.commit_sq();
                peer_cons.flush_cq();
            } else {
                let _ = peer_cons.arm_notify_and_check_empty();
                thread::yield_now();
            }
        }
    });

    let mut client = ShellRpcClient::new(peer_prod, client_slab, CapId(88));
    let mut scratch = vec![0u8; 4096];

    // Console write / read / wait
    assert_eq!(client.console_write(&mut sys, b"hello sh\n"), Ok(9));
    assert_eq!(console_tx.lock().unwrap().as_slice(), b"hello sh\n");
    let mut rx = [0u8; 8];
    let n1 = client.console_read(&mut sys, &mut rx[..2]).unwrap();
    assert_eq!(&rx[..n1], b"ls");
    let n2 = client.console_wait(&mut sys, 20, &mut rx).unwrap();
    assert_eq!(&rx[..n2], b" /\r");

    // Clocks, sys_info, RNG, initrd
    assert_eq!(client.monotonic_ns(&mut sys), Ok(123_456_789));
    let si = client.sys_info(&mut sys).unwrap();
    assert_eq!(si.online_cpus, 4);
    assert_eq!(si.total_frames, 65536);
    assert_eq!(client.wall_clock_unix_secs(&mut sys), Ok(Some(1_798_270_000)));
    let mut rng = [0u8; 4];
    assert_eq!(client.random_bytes(&mut sys, &mut rng), Ok(4));
    assert_eq!(rng, [0xA0, 0xA1, 0xA2, 0xA3]);

    let n = client.list_initrd_raw(&mut sys, &mut scratch).unwrap();
    let mut r = WireReader::new(&scratch[..n]);
    assert_eq!(r.read_u16(), Some(2));
    assert_eq!(decode_initrd_entry(&mut r), Some(("edit.elf", 8192)));
    assert_eq!(decode_initrd_entry(&mut r), Some(("sh.elf", 16384)));

    // FS & /ext4 ops
    assert_eq!(client.ext4_mkdir(&mut sys, "/ext4/work"), Ok(()));
    assert_eq!(
        client.ext4_write(&mut sys, "/ext4/work/a.txt", b"payload"),
        Ok(())
    );
    let n = client
        .fs_cat(&mut sys, "/ext4/work/a.txt", &mut scratch)
        .unwrap();
    assert_eq!(&scratch[..n], b"payload");
    let n = client.fs_ls_raw(&mut sys, "/ext4", &mut scratch).unwrap();
    let mut r = WireReader::new(&scratch[..n]);
    assert_eq!(r.read_u16(), Some(1));
    assert_eq!(
        decode_fs_entry(&mut r),
        Some(("/ext4/work/a.txt", 7, false))
    );
    assert_eq!(client.ext4_rm(&mut sys, "/ext4/work/a.txt"), Ok(()));

    // cairn-store CRUD + tags + seal + snapshots
    let id = client
        .store_put(&mut sys, "notes.md", &[("tag", "work")], b"v1")
        .unwrap();
    assert_eq!(id, 1);
    assert_eq!(client.store_append(&mut sys, "notes.md", b"+v2"), Ok(()));
    let n = client.store_get(&mut sys, "notes.md", &mut scratch).unwrap();
    assert_eq!(&scratch[..n], b"v1+v2");

    let n = client
        .store_tag_edit_raw(
            &mut sys,
            "notes.md",
            &[("env", "dev")],
            &[("tag", "work")],
            &mut scratch,
        )
        .unwrap();
    let mut r = WireReader::new(&scratch[..n]);
    assert_eq!(r.read_u16(), Some(1));
    assert_eq!(r.read_str16(), Some("env"));
    assert_eq!(r.read_str16(), Some("dev"));

    let n = client.store_query_raw(&mut sys, &[], &mut scratch).unwrap();
    let mut r = WireReader::new(&scratch[..n]);
    assert_eq!(r.read_u16(), Some(1));
    assert_eq!(r.read_u64(), Some(1));
    assert_eq!(r.read_str16(), Some("notes.md"));

    assert_eq!(client.store_snap_create(&mut sys, "s1"), Ok(10));
    let n = client.store_snap_list_raw(&mut sys, &mut scratch).unwrap();
    let mut r = WireReader::new(&scratch[..n]);
    assert_eq!(r.read_u16(), Some(1));
    assert_eq!(decode_snap_entry(&mut r), Some(("s1", 10, 1)));
    assert_eq!(client.store_rollback(&mut sys, "s1"), Ok(()));

    assert_eq!(client.store_seal(&mut sys, "notes.md"), Ok(()));
    assert_eq!(
        client.store_delete(&mut sys, "notes.md"),
        Err(errno::ERR_PERM)
    );

    // Networking: info, DNS, ping, HTTP, HTTPS
    let ni = client.net_info(&mut sys).unwrap();
    assert_eq!(ni.ip, [10, 0, 2, 15]);
    assert_eq!(
        client.net_dns_resolve(&mut sys, "example.com"),
        Ok([93, 184, 216, 34])
    );
    assert_eq!(client.net_ping(&mut sys, [10, 0, 2, 2], 3), Ok(253));
    let n = client
        .net_http_get(&mut sys, [10, 0, 2, 2], 80, false, "10.0.2.2", "/", &mut scratch)
        .unwrap();
    assert_eq!(&scratch[..n], b"HTTP 200 10.0.2.2/");
    let n = client
        .net_http_get(
            &mut sys,
            [93, 184, 216, 34],
            443,
            true,
            "example.com",
            "/tls",
            &mut scratch,
        )
        .unwrap();
    assert_eq!(&scratch[..n], b"HTTPS 200 example.com/tls");

    // User program execution: live, captured, and not-found
    let mut cap_buf = [0u8; 256];
    let ran = client
        .exec_user_program(
            &mut sys,
            "edit",
            &["notes.md"],
            &[("TABSTOP", "2")],
            Some(&mut cap_buf),
        )
        .unwrap();
    let (code, cap_len) = ran.expect("expected edit to run");
    assert_eq!(code, 0);
    let cap_text = core::str::from_utf8(&cap_buf[..cap_len]).unwrap();
    assert!(cap_text.contains("ran edit"));
    assert!(cap_text.contains("TABSTOP"));

    assert_eq!(
        client.exec_user_program(&mut sys, "nonexistent", &[], &[], None),
        Ok(None)
    );

    // SNTP sync, service logs, and boot.tree manifest parity
    assert_eq!(
        client.net_sntp_sync(&mut sys, [216, 239, 35, 0]),
        Ok(1_798_271_234)
    );
    assert_eq!(
        client.net_sntp_sync(&mut sys, [10, 0, 2, 2]),
        Err(errno::ERR_TIMEOUT)
    );

    let n = client
        .read_service_logs_raw(&mut sys, "tty", 16, &mut scratch)
        .unwrap();
    let mut r = WireReader::new(&scratch[..n]);
    assert_eq!(r.read_u16(), Some(2));
    assert_eq!(r.read_str16(), Some("[tty] booted ok"));
    assert_eq!(r.read_str16(), Some("[tty] ready"));

    let bt_len = client
        .boot_tree_source(&mut sys, &mut scratch)
        .unwrap()
        .expect("expected boot.tree source");
    assert_eq!(
        core::str::from_utf8(&scratch[..bt_len]).unwrap(),
        "service tty { restart = always; }\n"
    );

    // Scoped store_get_by_id + live service mesh inspection RPCs
    let n = client.store_get_by_id(&mut sys, id, &mut scratch).unwrap();
    assert_eq!(&scratch[..n], b"v1+v2");
    assert_eq!(
        client.store_get_by_id(&mut sys, 9999, &mut scratch),
        Err(errno::ERR_INVAL)
    );

    let n = client.fs_list_mounts(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("/tmp"));

    let n = client.audit_verify(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("valid=true"));

    let n = client.audit_tail(&mut sys, 5, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("limit=5"));

    let n = client.time_status(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("UTC"));

    let n = client.session_list(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("admin"));

    let n = client.session_who(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("principal=admin"));

    let n = client.session_lock(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("locked"));

    let n = client
        .session_set_space(&mut sys, "work", &mut scratch)
        .unwrap();
    assert_eq!(
        core::str::from_utf8(&scratch[..n]).unwrap(),
        "session space=work"
    );

    let n = client.dns_stats(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("hits=1"));

    let n = client.dns_hosts(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("cairn.local"));

    let n = client.dev_list(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("virtio-blk"));

    let n = client.dev_events(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("Attached"));

    let n = client.dev_power(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("AC=online"));

    let n = client.crash_list(&mut sys, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("fault-probe"));

    let n = client.crash_show(&mut sys, 1, &mut scratch).unwrap();
    assert!(core::str::from_utf8(&scratch[..n]).unwrap().contains("rel +0x1234"));

    let n = client.list_domains_raw(&mut sys, &mut scratch).unwrap();
    assert_eq!(n, core::mem::size_of::<crate::proc::ProcDomainRecord>());
    let rec: crate::proc::ProcDomainRecord = unsafe {
        core::ptr::read_unaligned(scratch.as_ptr() as *const crate::proc::ProcDomainRecord)
    };
    assert_eq!(rec.alias_str(), "init");
    assert_eq!(rec.domain_id, 1);

    stop_flag.store(true, Ordering::Release);
    server.join().expect("mock sh_rpc server panicked");

    while let Some(sqe) = sys_cons.pop_sqe() {
        assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
        assert_eq!(sqe.cap_or_grant, 88);
    }
    sys_cons.commit_sq();
}
