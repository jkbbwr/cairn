use super::super::launch::decode_prop_record;
use super::super::*;
use super::{RING_LEN, RingBacking, SLAB_GEN, SLAB_SLOT, SLAB_SLOT_COUNT, SLAB_SLOT_SIZE};
use cairn_abi::{CapId, Cqe, errno, opcode};
use cairn_rt::{InflightSlotSet, SlabView, SystemRing, UserBootstrap};
use core::fmt::Write as _;
use core::mem::size_of;
use std::collections::BTreeMap;
use std::string::{String, ToString};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::vec;
use std::vec::Vec;

#[test]
fn launch_block_encode_and_parse() {
    let mut buf = [0xAAu8; 4096];
    let grants = [
        LaunchGrant {
            tag: 1,
            grant_id: 42,
            seq_token: 0xDEAD_BEEF_0000_0001,
        },
        LaunchGrant {
            tag: 2,
            grant_id: 99,
            seq_token: 0xCAFE_BABE_0000_0002,
        },
    ];
    let args = ["cat", "/ext4/hello.txt", "", "--verbose"];

    let written = encode_launch_block(&mut buf, LAUNCH_FLAG_INTERACTIVE, &args, &grants)
        .expect("encode_launch_block failed");
    assert_eq!(
        written,
        size_of::<LaunchHeader>() + args.iter().map(|s| s.len()).sum::<usize>()
    );
    // Bytes between encoded payload and trailing 64-byte LifecycleMailbox are zeroed,
    // and the trailing mailbox carries LIFECYCLE_MAGIC with zeroed state/counters.
    let mb_off = buf.len() - LIFECYCLE_MAILBOX_SIZE;
    assert!(buf[written..mb_off].iter().all(|&b| b == 0));
    assert_eq!(
        &buf[mb_off..mb_off + 4],
        &LIFECYCLE_MAGIC.to_ne_bytes()
    );
    assert!(buf[mb_off + 4..].iter().all(|&b| b == 0));

    let view = LaunchView::parse(&buf).expect("LaunchView::parse failed");
    assert_eq!(view.flags(), LAUNCH_FLAG_INTERACTIVE);
    assert_eq!(view.argc(), 4);
    assert_eq!(view.arg(0), Some("cat"));
    assert_eq!(view.arg(1), Some("/ext4/hello.txt"));
    assert_eq!(view.arg(2), Some(""));
    assert_eq!(view.arg(3), Some("--verbose"));
    assert_eq!(view.arg(4), None);
    assert_eq!(view.grant_count(), 2);
    assert_eq!(view.grant(0), Some(grants[0]));
    assert_eq!(view.grant(1), Some(grants[1]));
    assert_eq!(view.grant(2), None);

    // Error cases: buffer too small, too many args, too many grants, bad magic.
    let mut small = [0u8; 64];
    assert_eq!(
        encode_launch_block(&mut small, 0, &["a"], &[]),
        Err(errno::ERR_INVAL)
    );
    let mut exact_hdr = [0u8; size_of::<LaunchHeader>()];
    assert_eq!(
        encode_launch_block(&mut exact_hdr, 0, &["a"], &[]),
        Err(errno::ERR_INVAL)
    );
    assert_eq!(
        encode_launch_block(&mut exact_hdr, 0, &[], &[]),
        Ok(size_of::<LaunchHeader>())
    );

    let too_many_args = ["x"; LAUNCH_MAX_ARGS + 1];
    assert_eq!(
        encode_launch_block(&mut buf, 0, &too_many_args, &[]),
        Err(errno::ERR_INVAL)
    );
    let too_many_grants = [LaunchGrant::default(); LAUNCH_MAX_GRANTS + 1];
    assert_eq!(
        encode_launch_block(&mut buf, 0, &[], &too_many_grants),
        Err(errno::ERR_INVAL)
    );

    assert!(LaunchView::parse(&small).is_none());
    let mut bad_magic = buf;
    bad_magic[0] ^= 0xFF;
    assert!(LaunchView::parse(&bad_magic).is_none());
}

#[test]
fn launch_block_typed_props_encode_parse_and_bounds() {
    let mut buf = [0xCCu8; 4096];

    // 1. Empty props behaves identically to legacy encode_launch_block.
    let empty_written = encode_launch_block_with_props(
        &mut buf,
        LAUNCH_FLAG_INTERACTIVE,
        &["tool", "arg1"],
        &[],
        &[],
    )
    .expect("empty props encode failed");
    let view_empty = LaunchView::parse(&buf).expect("parse empty props failed");
    assert_eq!(view_empty.flags(), LAUNCH_FLAG_INTERACTIVE);
    assert_eq!(view_empty.flags() & LAUNCH_FLAG_HAS_PROPS, 0);
    assert_eq!(view_empty.prop_count(), 0);
    assert_eq!(view_empty.prop(0), None);
    assert_eq!(view_empty.prop_by_key("theme"), None);
    assert_eq!(
        empty_written,
        size_of::<LaunchHeader>() + "tool".len() + "arg1".len()
    );

    // Legacy encode_launch_block also exposes 0 props.
    let mut legacy = [0u8; 4096];
    encode_launch_block(&mut legacy, 0, &["legacy"], &[]).expect("legacy encode");
    let legacy_view = LaunchView::parse(&legacy).expect("legacy parse");
    assert_eq!(legacy_view.prop_count(), 0);
    assert_eq!(legacy_view.prop(0), None);
    assert_eq!(legacy_view.prop_str("any"), None);

    // 2. All 4 value kinds with non-4-byte-aligned argv length to test alignment padding.
    let props = [
        LaunchProp {
            key: "term.theme",
            value: LaunchPropValue::Str("nord-dark"),
        },
        LaunchProp {
            key: "empty.str",
            value: LaunchPropValue::Str(""),
        },
        LaunchProp {
            key: "net.timeout_ms",
            value: LaunchPropValue::Int(-123_456_789_012),
        },
        LaunchProp {
            key: "ui.color",
            value: LaunchPropValue::Bool(true),
        },
        LaunchProp {
            key: "ui.debug",
            value: LaunchPropValue::Bool(false),
        },
        LaunchProp {
            key: "svc.broker",
            value: LaunchPropValue::Cap(CapId(77)),
        },
    ];
    // "abc" is 3 bytes -> forces 1-byte alignment pad before PropSectionHeader.
    let written = encode_launch_block_with_props(
        &mut buf,
        LAUNCH_FLAG_INTERACTIVE,
        &["abc"],
        &[],
        &props,
    )
    .expect("encode with props failed");
    assert!(written > size_of::<LaunchHeader>() + 3 + size_of::<PropSectionHeader>());
    let mb_off = buf.len() - LIFECYCLE_MAILBOX_SIZE;
    assert!(buf[written..mb_off].iter().all(|&b| b == 0));
    assert_eq!(&buf[mb_off..mb_off + 4], &LIFECYCLE_MAGIC.to_ne_bytes());
    assert!(buf[mb_off + 4..].iter().all(|&b| b == 0));

    let view = LaunchView::parse(&buf).expect("parse with props failed");
    assert_eq!(
        view.flags(),
        LAUNCH_FLAG_INTERACTIVE | LAUNCH_FLAG_HAS_PROPS
    );
    assert_eq!(view.argc(), 1);
    assert_eq!(view.arg(0), Some("abc"));
    assert_eq!(view.prop_count(), props.len());
    for (i, expected) in props.iter().enumerate() {
        assert_eq!(view.prop(i), Some(*expected));
    }
    assert_eq!(view.prop(props.len()), None);

    // Typed lookups and cross-type mismatch rejection.
    assert_eq!(view.prop_str("term.theme"), Some("nord-dark"));
    assert_eq!(view.prop_int("term.theme"), None);
    assert_eq!(view.prop_str("empty.str"), Some(""));
    assert_eq!(view.prop_int("net.timeout_ms"), Some(-123_456_789_012));
    assert_eq!(view.prop_bool("net.timeout_ms"), None);
    assert_eq!(view.prop_bool("ui.color"), Some(true));
    assert_eq!(view.prop_bool("ui.debug"), Some(false));
    assert_eq!(view.prop_cap("ui.color"), None);
    assert_eq!(view.prop_cap("svc.broker"), Some(CapId(77)));
    assert_eq!(view.prop_str("svc.broker"), None);
    assert_eq!(view.prop_by_key("missing"), None);

    // Exact slice length parses cleanly.
    assert!(LaunchView::parse(&buf[..written]).is_some());

    // 3. Truncation and corruption rejection.
    assert!(LaunchView::parse(&buf[..written - 1]).is_none());
    let sec_off = (size_of::<LaunchHeader>() + 3 + 3) & !3;
    assert!(LaunchView::parse(&buf[..sec_off + 4]).is_none());

    let mut bad_prop_magic = buf;
    bad_prop_magic[sec_off] ^= 0xFF;
    assert!(LaunchView::parse(&bad_prop_magic).is_none());

    // Corrupted prop_count exceeding available records.
    let mut bad_count = buf;
    let inflated = (props.len() as u16) + 1;
    bad_count[sec_off + 4..sec_off + 6].copy_from_slice(&inflated.to_le_bytes());
    assert!(LaunchView::parse(&bad_count).is_none());

    // Corrupted unknown prop_kind.
    let mut bad_kind = buf;
    bad_kind[sec_off + size_of::<PropSectionHeader>()] = 99;
    assert!(LaunchView::parse(&bad_kind).is_none());

    // Corrupted bool byte (neither 0 nor 1).
    let mut bad_bool = buf;
    let mut pos = sec_off + size_of::<PropSectionHeader>();
    for _ in 0..3 {
        let (_, next) = decode_prop_record(&bad_bool, pos).unwrap();
        pos = next;
    }
    // Record 3 is `ui.color` (Bool): 4-byte rec hdr + "ui.color" (8 bytes) + 1-byte val.
    bad_bool[pos + 4 + "ui.color".len()] = 2;
    assert!(LaunchView::parse(&bad_bool).is_none());

    // 4. Encoder validation: empty key, oversized buffer, exact-fit failure.
    let empty_key = [LaunchProp {
        key: "",
        value: LaunchPropValue::Bool(true),
    }];
    assert_eq!(
        encode_launch_block_with_props(&mut buf, 0, &[], &[], &empty_key),
        Err(errno::ERR_INVAL)
    );
    let mut too_small = vec![0xEEu8; written - 1];
    assert_eq!(
        encode_launch_block_with_props(&mut too_small, 0, &["abc"], &[], &props),
        Err(errno::ERR_INVAL)
    );
    // Failed encode leaves destination untouched.
    assert!(too_small.iter().all(|&b| b == 0xEE));
}

#[test]
fn proc_client_reads_launch_props_from_slot15() {
    let mut peer_backing = RingBacking::new();
    let (_peer_prod, _peer_cons) = peer_backing.split();
    let mut slab_mem =
        vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
    let slab_base = slab_mem.as_mut_ptr() as usize;

    {
        let mut init_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };
        let slot15 = init_slab
            .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, SLAB_SLOT_SIZE)
            .unwrap();
        encode_launch_block_with_props(
            slot15,
            0,
            &["app"],
            &[],
            &[
                LaunchProp {
                    key: "log.level",
                    value: LaunchPropValue::Str("info"),
                },
                LaunchProp {
                    key: "workers",
                    value: LaunchPropValue::Int(4),
                },
                LaunchProp {
                    key: "strict",
                    value: LaunchPropValue::Bool(true),
                },
                LaunchProp {
                    key: "net.ep",
                    value: LaunchPropValue::Cap(CapId(19)),
                },
            ],
        )
        .expect("stage launch block with props");
    }

    let boot = UserBootstrap {
        sys_prod_va: 0,
        sys_cons_va: 0,
        sys_sq_va: 0,
        sys_cq_va: 0,
        sys_sq_len: 0,
        sys_cq_len: 0,
        active_bitmap_va: 0,
        peer_prod_va: peer_backing.prod as usize,
        peer_cons_va: peer_backing.cons as usize,
        peer_sq_va: peer_backing.sq.as_mut_ptr() as usize,
        peer_cq_va: peer_backing.cq.as_mut_ptr() as usize,
        peer_ring_len: RING_LEN,
        slab_va: slab_base,
        slab_slot: SLAB_SLOT,
        slab_gen: SLAB_GEN,
        slab_slot_size: SLAB_SLOT_SIZE,
        slab_slot_count: SLAB_SLOT_COUNT,
        peer_doorbell_cap: 88,
        cap_endpoint_cap: 44,
        peer_watch_idx: 0,
        domain_id: 10,
        is_producer: 1,
    };

    let client = unsafe { ProcClient::from_bootstrap(&boot) }.expect("from_bootstrap");
    assert_eq!(client.prop_count(), 4);
    assert_eq!(client.prop_str("log.level"), Some("info"));
    assert_eq!(client.prop_int("workers"), Some(4));
    assert_eq!(client.prop_bool("strict"), Some(true));
    assert_eq!(client.prop_cap("net.ep"), Some(CapId(19)));
    assert_eq!(
        client.prop_by_key("workers"),
        Some(LaunchPropValue::Int(4))
    );
    assert_eq!(
        client.prop(0),
        Some(LaunchProp {
            key: "log.level",
            value: LaunchPropValue::Str("info"),
        })
    );
    assert_eq!(client.prop(4), None);
}

#[test]
fn proc_client_full_protocol_loopback() {
    let mut sys_backing = RingBacking::new();
    let (sys_prod, mut sys_cons) = sys_backing.split();
    let mut sys = SystemRing::new(sys_prod);

    let mut peer_backing = RingBacking::new();
    let (_peer_prod, mut peer_cons) = peer_backing.split();

    let mut slab_mem =
        vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
    let slab_base = slab_mem.as_mut_ptr() as usize;

    // Stage launch block into slot 15 before starting child.
    let launch_grant = LaunchGrant {
        tag: 7,
        grant_id: 123,
        seq_token: 0x1122_3344_5566_7788,
    };
    {
        let mut init_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };
        let slot15 = init_slab
            .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, SLAB_SLOT_SIZE)
            .unwrap();
        encode_launch_block(
            slot15,
            LAUNCH_FLAG_INTERACTIVE,
            &["echo-tool", "alpha", "beta"],
            &[launch_grant],
        )
        .expect("stage launch block");
    }

    // Build a synthetic UserBootstrap to verify `ProcClient::from_bootstrap`.
    let boot = UserBootstrap {
        sys_prod_va: 0,
        sys_cons_va: 0,
        sys_sq_va: 0,
        sys_cq_va: 0,
        sys_sq_len: 0,
        sys_cq_len: 0,
        active_bitmap_va: 0,
        peer_prod_va: peer_backing.prod as usize,
        peer_cons_va: peer_backing.cons as usize,
        peer_sq_va: peer_backing.sq.as_mut_ptr() as usize,
        peer_cq_va: peer_backing.cq.as_mut_ptr() as usize,
        peer_ring_len: RING_LEN,
        slab_va: slab_base,
        slab_slot: SLAB_SLOT,
        slab_gen: SLAB_GEN,
        slab_slot_size: SLAB_SLOT_SIZE,
        slab_slot_count: SLAB_SLOT_COUNT,
        peer_doorbell_cap: 88,
        cap_endpoint_cap: 44,
        peer_watch_idx: 0,
        domain_id: 9,
        is_producer: 1,
    };

    // Consumer role must be rejected by from_bootstrap.
    let mut consumer_boot = boot;
    consumer_boot.is_producer = 0;
    assert!(unsafe { ProcClient::from_bootstrap(&consumer_boot) }.is_none());

    let mut client =
        unsafe { ProcClient::from_bootstrap(&boot) }.expect("from_bootstrap failed");

    // Verify launch view accessors directly through ProcClient.
    assert_eq!(client.launch_flags(), LAUNCH_FLAG_INTERACTIVE);
    assert_eq!(client.argc(), 3);
    assert_eq!(client.arg(0), Some("echo-tool"));
    assert_eq!(client.arg(1), Some("alpha"));
    assert_eq!(client.arg(2), Some("beta"));
    assert_eq!(client.arg(3), None);
    assert_eq!(client.grant_count(), 1);
    assert_eq!(client.grant(0), Some(launch_grant));
    assert_eq!(client.endpoint(), CapId(44));

    let stdout_log: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let stdin_queue: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(b"typed input\n".to_vec()));
    let store_map: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let fs_map: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new({
        let mut m = BTreeMap::new();
        m.insert("/boot/motd".to_string(), b"welcome to cairn\n".to_vec());
        m
    }));
    let exit_seen = Arc::new(AtomicBool::new(false));
    let exit_code = Arc::new(AtomicI64::new(-999));

    let stdout_srv = Arc::clone(&stdout_log);
    let stdin_srv = Arc::clone(&stdin_queue);
    let store_srv = Arc::clone(&store_map);
    let fs_srv = Arc::clone(&fs_map);
    let exit_seen_srv = Arc::clone(&exit_seen);
    let exit_code_srv = Arc::clone(&exit_code);

    let supervisor_thread = thread::spawn(move || {
        let mut server_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };
        let mut inflight = InflightSlotSet::new();

        loop {
            peer_cons.clear_notify_on_empty();
            let mut handled = false;
            let mut done = false;

            while let Some(sqe) = peer_cons.pop_sqe() {
                handled = true;
                let reply = match sqe.opcode {
                    proc_op::WRITE_STDOUT => {
                        if sqe.slab_slot != SLAB_SLOT
                            || sqe.slab_gen != SLAB_GEN
                            || server_slab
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
                            let res = match server_slab.slot_slice(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                sqe.len,
                            ) {
                                Some(src) => {
                                    stdout_srv.lock().unwrap().extend_from_slice(src);
                                    src.len() as i64
                                }
                                None => errno::ERR_INVAL,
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
                        if sqe.slab_slot != SLAB_SLOT
                            || sqe.slab_gen != SLAB_GEN
                            || server_slab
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
                            let res = match server_slab.slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                sqe.len,
                            ) {
                                Some(dst) => {
                                    let mut q = stdin_srv.lock().unwrap();
                                    let n = q.len().min(dst.len());
                                    dst[..n].copy_from_slice(&q[..n]);
                                    q.drain(..n);
                                    n as i64
                                }
                                None => errno::ERR_INVAL,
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
                        let dst_slot = sqe.args[0] as u32;
                        let dst_max = sqe.args[1] as u32;
                        let map = if sqe.opcode == proc_op::STORE_GET {
                            &store_srv
                        } else {
                            &fs_srv
                        };
                        let key = server_slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .map(ToString::to_string);
                        match key {
                            Some(k) => {
                                let guard = map.lock().unwrap();
                                match guard.get(&k) {
                                    Some(val) => {
                                        let n = val.len().min(dst_max as usize);
                                        if let Some(dst) =
                                            server_slab.slot_slice_mut(dst_slot, 0, n as u32)
                                        {
                                            dst.copy_from_slice(&val[..n]);
                                            Cqe::slab(
                                                sqe.user_data,
                                                n as i64,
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
                                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    }
                    proc_op::STORE_PUT | proc_op::FS_WRITE => {
                        let src_slot = sqe.args[0] as u32;
                        let src_len = sqe.args[1] as u32;
                        let map = if sqe.opcode == proc_op::STORE_PUT {
                            &store_srv
                        } else {
                            &fs_srv
                        };
                        let key = server_slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .map(ToString::to_string);
                        let data = server_slab
                            .slot_slice(src_slot, 0, src_len)
                            .map(|b| b.to_vec());
                        match (key, data) {
                            (Some(k), Some(v)) => {
                                map.lock().unwrap().insert(k, v);
                                Cqe::simple(sqe.user_data, errno::OK, 0)
                            }
                            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    }
                    proc_op::EXIT => {
                        exit_code_srv.store(sqe.args[0] as i64, Ordering::SeqCst);
                        exit_seen_srv.store(true, Ordering::SeqCst);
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

    // 1. WRITE_STDOUT (direct + multi-chunk + ProcStdout fmt::Write)
    let n = client
        .write_str(&mut sys, "hello ")
        .expect("write_str failed");
    assert_eq!(n, 6);
    {
        let mut out = client.stdout(&mut sys);
        writeln!(out, "cairn #{}", 8).expect("writeln! failed");
    }
    let big = vec![b'Z'; (SLAB_SLOT_SIZE as usize) + 37];
    let big_n = client
        .write_stdout(&mut sys, &big)
        .expect("chunked write_stdout failed");
    assert_eq!(big_n, big.len());

    let mut expected_stdout = b"hello cairn #8\n".to_vec();
    expected_stdout.extend_from_slice(&big);
    assert_eq!(stdout_log.lock().unwrap().as_slice(), expected_stdout.as_slice());

    // 2. READ_STDIN
    let mut rx = [0u8; 32];
    let r1 = client
        .read_stdin(&mut sys, &mut rx[..5])
        .expect("read_stdin 1 failed");
    assert_eq!(&rx[..r1], b"typed");
    let r2 = client
        .read_stdin(&mut sys, &mut rx)
        .expect("read_stdin 2 failed");
    assert_eq!(&rx[..r2], b" input\n");
    let r3 = client
        .read_stdin(&mut sys, &mut rx)
        .expect("read_stdin empty failed");
    assert_eq!(r3, 0);

    // 3. STORE_PUT & STORE_GET
    client
        .store_put(&mut sys, "config/theme", b"nord-dark")
        .expect("store_put failed");
    let mut val_buf = [0u8; 64];
    let vn = client
        .store_get(&mut sys, "config/theme", &mut val_buf)
        .expect("store_get failed");
    assert_eq!(&val_buf[..vn], b"nord-dark");
    assert_eq!(
        client.store_get(&mut sys, "config/missing", &mut val_buf),
        Err(errno::ERR_INVAL)
    );

    // 4. FS_READ & FS_WRITE
    let fn1 = client
        .fs_read(&mut sys, "/boot/motd", &mut val_buf)
        .expect("fs_read failed");
    assert_eq!(&val_buf[..fn1], b"welcome to cairn\n");
    client
        .fs_write(&mut sys, "/ext4/out.txt", b"written by proc\n")
        .expect("fs_write failed");
    let fn2 = client
        .fs_read(&mut sys, "/ext4/out.txt", &mut val_buf)
        .expect("fs_read back failed");
    assert_eq!(&val_buf[..fn2], b"written by proc\n");

    // 5. EXIT
    client.exit(&mut sys, 0).expect("exit failed");

    supervisor_thread.join().expect("mock supervisor panicked");
    assert!(exit_seen.load(Ordering::SeqCst));
    assert_eq!(exit_code.load(Ordering::SeqCst), 0);

    // Drain any doorbell notifications staged on the System SQ.
    while let Some(sqe) = sys_cons.pop_sqe() {
        assert_eq!(sqe.opcode, opcode::OP_DOORBELL_RING);
        assert_eq!(sqe.cap_or_grant, 88);
    }
    sys_cons.commit_sq();

    // 6. Verify claim_grant stages the exact OP_CAP_RECV SQE with seq_token
    // (host ring_enter returns ERR_NOSYS after flushing the SQE).
    let claim_res = client.claim_grant(&mut sys, launch_grant, CapId(64), 0xABCD);
    assert_eq!(claim_res, Err(errno::ERR_NOSYS));
    let recv_sqe = sys_cons.pop_sqe().expect("OP_CAP_RECV SQE not staged");
    sys_cons.commit_sq();
    assert_eq!(recv_sqe.opcode, opcode::OP_CAP_RECV);
    assert_eq!(recv_sqe.cap_or_grant, 44);
    assert_eq!(recv_sqe.user_data, 0xABCD);
    assert_eq!(recv_sqe.args[0], launch_grant.grant_id as u64);
    assert_eq!(recv_sqe.args[1], 64);
    assert_eq!(recv_sqe.args[2], launch_grant.seq_token);
}

#[test]
fn lifecycle_mailbox_post_priority_take_and_ack() {
    let mut mb = LifecycleMailbox::new();
    assert!(mb.is_valid());
    assert!(!mb.has_pending());
    assert!(!mb.has_cancel_pending());
    assert_eq!(mb.state(), LifecycleState::Running);
    assert_eq!(mb.ack_seq(), 0);
    assert!(mb.take_next().is_none());

    // Post multiple events concurrently; take_next must drain in strict priority order:
    // Shutdown > Interrupt > Stop > Upgrade > Reload > MemoryPressure.
    let s1 = mb.post(LifecycleEvent::MemoryPressure { level: 2 });
    let s2 = mb.post(LifecycleEvent::Reload { generation: 7 });
    let s3 = mb.post(LifecycleEvent::Upgrade {
        generation: 9,
        grace_ms: 4000,
    });
    let s4 = mb.post(LifecycleEvent::Stop { grace_ms: 1500 });
    let s5 = mb.post(LifecycleEvent::Interrupt);
    let s6 = mb.post(LifecycleEvent::Shutdown { deadline_ms: 500 });
    assert_eq!((s1, s2, s3, s4, s5, s6), (1, 2, 3, 4, 5, 6));
    assert!(mb.has_pending());
    assert!(mb.has_cancel_pending());
    assert!(!mb.is_acked(s1));

    // Highest priority: Shutdown
    let (seq, ev) = mb.take_next().expect("Shutdown");
    assert_eq!(seq, s6);
    assert_eq!(ev, LifecycleEvent::Shutdown { deadline_ms: 500 });

    // Next: Interrupt
    let (seq, ev) = mb.take_next().expect("Interrupt");
    assert_eq!(seq, s6);
    assert_eq!(ev, LifecycleEvent::Interrupt);

    // Next: Stop
    let (seq, ev) = mb.take_next().expect("Stop");
    assert_eq!(seq, s6);
    assert_eq!(ev.kind(), LifecycleEventKind::Stop);
    assert!(!mb.has_cancel_pending());
    assert!(mb.has_pending());

    // take_cancel ignores non-cancel events (Upgrade, Reload, MemoryPressure).
    assert!(mb.take_cancel().is_none());

    // Next: Upgrade, Reload, MemoryPressure
    let (_, ev) = mb.take_next().expect("Upgrade");
    assert_eq!(ev.kind(), LifecycleEventKind::Upgrade);
    let (_, ev) = mb.take_next().expect("Reload");
    assert_eq!(ev.kind(), LifecycleEventKind::Reload);
    let (seq, ev) = mb.take_next().expect("MemoryPressure");
    assert_eq!(ev.kind(), LifecycleEventKind::MemoryPressure);
    assert!(!mb.has_pending());
    assert!(mb.take_next().is_none());

    // Acknowledge and verify supervisor-side state/ack queries.
    mb.ack(seq, LifecycleState::Draining);
    assert_eq!(mb.state(), LifecycleState::Draining);
    assert_eq!(mb.ack_seq(), seq);
    assert!(mb.is_acked(s1));
    assert!(mb.is_acked(s6));

    // Reset via init().
    mb.init();
    assert!(mb.is_valid());
    assert!(!mb.has_pending());
    assert_eq!(mb.state(), LifecycleState::Running);
    assert_eq!(mb.ack_seq(), 0);
    assert!(!mb.is_acked(1));
}

#[test]
fn launch_block_reserves_and_initializes_lifecycle_mailbox() {
    #[repr(C, align(64))]
    struct AlignedSlot([u8; 4096]);

    // 1. Oversized arg that would collide with the trailing 64-byte LifecycleMailbox is rejected.
    let mut slot = AlignedSlot([0x55u8; 4096]);
    let max_payload = 4096 - LIFECYCLE_MAILBOX_SIZE - size_of::<LaunchHeader>();
    let too_long = "x".repeat(max_payload + 1);
    assert_eq!(
        encode_launch_block_with_props(&mut slot.0, 0, &[too_long.as_str()], &[], &[]),
        Err(errno::ERR_INVAL)
    );
    // Exact fit up to `4096 - 64` succeeds and leaves the mailbox cleanly initialized.
    let exact = "x".repeat(max_payload);
    let written = encode_launch_block_with_props(&mut slot.0, 0, &[exact.as_str()], &[], &[])
        .expect("exact fit before mailbox");
    assert_eq!(written, 4096 - LIFECYCLE_MAILBOX_SIZE);

    let mb_ptr = unsafe { slot.0.as_ptr().add(4096 - LIFECYCLE_MAILBOX_SIZE) };
    assert_eq!((mb_ptr as usize) % 64, 0);
    let mb = unsafe { &*mb_ptr.cast::<LifecycleMailbox>() };
    assert!(mb.is_valid());
    assert!(!mb.has_pending());
    assert_eq!(mb.state(), LifecycleState::Running);

    let seq = mb.post(LifecycleEvent::Reload { generation: 42 });
    assert_eq!(mb.take_next(), Some((seq, LifecycleEvent::Reload { generation: 42 })));
    mb.ack(seq, LifecycleState::Running);
    assert!(mb.is_acked(seq));

    // 2. Verify ProcClient::lifecycle_mailbox() resolves slot 15's tail directly.
    #[repr(C, align(64))]
    struct AlignedSlab([u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize]);

    let mut slab_mem = std::boxed::Box::new(AlignedSlab([0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize]));
    let slab_base = slab_mem.0.as_mut_ptr() as usize;
    {
        let mut init_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };
        let slot15 = init_slab
            .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, SLAB_SLOT_SIZE)
            .unwrap();
        encode_launch_block_with_props(slot15, 0, &["httpd"], &[], &[])
            .expect("stage launch block");
    }

    let mut peer_backing = RingBacking::new();
    let boot = UserBootstrap {
        sys_prod_va: 0,
        sys_cons_va: 0,
        sys_sq_va: 0,
        sys_cq_va: 0,
        sys_sq_len: 0,
        sys_cq_len: 0,
        active_bitmap_va: 0,
        peer_prod_va: peer_backing.prod as usize,
        peer_cons_va: peer_backing.cons as usize,
        peer_sq_va: peer_backing.sq.as_mut_ptr() as usize,
        peer_cq_va: peer_backing.cq.as_mut_ptr() as usize,
        peer_ring_len: RING_LEN,
        slab_va: slab_base,
        slab_slot: SLAB_SLOT,
        slab_gen: SLAB_GEN,
        slab_slot_size: SLAB_SLOT_SIZE,
        slab_slot_count: SLAB_SLOT_COUNT,
        peer_doorbell_cap: 88,
        cap_endpoint_cap: 44,
        peer_watch_idx: 0,
        domain_id: 11,
        is_producer: 1,
    };
    let client = unsafe { ProcClient::from_bootstrap(&boot) }.expect("from_bootstrap");
    let cli_mb = client
        .lifecycle_mailbox()
        .expect("ProcClient::lifecycle_mailbox must resolve slot 15 tail");
    assert!(cli_mb.is_valid());
    let seq2 = cli_mb.post(LifecycleEvent::Stop { grace_ms: 2500 });
    assert_eq!(
        cli_mb.take_next(),
        Some((seq2, LifecycleEvent::Stop { grace_ms: 2500 }))
    );
}

#[test]
fn lifecycle_post_opcode_exit_interrupted_and_cairn_caps_prop() {
    assert_eq!(proc_op::LIFECYCLE_POST, 32);
    assert_eq!(crate::proc::EXIT_INTERRUPTED, 130);

    let mut slot = [0u8; 512];
    let props = [LaunchProp {
        key: "CAIRN_CAPS",
        value: LaunchPropValue::Str("net,fs:r,store:r"),
    }];
    let used = encode_launch_block_with_props(&mut slot, 0, &["httpd", "8080"], &[], &props)
        .expect("encode launch block with CAIRN_CAPS");
    assert!(used > 0);
    let view = LaunchView::parse(&slot).expect("parse launch block");
    assert_eq!(view.prop_str("CAIRN_CAPS"), Some("net,fs:r,store:r"));
}

