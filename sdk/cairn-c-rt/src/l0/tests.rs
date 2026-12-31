use core::ffi::c_char;
use core::ptr::{self, NonNull};
use std::boxed::Box;
use std::vec;

use cairn_abi::{
    ActiveBitmap, CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingConsumer, Sqe,
    cap_rights, errno, opcode,
};
use cairn_rt::UserBootstrap;
use cairn_svc::proc::encode_fs_dir_entry;
use cairn_svc::{
    LAUNCH_SLAB_SLOT_IDX, LaunchProp, LaunchPropValue, WireWriter, encode_launch_block_with_props,
    encode_store_obj_summary,
};

use crate::{RUNTIME, cairn_app_init, cairn_domain_id};

use super::fs::format_fs_list_dir_records;
use super::net::parse_http_url;
use super::store::{
    format_store_find_records, format_store_query_records, translate_tags_csv_to_filter,
};
use super::sys::{
    WX_JIT_VA_BASE, WX_JIT_VA_LIMIT, WX_MAX_PAGES, WxState, split_nul_args, sqe_cap_revoke,
    sqe_mem_alloc, sqe_mem_map, sqe_mem_unmap,
};
use super::*;

#[test]
fn store_query_formatting_and_overflow() {
    let mut wire = [0u8; 256];
    let mut w = WireWriter::new(&mut wire);
    assert!(w.write_u16(2));
    assert!(encode_store_obj_summary(
        &mut w,
        1,
        "doc/readme",
        42,
        true,
        &[("lang", "en"), ("kind", "doc")],
    ));
    assert!(encode_store_obj_summary(&mut w, 2, "tmp/log", 128, false, &[]));
    let wire_len = w.finish();

    let expected = b"doc/readme\t42\t1\tlang=en,kind=doc\ntmp/log\t128\t0\t\n";
    let size_only = format_store_query_records(&wire[..wire_len], None).unwrap();
    assert_eq!(size_only, expected.len());

    let mut out = [0u8; 128];
    let written = format_store_query_records(&wire[..wire_len], Some(&mut out)).unwrap();
    assert_eq!(&out[..written], expected);

    let mut tiny = [0u8; 8];
    assert_eq!(
        format_store_query_records(&wire[..wire_len], Some(&mut tiny)),
        Err(errno::ERR_OVERFLOW)
    );
    assert_eq!(&tiny, &expected[..8]);
}

#[test]
fn fs_list_dir_formatting_and_null_overflow_guards() {
    let mut wire = [0u8; 256];
    let mut w = WireWriter::new(&mut wire);
    assert!(w.write_u16(3));
    assert!(encode_fs_dir_entry(&mut w, "bin", true, 4096));
    assert!(encode_fs_dir_entry(&mut w, "notes.txt", false, 512));
    assert!(encode_fs_dir_entry(&mut w, "empty", false, 0));
    let wire_len = w.finish();

    let expected = b"bin\tdir\t4096\nnotes.txt\tfile\t512\nempty\tfile\t0\n";
    let size_only = format_fs_list_dir_records(&wire[..wire_len], None).unwrap();
    assert_eq!(size_only, expected.len());

    let mut out = [0u8; 128];
    let written = format_fs_list_dir_records(&wire[..wire_len], Some(&mut out)).unwrap();
    assert_eq!(&out[..written], expected);

    let mut tiny = [0u8; 10];
    assert_eq!(
        format_fs_list_dir_records(&wire[..wire_len], Some(&mut tiny)),
        Err(errno::ERR_OVERFLOW)
    );
    assert_eq!(&tiny, &expected[..10]);

    // Empty directory wire payload formats to 0 bytes cleanly even into an empty slice.
    let empty_dir_wire = 0u16.to_le_bytes();
    assert_eq!(format_fs_list_dir_records(&empty_dir_wire, None), Ok(0));
    assert_eq!(
        format_fs_list_dir_records(&empty_dir_wire, Some(&mut [])),
        Ok(0)
    );
    // Truncated wire payload is rejected.
    assert_eq!(
        format_fs_list_dir_records(&wire[..wire_len - 1], None),
        Err(errno::ERR_INVAL)
    );

    // Null, zero-length, non-UTF-8, and null-with-nonzero-cap guards.
    let path = b"/ext4/demo";
    let bad_utf8 = [0xFFu8, 0xFEu8];
    let mut is_dir = 0u8;
    let mut size = 0u64;

    assert_eq!(unsafe { cairn_fs_mkdir(ptr::null(), 5) }, errno::ERR_INVAL);
    assert_eq!(
        unsafe { cairn_fs_mkdir(path.as_ptr(), 0) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_fs_mkdir(bad_utf8.as_ptr(), bad_utf8.len()) },
        errno::ERR_INVAL
    );

    assert_eq!(unsafe { cairn_fs_remove(ptr::null(), 5) }, errno::ERR_INVAL);
    assert_eq!(
        unsafe { cairn_fs_remove(path.as_ptr(), 0) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_fs_remove(bad_utf8.as_ptr(), bad_utf8.len()) },
        errno::ERR_INVAL
    );

    assert_eq!(
        unsafe { cairn_fs_stat(ptr::null(), 5, &mut is_dir, &mut size) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_fs_stat(path.as_ptr(), 0, &mut is_dir, &mut size) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_fs_stat(bad_utf8.as_ptr(), bad_utf8.len(), ptr::null_mut(), ptr::null_mut()) },
        errno::ERR_INVAL
    );

    assert_eq!(
        unsafe { cairn_fs_list_dir(ptr::null(), 5, out.as_mut_ptr(), out.len()) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_fs_list_dir(path.as_ptr(), 0, out.as_mut_ptr(), out.len()) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_fs_list_dir(bad_utf8.as_ptr(), bad_utf8.len(), out.as_mut_ptr(), out.len()) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_fs_list_dir(path.as_ptr(), path.len(), ptr::null_mut(), 16) },
        errno::ERR_INVAL
    );
}

#[test]
fn net_resolve_ipv4_literal_and_null_guards() {
    let mut ip = [0u8; 4];
    let host = b"10.0.2.15";
    let rc = unsafe {
        cairn_net_resolve(host.as_ptr().cast::<c_char>(), host.len(), ip.as_mut_ptr())
    };
    assert_eq!(rc, errno::OK);
    assert_eq!(ip, [10, 0, 2, 15]);

    assert_eq!(
        unsafe { cairn_net_resolve(ptr::null(), 4, ip.as_mut_ptr()) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_net_resolve(host.as_ptr().cast::<c_char>(), host.len(), ptr::null_mut()) },
        errno::ERR_INVAL
    );
    assert_eq!(unsafe { cairn_tcp_connect(ptr::null(), 80) }, errno::ERR_INVAL);
    assert_eq!(unsafe { cairn_tcp_read(1, ptr::null_mut(), 8) }, errno::ERR_INVAL);
    assert_eq!(unsafe { cairn_tcp_write(1, ptr::null(), 8) }, errno::ERR_INVAL);
    assert_eq!(
        unsafe { cairn_udp_send(ptr::null(), 53, 0, ptr::null(), 0) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_udp_recv(53, ptr::null_mut(), 16, ptr::null_mut(), ptr::null_mut()) },
        errno::ERR_INVAL
    );
}

#[test]
fn env_overlay_launch_props_and_wall_clock_sqe() {
    let _guard = crate::TEST_LOCK.lock().unwrap();

    const LEN: u32 = 16;
    const SLOT_SIZE: u32 = 512;
    const SLOT_COUNT: u32 = 16;

    let mut prod = Box::new(ProducerControl::new());
    let mut cons = Box::new(ConsumerControl::new());
    let mut sq = vec![Sqe::default(); LEN as usize].into_boxed_slice();
    let mut cq = vec![Cqe::default(); LEN as usize].into_boxed_slice();
    let bitmap = Box::new(ActiveBitmap::new());
    let mut slab = vec![0u8; (SLOT_SIZE * SLOT_COUNT) as usize].into_boxed_slice();

    let slot15_off = (LAUNCH_SLAB_SLOT_IDX * SLOT_SIZE) as usize;
    let props = [
        LaunchProp {
            key: "THEME",
            value: LaunchPropValue::Str("nord"),
        },
        LaunchProp {
            key: "TABSTOP",
            value: LaunchPropValue::Int(-4),
        },
        LaunchProp {
            key: "COLOR",
            value: LaunchPropValue::Bool(true),
        },
        LaunchProp {
            key: "BROKER",
            value: LaunchPropValue::Cap(CapId(7)),
        },
    ];
    encode_launch_block_with_props(
        &mut slab[slot15_off..slot15_off + SLOT_SIZE as usize],
        0,
        &["prog"],
        &[],
        &props,
    )
    .unwrap();

    let prod_nn = NonNull::new(prod.as_mut() as *mut ProducerControl).unwrap();
    let cons_nn = NonNull::new(cons.as_mut() as *mut ConsumerControl).unwrap();
    let sq_nn = NonNull::new(sq.as_mut_ptr()).unwrap();
    let cq_nn = NonNull::new(cq.as_mut_ptr()).unwrap();
    let mut consumer =
        unsafe { RingConsumer::new(prod_nn, cons_nn, sq_nn, LEN, cq_nn, LEN) };

    let boot = UserBootstrap {
        sys_prod_va: prod_nn.as_ptr() as usize,
        sys_cons_va: cons_nn.as_ptr() as usize,
        sys_sq_va: sq_nn.as_ptr() as usize,
        sys_cq_va: cq_nn.as_ptr() as usize,
        sys_sq_len: LEN,
        sys_cq_len: LEN,
        active_bitmap_va: (&*bitmap as *const ActiveBitmap) as usize,
        peer_prod_va: 0,
        peer_cons_va: 0,
        peer_sq_va: 0,
        peer_cq_va: 0,
        peer_ring_len: 0,
        slab_va: slab.as_mut_ptr() as usize,
        slab_slot: 1,
        slab_gen: 2,
        slab_slot_size: SLOT_SIZE,
        slab_slot_count: SLOT_COUNT,
        peer_doorbell_cap: 0,
        cap_endpoint_cap: 0,
        peer_watch_idx: 0,
        domain_id: 55,
        is_producer: 0,
    };

    assert_eq!(
        unsafe { cairn_app_init(&boot as *const UserBootstrap as usize, 0) },
        0
    );
    assert_eq!(cairn_domain_id(), 55);

    let mut buf = [0u8; 64];
    let get = |k: &str, b: &mut [u8]| unsafe {
        cairn_env_get(
            k.as_ptr().cast::<c_char>(),
            k.len(),
            b.as_mut_ptr().cast::<c_char>(),
            b.len(),
        )
    };

    // Read all 4 LaunchProp variants.
    assert_eq!(get("THEME", &mut buf), 4);
    assert_eq!(&buf[..4], b"nord");
    assert_eq!(buf[4], 0);

    assert_eq!(get("TABSTOP", &mut buf), 2);
    assert_eq!(&buf[..2], b"-4");

    assert_eq!(get("COLOR", &mut buf), 4);
    assert_eq!(&buf[..4], b"true");

    assert_eq!(get("BROKER", &mut buf), 2);
    assert_eq!(&buf[..2], b"@7");

    // Override launch prop via cairn_env_set.
    assert_eq!(
        unsafe {
            cairn_env_set(
                b"THEME".as_ptr().cast::<c_char>(),
                5,
                b"solarized".as_ptr().cast::<c_char>(),
                9,
            )
        },
        errno::OK
    );
    assert_eq!(get("THEME", &mut buf), 9);
    assert_eq!(&buf[..9], b"solarized");

    // Remove launch prop installs tombstone so fallback does not resurface it.
    assert_eq!(
        unsafe { cairn_env_remove(b"THEME".as_ptr().cast::<c_char>(), 5) },
        errno::OK
    );
    assert_eq!(get("THEME", &mut buf), errno::ERR_INVAL);
    assert_eq!(
        unsafe { cairn_env_remove(b"THEME".as_ptr().cast::<c_char>(), 5) },
        errno::ERR_INVAL
    );

    // Fresh in-process key set + query length + remove.
    assert_eq!(
        unsafe {
            cairn_env_set(
                b"CUSTOM".as_ptr().cast::<c_char>(),
                6,
                b"hello".as_ptr().cast::<c_char>(),
                5,
            )
        },
        errno::OK
    );
    assert_eq!(
        unsafe { cairn_env_get(b"CUSTOM".as_ptr().cast::<c_char>(), 6, ptr::null_mut(), 0) },
        5
    );
    assert_eq!(get("CUSTOM", &mut buf), 5);
    assert_eq!(&buf[..5], b"hello");
    assert_eq!(
        unsafe { cairn_env_remove(b"CUSTOM".as_ptr().cast::<c_char>(), 6) },
        errno::OK
    );
    assert_eq!(get("CUSTOM", &mut buf), errno::ERR_INVAL);

    // Wall-clock stages OP_SYS_INFO(4).
    assert_eq!(cairn_wall_clock_unix_secs(), 0);
    let wsqe = consumer.pop_sqe().expect("expected OP_SYS_INFO(4)");
    assert_eq!(wsqe.opcode, opcode::OP_SYS_INFO);
    assert_eq!(wsqe.args[0], 4);

    RUNTIME.with_lock(|slot| {
        *slot = None;
    });
    env_overlay_reset();
}

#[test]
fn store_find_csv_translation_and_record_formatting() {
    let mut dst = [0u8; 64];
    let n = translate_tags_csv_to_filter("space:pylab, kind:doc", &mut dst).unwrap();
    assert_eq!(&dst[..n], b"space=pylab kind=doc");

    let n2 = translate_tags_csv_to_filter("space=work,tag:a:b", &mut dst).unwrap();
    assert_eq!(&dst[..n2], b"space=work tag=a:b");

    let n3 = translate_tags_csv_to_filter("   ", &mut dst).unwrap();
    assert_eq!(n3, 0);

    let mut wire = [0u8; 256];
    let mut w = WireWriter::new(&mut wire);
    assert!(w.write_u16(1));
    assert!(encode_store_obj_summary(
        &mut w,
        42,
        "py-note",
        11,
        false,
        &[("kind", "doc"), ("space", "pylab")],
    ));
    let wire_len = w.finish();

    let mut out = [0u8; 128];
    let written = format_store_find_records(&wire[..wire_len], Some(&mut out)).unwrap();
    assert_eq!(&out[..written], b"42\tpy-note\t11\t0\tkind=doc,space=pylab\n");
}

#[test]
fn http_url_and_proc_args_helpers_and_null_guards() {
    assert_eq!(
        parse_http_url("http://example.com:8080/api/v1"),
        Some(("example.com", 8080, "/api/v1"))
    );
    assert_eq!(
        parse_http_url("http://10.0.2.2"),
        Some(("10.0.2.2", 80, "/"))
    );
    assert_eq!(parse_http_url("https://example.com/"), None);

    let mut args = [""; cairn_svc::LAUNCH_MAX_ARGS];
    let argc = split_nul_args(b"-c\0print(1)\0", &mut args).unwrap();
    assert_eq!(argc, 2);
    assert_eq!(&args[..argc], &["-c", "print(1)"]);

    assert_eq!(split_nul_args(b"", &mut args).unwrap(), 0);

    let mut out = [0u8; 16];
    assert_eq!(
        unsafe { cairn_random_fill(ptr::null_mut(), 8) },
        errno::ERR_INVAL
    );
    assert_eq!(unsafe { cairn_random_fill(out.as_mut_ptr(), 0) }, 0);
    assert_eq!(
        unsafe { cairn_net_http_get(ptr::null(), 0, out.as_mut_ptr(), out.len()) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe {
            cairn_proc_run(
                ptr::null(),
                ptr::null(),
                0,
                out.as_mut_ptr(),
                out.len(),
                ptr::null_mut(),
            )
        },
        errno::ERR_INVAL
    );
}

#[test]
fn wx_memory_guards_va_allocator_and_sqe_encoding() {
    let mut cap_out = 0u32;

    // Validation guards for all 3 W^X FFI entry points.
    assert!(unsafe { cairn_mem_alloc_wx(0, &mut cap_out) }.is_null());
    assert!(unsafe { cairn_mem_alloc_wx(WX_MAX_PAGES + 1, &mut cap_out) }.is_null());
    assert!(unsafe { cairn_mem_alloc_wx(1, ptr::null_mut()) }.is_null());

    let aligned = WX_JIT_VA_BASE as usize as *mut core::ffi::c_void;
    let unaligned = (WX_JIT_VA_BASE + 128) as usize as *mut core::ffi::c_void;
    assert_eq!(
        unsafe { cairn_mem_protect_rx(CapId::INVALID.raw(), aligned, 1) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_mem_protect_rx(12, ptr::null_mut(), 1) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_mem_protect_rx(12, unaligned, 1) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_mem_protect_rx(12, aligned, 0) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_mem_protect_rx(12, aligned, WX_MAX_PAGES + 1) },
        errno::ERR_INVAL
    );

    assert_eq!(
        unsafe { cairn_mem_free_wx(CapId::INVALID.raw(), aligned, 1) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_mem_free_wx(12, ptr::null_mut(), 1) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_mem_free_wx(12, unaligned, 1) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_mem_free_wx(12, aligned, 0) },
        errno::ERR_INVAL
    );

    // W^X VA window is disjoint from PIE, heap, stack, and kernel VmaAllocator [4 GiB..32 GiB).
    assert!(WX_JIT_VA_BASE >= 0x0000_0008_0000_0000);
    assert!(WX_JIT_VA_LIMIT <= 0x0000_003F_FFFF_F000);
    assert_eq!(WX_JIT_VA_BASE & 0xFFF, 0);

    // WxState VA reservation leaves a 1-page unmapped guard between allocations and resets cleanly.
    let mut wx = WxState::new();
    let (s0, va0) = wx.reserve_va(3).unwrap();
    assert_eq!(va0, WX_JIT_VA_BASE);
    wx.insert(s0, va0, 3, 20);

    let (s1, va1) = wx.reserve_va(2).unwrap();
    assert_eq!(va1, WX_JIT_VA_BASE + (4 * PAGE_SIZE) as u64);
    wx.insert(s1, va1, 2, 21);

    assert!(wx.remove_by_cap(20).is_some());
    assert!(wx.remove_by_cap(21).is_some());
    let (_, va_reset) = wx.reserve_va(1).unwrap();
    assert_eq!(va_reset, WX_JIT_VA_BASE);

    // Verify exact SQE encodings for strict RW -> OP_MEM_UNMAP -> RX -> OP_CAP_REVOKE flow.
    let alloc = sqe_mem_alloc(4, 101);
    assert_eq!(alloc.opcode, opcode::OP_MEM_ALLOC);
    assert_eq!(alloc.cap_or_grant, CapId::SELF_QUOTA.raw());
    assert_eq!(alloc.args[0], 4);

    let map_rw = sqe_mem_map(33, va0, cap_rights::READ | cap_rights::WRITE, 102);
    assert_eq!(map_rw.opcode, opcode::OP_MEM_MAP);
    assert_eq!(map_rw.cap_or_grant, 33);
    assert_eq!(map_rw.args[0], CapId::SELF_DOMAIN.raw() as u64);
    assert_eq!(map_rw.args[1], va0);
    assert_eq!(map_rw.args[2], (cap_rights::READ | cap_rights::WRITE) as u64);
    assert_eq!(map_rw.args[2] & (cap_rights::EXEC as u64), 0);

    let unmap = sqe_mem_unmap(va0, (4 * PAGE_SIZE) as u64, 103);
    assert_eq!(unmap.opcode, opcode::OP_MEM_UNMAP);
    assert_eq!(unmap.cap_or_grant, CapId::SELF_DOMAIN.raw());
    assert_eq!(unmap.args[0], va0);
    assert_eq!(unmap.args[1], (4 * PAGE_SIZE) as u64);

    let map_rx = sqe_mem_map(33, va0, cap_rights::READ | cap_rights::EXEC, 104);
    assert_eq!(map_rx.opcode, opcode::OP_MEM_MAP);
    assert_eq!(map_rx.cap_or_grant, 33);
    assert_eq!(map_rx.args[1], va0);
    assert_eq!(map_rx.args[2], (cap_rights::READ | cap_rights::EXEC) as u64);
    assert_eq!(map_rx.args[2] & (cap_rights::WRITE as u64), 0);

    let rev = sqe_cap_revoke(33, 105);
    assert_eq!(rev.opcode, opcode::OP_CAP_REVOKE);
    assert_eq!(rev.cap_or_grant, 33);
}

#[test]
fn ipc_multi_slot_send_poll_reply_and_out_of_order_child_replies() {
    use core::mem::size_of;
    use super::ipc::DEFAULT_IPC_SLAB_SLOTS;

    assert_eq!(size_of::<CairnIpcChannel>(), 176);

    #[repr(C, align(4096))]
    struct TestIpcRegion([u8; (2 + DEFAULT_IPC_SLAB_SLOTS) * PAGE_SIZE]);

    let mut region = Box::new(TestIpcRegion([0u8; (2 + DEFAULT_IPC_SLAB_SLOTS) * PAGE_SIZE]));
    let base = region.0.as_mut_ptr();
    unsafe {
        base.cast::<ProducerControl>().write(ProducerControl::new());
        base.add(PAGE_SIZE)
            .cast::<ConsumerControl>()
            .write(ConsumerControl::new());
    }
    let va = base as usize as u64;

    let mut parent = CairnIpcChannel {
        ring_va: va,
        child_handle: 1,
        peer_domain_id: 2,
        db_cap: CapId::INVALID.raw(),
        ring_len: 32,
        slot_size: PAGE_SIZE as u32,
        slab_slot: 4,
        slab_gen: 9,
        is_producer: 1,
        active: 1,
        last_slot_idx: 0,
        in_flight_mask: 0,
        next_slot: 0,
        next_tag: 1,
        slot_tags: [0; DEFAULT_IPC_SLAB_SLOTS],
    };
    let mut child = CairnIpcChannel {
        is_producer: 0,
        child_handle: 0,
        peer_domain_id: 1,
        ..parent
    };

    // Null & empty poll guards.
    let mut out_tag = 99u64;
    let mut resp = [0u8; 64];
    assert_eq!(
        unsafe { cairn_ipc_send(ptr::null_mut(), 1, ptr::null(), 0) },
        errno::ERR_INVAL
    );
    assert_eq!(
        unsafe { cairn_ipc_poll_reply(&mut parent, &mut out_tag, resp.as_mut_ptr(), resp.len(), 0) },
        errno::ERR_AGAIN
    );
    assert_eq!(out_tag, 0);

    // Pipeline all 16 slab slots simultaneously.
    let mut tags = [0u64; DEFAULT_IPC_SLAB_SLOTS];
    for (i, slot_tag) in tags.iter_mut().enumerate() {
        let req = [i as u8; 12];
        let rc = unsafe { cairn_ipc_send(&mut parent, 10 + i as u16, req.as_ptr(), req.len()) };
        assert_eq!(rc, (i as i64) + 1);
        *slot_tag = rc as u64;
    }
    assert_eq!(parent.in_flight_mask, 0xFFFF);

    // 17th send must fail with ERR_AGAIN while all 16 slots are in flight.
    assert_eq!(
        unsafe { cairn_ipc_send(&mut parent, 99, b"full".as_ptr(), 4) },
        errno::ERR_AGAIN
    );

    // Child receives all 16 messages before replying.
    let mut rx_tags = [0u64; DEFAULT_IPC_SLAB_SLOTS];
    for i in 0..DEFAULT_IPC_SLAB_SLOTS {
        let mut op = 0u16;
        let mut tag = 0u64;
        let mut rx = [0u8; 32];
        let n = unsafe { cairn_ipc_recv(&mut child, &mut op, &mut tag, rx.as_mut_ptr(), rx.len(), 0) };
        assert_eq!(n, 12);
        assert_eq!(op, 10 + i as u16);
        assert_eq!(tag, tags[i]);
        assert_eq!(&rx[..12], &[i as u8; 12]);
        rx_tags[i] = tag;
    }
    assert_eq!(
        unsafe { cairn_ipc_recv(&mut child, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), 0, 0) },
        errno::ERR_AGAIN
    );

    // Child replies in reverse order (with slot 5 returning negative error status).
    for (i, &tag) in rx_tags.iter().enumerate().rev() {
        if i == 5 {
            assert_eq!(
                unsafe { cairn_ipc_reply(&mut child, tag, errno::ERR_NOSYS, ptr::null(), 0) },
                errno::OK
            );
        } else {
            let reply = [(0x50 + i) as u8; 6];
            assert_eq!(
                unsafe { cairn_ipc_reply(&mut child, tag, 0, reply.as_ptr(), reply.len()) },
                errno::OK
            );
        }
    }

    // Parent polls all 16 replies and confirms every slot is released and payload matches.
    for i in (0..DEFAULT_IPC_SLAB_SLOTS).rev() {
        let mut tag = 0u64;
        let rc = unsafe { cairn_ipc_poll_reply(&mut parent, &mut tag, resp.as_mut_ptr(), resp.len(), 0) };
        assert_eq!(tag, tags[i]);
        if i == 5 {
            assert_eq!(rc, errno::ERR_NOSYS);
        } else {
            assert_eq!(rc, 6);
            assert_eq!(&resp[..6], &[(0x50 + i) as u8; 6]);
        }
    }
    assert_eq!(parent.in_flight_mask, 0);

    // Slot rotation continues cleanly after draining.
    let next_rc = unsafe { cairn_ipc_send(&mut parent, 42, b"hi".as_ptr(), 2) };
    assert_eq!(next_rc, (DEFAULT_IPC_SLAB_SLOTS as i64) + 1);
    assert_eq!(parent.in_flight_mask, 1u16 << 0);
}
