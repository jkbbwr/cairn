use core::ffi::c_char;
use core::ptr::{self, NonNull};
use std::boxed::Box;
use std::vec;

use cairn_abi::{
    ActiveBitmap, CapId, ConsumerControl, Cqe, ProducerControl, RingConsumer, Sqe, errno, opcode,
};
use cairn_rt::UserBootstrap;
use cairn_svc::proc::encode_fs_dir_entry;
use cairn_svc::{
    LAUNCH_SLAB_SLOT_IDX, LaunchProp, LaunchPropValue, WireWriter, encode_launch_block_with_props,
    encode_store_obj_summary,
};

use crate::{RUNTIME, cairn_app_init, cairn_domain_id};

use super::fs::format_fs_list_dir_records;
use super::store::format_store_query_records;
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
