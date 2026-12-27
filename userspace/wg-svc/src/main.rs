#![no_std]
#![no_main]

//! Cairn OS isolated WireGuard Tunnel Service (`wg-svc`, protocol `cairn.wg.v1`).
//!
//! Runs as an isolated PIE `#![no_std]` domain holding static X25519 private keys,
//! Pre-Shared Keys, and ChaCha20-Poly1305 transport session keys strictly in private RAM:
//! - `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshakes & dual-stack IPv4/IPv6 cryptokey routing
//! - Hardware-backed CSPRNG entropy exclusively via Ring-0 `OP_RANDOM` (`RANDOM_INLINE`)
//! - Zero-syscall monotonic timestamps & crypto `hwcap` via Ring-0's read-only [`ClockVdsoPage`]
//! - Race-free Dekker + `OP_WAIT_ANY` idle parking and universal `SVC_OP_DESCRIBE`
//! - Volatile zeroization of all key material on key rotation, peer removal, expiry, and `SHUTDOWN`.

extern crate alloc;

use core::panic::PanicInfo;
use core::ptr::NonNull;

use cairn_abi::{
    CLOCK_VDSO_MAGIC, CapId, ClockVdsoPage, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl,
    RingConsumer, Sqe, opcode, sqe_flags,
};
use cairn_rt::{SlabView, SystemRing, UserBootstrap, sqe_clock_vdso_map};
use cairn_std::DemandZeroHeap;
use cairn_svc::wg::{WG_SVC_SHUTDOWN_MARKER, WgServiceEngine, wg_op};
use cairn_svc::{DEFAULT_MAX_BATCH, RpcServer, ServerAction};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 4 * 1024 * 1024;

/// Virtual address used when attaching to `CapId::BOOTSTRAP_ENDPOINT` via `OP_RING_CREATE`.
const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0400_0000;
const DEFAULT_SLAB_SLOTS: u32 = 16;

/// Idle `OP_WAIT_ANY` wakeup horizon (`100 ms`) for periodic session expiry zeroization.
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 100_000_000;

const SYS_UD_DOORBELL_BASE: u64 = 0x5747_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0E10;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

/// Maps Ring-0's read-only [`ClockVdsoPage`] for zero-syscall monotonic timestamps
/// and initializes `cairn-crypto` hardware acceleration capability flags.
fn map_clock_vdso(sys: &mut SystemRing, next_ud: &mut u64) -> Option<*const ClockVdsoPage> {
    let cqe = sys
        .submit_sync(sqe_clock_vdso_map(0, bump_ud(next_ud)))
        .ok()?;
    if cqe.result < 0 || cqe.aux64 == 0 {
        return None;
    }
    let ptr = cqe.aux64 as *const ClockVdsoPage;
    // SAFETY: Ring-0 mapped a read-only, page-aligned `ClockVdsoPage` at `cqe.aux64`.
    let page = unsafe { &*ptr };
    if page.magic == CLOCK_VDSO_MAGIC {
        cairn_crypto::set_hwcap(page.hwcap);
        Some(ptr)
    } else {
        None
    }
}

/// Reads monotonic nanoseconds from `ClockVdsoPage`, falling back to a monotonic counter.
#[inline]
fn read_mono_ns(vdso: Option<*const ClockVdsoPage>, fallback_ns: &mut u64) -> u64 {
    if let Some(ptr) = vdso {
        // SAFETY: `ptr` was validated with `CLOCK_VDSO_MAGIC` and stays mapped for domain lifetime.
        if let Some(ns) = unsafe { (&*ptr).read_mono_ns() } {
            if ns > *fallback_ns {
                *fallback_ns = ns;
            }
            return *fallback_ns;
        }
    }
    *fallback_ns = fallback_ns.saturating_add(1_000);
    *fallback_ns
}

/// Fills `dst` with cryptographically strong random bytes from Ring-0's `OP_RANDOM` CSPRNG.
///
/// Fails closed with the kernel error code if `OP_RANDOM` is unavailable or returns an error.
fn fill_random_csprng(sys: &mut SystemRing, next_ud: &mut u64, dst: &mut [u8]) -> Result<(), i64> {
    let mut offset = 0usize;
    while offset < dst.len() {
        let cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_RANDOM,
            flags: sqe_flags::RANDOM_INLINE,
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        })?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let chunk = cqe.aux64.to_le_bytes();
        let take = (dst.len() - offset).min(8);
        dst[offset..offset + take].copy_from_slice(&chunk[..take]);
        offset += take;
    }
    Ok(())
}

/// Attaches the bootstrap SPSC consumer ring via pre-mapped `UserBootstrap` descriptors
/// or dynamically via `OP_RING_CREATE` on `CapId::BOOTSTRAP_ENDPOINT`.
fn attach_bootstrap_server(
    boot: &UserBootstrap,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Option<RpcServer> {
    if boot.peer_prod_va != 0
        && boot.peer_cons_va != 0
        && boot.peer_sq_va != 0
        && boot.peer_cq_va != 0
        && boot.peer_ring_len != 0
        && boot.slab_va != 0
        && boot.slab_slot_size != 0
    {
        return Some(
            unsafe { RpcServer::from_bootstrap(boot, 0) }.with_doorbell_tag(SYS_UD_DOORBELL_BASE),
        );
    }

    let ep_cap = if boot.cap_endpoint_cap != 0 && boot.cap_endpoint_cap != CapId::INVALID.raw() {
        CapId(boot.cap_endpoint_cap)
    } else {
        CapId::BOOTSTRAP_ENDPOINT
    };

    let ring_cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: 0,
            cap_or_grant: ep_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [BOOTSTRAP_RING_VA, 0, 0, 0], // consumer role
            ..Sqe::default()
        })
        .ok()?;
    if ring_cqe.result < 0 {
        return None;
    }

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        return None;
    }

    let cons = unsafe {
        RingConsumer::new(
            NonNull::new_unchecked(BOOTSTRAP_RING_VA as *mut ProducerControl),
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (BOOTSTRAP_RING_VA + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            DEFAULT_SLAB_SLOTS,
        )
    };
    Some(RpcServer::new(cons, slab, db_cap, 1).with_doorbell_tag(SYS_UD_DOORBELL_BASE))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut next_ud: u64 = 1;

    // 1. Initialize lazy demand-zero heap for WireGuard peer & session state.
    if HEAP
        .init_via_system_ring(
            &mut sys,
            HEAP_BASE_VA,
            HEAP_SIZE_BYTES,
            bump_ud(&mut next_ud),
        )
        .is_err()
    {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    // 2. Attach bootstrap SPSC service ring (pre-mapped or via CapId::BOOTSTRAP_ENDPOINT).
    let Some(mut server) = attach_bootstrap_server(&boot, &mut sys, &mut next_ud) else {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2);
    };

    // 3. Map Ring-0 read-only ClockVdsoPage for zero-syscall timestamps & crypto hwcap.
    let vdso = map_clock_vdso(&mut sys, &mut next_ud);
    let mut fallback_mono_ns: u64 = 1_000_000;

    let mut engine = WgServiceEngine::new();

    // 4. Serve `cairn.wg.v1` SPSC requests with Dekker + `OP_WAIT_ANY` idle parking.
    let is_admin = true;
    loop {
        server.drain_wakeups(&mut sys, active_bitmap, |_| {});

        let (batch, batch_len) = server.poll_batch::<DEFAULT_MAX_BATCH>(
            |op| op == wg_op::SHUTDOWN,
            WgServiceEngine::prepare_sqe,
        );

        if batch_len > 0 {
            let mut should_shutdown = false;
            for &(sqe, err) in &batch[..batch_len] {
                let now_ns = read_mono_ns(vdso, &mut fallback_mono_ns);
                let action = engine.handle_sqe(
                    &mut server,
                    &sqe,
                    err,
                    is_admin,
                    now_ns,
                    &mut |buf| fill_random_csprng(&mut sys, &mut next_ud, buf),
                );
                let reply = match action {
                    ServerAction::Reply(cqe) => cqe,
                    ServerAction::Shutdown(cqe) => {
                        should_shutdown = true;
                        cqe
                    }
                };
                server.push_cqe_retry(reply);
            }

            server.commit_and_notify(&mut sys);
            if should_shutdown {
                break;
            }
            continue;
        }

        // Scrub any expired transport sessions / cookies on idle boundary before Dekker park.
        let now_ns = read_mono_ns(vdso, &mut fallback_mono_ns);
        engine.purge_expired(now_ns);

        if server.peer_mut().arm_notify_and_check_empty()
            && !active_bitmap.any_pending(server.watch_words())
        {
            let wait_ud = bump_ud(&mut next_ud);
            let _ = sys.wait_any(
                [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                IDLE_WAIT_ANY_TIMEOUT_NS,
                wait_ud,
            );
        }
    }

    // Belt-and-suspenders volatile zeroization of all key material before parking.
    engine.zeroize_all();
    RpcServer::shutdown_and_park(&mut sys, WG_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
