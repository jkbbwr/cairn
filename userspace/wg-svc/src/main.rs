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

use cairn_rt::{ClockVdso, UserBootstrap, bump_ud, fill_random_csprng};
use cairn_std::DemandZeroHeap;
use cairn_svc::wg::{WG_SVC_SHUTDOWN_MARKER, WgServiceEngine, wg_op};
use cairn_svc::{
    DEFAULT_MAX_BATCH, RpcServer, ServerAction, attach_bootstrap_or_endpoint, park_with_wait_any,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 256 * 1024 * 1024;

/// Virtual address used when attaching to `CapId::BOOTSTRAP_ENDPOINT` via `OP_RING_CREATE`.
const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0400_0000;

/// Idle `OP_WAIT_ANY` wakeup horizon (`100 ms`) for periodic session expiry zeroization.
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 100_000_000;

const SYS_UD_DOORBELL_BASE: u64 = 0x5747_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0E10;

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
    let Some(mut server) = attach_bootstrap_or_endpoint(
        &boot,
        &mut sys,
        &mut next_ud,
        BOOTSTRAP_RING_VA,
        SYS_UD_DOORBELL_BASE,
    ) else {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2);
    };

    // 3. Map Ring-0 read-only ClockVdsoPage for zero-syscall timestamps & crypto hwcap.
    let mut clock = ClockVdso::map(&mut sys, &mut next_ud).with_fallback(1_000_000, 1_000);
    if let Some(hwcap) = clock.hwcap() {
        cairn_crypto::set_hwcap(hwcap);
    }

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
                let now_ns = clock.mono_ns();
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
        let now_ns = clock.mono_ns();
        engine.purge_expired(now_ns);

        park_with_wait_any(
            &mut server,
            &mut sys,
            active_bitmap,
            &mut next_ud,
            IDLE_WAIT_ANY_TIMEOUT_NS,
        );
    }

    // Belt-and-suspenders volatile zeroization of all key material before parking.
    engine.zeroize_all();
    RpcServer::shutdown_and_park(&mut sys, WG_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
