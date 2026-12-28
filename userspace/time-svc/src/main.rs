#![no_std]
#![no_main]

//! Cairn OS isolated Time Synchronization Service (`time-svc`, protocol `cairn.time.v1`).
//!
//! Runs in its own isolated `VSpace`, mapping Ring-0's read-only `ClockVdsoPage` via
//! `sqe_clock_vdso_map` for zero-syscall monotonic nanosecond reads and serving
//! `cairn.time.v1` RFC 5905 SNTP/NTP clock discipline, monotonic slew interpolation,
//! and timezone management over SPSC rings with `SVC_OP_DESCRIBE` and Dekker
//! `OP_WAIT_ANY` idle parking.

extern crate alloc;

use core::panic::PanicInfo;

use cairn_rt::{ClockVdso, UserBootstrap, bump_ud};
use cairn_std::DemandZeroHeap;
use cairn_svc::time::{TIME_SVC_SHUTDOWN_MARKER, TimeEngine, time_op};
use cairn_svc::{
    DEFAULT_MAX_BATCH, RpcServer, ServerAction, attach_bootstrap_or_endpoint, park_with_wait_any,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 256 * 1024 * 1024;

/// Virtual address used when attaching dynamically to `CapId::BOOTSTRAP_ENDPOINT`.
const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0400_0000;

/// Idle `OP_WAIT_ANY` wakeup horizon (`50 ms`) after Dekker `arm_notify_and_check_empty`.
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 50_000_000;

const SYS_UD_DOORBELL_BASE: u64 = 0x5449_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_1400;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut next_ud: u64 = 1;

    // 1. Initialize lazy demand-zero heap.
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

    // 2. Attach bootstrap SPSC ring (pre-mapped or via OP_RING_CREATE on BOOTSTRAP_ENDPOINT).
    let Some(mut server) = attach_bootstrap_or_endpoint(
        &boot,
        &mut sys,
        &mut next_ud,
        BOOTSTRAP_RING_VA,
        SYS_UD_DOORBELL_BASE,
    ) else {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2);
    };

    // 3. Map Ring-0's read-only ClockVdsoPage for zero-syscall monotonic nanosecond reads.
    let mut clock = ClockVdso::map(&mut sys, &mut next_ud);
    let mut engine = TimeEngine::new();

    // Seed initial wall-clock offset from kernel RTC snapshot if available in ClockVdsoPage.
    if let Some((wall_secs, wall_mono)) = clock.wall_anchor() {
        let seed_mono = if wall_mono > 0 {
            wall_mono
        } else {
            clock.mono_ns()
        };
        engine.seed_wall_clock(wall_secs.saturating_mul(1_000_000_000), seed_mono);
    }

    // Bootstrap channel is paired with the system supervisor (`init`, Admin privilege).
    let is_admin = true;

    // 4. Serve `cairn.time.v1` SPSC requests with Dekker + `OP_WAIT_ANY` idle parking.
    loop {
        server.drain_wakeups(&mut sys, active_bitmap, |_| {});

        let (batch, batch_len) = server.poll_batch::<DEFAULT_MAX_BATCH>(
            |op| op == time_op::SHUTDOWN,
            TimeEngine::prepare_sqe,
        );

        if batch_len > 0 {
            let mut should_shutdown = false;
            for &(sqe, err) in &batch[..batch_len] {
                let mono_ns = clock.mono_ns();
                let action = engine.handle_sqe(&mut server, &sqe, err, mono_ns, is_admin);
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

        // Race-free Dekker idle park using Ring-0 `OP_WAIT_ANY`.
        park_with_wait_any(
            &mut server,
            &mut sys,
            active_bitmap,
            &mut next_ud,
            IDLE_WAIT_ANY_TIMEOUT_NS,
        );
    }

    RpcServer::shutdown_and_park(&mut sys, TIME_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
