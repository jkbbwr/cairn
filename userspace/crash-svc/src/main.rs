#![no_std]
#![no_main]

//! Cairn OS Post-Mortem Crash Capture Service daemon (`crash-svc`,
//! protocol `cairn.crash.v1`).
//!
//! Runs as an isolated PIE domain ingesting structured fault reports from the supervisor,
//! retaining a bounded 32-entry ring with backtraces and `FlightRecorder` tails,
//! formatting normalized PIE-relative PCs (`pc - load_bias`) for `just sym`, and serving
//! `SVC_OP_DESCRIBE` with Dekker `OP_WAIT_ANY` idle parking.

extern crate alloc;

use core::panic::PanicInfo;

use cairn_abi::errno;
use cairn_rt::{ClockVdso, UserBootstrap, bump_ud};
use cairn_std::DemandZeroHeap;
use cairn_svc::crash::{CRASH_SVC_SHUTDOWN_MARKER, CrashEngine, crash_op};
use cairn_svc::{
    DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE, ServerAction,
    park_with_wait_any,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 256 * 1024 * 1024;

/// Idle `OP_WAIT_ANY` wakeup horizon (`50 ms`) after Dekker `arm_notify_and_check_empty`.
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 50_000_000;

const SYS_UD_DOORBELL_BASE: u64 = 0x4352_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0F20;

struct CrashState {
    engine: CrashEngine,
    clock: ClockVdso,
    next_ud: u64,
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, 0) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    let mut next_ud: u64 = 1;

    // 1. Initialize lazy demand-zero heap before allocating the crash ring.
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

    // 2. Map read-only ClockVdsoPage for zero-syscall monotonic crash timestamps.
    let clock = ClockVdso::map(&mut sys, &mut next_ud);

    let mut state = CrashState {
        engine: CrashEngine::new(),
        clock,
        next_ud,
    };

    // Bootstrap channel is paired with the system supervisor (`init`, System + Admin privilege).
    let is_system = true;
    let is_admin = true;

    // 3. Serve `cairn.crash.v1` SPSC requests with Dekker + `OP_WAIT_ANY` idle parking.
    loop {
        server.drain_wakeups(&mut sys, active_bitmap, |_| {});

        let (batch, batch_len) = server.poll_batch::<DEFAULT_MAX_BATCH>(
            |op| op == crash_op::SHUTDOWN,
            |sqe, slab, inflight| {
                if CrashEngine::op_uses_slab(sqe.opcode) {
                    RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                } else {
                    errno::OK
                }
            },
        );

        if batch_len > 0 {
            let mut should_shutdown = false;
            for &(sqe, err) in &batch[..batch_len] {
                let action = if sqe.opcode == SVC_OP_DESCRIBE {
                    let engine = &state.engine;
                    ServerAction::Reply(server.handle_describe(
                        &sqe,
                        err,
                        DEFAULT_DESCRIBE_MAX_LEN,
                        |dst| engine.write_describe(dst),
                    ))
                } else {
                    let uses_slab = CrashEngine::op_uses_slab(sqe.opcode);
                    let now_ns = state.clock.mono_ns();
                    let (cqe, is_shutdown) = state.engine.handle_sqe(
                        server.slab_mut(),
                        &sqe,
                        err,
                        is_system,
                        is_admin,
                        now_ns,
                    );
                    if uses_slab && err == errno::OK {
                        let _ = server.release_slot(sqe.slot_idx);
                    }
                    if is_shutdown {
                        ServerAction::Shutdown(cqe)
                    } else {
                        ServerAction::Reply(cqe)
                    }
                };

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

        park_with_wait_any(
            &mut server,
            &mut sys,
            active_bitmap,
            &mut state.next_ud,
            IDLE_WAIT_ANY_TIMEOUT_NS,
        );
    }

    RpcServer::shutdown_and_park(&mut sys, CRASH_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
