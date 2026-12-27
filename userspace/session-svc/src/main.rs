#![no_std]
#![no_main]

//! Cairn OS Multi-Principal Capability Session Service daemon (`session-svc`,
//! protocol `cairn.session.v1`).
//!
//! Runs as an isolated PIE domain serving capability-based principal registration,
//! monotonically attenuated bearer-token sessions, idle auto-lock enforcement via
//! `ClockVdsoPage`, Ed25519/SAK unlock, universal `SVC_OP_DESCRIBE`, and Dekker
//! `OP_WAIT_ANY` idle parking.

extern crate alloc;

use core::panic::PanicInfo;

use cairn_abi::{CLOCK_VDSO_MAGIC, CapId, ClockVdsoPage, Sqe, errno, opcode, sqe_flags};
use cairn_rt::{SystemRing, UserBootstrap};
use cairn_std::DemandZeroHeap;
use cairn_svc::session::{
    SESSION_SVC_SHUTDOWN_MARKER, SessionEngine, init_crypto_hwcap, session_op,
};
use cairn_svc::{
    DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE, ServerAction,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 4 * 1024 * 1024;

/// Idle `OP_WAIT_ANY` wakeup horizon (`50 ms`) after Dekker `arm_notify_and_check_empty`.
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 50_000_000;

const SYS_UD_DOORBELL_BASE: u64 = 0x5345_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0E00;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

/// Maps Ring-0's read-only `ClockVdsoPage` for zero-syscall monotonic timestamps and
/// hardware-accelerated crypto dispatch.
fn map_clock_vdso(sys: &mut SystemRing, next_ud: &mut u64) -> Option<&'static ClockVdsoPage> {
    let cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_CLOCK_VDSO_MAP,
            user_data: bump_ud(next_ud),
            args: [0, 0, 0, 0],
            ..Sqe::default()
        })
        .ok()?;
    if cqe.result < 0 || cqe.aux64 == 0 {
        return None;
    }
    // SAFETY: Ring-0 mapped a read-only, page-aligned `ClockVdsoPage` at `cqe.aux64`.
    let page = unsafe { &*(cqe.aux64 as *const ClockVdsoPage) };
    if page.magic != CLOCK_VDSO_MAGIC {
        return None;
    }
    init_crypto_hwcap(page.hwcap);
    Some(page)
}

/// Fills `dst` with cryptographically strong random bytes from Ring-0's `OP_RANDOM` CSPRNG.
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

struct SessionState {
    engine: SessionEngine,
    clock_vdso: Option<&'static ClockVdsoPage>,
    fallback_mono_ns: u64,
    next_ud: u64,
}

impl SessionState {
    fn now_mono_ns(&mut self) -> u64 {
        if let Some(vdso) = self.clock_vdso
            && let Some(ns) = vdso.read_mono_ns()
            && ns > 0
        {
            if ns > self.fallback_mono_ns {
                self.fallback_mono_ns = ns;
            }
            return ns;
        }
        self.fallback_mono_ns = self.fallback_mono_ns.saturating_add(1);
        self.fallback_mono_ns
    }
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

    // 1. Initialize lazy demand-zero heap before allocating engine tables.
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

    // 2. Map read-only ClockVdsoPage for zero-syscall monotonic idle timers & crypto hwcap.
    let clock_vdso = map_clock_vdso(&mut sys, &mut next_ud);

    let mut state = SessionState {
        engine: SessionEngine::new(),
        clock_vdso,
        fallback_mono_ns: 0,
        next_ud,
    };

    // Bootstrap channel is paired with the system supervisor (`init`, Admin privilege).
    let is_admin = true;

    // 3. Serve `cairn.session.v1` SPSC requests with Dekker + `OP_WAIT_ANY` idle parking.
    loop {
        server.drain_wakeups(&mut sys, active_bitmap, |_| {});

        let (batch, batch_len) = server.poll_batch::<DEFAULT_MAX_BATCH>(
            |op| op == session_op::SHUTDOWN,
            |sqe, slab, inflight| {
                if SessionEngine::op_uses_slab(sqe.opcode) {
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
                    let uses_slab = SessionEngine::op_uses_slab(sqe.opcode);
                    let now_ns = state.now_mono_ns();
                    let next_ud = &mut state.next_ud;
                    let (cqe, is_shutdown) = state.engine.handle_sqe(
                        server.slab_mut(),
                        &sqe,
                        err,
                        is_admin,
                        now_ns,
                        &mut |buf| fill_random_csprng(&mut sys, next_ud, buf),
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

        // Periodically enforce idle auto-locks before parking in OP_WAIT_ANY.
        let now_ns = state.now_mono_ns();
        let _ = state.engine.sweep_idle_locks(now_ns);

        if server.peer_mut().arm_notify_and_check_empty()
            && !active_bitmap.any_pending(server.watch_words())
        {
            let wait_ud = bump_ud(&mut state.next_ud);
            let _ = sys.wait_any(
                [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                IDLE_WAIT_ANY_TIMEOUT_NS,
                wait_ud,
            );
        }
    }

    RpcServer::shutdown_and_park(&mut sys, SESSION_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
