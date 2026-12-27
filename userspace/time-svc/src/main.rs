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
use core::ptr::NonNull;
use core::sync::atomic::Ordering;

use cairn_abi::{
    CLOCK_VDSO_MAGIC, CapId, ClockVdsoPage, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl,
    RingConsumer, Sqe, opcode,
};
use cairn_rt::{SlabView, SystemRing, UserBootstrap, sqe_clock_vdso_map};
use cairn_std::DemandZeroHeap;
use cairn_svc::time::{TIME_SVC_SHUTDOWN_MARKER, TimeEngine, time_op};
use cairn_svc::{DEFAULT_MAX_BATCH, RpcServer, ServerAction};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 4 * 1024 * 1024;

/// Virtual address used when attaching dynamically to `CapId::BOOTSTRAP_ENDPOINT`.
const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0400_0000;
const DEFAULT_SLAB_SLOTS: u32 = 16;

/// Idle `OP_WAIT_ANY` wakeup horizon (`50 ms`) after Dekker `arm_notify_and_check_empty`.
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 50_000_000;

const SYS_UD_DOORBELL_BASE: u64 = 0x5449_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_1400;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

/// Reads monotonic nanoseconds from the kernel-mapped `ClockVdsoPage`, falling back
/// cleanly to a strictly increasing local counter if direct vDSO timing is unavailable.
fn read_mono_ns(vdso: Option<&'static ClockVdsoPage>, fallback: &mut u64) -> u64 {
    if let Some(page) = vdso
        && let Some(ns) = page.read_mono_ns()
        && ns > 0
    {
        if ns > *fallback {
            *fallback = ns;
        }
        return ns;
    }
    *fallback = fallback.saturating_add(1);
    *fallback
}

/// Attaches the consumer SPSC ring either from pre-mapped `UserBootstrap` descriptors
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
        && boot.peer_ring_len > 0
        && boot.slab_va != 0
        && boot.slab_slot_size > 0
        && boot.slab_slot_count >= 2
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
    let Some(mut server) = attach_bootstrap_server(&boot, &mut sys, &mut next_ud) else {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2);
    };

    // 3. Map Ring-0's read-only ClockVdsoPage for zero-syscall monotonic nanosecond reads.
    let clock_vdso: Option<&'static ClockVdsoPage> =
        match sys.submit_sync(sqe_clock_vdso_map(0, bump_ud(&mut next_ud))) {
            Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => {
                // SAFETY: Kernel mapped a valid page-aligned read-only ClockVdsoPage.
                let page = unsafe { &*(cqe.aux64 as *const ClockVdsoPage) };
                if page.magic == CLOCK_VDSO_MAGIC {
                    Some(page)
                } else {
                    None
                }
            }
            _ => None,
        };

    let mut fallback_mono_ns = 0u64;
    let mut engine = TimeEngine::new();

    // Seed initial wall-clock offset from kernel RTC snapshot if available in ClockVdsoPage.
    if let Some(page) = clock_vdso {
        let wall_secs = page.wall_unix_secs.load(Ordering::Acquire);
        let wall_mono = page.wall_mono_ns.load(Ordering::Acquire);
        if wall_secs > 0 {
            let seed_mono = if wall_mono > 0 {
                wall_mono
            } else {
                read_mono_ns(clock_vdso, &mut fallback_mono_ns)
            };
            engine.seed_wall_clock(wall_secs.saturating_mul(1_000_000_000), seed_mono);
        }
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
                let mono_ns = read_mono_ns(clock_vdso, &mut fallback_mono_ns);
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

    RpcServer::shutdown_and_park(&mut sys, TIME_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
