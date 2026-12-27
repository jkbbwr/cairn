#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process multi-client capability-scoped PTY service (`pty-svc`).
//!
//! Runs in its own isolated `VSpace` serving zero-copy SPSC PTY requests (`OPEN`,
//! `MASTER_WRITE`, `MASTER_READ`, `SLAVE_WRITE`, `SLAVE_READ`, `RESIZE`, `GET_STATE`,
//! `SET_MODE`, `POST_INTERRUPT`, `CLOSE`, `SHUTDOWN`, `ATTACH_CLIENT`, `DETACH_CLIENT`,
//! `SVC_OP_DESCRIBE`) over protocol `cairn.pty.v1` using [`PtyTable`], `OP_RANDOM`-seeded
//! capability tokens, a shared `BufferSlab`, [`ClientSlotTable`] for up to 16 direct SPSC
//! client channels (`term`, `sh`, `sshd`, etc.), and race-free Dekker `OP_WAIT_ANY` wakeups.

use core::panic::PanicInfo;

use cairn_abi::{CapId, Cqe, errno};
use cairn_rt::{SystemRing, UserBootstrap, bump_ud, fill_random_csprng};
use cairn_std::DemandZeroHeap;
use cairn_svc::pty::{MAX_PTY_CLIENTS, PTY_SVC_SHUTDOWN_MARKER, PtyTable, pty_op};
use cairn_svc::{
    ClientSlotConfig, ClientSlotTable, DEFAULT_MAX_BATCH, RpcServer, ServerAction,
    attach_bootstrap_or_endpoint,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 256 * 1024 * 1024;
const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0800_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0B00;
const SYS_UD_DOORBELL_BASE: u64 = 0x7500_0000_0000_0000;

/// Multi-ring Dekker `OP_WAIT_ANY` idle park timeout (50 ms; any peer doorbell wakes immediately).
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 50_000_000;

/// Disjoint high-VA ring pool (`64 GiB` mark) + kernel auto-allocated CSpace slots (`ep_cap_base = 0`)
/// for up to 64 direct SPSC PTY client channels.
const CLIENT_SLOT_CONFIG: ClientSlotConfig = ClientSlotConfig {
    ring_va_base: cairn_rt::RING_VA_POOL_BASE,
    ring_stride: cairn_rt::RING_VA_POOL_STRIDE,
    ep_cap_base: 0,
    doorbell_tag_base: SYS_UD_DOORBELL_BASE,
    ring_create_flags: 0,
    default_slot_size: 0,
};

type PtyClientTable = ClientSlotTable<(), MAX_PTY_CLIENTS>;

/// Draws 256 bits of CSPRNG seed entropy from Ring-0's `OP_RANDOM` (`RANDOM_INLINE`)
/// to mint unforgeable 64-bit PTY master/slave capability tokens.
fn seed_from_kernel_random(sys: &mut SystemRing, next_ud: &mut u64, boot_ptr: usize) -> [u64; 4] {
    let mut raw = [0u8; 32];
    if fill_random_csprng(sys, next_ud, &mut raw).is_ok() && raw.iter().any(|&b| b != 0) {
        let mut seed = [0u64; 4];
        for (i, chunk) in raw.chunks_exact(8).enumerate() {
            seed[i] = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        return seed;
    }
    let mut seed = [0u64; 4];
    for (i, word) in seed.iter_mut().enumerate() {
        *word = 0x9E37_79B9_7F4A_7C15u64
            .wrapping_mul((i as u64) + 1)
            ^ (boot_ptr as u64).rotate_left((i as u32) * 13);
    }
    seed
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut next_ud: u64 = 1;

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

    let supervisor_ep_cap =
        if boot.cap_endpoint_cap != 0 && boot.cap_endpoint_cap != CapId::INVALID.raw() {
            CapId(boot.cap_endpoint_cap)
        } else {
            CapId::BOOTSTRAP_ENDPOINT
        };

    let Some(mut server) = attach_bootstrap_or_endpoint(
        &boot,
        &mut sys,
        &mut next_ud,
        BOOTSTRAP_RING_VA,
        SYS_UD_DOORBELL_BASE,
    ) else {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2);
    };

    let seed = seed_from_kernel_random(&mut sys, &mut next_ud, boot_ptr);
    let mut table = PtyTable::with_seed(seed);
    let mut clients: PtyClientTable = ClientSlotTable::new(CLIENT_SLOT_CONFIG);

    loop {
        server.drain_wakeups(&mut sys, active_bitmap, |_| {});
        clients.clear_all_notify_on_empty();

        let mut did_work = false;

        // 1. Supervisor bootstrap channel: full PTY ops + ATTACH_CLIENT / DETACH_CLIENT / SHUTDOWN.
        let (batch, batch_len) =
            server.poll_batch::<DEFAULT_MAX_BATCH>(|op| op == pty_op::SHUTDOWN, PtyTable::prepare_sqe);

        if batch_len > 0 {
            did_work = true;
            let mut should_shutdown = false;
            for &(sqe, err) in &batch[..batch_len] {
                let reply = match sqe.opcode {
                    pty_op::ATTACH_CLIENT => {
                        let slot = sqe.args[0] as usize;
                        let seq_token = sqe.args[1];
                        let res = match clients.attach_at(
                            &mut sys,
                            &mut next_ud,
                            supervisor_ep_cap,
                            slot,
                            sqe.cap_or_grant,
                            seq_token,
                            0,
                            |_, _, _| Ok(()),
                        ) {
                            Ok(()) => errno::OK,
                            Err(e) => e,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                    pty_op::DETACH_CLIENT => {
                        let slot = sqe.args[0] as usize;
                        let res = match clients.detach(slot, &mut sys, &mut next_ud) {
                            Ok(_) => errno::OK,
                            Err(e) => e,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                    _ => match table.handle_sqe(&mut server, &sqe, err) {
                        ServerAction::Reply(cqe) => cqe,
                        ServerAction::Shutdown(cqe) => {
                            should_shutdown = true;
                            cqe
                        }
                    },
                };
                server.push_cqe_retry(reply);
            }
            server.commit_and_notify(&mut sys);
            if should_shutdown {
                break;
            }
        }

        // 2. Direct client slots (`term`, `sh`, `sshd`, ...): all PTY ops enforced per-PTY via
        //    64-bit `master_token` / `slave_token`; supervisor control ops denied with ERR_PERM.
        for slot in 0..MAX_PTY_CLIENTS {
            let Some(c) = clients.get_mut(slot) else {
                continue;
            };
            let (cbatch, clen) =
                c.server
                    .poll_batch::<DEFAULT_MAX_BATCH>(|_| false, PtyTable::prepare_sqe);
            if clen == 0 {
                continue;
            }
            did_work = true;
            for &(sqe, err) in &cbatch[..clen] {
                let reply = match sqe.opcode {
                    pty_op::ATTACH_CLIENT | pty_op::DETACH_CLIENT | pty_op::SHUTDOWN => {
                        Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                    }
                    _ => match table.handle_sqe(&mut c.server, &sqe, err) {
                        ServerAction::Reply(cqe) | ServerAction::Shutdown(cqe) => cqe,
                    },
                };
                c.server.push_cqe_retry(reply);
            }
            c.server.commit_and_notify(&mut sys);
        }

        if did_work {
            continue;
        }

        // 3. Race-free multi-ring Dekker idle park across bootstrap + all active client rings.
        clients.park_with_wait_any(
            &mut server,
            &mut sys,
            active_bitmap,
            &mut next_ud,
            IDLE_WAIT_ANY_TIMEOUT_NS,
        );
    }

    RpcServer::shutdown_and_park(&mut sys, PTY_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
