#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process capability-scoped PTY service (`pty-svc`).
//!
//! Runs in its own isolated `VSpace` serving zero-copy SPSC PTY requests (`OPEN`,
//! `MASTER_WRITE`, `MASTER_READ`, `SLAVE_WRITE`, `SLAVE_READ`, `RESIZE`, `GET_STATE`,
//! `SET_MODE`, `POST_INTERRUPT`, `CLOSE`, `SHUTDOWN`, `SVC_OP_DESCRIBE`) over protocol
//! `cairn.pty.v1` using [`PtyTable`], `OP_RANDOM`-seeded capability tokens, a shared
//! `BufferSlab`, and Dekker `Doorbell`/`ActiveBitmap` wakeups.

use core::panic::PanicInfo;

use cairn_rt::{SystemRing, UserBootstrap, fill_random_csprng};
use cairn_std::DemandZeroHeap;
use cairn_svc::pty::{PTY_SVC_SHUTDOWN_MARKER, PtyTable, pty_op};
use cairn_svc::{DEFAULT_MAX_BATCH, RpcServer};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 4 * 1024 * 1024;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0B00;
const SYS_UD_DOORBELL_BASE: u64 = 0x7500_0000_0000_0000;

/// Draws 256 bits of CSPRNG seed entropy from Ring-0's `OP_RANDOM` (`RANDOM_INLINE`)
/// to mint unforgeable 64-bit PTY master/slave capability tokens.
fn seed_from_kernel_random(sys: &mut SystemRing, boot_ptr: usize) -> [u64; 4] {
    let mut raw = [0u8; 32];
    let mut ud = 0x10u64;
    if fill_random_csprng(sys, &mut ud, &mut raw).is_ok() && raw.iter().any(|&b| b != 0) {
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
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, 0) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    if HEAP
        .init_via_system_ring(&mut sys, HEAP_BASE_VA, HEAP_SIZE_BYTES, 1)
        .is_err()
    {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    let seed = seed_from_kernel_random(&mut sys, boot_ptr);
    let mut table = PtyTable::with_seed(seed);

    server.run_loop::<DEFAULT_MAX_BATCH, PtyTable>(
        &mut sys,
        active_bitmap,
        &mut table,
        |_st, _idx| {},
        |_st, _sys| {},
        PtyTable::prepare_sqe,
        |op| op == pty_op::SHUTDOWN,
        |st, srv, _sys, sqe, err| st.handle_sqe(srv, &sqe, err),
    );

    RpcServer::shutdown_and_park(&mut sys, PTY_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
