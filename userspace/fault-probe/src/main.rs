#![no_std]
#![no_main]

//! Cairn OS userspace page-fault probe (`fault-probe`).
//!
//! Exercises both kernel-inline and userspace-pager page-fault handling:
//! 1. Registers `[ANON_VA, ANON_VA + 4096)` via `OP_ANON_RANGE_ADD`, reads a fresh
//!    demand-zeroed page inline, writes a pattern, and verifies read-back.
//! 2. Triggers a write page fault on unmapped `PAGER_VA`, freezing this domain while
//!    the microkernel delivers `Cqe::fault` (`OP_FAULT`) to `init`, which replies via
//!    `OP_FAULT_REPLY(RESUME_MAP_ZERO)` to map a zeroed page and resume the faulting store.
//! 3. Emits `OP_NOP(0xCAFE_BABE_0000_0004)` upon full verification and parks.

use core::panic::PanicInfo;
use core::ptr;

use cairn_abi::opcode;
use cairn_rt::{CapId, NullAlloc, Sqe, SystemRing, UserBootstrap, enter_flags, ring_enter};

#[global_allocator]
static ALLOC: NullAlloc = NullAlloc;

const ANON_VA: usize = 0x0000_0000_0500_0000;
const ANON_LEN: u64 = 4096;
const PAGER_VA: usize = 0x0000_0000_0600_0000;

const ANON_TEST_PATTERN: u64 = 0x1122_3344_5566_7788;
const PAGER_TEST_PATTERN: u64 = 0xAABB_CCDD_EEFF_0011;

const PAGER_READY_MARKER: u64 = 0xCAFE_0004_0000_0001;
const FAULT_PROBE_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0004;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_4000;

fn fail_and_park(sys: &mut SystemRing, code: u64) -> ! {
    let _ = sys.nop(FAIL_MARKER_BASE | code);
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };

    // Register [ANON_VA, ANON_VA + 4096) as an inline demand-zero anonymous range.
    let anon_sqe = Sqe {
        opcode: opcode::OP_ANON_RANGE_ADD,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: 1,
        args: [ANON_VA as u64, ANON_LEN, 0, 0],
        ..Sqe::default()
    };
    match sys.submit_sync(anon_sqe) {
        Ok(cqe) if cqe.result >= 0 => {}
        _ => fail_and_park(&mut sys, 1),
    }

    // Test 1: Inline demand-zero anonymous page fault.
    let initial = unsafe { ptr::read_volatile(ANON_VA as *const u64) };
    if initial != 0 {
        fail_and_park(&mut sys, 2);
    }
    unsafe { ptr::write_volatile(ANON_VA as *mut u64, ANON_TEST_PATTERN) };
    let anon_readback = unsafe { ptr::read_volatile(ANON_VA as *const u64) };
    if anon_readback != ANON_TEST_PATTERN {
        fail_and_park(&mut sys, 3);
    }

    // Signal readiness and yield once before triggering the userspace pager fault.
    if sys.nop(PAGER_READY_MARKER).is_err() {
        fail_and_park(&mut sys, 4);
    }
    let _ = sys.yield_now();

    // Test 2: Userspace pager ring (OP_FAULT -> OP_FAULT_REPLY(RESUME_MAP_ZERO)).
    // PAGER_VA is outside anon_ranges, so this store traps, freezes this VCore,
    // and resumes seamlessly once `init` replies with RESUME_MAP_ZERO.
    unsafe { ptr::write_volatile(PAGER_VA as *mut u64, PAGER_TEST_PATTERN) };
    let pager_readback = unsafe { ptr::read_volatile(PAGER_VA as *const u64) };
    if pager_readback != PAGER_TEST_PATTERN {
        fail_and_park(&mut sys, 5);
    }

    if sys.nop(FAULT_PROBE_SUCCESS_MARKER).is_err() {
        fail_and_park(&mut sys, 6);
    }

    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
