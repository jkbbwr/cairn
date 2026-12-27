#![no_std]
#![no_main]

//! Cairn OS SMP & FPU/SIMD isolation probe (`smp-probe`).
//!
//! Verifies:
//! 1. **FPU / SIMD register isolation across preemptions**: VCore 0 and VCore 1 run
//!    distinct IEEE-754 `f64` loops plus hardware FP/SIMD register preservation probes
//!    interleaved with `ring_enter(YIELD)`, validating bit-exact `f64::to_bits()` equality.
//! 2. **True multi-VCore SMP parallelism (`OP_VCORE_CREATE`)**: allocates a 16 KiB
//!    demand-zero stack for VCore 1 via `OP_ANON_RANGE_ADD`, spawns VCore 1 inside the
//!    same `VSpace` via `OP_VCORE_CREATE`, increments `SHARED_COUNTER` 1000 times from
//!    each VCore concurrently (total 2000), stops VCore 1 via `OP_VCORE_STOP`, and emits
//!    `SMP_PROBE_SUCCESS_MARKER`.

use core::hint::black_box;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering, fence};

use cairn_rt::{
    CapId, NullAlloc, PAGE_SIZE, Sqe, SystemRing, UserBootstrap, enter_flags, opcode, ring_enter,
};

#[global_allocator]
static ALLOC: NullAlloc = NullAlloc;

const SMP_PROBE_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0008;
const SMP_PROBE_FAIL_BASE: u64 = 0xDEAD_BEEF_0000_8000;

const VCORE1_STACK_VA: u64 = 0x0000_0000_0540_0000;
const VCORE1_STACK_PAGES: u64 = 4;
const VCORE1_STACK_LEN: u64 = VCORE1_STACK_PAGES * (PAGE_SIZE as u64);

const FP_ITERS: usize = 200;
const COUNTER_PER_ITER: usize = 5; // 200 * 5 = 1000 increments per VCore (2000 total)
const VCORE1_ARG: u64 = 7;
const MAX_WAIT_YIELDS: usize = 200_000;

static VCORE1_READY: AtomicU64 = AtomicU64::new(0);
static SHARED_COUNTER: AtomicU64 = AtomicU64::new(0);
static VCORE1_FP_OK: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
fn fp_step(acc: f64) -> f64 {
    let mul = black_box(1.0001_f64);
    let sub = black_box(0.00005_f64);
    acc * mul - sub
}

/// Loads `pattern` into a hardware FP/SIMD register (`d2` on AArch64, `xmm2` on x86_64,
/// `f2` on RV64D), executes a `YIELD` syscall trap directly, and verifies the exact
/// 64-bit register contents survived kernel entry/exit and cross-VCore scheduling.
#[inline(always)]
fn yield_checking_hw_fp_reg(pattern: u64) -> bool {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let out: u64;
        unsafe {
            core::arch::asm!(
                "fmov d2, {pat}",
                "svc #0",
                "fmov {out}, d2",
                pat = in(reg) pattern,
                out = lateout(reg) out,
                inout("x0") enter_flags::YIELD => _,
                in("x1") 0u64,
                in("x2") 0u64,
                lateout("d2") _,
                options(nostack),
            );
        }
        out == pattern
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let out: u64;
        unsafe {
            core::arch::asm!(
                "movq xmm2, {pat}",
                "syscall",
                "movq {out}, xmm2",
                pat = in(reg) pattern,
                out = lateout(reg) out,
                in("rdi") enter_flags::YIELD,
                in("rsi") 0u64,
                in("rdx") 0u64,
                lateout("rax") _,
                lateout("rcx") _,
                lateout("r11") _,
                lateout("xmm2") _,
                options(nostack),
            );
        }
        out == pattern
    }

    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        let out: u64;
        unsafe {
            core::arch::asm!(
                "fmv.d.x f2, {pat}",
                "ecall",
                "fmv.x.d {out}, f2",
                pat = in(reg) pattern,
                out = lateout(reg) out,
                inout("a0") enter_flags::YIELD => _,
                in("a1") 0u64,
                in("a2") 0u64,
                lateout("f2") _,
                options(nostack),
            );
        }
        out == pattern
    }

    #[cfg(not(all(
        target_os = "none",
        any(
            target_arch = "aarch64",
            target_arch = "x86_64",
            target_arch = "riscv64"
        )
    )))]
    {
        let _ = pattern;
        let _ = ring_enter(enter_flags::YIELD, 0, 0);
        true
    }
}

extern "C" fn vcore1_entry(arg: usize) -> ! {
    let seed = 3.141592653589793_f64 + (black_box(arg) as f64);
    let mut acc = seed;
    let mut hw_fp_ok = true;

    for i in 0..FP_ITERS {
        acc = fp_step(acc);
        for _ in 0..COUNTER_PER_ITER {
            SHARED_COUNTER.fetch_add(1, Ordering::AcqRel);
        }
        let pat = 0x3FF9_21FB_5444_2D18u64 ^ ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        if !yield_checking_hw_fp_reg(pat) {
            hw_fp_ok = false;
        }
    }

    // Recompute exact IEEE-754 reference locally without yielding.
    let mut expected = seed;
    for _ in 0..FP_ITERS {
        expected = fp_step(expected);
    }

    if hw_fp_ok && acc.to_bits() == expected.to_bits() {
        VCORE1_FP_OK.store(1, Ordering::Release);
    }
    VCORE1_READY.store(1, Ordering::Release);

    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

fn fail_and_park(sys: &mut SystemRing, code: u64) -> ! {
    let _ = sys.nop(SMP_PROBE_FAIL_BASE | code);
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };

    // 1. Register 16 KiB demand-zero stack for VCore 1 and pre-touch all 4 pages so
    //    physical frames are mapped before VCore 1 enters user mode.
    match sys.submit_sync(Sqe {
        opcode: opcode::OP_ANON_RANGE_ADD,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: 1,
        args: [VCORE1_STACK_VA, VCORE1_STACK_LEN, 0, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => {}
        _ => fail_and_park(&mut sys, 1),
    }

    for p in 0..VCORE1_STACK_PAGES {
        let page_va = VCORE1_STACK_VA + p * (PAGE_SIZE as u64);
        unsafe {
            ptr::write_volatile(page_va as *mut u64, 0);
        }
    }
    fence(Ordering::SeqCst);

    // 2. Spawn VCore 1 inside the same VSpace via OP_VCORE_CREATE.
    let vcore_cap = match sys.submit_sync(Sqe {
        opcode: opcode::OP_VCORE_CREATE,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: 2,
        args: [
            vcore1_entry as *const () as usize as u64,
            VCORE1_STACK_VA + VCORE1_STACK_LEN,
            VCORE1_ARG,
            0,
        ],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => CapId(cqe.result as u32),
        _ => fail_and_park(&mut sys, 2),
    };

    // 3. Simultaneously on VCore 0: run a distinct IEEE-754 f64 accumulator + HW FP
    //    register probe interleaved with yields, plus 1000 atomic counter increments.
    let seed0 = 2.718281828459045_f64 + (black_box(boot.domain_id) as f64);
    let mut acc0 = seed0;
    let mut hw_fp_ok0 = true;

    for i in 0..FP_ITERS {
        acc0 = fp_step(acc0);
        for _ in 0..COUNTER_PER_ITER {
            SHARED_COUNTER.fetch_add(1, Ordering::AcqRel);
        }
        let pat = 0x4005_BF0A_8B14_5769u64 ^ ((i as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
        if !yield_checking_hw_fp_reg(pat) {
            hw_fp_ok0 = false;
        }
    }

    // 4. Verify VCore 0's f64 accumulator matches exact reference bit-for-bit.
    let mut expected0 = seed0;
    for _ in 0..FP_ITERS {
        expected0 = fp_step(expected0);
    }
    if !hw_fp_ok0 || acc0.to_bits() != expected0.to_bits() {
        fail_and_park(&mut sys, 3);
    }

    // 5. Wait (yielding) until VCore 1 finishes its FP loop and atomic increments.
    let mut waited = 0usize;
    while VCORE1_READY.load(Ordering::Acquire) == 0 {
        if waited >= MAX_WAIT_YIELDS {
            fail_and_park(&mut sys, 4);
        }
        let _ = sys.yield_now();
        waited += 1;
    }

    // 6. Verify VCore 1's FP isolation check passed and both VCores contributed 1000 increments each.
    if VCORE1_FP_OK.load(Ordering::Acquire) != 1 {
        fail_and_park(&mut sys, 5);
    }
    if SHARED_COUNTER.load(Ordering::Acquire) != 2000 {
        fail_and_park(&mut sys, 6);
    }

    // 7. Cleanly stop VCore 1, emit success marker, and park forever.
    match sys.submit_sync(Sqe {
        opcode: opcode::OP_VCORE_STOP,
        cap_or_grant: vcore_cap.raw(),
        user_data: 3,
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => {}
        _ => fail_and_park(&mut sys, 7),
    }

    let _ = sys.nop(SMP_PROBE_SUCCESS_MARKER);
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
