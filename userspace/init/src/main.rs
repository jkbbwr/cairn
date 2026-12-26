#![no_std]
#![no_main]

//! Cairn OS Root Supervisor domain (`init`).
//!
//! Runs the full userspace integration test suite via `cairn-test` so that zero
//! test logic lives inside the microkernel, then shuts down QEMU cleanly via
//! `OP_SYSTEM_SHUTDOWN` with exit code `0` on full pass or `1` on any failure.

use core::hint::spin_loop;
use core::panic::PanicInfo;

use cairn_test::{
    CapId, Sqe, TestCtx, TestSuite, TrustTier, UserBootstrap, boot_module_id, cairn_check,
    cairn_check_eq, cap_rights, cqe_flags, domain_state, enter_flags, errno, ring_enter,
    spawn_role, sqe_flags,
};

// Non-overlapping CSpace slots within the initial L2 slab (slots 32..63), well
// above bootstrap capabilities (0..31) and dynamically allocated domain caps.
const CAP_QUOTA_SMALL: CapId = CapId(32);
const CAP_QUOTA_OVERFLOW: CapId = CapId(33);

const CAP_CDT_PARENT: CapId = CapId(40);
const CAP_CDT_CHILD: CapId = CapId(41);
const CAP_CDT_GRANDCHILD: CapId = CapId(42);
const CAP_CDT_SCRATCH: CapId = CapId(43);

const CAP_PING_QUOTA: CapId = CapId(48);
const CAP_PONG_QUOTA: CapId = CapId(49);

const MAX_BOOT_MODULES: u32 = 16;
const CHILD_DOMAIN_QUOTA_BYTES: u64 = 4 * 1024 * 1024;
const IPC_PAIR_GROUP: u32 = 1;

const PING_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0001;
const PONG_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0002;
const FAIL_MARKER_MASK: u64 = 0xFFFF_FFFF_0000_0000;
const FAIL_MARKER_PREFIX: u64 = 0xDEAD_BEEF_0000_0000;

const MAX_IPC_POLL_ITERS: usize = 200_000;
const SQPOLL_BATCH_LEN: usize = 16;
const SQPOLL_UD_BASE: u64 = 0x5000_0000_0000_0000;
const MAX_SQPOLL_SPIN_ITERS: usize = 50_000_000;

#[derive(Clone, Copy, Default)]
struct DiscoveredEnv {
    online_cpus: u64,
    ping_mod_idx: Option<u32>,
    pong_mod_idx: Option<u32>,
}

fn test_sys_info_and_boot_modules(
    ctx: &mut TestCtx<'_>,
    env: &mut DiscoveredEnv,
) -> Result<(), &'static str> {
    let cpu_info = ctx
        .sys_info_cpus_and_frames()
        .map_err(|_| "OP_SYS_INFO(0) failed")?;
    cairn_check!(cpu_info.online_cpus >= 1, "expected online_cpus >= 1");
    cairn_check!(cpu_info.total_frames > 0, "expected total_frames > 0");
    env.online_cpus = cpu_info.online_cpus;

    let free_info = ctx
        .sys_info_free_and_sqpoll()
        .map_err(|_| "OP_SYS_INFO(1) failed")?;
    cairn_check!(free_info.free_frames > 0, "expected free_frames > 0");

    let mut total_modules: u32 = 0;
    let mut ping_idx: Option<u32> = None;
    let mut pong_idx: Option<u32> = None;

    for idx in 0..MAX_BOOT_MODULES {
        match ctx.boot_module_info(idx) {
            Ok(info) => {
                cairn_check!(info.size_bytes > 0, "boot module size must be > 0");
                total_modules += 1;
                match info.module_id {
                    boot_module_id::PING => ping_idx = Some(idx),
                    boot_module_id::PONG => pong_idx = Some(idx),
                    _ => {}
                }
            }
            Err(errno::ERR_INVAL) => break,
            Err(_) => return Err("OP_BOOT_MODULE_INFO returned unexpected error"),
        }
    }

    // Fallback positional mapping if kernel leaves module_id as UNKNOWN (0):
    // [init, ping, pong] -> (1, 2), or [ping, pong] -> (0, 1).
    if ping_idx.is_none() && pong_idx.is_none() {
        if total_modules >= 3 {
            ping_idx = Some(1);
            pong_idx = Some(2);
        } else if total_modules == 2 {
            ping_idx = Some(0);
            pong_idx = Some(1);
        }
    }

    cairn_check!(ping_idx.is_some(), "ping boot module not found");
    cairn_check!(pong_idx.is_some(), "pong boot module not found");
    env.ping_mod_idx = ping_idx;
    env.pong_mod_idx = pong_idx;
    Ok(())
}

fn test_quota_split_and_oom_denial(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    let small = ctx
        .quota_split(CapId::SELF_QUOTA, 8192, CAP_QUOTA_SMALL)
        .map_err(|_| "initial OP_QUOTA_SPLIT(8192) failed")?;
    cairn_check_eq!(small, CAP_QUOTA_SMALL, "unexpected child quota CapId");

    let overflow = ctx.quota_split(CAP_QUOTA_SMALL, 65536, CAP_QUOTA_OVERFLOW);
    cairn_check_eq!(
        overflow,
        Err(errno::ERR_QUOTA),
        "oversized sub-quota split must return ERR_QUOTA"
    );

    let revoked = ctx
        .cap_revoke(CAP_QUOTA_SMALL, sqe_flags::FORCE_CASCADE)
        .map_err(|_| "OP_CAP_REVOKE on child quota failed")?;
    cairn_check!(revoked >= 1, "expected >= 1 revoked quota cap");

    let after_revoke = ctx.quota_split(CAP_QUOTA_SMALL, 4096, CAP_QUOTA_OVERFLOW);
    cairn_check!(
        matches!(after_revoke, Err(errno::ERR_REVOKED | errno::ERR_BADCAP)),
        "revoked child quota must reject further splits"
    );
    Ok(())
}

fn test_cdt_mint_attenuation_and_cascade_revoke(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    let parent_rights =
        cap_rights::READ | cap_rights::WRITE | cap_rights::GRANT | cap_rights::REVOKE;
    let child_rights = cap_rights::READ | cap_rights::GRANT;
    let grandchild_rights = cap_rights::READ;

    let parent = ctx
        .cap_mint(CapId::SELF_QUOTA, parent_rights, CAP_CDT_PARENT)
        .map_err(|_| "minting CDT parent failed")?;
    cairn_check_eq!(parent, CAP_CDT_PARENT, "unexpected parent CapId");

    let child = ctx
        .cap_mint(CAP_CDT_PARENT, child_rights, CAP_CDT_CHILD)
        .map_err(|_| "minting CDT child failed")?;
    cairn_check_eq!(child, CAP_CDT_CHILD, "unexpected child CapId");

    let grandchild = ctx
        .cap_mint(CAP_CDT_CHILD, grandchild_rights, CAP_CDT_GRANDCHILD)
        .map_err(|_| "minting CDT grandchild failed")?;
    cairn_check_eq!(grandchild, CAP_CDT_GRANDCHILD, "unexpected grandchild CapId");

    // Attempt to widen rights beyond child's mask (child lacks WRITE).
    let widen = ctx.cap_mint(
        CAP_CDT_CHILD,
        cap_rights::READ | cap_rights::WRITE,
        CAP_CDT_SCRATCH,
    );
    cairn_check_eq!(
        widen,
        Err(errno::ERR_PERM),
        "widening capability rights must return ERR_PERM"
    );

    // Cascade revoke parent -> must tear down parent, child, and grandchild (>= 3).
    let total_revoked = ctx
        .cap_revoke(CAP_CDT_PARENT, sqe_flags::FORCE_CASCADE)
        .map_err(|_| "OP_CAP_REVOKE on CDT parent failed")?;
    cairn_check!(total_revoked >= 3, "expected total_revoked >= 3");

    // Grandchild must now be immediately rejected with ERR_BADCAP or ERR_REVOKED.
    let stale_use = ctx.cap_mint(CAP_CDT_GRANDCHILD, cap_rights::READ, CAP_CDT_SCRATCH);
    cairn_check!(
        matches!(stale_use, Err(errno::ERR_BADCAP | errno::ERR_REVOKED)),
        "revoked grandchild must return ERR_BADCAP or ERR_REVOKED"
    );
    Ok(())
}

fn test_zero_copy_spsc_ipc_ping_pong(
    ctx: &mut TestCtx<'_>,
    env: DiscoveredEnv,
) -> Result<(), &'static str> {
    let ping_mod = env
        .ping_mod_idx
        .ok_or("ping boot module index unavailable")?;
    let pong_mod = env
        .pong_mod_idx
        .ok_or("pong boot module index unavailable")?;

    let pq = ctx
        .quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_PING_QUOTA)
        .map_err(|_| "splitting ping child quota failed")?;
    cairn_check_eq!(pq, CAP_PING_QUOTA, "unexpected ping quota slot");

    let qq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_PONG_QUOTA) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(CAP_PING_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err("splitting pong child quota failed");
        }
    };
    cairn_check_eq!(qq, CAP_PONG_QUOTA, "unexpected pong quota slot");

    let ping_cap = match ctx.domain_spawn_elf(
        IPC_PAIR_GROUP,
        ping_mod,
        CAP_PING_QUOTA,
        TrustTier::User,
        spawn_role::IPC_PRODUCER,
    ) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(CAP_PING_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_PONG_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err("OP_DOMAIN_SPAWN_ELF(ping) failed");
        }
    };

    let pong_cap = match ctx.domain_spawn_elf(
        IPC_PAIR_GROUP,
        pong_mod,
        CAP_PONG_QUOTA,
        TrustTier::User,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(ping_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_PING_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_PONG_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err("OP_DOMAIN_SPAWN_ELF(pong) failed");
        }
    };

    let mut ping_done = false;
    let mut pong_done = false;
    let mut run_err: Option<&'static str> = None;

    for _ in 0..MAX_IPC_POLL_ITERS {
        if !ping_done {
            match ctx.inspect_domain(ping_cap) {
                Ok(info) => {
                    if info.state == domain_state::FAULTED {
                        run_err = Some("ping domain faulted");
                        break;
                    }
                    if (info.last_nop_user_data & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                        run_err = Some("ping emitted failure marker");
                        break;
                    }
                    if info.last_nop_user_data == PING_SUCCESS_MARKER {
                        ping_done = true;
                    }
                }
                Err(_) => {
                    run_err = Some("OP_INSPECT(ping) failed");
                    break;
                }
            }
        }

        if !pong_done {
            match ctx.inspect_domain(pong_cap) {
                Ok(info) => {
                    if info.state == domain_state::FAULTED {
                        run_err = Some("pong domain faulted");
                        break;
                    }
                    if (info.last_nop_user_data & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                        run_err = Some("pong emitted failure marker");
                        break;
                    }
                    if info.last_nop_user_data == PONG_SUCCESS_MARKER {
                        pong_done = true;
                    }
                }
                Err(_) => {
                    run_err = Some("OP_INSPECT(pong) failed");
                    break;
                }
            }
        }

        if ping_done && pong_done {
            break;
        }

        let _ = ctx.sys().yield_now();
    }

    // Always tear down both child domains and their child quotas cleanly.
    let r_ping = ctx.cap_revoke(ping_cap, sqe_flags::FORCE_CASCADE);
    let r_pong = ctx.cap_revoke(pong_cap, sqe_flags::FORCE_CASCADE);
    let r_pq = ctx.cap_revoke(CAP_PING_QUOTA, sqe_flags::FORCE_CASCADE);
    let r_qq = ctx.cap_revoke(CAP_PONG_QUOTA, sqe_flags::FORCE_CASCADE);

    if let Some(err) = run_err {
        return Err(err);
    }
    cairn_check!(ping_done, "timed out waiting for ping completion marker");
    cairn_check!(pong_done, "timed out waiting for pong completion marker");
    cairn_check!(
        matches!(r_ping, Ok(n) if n >= 1),
        "revoking ping domain failed"
    );
    cairn_check!(
        matches!(r_pong, Ok(n) if n >= 1),
        "revoking pong domain failed"
    );
    cairn_check!(
        matches!(r_pq, Ok(n) if n >= 1),
        "revoking ping quota failed"
    );
    cairn_check!(
        matches!(r_qq, Ok(n) if n >= 1),
        "revoking pong quota failed"
    );
    Ok(())
}

fn test_sqpoll_zero_trap_batch(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    ctx.sqpoll_enable()
        .map_err(|_| "OP_SQPOLL_ENABLE failed on SMP system")?;

    // Clear any stale completions before staging the zero-trap batch.
    let _ = ctx.sys().drain_cq(|_| {});

    // Stage 16 OP_NOP SQEs directly into the System SQ.
    for i in 0..SQPOLL_BATCH_LEN {
        let ud = SQPOLL_UD_BASE + (i as u64);
        ctx.sys()
            .push_sqe(Sqe::nop(ud))
            .map_err(|_| "System SQ full while staging SQPOLL batch")?;
    }

    // Publish sq_tail via Dekker Release+SeqCst fence ONLY: ZERO ring_enter traps!
    let _ = ctx.sys().inner_mut().flush_sq();

    let mut seen = [false; SQPOLL_BATCH_LEN];
    let mut received: usize = 0;

    for _ in 0..MAX_SQPOLL_SPIN_ITERS {
        let mut popped_any = false;
        while let Some(cqe) = ctx.sys().pop_cqe() {
            popped_any = true;
            if (cqe.flags & cqe_flags::WATCH) != 0 {
                continue;
            }
            cairn_check_eq!(cqe.result, errno::OK, "SQPOLL OP_NOP returned error");
            cairn_check!(
                cqe.user_data >= SQPOLL_UD_BASE
                    && cqe.user_data < SQPOLL_UD_BASE + (SQPOLL_BATCH_LEN as u64),
                "unexpected user_data in SQPOLL completion"
            );
            let idx = (cqe.user_data - SQPOLL_UD_BASE) as usize;
            cairn_check!(!seen[idx], "duplicate SQPOLL CQE user_data");
            seen[idx] = true;
            received += 1;
        }
        if popped_any {
            ctx.sys().commit_cq();
        }
        if received == SQPOLL_BATCH_LEN {
            break;
        }
        spin_loop();
    }

    cairn_check_eq!(
        received,
        SQPOLL_BATCH_LEN,
        "timed out waiting for SQPOLL completions without trapping"
    );
    for matched in seen {
        cairn_check!(matched, "missing user_data in SQPOLL batch");
    }
    Ok(())
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut suite = unsafe { TestSuite::from_bootstrap(boot) };
    let mut env = DiscoveredEnv::default();

    suite.run("sys_info_and_boot_modules", |ctx| {
        test_sys_info_and_boot_modules(ctx, &mut env)
    });
    suite.run("quota_split_and_oom_denial", |ctx| {
        test_quota_split_and_oom_denial(ctx)
    });
    suite.run("cdt_mint_attenuation_and_cascade_revoke", |ctx| {
        test_cdt_mint_attenuation_and_cascade_revoke(ctx)
    });
    suite.run("zero_copy_spsc_ipc_ping_pong", |ctx| {
        test_zero_copy_spsc_ipc_ping_pong(ctx, env)
    });

    if env.online_cpus >= 2 {
        suite.run("sqpoll_zero_trap_batch", |ctx| {
            test_sqpoll_zero_trap_batch(ctx)
        });
    } else {
        suite.skip(
            "sqpoll_zero_trap_batch",
            "single-core UP (requires >= 2 CPUs)",
        );
    }

    suite.finish()
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
