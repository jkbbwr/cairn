#![no_std]
#![no_main]

//! Cairn OS Root Supervisor domain (`init`).
//!
//! Runs the full userspace integration test suite via `cairn-test` so that zero
//! test logic lives inside the microkernel, then shuts down QEMU cleanly via
//! `OP_SYSTEM_SHUTDOWN` with exit code `0` on full pass or `1` on any failure.

use core::hint::{black_box, spin_loop};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

use cairn_test::{
    CapId, DomainTelemetry, FlightRecorderPage, PAGE_SIZE, Sqe, TestCtx, TestSuite, TrustTier,
    UserBootstrap, boot_module_id, cairn_check, cairn_check_eq, cap_rights, cqe_flags,
    domain_state, enter_flags, errno, fault_reply, pci_query, ring_enter, spawn_role, sqe_flags,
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
const CAP_FAULT_PROBE_QUOTA: CapId = CapId(50);
const CAP_DAG_QUOTA_A: CapId = CapId(51);
const CAP_DAG_QUOTA_B: CapId = CapId(52);
const CAP_VIRTIO_BLK_QUOTA: CapId = CapId(53);

const MAX_BOOT_MODULES: u32 = 16;
const CHILD_DOMAIN_QUOTA_BYTES: u64 = 4 * 1024 * 1024;
const IPC_PAIR_GROUP: u32 = 1;

const PING_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0001;
const PONG_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0002;
const FAULT_PROBE_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0004;
const VIRTIO_BLK_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0005;
const FAIL_MARKER_MASK: u64 = 0xFFFF_FFFF_0000_0000;
const FAIL_MARKER_PREFIX: u64 = 0xDEAD_BEEF_0000_0000;

const PAGER_COOKIE: u64 = 0xFACE_0001;
const FAULT_PROBE_PAGER_VA: u64 = 0x0000_0000_0600_0000;
const PROBE_TELEMETRY_VA: u64 = 0x0000_0000_0400_0000;
const INIT_TELEMETRY_VA: u64 = 0x0000_0000_0401_0000;
const INIT_FLIGHT_RECORDER_VA: u64 = 0x0000_0000_0402_0000;
const RING_TAP_BASE_VA: u64 = 0x0000_0000_0410_0000;

const MAX_IPC_POLL_ITERS: usize = 200_000;
const MAX_FAULT_POLL_ITERS: usize = 200_000;
const MAX_DRIVER_POLL_ITERS: usize = 200_000;
const SQPOLL_BATCH_LEN: usize = 16;
const SQPOLL_UD_BASE: u64 = 0x5000_0000_0000_0000;
const MAX_SQPOLL_SPIN_ITERS: usize = 50_000_000;

#[derive(Clone, Copy, Default)]
struct DiscoveredEnv {
    online_cpus: u64,
    ping_mod_idx: Option<u32>,
    pong_mod_idx: Option<u32>,
    fault_probe_mod_idx: Option<u32>,
    virtio_blk_mod_idx: Option<u32>,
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
    let mut fault_probe_idx: Option<u32> = None;
    let mut virtio_blk_idx: Option<u32> = None;

    for idx in 0..MAX_BOOT_MODULES {
        match ctx.boot_module_info(idx) {
            Ok(info) => {
                cairn_check!(info.size_bytes > 0, "boot module size must be > 0");
                total_modules += 1;
                match info.module_id {
                    boot_module_id::PING => ping_idx = Some(idx),
                    boot_module_id::PONG => pong_idx = Some(idx),
                    boot_module_id::FAULT_PROBE => fault_probe_idx = Some(idx),
                    boot_module_id::VIRTIO_BLK => virtio_blk_idx = Some(idx),
                    _ => {}
                }
            }
            Err(errno::ERR_INVAL) => break,
            Err(_) => return Err("OP_BOOT_MODULE_INFO returned unexpected error"),
        }
    }

    // Fallback positional mapping if kernel leaves module_id as UNKNOWN (0):
    // [init, ping, pong, fault-probe, virtio-blk] -> (1, 2, 3, 4).
    if ping_idx.is_none() && pong_idx.is_none() {
        if total_modules >= 5 {
            ping_idx = Some(1);
            pong_idx = Some(2);
            fault_probe_idx = Some(3);
            virtio_blk_idx = Some(4);
        } else if total_modules >= 3 {
            ping_idx = Some(1);
            pong_idx = Some(2);
        } else if total_modules == 2 {
            ping_idx = Some(0);
            pong_idx = Some(1);
        }
    }

    cairn_check!(ping_idx.is_some(), "ping boot module not found");
    cairn_check!(pong_idx.is_some(), "pong boot module not found");
    cairn_check!(
        fault_probe_idx.is_some(),
        "fault-probe boot module not found"
    );
    cairn_check!(virtio_blk_idx.is_some(), "virtio-blk boot module not found");
    env.ping_mod_idx = ping_idx;
    env.pong_mod_idx = pong_idx;
    env.fault_probe_mod_idx = fault_probe_idx;
    env.virtio_blk_mod_idx = virtio_blk_idx;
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

fn test_op_fault_demand_zero_and_pager_ring(
    ctx: &mut TestCtx<'_>,
    env: DiscoveredEnv,
) -> Result<(), &'static str> {
    let probe_mod = env
        .fault_probe_mod_idx
        .ok_or("fault-probe boot module index unavailable")?;

    let fq = ctx
        .quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_FAULT_PROBE_QUOTA,
        )
        .map_err(|_| "splitting fault-probe child quota failed")?;
    cairn_check_eq!(fq, CAP_FAULT_PROBE_QUOTA, "unexpected fault-probe quota slot");

    let probe_cap = match ctx.domain_spawn_elf(
        0,
        probe_mod,
        CAP_FAULT_PROBE_QUOTA,
        TrustTier::User,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(CAP_FAULT_PROBE_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err("OP_DOMAIN_SPAWN_ELF(fault-probe) failed");
        }
    };

    let run_result: Result<(), &'static str> = (|| {
        ctx.pager_register(probe_cap, PAGER_COOKIE)
            .map_err(|_| "OP_PAGER_REGISTER(fault-probe) failed")?;

        let fault_cqe = ctx.wait_for_fault(MAX_FAULT_POLL_ITERS)?;
        cairn_check_eq!(
            fault_cqe.user_data,
            PAGER_COOKIE,
            "unexpected OP_FAULT pager cookie"
        );
        cairn_check_eq!(
            fault_cqe.fault_addr(),
            FAULT_PROBE_PAGER_VA,
            "unexpected OP_FAULT faulting VA"
        );
        cairn_check!(
            (fault_cqe.flags & cqe_flags::FAULT_WRITE) != 0,
            "expected FAULT_WRITE flag on pager fault CQE"
        );

        ctx.fault_reply(probe_cap, fault_reply::RESUME_MAP_ZERO)
            .map_err(|_| "OP_FAULT_REPLY(RESUME_MAP_ZERO) failed")?;

        let mut probe_done = false;
        for _ in 0..MAX_FAULT_POLL_ITERS {
            let info = ctx
                .inspect_domain(probe_cap)
                .map_err(|_| "OP_INSPECT(fault-probe) failed")?;
            if info.state == domain_state::FAULTED {
                return Err("fault-probe domain faulted after RESUME_MAP_ZERO");
            }
            if (info.last_nop_user_data & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                return Err("fault-probe emitted failure marker");
            }
            if info.last_nop_user_data == FAULT_PROBE_SUCCESS_MARKER {
                probe_done = true;
                break;
            }
            let _ = ctx.sys().yield_now();
        }
        cairn_check!(probe_done, "timed out waiting for fault-probe completion marker");

        ctx.telemetry_map(probe_cap, PROBE_TELEMETRY_VA)
            .map_err(|_| "OP_TELEMETRY_MAP(fault-probe) failed")?;
        let telem = unsafe { &*(PROBE_TELEMETRY_VA as *const DomainTelemetry) };
        let inline_faults = telem.page_faults_inline.load(Ordering::Acquire);
        let pager_faults = telem.page_faults_pager.load(Ordering::Acquire);
        cairn_check!(inline_faults >= 1, "expected page_faults_inline >= 1");
        cairn_check!(pager_faults >= 1, "expected page_faults_pager >= 1");
        Ok(())
    })();

    let r_probe = ctx.cap_revoke(probe_cap, sqe_flags::FORCE_CASCADE);
    let r_quota = ctx.cap_revoke(CAP_FAULT_PROBE_QUOTA, sqe_flags::FORCE_CASCADE);

    run_result?;
    cairn_check!(
        matches!(r_probe, Ok(n) if n >= 1),
        "revoking fault-probe domain failed"
    );
    cairn_check!(
        matches!(r_quota, Ok(n) if n >= 1),
        "revoking fault-probe quota failed"
    );
    Ok(())
}

fn test_dag_park_wait_and_deadlock_watchdog(
    ctx: &mut TestCtx<'_>,
    env: DiscoveredEnv,
) -> Result<(), &'static str> {
    let probe_mod = env
        .fault_probe_mod_idx
        .ok_or("fault-probe boot module index unavailable")?;

    let qa = ctx
        .quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_DAG_QUOTA_A)
        .map_err(|_| "splitting DAG quota A failed")?;
    cairn_check_eq!(qa, CAP_DAG_QUOTA_A, "unexpected DAG quota A slot");

    let qb = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_DAG_QUOTA_B) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(CAP_DAG_QUOTA_A, sqe_flags::FORCE_CASCADE);
            return Err("splitting DAG quota B failed");
        }
    };
    cairn_check_eq!(qb, CAP_DAG_QUOTA_B, "unexpected DAG quota B slot");

    let dom_a = match ctx.domain_spawn_elf(
        0,
        probe_mod,
        CAP_DAG_QUOTA_A,
        TrustTier::User,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(CAP_DAG_QUOTA_A, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_DAG_QUOTA_B, sqe_flags::FORCE_CASCADE);
            return Err("OP_DOMAIN_SPAWN_ELF(dag dom_a) failed");
        }
    };

    let dom_b = match ctx.domain_spawn_elf(
        0,
        probe_mod,
        CAP_DAG_QUOTA_B,
        TrustTier::User,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(dom_a, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_DAG_QUOTA_A, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_DAG_QUOTA_B, sqe_flags::FORCE_CASCADE);
            return Err("OP_DOMAIN_SPAWN_ELF(dag dom_b) failed");
        }
    };

    let check_result: Result<(), &'static str> = (|| {
        // (a) Static O(1) trust-tier inversion: System waiting on User MUST return ERR_PERM.
        let inv = ctx.park_wait_target(CapId::SELF_DOMAIN, dom_a);
        cairn_check_eq!(
            inv,
            Err(errno::ERR_PERM),
            "System waiting on User must fail with ERR_PERM"
        );

        // (b) Legal downward wait: User waiting on System succeeds, then clear with INVALID.
        ctx.park_wait_target(dom_a, CapId::SELF_DOMAIN)
            .map_err(|_| "legal User -> System park_wait_target failed")?;
        ctx.park_wait_target(dom_a, CapId::INVALID)
            .map_err(|_| "clearing dom_a park_wait_target failed")?;

        // (c) Self-wait cycle: dom_a waiting on dom_a MUST return ERR_DEADLOCK.
        let self_wait = ctx.park_wait_target(dom_a, dom_a);
        cairn_check_eq!(
            self_wait,
            Err(errno::ERR_DEADLOCK),
            "self-wait must fail with ERR_DEADLOCK"
        );

        // (d) Same-tier cycle watchdog: dom_a -> dom_b succeeds, then dom_b -> dom_a fails ERR_DEADLOCK.
        ctx.park_wait_target(dom_a, dom_b)
            .map_err(|_| "same-tier acyclic dom_a -> dom_b failed")?;
        let cycle = ctx.park_wait_target(dom_b, dom_a);
        cairn_check_eq!(
            cycle,
            Err(errno::ERR_DEADLOCK),
            "same-tier cycle dom_b -> dom_a must fail with ERR_DEADLOCK"
        );
        let _ = ctx.park_wait_target(dom_a, CapId::INVALID);
        Ok(())
    })();

    let r_a = ctx.cap_revoke(dom_a, sqe_flags::FORCE_CASCADE);
    let r_b = ctx.cap_revoke(dom_b, sqe_flags::FORCE_CASCADE);
    let r_qa = ctx.cap_revoke(CAP_DAG_QUOTA_A, sqe_flags::FORCE_CASCADE);
    let r_qb = ctx.cap_revoke(CAP_DAG_QUOTA_B, sqe_flags::FORCE_CASCADE);

    check_result?;
    cairn_check!(matches!(r_a, Ok(n) if n >= 1), "revoking dom_a failed");
    cairn_check!(matches!(r_b, Ok(n) if n >= 1), "revoking dom_b failed");
    cairn_check!(matches!(r_qa, Ok(n) if n >= 1), "revoking DAG quota A failed");
    cairn_check!(matches!(r_qb, Ok(n) if n >= 1), "revoking DAG quota B failed");
    Ok(())
}

fn test_telemetry_flight_recorder_and_ring_tap(
    ctx: &mut TestCtx<'_>,
) -> Result<(), &'static str> {
    ctx.telemetry_map(CapId::SELF_DOMAIN, INIT_TELEMETRY_VA)
        .map_err(|_| "OP_TELEMETRY_MAP(SELF_DOMAIN) failed")?;
    ctx.flight_recorder_map(CapId::SELF_DOMAIN, INIT_FLIGHT_RECORDER_VA)
        .map_err(|_| "OP_FLIGHT_RECORDER_MAP(SELF_DOMAIN) failed")?;

    let telem = unsafe { &*(INIT_TELEMETRY_VA as *const DomainTelemetry) };
    cairn_check_eq!(
        telem.domain_id.load(Ordering::Acquire),
        1,
        "expected init telemetry domain_id == 1"
    );
    cairn_check!(
        telem.ring_enters.load(Ordering::Acquire) > 0,
        "expected init telemetry ring_enters > 0"
    );
    cairn_check!(
        telem.sqes_processed.load(Ordering::Acquire) > 0,
        "expected init telemetry sqes_processed > 0"
    );

    let flight = unsafe { &*(INIT_FLIGHT_RECORDER_VA as *const FlightRecorderPage) };
    cairn_check!(
        flight.write_seq.load(Ordering::Acquire) > 0,
        "expected flight recorder write_seq > 0"
    );
    let mut cursor = 0u64;
    let mut valid_records = 0u32;
    while let Some((rec, _dropped)) = flight.read_next(&mut cursor) {
        if rec.event_kind != 0 {
            valid_records += 1;
        }
    }
    cairn_check!(
        valid_records > 0,
        "expected >= 1 valid non-zero FlightRecord from read_next"
    );

    // Strict 1:1 mode ring tap attach on IPC_PAIR_GROUP (created by test 4).
    ctx.ring_tap_attach(IPC_PAIR_GROUP, RING_TAP_BASE_VA, 0)
        .map_err(|_| "OP_RING_TAP_ATTACH(strict) failed")?;

    // Probe all 4 mapped tap pages (0x0410_0000..0x0410_4000) to confirm RO/RW readability.
    for page in 0..4usize {
        let ptr = (RING_TAP_BASE_VA as usize + page * PAGE_SIZE) as *const u32;
        let word = unsafe { core::ptr::read_volatile(ptr) };
        let _ = black_box(word);
    }

    ctx.ring_tap_detach(IPC_PAIR_GROUP)
        .map_err(|_| "OP_RING_TAP_DETACH(strict) failed")?;

    // Explicit RESYNC_COUNTERS mode ring tap attach + detach.
    ctx.ring_tap_attach(IPC_PAIR_GROUP, RING_TAP_BASE_VA, sqe_flags::TAP_RESYNC_MODE)
        .map_err(|_| "OP_RING_TAP_ATTACH(TAP_RESYNC_MODE) failed")?;
    ctx.ring_tap_detach(IPC_PAIR_GROUP)
        .map_err(|_| "OP_RING_TAP_DETACH(TAP_RESYNC_MODE) failed")?;

    Ok(())
}

fn test_pcie_iommu_and_virtio_blk_dma(
    ctx: &mut TestCtx<'_>,
    env: DiscoveredEnv,
) -> Result<(), &'static str> {
    let pci0 = ctx
        .pci_enum_info(0, pci_query::IDENTITY, 0)
        .map_err(|_| "OP_PCI_ENUM_INFO(0, IDENTITY) failed")?;
    cairn_check!(pci0.result > 0, "expected >= 1 PCIe device from userspace");

    let blk_mod = env
        .virtio_blk_mod_idx
        .ok_or("virtio-blk boot module index unavailable")?;

    let bq = ctx
        .quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_VIRTIO_BLK_QUOTA,
        )
        .map_err(|_| "splitting virtio-blk child quota failed")?;
    cairn_check_eq!(bq, CAP_VIRTIO_BLK_QUOTA, "unexpected virtio-blk quota slot");

    let blk_cap = match ctx.domain_spawn_elf(
        0,
        blk_mod,
        CAP_VIRTIO_BLK_QUOTA,
        TrustTier::System,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(CAP_VIRTIO_BLK_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err("OP_DOMAIN_SPAWN_ELF(virtio-blk) failed");
        }
    };

    let mut blk_done = false;
    let mut run_err: Option<&'static str> = None;

    for _ in 0..MAX_DRIVER_POLL_ITERS {
        match ctx.inspect_domain(blk_cap) {
            Ok(info) => {
                if info.state == domain_state::FAULTED {
                    run_err = Some("virtio-blk domain faulted");
                    break;
                }
                if (info.last_nop_user_data & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                    run_err = Some("virtio-blk emitted failure marker");
                    break;
                }
                if info.last_nop_user_data == VIRTIO_BLK_SUCCESS_MARKER {
                    blk_done = true;
                    break;
                }
            }
            Err(_) => {
                run_err = Some("OP_INSPECT(virtio-blk) failed");
                break;
            }
        }
        let _ = ctx.sys().yield_now();
    }

    let r_blk = ctx.cap_revoke(blk_cap, sqe_flags::FORCE_CASCADE);
    let r_bq = ctx.cap_revoke(CAP_VIRTIO_BLK_QUOTA, sqe_flags::FORCE_CASCADE);

    if let Some(err) = run_err {
        return Err(err);
    }
    cairn_check!(blk_done, "timed out waiting for virtio-blk completion marker");
    cairn_check!(
        matches!(r_blk, Ok(n) if n >= 1),
        "revoking virtio-blk domain failed"
    );
    cairn_check!(
        matches!(r_bq, Ok(n) if n >= 1),
        "revoking virtio-blk quota failed"
    );
    Ok(())
}

fn test_cairn_std_async_and_linear_slab(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    // 1. Linear SlabPool + SlabLease over init's BufferSlab (slot 0 reserved for console -> slot 1 free).
    let pool = cairn_std::SlabPool::with_reserved_slots(ctx.slab(), 1);
    cairn_check!(pool.capacity() >= 1, "expected SlabPool capacity >= 1");

    {
        let mut lease = pool
            .try_acquire()
            .ok_or("SlabPool::try_acquire returned None")?;
        cairn_check_eq!(lease.slot_idx(), 1, "expected non-reserved slot 1");

        const PAYLOAD: &[u8] = b"cairn-std-linear-slab-ok";
        cairn_check!(
            lease.write_bytes(0, PAYLOAD),
            "SlabLease::write_bytes failed"
        );
        let mut readback = [0u8; 24];
        cairn_check!(
            lease.read_bytes(0, &mut readback),
            "SlabLease::read_bytes failed"
        );
        cairn_check_eq!(
            &readback[..],
            PAYLOAD,
            "SlabLease readback mismatch"
        );

        // Standalone init has 2 slots total (slot 0 reserved), so pool must now be empty.
        cairn_check!(
            pool.try_acquire().is_none(),
            "expected SlabPool to be exhausted while slot 1 is leased"
        );
    }

    // Dropping lease must automatically reclaim slot 1.
    let reclaimed = pool.try_acquire();
    cairn_check!(
        reclaimed.is_some(),
        "expected SlabLease drop to automatically reclaim slot"
    );
    drop(reclaimed);

    // 2. Compile-time phantom-typed capability attenuation.
    let quota_cap: cairn_std::Cap<cairn_std::MemoryQuota, { cap_rights::READ | cap_rights::GRANT }> =
        unsafe { cairn_std::Cap::from_raw(CapId::SELF_QUOTA) };
    let ro_cap: cairn_std::Cap<cairn_std::MemoryQuota, { cap_rights::READ }> =
        quota_cap.attenuate::<{ cap_rights::READ }>();
    cairn_check_eq!(ro_cap.id(), CapId::SELF_QUOTA, "attenuated CapId mismatch");
    cairn_check_eq!(
        ro_cap.rights(),
        cap_rights::READ,
        "attenuated Cap rights mismatch"
    );

    // 3. Zero-allocation bare-metal async/await Executor + join2 + yield_once.
    let mut exec = cairn_std::Executor::<4>::new();
    let fut_a = async {
        let mut v = 17u32;
        cairn_std::yield_once().await;
        v += 25;
        v
    };
    let fut_b = async {
        cairn_std::yield_once().await;
        cairn_std::yield_once().await;
        0xCA1Au32
    };
    let (a, b) = exec.block_on(cairn_std::join2(fut_a, fut_b));
    cairn_check_eq!(a, 42, "async join2 fut_a mismatch");
    cairn_check_eq!(b, 0xCA1A, "async join2 fut_b mismatch");
    cairn_check!(exec.poll_count() >= 3, "expected executor poll_count >= 3");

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

    suite.run("op_fault_demand_zero_and_pager_ring", |ctx| {
        test_op_fault_demand_zero_and_pager_ring(ctx, env)
    });
    suite.run("dag_park_wait_and_deadlock_watchdog", |ctx| {
        test_dag_park_wait_and_deadlock_watchdog(ctx, env)
    });
    suite.run("telemetry_flight_recorder_and_ring_tap", |ctx| {
        test_telemetry_flight_recorder_and_ring_tap(ctx)
    });
    suite.run("pcie_iommu_and_virtio_blk_dma", |ctx| {
        test_pcie_iommu_and_virtio_blk_dma(ctx, env)
    });
    suite.run("cairn_std_async_and_linear_slab", |ctx| {
        test_cairn_std_async_and_linear_slab(ctx)
    });

    suite.finish()
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
