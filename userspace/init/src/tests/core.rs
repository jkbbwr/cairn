//! Core kernel primitive, capability, IPC, fault/DAG, telemetry, SMP/FPU/TLS,
//! BufferSlab/QSBR/VA hardening, and IRQ/kmsg/logd integration tests.

use alloc::format;
use core::hint::{black_box, spin_loop};
use core::ptr;
use core::sync::atomic::Ordering;

use cairn_abi::kmsg::{cpu_role, kmsg_level};
use cairn_abi::{CLOCK_VDSO_MAGIC, ClockVdsoPage, hwcap};
use cairn_rt::sqe_clock_vdso_map;
use cairn_fs::VirtioBlkDriver;
use cairn_log::{RotatingLogger, RotationPolicy};
use cairn_std::TarArchive;
use cairn_store::CairnStore;
use cairn_test::{
    CapId, DomainTelemetry, FlightRecorderPage, PAGE_SIZE, Sqe, TestCtx, TrustTier,
    boot_module_id, cairn_check, cairn_check_eq, cap_rights, cqe_flags, domain_state, enter_flags,
    errno, fault_reply, opcode, ring_enter, spawn_role, sqe_anon_range_add, sqe_cap_revoke,
    sqe_flags,
};

use super::{DiscoveredEnv, spawn_elf_from_initrd};
use crate::supervisor::{
    create_endpoint, create_producer_ring, ensure_dma_buffer_at, ensure_kmsg_mapped,
    ensure_sys_telemetry_mapped, unmap_peer_ring,
};
use crate::{
    BLK_SVC_RING_VA, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA, CAP_CDT_CHILD, CAP_CDT_GRANDCHILD,
    CAP_CDT_PARENT, CAP_CDT_SCRATCH, CAP_DAG_QUOTA_A, CAP_DAG_QUOTA_B, CAP_ESCROW_RECV_SLOT,
    CAP_FAULT_PROBE_QUOTA, CAP_PING_QUOTA, CAP_PONG_QUOTA, CAP_QSBR_CHURN_QUOTA,
    CAP_QUOTA_OVERFLOW, CAP_QUOTA_SMALL, CAP_SMP_PROBE_A_QUOTA, CAP_SMP_PROBE_B_QUOTA,
    CHILD_DOMAIN_QUOTA_BYTES, FAIL_MARKER_MASK, FAIL_MARKER_PREFIX, FAULT_PROBE_PAGER_VA,
    FAULT_PROBE_SUCCESS_MARKER, INIT_FLIGHT_RECORDER_VA, INIT_TELEMETRY_VA, MAX_BOOT_MODULES,
    MAX_FAULT_POLL_ITERS, MAX_IPC_POLL_ITERS, MAX_SQPOLL_SPIN_ITERS, PAGER_COOKIE,
    PING_SUCCESS_MARKER, PONG_SUCCESS_MARKER, PROBE_TELEMETRY_VA, RING_TAP_BASE_VA,
    SMP_PROBE_SUCCESS_MARKER, SQPOLL_BATCH_LEN, SQPOLL_UD_BASE, TEST_SLAB_VA, bump_ud,
    submit_checked,
};

pub(super) fn test_sys_info_and_boot_modules(
    ctx: &mut TestCtx<'_>,
    env: &mut DiscoveredEnv,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let cpu_info = ctx
        .sys_info_cpus_and_frames()
        .map_err(|_| "OP_SYS_INFO(0) failed")?;
    cairn_check!(cpu_info.online_cpus >= 4, "expected online_cpus >= 4 (-smp 4)");
    cairn_check!(cpu_info.total_frames > 0, "expected total_frames > 0");
    env.online_cpus = cpu_info.online_cpus;

    let free_info = ctx
        .sys_info_free_and_sqpoll()
        .map_err(|_| "OP_SYS_INFO(1) failed")?;
    cairn_check!(free_info.free_frames > 0, "expected free_frames > 0");

    let (_boot_mode, _iommu, _clock) = ctx
        .sys_info_boot_mode()
        .map_err(|_| "OP_SYS_INFO(3) failed")?;

    let mut found_initrd = false;
    for idx in 0..MAX_BOOT_MODULES {
        match ctx.boot_module_info(idx) {
            Ok(info) => {
                cairn_check!(info.size_bytes > 0, "boot module size must be > 0");
                if info.module_id == boot_module_id::INITRD {
                    found_initrd = true;
                }
            }
            Err(errno::ERR_INVAL) => break,
            Err(_) => return Err("OP_BOOT_MODULE_INFO returned unexpected error"),
        }
    }

    cairn_check!(found_initrd, "initrd.tar boot module not found");
    cairn_check!(!archive.as_bytes().is_empty(), "initrd.tar not mapped");

    for required in [
        "boot.tree",
        "ping",
        "pong",
        "fault-probe",
        "virtio-blk",
        "blk-svc",
        "tty-svc",
        "net-svc",
        "smp-probe",
        "broker-svc",
        "dmesg",
        "top",
        "lspci",
        "edit",
        "httpd",
        "sshd",
        "sh",
        "store-svc",
        "vault-svc",
        "pty-svc",
        "usb-svc",
        "hid-svc",
        "time-svc",
        "log-svc",
        "session-svc",
        "crash-svc",
        "dns-svc",
        "dev-svc",
        "ssh",
        "curl",
        "nc",
        "dig",
        "tar",
        "hexdump",
        "hello-c",
        "hello-cpp",
        "hello-zig",
        "python",
    ] {
        let data = archive.find(required);
        cairn_check!(
            matches!(data, Some(b) if !b.is_empty()),
            "required initrd.tar member missing or empty"
        );
    }
    Ok(())
}

pub(super) fn test_quota_split_and_oom_denial(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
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

pub(super) fn test_cdt_mint_attenuation_and_cascade_revoke(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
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

    let total_revoked = ctx
        .cap_revoke(CAP_CDT_PARENT, sqe_flags::FORCE_CASCADE)
        .map_err(|_| "OP_CAP_REVOKE on CDT parent failed")?;
    cairn_check!(total_revoked >= 3, "expected total_revoked >= 3");

    let stale_use = ctx.cap_mint(CAP_CDT_GRANDCHILD, cap_rights::READ, CAP_CDT_SCRATCH);
    cairn_check!(
        matches!(stale_use, Err(errno::ERR_BADCAP | errno::ERR_REVOKED)),
        "revoked grandchild must return ERR_BADCAP or ERR_REVOKED"
    );
    Ok(())
}

pub(super) fn test_zero_copy_spsc_ipc_ping_pong(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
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

    let (ep_cap, _ep_id) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        create_endpoint(sys, next_ud).map_err(|_| "OP_ENDPOINT_CREATE(ping-pong) failed")?
    };

    let ping_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "ping.elf",
        CAP_PING_QUOTA,
        TrustTier::User,
        ep_cap,
        spawn_role::IPC_PRODUCER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_PING_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_PONG_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err(e);
        }
    };

    let pong_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "pong.elf",
        CAP_PONG_QUOTA,
        TrustTier::User,
        ep_cap,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(ping_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_PING_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_PONG_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err(e);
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

    let r_ping = ctx.cap_revoke(ping_cap, sqe_flags::FORCE_CASCADE);
    let r_pong = ctx.cap_revoke(pong_cap, sqe_flags::FORCE_CASCADE);
    let r_ep = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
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
        matches!(r_ep, Ok(n) if n >= 1),
        "revoking ping-pong endpoint failed"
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

pub(super) fn test_sqpoll_zero_trap_batch(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    ctx.sqpoll_enable()
        .map_err(|_| "OP_SQPOLL_ENABLE failed on SMP system")?;

    let _ = ctx.sys().drain_cq(|_| {});

    for i in 0..SQPOLL_BATCH_LEN {
        let ud = SQPOLL_UD_BASE + (i as u64);
        ctx.sys()
            .push_sqe(Sqe::nop(ud))
            .map_err(|_| "System SQ full while staging SQPOLL batch")?;
    }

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

pub(super) fn test_op_fault_demand_zero_and_pager_ring(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let fq = ctx
        .quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_FAULT_PROBE_QUOTA,
        )
        .map_err(|_| "splitting fault-probe child quota failed")?;
    cairn_check_eq!(fq, CAP_FAULT_PROBE_QUOTA, "unexpected fault-probe quota slot");

    let probe_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "fault-probe.elf",
        CAP_FAULT_PROBE_QUOTA,
        TrustTier::User,
        CapId::INVALID,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_FAULT_PROBE_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err(e);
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

pub(super) fn test_dag_park_wait_and_deadlock_watchdog(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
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

    let dom_a = match spawn_elf_from_initrd(
        ctx,
        archive,
        "fault-probe.elf",
        CAP_DAG_QUOTA_A,
        TrustTier::User,
        CapId::INVALID,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_DAG_QUOTA_A, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_DAG_QUOTA_B, sqe_flags::FORCE_CASCADE);
            return Err(e);
        }
    };

    let dom_b = match spawn_elf_from_initrd(
        ctx,
        archive,
        "fault-probe.elf",
        CAP_DAG_QUOTA_B,
        TrustTier::User,
        CapId::INVALID,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(dom_a, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_DAG_QUOTA_A, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_DAG_QUOTA_B, sqe_flags::FORCE_CASCADE);
            return Err(e);
        }
    };

    let check_result: Result<(), &'static str> = (|| {
        let inv = ctx.park_wait_target(CapId::SELF_DOMAIN, dom_a);
        cairn_check_eq!(
            inv,
            Err(errno::ERR_PERM),
            "System waiting on User must fail with ERR_PERM"
        );

        ctx.park_wait_target(dom_a, CapId::SELF_DOMAIN)
            .map_err(|_| "legal User -> System park_wait_target failed")?;
        ctx.park_wait_target(dom_a, CapId::INVALID)
            .map_err(|_| "clearing dom_a park_wait_target failed")?;

        let self_wait = ctx.park_wait_target(dom_a, dom_a);
        cairn_check_eq!(
            self_wait,
            Err(errno::ERR_DEADLOCK),
            "self-wait must fail with ERR_DEADLOCK"
        );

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

pub(super) fn test_telemetry_flight_recorder_and_ring_tap(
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

    let (_prod, _slab, db_cap, ep_cap, _ep_id) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        create_producer_ring(sys, next_ud, BLK_SVC_RING_VA)
            .map_err(|_| "create_producer_ring(ring_tap test) failed")?
    };

    let tap_res: Result<(), &'static str> = (|| {
        ctx.ring_tap_attach(ep_cap, RING_TAP_BASE_VA, 0)
            .map_err(|_| "OP_RING_TAP_ATTACH(strict) failed")?;

        for page in 0..4usize {
            let ptr = (RING_TAP_BASE_VA as usize + page * PAGE_SIZE) as *const u32;
            let word = unsafe { core::ptr::read_volatile(ptr) };
            let _ = black_box(word);
        }

        ctx.ring_tap_detach(ep_cap)
            .map_err(|_| "OP_RING_TAP_DETACH(strict) failed")?;

        ctx.ring_tap_attach(ep_cap, RING_TAP_BASE_VA, sqe_flags::TAP_RESYNC_MODE)
            .map_err(|_| "OP_RING_TAP_ATTACH(TAP_RESYNC_MODE) failed")?;
        ctx.ring_tap_detach(ep_cap)
            .map_err(|_| "OP_RING_TAP_DETACH(TAP_RESYNC_MODE) failed")?;
        Ok(())
    })();

    let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        unmap_peer_ring(sys, next_ud, BLK_SVC_RING_VA);
    }
    tap_res?;

    // Verify revoked Endpoint capability is rejected by OP_RING_TAP_ATTACH.
    cairn_check!(
        ctx.ring_tap_attach(ep_cap, RING_TAP_BASE_VA, 0).is_err(),
        "OP_RING_TAP_ATTACH on revoked Endpoint must fail"
    );

    Ok(())
}

pub(super) fn test_cairn_std_async_and_linear_slab(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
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
        cairn_check_eq!(&readback[..], PAYLOAD, "SlabLease readback mismatch");

        cairn_check!(
            pool.try_acquire().is_none(),
            "expected SlabPool to be exhausted while slot 1 is leased"
        );
    }

    let reclaimed = pool.try_acquire();
    cairn_check!(
        reclaimed.is_some(),
        "expected SlabLease drop to automatically reclaim slot"
    );
    drop(reclaimed);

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

/// Verifies bare-metal `mem_fast` (`memcpy` / `memmove` / `memset`) across aligned and
/// misaligned source/destination offsets, lengths `0..160`, and overlapping forward/backward moves.
fn verify_fast_mem_parity() -> Result<(), &'static str> {
    let mut src = [0u8; 256];
    for (i, b) in src.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(13);
    }

    let mut dst = [0u8; 256];
    for src_off in [0usize, 1, 3, 7, 8, 15] {
        for dst_off in [0usize, 1, 2, 5, 8, 13] {
            for len in [0usize, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 65, 95, 127, 137] {
                dst.fill(0xA5);
                let d_ptr = black_box(dst[dst_off..dst_off + len].as_mut_ptr());
                let s_ptr = black_box(src[src_off..src_off + len].as_ptr());
                unsafe {
                    ptr::copy_nonoverlapping(s_ptr, d_ptr, black_box(len));
                }
                cairn_check_eq!(
                    &dst[dst_off..dst_off + len],
                    &src[src_off..src_off + len],
                    "fast memcpy mismatch across alignment/size matrix"
                );
                if dst_off > 0 {
                    cairn_check_eq!(dst[dst_off - 1], 0xA5, "memcpy underflowed dst");
                }
                cairn_check_eq!(dst[dst_off + len], 0xA5, "memcpy overflowed dst");
            }
        }
    }

    // Overlapping forward & backward memmove across 1..140 bytes.
    for len in [0usize, 1, 7, 15, 31, 64, 65, 131] {
        for shift in [1usize, 3, 8, 17] {
            let mut buf = src;
            let mut expected = src;
            for i in (0..len).rev() {
                expected[16 + shift + i] = expected[16 + i];
            }
            unsafe {
                ptr::copy(
                    black_box(buf.as_ptr().add(16)),
                    black_box(buf.as_mut_ptr().add(16 + shift)),
                    black_box(len),
                );
            }
            cairn_check_eq!(&buf[..], &expected[..], "fast backward memmove mismatch");

            let mut buf2 = src;
            let mut expected2 = src;
            for i in 0..len {
                expected2[16 + i] = expected2[16 + shift + i];
            }
            unsafe {
                ptr::copy(
                    black_box(buf2.as_ptr().add(16 + shift)),
                    black_box(buf2.as_mut_ptr().add(16)),
                    black_box(len),
                );
            }
            cairn_check_eq!(&buf2[..], &expected2[..], "fast forward memmove mismatch");
        }
    }

    // Fast memset across offsets and sizes.
    for off in [0usize, 1, 3, 7, 8, 15] {
        for len in [0usize, 1, 7, 8, 15, 16, 31, 32, 63, 64, 65, 133] {
            dst.fill(0x5A);
            unsafe {
                ptr::write_bytes(
                    black_box(dst.as_mut_ptr().add(off)),
                    black_box(0x3C),
                    black_box(len),
                );
            }
            for &b in &dst[off..off + len] {
                cairn_check_eq!(b, 0x3C, "fast memset byte mismatch");
            }
            if off > 0 {
                cairn_check_eq!(dst[off - 1], 0x5A, "memset underflowed dst");
            }
            cairn_check_eq!(dst[off + len], 0x5A, "memset overflowed dst");
        }
    }

    Ok(())
}

/// Validates `ClockVdsoPage::hwcap` arch cleanliness and, whenever hardware advertises
/// RVV / SVE / AVX-512F, executes a live lazy-activation + `YIELD` + register-preservation probe.
fn verify_hwcap_and_vector_probe(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    let (sys, next_ud) = ctx.sys_and_next_ud();
    let cqe = sys
        .submit_sync(sqe_clock_vdso_map(0, bump_ud(next_ud)))
        .map_err(|_| "OP_CLOCK_VDSO_MAP failed")?;
    cairn_check!(
        cqe.result >= 0 && cqe.aux64 != 0,
        "OP_CLOCK_VDSO_MAP returned invalid VA"
    );
    let page = unsafe { &*(cqe.aux64 as *const ClockVdsoPage) };
    cairn_check_eq!(page.magic, CLOCK_VDSO_MAGIC, "ClockVdsoPage magic mismatch");
    let cap = page.hwcap;

    #[cfg(target_arch = "aarch64")]
    {
        cairn_check!(
            (cap & hwcap::AARCH64_NEON) != 0,
            "aarch64 hwcap must advertise AARCH64_NEON"
        );
        cairn_check!(
            (cap & 0xFFFF) == 0 && (cap >> 32) == 0,
            "aarch64 hwcap must not set x86/riscv bits"
        );
        if (cap & hwcap::AARCH64_SVE) != 0 {
            let pat: u64 = 0x1122_3344_5566_7788;
            let lo: u64;
            let hi: u64;
            let cnt: u64;
            unsafe {
                core::arch::asm!(
                    ".arch_extension sve",
                    "dup z1.d, {pat}",
                    "ptrue p1.d",
                    "svc #0",
                    "fmov {lo}, d1",
                    "ext z1.b, z1.b, z1.b, #16",
                    "fmov {hi}, d1",
                    "cntp {cnt}, p1, p1.d",
                    ".arch_extension nosve",
                    pat = in(reg) pat,
                    lo = lateout(reg) lo,
                    hi = lateout(reg) hi,
                    cnt = lateout(reg) cnt,
                    inout("x0") enter_flags::YIELD => _,
                    in("x1") 0u64,
                    in("x2") 0u64,
                    lateout("d1") _,
                    options(nostack),
                );
            }
            cairn_check_eq!(lo, pat, "SVE low lane corrupted across YIELD");
            cairn_check_eq!(hi, pat, "SVE high lane corrupted across YIELD");
            cairn_check!(cnt >= 2, "SVE predicate p1 corrupted across YIELD");
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        cairn_check!(
            (cap >> 16) == 0,
            "x86_64 hwcap must not set aarch64/riscv bits"
        );
        if (cap & hwcap::X86_AVX512F) != 0 {
            let pat: u64 = 0x5566_7788_99AA_BBCC;
            let kpat: u32 = 0xA5;
            let out: u64;
            let kout: u32;
            unsafe {
                core::arch::asm!(
                    "kmovw k1, {kpat:e}",
                    "vpbroadcastq zmm16, {pat}",
                    "syscall",
                    "kmovw {kout:e}, k1",
                    "vmovq {out}, xmm16",
                    pat = in(reg) pat,
                    kpat = in(reg) kpat,
                    out = lateout(reg) out,
                    kout = lateout(reg) kout,
                    in("rdi") enter_flags::YIELD,
                    in("rsi") 0u64,
                    in("rdx") 0u64,
                    lateout("rax") _,
                    lateout("rcx") _,
                    lateout("r11") _,
                    options(nostack),
                );
            }
            cairn_check_eq!(out, pat, "AVX-512 zmm16 corrupted across YIELD");
            cairn_check_eq!(kout, kpat, "AVX-512 opmask k1 corrupted across YIELD");
        }
    }

    #[cfg(target_arch = "riscv64")]
    {
        cairn_check!(
            (cap & 0xFFFF_FFFF) == 0,
            "riscv64 hwcap must not set x86/aarch64 bits"
        );
        if (cap & hwcap::RISCV_RVV) != 0 {
            let pat: u64 = 0xCAFE_0123_4567_89AB;
            let vl_before: u64;
            let vl_after: u64;
            let out: u64;
            unsafe {
                core::arch::asm!(
                    ".option push",
                    ".option arch, +v",
                    "vsetvli {vl_before}, zero, e64, m1, ta, ma",
                    "vmv.v.x v1, {pat}",
                    "ecall",
                    "csrr {vl_after}, 0xC20",
                    "vmv.x.s {out}, v1",
                    ".option pop",
                    pat = in(reg) pat,
                    vl_before = lateout(reg) vl_before,
                    vl_after = lateout(reg) vl_after,
                    out = lateout(reg) out,
                    inout("a0") enter_flags::YIELD => _,
                    in("a1") 0u64,
                    in("a2") 0u64,
                    options(nostack),
                );
            }
            cairn_check!(vl_before >= 2, "RVV vsetvli returned vl < 2");
            cairn_check_eq!(vl_after, vl_before, "RVV vl CSR corrupted across YIELD");
            cairn_check_eq!(out, pat, "RVV v1 register corrupted across YIELD");
        }
    }

    Ok(())
}

pub(super) fn test_fpu_simd_and_tls_isolation_and_multi_vcore_smp(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    verify_fast_mem_parity()?;
    verify_hwcap_and_vector_probe(ctx)?;
    let qa = ctx
        .quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_SMP_PROBE_A_QUOTA,
        )
        .map_err(|_| "splitting smp-probe A quota failed")?;
    cairn_check_eq!(qa, CAP_SMP_PROBE_A_QUOTA, "unexpected smp-probe A quota slot");

    let qb = match ctx.quota_split(
        CapId::SELF_QUOTA,
        CHILD_DOMAIN_QUOTA_BYTES,
        CAP_SMP_PROBE_B_QUOTA,
    ) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(CAP_SMP_PROBE_A_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err("splitting smp-probe B quota failed");
        }
    };
    cairn_check_eq!(qb, CAP_SMP_PROBE_B_QUOTA, "unexpected smp-probe B quota slot");

    let probe_a = match spawn_elf_from_initrd(
        ctx,
        archive,
        "smp-probe.elf",
        CAP_SMP_PROBE_A_QUOTA,
        TrustTier::User,
        CapId::INVALID,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_SMP_PROBE_A_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_SMP_PROBE_B_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err(e);
        }
    };

    let probe_b = match spawn_elf_from_initrd(
        ctx,
        archive,
        "smp-probe.elf",
        CAP_SMP_PROBE_B_QUOTA,
        TrustTier::User,
        CapId::INVALID,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(probe_a, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_SMP_PROBE_A_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_SMP_PROBE_B_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err(e);
        }
    };

    let mut a_done = false;
    let mut b_done = false;
    let mut run_err: Option<&'static str> = None;

    for _ in 0..MAX_IPC_POLL_ITERS {
        if !a_done {
            match ctx.inspect_domain(probe_a) {
                Ok(info) => {
                    if info.state == domain_state::FAULTED {
                        run_err = Some("smp-probe A faulted");
                        break;
                    }
                    if (info.last_nop_user_data & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                        run_err = Some("smp-probe A emitted failure marker");
                        break;
                    }
                    if info.last_nop_user_data == SMP_PROBE_SUCCESS_MARKER {
                        a_done = true;
                    }
                }
                Err(_) => {
                    run_err = Some("OP_INSPECT(smp-probe A) failed");
                    break;
                }
            }
        }

        if !b_done {
            match ctx.inspect_domain(probe_b) {
                Ok(info) => {
                    if info.state == domain_state::FAULTED {
                        run_err = Some("smp-probe B faulted");
                        break;
                    }
                    if (info.last_nop_user_data & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                        run_err = Some("smp-probe B emitted failure marker");
                        break;
                    }
                    if info.last_nop_user_data == SMP_PROBE_SUCCESS_MARKER {
                        b_done = true;
                    }
                }
                Err(_) => {
                    run_err = Some("OP_INSPECT(smp-probe B) failed");
                    break;
                }
            }
        }

        if a_done && b_done {
            break;
        }
        let _ = ctx.sys().yield_now();
    }

    let r_a = ctx.cap_revoke(probe_a, sqe_flags::FORCE_CASCADE);
    let r_b = ctx.cap_revoke(probe_b, sqe_flags::FORCE_CASCADE);
    let r_qa = ctx.cap_revoke(CAP_SMP_PROBE_A_QUOTA, sqe_flags::FORCE_CASCADE);
    let r_qb = ctx.cap_revoke(CAP_SMP_PROBE_B_QUOTA, sqe_flags::FORCE_CASCADE);

    if let Some(err) = run_err {
        return Err(err);
    }
    cairn_check!(a_done, "timed out waiting for smp-probe A completion marker");
    cairn_check!(b_done, "timed out waiting for smp-probe B completion marker");
    cairn_check!(matches!(r_a, Ok(n) if n >= 1), "revoking smp-probe A failed");
    cairn_check!(matches!(r_b, Ok(n) if n >= 1), "revoking smp-probe B failed");
    cairn_check!(
        matches!(r_qa, Ok(n) if n >= 1),
        "revoking smp-probe A quota failed"
    );
    cairn_check!(
        matches!(r_qb, Ok(n) if n >= 1),
        "revoking smp-probe B quota failed"
    );
    Ok(())
}

pub(super) fn test_first_class_slab_qsbr_reclaim_and_va_hardening(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    // 1. Higher-half VA bounds hardening on kernel mapping opcodes.
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        let bad_anon = submit_checked(
            sys,
            sqe_anon_range_add(
                CapId::SELF_DOMAIN,
                0xFFFF_8000_0000_0000,
                PAGE_SIZE as u64,
                bump_ud(next_ud),
            ),
        );
        cairn_check_eq!(
            bad_anon,
            Err(errno::ERR_INVAL),
            "higher-half OP_ANON_RANGE_ADD must return ERR_INVAL"
        );

        let bad_kmsg = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_KMSG_MAP,
                user_data: bump_ud(next_ud),
                args: [0xFFFF_8000_0000_0000, 0, 0, 0],
                ..Sqe::default()
            },
        );
        cairn_check_eq!(
            bad_kmsg,
            Err(errno::ERR_INVAL),
            "higher-half OP_KMSG_MAP must return ERR_INVAL"
        );

        let bad_telem = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_SYS_TELEMETRY_MAP,
                user_data: bump_ud(next_ud),
                args: [0x0000_8000_0000_0000, 0, 0, 0],
                ..Sqe::default()
            },
        );
        cairn_check_eq!(
            bad_telem,
            Err(errno::ERR_INVAL),
            "out-of-range OP_SYS_TELEMETRY_MAP must return ERR_INVAL"
        );
    }

    // 2. First-class standalone BufferSlab create / map / read-write / unmap / revoke.
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        let slab_cqe = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_SLAB_CREATE,
                cap_or_grant: CapId::SELF_QUOTA.raw(),
                user_data: bump_ud(next_ud),
                args: [PAGE_SIZE as u64, 2, 0, 0],
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_SLAB_CREATE failed")?;
        let slab_cap = CapId(slab_cqe.result as u32);
        cairn_check_eq!(slab_cqe.aux64, (2 * PAGE_SIZE) as u64, "slab size mismatch");

        let map_cqe = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_SLAB_MAP,
                cap_or_grant: slab_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [
                    CapId::SELF_DOMAIN.raw() as u64,
                    TEST_SLAB_VA,
                    (cap_rights::READ | cap_rights::WRITE) as u64,
                    0,
                ],
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_SLAB_MAP failed")?;
        cairn_check_eq!(
            map_cqe.result,
            (2 * PAGE_SIZE) as i64,
            "OP_SLAB_MAP mapped bytes mismatch"
        );

        unsafe {
            let p0 = TEST_SLAB_VA as *mut u64;
            let p1 = (TEST_SLAB_VA + PAGE_SIZE as u64) as *mut u64;
            ptr::write_volatile(p0, 0xC0DE_51AB_0000_0001);
            ptr::write_volatile(p1, 0xC0DE_51AB_0000_0002);
            cairn_check_eq!(
                ptr::read_volatile(p0),
                0xC0DE_51AB_0000_0001,
                "standalone slab slot 0 readback mismatch"
            );
            cairn_check_eq!(
                ptr::read_volatile(p1),
                0xC0DE_51AB_0000_0002,
                "standalone slab slot 1 readback mismatch"
            );
        }

        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_SLAB_UNMAP,
                cap_or_grant: slab_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [CapId::SELF_DOMAIN.raw() as u64, TEST_SLAB_VA, 0, 0],
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_SLAB_UNMAP failed")?;

        let rev = submit_checked(
            sys,
            sqe_cap_revoke(slab_cap, sqe_flags::FORCE_CASCADE, bump_ud(next_ud)),
        )
        .map_err(|_| "OP_CAP_REVOKE(standalone slab) failed")?;
        cairn_check!(rev.result >= 1, "expected standalone slab revoke >= 1");
    }

    // 3. First-class Doorbell, CapEndpoint, OP_CAP_SEND, OP_CAP_CANCEL_GRANT, and OP_CAP_RECV.
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        let db_cqe = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_DOORBELL_CREATE,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: bump_ud(next_ud),
                args: [5, 0, 0, 0],
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_DOORBELL_CREATE failed")?;
        let db_cap = CapId(db_cqe.result as u32);
        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_DOORBELL_RING,
                cap_or_grant: db_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_DOORBELL_RING(standalone doorbell) failed")?;
        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: db_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_CAP_CLOSE(standalone doorbell) failed")?;

        let ep_cqe = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_ENDPOINT_CREATE,
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_ENDPOINT_CREATE failed")?;
        let ep_cap = CapId(ep_cqe.result as u32);

        // Send a capability into escrow, cancel it via OP_CAP_CANCEL_GRANT, and verify recv fails.
        let grant1_cqe = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_SEND,
                cap_or_grant: ep_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [
                    CapId::SELF_QUOTA.raw() as u64,
                    cap_rights::READ as u64,
                    0x1234_5678,
                    0,
                ],
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_CAP_SEND(cancel test) failed")?;
        let grant1 = grant1_cqe.result as u32;

        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_CANCEL_GRANT,
                cap_or_grant: grant1,
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_CAP_CANCEL_GRANT failed")?;

        let recv_cancelled = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_RECV,
                cap_or_grant: ep_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [
                    grant1 as u64,
                    CAP_ESCROW_RECV_SLOT.raw() as u64,
                    0x1234_5678,
                    0,
                ],
                ..Sqe::default()
            },
        );
        cairn_check!(
            recv_cancelled.is_err(),
            "OP_CAP_RECV on cancelled grant must fail"
        );

        // Verify valid escrow OP_CAP_SEND -> OP_CAP_RECV roundtrip and cleanup.
        let grant2_cqe = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_SEND,
                cap_or_grant: ep_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [
                    CapId::SELF_QUOTA.raw() as u64,
                    cap_rights::READ as u64,
                    0xABCD_EF01,
                    0,
                ],
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_CAP_SEND(roundtrip) failed")?;
        let grant2 = grant2_cqe.result as u32;

        let recv_ok = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_RECV,
                cap_or_grant: ep_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [
                    grant2 as u64,
                    CAP_ESCROW_RECV_SLOT.raw() as u64,
                    0xABCD_EF01,
                    0,
                ],
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_CAP_RECV(roundtrip) failed")?;
        cairn_check_eq!(
            recv_ok.result,
            CAP_ESCROW_RECV_SLOT.raw() as i64,
            "OP_CAP_RECV returned unexpected destination slot"
        );

        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: CAP_ESCROW_RECV_SLOT.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_CAP_CLOSE(escrow recv cap) failed")?;
        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: ep_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_CAP_CLOSE(endpoint) failed")?;
    }

    // 4. Real QSBR physical frame reclamation across repeated domain spawn + revoke cycles.
    // Warm up one cycle so kernel Vec capacities stabilize before sampling free_frames.
    let spawn_and_reclaim = |ctx: &mut TestCtx<'_>| -> Result<(), &'static str> {
        ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_QSBR_CHURN_QUOTA,
        )
        .map_err(|_| "QSBR churn quota split failed")?;
        let dom = match spawn_elf_from_initrd(
            ctx,
            archive,
            "fault-probe.elf",
            CAP_QSBR_CHURN_QUOTA,
            TrustTier::User,
            CapId::INVALID,
            spawn_role::STANDALONE,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_QSBR_CHURN_QUOTA, sqe_flags::FORCE_CASCADE);
                return Err(e);
            }
        };
        for _ in 0..4 {
            let _ = ctx.sys().yield_now();
        }
        let _ = ctx.cap_revoke(dom, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_QSBR_CHURN_QUOTA, sqe_flags::FORCE_CASCADE);
        for _ in 0..16 {
            let _ = ctx.sys().yield_now();
        }
        Ok(())
    };

    let settle_qsbr = |ctx: &mut TestCtx<'_>| {
        if let Ok((_, _, now_ns)) = ctx.sys_info_boot_mode() {
            let deadline = now_ns.saturating_add(25_000_000); // 25 ms for all TCG vCPUs to pass QSBR epoch
            let _ = ring_enter(enter_flags::WAIT, 1, deadline);
        }
        for _ in 0..16 {
            let _ = ctx.sys().yield_now();
        }
    };

    spawn_and_reclaim(ctx)?;
    settle_qsbr(ctx);
    let free_before = ctx
        .sys_info_free_and_sqpoll()
        .map_err(|_| "OP_SYS_INFO(1) before QSBR churn failed")?
        .free_frames;

    for _ in 0..4 {
        spawn_and_reclaim(ctx)?;
    }
    settle_qsbr(ctx);

    let free_after = ctx
        .sys_info_free_and_sqpoll()
        .map_err(|_| "OP_SYS_INFO(1) after QSBR churn failed")?
        .free_frames;

    // 4 full domain lifecycles allocate >120 frames total; real QSBR reclamation must keep
    // net frame delta near zero (allowing small slack for steady-state ring/metadata buffers).
    cairn_check!(
        free_before.saturating_sub(free_after) <= 16,
        "physical frames leaked across domain revocations (QSBR reclamation inactive)"
    );
    Ok(())
}

pub(super) fn test_irq_as_cqe_kmsg_sys_telemetry_and_logd_rotation(
    ctx: &mut TestCtx<'_>,
) -> Result<(), &'static str> {
    // 1. Map RO KernelLogPage (kmsg) and verify boot records are present.
    let kmsg = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        ensure_kmsg_mapped(sys, next_ud).map_err(|_| "OP_KMSG_MAP failed")?
    };
    cairn_check!(
        kmsg.write_seq.load(Ordering::Acquire) > 0,
        "expected kmsg write_seq > 0"
    );
    let mut kmsg_cursor = 0u64;
    let mut saw_cairn = false;
    while let Some((entry, _dropped)) = kmsg.read_next(&mut kmsg_cursor) {
        if entry.as_str().contains("Cairn") || entry.as_str().contains("kernel") {
            saw_cairn = true;
        }
    }
    cairn_check!(saw_cairn, "kmsg ring missing expected kernel boot record");

    // 2. Map RO SystemTelemetryPage and verify -smp 4 + dedicated SQPOLL telemetry.
    let sys_telem = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        ensure_sys_telemetry_mapped(sys, next_ud).map_err(|_| "OP_SYS_TELEMETRY_MAP failed")?
    };
    cairn_check!(
        sys_telem.online_cpus.load(Ordering::Acquire) >= 4,
        "SystemTelemetryPage online_cpus < 4"
    );
    cairn_check!(
        sys_telem.total_frames.load(Ordering::Acquire) > 0,
        "SystemTelemetryPage total_frames == 0"
    );
    cairn_check_eq!(
        sys_telem.cpus[0].online.load(Ordering::Acquire),
        1,
        "SystemTelemetryPage cpu0 not marked online"
    );
    cairn_check_eq!(
        sys_telem.cpus[1].role.load(Ordering::Acquire),
        cpu_role::SQPOLL,
        "SystemTelemetryPage cpu1 role != SQPOLL"
    );
    cairn_check!(
        sys_telem.cpus[1].sqpoll_ticks.load(Ordering::Acquire) > 0,
        "SystemTelemetryPage cpu1 sqpoll_ticks == 0"
    );

    // 3. IRQ-as-CQE lifecycle: OP_IRQ_CLAIM(0) -> OP_WATCH_ADD -> OP_IRQ_ACK -> OP_WATCH_DEL -> OP_CAP_CLOSE.
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        let claim = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_IRQ_CLAIM,
                user_data: bump_ud(next_ud),
                args: [0, 0, 0, 0],
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_IRQ_CLAIM(console) failed")?;
        let irq_cap = CapId(claim.result as u32);
        cairn_check!(claim.aux32 > 0, "expected non-zero platform console IRQ");

        let watch = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_WATCH_ADD,
                cap_or_grant: irq_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [2, 0, 0, 0],
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_WATCH_ADD(console irq) failed")?;
        cairn_check!(watch.result > 0, "expected positive watch_gen from OP_WATCH_ADD");

        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_IRQ_ACK,
                cap_or_grant: irq_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_IRQ_ACK(console irq) failed")?;

        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_WATCH_DEL,
                cap_or_grant: irq_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_WATCH_DEL(console irq) failed")?;

        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: irq_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            },
        )
        .map_err(|_| "OP_CAP_CLOSE(console irq) failed")?;
    }

    // 4. Bounded RotatingLogger (`cairn-log`) over live `cairn-store` on blk2.
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, BLK2_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK2 DMA buffer failed")?;
    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 2, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA)
        .map_err(|_| "VirtioBlkDriver::probe_nth(blk2) failed")?;
    let mut store = CairnStore::open_or_format(drv).map_err(|_| "CairnStore::open_or_format failed")?;

    let log_res: Result<(), &'static str> = (|| {
        let mut logger = RotatingLogger::new(RotationPolicy::new(128, 3));
        let mut ingest_cursor = 0u64;
        let (ingested, _dropped) = logger
            .ingest_kmsg(&mut store, kmsg, &mut ingest_cursor)
            .map_err(|_| "RotatingLogger::ingest_kmsg failed")?;
        cairn_check!(ingested > 0, "expected >= 1 ingested kmsg entry");
        cairn_check!(
            logger.segment_count(&store, "kmsg") <= 3,
            "kmsg log segments exceeded RotationPolicy cap (3)"
        );

        for i in 0u64..12 {
            let line = format!("tty0-rotation-event-{:02}", i);
            logger
                .append(
                    &mut store,
                    "tty0",
                    kmsg_level::INFO,
                    (i + 1) * 1_000_000,
                    &line,
                )
                .map_err(|_| "RotatingLogger::append(tty0) failed")?;
            cairn_check!(
                logger.segment_count(&store, "tty0") <= 3,
                "tty0 log segments exceeded RotationPolicy cap (3)"
            );
        }

        let recent = logger
            .read_service_logs(&mut store, "tty0", 4)
            .map_err(|_| "RotatingLogger::read_service_logs(tty0) failed")?;
        cairn_check!(
            recent.iter().any(|l| l.contains("tty0-rotation-event-11")),
            "newest rotated tty0 log line missing"
        );
        Ok(())
    })();

    let shutdown_res = store.into_inner().shutdown_and_unmap(sys, next_ud);
    log_res?;
    shutdown_res.map_err(|_| "blk2 shutdown_and_unmap failed")?;
    Ok(())
}

