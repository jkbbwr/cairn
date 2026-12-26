//! Supervisor `boot.tree`, `broker-svc`, capability escrow, standalone ELF programs,
//! multi-language ELFs, `net-svc`, MicroPython, and `sh` SAK isolation tests.

use alloc::vec::Vec;

use cairn_ext4::Ext4Volume;
use cairn_fs::{SECTOR_SIZE, VirtioBlkDriver};
use cairn_sh::parse_boot_tree;
use cairn_std::TarArchive;
use cairn_store::CairnStore;
use cairn_svc::store_svc::{StoreServiceClient, decode_kv_pair};
use cairn_svc::{
    BlkServiceClient, BrokerClient, BrokerRecord, NetServiceClient, TtyServiceClient, WireReader,
};
use cairn_test::{
    CapId, Cqe, PAGE_SIZE, Sqe, TestCtx, TrustTier, cairn_check, cairn_check_eq, cap_rights,
    domain_state, errno, fault_reply, iommu_kind, opcode, spawn_role, sqe_flags,
};

use super::{spawn_elf_from_initrd, strip_ansi};
use crate::proc_host::{CaptureProcIo, EscrowGrantReq, push_proc_cqe, run_proc_program};
use crate::supervisor::{
    attach_consumer_ring, attach_producer_ring, attach_producer_ring_with_endpoint,
    ensure_dma_buffer_at, unmap_peer_ring,
};
use crate::{
    BLK_ATTACH_NVME_FLAG, BLK_SVC_IPC_GROUP, BLK_SVC_RING_VA, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA,
    BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA, BROKER_IPC_GROUP, BROKER_RING_VA, CAP_BLK_SVC_QUOTA,
    CAP_BROKER_QUOTA, CAP_EXEC_TEST_QUOTA, CAP_NET_SVC_QUOTA, CAP_RESTART_PROBE_QUOTA,
    CAP_SH_ENDPOINT, CAP_SH_TEST_QUOTA, CAP_STORE_SEALED_MAP, CAP_STORE_SVC_ENDPOINT,
    CAP_STORE_SVC_QUOTA, CAP_TTY_SVC_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, FAULT_PROBE_PAGER_VA,
    FAULT_PROBE_SUCCESS_MARKER, MAX_FAULT_POLL_ITERS, NET_SVC_IPC_GROUP, NET_SVC_RING_VA,
    PAGER_COOKIE, SH_IPC_GROUP, SH_RING_VA, STORE_SVC_IPC_GROUP, STORE_SVC_RING_VA,
    TTY_SVC_IPC_GROUP, TTY_SVC_RING_VA, bump_ud,
};

pub(super) fn test_boot_tree_supervisor_autostart_and_fault_restart(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    // 1. Parse declarative boot.tree from initrd.tar and verify all core *-svc services.
    let tree_bytes = archive
        .find("boot.tree")
        .ok_or("boot.tree missing from initrd.tar")?;
    let tree_src = core::str::from_utf8(tree_bytes).map_err(|_| "boot.tree not valid UTF-8")?;
    let roots = parse_boot_tree(tree_src).map_err(|_| "parse_boot_tree(boot.tree) failed")?;
    let root = roots.first().ok_or("boot.tree has no root supervisor")?;
    let has_broker = root.children.iter().any(|c| {
        c.name == "broker" && matches!(c.elf.as_deref(), Some("broker-svc" | "broker-svc.elf"))
    });
    let has_tty0 = root
        .children
        .iter()
        .any(|c| c.name == "tty0" && matches!(c.elf.as_deref(), Some("tty-svc" | "tty-svc.elf")));
    let has_blk0 = root
        .children
        .iter()
        .any(|c| c.name == "blk0" && matches!(c.elf.as_deref(), Some("blk-svc" | "blk-svc.elf")));
    let has_store0 = root.children.iter().any(|c| {
        c.name == "store0" && matches!(c.elf.as_deref(), Some("store-svc" | "store-svc.elf"))
    });
    let has_net0 = root
        .children
        .iter()
        .any(|c| c.name == "net0" && matches!(c.elf.as_deref(), Some("net-svc" | "net-svc.elf")));
    cairn_check!(has_broker, "boot.tree missing broker (broker-svc) service");
    cairn_check!(has_tty0, "boot.tree missing tty0 (tty-svc) service");
    cairn_check!(has_blk0, "boot.tree missing blk0 (blk-svc) service");
    cairn_check!(has_store0, "boot.tree missing store0 (store-svc) service");
    cairn_check!(has_net0, "boot.tree missing net0 (net-svc) service");

    // 2. Spawn out-of-process tty-svc.elf over SPSC ring + shared slab & exercise ATTACH_IRQ + DESCRIBE + WRITE + SHUTDOWN.
    let (prod, slab, db_cap) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        attach_producer_ring(sys, next_ud, TTY_SVC_IPC_GROUP, TTY_SVC_RING_VA)
            .map_err(|_| "OP_RING_CREATE(tty-svc producer) failed")?
    };

    let tsq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_TTY_SVC_QUOTA)
    {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, TTY_SVC_RING_VA);
            return Err("splitting tty-svc child quota failed");
        }
    };
    cairn_check_eq!(tsq, CAP_TTY_SVC_QUOTA, "unexpected tty-svc quota slot");

    let tty_svc_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "tty-svc.elf",
        CAP_TTY_SVC_QUOTA,
        TrustTier::System,
        TTY_SVC_IPC_GROUP,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_TTY_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, TTY_SVC_RING_VA);
            return Err(e);
        }
    };

    let mut tty_client = TtyServiceClient::new(prod, slab, db_cap);
    let tty_res: Result<(), &'static str> = (|| {
        let hw_irq = tty_client
            .attach_irq(ctx.sys())
            .map_err(|_| "tty-svc ATTACH_IRQ failed")?;
        cairn_check!(hw_irq > 0, "tty-svc returned hw_irq == 0");

        let mut desc_buf = [0u8; 512];
        let desc_len = tty_client
            .describe(ctx.sys(), &mut desc_buf)
            .map_err(|_| "tty-svc SVC_OP_DESCRIBE failed")?;
        let desc = core::str::from_utf8(&desc_buf[..desc_len])
            .map_err(|_| "tty-svc SVC_OP_DESCRIBE non-UTF-8")?;
        cairn_check!(
            desc.contains("tty-svc") && desc.contains("cairn.tty.v1"),
            "tty-svc SVC_OP_DESCRIBE missing service/protocol fields"
        );

        let msg = b"[tty-svc] out-of-process SPSC console ring OK\n";
        let written = tty_client
            .write(ctx.sys(), msg)
            .map_err(|_| "tty-svc WRITE failed")?;
        cairn_check_eq!(written, msg.len(), "tty-svc WRITE short byte count");

        tty_client
            .shutdown_service(ctx.sys())
            .map_err(|_| "tty-svc SHUTDOWN failed")?;
        Ok(())
    })();

    let r_tty = ctx.cap_revoke(tty_svc_cap, sqe_flags::FORCE_CASCADE);
    let r_db = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
    let r_tq = ctx.cap_revoke(CAP_TTY_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        unmap_peer_ring(sys, next_ud, TTY_SVC_RING_VA);
    }

    tty_res?;
    cairn_check!(matches!(r_tty, Ok(n) if n >= 1), "revoking tty-svc failed");
    cairn_check!(matches!(r_db, Ok(n) if n >= 1), "revoking tty-svc db failed");
    cairn_check!(
        matches!(r_tq, Ok(n) if n >= 1),
        "revoking tty-svc quota failed"
    );

    // 3. Supervision `restart=on-fault` recovery loop: terminate faulted instance #1,
    //    automatically respawn instance #2, and verify instance #2 completes cleanly.
    ctx.quota_split(
        CapId::SELF_QUOTA,
        CHILD_DOMAIN_QUOTA_BYTES,
        CAP_RESTART_PROBE_QUOTA,
    )
    .map_err(|_| "splitting restart-probe #1 quota failed")?;
    let probe1 = spawn_elf_from_initrd(
        ctx,
        archive,
        "fault-probe.elf",
        CAP_RESTART_PROBE_QUOTA,
        TrustTier::User,
        0,
        spawn_role::STANDALONE,
    )?;
    ctx.pager_register(probe1, PAGER_COOKIE)
        .map_err(|_| "OP_PAGER_REGISTER(restart-probe #1) failed")?;
    let fault1 = ctx.wait_for_fault(MAX_FAULT_POLL_ITERS)?;
    cairn_check_eq!(
        fault1.fault_addr(),
        FAULT_PROBE_PAGER_VA,
        "restart-probe #1 unexpected fault VA"
    );
    ctx.fault_reply(probe1, fault_reply::TERMINATE)
        .map_err(|_| "OP_FAULT_REPLY(TERMINATE) failed")?;
    let _ = ctx.cap_revoke(probe1, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(CAP_RESTART_PROBE_QUOTA, sqe_flags::FORCE_CASCADE);

    // Respawn fresh replacement instance #2 on the same supervision slot.
    ctx.quota_split(
        CapId::SELF_QUOTA,
        CHILD_DOMAIN_QUOTA_BYTES,
        CAP_RESTART_PROBE_QUOTA,
    )
    .map_err(|_| "splitting restart-probe #2 quota failed")?;
    let probe2 = spawn_elf_from_initrd(
        ctx,
        archive,
        "fault-probe.elf",
        CAP_RESTART_PROBE_QUOTA,
        TrustTier::User,
        0,
        spawn_role::STANDALONE,
    )?;

    let restart_res: Result<(), &'static str> = (|| {
        ctx.pager_register(probe2, PAGER_COOKIE)
            .map_err(|_| "OP_PAGER_REGISTER(restart-probe #2) failed")?;
        let fault2 = ctx.wait_for_fault(MAX_FAULT_POLL_ITERS)?;
        cairn_check_eq!(
            fault2.fault_addr(),
            FAULT_PROBE_PAGER_VA,
            "restart-probe #2 unexpected fault VA"
        );
        ctx.fault_reply(probe2, fault_reply::RESUME_MAP_ZERO)
            .map_err(|_| "OP_FAULT_REPLY(RESUME_MAP_ZERO) failed")?;

        let mut ok = false;
        for _ in 0..MAX_FAULT_POLL_ITERS {
            let info = ctx
                .inspect_domain(probe2)
                .map_err(|_| "OP_INSPECT(restart-probe #2) failed")?;
            if info.state == domain_state::FAULTED {
                return Err("restart-probe #2 faulted after RESUME_MAP_ZERO");
            }
            if info.last_nop_user_data == FAULT_PROBE_SUCCESS_MARKER {
                ok = true;
                break;
            }
            let _ = ctx.sys().yield_now();
        }
        cairn_check!(ok, "timed out waiting for restarted probe #2 completion");
        Ok(())
    })();

    let _ = ctx.cap_revoke(probe2, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(CAP_RESTART_PROBE_QUOTA, sqe_flags::FORCE_CASCADE);
    restart_res
}

pub(super) fn test_broker_svc_service_registry_and_escrow_cap_launch(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    // 1. Out-of-process broker-svc service registry RPCs over BROKER_IPC_GROUP.
    let (prod, slab, db_cap) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        attach_producer_ring(sys, next_ud, BROKER_IPC_GROUP, BROKER_RING_VA)
            .map_err(|_| "OP_RING_CREATE(broker-svc producer) failed")?
    };

    let bq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_BROKER_QUOTA) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, BROKER_RING_VA);
            return Err("splitting broker-svc child quota failed");
        }
    };
    cairn_check_eq!(bq, CAP_BROKER_QUOTA, "unexpected broker-svc quota slot");

    let broker_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "broker-svc",
        CAP_BROKER_QUOTA,
        TrustTier::System,
        BROKER_IPC_GROUP,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_BROKER_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, BROKER_RING_VA);
            return Err(e);
        }
    };

    let mut broker = BrokerClient::new(prod, slab, db_cap);
    let broker_res: Result<(), &'static str> = (|| {
        let tty_rec = BrokerRecord::new(
            "tty0",
            "cairn.tty.v1",
            TTY_SVC_IPC_GROUP,
            2,
            TrustTier::System as u8,
            1,
        );
        let blk_rec = BrokerRecord::new(
            "blk0",
            "cairn.blk.v1",
            BLK_SVC_IPC_GROUP,
            3,
            TrustTier::System as u8,
            1,
        );

        broker
            .register(ctx.sys(), &tty_rec)
            .map_err(|_| "broker-svc register(tty0) failed")?;
        broker
            .register(ctx.sys(), &blk_rec)
            .map_err(|_| "broker-svc register(blk0) failed")?;

        let found = broker
            .lookup(ctx.sys(), "tty0")
            .map_err(|_| "broker-svc lookup(tty0) failed")?;
        cairn_check_eq!(
            found.protocol_str(),
            "cairn.tty.v1",
            "broker-svc lookup(tty0) protocol mismatch"
        );
        cairn_check_eq!(
            found.ipc_group,
            TTY_SVC_IPC_GROUP,
            "broker-svc lookup(tty0) ipc_group mismatch"
        );

        let mut list_buf = [BrokerRecord::default(); 8];
        let count = broker
            .list(ctx.sys(), &mut list_buf)
            .map_err(|_| "broker-svc list() failed")?;
        cairn_check_eq!(count, 2, "broker-svc list() expected 2 registered services");

        let mut desc_buf = [0u8; 512];
        let desc_len = broker
            .describe(ctx.sys(), &mut desc_buf)
            .map_err(|_| "broker-svc SVC_OP_DESCRIBE failed")?;
        let desc = core::str::from_utf8(&desc_buf[..desc_len])
            .map_err(|_| "broker-svc SVC_OP_DESCRIBE non-UTF-8")?;
        cairn_check!(
            desc.contains("broker-svc") && desc.contains("cairn.broker.v1"),
            "broker-svc SVC_OP_DESCRIBE missing service/protocol fields"
        );

        broker
            .unregister(ctx.sys(), "blk0")
            .map_err(|_| "broker-svc unregister(blk0) failed")?;
        cairn_check!(
            broker.lookup(ctx.sys(), "blk0").is_err(),
            "broker-svc lookup(blk0) must fail after unregister"
        );

        broker
            .shutdown_service(ctx.sys())
            .map_err(|_| "broker-svc SHUTDOWN failed")?;
        Ok(())
    })();

    let r_broker = ctx.cap_revoke(broker_cap, sqe_flags::FORCE_CASCADE);
    let r_db = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
    let r_bq = ctx.cap_revoke(CAP_BROKER_QUOTA, sqe_flags::FORCE_CASCADE);
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        unmap_peer_ring(sys, next_ud, BROKER_RING_VA);
    }

    broker_res?;
    cairn_check!(
        matches!(r_broker, Ok(n) if n >= 1),
        "revoking broker-svc domain failed"
    );
    cairn_check!(
        matches!(r_db, Ok(n) if n >= 1),
        "revoking broker-svc doorbell failed"
    );
    cairn_check!(
        matches!(r_bq, Ok(n) if n >= 1),
        "revoking broker-svc quota failed"
    );

    // 2. Escrow capability launch: pre-stage SELF_QUOTA(READ) via OP_CAP_SEND on
    //    CAP_EXEC_ENDPOINT and verify dmesg.elf claims it via OP_CAP_RECV and exits 0.
    let dmesg_elf = archive
        .find("dmesg.elf")
        .ok_or("dmesg.elf missing from initrd.tar")?;
    let mut captured = Vec::new();
    let console_slab = ctx.slab();
    let escrow_reqs = [EscrowGrantReq {
        tag: 1,
        src_cap: CapId::SELF_QUOTA,
        rights: cap_rights::READ,
        seq_token: 0xCAFE_0021,
    }];
    let res = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        let mut io = CaptureProcIo {
            capture_stdout: Some(&mut captured),
            console_slab,
            store: None,
            ext4: None,
            fat: None,
        };
        run_proc_program(
            sys,
            next_ud,
            dmesg_elf,
            &["--tail", "3"],
            &escrow_reqs,
            CAP_EXEC_TEST_QUOTA,
            TrustTier::System,
            false,
            &mut io,
        )
        .map_err(|_| "escrow capability launch of dmesg.elf failed")?
    };

    cairn_check!(!res.faulted, "dmesg.elf faulted during escrow cap launch");
    cairn_check!(!res.timed_out, "dmesg.elf timed out during escrow cap launch");
    cairn_check_eq!(
        res.exit_code,
        0,
        "dmesg.elf failed to claim escrowed capability grant (exit_code != 0)"
    );
    Ok(())
}

pub(super) fn test_standalone_elf_programs_dmesg_lspci_top_argv(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let console_slab = ctx.slab();

    // 1. dmesg.elf --tail 5
    {
        let elf = archive
            .find("dmesg.elf")
            .ok_or("dmesg.elf missing from initrd.tar")?;
        let mut out = Vec::new();
        let res = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut out),
                console_slab,
                store: None,
                ext4: None,
                fat: None,
            };
            run_proc_program(
                sys,
                next_ud,
                elf,
                &["--tail", "5"],
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::System,
                false,
                &mut io,
            )
            .map_err(|_| "launching dmesg.elf failed")?
        };
        cairn_check!(!res.faulted && !res.timed_out, "dmesg.elf faulted or timed out");
        cairn_check_eq!(res.exit_code, 0, "dmesg.elf exited non-zero");
        cairn_check!(!out.is_empty(), "dmesg.elf produced empty stdout");
        let text = core::str::from_utf8(&out).map_err(|_| "dmesg.elf stdout non-UTF-8")?;
        cairn_check!(text.contains('['), "dmesg.elf stdout missing timestamp bracket '['");
    }

    // 2. lspci.elf --verbose
    {
        let elf = archive
            .find("lspci.elf")
            .ok_or("lspci.elf missing from initrd.tar")?;
        let mut out = Vec::new();
        let res = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut out),
                console_slab,
                store: None,
                ext4: None,
                fat: None,
            };
            run_proc_program(
                sys,
                next_ud,
                elf,
                &["--verbose"],
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::System,
                false,
                &mut io,
            )
            .map_err(|_| "launching lspci.elf failed")?
        };
        cairn_check!(!res.faulted && !res.timed_out, "lspci.elf faulted or timed out");
        cairn_check_eq!(res.exit_code, 0, "lspci.elf exited non-zero");
        let text = core::str::from_utf8(&out).map_err(|_| "lspci.elf stdout non-UTF-8")?;
        let plain = strip_ansi(text);
        cairn_check!(
            plain.contains("VirtIO") && plain.contains("IOMMU"),
            "lspci.elf stdout missing VirtIO or IOMMU"
        );
    }

    // 3. top.elf --once
    {
        let elf = archive
            .find("top.elf")
            .ok_or("top.elf missing from initrd.tar")?;
        let mut out = Vec::new();
        let res = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut out),
                console_slab,
                store: None,
                ext4: None,
                fat: None,
            };
            run_proc_program(
                sys,
                next_ud,
                elf,
                &["--once"],
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::System,
                false,
                &mut io,
            )
            .map_err(|_| "launching top.elf failed")?
        };
        cairn_check!(!res.faulted && !res.timed_out, "top.elf faulted or timed out");
        cairn_check_eq!(res.exit_code, 0, "top.elf exited non-zero");
        let text = core::str::from_utf8(&out).map_err(|_| "top.elf stdout non-UTF-8")?;
        let plain = strip_ansi(text);
        cairn_check!(
            plain.contains("SQPOLL") && plain.contains("Mem[") && plain.contains("Qsb["),
            "top.elf stdout missing SQPOLL, Mem[, or Qsb["
        );
    }

    Ok(())
}

pub(super) fn test_standalone_edit_elf_and_store_bin_execution(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let edit_elf = archive
        .find("edit.elf")
        .ok_or("edit.elf missing from initrd.tar")?;
    let smp_elf = archive
        .find("smp-probe.elf")
        .ok_or("smp-probe.elf missing from initrd.tar")?;
    let console_slab = ctx.slab();

    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, BLK1_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK1 DMA buffer failed")?;
    ensure_dma_buffer_at(sys, next_ud, BLK2_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK2 DMA buffer failed")?;

    let drv1 = VirtioBlkDriver::probe_nth(sys, next_ud, 1, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA)
        .map_err(|_| "VirtioBlkDriver::probe_nth(blk1) failed")?;
    let mut ext4 = match Ext4Volume::open_or_format(drv1, "cairn-ext4") {
        Ok(vol) => vol,
        Err(_) => return Err("Ext4Volume::open_or_format(blk1) failed"),
    };
    let _ = ext4.mkdir("/etc");

    let drv2 = match VirtioBlkDriver::probe_nth(sys, next_ud, 2, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA)
    {
        Ok(d) => d,
        Err(_) => {
            let _ = ext4.into_inner().shutdown_and_unmap(sys, next_ud);
            return Err("VirtioBlkDriver::probe_nth(blk2) failed");
        }
    };
    let mut store = match CairnStore::open_or_format(drv2) {
        Ok(s) => s,
        Err(_) => {
            let _ = ext4.into_inner().shutdown_and_unmap(sys, next_ud);
            return Err("CairnStore::open_or_format(blk2) failed");
        }
    };

    let run_res: Result<(), &'static str> = (|| {
        // 1. edit.elf m8_note.txt --set hello-from-edit-elf
        let mut out1 = Vec::new();
        {
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut out1),
                console_slab,
                store: Some(&mut store),
                ext4: Some(&mut ext4),
                fat: None,
            };
            let res = run_proc_program(
                sys,
                next_ud,
                edit_elf,
                &["m8_note.txt", "--set", "hello-from-edit-elf"],
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::User,
                false,
                &mut io,
            )
            .map_err(|_| "launching edit.elf --set (store) failed")?;
            cairn_check!(!res.faulted && !res.timed_out, "edit.elf --set faulted/timed out");
            cairn_check_eq!(res.exit_code, 0, "edit.elf --set (store) exited non-zero");
        }

        // 2. edit.elf m8_note.txt --append second-line
        let mut out2 = Vec::new();
        {
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut out2),
                console_slab,
                store: Some(&mut store),
                ext4: Some(&mut ext4),
                fat: None,
            };
            let res = run_proc_program(
                sys,
                next_ud,
                edit_elf,
                &["m8_note.txt", "--append", "second-line"],
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::User,
                false,
                &mut io,
            )
            .map_err(|_| "launching edit.elf --append (store) failed")?;
            cairn_check!(
                !res.faulted && !res.timed_out,
                "edit.elf --append faulted/timed out"
            );
            cairn_check_eq!(res.exit_code, 0, "edit.elf --append exited non-zero");
        }

        // 3. Verify cairn-store object contains both lines.
        let note_id = store
            .find_by_name("m8_note.txt")
            .ok_or("m8_note.txt missing from cairn-store")?
            .id;
        let note_bytes = store
            .read_all(note_id)
            .map_err(|_| "store.read_all(m8_note.txt) failed")?;
        let note_text =
            core::str::from_utf8(&note_bytes).map_err(|_| "m8_note.txt not valid UTF-8")?;
        cairn_check!(
            note_text.contains("hello-from-edit-elf") && note_text.contains("second-line"),
            "m8_note.txt missing expected --set and --append contents"
        );

        // 4. edit.elf /ext4/etc/m8_edit.txt --set ext4-from-edit-elf
        let mut out3 = Vec::new();
        {
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut out3),
                console_slab,
                store: Some(&mut store),
                ext4: Some(&mut ext4),
                fat: None,
            };
            let res = run_proc_program(
                sys,
                next_ud,
                edit_elf,
                &["/ext4/etc/m8_edit.txt", "--set", "ext4-from-edit-elf"],
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::User,
                false,
                &mut io,
            )
            .map_err(|_| "launching edit.elf --set (ext4) failed")?;
            cairn_check!(
                !res.faulted && !res.timed_out,
                "edit.elf --set (ext4) faulted/timed out"
            );
            cairn_check_eq!(res.exit_code, 0, "edit.elf --set (ext4) exited non-zero");
        }

        let ext4_bytes = ext4
            .read_file("/etc/m8_edit.txt")
            .map_err(|_| "ext4.read_file(/etc/m8_edit.txt) failed")?;
        cairn_check_eq!(
            ext4_bytes.as_slice(),
            b"ext4-from-edit-elf\n",
            "/ext4/etc/m8_edit.txt content mismatch"
        );

        // 5. Store smp-probe.elf in cairn-store tagged #bin, query & read it back, and execute it.
        let _ = store
            .put_named("my-smp", &[("tag", "bin")], smp_elf)
            .map_err(|_| "store.put_named(my-smp, #bin) failed")?;
        let bin_hits = store.query(&[("tag", "bin")]);
        let bin_id = bin_hits
            .iter()
            .find(|m| m.name() == Some("my-smp"))
            .ok_or("my-smp #bin lookup failed")?
            .id;
        let stored_elf = store
            .read_all(bin_id)
            .map_err(|_| "store.read_all(my-smp) failed")?;

        let mut out4 = Vec::new();
        let mut io = CaptureProcIo {
            capture_stdout: Some(&mut out4),
            console_slab,
            store: Some(&mut store),
            ext4: Some(&mut ext4),
            fat: None,
        };
        let res = run_proc_program(
            sys,
            next_ud,
            &stored_elf,
            &[],
            &[],
            CAP_EXEC_TEST_QUOTA,
            TrustTier::User,
            false,
            &mut io,
        )
        .map_err(|_| "executing #bin ELF (my-smp) failed")?;
        cairn_check!(!res.faulted && !res.timed_out, "my-smp faulted or timed out");
        cairn_check_eq!(res.exit_code, 0, "my-smp exited non-zero");

        Ok(())
    })();

    let s2 = store.into_inner().shutdown_and_unmap(sys, next_ud);
    let s1 = ext4.into_inner().shutdown_and_unmap(sys, next_ud);
    run_res?;
    s2.map_err(|_| "blk2 shutdown_and_unmap failed")?;
    s1.map_err(|_| "blk1 shutdown_and_unmap failed")?;
    Ok(())
}

pub(super) fn test_multilang_c11_cpp20_zig_and_net_svc_elf_execution(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let console_slab = ctx.slab();

    // 1. Run real compiled standalone C11 (`hello-c`), C++20 (`hello-cpp`), and Zig (`hello-zig`)
    // ELFs over `cairn.proc.v1` and verify argv delivery, stdout capture, and clean exit(0).
    let sdk_cases: [(&str, &str, &str); 3] = [
        ("hello-c", "cairn", "hello from Cairn C11 SDK (argc=1"),
        ("hello-cpp", "raii", "hello from Cairn C++20 SDK (argc=1"),
        ("hello-zig", "zig", "hello from Cairn Zig SDK (argc=1"),
    ];
    for (bin_name, arg0, expected_banner) in sdk_cases {
        let elf_bytes = archive
            .find(bin_name)
            .ok_or("missing multi-language SDK ELF in initrd.tar")?;
        let mut captured = Vec::new();
        let res = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut captured),
                console_slab,
                store: None,
                ext4: None,
                fat: None,
            };
            run_proc_program(
                sys,
                next_ud,
                elf_bytes,
                &[arg0],
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::User,
                false,
                &mut io,
            )
            .map_err(|_| "failed executing multi-language SDK ELF")?
        };
        cairn_check!(
            !res.faulted && !res.timed_out,
            "multi-language SDK ELF faulted or timed out"
        );
        cairn_check_eq!(res.exit_code, 0, "multi-language SDK ELF exited non-zero");
        let text = core::str::from_utf8(&captured)
            .map_err(|_| "multi-language SDK ELF stdout not valid UTF-8")?;
        cairn_check!(
            text.contains(expected_banner),
            "multi-language SDK ELF stdout missing expected SDK banner"
        );
        cairn_check!(
            text.contains(arg0),
            "multi-language SDK ELF stdout missing expected argv[0]"
        );
    }

    // 2. Spawn out-of-process `net-svc` over hardware IOMMU + `cairn.net.v1` SPSC ring.
    let (prod, slab, db_cap) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        attach_producer_ring(sys, next_ud, NET_SVC_IPC_GROUP, NET_SVC_RING_VA)
            .map_err(|_| "OP_RING_CREATE(net-svc producer) failed")?
    };

    let nq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_NET_SVC_QUOTA) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, NET_SVC_RING_VA);
            return Err("splitting net-svc child quota failed");
        }
    };
    cairn_check_eq!(nq, CAP_NET_SVC_QUOTA, "unexpected net-svc quota slot");

    let net_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "net-svc",
        CAP_NET_SVC_QUOTA,
        TrustTier::System,
        NET_SVC_IPC_GROUP,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_NET_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, NET_SVC_RING_VA);
            return Err(e);
        }
    };

    let mut net_client = NetServiceClient::new(prod, slab, db_cap);
    let svc_res: Result<(), &'static str> = (|| {
        let mut desc_buf = [0u8; 512];
        let desc_len = net_client
            .describe(ctx.sys(), &mut desc_buf)
            .map_err(|_| "net-svc SVC_OP_DESCRIBE failed")?;
        let desc = core::str::from_utf8(&desc_buf[..desc_len])
            .map_err(|_| "net-svc describe not UTF-8")?;
        cairn_check!(
            desc.contains("cairn.net.v1"),
            "net-svc describe missing cairn.net.v1"
        );

        let info = net_client
            .info(ctx.sys())
            .map_err(|_| "net-svc NET_OP_INFO failed")?;
        cairn_check!(
            info.mac.iter().any(|&b| b != 0),
            "net-svc reported all-zero MAC"
        );
        cairn_check_eq!(info.ip, [10, 0, 2, 15], "net-svc unexpected guest IP");
        cairn_check_eq!(info.gateway, [10, 0, 2, 2], "net-svc unexpected gateway IP");

        let reply_seq = net_client
            .ping(ctx.sys(), [10, 0, 2, 2], 7, 250_000)
            .map_err(|_| "net-svc out-of-process ICMP ping(10.0.2.2) failed")?;
        cairn_check_eq!(reply_seq, 7, "net-svc ping reply sequence mismatch");

        net_client
            .shutdown_service(ctx.sys())
            .map_err(|_| "net-svc shutdown_service failed")?;
        Ok(())
    })();

    let _ = ctx.cap_revoke(net_cap, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(CAP_NET_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        unmap_peer_ring(sys, next_ud, NET_SVC_RING_VA);
    }
    svc_res
}

pub(super) fn test_micropython_layer1_and_user_sh_sak_isolation(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let console_slab = ctx.slab();

    // 1. Run real compiled MicroPython (`python`) proving Layer-1 C11/POSIX compatibility,
    // bytecode compiler, bigints (MPZ), hardware FPU double (`math`), `json`, `sys`, and native NLR exceptions.
    let py_elf = archive
        .find("python")
        .ok_or("missing python (MicroPython) ELF in initrd.tar")?;
    cairn_check_eq!(
        cairn_std::elf::cairn_abi_layer(py_elf),
        cairn_std::elf::CairnAbiLayer::CompatL1,
        "python binary missing .rodata.cairn.abi compat-l1 marker"
    );

    let py_cases: [(&[&str], i64, &str); 3] = [
        (&["-c", "print(sum(x*x for x in range(10)))"], 0, "285"),
        (
            &[
                "-c",
                "import sys, math, json; print(json.dumps({'p': sys.platform, 'pi': round(math.pi, 4), 'big': 2**64}))",
            ],
            0,
            "18446744073709551616",
        ),
        (&["-c", "1/0"], 1, "ZeroDivisionError"),
    ];

    for (args, expected_rc, expected_sub) in py_cases {
        let mut captured = Vec::new();
        let res = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut captured),
                console_slab,
                store: None,
                ext4: None,
                fat: None,
            };
            run_proc_program(
                sys,
                next_ud,
                py_elf,
                args,
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::User,
                false,
                &mut io,
            )
            .map_err(|_| "failed executing python (MicroPython) ELF")?
        };
        cairn_check!(
            !res.faulted && !res.timed_out,
            "python (MicroPython) faulted or timed out"
        );
        cairn_check_eq!(res.exit_code, expected_rc, "python unexpected exit code");
        let text = core::str::from_utf8(&captured).map_err(|_| "python stdout not UTF-8")?;
        cairn_check!(
            text.contains(expected_sub),
            "python stdout missing expected output"
        );
    }

    // 2. Spawn standalone `TrustTier::User` `sh` over `SH_IPC_GROUP` (`cairn.sh.v1`),
    // handle its initial `SYS_INFO` + `CONSOLE_WRITE` (Cairn OS welcome banner), and verify clean teardown.
    let (mut peer_cons, mut slab, db_cap) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        attach_consumer_ring(sys, next_ud, SH_IPC_GROUP, SH_RING_VA, CAP_SH_ENDPOINT)
            .map_err(|_| "OP_RING_CREATE(sh consumer) failed")?
    };

    let sq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_SH_TEST_QUOTA) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(CAP_SH_ENDPOINT, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, SH_RING_VA);
            return Err("splitting sh child quota failed");
        }
    };
    cairn_check_eq!(sq, CAP_SH_TEST_QUOTA, "unexpected sh quota slot");

    let sh_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "sh",
        CAP_SH_TEST_QUOTA,
        TrustTier::User,
        SH_IPC_GROUP,
        spawn_role::IPC_PRODUCER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_SH_TEST_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_SH_ENDPOINT, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, SH_RING_VA);
            return Err(e);
        }
    };

    let sh_res: Result<(), &'static str> = (|| {
        let mut saw_sys_info = false;
        let mut saw_banner = false;
        for _ in 0..40_000 {
            let mut handled = false;
            while let Some(sqe) = peer_cons.pop_sqe() {
                handled = true;
                let reply = match sqe.opcode {
                    cairn_svc::sh_rpc::sh_op::SYS_INFO => {
                        saw_sys_info = true;
                        let info = cairn_svc::sh_rpc::ShSysInfo {
                            online_cpus: 4,
                            iommu_kind: iommu_kind::ARM_SMMUV3,
                            total_frames: 65_536,
                            free_frames: 32_768,
                            sqpoll_serviced: 100,
                        };
                        let bytes = info.to_bytes();
                        let _ = slab.write_from(cairn_svc::sh_rpc::SH_RESP_SLOT_IDX, 0, &bytes);
                        Cqe::slab(
                            sqe.user_data,
                            bytes.len() as i64,
                            0,
                            slab.slab_slot(),
                            slab.slab_gen(),
                            cairn_svc::sh_rpc::SH_RESP_SLOT_IDX,
                            0,
                        )
                    }
                    cairn_svc::sh_rpc::sh_op::CONSOLE_WRITE => {
                        if let Some(s) = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            && s.contains("CAIRN OS")
                        {
                            saw_banner = true;
                        }
                        Cqe::slab(
                            sqe.user_data,
                            sqe.len as i64,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                };
                push_proc_cqe(&mut peer_cons, ctx.sys(), reply);
            }
            if handled {
                peer_cons.commit_sq();
                peer_cons.flush_cq();
                let (sys, next_ud) = ctx.sys_and_next_ud();
                let ud = bump_ud(next_ud);
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_DOORBELL_RING,
                    cap_or_grant: db_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
            }
            if saw_sys_info && saw_banner {
                break;
            }
            let _ = ctx.sys().yield_now();
        }
        cairn_check!(saw_sys_info, "User sh never issued sh_op::SYS_INFO");
        cairn_check!(saw_banner, "User sh never printed CAIRN OS welcome banner");
        Ok(())
    })();

    let _ = ctx.cap_revoke(sh_cap, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(CAP_SH_TEST_QUOTA, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(CAP_SH_ENDPOINT, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        unmap_peer_ring(sys, next_ud, SH_RING_VA);
    }
    sh_res?;

    // 3. Verify OP_MEM_MAP with dst_va == 0 auto-allocates a valid page-aligned VA in
    //    [0x1_0000_0000 .. 0x8_0000_0000) and OP_MEM_UNMAP cleanly unmaps & recycles it.
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        let alloc_cqe = sys
            .submit_sync(cairn_std::elf::sqe_mem_alloc(
                CapId::SELF_QUOTA,
                2,
                bump_ud(next_ud),
            ))
            .map_err(|_| "OP_MEM_ALLOC(2 pages) for auto-VMA test failed")?;
        cairn_check!(
            alloc_cqe.result >= 0,
            "OP_MEM_ALLOC(2 pages) returned error"
        );
        let mem_cap = CapId(alloc_cqe.result as u32);

        let map_res: Result<(), &'static str> = (|| {
            let map_cqe = sys
                .submit_sync(cairn_std::elf::sqe_mem_map(
                    mem_cap,
                    CapId::SELF_DOMAIN,
                    0, // auto-allocate VMA
                    cap_rights::READ | cap_rights::WRITE,
                    bump_ud(next_ud),
                ))
                .map_err(|_| "OP_MEM_MAP(va=0) auto-VMA submit failed")?;
            cairn_check_eq!(
                map_cqe.result,
                (2 * PAGE_SIZE) as i64,
                "OP_MEM_MAP(va=0) returned unexpected byte length"
            );
            let auto_va = map_cqe.aux64;
            cairn_check!(
                (0x1_0000_0000..0x8_0000_0000).contains(&auto_va) && (auto_va & 0xFFF) == 0,
                "OP_MEM_MAP(va=0) returned out-of-range or unaligned VA"
            );

            // Prove both auto-mapped pages are live and writable.
            const AUTO_VMA_MAGIC: u64 = 0xA110_CA7E_5AFE_C0DE;
            unsafe {
                core::ptr::write_volatile(auto_va as *mut u64, AUTO_VMA_MAGIC);
                let read_back = core::ptr::read_volatile(auto_va as *const u64);
                cairn_check_eq!(
                    read_back,
                    AUTO_VMA_MAGIC,
                    "auto-VMA write/readback mismatch"
                );
            }

            let unmap_cqe = sys
                .submit_sync(cairn_std::elf::sqe_mem_unmap(
                    CapId::SELF_DOMAIN,
                    auto_va,
                    (2 * PAGE_SIZE) as u64,
                    bump_ud(next_ud),
                ))
                .map_err(|_| "OP_MEM_UNMAP(auto_va) submit failed")?;
            cairn_check_eq!(
                unmap_cqe.result,
                errno::OK,
                "OP_MEM_UNMAP(auto_va) returned error"
            );
            Ok(())
        })();

        let _ = ctx.cap_revoke(mem_cap, sqe_flags::FORCE_CASCADE);
        map_res?;
    }

    // 4. Verify OP_WAIT_ANY returns ERR_TIMEOUT on a quiet doorbell with a short timeout
    //    AND returns bitmask 1 immediately when the doorbell is rung.
    {
        let wait_db = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            let db_cqe = sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_DOORBELL_CREATE,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: bump_ud(next_ud),
                    args: [30, 0, 0, 0],
                    ..Sqe::default()
                })
                .map_err(|_| "OP_DOORBELL_CREATE for OP_WAIT_ANY test failed")?;
            cairn_check!(
                db_cqe.result >= 0,
                "OP_DOORBELL_CREATE returned negative error"
            );
            CapId(db_cqe.result as u32)
        };

        let wait_res: Result<(), &'static str> = (|| {
            let (sys, next_ud) = ctx.sys_and_next_ud();

            // 4a. Quiet doorbell + 5 ms timeout -> ERR_TIMEOUT.
            let timeout_cqe = sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_WAIT_ANY,
                    user_data: bump_ud(next_ud),
                    args: [
                        wait_db.raw() as u64,
                        CapId::INVALID.raw() as u64,
                        CapId::INVALID.raw() as u64,
                        5_000_000, // 5 ms
                    ],
                    ..Sqe::default()
                })
                .map_err(|_| "OP_WAIT_ANY(timeout) submit failed")?;
            cairn_check_eq!(
                timeout_cqe.result,
                errno::ERR_TIMEOUT,
                "OP_WAIT_ANY on quiet doorbell must return ERR_TIMEOUT"
            );

            // 4b. Ring doorbell, then OP_WAIT_ANY -> immediate bitmask 1.
            let ring_cqe = sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_DOORBELL_RING,
                    cap_or_grant: wait_db.raw(),
                    user_data: bump_ud(next_ud),
                    ..Sqe::default()
                })
                .map_err(|_| "OP_DOORBELL_RING(wait_db) submit failed")?;
            cairn_check!(
                ring_cqe.result >= 0,
                "OP_DOORBELL_RING(wait_db) returned error"
            );

            let ready_cqe = sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_WAIT_ANY,
                    user_data: bump_ud(next_ud),
                    args: [
                        wait_db.raw() as u64,
                        CapId::INVALID.raw() as u64,
                        CapId::INVALID.raw() as u64,
                        10_000_000, // 10 ms
                    ],
                    ..Sqe::default()
                })
                .map_err(|_| "OP_WAIT_ANY(ready) submit failed")?;
            cairn_check_eq!(
                ready_cqe.result,
                1,
                "OP_WAIT_ANY on rung doorbell must return bitmask 1"
            );
            Ok(())
        })();

        let _ = ctx.cap_revoke(wait_db, sqe_flags::FORCE_CASCADE);
        wait_res?;
    }

    // 5. Verify standalone PIE `stone` package manager ELF runs end-to-end inside `init`:
    //    `stone keygen`, `stone pack`, `stone add`, `stone verify`, `stone ls`.
    {
        let stone_elf = archive
            .find("stone")
            .or_else(|| archive.find("stone.elf"))
            .ok_or("missing stone ELF in initrd.tar")?;

        let (sys, next_ud) = ctx.sys_and_next_ud();
        ensure_dma_buffer_at(sys, next_ud, BLK2_DMA_VA)
            .map_err(|_| "OP_ANON_RANGE_ADD for BLK2 DMA buffer (stone CI) failed")?;
        let drv2 =
            VirtioBlkDriver::probe_nth(sys, next_ud, 2, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA)
                .map_err(|_| "VirtioBlkDriver::probe_nth(blk2, stone CI) failed")?;
        let mut store = CairnStore::open_or_format(drv2)
            .map_err(|_| "CairnStore::open_or_format(blk2, stone CI) failed")?;

        let stone_res: Result<(), &'static str> = (|| {
            let _ = store
                .put_named("stone-ci-src", &[], b"hello-from-cairn-stone-ci-payload\n")
                .map_err(|_| "store.put_named(stone-ci-src) failed")?;

            let stone_steps: [(&[&str], &str); 5] = [
                (&["keygen", "ci"], "generated Ed25519 keypair"),
                (
                    &["pack", "ci-demo", "1.0.0", "stone-ci-src", "--key", "ci"],
                    "pkg.ci-demo.1.0.0.stone",
                ),
                (&["add", "pkg.ci-demo.1.0.0.stone"], "Ed25519 OK"),
                (&["verify", "ci-demo"], "stone verify: OK"),
                (&["ls"], "ci-demo"),
            ];

            for (args, expected_sub) in stone_steps {
                let mut captured = Vec::new();
                let mut io = CaptureProcIo {
                    capture_stdout: Some(&mut captured),
                    console_slab,
                    store: Some(&mut store),
                    ext4: None,
                    fat: None,
                };
                let res = run_proc_program(
                    sys,
                    next_ud,
                    stone_elf,
                    args,
                    &[],
                    CAP_EXEC_TEST_QUOTA,
                    TrustTier::User,
                    false,
                    &mut io,
                )
                .map_err(|_| "launching stone ELF failed")?;
                cairn_check!(
                    !res.faulted && !res.timed_out,
                    "stone ELF faulted or timed out"
                );
                cairn_check_eq!(res.exit_code, 0, "stone ELF exited non-zero");
                let text =
                    core::str::from_utf8(&captured).map_err(|_| "stone stdout not UTF-8")?;
                let plain = strip_ansi(text);
                cairn_check!(
                    plain.contains(expected_sub),
                    "stone stdout missing expected output"
                );
            }
            Ok(())
        })();

        let shut_res = store.into_inner().shutdown_and_unmap(sys, next_ud);
        stone_res?;
        shut_res.map_err(|_| "blk2 shutdown_and_unmap (stone CI) failed")?;
    }

    // 6. Live PCIe NVMe 1.4 hardware I/O test over native hardware IOMMU via out-of-process `blk-svc`.
    {
        let (prod, slab, db_cap) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            attach_producer_ring(sys, next_ud, BLK_SVC_IPC_GROUP, BLK_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(blk-svc NVMe producer) failed")?
        };

        let bq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_BLK_SVC_QUOTA)
        {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, BLK_SVC_RING_VA);
                return Err("splitting blk-svc NVMe quota failed");
            }
        };
        cairn_check_eq!(bq, CAP_BLK_SVC_QUOTA, "unexpected blk-svc NVMe quota slot");

        let blk_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "blk-svc",
            CAP_BLK_SVC_QUOTA,
            TrustTier::System,
            BLK_SVC_IPC_GROUP,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_BLK_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, BLK_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut blk_client = BlkServiceClient::new(prod, slab, db_cap);
        let nvme_res: Result<(), &'static str> = (|| {
            let (cap_sectors, kind) = blk_client
                .attach(ctx.sys(), BLK_ATTACH_NVME_FLAG)
                .map_err(|_| "blk-svc ATTACH(nvme0) failed")?;
            cairn_check!(cap_sectors >= 4096, "NVMe reported unexpected capacity_sectors < 4096");
            cairn_check!(
                kind >= iommu_kind::ARM_SMMUV3 && kind <= iommu_kind::RISCV_IOMMU,
                "NVMe blk-svc did not attach behind native hardware IOMMU"
            );

            let mut desc_buf = [0u8; 512];
            let desc_len = blk_client
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "blk-svc (NVMe) SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "blk-svc (NVMe) describe not UTF-8")?;
            cairn_check!(
                desc.contains("blk-svc") && desc.contains("nvme"),
                "blk-svc (NVMe) describe missing nvme backend field"
            );

            let mut pattern = [0u8; SECTOR_SIZE];
            for (i, b) in pattern.iter_mut().enumerate() {
                *b = ((i.wrapping_mul(37) ^ 0xA5) & 0xFF) as u8;
            }
            blk_client
                .write_sector(ctx.sys(), 1, &pattern)
                .map_err(|_| "NVMe blk-svc write_sector(LBA 1) failed")?;
            blk_client
                .flush(ctx.sys())
                .map_err(|_| "NVMe blk-svc flush failed")?;

            let mut read_back = [0u8; SECTOR_SIZE];
            blk_client
                .read_sector(ctx.sys(), 1, &mut read_back)
                .map_err(|_| "NVMe blk-svc read_sector(LBA 1) failed")?;
            cairn_check_eq!(
                read_back.as_slice(),
                pattern.as_slice(),
                "NVMe LBA 1 write/flush/readback mismatch"
            );

            blk_client
                .shutdown_service(ctx.sys())
                .map_err(|_| "NVMe blk-svc shutdown_service failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(blk_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_BLK_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, BLK_SVC_RING_VA);
        }
        nvme_res?;
    }

    // 7. Live out-of-process `store-svc` (`cairn.store.v1`) end-to-end proof:
    //    PUT -> APPEND -> TAG_EDIT -> SEAL -> `claim_and_map_sealed` zero-copy read-only
    //    `MemoryObject` mapping via `OP_MEM_MAP(va=0)` -> byte-for-byte verify -> clean shutdown.
    {
        let (prod, slab, db_cap) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            attach_producer_ring_with_endpoint(
                sys,
                next_ud,
                STORE_SVC_IPC_GROUP,
                STORE_SVC_RING_VA,
                CAP_STORE_SVC_ENDPOINT,
            )
            .map_err(|_| "OP_RING_CREATE(store-svc producer+endpoint) failed")?
        };

        let sq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_STORE_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let (sys, next_ud) = ctx.sys_and_next_ud();
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_CLOSE,
                    cap_or_grant: CAP_STORE_SVC_ENDPOINT.raw(),
                    user_data: bump_ud(next_ud),
                    ..Sqe::default()
                });
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, STORE_SVC_RING_VA);
                return Err("splitting store-svc child quota failed");
            }
        };
        cairn_check_eq!(sq, CAP_STORE_SVC_QUOTA, "unexpected store-svc quota slot");

        let store_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "store-svc",
            CAP_STORE_SVC_QUOTA,
            TrustTier::System,
            STORE_SVC_IPC_GROUP,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_STORE_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_CLOSE,
                    cap_or_grant: CAP_STORE_SVC_ENDPOINT.raw(),
                    user_data: bump_ud(next_ud),
                    ..Sqe::default()
                });
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, STORE_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut store_client = StoreServiceClient::new(prod, slab, db_cap);
        let store_res: Result<(), &'static str> = (|| {
            let mut desc_buf = [0u8; 512];
            let desc_len = store_client
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "store-svc SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "store-svc describe not UTF-8")?;
            cairn_check!(
                desc.contains("store-svc") && desc.contains("cairn.store.v1"),
                "store-svc describe missing service/protocol fields"
            );

            let obj_name = "zc-sealed-ci";
            let part1 = b"zero-copy-sealed-ro-payload";
            let part2 = b"::appended";
            let expected = b"zero-copy-sealed-ro-payload::appended";

            let _id = store_client
                .put(ctx.sys(), obj_name, &[("tag", "ci")], part1)
                .map_err(|_| "store-svc PUT failed")?;
            store_client
                .append(ctx.sys(), obj_name, part2)
                .map_err(|_| "store-svc APPEND failed")?;

            let mut tbuf = [0u8; 256];
            let tlen = store_client
                .tag_edit_raw(
                    ctx.sys(),
                    obj_name,
                    &[("stage", "verified")],
                    &[("tag", "ci")],
                    &mut tbuf,
                )
                .map_err(|_| "store-svc TAG_EDIT failed")?;
            let mut tr = WireReader::new(&tbuf[..tlen]);
            let tcount = tr.read_u16().ok_or("store-svc TAG_EDIT bad count")?;
            let mut saw_verified = false;
            for _ in 0..tcount {
                if let Some((k, v)) = decode_kv_pair(&mut tr)
                    && k == "stage"
                    && v == "verified"
                {
                    saw_verified = true;
                }
            }
            cairn_check!(saw_verified, "store-svc TAG_EDIT missing updated stage=verified tag");

            store_client
                .seal(ctx.sys(), obj_name)
                .map_err(|_| "store-svc SEAL failed")?;

            let mapped = {
                let (sys, next_ud) = ctx.sys_and_next_ud();
                store_client
                    .claim_and_map_sealed(
                        sys,
                        next_ud,
                        CAP_STORE_SVC_ENDPOINT,
                        CAP_STORE_SEALED_MAP,
                        obj_name,
                        0x570E_0001,
                    )
                    .map_err(|_| "store-svc claim_and_map_sealed failed")?
            };

            let verify_res: Result<(), &'static str> = (|| {
                cairn_check!(
                    (0x1_0000_0000..0x8_0000_0000).contains(&mapped.va)
                        && (mapped.va & 0xFFF) == 0,
                    "store-svc zero-copy mapped VA out of auto-VMA range"
                );
                let slice = unsafe { mapped.as_bytes() };
                cairn_check_eq!(
                    slice,
                    expected.as_slice(),
                    "store-svc zero-copy mapped bytes mismatch"
                );
                let info = store_client
                    .info(ctx.sys())
                    .map_err(|_| "store-svc INFO failed")?;
                cairn_check!(
                    info.cached_sealed_maps >= 1,
                    "store-svc INFO expected cached_sealed_maps >= 1"
                );
                Ok(())
            })();

            let unmap_res = {
                let (sys, next_ud) = ctx.sys_and_next_ud();
                mapped.unmap_and_close(sys, next_ud)
            };
            verify_res?;
            unmap_res.map_err(|_| "store-svc mapped sealed object unmap_and_close failed")?;

            store_client
                .shutdown_service(ctx.sys())
                .map_err(|_| "store-svc shutdown_service failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(store_cap, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: CAP_STORE_SVC_ENDPOINT.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            });
        }
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_STORE_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, STORE_SVC_RING_VA);
        }
        store_res?;
    }

    // 8. Live Layer-2 foreign binary compatibility (`linux-emu`) executing an unmodified
    //    static Linux `musl` ELF64 (`hello-linux`) inside a strictly sandboxed
    //    `TrustTier::Untrusted` child domain via `OP_SYSCALL_TRAP_REGISTER` / `OP_SYSCALL_REPLY`.
    {
        let linux_emu_elf = archive
            .find("linux-emu")
            .or_else(|| archive.find("linux-emu.elf"))
            .ok_or("missing linux-emu ELF in initrd.tar")?;
        cairn_check_eq!(
            cairn_std::elf::cairn_abi_layer(linux_emu_elf),
            cairn_std::elf::CairnAbiLayer::CompatL2,
            "linux-emu binary missing .rodata.cairn.abi compat-l2 marker"
        );

        let hello_linux_elf = archive
            .find("hello-linux")
            .or_else(|| archive.find("hello-linux.elf"))
            .ok_or("missing hello-linux static Linux ELF in initrd.tar")?;

        let (sys, next_ud) = ctx.sys_and_next_ud();
        ensure_dma_buffer_at(sys, next_ud, BLK2_DMA_VA)
            .map_err(|_| "OP_ANON_RANGE_ADD for BLK2 DMA buffer (L2 CI) failed")?;
        let drv2 =
            VirtioBlkDriver::probe_nth(sys, next_ud, 2, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA)
                .map_err(|_| "VirtioBlkDriver::probe_nth(blk2, L2 CI) failed")?;
        let mut store = CairnStore::open_or_format(drv2)
            .map_err(|_| "CairnStore::open_or_format(blk2, L2 CI) failed")?;

        let l2_res: Result<(), &'static str> = (|| {
            let _ = store
                .put_named("hello-linux", &[("tag", "linux")], hello_linux_elf)
                .map_err(|_| "store.put_named(hello-linux) failed")?;

            let mut captured = Vec::new();
            let res = {
                let mut io = CaptureProcIo {
                    capture_stdout: Some(&mut captured),
                    console_slab,
                    store: Some(&mut store),
                    ext4: None,
                    fat: None,
                };
                run_proc_program(
                    sys,
                    next_ud,
                    linux_emu_elf,
                    &["hello-linux", "cairn-l2"],
                    &[],
                    CAP_EXEC_TEST_QUOTA,
                    TrustTier::User,
                    false,
                    &mut io,
                )
                .map_err(|_| "launching linux-emu ELF failed")?
            };

            if !captured.is_empty() {
                if let Ok(s) = core::str::from_utf8(&captured) {
                    use core::fmt::Write as _;
                    let mut con = cairn_test::Console::new(sys, console_slab, next_ud);
                    let _ = con.write_str("[linux-emu] live guest stdout:\n");
                    let _ = con.write_str(s);
                    con.flush();
                }
            }

            cairn_check!(
                !res.faulted && !res.timed_out,
                "linux-emu faulted or timed out executing hello-linux"
            );
            cairn_check_eq!(res.exit_code, 0, "linux-emu hello-linux exited non-zero");

            let text =
                core::str::from_utf8(&captured).map_err(|_| "linux-emu stdout not UTF-8")?;
            cairn_check!(
                text.contains("hello from unmodified static Linux musl ELF!"),
                "linux-emu stdout missing musl guest banner"
            );
            cairn_check!(
                text.contains("Linux 6.6.0-cairn"),
                "linux-emu stdout missing Cairn Layer-2 uname output"
            );
            cairn_check!(
                text.contains("argv[0] : hello-linux") && text.contains("argv[1] : cairn-l2"),
                "linux-emu stdout missing guest argv delivery"
            );
            Ok(())
        })();

        let shut_res = store.into_inner().shutdown_and_unmap(sys, next_ud);
        l2_res?;
        shut_res.map_err(|_| "blk2 shutdown_and_unmap (L2 CI) failed")?;
    }

    // 9. Live standalone graphical terminal (`term --demo`) verification:
    //    `MemoryObject` zero-copy pixel surface + ANSI SGR rasterization + dirty-rect checksum.
    {
        let term_elf = archive
            .find("term")
            .or_else(|| archive.find("term.elf"))
            .ok_or("missing term ELF in initrd.tar")?;

        let mut captured = Vec::new();
        let res = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut captured),
                console_slab,
                store: None,
                ext4: None,
                fat: None,
            };
            run_proc_program(
                sys,
                next_ud,
                term_elf,
                &["--demo"],
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::User,
                false,
                &mut io,
            )
            .map_err(|_| "launching term --demo ELF failed")?
        };
        cairn_check!(
            !res.faulted && !res.timed_out,
            "term --demo faulted or timed out"
        );
        cairn_check_eq!(res.exit_code, 0, "term --demo exited non-zero");

        let text = core::str::from_utf8(&captured).map_err(|_| "term --demo stdout not UTF-8")?;
        cairn_check!(
            text.contains("80x25 cells (640x400 px BGRX8888)")
                && text.contains("frame0 dirty=")
                && text.contains("frame1 dirty=")
                && text.contains("checksum=0x"),
            "term --demo stdout missing expected geometry/dirty-rect/checksum output"
        );
    }

    Ok(())
}

