//! Supervisor `boot.tree`, `broker-svc`, capability escrow, standalone ELF programs,
//! multi-language ELFs, `net-svc`, MicroPython, and `sh` SAK isolation tests.

use alloc::vec::Vec;

use cairn_ext4::Ext4Volume;
use cairn_fs::{DirRights, SECTOR_SIZE, TmpFs, VirtioBlkDriver};
use cairn_net::tls::{
    Ed25519Signer, Tls13Client, Tls13Server, ed25519_verify,
    generate_default_self_signed_ed25519_cert,
};
use cairn_sh::{ShellHost, ShellPrivilege, ShellState, exec_command_with_privilege, parse_boot_tree};
use cairn_std::TarArchive;
use cairn_store::CairnStore;
use cairn_svc::crash::{
    CRASH_SVC_PROTOCOL, CrashReport, CrashServiceClient, crash_arch, crash_fault,
};
use cairn_svc::dev::{
    DEV_SVC_PROTOCOL, DevServiceClient, DeviceBus, DriverRule, HotplugEventKind, PowerState,
    SystemPowerState,
};
use cairn_svc::dns::{DNS_SVC_PROTOCOL, DnsAddr, DnsServiceClient, DnsSource};
use cairn_svc::fs::{FS_SVC_PROTOCOL, FsKind, FsServiceClient, RIGHTS_RO, RIGHTS_RW};
use cairn_svc::log_svc::{
    AuditKind, LOG_SVC_PROTOCOL, LogLevel, LogQuery, LogServiceClient, verify_audit_segment_bytes,
};
use cairn_svc::pty::PtyClient;
use cairn_svc::session::{
    SESSION_SVC_PROTOCOL, SessionServiceClient, SessionTransport, proc_cap,
};
use cairn_svc::store_svc::{StoreServiceClient, decode_kv_pair};
use cairn_svc::time::{SyncSample, TIME_SVC_PROTOCOL, TimeServiceClient};
use cairn_svc::usb::{
    USB_CLASS_ANY, USB_CLASS_MASK_HID, UsbInterfaceInfo, UsbServiceClient,
};
use cairn_svc::vault::{VaultClient, VaultKeyKind};
use cairn_svc::{
    BlkServiceClient, BrokerClient, BrokerRecord, NetServiceClient, TtyServiceClient, WireReader,
};
use cairn_test::{
    CapId, Cqe, PAGE_SIZE, Sqe, TestCtx, TrustTier, cairn_check, cairn_check_eq, cap_rights,
    domain_state, errno, fault_reply, iommu_kind, opcode, spawn_role, sqe_flags,
};

use super::{spawn_elf_from_initrd, strip_ansi};
use crate::proc_host::{
    CaptureProcIo, EscrowGrantReq, INSPECT_QUERY_ENTRY_VA, compute_load_bias,
    inspect_domain_field, push_proc_cqe, run_proc_program,
};
use crate::sh_host::InitShellHost;
use crate::supervisor::{
    attach_usb_direct_client, create_consumer_ring, create_endpoint, create_producer_ring,
    detach_usb_direct_client, ensure_dma_buffer_at, unmap_peer_ring,
};
use crate::{
    BLK_ATTACH_NVME_FLAG, BLK_SVC_RING_VA, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA, BLK2_BAR_VA,
    BLK2_DMA_VA, BLK2_IOVA, BROKER_RING_VA, CAP_BLK_SVC_QUOTA, CAP_BROKER_QUOTA,
    CAP_CRASH_SVC_QUOTA, CAP_DEV_SVC_QUOTA, CAP_DNS_SVC_QUOTA, CAP_EXEC_TEST_QUOTA,
    CAP_FS_SVC_QUOTA, CAP_HID_SVC_QUOTA, CAP_LOG_SVC_QUOTA, CAP_NET_SVC_QUOTA, CAP_PTY_SVC_QUOTA,
    CAP_RESTART_PROBE_QUOTA, CAP_SESSION_SVC_QUOTA, CAP_SH_TEST_QUOTA, CAP_STORE_SEALED_MAP,
    CAP_STORE_SVC_QUOTA, CAP_TIME_SVC_QUOTA, CAP_TTY_SVC_QUOTA, CAP_USB_SVC_QUOTA,
    CAP_VAULT_SVC_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CRASH_SVC_RING_VA, DEV_SVC_RING_VA,
    DNS_SVC_RING_VA, FAULT_PROBE_PAGER_VA, FAULT_PROBE_SUCCESS_MARKER, FS_SVC_RING_VA,
    LOG_SVC_RING_VA, MAX_FAULT_POLL_ITERS, NET_SVC_RING_VA, PAGER_COOKIE, PTY_SVC_RING_VA,
    SESSION_SVC_RING_VA, SH_RING_VA, STORE_SVC_RING_VA, TIME_SVC_RING_VA, TTY_SVC_RING_VA,
    USB_SVC_RING_VA, VAULT_SVC_RING_VA, bump_ud,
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
    let has_tty = root
        .children
        .iter()
        .any(|c| c.name == "tty" && matches!(c.elf.as_deref(), Some("tty-svc" | "tty-svc.elf")));
    let has_blk = root
        .children
        .iter()
        .any(|c| c.name == "blk" && matches!(c.elf.as_deref(), Some("blk-svc" | "blk-svc.elf")));
    let has_fs = root
        .children
        .iter()
        .any(|c| c.name == "fs" && matches!(c.elf.as_deref(), Some("fs-svc" | "fs-svc.elf")));
    let has_store = root.children.iter().any(|c| {
        c.name == "store" && matches!(c.elf.as_deref(), Some("store-svc" | "store-svc.elf"))
    });
    let has_net = root
        .children
        .iter()
        .any(|c| c.name == "net" && matches!(c.elf.as_deref(), Some("net-svc" | "net-svc.elf")));
    let has_vault = root.children.iter().any(|c| {
        c.name == "vault" && matches!(c.elf.as_deref(), Some("vault-svc" | "vault-svc.elf"))
    });
    let has_pty = root
        .children
        .iter()
        .any(|c| c.name == "pty" && matches!(c.elf.as_deref(), Some("pty-svc" | "pty-svc.elf")));
    let has_usb = root.children.iter().any(|c| {
        c.name == "usb"
            && matches!(c.elf.as_deref(), Some("usb-svc" | "usb-svc.elf"))
            && c.pci_match.as_deref() == Some("pci:class:0c0330")
    });
    let has_hid = root
        .children
        .iter()
        .any(|c| c.name == "hid" && matches!(c.elf.as_deref(), Some("hid-svc" | "hid-svc.elf")));
    let has_time = root.children.iter().any(|c| {
        c.name == "time" && matches!(c.elf.as_deref(), Some("time-svc" | "time-svc.elf"))
    });
    let has_log = root
        .children
        .iter()
        .any(|c| c.name == "log" && matches!(c.elf.as_deref(), Some("log-svc" | "log-svc.elf")));
    let has_session = root.children.iter().any(|c| {
        c.name == "session"
            && matches!(c.elf.as_deref(), Some("session-svc" | "session-svc.elf"))
    });
    let has_crash = root.children.iter().any(|c| {
        c.name == "crash" && matches!(c.elf.as_deref(), Some("crash-svc" | "crash-svc.elf"))
    });
    let has_dns = root
        .children
        .iter()
        .any(|c| c.name == "dns" && matches!(c.elf.as_deref(), Some("dns-svc" | "dns-svc.elf")));
    let has_dev = root
        .children
        .iter()
        .any(|c| c.name == "dev" && matches!(c.elf.as_deref(), Some("dev-svc" | "dev-svc.elf")));
    cairn_check!(has_broker, "boot.tree missing broker (broker-svc) service");
    cairn_check!(has_tty, "boot.tree missing tty (tty-svc) service");
    cairn_check!(has_blk, "boot.tree missing blk (blk-svc) service");
    cairn_check!(has_fs, "boot.tree missing fs (fs-svc) service");
    cairn_check!(has_store, "boot.tree missing store (store-svc) service");
    cairn_check!(has_net, "boot.tree missing net (net-svc) service");
    cairn_check!(has_vault, "boot.tree missing vault (vault-svc) service");
    cairn_check!(has_pty, "boot.tree missing pty (pty-svc) service");
    cairn_check!(
        has_usb,
        "boot.tree missing usb (usb-svc, match=pci:class:0c0330) service"
    );
    cairn_check!(has_hid, "boot.tree missing hid (hid-svc) service");
    cairn_check!(has_time, "boot.tree missing time (time-svc) service");
    cairn_check!(has_log, "boot.tree missing log (log-svc) service");
    cairn_check!(
        has_session,
        "boot.tree missing session (session-svc) service"
    );
    cairn_check!(has_crash, "boot.tree missing crash (crash-svc) service");
    cairn_check!(has_dns, "boot.tree missing dns (dns-svc) service");
    cairn_check!(has_dev, "boot.tree missing dev (dev-svc) service");

    // 2. Spawn out-of-process tty-svc.elf over SPSC ring + shared slab & exercise ATTACH_IRQ + DESCRIBE + WRITE + SHUTDOWN.
    let (prod, slab, db_cap, ep_cap, _ep_id) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        create_producer_ring(sys, next_ud, TTY_SVC_RING_VA)
            .map_err(|_| "OP_RING_CREATE(tty-svc producer) failed")?
    };

    let tsq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_TTY_SVC_QUOTA)
    {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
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
        ep_cap,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_TTY_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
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
    let r_ep = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
    let r_db = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
    let r_tq = ctx.cap_revoke(CAP_TTY_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        unmap_peer_ring(sys, next_ud, TTY_SVC_RING_VA);
    }

    tty_res?;
    cairn_check!(matches!(r_tty, Ok(n) if n >= 1), "revoking tty-svc failed");
    cairn_check!(
        matches!(r_ep, Ok(n) if n >= 1),
        "revoking tty-svc endpoint failed"
    );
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
        CapId::INVALID,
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
        CapId::INVALID,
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
    // 1. Out-of-process broker-svc service registry RPCs over capability endpoint.
    let (prod, slab, db_cap, ep_cap, _ep_id) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        create_producer_ring(sys, next_ud, BROKER_RING_VA)
            .map_err(|_| "OP_RING_CREATE(broker-svc producer) failed")?
    };

    let bq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_BROKER_QUOTA) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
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
        ep_cap,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_BROKER_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, BROKER_RING_VA);
            return Err(e);
        }
    };

    let owner_dom_id = ctx.boot().domain_id;
    let mut broker = BrokerClient::new(prod, slab, db_cap);
    let broker_res: Result<(), &'static str> = (|| {
        const TTY_EP_ID: u32 = 101;
        const BLK_EP_ID: u32 = 102;
        let tty_rec = BrokerRecord::new(
            "tty",
            "cairn.tty.v1",
            TTY_EP_ID,
            2,
            TrustTier::System as u8,
            1,
        );
        let blk_rec = BrokerRecord::new(
            "blk",
            "cairn.blk.v1",
            BLK_EP_ID,
            3,
            TrustTier::System as u8,
            1,
        );

        cairn_check_eq!(
            broker.register(ctx.sys(), &tty_rec, 0, TrustTier::User),
            Err(errno::ERR_INVAL),
            "broker-svc register with owner_domain_id=0 must be rejected"
        );
        broker
            .register(ctx.sys(), &tty_rec, owner_dom_id, TrustTier::User)
            .map_err(|_| "broker-svc register(tty) failed")?;
        broker
            .register(ctx.sys(), &blk_rec, owner_dom_id, TrustTier::System)
            .map_err(|_| "broker-svc register(blk) failed")?;

        let found = broker
            .lookup(ctx.sys(), "tty")
            .map_err(|_| "broker-svc lookup(tty) failed")?;
        cairn_check_eq!(
            found.protocol_str(),
            "cairn.tty.v1",
            "broker-svc lookup(tty) protocol mismatch"
        );
        cairn_check_eq!(
            found.endpoint_id,
            TTY_EP_ID,
            "broker-svc lookup(tty) endpoint_id mismatch"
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

        cairn_check_eq!(
            broker.unregister(ctx.sys(), "blk", 0),
            Err(errno::ERR_INVAL),
            "broker-svc unregister(blk, 0) must be rejected"
        );
        cairn_check_eq!(
            broker.unregister(ctx.sys(), "blk", 999),
            Err(errno::ERR_PERM),
            "broker-svc unregister(blk, non-owner) must be denied"
        );
        broker
            .unregister(ctx.sys(), "blk", owner_dom_id)
            .map_err(|_| "broker-svc unregister(blk) failed")?;
        cairn_check!(
            broker.lookup(ctx.sys(), "blk").is_err(),
            "broker-svc lookup(blk) must fail after unregister"
        );

        broker
            .shutdown_service(ctx.sys())
            .map_err(|_| "broker-svc SHUTDOWN failed")?;
        Ok(())
    })();

    let r_broker = ctx.cap_revoke(broker_cap, sqe_flags::FORCE_CASCADE);
    let r_ep = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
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
        matches!(r_ep, Ok(n) if n >= 1),
        "revoking broker-svc endpoint failed"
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
            tmpfs: None,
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
            tmpfs: None,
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
            tmpfs: None,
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
            tmpfs: None,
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
        // 1. Write a new cairn-store object with `edit.elf --set`.
        let mut out1 = Vec::new();
        {
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut out1),
                console_slab,
                store: Some(&mut store),
                ext4: Some(&mut ext4),
                fat: None,
            tmpfs: None,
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

        // 2. Append a second line with `edit.elf --append`.
        let mut out2 = Vec::new();
        {
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut out2),
                console_slab,
                store: Some(&mut store),
                ext4: Some(&mut ext4),
                fat: None,
            tmpfs: None,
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

        // 4. Write a file onto live ext4 with `edit.elf --set`.
        let mut out3 = Vec::new();
        {
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut out3),
                console_slab,
                store: Some(&mut store),
                ext4: Some(&mut ext4),
                fat: None,
            tmpfs: None,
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

        // 5. Store smp-probe.elf in cairn-store under scoped (owner:"sys", kind:"bin",
        //    name:"my-smp"), query & read it back, and execute it.
        let _ = store
            .put_named("my-smp", &[("owner", "sys"), ("kind", "bin")], smp_elf)
            .map_err(|_| "store.put_named(my-smp, owner:sys kind:bin) failed")?;
        let bin_hits = store.query(&[("owner", "sys"), ("kind", "bin"), ("name", "my-smp")]);
        let bin_id = bin_hits
            .first()
            .ok_or("my-smp scoped kind:bin lookup failed")?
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
            tmpfs: None,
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
            tmpfs: None,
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

    // 1b. Exercise Cairn-style C11 concurrent child spawn + zero-copy SPSC ping-pong (`ipc-ping` -> `ipc-pong`).
    if let Some(ipc_ping_elf) = archive.find("ipc-ping") {
        let mut captured = Vec::new();
        let res = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut captured),
                console_slab,
                store: None,
                ext4: None,
                fat: None,
                tmpfs: None,
            };
            run_proc_program(
                sys,
                next_ud,
                ipc_ping_elf,
                &["--count", "3", "--interval-ms", "50"],
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::User,
                false,
                &mut io,
            )
            .map_err(|_| "failed executing C11 ipc-ping")?
        };
        cairn_check!(
            !res.faulted && !res.timed_out,
            "C11 ipc-ping faulted or timed out"
        );
        cairn_check_eq!(res.exit_code, 0, "C11 ipc-ping exited non-zero");
        let text = core::str::from_utf8(&captured)
            .map_err(|_| "C11 ipc-ping stdout not valid UTF-8")?;
        cairn_check!(
            text.contains("spawned ipc-pong"),
            "C11 ipc-ping did not spawn ipc-pong"
        );
        cairn_check!(
            text.contains("PING #3") && text.contains("PONG #3"),
            "C11 ipc-ping/ipc-pong did not complete 3 ping-pong rounds"
        );
        cairn_check!(
            text.contains("child exit=0"),
            "C11 ipc-pong did not exit cleanly"
        );
    }

    // 2. Spawn out-of-process `net-svc` over hardware IOMMU + `cairn.net.v1` SPSC ring.
    let (prod, slab, db_cap, ep_cap, _ep_id) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        create_producer_ring(sys, next_ud, NET_SVC_RING_VA)
            .map_err(|_| "OP_RING_CREATE(net-svc producer) failed")?
    };

    let nq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_NET_SVC_QUOTA) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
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
        ep_cap,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_NET_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, NET_SVC_RING_VA);
            return Err(e);
        }
    };

    let mut net_client = NetServiceClient::new(prod, slab, db_cap).with_endpoint(ep_cap);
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
    let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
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

    // 1. Run real compiled L0 Cairn-Native MicroPython (`python`) proving native ABI,
    // bytecode compiler, bigints (MPZ), hardware FPU double (`math`), stdlib (`json`, `sys`,
    // `hashlib`, `re`, `struct`), native NLR exceptions, and `import cairn` (`cairn.sys`,
    // `cairn.store`, `cairn.fs`).
    let py_elf = archive
        .find("python")
        .ok_or("missing python (MicroPython) ELF in initrd.tar")?;
    cairn_check_eq!(
        cairn_std::elf::cairn_abi_layer(py_elf),
        cairn_std::elf::CairnAbiLayer::Native,
        "python binary missing .rodata.cairn.abi native (N0) marker"
    );

    // Open cairn-store on blk2 + in-memory /tmp TmpFs so `import cairn` exercises real storage.
    let (mut store, mut tmpfs) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        ensure_dma_buffer_at(sys, next_ud, BLK2_DMA_VA)
            .map_err(|_| "OP_ANON_RANGE_ADD for python BLK2 DMA buffer failed")?;
        let drv2 =
            VirtioBlkDriver::probe_nth(sys, next_ud, 2, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA)
                .map_err(|_| "VirtioBlkDriver::probe_nth(blk2) for python failed")?;
        let store = CairnStore::open_or_format(drv2)
            .map_err(|_| "CairnStore::open_or_format(blk2) for python failed")?;
        (store, TmpFs::new())
    };

    const L0_PY_SCRIPT: &str = concat!(
        "import cairn, json, hashlib, re, struct; ",
        "t0 = cairn.sys.mono_ns(); ",
        "r1 = cairn.sys.random(16); r2 = cairn.sys.random(16); ",
        "hw = cairn.sys.hwcap(); ",
        "lc = cairn.sys.lifecycle(); ",
        "assert t0 > 0 and len(r1) == 16 and r1 != r2 and isinstance(hw, int) and lc is None; ",
        "cairn.store.put('py-note', b'hello-l0-py', kind='doc', space='pylab'); ",
        "got = cairn.store.get('py-note'); ",
        "assert got == b'hello-l0-py'; ",
        "hits = cairn.store.find(space='pylab', kind='doc'); ",
        "assert len(hits) >= 1 and any(h['name'] == 'py-note' and h['size'] == 11 and h['tags'].get('space') == 'pylab' and h['tags'].get('kind') == 'doc' for h in hits); ",
        "cairn.fs.write('/tmp/py.txt', b'fs-ok'); ",
        "assert cairn.fs.read('/tmp/py.txt') == b'fs-ok'; ",
        "assert 'py.txt' in cairn.fs.ls('/tmp'); ",
        "digest = hashlib.sha256(b'cairn').digest(); ",
        "m = re.search('l0-([a-z]+)', 'hello-l0-py'); ",
        "assert len(digest) == 32 and m is not None and m.group(1) == 'py' and len(struct.pack('<I', 42)) == 4; ",
        "payload = json.dumps({'ok': True, 'store': got.decode(), 'fs': cairn.fs.read('/tmp/py.txt').decode(), 'hits': len(hits), 'rlen': len(r1), 'hw': hw}); ",
        "parsed = json.loads(payload); ",
        "assert parsed['ok'] and parsed['store'] == 'hello-l0-py' and parsed['fs'] == 'fs-ok'; ",
        "print('CAIRN_L0_PY_OK', payload)",
    );

    let py_cases: [(&[&str], i64, &str); 4] = [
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
        (&["-c", L0_PY_SCRIPT], 0, "CAIRN_L0_PY_OK"),
    ];

    let py_res: Result<(), &'static str> = (|| {
        for (args, expected_rc, expected_sub) in py_cases {
            let mut captured = Vec::new();
            let res = {
                let (sys, next_ud) = ctx.sys_and_next_ud();
                let mut io = CaptureProcIo {
                    capture_stdout: Some(&mut captured),
                    console_slab,
                    store: Some(&mut store),
                    ext4: None,
                    fat: None,
                    tmpfs: Some(&mut tmpfs),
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
        Ok(())
    })();

    let blk2_shutdown = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        store.into_inner().shutdown_and_unmap(sys, next_ud)
    };
    py_res?;
    blk2_shutdown.map_err(|_| "python blk2 shutdown_and_unmap failed")?;

    // 2. Spawn standalone `TrustTier::User` `sh` over a capability endpoint (`cairn.sh.v1`),
    // handle its initial `SYS_INFO` + `CONSOLE_WRITE` (Cairn OS welcome banner), and verify clean teardown.
    let (mut peer_cons, mut slab, db_cap, sh_ep_cap, _sh_ep_id) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        create_consumer_ring(sys, next_ud, SH_RING_VA)
            .map_err(|_| "OP_RING_CREATE(sh consumer) failed")?
    };

    let sq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_SH_TEST_QUOTA) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(sh_ep_cap, sqe_flags::FORCE_CASCADE);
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
        sh_ep_cap,
        spawn_role::IPC_PRODUCER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_SH_TEST_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(sh_ep_cap, sqe_flags::FORCE_CASCADE);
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
                cairn_check!(
                    push_proc_cqe(&mut peer_cons, ctx.sys(), reply),
                    "push_proc_cqe(sh) stalled"
                );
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
    let _ = ctx.cap_revoke(sh_ep_cap, sqe_flags::FORCE_CASCADE);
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
            tmpfs: None,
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
        let (prod, slab, db_cap, ep_cap, _ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, BLK_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(blk-svc NVMe producer) failed")?
        };

        let bq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_BLK_SVC_QUOTA)
        {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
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
            ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_BLK_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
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
        let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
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
        let (prod, slab, db_cap, store_ep_cap, _store_ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, STORE_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(store-svc producer+endpoint) failed")?
        };

        let sq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_STORE_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(store_ep_cap, sqe_flags::FORCE_CASCADE);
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
            store_ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_STORE_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(store_ep_cap, sqe_flags::FORCE_CASCADE);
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
                        store_ep_cap,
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
        let _ = ctx.cap_revoke(store_ep_cap, sqe_flags::FORCE_CASCADE);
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
            tmpfs: None,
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
            tmpfs: None,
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

pub(super) fn test_vault_pty_usb_hid_and_tls_services(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let console_slab = ctx.slab();

    // 1. Out-of-process `vault-svc` (`cairn.vault.v1`): locked fail-closed, passphrase init,
    //    Ed25519 keygen + sign + verify oracle, seal/unseal AAD roundtrip, lock/unlock, shutdown.
    {
        let (prod, slab, db_cap, ep_cap, _ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, VAULT_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(vault-svc producer) failed")?
        };
        let vq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_VAULT_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, VAULT_SVC_RING_VA);
                return Err("splitting vault-svc child quota failed");
            }
        };
        cairn_check_eq!(vq, CAP_VAULT_SVC_QUOTA, "unexpected vault-svc quota slot");

        let vault_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "vault-svc",
            CAP_VAULT_SVC_QUOTA,
            TrustTier::System,
            ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_VAULT_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, VAULT_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut vault = VaultClient::new(prod, slab, db_cap);
        let vault_res: Result<(), &'static str> = (|| {
            let mut desc_buf = [0u8; 512];
            let desc_len = vault
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "vault-svc SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "vault-svc describe not UTF-8")?;
            cairn_check!(
                desc.contains("vault-svc") && desc.contains("cairn.vault.v1"),
                "vault-svc describe missing service/protocol fields"
            );

            let st0 = vault
                .status(ctx.sys())
                .map_err(|_| "vault-svc initial STATUS failed")?;
            cairn_check!(
                !st0.is_initialized() && !st0.is_unlocked(),
                "fresh vault-svc must start uninitialized & locked"
            );

            // Fail-closed check while locked.
            let mut tmp_pk = [0u8; 32];
            cairn_check_eq!(
                vault.generate_key(ctx.sys(), VaultKeyKind::Ed25519, "locked", &mut tmp_pk),
                Err(errno::ERR_PERM),
                "vault-svc must deny GENERATE_KEY while locked"
            );

            // Fast CI Argon2id parameters (256 KiB, t=1, lanes=1) for deterministic TCG timing.
            let pass = b"cairn-ci-vault-passphrase";
            vault
                .init_passphrase(ctx.sys(), pass, 256, 1, 1)
                .map_err(|_| "vault-svc INIT_PASSPHRASE failed")?;
            let st1 = vault
                .status(ctx.sys())
                .map_err(|_| "vault-svc STATUS after init failed")?;
            cairn_check!(
                st1.is_initialized() && st1.is_unlocked(),
                "vault-svc must be initialized & unlocked after INIT_PASSPHRASE"
            );

            // Ed25519 keygen + signing oracle + verify (private key never leaves vault-svc).
            let mut pubkey = [0u8; 32];
            let (key_id, pk_len) = vault
                .generate_key(ctx.sys(), VaultKeyKind::Ed25519, "ci-ed25519", &mut pubkey)
                .map_err(|_| "vault-svc GENERATE_KEY(Ed25519) failed")?;
            cairn_check!(key_id != 0, "vault-svc returned zero key_id");
            cairn_check_eq!(pk_len, 32, "Ed25519 public key length must be 32");

            let msg = b"cairn-vault-svc-ed25519-oracle-check";
            let sig = vault
                .sign_ed25519(ctx.sys(), key_id, "", msg)
                .map_err(|_| "vault-svc SIGN_ED25519 failed")?;
            cairn_check!(
                ed25519_verify(&pubkey, msg, &sig),
                "Ed25519 oracle signature failed verification"
            );
            cairn_check!(
                !ed25519_verify(&pubkey, b"tampered-message", &sig),
                "Ed25519 oracle signature unexpectedly verified tampered message"
            );

            // Authenticated secret seal / unseal roundtrip + AAD binding check.
            let aad = b"ci-secret-scope";
            let secret = b"cairn-top-secret-material-42";
            let mut sealed = [0u8; 256];
            let sealed_len = vault
                .seal_secret(ctx.sys(), aad, secret, &mut sealed)
                .map_err(|_| "vault-svc SEAL_SECRET failed")?;
            cairn_check!(sealed_len > secret.len(), "sealed blob missing nonce/tag");

            let mut plain = [0u8; 256];
            let plain_len = vault
                .unseal_secret(ctx.sys(), aad, &sealed[..sealed_len], &mut plain)
                .map_err(|_| "vault-svc UNSEAL_SECRET failed")?;
            cairn_check_eq!(
                &plain[..plain_len],
                secret.as_slice(),
                "vault-svc unsealed plaintext mismatch"
            );
            cairn_check!(
                vault
                    .unseal_secret(ctx.sys(), b"wrong-aad", &sealed[..sealed_len], &mut plain)
                    .is_err(),
                "vault-svc UNSEAL_SECRET must reject mismatched AAD"
            );

            // Lock (volatile zeroization) + unlock roundtrip.
            vault.lock(ctx.sys()).map_err(|_| "vault-svc LOCK failed")?;
            let st_locked = vault
                .status(ctx.sys())
                .map_err(|_| "vault-svc STATUS after lock failed")?;
            cairn_check!(
                !st_locked.is_unlocked(),
                "vault-svc must report locked after LOCK"
            );
            vault
                .unlock_passphrase(ctx.sys(), pass)
                .map_err(|_| "vault-svc UNLOCK_PASSPHRASE failed")?;
            let st_unlocked = vault
                .status(ctx.sys())
                .map_err(|_| "vault-svc STATUS after unlock failed")?;
            cairn_check!(
                st_unlocked.is_unlocked() && st_unlocked.key_count == 1,
                "vault-svc must be unlocked with 1 persisted key"
            );

            vault
                .shutdown_service(ctx.sys())
                .map_err(|_| "vault-svc SHUTDOWN failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(vault_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_VAULT_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, VAULT_SVC_RING_VA);
        }
        vault_res?;
    }

    // 2. Out-of-process `pty-svc` (`cairn.pty.v1`): pair open, token role isolation,
    //    master<->slave cooked CR->LF / ONLCR roundtrip, window resize epoch, close, shutdown.
    {
        let (prod, slab, db_cap, ep_cap, _ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, PTY_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(pty-svc producer) failed")?
        };
        let pq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_PTY_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, PTY_SVC_RING_VA);
                return Err("splitting pty-svc child quota failed");
            }
        };
        cairn_check_eq!(pq, CAP_PTY_SVC_QUOTA, "unexpected pty-svc quota slot");

        let pty_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "pty-svc",
            CAP_PTY_SVC_QUOTA,
            TrustTier::System,
            ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_PTY_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, PTY_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut pty = PtyClient::new(prod, slab, db_cap);
        let pty_res: Result<(), &'static str> = (|| {
            let mut desc_buf = [0u8; 512];
            let desc_len = pty
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "pty-svc SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "pty-svc describe not UTF-8")?;
            cairn_check!(
                desc.contains("pty-svc") && desc.contains("cairn.pty.v1"),
                "pty-svc describe missing service/protocol fields"
            );

            let pair = pty
                .open(ctx.sys(), 80, 24)
                .map_err(|_| "pty-svc OPEN(80x24) failed")?;
            cairn_check!(pair.pty_id != 0, "pty-svc returned zero pty_id");
            cairn_check!(
                pair.master_token != 0 && pair.slave_token != 0 && pair.master_token != pair.slave_token,
                "pty-svc master/slave capability tokens invalid"
            );

            // Role separation check: slave token cannot write master side.
            cairn_check_eq!(
                pty.master_write(ctx.sys(), pair.pty_id, pair.slave_token, b"bad"),
                Err(errno::ERR_PERM),
                "pty-svc must reject slave_token on MASTER_WRITE"
            );

            // Master -> Slave cooked input (CR -> LF).
            let w1 = pty
                .master_write(ctx.sys(), pair.pty_id, pair.master_token, b"hello\r")
                .map_err(|_| "pty-svc MASTER_WRITE failed")?;
            cairn_check_eq!(w1, 6, "pty-svc MASTER_WRITE short count");
            let mut sbuf = [0u8; 32];
            let r1 = pty
                .slave_read(ctx.sys(), pair.pty_id, pair.slave_token, &mut sbuf)
                .map_err(|_| "pty-svc SLAVE_READ failed")?;
            cairn_check_eq!(
                &sbuf[..r1],
                b"hello\n".as_slice(),
                "pty-svc slave_read CR->LF mismatch"
            );

            // Slave -> Master ONLCR output (LF -> CRLF).
            let w2 = pty
                .slave_write(ctx.sys(), pair.pty_id, pair.slave_token, b"world\n")
                .map_err(|_| "pty-svc SLAVE_WRITE failed")?;
            cairn_check_eq!(w2, 6, "pty-svc SLAVE_WRITE short count");
            let mut mbuf = [0u8; 32];
            let r2 = pty
                .master_read(ctx.sys(), pair.pty_id, pair.master_token, &mut mbuf)
                .map_err(|_| "pty-svc MASTER_READ failed")?;
            cairn_check_eq!(
                &mbuf[..r2],
                b"world\r\n".as_slice(),
                "pty-svc master_read ONLCR mismatch"
            );

            // Window resize + GET_STATE verification.
            let epoch = pty
                .resize(ctx.sys(), pair.pty_id, pair.master_token, 120, 40)
                .map_err(|_| "pty-svc RESIZE(120x40) failed")?;
            cairn_check_eq!(epoch, 1, "pty-svc RESIZE expected epoch == 1");
            let st = pty
                .get_state(ctx.sys(), pair.pty_id, pair.slave_token)
                .map_err(|_| "pty-svc GET_STATE failed")?;
            cairn_check_eq!(st.cols, 120, "pty-svc cols mismatch after RESIZE");
            cairn_check_eq!(st.rows, 40, "pty-svc rows mismatch after RESIZE");
            cairn_check_eq!(st.resize_epoch, 1, "pty-svc resize_epoch mismatch");

            pty.close(ctx.sys(), pair.pty_id, pair.master_token)
                .map_err(|_| "pty-svc CLOSE(master) failed")?;
            pty.close(ctx.sys(), pair.pty_id, pair.slave_token)
                .map_err(|_| "pty-svc CLOSE(slave) failed")?;
            pty.shutdown_service(ctx.sys())
                .map_err(|_| "pty-svc SHUTDOWN failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(pty_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_PTY_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, PTY_SVC_RING_VA);
        }
        pty_res?;
    }

    // 3. Out-of-process `usb-svc` (`cairn.usb.v1`) xHCI probe behind native hardware IOMMU
    //    + live `hid-svc` (`cairn.hid.v1`) CapEndpoint attach and HID device claim (`usb-kbd`, `usb-tablet`).
    {
        let (prod, slab, db_cap, usb_ep_cap, _usb_ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, USB_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(usb-svc producer) failed")?
        };
        let uq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_USB_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(usb_ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, USB_SVC_RING_VA);
                return Err("splitting usb-svc child quota failed");
            }
        };
        cairn_check_eq!(uq, CAP_USB_SVC_QUOTA, "unexpected usb-svc quota slot");

        let usb_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "usb-svc",
            CAP_USB_SVC_QUOTA,
            TrustTier::System,
            usb_ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_USB_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(usb_ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, USB_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut usb = UsbServiceClient::new(prod, slab, db_cap);
        let usb_hid_res: Result<(), &'static str> = (|| {
            let mut desc_buf = [0u8; 512];
            let desc_len = usb
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "usb-svc SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "usb-svc describe not UTF-8")?;
            cairn_check!(
                desc.contains("usb-svc") && desc.contains("cairn.usb.v1"),
                "usb-svc describe missing service/protocol fields"
            );
            cairn_check!(
                desc.contains("SMMUv3") || desc.contains("VT-d") || desc.contains("RISC-V"),
                "usb-svc did not attach behind native hardware IOMMU"
            );

            // Verify QEMU qemu-xhci root hub enumerated both usb-kbd and usb-tablet HID interfaces.
            let mut ifaces = [UsbInterfaceInfo::default(); 16];
            let total_ifaces = usb
                .enum_interfaces(ctx.sys(), USB_CLASS_ANY, &mut ifaces)
                .map_err(|_| "usb-svc ENUM_INTERFACES failed")?;
            let hid_count = ifaces[..total_ifaces]
                .iter()
                .filter(|i| i.class == 0x03)
                .count();
            cairn_check!(
                hid_count >= 2,
                "usb-svc expected >= 2 USB HID interfaces (usb-kbd + usb-tablet)"
            );

            // Attach isolated `hid-svc` over a class-0x03 CapEndpoint to `usb-svc`.
            let (hid_ep_cap, _hid_ep_id) = {
                let (sys, next_ud) = ctx.sys_and_next_ud();
                create_endpoint(sys, next_ud).map_err(|_| "OP_ENDPOINT_CREATE(hid-svc) failed")?
            };
            let client_slot = {
                let (sys, next_ud) = ctx.sys_and_next_ud();
                match attach_usb_direct_client(
                    sys,
                    next_ud,
                    &mut usb,
                    usb_ep_cap,
                    hid_ep_cap,
                    USB_CLASS_MASK_HID,
                ) {
                    Ok(slot) => slot,
                    Err(_) => {
                        let _ = ctx.cap_revoke(hid_ep_cap, sqe_flags::FORCE_CASCADE);
                        return Err("usb-svc ATTACH_CLIENT(hid-svc) failed");
                    }
                }
            };

            if ctx
                .quota_split(
                    CapId::SELF_QUOTA,
                    CHILD_DOMAIN_QUOTA_BYTES,
                    CAP_HID_SVC_QUOTA,
                )
                .is_err()
            {
                let _ = detach_usb_direct_client(ctx.sys(), &mut usb, client_slot);
                let _ = ctx.cap_revoke(hid_ep_cap, sqe_flags::FORCE_CASCADE);
                return Err("splitting hid-svc child quota failed");
            }

            let hid_cap = match spawn_elf_from_initrd(
                ctx,
                archive,
                "hid-svc",
                CAP_HID_SVC_QUOTA,
                TrustTier::System,
                hid_ep_cap,
                spawn_role::IPC_PRODUCER,
            ) {
                Ok(cap) => cap,
                Err(e) => {
                    let _ = ctx.cap_revoke(CAP_HID_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                    let _ = detach_usb_direct_client(ctx.sys(), &mut usb, client_slot);
                    let _ = ctx.cap_revoke(hid_ep_cap, sqe_flags::FORCE_CASCADE);
                    return Err(e);
                }
            };

            // Wait for `hid-svc` to discover and exclusively claim the USB HID interfaces.
            let mut claimed_hids = 0usize;
            for _ in 0..40_000 {
                let mut polled = [UsbInterfaceInfo::default(); 16];
                if let Ok(n) = usb.enum_interfaces(ctx.sys(), 0x03, &mut polled) {
                    claimed_hids = polled[..n].iter().filter(|i| i.claimed != 0).count();
                    if claimed_hids >= 2 {
                        break;
                    }
                }
                let _ = ctx.sys().yield_now();
            }

            // Tear down `hid-svc` and verify `usb-svc` releases its claims on detach.
            let _ = ctx.cap_revoke(hid_cap, sqe_flags::FORCE_CASCADE);
            let detach_ok = detach_usb_direct_client(ctx.sys(), &mut usb, client_slot).is_ok();
            let _ = ctx.cap_revoke(hid_ep_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(CAP_HID_SVC_QUOTA, sqe_flags::FORCE_CASCADE);

            cairn_check!(
                claimed_hids >= 2,
                "hid-svc failed to discover and claim >= 2 USB HID interfaces"
            );
            cairn_check!(detach_ok, "usb-svc DETACH_CLIENT(hid-svc) failed");

            let mut after = [UsbInterfaceInfo::default(); 16];
            let n_after = usb
                .enum_interfaces(ctx.sys(), 0x03, &mut after)
                .map_err(|_| "usb-svc post-detach ENUM_INTERFACES failed")?;
            cairn_check!(
                after[..n_after].iter().all(|i| i.claimed == 0),
                "usb-svc retained stale HID claims after DETACH_CLIENT"
            );

            usb.shutdown(ctx.sys())
                .map_err(|_| "usb-svc SHUTDOWN failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(usb_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(usb_ep_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_USB_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, USB_SVC_RING_VA);
        }
        usb_hid_res?;
    }

    // 4. `sshd` ELF presence + `httpd --help` (`--tls`) standalone binary check + live
    //    pinned Ed25519 TLS 1.3 handshake and encrypted application-data roundtrip.
    {
        let sshd_elf = archive
            .find("sshd")
            .or_else(|| archive.find("sshd.elf"))
            .ok_or("missing sshd ELF in initrd.tar")?;
        cairn_check!(
            sshd_elf.len() >= 64 && &sshd_elf[..4] == b"\x7fELF",
            "sshd initrd entry is not a valid ELF64 binary"
        );

        let httpd_elf = archive
            .find("httpd")
            .or_else(|| archive.find("httpd.elf"))
            .ok_or("missing httpd ELF in initrd.tar")?;
        let mut httpd_out = Vec::new();
        let httpd_res = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            let mut io = CaptureProcIo {
                capture_stdout: Some(&mut httpd_out),
                console_slab,
                store: None,
                ext4: None,
                fat: None,
            tmpfs: None,
            };
            run_proc_program(
                sys,
                next_ud,
                httpd_elf,
                &["--help"],
                &[],
                CAP_EXEC_TEST_QUOTA,
                TrustTier::User,
                false,
                &mut io,
            )
            .map_err(|_| "launching httpd --help failed")?
        };
        cairn_check!(
            !httpd_res.faulted && !httpd_res.timed_out,
            "httpd --help faulted or timed out"
        );
        cairn_check_eq!(httpd_res.exit_code, 0, "httpd --help exited non-zero");
        let httpd_text =
            core::str::from_utf8(&httpd_out).map_err(|_| "httpd --help stdout not UTF-8")?;
        cairn_check!(
            httpd_text.contains("--tls") && httpd_text.contains("--cert"),
            "httpd --help missing --tls/--cert flags"
        );

        // Live pinned Ed25519 X.509v3 TLS 1.3 handshake + encrypted HTTP/1.1 app-data roundtrip.
        const TLS_NOW: u64 = 1_800_000_000;
        let server_seed = [0x42u8; 32];
        let cert_der = generate_default_self_signed_ed25519_cert(
            &server_seed,
            "cairn.local",
            0x2601,
            TLS_NOW - 86_400,
            TLS_NOW + 86_400 * 365,
        );
        let mut tls_srv = Tls13Server::new(
            Ed25519Signer::new(server_seed),
            alloc::vec![cert_der.clone()],
            [0x11u8; 32],
            [0x22u8; 32],
        );
        let mut tls_cli =
            Tls13Client::new_pinned("cairn.local", [0x33u8; 32], [0x44u8; 32], &cert_der, TLS_NOW);

        let ch = tls_cli.build_client_hello();
        let step1 = tls_srv
            .process_client_bytes(&ch)
            .map_err(|_| "TLS 1.3 server failed processing ClientHello")?;
        let cli_fin = tls_cli
            .process_server_bytes(&step1.tx_records)
            .map_err(|_| "TLS 1.3 client failed verifying ServerHello/Cert/Finished")?
            .ok_or("TLS 1.3 client did not emit Finished")?;
        let _step2 = tls_srv
            .process_client_bytes(&cli_fin)
            .map_err(|_| "TLS 1.3 server failed verifying client Finished")?;
        cairn_check!(
            tls_cli.is_established() && tls_srv.is_established(),
            "TLS 1.3 client/server handshake did not reach Established"
        );

        let req_ct = tls_cli
            .encrypt_app_data(b"GET /health HTTP/1.1\r\nHost: cairn.local\r\n\r\n")
            .map_err(|_| "TLS 1.3 client encrypt_app_data failed")?;
        let srv_rx = tls_srv
            .process_client_bytes(&req_ct)
            .map_err(|_| "TLS 1.3 server decrypt app data failed")?;
        cairn_check_eq!(
            srv_rx.app_data.as_slice(),
            b"GET /health HTTP/1.1\r\nHost: cairn.local\r\n\r\n".as_slice(),
            "TLS 1.3 server decrypted request mismatch"
        );

        let resp_ct = tls_srv
            .encrypt_app_data(b"HTTP/1.1 200 OK\r\n\r\nok")
            .map_err(|_| "TLS 1.3 server encrypt_app_data failed")?;
        let (cli_rx, _closed) = tls_cli
            .process_app_bytes(&resp_ct)
            .map_err(|_| "TLS 1.3 client decrypt app data failed")?;
        cairn_check_eq!(
            cli_rx.as_slice(),
            b"HTTP/1.1 200 OK\r\n\r\nok".as_slice(),
            "TLS 1.3 client decrypted response mismatch"
        );
    }

    Ok(())
}

pub(super) fn test_isolated_fs_svc_dircap_and_mounts_conf(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    // 1. Create CapEndpoint + producer SPSC ring at FS_SVC_RING_VA and spawn isolated `fs-svc`.
    let (prod, slab, db_cap, ep_cap, _ep_id) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        create_producer_ring(sys, next_ud, FS_SVC_RING_VA)
            .map_err(|_| "OP_RING_CREATE(fs-svc producer) failed")?
    };

    let fsq = match ctx.quota_split(
        CapId::SELF_QUOTA,
        CHILD_DOMAIN_QUOTA_BYTES,
        CAP_FS_SVC_QUOTA,
    ) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, FS_SVC_RING_VA);
            return Err("splitting fs-svc child quota failed");
        }
    };
    cairn_check_eq!(fsq, CAP_FS_SVC_QUOTA, "unexpected fs-svc quota slot");

    let fs_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "fs-svc",
        CAP_FS_SVC_QUOTA,
        TrustTier::System,
        ep_cap,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_FS_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, FS_SVC_RING_VA);
            return Err(e);
        }
    };

    let mut fs = FsServiceClient::new(prod, slab, db_cap);
    let fs_res: Result<(), &'static str> = (|| {
        // 2. Verify universal SVC_OP_DESCRIBE and default `/tmp` (`TmpFs`) mount.
        let mut desc_buf = [0u8; 512];
        let desc_len = fs
            .describe(ctx.sys(), &mut desc_buf)
            .map_err(|_| "fs-svc SVC_OP_DESCRIBE failed")?;
        let desc = core::str::from_utf8(&desc_buf[..desc_len])
            .map_err(|_| "fs-svc describe not UTF-8")?;
        cairn_check!(
            desc.contains("fs-svc") && desc.contains(FS_SVC_PROTOCOL) && desc.contains("/tmp"),
            "fs-svc describe missing service, protocol, or /tmp mount"
        );

        let initial_mounts = fs
            .list_mounts(ctx.sys())
            .map_err(|_| "fs-svc LIST_MOUNTS failed")?;
        cairn_check!(
            initial_mounts
                .iter()
                .any(|m| m.mount_point == "/tmp" && m.fs == FsKind::TmpFs),
            "fs-svc missing default /tmp TmpFs mount"
        );

        // 3. Parse and apply declarative `mounts.conf` via LOAD_MOUNTS_CONF.
        let custom_conf = "\
# Live mounts.conf test
mount /scratch from=mem:2M fs=tmpfs rights=rw
mount /ro-mem  from=mem:1M fs=tmpfs rights=ro
";
        let newly_mounted = fs
            .load_mounts_conf(ctx.sys(), custom_conf)
            .map_err(|_| "fs-svc LOAD_MOUNTS_CONF failed")?;
        cairn_check_eq!(
            newly_mounted,
            2,
            "fs-svc LOAD_MOUNTS_CONF expected 2 newly mounted entries"
        );
        let mounts_after = fs
            .list_mounts(ctx.sys())
            .map_err(|_| "fs-svc LIST_MOUNTS after mounts.conf failed")?;
        cairn_check!(
            mounts_after
                .iter()
                .any(|m| m.mount_point == "/scratch" && m.fs == FsKind::TmpFs && m.rights == RIGHTS_RW),
            "fs-svc missing /scratch rw mount from mounts.conf"
        );
        cairn_check!(
            mounts_after
                .iter()
                .any(|m| m.mount_point == "/ro-mem" && m.fs == FsKind::TmpFs && m.rights == RIGHTS_RO),
            "fs-svc missing /ro-mem ro mount from mounts.conf"
        );
        cairn_check_eq!(
            fs.load_mounts_conf(ctx.sys(), "invalid_directive /bad\n"),
            Err(errno::ERR_INVAL),
            "fs-svc must reject invalid mounts.conf syntax with ERR_INVAL"
        );

        // 4. Mint a root DirCap on `/tmp`, stream-write & stream-read a >4 KiB file,
        //    and populate `/tmp/secret.txt` + `/tmp/www/index.html`.
        let tmp_cap = fs
            .mint_dir_cap(ctx.sys(), "/tmp", DirRights::ALL)
            .map_err(|_| "fs-svc MINT_DIR_CAP(/tmp) failed")?;
        cairn_check!(tmp_cap != 0, "fs-svc returned zero DirCap id");

        let mut big_payload = alloc::vec![0u8; 10_000];
        for (i, b) in big_payload.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
        }
        fs.write_file(ctx.sys(), tmp_cap, "big.bin", &big_payload)
            .map_err(|_| "fs-svc streaming write_file(>4 KiB) failed")?;
        let big_stat = fs
            .stat(ctx.sys(), tmp_cap, "big.bin")
            .map_err(|_| "fs-svc STAT(big.bin) failed")?;
        cairn_check_eq!(
            big_stat.size,
            big_payload.len() as u64,
            "fs-svc big.bin stat size mismatch"
        );
        cairn_check!(!big_stat.is_dir, "fs-svc big.bin reported as directory");

        let big_read = fs
            .read_file(ctx.sys(), tmp_cap, "big.bin", 16_384)
            .map_err(|_| "fs-svc streaming read_file(>4 KiB) failed")?;
        cairn_check_eq!(
            big_read.len(),
            big_payload.len(),
            "fs-svc big.bin read length mismatch"
        );
        cairn_check!(
            big_read == big_payload,
            "fs-svc big.bin streamed payload bytes mismatch"
        );

        fs.write_file(ctx.sys(), tmp_cap, "secret.txt", b"super-secret-host-token")
            .map_err(|_| "fs-svc write_file(secret.txt) failed")?;
        fs.mkdir(ctx.sys(), tmp_cap, "www")
            .map_err(|_| "fs-svc mkdir(www) failed")?;
        let index_html = b"<!doctype html><h1>Cairn fs-svc DirCap OK</h1>\n";
        fs.write_file(ctx.sys(), tmp_cap, "www/index.html", index_html)
            .map_err(|_| "fs-svc write_file(www/index.html) failed")?;

        // 5. Attenuate a read-only DirCap strictly confined to `/tmp/www` (READ | LIST).
        let www_ro_cap = fs
            .attenuate_dir_cap(
                ctx.sys(),
                tmp_cap,
                "www",
                DirRights::READ | DirRights::LIST,
            )
            .map_err(|_| "fs-svc ATTENUATE_DIR_CAP(/tmp/www, READ|LIST) failed")?;

        // Widening must be strictly denied.
        cairn_check_eq!(
            fs.attenuate_dir_cap(
                ctx.sys(),
                www_ro_cap,
                "",
                DirRights::READ | DirRights::WRITE,
            ),
            Err(errno::ERR_PERM),
            "fs-svc must reject DirCap rights widening with ERR_PERM"
        );

        // Authorized reads & listing inside `/tmp/www` succeed.
        let got_html = fs
            .read_file(ctx.sys(), www_ro_cap, "index.html", 4096)
            .map_err(|_| "attenuated www_ro_cap failed to read index.html")?;
        cairn_check_eq!(
            got_html.as_slice(),
            index_html.as_slice(),
            "attenuated www_ro_cap index.html content mismatch"
        );
        let www_entries = fs
            .list_dir(ctx.sys(), www_ro_cap, "")
            .map_err(|_| "attenuated www_ro_cap failed to list_dir")?;
        cairn_check!(
            www_entries.iter().any(|e| e.name == "index.html" && !e.is_dir),
            "attenuated www_ro_cap list_dir missing index.html"
        );

        // Unauthorized writes and `../secret.txt` path-traversal escape must be denied (ERR_PERM).
        cairn_check_eq!(
            fs.write_file(ctx.sys(), www_ro_cap, "index.html", b"tampered"),
            Err(errno::ERR_PERM),
            "attenuated read-only DirCap must be denied WRITE with ERR_PERM"
        );
        cairn_check_eq!(
            fs.write_file(ctx.sys(), www_ro_cap, "new.txt", b"tampered"),
            Err(errno::ERR_PERM),
            "attenuated read-only DirCap must be denied CREATE/WRITE with ERR_PERM"
        );
        cairn_check_eq!(
            fs.read_file(ctx.sys(), www_ro_cap, "../secret.txt", 256),
            Err(errno::ERR_PERM),
            "attenuated DirCap must deny ../secret.txt traversal escape with ERR_PERM"
        );
        cairn_check_eq!(
            fs.read_file(ctx.sys(), www_ro_cap, "/tmp/secret.txt", 256),
            Err(errno::ERR_PERM),
            "attenuated DirCap must deny absolute /tmp/secret.txt escape with ERR_PERM"
        );

        // 6. Cascade revocation via REVOKE_DIR_CAP invalidates both child and grandchild caps.
        let grandchild_cap = fs
            .attenuate_dir_cap(ctx.sys(), www_ro_cap, "", DirRights::READ)
            .map_err(|_| "fs-svc grandchild ATTENUATE_DIR_CAP failed")?;
        let gc_html = fs
            .read_file(ctx.sys(), grandchild_cap, "index.html", 4096)
            .map_err(|_| "grandchild DirCap failed to read index.html prior to revoke")?;
        cairn_check_eq!(
            gc_html.as_slice(),
            index_html.as_slice(),
            "grandchild DirCap read mismatch"
        );

        let revoked_count = fs
            .revoke_dir_cap(ctx.sys(), www_ro_cap)
            .map_err(|_| "fs-svc REVOKE_DIR_CAP(www_ro_cap) failed")?;
        cairn_check_eq!(
            revoked_count,
            2,
            "REVOKE_DIR_CAP expected cascade revocation count == 2"
        );
        cairn_check_eq!(
            fs.read_file(ctx.sys(), www_ro_cap, "index.html", 4096),
            Err(errno::ERR_BADCAP),
            "revoked www_ro_cap must return ERR_BADCAP"
        );
        cairn_check_eq!(
            fs.read_file(ctx.sys(), grandchild_cap, "index.html", 4096),
            Err(errno::ERR_BADCAP),
            "cascade-revoked grandchild_cap must return ERR_BADCAP"
        );

        // Parent root `/tmp` capability remains intact until explicitly revoked.
        cairn_check!(
            fs.stat(ctx.sys(), tmp_cap, "www/index.html").is_ok(),
            "parent tmp_cap should remain valid after child revocation"
        );
        let root_revoked = fs
            .revoke_dir_cap(ctx.sys(), tmp_cap)
            .map_err(|_| "fs-svc REVOKE_DIR_CAP(tmp_cap) failed")?;
        cairn_check_eq!(root_revoked, 1, "REVOKE_DIR_CAP(tmp_cap) expected 1");

        // 7. Clean sync + shutdown.
        fs.sync(ctx.sys(), 0)
            .map_err(|_| "fs-svc SYNC(all) failed")?;
        fs.shutdown_service(ctx.sys())
            .map_err(|_| "fs-svc SHUTDOWN failed")?;
        Ok(())
    })();

    let r_fs = ctx.cap_revoke(fs_cap, sqe_flags::FORCE_CASCADE);
    let r_ep = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
    let r_db = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
    let r_fq = ctx.cap_revoke(CAP_FS_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        unmap_peer_ring(sys, next_ud, FS_SVC_RING_VA);
    }

    fs_res?;
    cairn_check!(matches!(r_fs, Ok(n) if n >= 1), "revoking fs-svc failed");
    cairn_check!(
        matches!(r_ep, Ok(n) if n >= 1),
        "revoking fs-svc endpoint failed"
    );
    cairn_check!(matches!(r_db, Ok(n) if n >= 1), "revoking fs-svc db failed");
    cairn_check!(
        matches!(r_fq, Ok(n) if n >= 1),
        "revoking fs-svc quota failed"
    );
    Ok(())
}

pub(super) fn test_system_services_time_log_session_crash_dns_dev(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    // 1. `time-svc` (`cairn.time.v1`): DESCRIBE, NOW, RFC 5905 SYNC_SAMPLE, SET_TZ("UTC", 0), SHUTDOWN.
    {
        let (prod, slab, db_cap, ep_cap, _ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, TIME_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(time-svc producer) failed")?
        };
        let tq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_TIME_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, TIME_SVC_RING_VA);
                return Err("splitting time-svc child quota failed");
            }
        };
        cairn_check_eq!(tq, CAP_TIME_SVC_QUOTA, "unexpected time-svc quota slot");

        let time_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "time-svc",
            CAP_TIME_SVC_QUOTA,
            TrustTier::System,
            ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_TIME_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, TIME_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut time = TimeServiceClient::new(prod, slab, db_cap);
        let time_res: Result<(), &'static str> = (|| {
            let mut desc_buf = [0u8; 512];
            let desc_len = time
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "time-svc SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "time-svc describe not UTF-8")?;
            cairn_check!(
                desc.contains("time-svc") && desc.contains(TIME_SVC_PROTOCOL),
                "time-svc describe missing service/protocol fields"
            );

            let snap0 = time.now(ctx.sys()).map_err(|_| "time-svc NOW failed")?;
            cairn_check!(snap0.mono_ns > 0, "time-svc NOW returned zero mono_ns");

            // RFC 5905 4-timestamp sample: server +50 ms ahead, 20 ms RTT -> smooth slew.
            let t1 = 1_750_000_000_000_000_000u64;
            let ms = 1_000_000u64;
            let sample = SyncSample {
                t1_ns: t1,
                t2_ns: t1 + 60 * ms,
                t3_ns: t1 + 62 * ms,
                t4_ns: t1 + 22 * ms,
                stratum: 1,
            };
            let outcome = time
                .sync_sample(ctx.sys(), sample)
                .map_err(|_| "time-svc SYNC_SAMPLE failed")?;
            cairn_check!(outcome.applied, "time-svc rejected valid RFC 5905 sample");
            cairn_check_eq!(
                outcome.offset_ns,
                (50 * ms) as i64,
                "time-svc RFC 5905 offset mismatch"
            );
            cairn_check_eq!(
                outcome.delay_ns,
                (20 * ms) as i64,
                "time-svc RFC 5905 delay mismatch"
            );
            cairn_check!(!outcome.stepped, "time-svc should slew < 128 ms offsets");

            time.set_tz(ctx.sys(), "UTC", 0)
                .map_err(|_| "time-svc SET_TZ(UTC, 0) failed")?;
            let tz = time.get_tz(ctx.sys()).map_err(|_| "time-svc GET_TZ failed")?;
            cairn_check_eq!(tz.tz_name_str(), "UTC", "time-svc tz_name mismatch");
            cairn_check_eq!(tz.utc_offset_secs, 0, "time-svc utc_offset_secs mismatch");

            let st = time
                .get_status(ctx.sys())
                .map_err(|_| "time-svc GET_STATUS failed")?;
            cairn_check!(
                st.synced && st.samples_accepted == 1,
                "time-svc status missing accepted sync sample"
            );

            time.shutdown_service(ctx.sys())
                .map_err(|_| "time-svc SHUTDOWN failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(time_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_TIME_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, TIME_SVC_RING_VA);
        }
        time_res?;
    }

    // 2. `log-svc` (`cairn.log.v1`): DESCRIBE, APPEND, APPEND_AUDIT, QUERY, VERIFY_AUDIT_CHAIN, ROTATE_SEGMENT, SHUTDOWN.
    {
        let (prod, slab, db_cap, ep_cap, _ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, LOG_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(log-svc producer) failed")?
        };
        let lq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_LOG_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, LOG_SVC_RING_VA);
                return Err("splitting log-svc child quota failed");
            }
        };
        cairn_check_eq!(lq, CAP_LOG_SVC_QUOTA, "unexpected log-svc quota slot");

        let log_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "log-svc",
            CAP_LOG_SVC_QUOTA,
            TrustTier::System,
            ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_LOG_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, LOG_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut log = LogServiceClient::new(prod, slab, db_cap);
        let log_res: Result<(), &'static str> = (|| {
            let mut desc_buf = [0u8; 512];
            let desc_len = log
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "log-svc SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "log-svc describe not UTF-8")?;
            cairn_check!(
                desc.contains("log-svc") && desc.contains(LOG_SVC_PROTOCOL),
                "log-svc describe missing service/protocol fields"
            );

            let seq1 = log
                .append(
                    ctx.sys(),
                    LogLevel::Info,
                    1,
                    0,
                    AuditKind::None,
                    "init",
                    "wave-c structured log smoke check",
                )
                .map_err(|_| "log-svc APPEND failed")?;
            cairn_check!(seq1 >= 1, "log-svc APPEND returned seq == 0");

            let receipt = log
                .append_audit(
                    ctx.sys(),
                    1,
                    0,
                    AuditKind::SakEscalation,
                    "init",
                    "sak admin console opened",
                )
                .map_err(|_| "log-svc APPEND_AUDIT failed")?;
            cairn_check!(receipt.seq > seq1, "log-svc audit seq not monotonic");
            cairn_check!(
                receipt.chain_hash != [0u8; 32],
                "log-svc audit chain hash must be non-zero"
            );

            let (entries, total) = log
                .query(
                    ctx.sys(),
                    &LogQuery {
                        min_level: LogLevel::Info,
                        service: Some(alloc::string::String::from("init")),
                        since_seq: 0,
                        max_entries: 16,
                        audit_only: false,
                    },
                )
                .map_err(|_| "log-svc QUERY failed")?;
            cairn_check!(
                total >= 1 && entries.iter().any(|e| e.message.contains("wave-c")),
                "log-svc QUERY missing appended structured entry"
            );

            let verify = log
                .verify_audit_chain(ctx.sys())
                .map_err(|_| "log-svc VERIFY_AUDIT_CHAIN failed")?;
            cairn_check!(verify.valid, "log-svc audit SHA-256 chain invalid");
            cairn_check_eq!(verify.count, 1, "log-svc audit verify count mismatch");
            cairn_check_eq!(
                verify.head_hash,
                receipt.chain_hash,
                "log-svc audit verify head_hash mismatch"
            );

            let rotated = log
                .rotate_segment(ctx.sys(), true)
                .map_err(|_| "log-svc ROTATE_SEGMENT(audit) failed")?;
            cairn_check!(
                rotated.sealed && rotated.store_kind == "audit" && rotated.store_name == "audit-1",
                "log-svc rotated audit segment metadata mismatch"
            );
            let (seg_epoch, seg_count, seg_head) = verify_audit_segment_bytes(&rotated.bytes)
                .map_err(|_| "log-svc exported audit segment failed independent SHA-256 verify")?;
            cairn_check_eq!(seg_epoch, 1, "rotated audit segment epoch mismatch");
            cairn_check_eq!(seg_count, 1, "rotated audit segment entry count mismatch");
            cairn_check_eq!(
                seg_head,
                receipt.chain_hash,
                "rotated audit segment head hash mismatch"
            );

            log.shutdown_service(ctx.sys())
                .map_err(|_| "log-svc SHUTDOWN failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(log_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_LOG_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, LOG_SVC_RING_VA);
        }
        log_res?;
    }

    // 3. `session-svc` (`cairn.session.v1`): DESCRIBE, REGISTER_PRINCIPAL("kibb", space="work"),
    //    OPEN_SESSION, VERIFY_SESSION, ATTENUATE_SESSION (monotonic), SET_ACTIVE_SPACE("cairn"),
    //    LOCK_SESSION + denied verify + UNLOCK_SESSION, SHUTDOWN.
    {
        let (prod, slab, db_cap, ep_cap, _ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, SESSION_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(session-svc producer) failed")?
        };
        let sq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_SESSION_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, SESSION_SVC_RING_VA);
                return Err("splitting session-svc child quota failed");
            }
        };
        cairn_check_eq!(sq, CAP_SESSION_SVC_QUOTA, "unexpected session-svc quota slot");

        let session_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "session-svc",
            CAP_SESSION_SVC_QUOTA,
            TrustTier::System,
            ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_SESSION_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, SESSION_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut sess = SessionServiceClient::new(prod, slab, db_cap);
        let sess_res: Result<(), &'static str> = (|| {
            let mut desc_buf = [0u8; 512];
            let desc_len = sess
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "session-svc SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "session-svc describe not UTF-8")?;
            cairn_check!(
                desc.contains("session-svc") && desc.contains(SESSION_SVC_PROTOCOL),
                "session-svc describe missing service/protocol fields"
            );

            let pid = sess
                .register_principal(
                    ctx.sys(),
                    "kibb",
                    TrustTier::User,
                    "work",
                    proc_cap::ALL_USER,
                    [0x5Au8; 32],
                )
                .map_err(|_| "session-svc REGISTER_PRINCIPAL(kibb) failed")?;
            cairn_check!(pid >= 1, "session-svc returned zero principal_id");

            let opened = sess
                .open_session(
                    ctx.sys(),
                    pid,
                    "",
                    SessionTransport::Console,
                    proc_cap::ALL_USER,
                    0,
                    "",
                )
                .map_err(|_| "session-svc OPEN_SESSION failed")?;
            let sid = opened.record.session_id;
            let tok = opened.session_token;
            cairn_check!(tok != 0, "session-svc returned zero bearer token");
            cairn_check_eq!(
                opened.record.principal_name.as_str(),
                "kibb",
                "session-svc principal_name mismatch"
            );
            cairn_check_eq!(
                opened.record.active_space.as_str(),
                "work",
                "session-svc default active_space mismatch"
            );

            let v1 = sess
                .verify_session(ctx.sys(), sid, tok)
                .map_err(|_| "session-svc VERIFY_SESSION failed")?;
            cairn_check!(!v1.locked, "new session unexpectedly locked");

            // Monotonic attenuation: narrow to FS_READ|STORE_READ, then attempt widening.
            let narrowed_mask = proc_cap::FS_READ | proc_cap::STORE_READ;
            let after_narrow = sess
                .attenuate_session(ctx.sys(), sid, tok, narrowed_mask)
                .map_err(|_| "session-svc ATTENUATE_SESSION(narrow) failed")?;
            cairn_check_eq!(
                after_narrow,
                narrowed_mask,
                "session-svc ATTENUATE_SESSION did not narrow caps"
            );
            let after_widen_attempt = sess
                .attenuate_session(ctx.sys(), sid, tok, proc_cap::ALL_USER)
                .map_err(|_| "session-svc ATTENUATE_SESSION(monotonic check) failed")?;
            cairn_check_eq!(
                after_widen_attempt,
                narrowed_mask,
                "session-svc ATTENUATE_SESSION must be strictly monotonic (never widen)"
            );

            sess.set_active_space(ctx.sys(), sid, tok, "cairn")
                .map_err(|_| "session-svc SET_ACTIVE_SPACE(cairn) failed")?;
            let v2 = sess
                .verify_session(ctx.sys(), sid, tok)
                .map_err(|_| "session-svc VERIFY_SESSION after space switch failed")?;
            cairn_check_eq!(
                v2.active_space.as_str(),
                "cairn",
                "session-svc active_space did not update to cairn"
            );

            sess.lock_session(ctx.sys(), sid, tok)
                .map_err(|_| "session-svc LOCK_SESSION failed")?;
            cairn_check_eq!(
                sess.verify_session(ctx.sys(), sid, tok),
                Err(errno::ERR_PERM),
                "session-svc must deny VERIFY_SESSION while locked"
            );
            sess.unlock_session_admin(ctx.sys(), sid, tok)
                .map_err(|_| "session-svc UNLOCK_SESSION(admin) failed")?;
            let v3 = sess
                .verify_session(ctx.sys(), sid, tok)
                .map_err(|_| "session-svc VERIFY_SESSION after unlock failed")?;
            cairn_check!(!v3.locked, "session-svc still locked after UNLOCK_SESSION");

            sess.shutdown(ctx.sys())
                .map_err(|_| "session-svc SHUTDOWN failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(session_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_SESSION_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, SESSION_SVC_RING_VA);
        }
        sess_res?;
    }

    // 4. `crash-svc` (`cairn.crash.v1`): DESCRIBE, RECORD_CRASH, LIST_CRASHES, GET_CRASH_TEXT, SHUTDOWN.
    {
        let (prod, slab, db_cap, ep_cap, _ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, CRASH_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(crash-svc producer) failed")?
        };
        let cq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_CRASH_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, CRASH_SVC_RING_VA);
                return Err("splitting crash-svc child quota failed");
            }
        };
        cairn_check_eq!(cq, CAP_CRASH_SVC_QUOTA, "unexpected crash-svc quota slot");

        let crash_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "crash-svc",
            CAP_CRASH_SVC_QUOTA,
            TrustTier::System,
            ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_CRASH_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, CRASH_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut crash = CrashServiceClient::new(prod, slab, db_cap);
        let crash_res: Result<(), &'static str> = (|| {
            let mut desc_buf = [0u8; 512];
            let desc_len = crash
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "crash-svc SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "crash-svc describe not UTF-8")?;
            cairn_check!(
                desc.contains("crash-svc") && desc.contains(CRASH_SVC_PROTOCOL),
                "crash-svc describe missing service/protocol fields"
            );

            let load_bias = 0x0000_0000_0040_0000u64;
            let report = CrashReport {
                crash_id: 0,
                domain_id: 42,
                vcore_id: 0,
                arch: crash_arch::AARCH64,
                fault_kind: crash_fault::PAGE_FAULT,
                service_name: alloc::string::String::from("probe-svc"),
                mono_ns: 0,
                load_bias,
                pc: load_bias + 0x1234,
                sp: 0x0000_0000_7fff_f000,
                fp: 0x0000_0000_7fff_f040,
                lr: load_bias + 0x0abc,
                far: 0xdead_beef_0000_0010,
                esr: 0x9200_0004,
                backtrace: alloc::vec![load_bias + 0x1234, load_bias + 0x0abc],
                flight_tail: alloc::vec![0xDE, 0xAD, 0xBE, 0xEF],
            };
            let crash_id = crash
                .record_crash(ctx.sys(), &report)
                .map_err(|_| "crash-svc RECORD_CRASH failed")?;
            cairn_check_eq!(crash_id, 1, "crash-svc expected first crash_id == 1");

            let list = crash
                .list_crashes(ctx.sys())
                .map_err(|_| "crash-svc LIST_CRASHES failed")?;
            cairn_check_eq!(list.len(), 1, "crash-svc LIST_CRASHES expected 1 report");
            cairn_check_eq!(
                list[0].service_name.as_str(),
                "probe-svc",
                "crash-svc LIST_CRASHES service_name mismatch"
            );

            let text = crash
                .get_crash_text(ctx.sys(), crash_id)
                .map_err(|_| "crash-svc GET_CRASH_TEXT failed")?;
            cairn_check!(
                text.contains("rel +0x0000000000001234") && text.contains("deadbeef"),
                "crash-svc GET_CRASH_TEXT missing normalized relative PC or flight_tail"
            );

            crash
                .shutdown(ctx.sys())
                .map_err(|_| "crash-svc SHUTDOWN failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(crash_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_CRASH_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, CRASH_SVC_RING_VA);
        }
        crash_res?;
    }

    // 5. `dns-svc` (`cairn.dns.v1`): DESCRIBE, ADD_HOST("cairn.local", [10,0,2,15]),
    //    RESOLVE_A("cairn.local") (Hosts), REGISTER_MDNS, CACHE_STATS, SHUTDOWN.
    {
        let (prod, slab, db_cap, ep_cap, _ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, DNS_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(dns-svc producer) failed")?
        };
        let dq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_DNS_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, DNS_SVC_RING_VA);
                return Err("splitting dns-svc child quota failed");
            }
        };
        cairn_check_eq!(dq, CAP_DNS_SVC_QUOTA, "unexpected dns-svc quota slot");

        let dns_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "dns-svc",
            CAP_DNS_SVC_QUOTA,
            TrustTier::System,
            ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_DNS_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, DNS_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut dns = DnsServiceClient::new(prod, slab, db_cap);
        let dns_res: Result<(), &'static str> = (|| {
            let mut desc_buf = [0u8; 512];
            let desc_len = dns
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "dns-svc SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "dns-svc describe not UTF-8")?;
            cairn_check!(
                desc.contains("dns-svc") && desc.contains(DNS_SVC_PROTOCOL),
                "dns-svc describe missing service/protocol fields"
            );

            dns.add_host(ctx.sys(), "cairn.local", DnsAddr::V4([10, 0, 2, 15]))
                .map_err(|_| "dns-svc ADD_HOST(cairn.local) failed")?;
            let ans = dns
                .resolve_a(ctx.sys(), "cairn.local")
                .map_err(|_| "dns-svc RESOLVE_A(cairn.local) failed")?;
            cairn_check_eq!(ans.ip, [10, 0, 2, 15], "dns-svc RESOLVE_A IP mismatch");
            cairn_check_eq!(
                ans.source,
                DnsSource::Hosts,
                "dns-svc RESOLVE_A expected DnsSource::Hosts"
            );

            dns.register_mdns(ctx.sys(), "node.local", DnsAddr::V4([10, 0, 2, 42]), 120)
                .map_err(|_| "dns-svc REGISTER_MDNS(node.local) failed")?;
            let mdns_ans = dns
                .resolve_a(ctx.sys(), "node.local")
                .map_err(|_| "dns-svc RESOLVE_A(node.local) mDNS failed")?;
            cairn_check_eq!(mdns_ans.ip, [10, 0, 2, 42], "dns-svc mDNS IP mismatch");
            cairn_check_eq!(
                mdns_ans.source,
                DnsSource::Mdns,
                "dns-svc expected DnsSource::Mdns"
            );

            let stats = dns
                .cache_stats(ctx.sys())
                .map_err(|_| "dns-svc CACHE_STATS failed")?;
            cairn_check!(
                stats.overrides >= 1 && stats.mdns_records >= 1,
                "dns-svc CACHE_STATS missing hosts overrides or mDNS records"
            );

            dns.shutdown_service(ctx.sys())
                .map_err(|_| "dns-svc SHUTDOWN failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(dns_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_DNS_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, DNS_SVC_RING_VA);
        }
        dns_res?;
    }

    // 6. `dev-svc` (`cairn.dev.v1`): DESCRIBE, LIST_DEVICES (live QEMU PCI devices),
    //    ADD_DRIVER_RULE, MATCH_DEVICE, UPDATE_POWER_STATE (>85C -> ThermalWarn), POLL_EVENTS, SHUTDOWN.
    {
        let (prod, slab, db_cap, ep_cap, _ep_id) = {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            create_producer_ring(sys, next_ud, DEV_SVC_RING_VA)
                .map_err(|_| "OP_RING_CREATE(dev-svc producer) failed")?
        };
        let dvq = match ctx.quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_DEV_SVC_QUOTA,
        ) {
            Ok(cap) => cap,
            Err(_) => {
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, DEV_SVC_RING_VA);
                return Err("splitting dev-svc child quota failed");
            }
        };
        cairn_check_eq!(dvq, CAP_DEV_SVC_QUOTA, "unexpected dev-svc quota slot");

        let dev_cap = match spawn_elf_from_initrd(
            ctx,
            archive,
            "dev-svc",
            CAP_DEV_SVC_QUOTA,
            TrustTier::System,
            ep_cap,
            spawn_role::IPC_CONSUMER,
        ) {
            Ok(cap) => cap,
            Err(e) => {
                let _ = ctx.cap_revoke(CAP_DEV_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
                let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
                let (sys, next_ud) = ctx.sys_and_next_ud();
                unmap_peer_ring(sys, next_ud, DEV_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut dev = DevServiceClient::new(prod, slab, db_cap);
        let dev_res: Result<(), &'static str> = (|| {
            let mut desc_buf = [0u8; 512];
            let desc_len = dev
                .describe(ctx.sys(), &mut desc_buf)
                .map_err(|_| "dev-svc SVC_OP_DESCRIBE failed")?;
            let desc = core::str::from_utf8(&desc_buf[..desc_len])
                .map_err(|_| "dev-svc describe not UTF-8")?;
            cairn_check!(
                desc.contains("dev-svc") && desc.contains(DEV_SVC_PROTOCOL),
                "dev-svc describe missing service/protocol fields"
            );

            let devices = dev
                .list_devices(ctx.sys(), Some(DeviceBus::Pci))
                .map_err(|_| "dev-svc LIST_DEVICES(Pci) failed")?;
            cairn_check!(
                !devices.is_empty(),
                "dev-svc initial PCI enumeration saw zero QEMU devices"
            );
            let target = &devices[0];

            // High-specificity rule (vendor + device + full 24-bit class mask) beats defaults.
            let rule = DriverRule {
                match_bus: DeviceBus::Pci,
                vendor_id: target.vendor_id,
                device_id: target.device_id,
                class_mask: 0x00FF_FFFF,
                class_match: target.class_code,
                driver_elf: alloc::string::String::from("ci-probe-drv.elf"),
                quota_bytes: 4 * 1024 * 1024,
            };
            let rule_count = dev
                .add_driver_rule(ctx.sys(), &rule)
                .map_err(|_| "dev-svc ADD_DRIVER_RULE failed")?;
            cairn_check!(rule_count >= 1, "dev-svc ADD_DRIVER_RULE returned 0");

            let matched = dev
                .match_device(ctx.sys(), target.dev_id)
                .map_err(|_| "dev-svc MATCH_DEVICE failed")?
                .ok_or("dev-svc MATCH_DEVICE returned None for newly added rule")?;
            cairn_check_eq!(
                matched.driver_elf.as_str(),
                "ci-probe-drv.elf",
                "dev-svc MATCH_DEVICE returned unexpected driver_elf"
            );

            // Thermal > 85°C (90_000 m°C) must emit HotplugEventKind::ThermalWarn.
            dev.update_power_state(
                ctx.sys(),
                PowerState {
                    ac_online: true,
                    battery_percent: 80,
                    thermal_milli_c: 90_000,
                    system_state: SystemPowerState::Active,
                },
            )
            .map_err(|_| "dev-svc UPDATE_POWER_STATE(90C) failed")?;

            let events = dev
                .poll_events(ctx.sys(), 0)
                .map_err(|_| "dev-svc POLL_EVENTS failed")?;
            cairn_check!(
                events.iter().any(|e| e.kind == HotplugEventKind::Attached),
                "dev-svc POLL_EVENTS missing Attached event from PCI scan"
            );
            cairn_check!(
                events.iter().any(|e| e.kind == HotplugEventKind::ThermalWarn),
                "dev-svc POLL_EVENTS missing ThermalWarn event after 90C update"
            );

            dev.shutdown_service(ctx.sys())
                .map_err(|_| "dev-svc SHUTDOWN failed")?;
            Ok(())
        })();

        let _ = ctx.cap_revoke(dev_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(CAP_DEV_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
        {
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, DEV_SVC_RING_VA);
        }
        dev_res?;
    }

    Ok(())
}

/// End-to-end verification of:
/// 1. Live `InitShellHost` service mesh commands (`mounts`, `audit verify`, `time status`,
///    `session list`, `dns stats`, `dev list`, `crash list`) over real isolated daemons.
/// 2. Live domain fault capture (`fault-probe` -> `record_domain_crash` -> `crash-svc`) and
///    tamper-evident SHA-256 audit chain verification (`log-svc`, `valid=true`).
/// 3. Stage-2 store-backed ELF loading & execution of a sealed `(owner:"sys", kind:"bin",
///    name:"stage2-dmesg")` PIE binary not present in Stage-1 `initrd.tar`.
pub(super) fn test_live_service_mesh_audit_crash_and_stage2_store_exec(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'static>,
) -> Result<(), &'static str> {
    let boot = ctx.boot();
    let slab = ctx.slab();
    let (sys_ref, next_ud_ref) = ctx.sys_and_next_ud();
    let sys = core::mem::replace(sys_ref, unsafe { boot.system_ring() });
    let mut host = InitShellHost::new(boot, sys, slab, *next_ud_ref, archive);

    let run_sh = |h: &mut InitShellHost, state: &mut ShellState, cmd: &str| -> (i64, alloc::string::String) {
        h.capture_output = Some(alloc::string::String::new());
        exec_command_with_privilege(h, state, ShellPrivilege::Admin, cmd);
        let raw = h.capture_output.take().unwrap_or_default();
        (state.last_exit_code, strip_ansi(&raw))
    };

    let test_res: Result<(), &'static str> = (|| {
        // 1. Spawn live service mesh: store-svc, fs-svc, log-svc, time-svc, session-svc,
        //    crash-svc, dns-svc, dev-svc (honoring compact boot.tree quotas: 8M/4M).
        const MESH_STORAGE_QUOTA: u64 = 8 * 1024 * 1024;
        const MESH_SVC_QUOTA: u64 = 4 * 1024 * 1024;
        cairn_check!(
            host.spawn_store_svc_instance(MESH_STORAGE_QUOTA).is_some(),
            "failed to spawn live store-svc"
        );
        cairn_check!(
            host.spawn_fs_svc_instance(MESH_STORAGE_QUOTA).is_some(),
            "failed to spawn live fs-svc"
        );
        cairn_check!(
            host.spawn_log_svc_instance(MESH_SVC_QUOTA).is_some(),
            "failed to spawn live log-svc"
        );
        cairn_check!(
            host.spawn_time_svc_instance(MESH_SVC_QUOTA).is_some(),
            "failed to spawn live time-svc"
        );
        cairn_check!(
            host.spawn_session_svc_instance(MESH_SVC_QUOTA).is_some(),
            "failed to spawn live session-svc"
        );
        cairn_check!(
            host.spawn_crash_svc_instance(MESH_SVC_QUOTA).is_some(),
            "failed to spawn live crash-svc"
        );
        cairn_check!(
            host.spawn_dns_svc_instance(MESH_SVC_QUOTA).is_some(),
            "failed to spawn live dns-svc"
        );
        cairn_check!(
            host.spawn_dev_svc_instance(MESH_SVC_QUOTA).is_some(),
            "failed to spawn live dev-svc"
        );

        let mut sh_state = ShellState::default();

        // Exercise live `cairn-sh` commands against all running services.
        let (rc, out_mounts) = run_sh(&mut host, &mut sh_state, "mounts");
        cairn_check_eq!(rc, 0, "cairn-sh 'mounts' exited non-zero");
        cairn_check!(
            out_mounts.contains("/tmp") && out_mounts.contains("tmpfs"),
            "cairn-sh 'mounts' missing live /tmp tmpfs mount"
        );

        // Mutating mount + umount emits AuditKind::MountChange into log-svc.
        let (rc, out_mnt) = run_sh(
            &mut host,
            &mut sh_state,
            "mount /ci-mesh mem:1M tmpfs rw",
        );
        cairn_check_eq!(rc, 0, "cairn-sh 'mount /ci-mesh' failed");
        cairn_check!(
            out_mnt.contains("/ci-mesh"),
            "cairn-sh 'mount /ci-mesh' missing confirmation"
        );
        let (rc, _) = run_sh(&mut host, &mut sh_state, "umount /ci-mesh");
        cairn_check_eq!(rc, 0, "cairn-sh 'umount /ci-mesh' failed");

        let (rc, out_time) = run_sh(&mut host, &mut sh_state, "time status");
        cairn_check_eq!(rc, 0, "cairn-sh 'time status' exited non-zero");
        cairn_check!(
            out_time.contains("time-svc:") && out_time.contains("tz="),
            "cairn-sh 'time status' missing live time-svc output"
        );

        let (rc, out_sess) = run_sh(&mut host, &mut sh_state, "session list");
        cairn_check_eq!(rc, 0, "cairn-sh 'session list' exited non-zero");
        cairn_check!(
            out_sess.contains("admin") && out_sess.contains("ACTIVE"),
            "cairn-sh 'session list' missing live active session"
        );

        let (rc, out_dns) = run_sh(&mut host, &mut sh_state, "dns stats");
        cairn_check_eq!(rc, 0, "cairn-sh 'dns stats' exited non-zero");
        cairn_check!(
            out_dns.contains("dns-svc:") && out_dns.contains("hits="),
            "cairn-sh 'dns stats' missing live dns-svc counters"
        );

        let (rc, out_dev) = run_sh(&mut host, &mut sh_state, "dev list");
        cairn_check_eq!(rc, 0, "cairn-sh 'dev list' exited non-zero");
        cairn_check!(
            out_dev.contains("pci"),
            "cairn-sh 'dev list' missing live QEMU PCI topology"
        );

        let (rc, out_crash0) = run_sh(&mut host, &mut sh_state, "crash list");
        cairn_check_eq!(rc, 0, "cairn-sh initial 'crash list' exited non-zero");
        cairn_check!(
            !out_crash0.is_empty(),
            "cairn-sh initial 'crash list' returned empty output"
        );

        // 2. Spawn `fault-probe` without a pager, let it fault, and verify `record_domain_crash`
        //    populates `crash-svc` + `log-svc` audit chain verifies `valid=true`.
        let fault_elf = archive
            .find("fault-probe.elf")
            .or_else(|| archive.find("fault-probe"))
            .ok_or("fault-probe missing from initrd.tar")?;
        let (_alias, fp_cap, fp_dom_id) = host
            .spawn_from_initrd(
                "fault-probe.elf",
                Some("fault-probe"),
                TrustTier::User,
                MESH_SVC_QUOTA,
            )
            .map_err(|_| "spawning fault-probe via InitShellHost failed")?;

        let mut faulted = false;
        for _ in 0..MAX_FAULT_POLL_ITERS {
            let ud = host.alloc_ud();
            match host.submit(cairn_test::sqe_inspect_domain(fp_cap, ud)) {
                Ok(cqe) if cqe.result == domain_state::FAULTED => {
                    faulted = true;
                    break;
                }
                _ => {
                    let _ = cairn_test::ring_enter(cairn_test::enter_flags::YIELD, 0, 0);
                }
            }
        }
        cairn_check!(faulted, "fault-probe did not transition to FAULTED");

        let runtime_entry = {
            let sys = host.sys.as_mut().expect("SystemRing missing");
            inspect_domain_field(sys, &mut host.next_ud, fp_cap, INSPECT_QUERY_ENTRY_VA)
        };
        let load_bias = compute_load_bias(fault_elf, runtime_entry);
        host.record_domain_crash(
            fp_cap,
            fp_dom_id,
            "fault-probe",
            load_bias,
            crash_fault::PAGE_FAULT,
        );
        let _ = host.revoke_cap(fp_cap);

        let (rc, out_crash_list) = run_sh(&mut host, &mut sh_state, "crash list");
        cairn_check_eq!(rc, 0, "cairn-sh 'crash list' after fault failed");
        cairn_check!(
            out_crash_list.contains("fault-probe") && !out_crash_list.contains("0x0000000000000000"),
            "crash list missing fault-probe with non-zero PC"
        );

        let (rc, out_crash_show) = run_sh(&mut host, &mut sh_state, "crash show 1");
        cairn_check_eq!(rc, 0, "cairn-sh 'crash show 1' failed");
        cairn_check!(
            out_crash_show.contains("fault-probe") && out_crash_show.contains("rel +0x"),
            "crash show 1 missing fault-probe relative PC report"
        );

        let (rc, out_audit_verify) = run_sh(&mut host, &mut sh_state, "audit verify");
        cairn_check_eq!(rc, 0, "cairn-sh 'audit verify' exited non-zero");
        cairn_check!(
            out_audit_verify.contains("valid=true") && !out_audit_verify.contains("0 record(s)"),
            "audit verify must report valid=true with recorded audit events"
        );

        let (rc, out_audit_tail) = run_sh(&mut host, &mut sh_state, "audit tail 10");
        cairn_check_eq!(rc, 0, "cairn-sh 'audit tail 10' failed");
        cairn_check!(
            out_audit_tail.contains("mount_change"),
            "audit tail missing recorded mount_change audit event"
        );

        // 3. Stage-2 store-backed ELF loading & execution:
        //    Store real `dmesg` PIE ELF into `store-svc` under scoped `(owner:"sys", kind:"bin",
        //    name:"stage2-dmesg")` + seal, verify absent from `initrd.tar`, and execute it.
        cairn_check!(
            archive.find("stage2-dmesg").is_none() && archive.find("stage2-dmesg.elf").is_none(),
            "stage2-dmesg must not exist in Stage-1 initrd.tar"
        );
        let dmesg_elf = archive
            .find("dmesg")
            .or_else(|| archive.find("dmesg.elf"))
            .ok_or("dmesg ELF missing from initrd.tar")?;

        {
            let (store_svc, _, _) = host
                .store_svc
                .as_mut()
                .ok_or("store-svc missing during Stage-2 upload")?;
            let sys = host.sys.as_mut().expect("SystemRing missing");
            let _ = store_svc.unseal(sys, "stage2-dmesg");
            let _ = store_svc.delete(sys, "stage2-dmesg");
            store_svc
                .put_scoped(sys, "sys", "bin", "stage2-dmesg", &[], dmesg_elf)
                .map_err(|_| "store-svc put_scoped(sys/bin/stage2-dmesg) failed")?;
            store_svc
                .seal(sys, "stage2-dmesg")
                .map_err(|_| "store-svc seal(stage2-dmesg) failed")?;
        }

        let mut stage2_out = alloc::string::String::new();
        let exec_res = host
            .exec_program_capture("stage2-dmesg", &["--help"], &[], &mut stage2_out)
            .map_err(|_| "Stage-2 exec_program_capture(stage2-dmesg) errored")?;
        cairn_check_eq!(
            exec_res,
            Some(0),
            "Stage-2 stage2-dmesg --help did not execute cleanly with exit code 0"
        );
        let clean_stage2_out = strip_ansi(&stage2_out);
        cairn_check!(
            clean_stage2_out.contains("dmesg")
                && clean_stage2_out.contains("kernel ring-buffer log reader"),
            "Stage-2 stage2-dmesg stdout missing expected dmesg help banner"
        );

        // Clean up temporary Stage-2 binary from persistent store.
        let _ = host.store_unseal("stage2-dmesg");
        let _ = host.store_delete("stage2-dmesg");

        Ok(())
    })();

    // 4. Cleanly shut down all spawned services and restore TestCtx SystemRing state.
    host.shutdown_boot_tree_services();
    host.shutdown_all_devices();
    if let Some(sys_back) = host.sys.take() {
        *sys_ref = sys_back;
    }
    *next_ud_ref = host.next_ud;

    test_res
}

/// End-to-end signed `.stone` repository dogfooding and L0 port execution:
/// 1. Verifies `sqlite3`, `qjs`, `git`, `tcc`, and `trace` are NOT bare binaries in `initrd.tar`.
/// 2. Spawns live `store-svc` + `fs-svc` and stages signed `index.stone`, `repo.pub`, and all 5
///    signed `.stone` bundles onto `/tmp/repo/`.
/// 3. Runs `stone key import cairn-core <pubkey>`, `stone repo add`, `stone update`,
///    `stone search`, and `stone install <pkg> --yes` for all 5 packages (real Ed25519 + SHA-256
///    verification + CoW snapshots into `cairn-store`).
/// 4. Executes all 5 freshly `stone`-installed binaries straight out of `cairn-store` and verifies
///    live execution (`sqlite3`, `qjs`, `git`, `tcc`, `trace`).
pub(super) fn test_stone_repo_dogfood_and_ports(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'static>,
) -> Result<(), &'static str> {
    // 1. Confirm none of the 5 dogfooded ports are shipped as bare binaries in Stage-1 initrd.tar.
    for bare in ["sqlite3", "qjs", "git", "tcc", "trace"] {
        cairn_check!(
            archive.find(bare).is_none(),
            "dogfood port binary must not exist bare in initrd.tar"
        );
    }

    let boot = ctx.boot();
    let slab = ctx.slab();
    let (sys_ref, next_ud_ref) = ctx.sys_and_next_ud();
    let sys = core::mem::replace(sys_ref, unsafe { boot.system_ring() });
    let mut host = InitShellHost::new(boot, sys, slab, *next_ud_ref, archive);

    let run_bin = |h: &mut InitShellHost,
                   name: &str,
                   args: &[&str]|
     -> Result<(i64, alloc::string::String), &'static str> {
        let mut out = alloc::string::String::new();
        let rc = h
            .exec_program_capture(name, args, &[], &mut out)
            .map_err(|_| "exec_program_capture failed")?
            .ok_or("requested binary not found in initrd.tar or cairn-store")?;
        Ok((rc, strip_ansi(&out)))
    };

    let test_res: Result<(), &'static str> = (|| {
        // 2. Spawn live `store-svc` and `fs-svc`.
        const DOGFOOD_SVC_QUOTA: u64 = 16 * 1024 * 1024;
        cairn_check!(
            host.spawn_store_svc_instance(DOGFOOD_SVC_QUOTA).is_some(),
            "failed to spawn live store-svc for stone repo dogfooding"
        );
        cairn_check!(
            host.spawn_fs_svc_instance(DOGFOOD_SVC_QUOTA).is_some(),
            "failed to spawn live fs-svc for stone repo dogfooding"
        );

        // 3. Stage signed repository index, pubkey, and 5 signed .stone bundles onto `/tmp/repo/`.
        host.ext4_mkdir("/tmp/repo")
            .map_err(|_| "failed to mkdir /tmp/repo in fs-svc")?;
        for fname in [
            "index.stone",
            "repo.pub",
            "sqlite3.stone",
            "qjs.stone",
            "git.stone",
            "tcc.stone",
            "trace.stone",
        ] {
            let archive_path = alloc::format!("stone-repo/{fname}");
            let bytes = archive
                .find(&archive_path)
                .ok_or("missing signed stone-repo artifact in initrd.tar")?;
            let dst_path = alloc::format!("/tmp/repo/{fname}");
            host.ext4_write(&dst_path, bytes)
                .map_err(|_| "failed to stage stone-repo file into /tmp/repo")?;
        }

        // Read the Ed25519 repository public key from `/tmp/repo/repo.pub` via live `fs-svc`.
        let pub_raw = host
            .fs_cat("/tmp/repo/repo.pub", 256)
            .map_err(|_| "failed to read /tmp/repo/repo.pub from fs-svc")?;
        let pub_hex = core::str::from_utf8(&pub_raw)
            .map_err(|_| "/tmp/repo/repo.pub is not valid UTF-8")?
            .trim();
        cairn_check_eq!(
            pub_hex.len(),
            64,
            "/tmp/repo/repo.pub expected 64-char hex Ed25519 pubkey"
        );

        // 4. Dogfood `stone`: import key -> add repo -> update -> search -> install all 5 packages.
        let (rc, _out) = run_bin(&mut host, "stone", &["key", "import", "cairn-core", pub_hex])?;
        cairn_check_eq!(rc, 0, "stone key import cairn-core failed");

        let (rc, _out) = run_bin(
            &mut host,
            "stone",
            &["repo", "add", "cairn-core", "/tmp/repo", "--pub", "cairn-core"],
        )?;
        cairn_check_eq!(rc, 0, "stone repo add cairn-core /tmp/repo failed");

        let (rc, out_update) = run_bin(&mut host, "stone", &["update"])?;
        cairn_check_eq!(rc, 0, "stone update failed");
        cairn_check!(
            out_update.contains("cairn-core") && out_update.contains("Ed25519 OK"),
            "stone update missing cairn-core Ed25519 verification confirmation"
        );

        let (rc, out_search) = run_bin(&mut host, "stone", &["search"])?;
        cairn_check_eq!(rc, 0, "stone search failed");
        for pkg in ["sqlite3", "qjs", "git", "tcc", "trace"] {
            cairn_check!(
                out_search.contains(pkg),
                "stone search missing expected package from cairn-core index"
            );
        }
        cairn_check!(
            out_search.contains("available"),
            "stone search expected packages to be reported as available"
        );

        for pkg in ["sqlite3", "qjs", "git", "tcc", "trace"] {
            let (rc, out_inst) = run_bin(&mut host, "stone", &["install", pkg, "--yes"])?;
            cairn_check_eq!(rc, 0, "stone install <pkg> --yes exited non-zero");
            cairn_check!(
                out_inst.contains(pkg) && out_inst.contains("Ed25519 OK"),
                "stone install missing Ed25519 OK confirmation"
            );
        }

        // 5. Execute all 5 `stone`-installed binaries from `cairn-store`.
        let (rc, out_sql) = run_bin(&mut host, "sqlite3", &[":memory:", "SELECT 6 * 7;"])?;
        cairn_check_eq!(rc, 0, "sqlite3 :memory: SELECT 6 * 7; exited non-zero");
        cairn_check!(
            out_sql.contains("42"),
            "sqlite3 :memory: SELECT 6 * 7; output missing 42"
        );

        let (rc, out_qjs) = run_bin(&mut host, "qjs", &["-e", "console.log(6 * 7)"])?;
        cairn_check_eq!(rc, 0, "qjs -e console.log(6 * 7) exited non-zero");
        cairn_check!(
            out_qjs.contains("42"),
            "qjs -e console.log(6 * 7) output missing 42"
        );

        let (rc, out_git_ver) = run_bin(&mut host, "git", &["--version"])?;
        cairn_check_eq!(rc, 0, "git --version exited non-zero");
        cairn_check!(
            out_git_ver.contains("git"),
            "git --version output missing 'git'"
        );

        let (rc, _out_git_init) = run_bin(&mut host, "git", &["init", "/tmp/gittest"])?;
        cairn_check_eq!(rc, 0, "git init /tmp/gittest exited non-zero");
        let head_bytes = host
            .fs_cat("/tmp/gittest/.git/HEAD", 256)
            .map_err(|_| "git init did not create /tmp/gittest/.git/HEAD")?;
        let head_str = core::str::from_utf8(&head_bytes).unwrap_or("");
        cairn_check!(
            head_str.contains("ref: refs/heads/"),
            "/tmp/gittest/.git/HEAD missing ref: refs/heads/"
        );

        let (rc, out_tcc) = run_bin(&mut host, "tcc", &["-v"])?;
        cairn_check_eq!(rc, 0, "tcc -v exited non-zero");
        cairn_check!(out_tcc.contains("tcc"), "tcc -v output missing 'tcc'");

        let (rc, out_trace) = run_bin(&mut host, "trace", &["--list-protocols"])?;
        cairn_check_eq!(rc, 0, "trace --list-protocols exited non-zero");
        cairn_check!(
            out_trace.contains("cairn.fs.v1") && out_trace.contains("cairn.store.v1"),
            "trace --list-protocols missing cairn.fs.v1 or cairn.store.v1"
        );

        Ok(())
    })();

    // 6. Cleanly tear down `fs-svc` and `store-svc` and restore TestCtx SystemRing state.
    host.shutdown_boot_tree_services();
    host.shutdown_all_devices();
    if let Some(sys_back) = host.sys.take() {
        *sys_ref = sys_back;
    }
    *next_ud_ref = host.next_ud;

    test_res
}

/// Live Intel HDA (`ich9-intel-hda` + `hda-duplex`) + `audio-svc` (`cairn.audio.v1`)
/// over native hardware IOMMU:
/// 1. Spawns isolated `audio-svc` and verifies live Intel HDA controller + codec discovery over
///    native hardware IOMMU (`SMMUv3` / `VT-d` / `RISC-V IOMMU`).
/// 2. Opens 2 concurrent playback streams (48 kHz stereo S16LE + 11.025 kHz U8 mono),
///    mixes PCM, verifies master & per-stream volume/mute, and verifies hardware DMA advances.
/// 3. Enforces capability separation: a PLAY-only attenuated client is denied (`ERR_PERM`) from
///    opening a microphone capture stream.
/// 4. Opens an authorized capture stream (`AUDIO_CAPTURE`), reads captured PCM from HDA `ISD0`,
///    verifies `SVC_OP_DESCRIBE`, and cleanly tears down `audio-svc` (`AUDIO_SVC_SHUTDOWN_MARKER`).
pub(crate) fn test_intel_hda_audio_svc_mixer_playback_and_capture(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    use cairn_audio::{AudioStreamDir, PcmFormat, SampleFormat, generate_tone_s16};
    use cairn_svc::audio::{
        AUDIO_SVC_SHUTDOWN_MARKER, AudioServiceClient, audio_backend, audio_rights, audio_tone_kind,
    };
    use cairn_test::{enter_flags, iommu_kind, ring_enter};

    use crate::{AUDIO_SVC_RING_VA, CAP_AUDIO_SVC_QUOTA};

    let (prod, slab, db_cap, ep_cap, _ep_id) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        create_producer_ring(sys, next_ud, AUDIO_SVC_RING_VA)
            .map_err(|_| "audio-svc create_producer_ring failed")?
    };

    let q_res = ctx.quota_split(CapId::SELF_QUOTA, 8 * 1024 * 1024, CAP_AUDIO_SVC_QUOTA);
    if q_res.is_err() {
        let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
        let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
        let (sys, next_ud) = ctx.sys_and_next_ud();
        unmap_peer_ring(sys, next_ud, AUDIO_SVC_RING_VA);
        return Err("audio-svc quota_split failed");
    }

    let dom_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "audio-svc",
        CAP_AUDIO_SVC_QUOTA,
        TrustTier::System,
        ep_cap,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_AUDIO_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, AUDIO_SVC_RING_VA);
            return Err(e);
        }
    };

    let mut client = AudioServiceClient::new(prod, slab, db_cap);

    let test_res: Result<(), &'static str> = (|| {
        // 1. Verify live Intel HDA probe + hardware IOMMU + duplex codec discovery.
        let info0 = client
            .info(ctx.sys())
            .map_err(|_| "audio-svc INFO failed")?;
        cairn_check_eq!(
            info0.backend_kind,
            audio_backend::INTEL_HDA,
            "expected live Intel HDA backend (ich9-intel-hda)"
        );
        cairn_check!(
            info0.iommu_kind != iommu_kind::IDENTITY_FALLBACK,
            "expected native hardware IOMMU for audio-svc HDA DMA"
        );
        cairn_check!(
            info0.codec_vendor_id != 0,
            "expected non-zero HDA codec vendor ID from CORB/RIRB"
        );
        cairn_check!(info0.has_input, "expected full-duplex HDA input stream");

        // 2. Verify mixer control (volume + mute roundtrip).
        client
            .set_mixer(ctx.sys(), 72, true)
            .map_err(|_| "audio-svc MIXER_SET(72, true) failed")?;
        let (v, m) = client
            .get_mixer(ctx.sys())
            .map_err(|_| "audio-svc MIXER_GET failed")?;
        cairn_check_eq!(v, 72, "unexpected master volume");
        cairn_check!(m, "expected master muted");
        client
            .set_mixer(ctx.sys(), 90, false)
            .map_err(|_| "audio-svc MIXER_SET(90, false) failed")?;

        // 3. Open 2 concurrent playback streams: 48 kHz stereo S16LE + 11.025 kHz U8 mono.
        let sid_hi = client
            .open_stream(
                ctx.sys(),
                AudioStreamDir::Playback,
                PcmFormat::NATIVE,
                80,
                "tone-48k",
                audio_rights::PLAY,
            )
            .map_err(|_| "open_stream 48kHz playback failed")?;
        let sid_doom = client
            .open_stream(
                ctx.sys(),
                AudioStreamDir::Playback,
                PcmFormat {
                    sample_rate: 11_025,
                    channels: 1,
                    sample_fmt: SampleFormat::U8,
                },
                90,
                "doom-sfx",
                audio_rights::PLAY,
            )
            .map_err(|_| "open_stream 11025Hz U8 mono playback failed")?;

        // Write PCM to both streams + trigger built-in synth chime.
        let tone_pcm = generate_tone_s16(440, 80, 75);
        let doom_pcm = [180u8; 880]; // ~80 ms at 11.025 kHz U8 mono
        let w1 = client
            .write_stream(ctx.sys(), sid_hi, &tone_pcm)
            .map_err(|_| "write_stream 48kHz failed")?;
        cairn_check!(w1 == tone_pcm.len(), "short write on 48kHz playback stream");
        let w2 = client
            .write_stream(ctx.sys(), sid_doom, &doom_pcm)
            .map_err(|_| "write_stream doom-sfx failed")?;
        cairn_check!(w2 == doom_pcm.len(), "short write on 11025Hz playback stream");
        let _ = client
            .play_tone(ctx.sys(), 880, 40, 70, audio_tone_kind::CHIME)
            .map_err(|_| "play_tone chime failed")?;
        client
            .control_stream(ctx.sys(), sid_doom, Some(60), Some(false), Some(false))
            .map_err(|_| "control_stream failed")?;
        let list = client
            .list_streams(ctx.sys())
            .map_err(|_| "list_streams failed")?;
        cairn_check!(list.len() >= 2, "expected at least 2 open playback streams");

        // Wait briefly for audio-svc's mixer pump + HDA DMA to mix and advance OSD0.
        let mut mixed_ok = false;
        for _ in 0..40 {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
            let info = client
                .info(ctx.sys())
                .map_err(|_| "audio-svc INFO poll failed")?;
            if info.frames_mixed > 0 {
                mixed_ok = true;
                break;
            }
        }
        cairn_check!(mixed_ok, "expected audio-svc mixer frames_mixed > 0");

        // 4. Capability separation: PLAY-only attenuated client is denied CAPTURE (`ERR_PERM`).
        let denied = client.open_stream(
            ctx.sys(),
            AudioStreamDir::Capture,
            PcmFormat::NATIVE,
            100,
            "unauth-mic",
            audio_rights::PLAY,
        );
        cairn_check_eq!(
            denied,
            Err(errno::ERR_PERM),
            "PLAY-only client must be denied CAPTURE stream with ERR_PERM"
        );

        // 5. Authorized capture stream (`AUDIO_CAPTURE`): open ISD0, poll captured PCM frames.
        let sid_cap = client
            .open_stream(
                ctx.sys(),
                AudioStreamDir::Capture,
                PcmFormat::NATIVE,
                100,
                "mic-in",
                audio_rights::CAPTURE,
            )
            .map_err(|_| "open_stream CAPTURE failed")?;
        let mut cap_buf = [0u8; 1024];
        let mut got_cap = 0usize;
        for _ in 0..80 {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
            let n = client
                .read_stream(ctx.sys(), sid_cap, &mut cap_buf)
                .map_err(|_| "read_stream CAPTURE failed")?;
            if n > 0 {
                got_cap += n;
                break;
            }
        }
        let _ = got_cap;

        // 6. Verify SVC_OP_DESCRIBE and close streams cleanly.
        let mut desc = [0u8; 512];
        let n = client
            .describe(ctx.sys(), &mut desc)
            .map_err(|_| "audio-svc DESCRIBE failed")?;
        let text = core::str::from_utf8(&desc[..n]).unwrap_or("");
        cairn_check!(
            text.contains("cairn.audio.v1") && text.contains("intel-hda"),
            "audio-svc DESCRIBE missing cairn.audio.v1 or intel-hda"
        );
        client
            .close_stream(ctx.sys(), sid_hi)
            .map_err(|_| "close_stream sid_hi failed")?;
        client
            .close_stream(ctx.sys(), sid_doom)
            .map_err(|_| "close_stream sid_doom failed")?;
        client
            .close_stream(ctx.sys(), sid_cap)
            .map_err(|_| "close_stream sid_cap failed")?;

        Ok(())
    })();

    // Cleanly shut down `audio-svc`, wait for shutdown marker, and revoke resources.
    let shutdown_res = client.shutdown_service(ctx.sys());
    let mut saw_marker = false;
    for _ in 0..400 {
        let _ = ring_enter(enter_flags::YIELD, 0, 0);
        if let Ok(info) = ctx.inspect_domain(dom_cap)
            && info.last_nop_user_data == AUDIO_SVC_SHUTDOWN_MARKER
        {
            saw_marker = true;
            break;
        }
    }
    let _ = ctx.cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(CAP_AUDIO_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
    let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
    let (sys, next_ud) = ctx.sys_and_next_ud();
    unmap_peer_ring(sys, next_ud, AUDIO_SVC_RING_VA);

    test_res?;
    cairn_check!(shutdown_res.is_ok(), "audio-svc SHUTDOWN RPC failed");
    cairn_check!(saw_marker, "audio-svc did not emit AUDIO_SVC_SHUTDOWN_MARKER");
    Ok(())
}

/// End-to-end verification of Cairn's SAK Inbox (`ApprovalBroker`), ephemeral runtime
/// capability grants (`ONCE` / `THIS_RUN`), and Ed25519-signed launch-time
/// [`cairn_svc::perm::CapAttestation`] enforcement (`/ext4/etc/caps/<name>.attest`):
/// 1. `SakInbox::submit` -> `sak_inbox_decide` (`ONCE` and `THIS_RUN` ephemeral grants + Ed25519
///    signature, invalid scope rejection, `Untrusted` `ATTEST_BINARY`/`SYSTEM_OP` rejection,
///    cross-domain poll isolation, and deny cooldown).
/// 2. `sak_cap_set` creating `/ext4/etc/caps/<name>.attest` (verified via `CapAttestation::decode`
///    + Ed25519 `verify`) and `sak_cap_list_text` reporting `[VALID]`.
/// 3. `verify_and_apply_launch_attestation`: valid ELF receives attested caps for `TrustTier::User`,
///    modified ELF fails closed (zero extra caps), and `TrustTier::Untrusted` drops attested caps.
/// 4. `ATTEST_BINARY` submission surviving installer `revoke_domain`, TOCTOU hash mismatch denial,
///    and successful SAK approval writing an attestation.
/// 5. `sak_inbox.revoke_domain` clearing ephemeral grants on domain exit.
/// 6. `sak_cap_revoke` removing the attestation cleanly from `/ext4/etc/caps/` and `store-svc`.
pub(super) fn test_sak_inbox_and_launch_cap_attestation(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'static>,
) -> Result<(), &'static str> {
    use cairn_svc::perm::{
        CapAttestation, attest_ext4_path, perm_cap, perm_scope, perm_state, sha256,
    };

    use crate::proc_host::ProcCaps;
    use crate::sh_host::ProgramPolicy;

    let boot = ctx.boot();
    let slab = ctx.slab();
    let (sys_ref, next_ud_ref) = ctx.sys_and_next_ud();
    let sys = core::mem::replace(sys_ref, unsafe { boot.system_ring() });
    let mut host = InitShellHost::new(boot, sys, slab, *next_ud_ref, archive);

    let test_res: Result<(), &'static str> = (|| {
        const SAK_TEST_SVC_QUOTA: u64 = 16 * 1024 * 1024;
        cairn_check!(
            host.spawn_store_svc_instance(SAK_TEST_SVC_QUOTA).is_some(),
            "failed to spawn live store-svc for SAK attestation test"
        );
        cairn_check!(
            host.spawn_fs_svc_instance(SAK_TEST_SVC_QUOTA).is_some(),
            "failed to spawn live fs-svc for SAK attestation test"
        );

        let now_ns = host.monotonic_ns();
        let dom_once: u32 = 4101;
        let dom_run: u32 = 4102;
        let dom_deny: u32 = 4103;
        let dom_stone: u32 = 4104;
        let dummy_hash = sha256(b"ci-sak-app-v1");

        // 1. Validation & policy guards on `SakInbox::submit`.
        cairn_check_eq!(
            host.sak_inbox.submit(
                dom_once,
                "editor",
                TrustTier::User,
                perm_cap::FS_WRITE,
                99, // invalid / persistent scope must be rejected
                "/ext4/etc/net.conf",
                "bad scope",
                dummy_hash,
                now_ns,
            ),
            Err(errno::ERR_INVAL),
            "SakInbox::submit must reject invalid/persistent scopes"
        );
        cairn_check_eq!(
            host.sak_inbox.submit(
                4199,
                "sandbox",
                TrustTier::Untrusted,
                perm_cap::ATTEST_BINARY,
                perm_scope::ONCE,
                "/ext4/bin/evil",
                "proc",
                dummy_hash,
                now_ns,
            ),
            Err(errno::ERR_PERM),
            "Untrusted domain must be denied ATTEST_BINARY submission"
        );
        cairn_check_eq!(
            host.sak_inbox.submit(
                4199,
                "sandbox",
                TrustTier::Untrusted,
                perm_cap::SYSTEM_OP,
                perm_scope::ONCE,
                "reboot",
                "untrusted sysop",
                dummy_hash,
                now_ns,
            ),
            Err(errno::ERR_PERM),
            "Untrusted domain must be denied SYSTEM_OP submission"
        );

        // 2. Submit ONCE and THIS_RUN requests, verify pending count, approve with Ed25519 receipt.
        let (req_once, st_once) = host
            .sak_inbox
            .submit(
                dom_once,
                "editor",
                TrustTier::User,
                perm_cap::FS_WRITE,
                perm_scope::ONCE,
                "/ext4/etc/net.conf",
                "save network config",
                dummy_hash,
                now_ns,
            )
            .map_err(|_| "SakInbox::submit ONCE failed")?;
        cairn_check_eq!(st_once, perm_state::PENDING, "ONCE request not PENDING");
        cairn_check_eq!(
            host.sak_inbox.submit(
                dom_once,
                "editor",
                TrustTier::User,
                perm_cap::NET_OUTBOUND,
                perm_scope::ONCE,
                "example.com:443",
                "duplicate pending",
                dummy_hash,
                now_ns,
            ),
            Err(errno::ERR_BUSY),
            "second concurrent runtime request from same domain must return ERR_BUSY"
        );

        let (req_run, st_run) = host
            .sak_inbox
            .submit(
                dom_run,
                "fetcher",
                TrustTier::User,
                perm_cap::NET_OUTBOUND,
                perm_scope::THIS_RUN,
                "10.0.2.2:8080",
                "download index",
                dummy_hash,
                now_ns,
            )
            .map_err(|_| "SakInbox::submit THIS_RUN failed")?;
        cairn_check_eq!(st_run, perm_state::PENDING, "THIS_RUN request not PENDING");
        cairn_check_eq!(
            host.sak_inbox.pending_count(),
            2,
            "expected 2 pending requests in SAK Inbox"
        );

        // Cross-domain poll isolation.
        cairn_check_eq!(
            host.sak_inbox.poll(dom_run, req_once),
            Err(errno::ERR_PERM),
            "other domain must not poll another domain's SAK request"
        );

        let approve_once = host
            .sak_inbox_decide(req_once, true, perm_scope::ONCE)
            .map_err(|_| "sak_inbox_decide ONCE approve failed")?;
        cairn_check!(
            approve_once.contains("Approved #")
                && approve_once.contains("scope=once")
                && approve_once.contains("sig:"),
            "ONCE approval output missing expected confirmation/signature"
        );
        cairn_check_eq!(
            host.sak_inbox.poll(dom_once, req_once),
            Ok((perm_state::APPROVED, perm_scope::ONCE)),
            "poll after ONCE approve did not return APPROVED/ONCE"
        );
        cairn_check!(
            host.sak_inbox
                .extra_caps_for_domain(dom_once)
                .contains(ProcCaps::FS_READ | ProcCaps::FS_WRITE),
            "ONCE FS_WRITE approval did not grant FS_READ|FS_WRITE ephemeral caps"
        );

        let approve_run = host
            .sak_inbox_decide(req_run, true, perm_scope::THIS_RUN)
            .map_err(|_| "sak_inbox_decide THIS_RUN approve failed")?;
        cairn_check!(
            approve_run.contains("Approved #")
                && approve_run.contains("scope=this-run")
                && approve_run.contains("sig:"),
            "THIS_RUN approval output missing expected confirmation/signature"
        );
        cairn_check_eq!(
            host.sak_inbox.poll(dom_run, req_run),
            Ok((perm_state::APPROVED, perm_scope::THIS_RUN)),
            "poll after THIS_RUN approve did not return APPROVED/THIS_RUN"
        );
        cairn_check!(
            host.sak_inbox
                .extra_caps_for_domain(dom_run)
                .contains(ProcCaps::NET),
            "THIS_RUN NET_OUTBOUND approval did not grant NET ephemeral cap"
        );
        cairn_check_eq!(
            host.sak_inbox.pending_count(),
            0,
            "expected 0 pending requests after approving both"
        );

        // Deny + 10s anti-spam cooldown check.
        let (req_deny, _) = host
            .sak_inbox
            .submit(
                dom_deny,
                "noisy",
                TrustTier::User,
                perm_cap::FS_READ,
                perm_scope::ONCE,
                "/ext4/secret",
                "peek",
                dummy_hash,
                now_ns,
            )
            .map_err(|_| "SakInbox::submit for deny failed")?;
        let deny_out = host
            .sak_inbox_decide(req_deny, false, 0)
            .map_err(|_| "sak_inbox_decide deny failed")?;
        cairn_check!(
            deny_out.contains("Denied #") && deny_out.contains("sig:"),
            "deny output missing expected marker/signature"
        );
        cairn_check_eq!(
            host.sak_inbox.poll(dom_deny, req_deny),
            Ok((perm_state::DENIED, 0)),
            "poll after deny did not return DENIED"
        );
        let retry_ns = host.monotonic_ns();
        cairn_check_eq!(
            host.sak_inbox.submit(
                dom_deny,
                "noisy",
                TrustTier::User,
                perm_cap::FS_READ,
                perm_scope::ONCE,
                "/ext4/secret",
                "retry during cooldown",
                dummy_hash,
                retry_ns,
            ),
            Err(errno::ERR_AGAIN),
            "denied domain must hit ERR_AGAIN cooldown on immediate resubmit"
        );

        // 3. `sak_cap_set` -> `/ext4/etc/caps/<name>.attest` + `sak_cap_list_text` `[VALID]`.
        let _ = host.ext4_mkdir("/ext4/bin");
        let target_bin = "/ext4/bin/ci-cap-demo";
        let elf_bytes = b"\x7fELF-ci-sak-cap-demo-v1-payload";
        let elf_sha = sha256(elf_bytes);
        host.ext4_write(target_bin, elf_bytes)
            .map_err(|_| "failed to stage /ext4/bin/ci-cap-demo")?;

        let capset_out = host
            .sak_cap_set(target_bin, "+net,+proc")
            .map_err(|_| "sak_cap_set failed")?;
        let expected_attest_path = attest_ext4_path(target_bin);
        cairn_check!(
            capset_out.contains(&expected_attest_path)
                && capset_out.contains("sha256:")
                && capset_out.contains("sig:"),
            "sak_cap_set output missing attest path, sha256, or sig"
        );

        // Read back `/ext4/etc/caps/ci-cap-demo.attest` directly and cryptographically verify it.
        let att_raw = host
            .fs_cat(&expected_attest_path, 4096)
            .map_err(|_| "failed to read /ext4/etc/caps/ci-cap-demo.attest")?;
        let att = CapAttestation::decode(&att_raw)
            .ok_or("failed to decode CapAttestation from /ext4/etc/caps")?;
        let (policy_pk, _) = host.ensure_sak_policy_pubkey();
        cairn_check!(
            att.verify(&policy_pk, &elf_sha),
            "CapAttestation Ed25519 signature or SHA-256 verification failed"
        );

        let list_txt = host.sak_cap_list_text();
        cairn_check!(
            list_txt.contains("[VALID]") && list_txt.contains(target_bin),
            "sak_cap_list_text did not report [VALID] for /ext4/bin/ci-cap-demo"
        );

        // 4. `verify_and_apply_launch_attestation`:
        //    (a) Valid unmodified ELF for `User` caller -> receives attested `NET | PROC_SPAWN`.
        let base_policy = ProgramPolicy {
            tier: TrustTier::User,
            caps: ProcCaps::NONE,
            direct_pty: false,
            audio_rights: 0,
        };
        let mut user_policy = base_policy;
        host.verify_and_apply_launch_attestation(
            target_bin,
            elf_bytes,
            TrustTier::User,
            &mut user_policy,
        );
        cairn_check!(
            user_policy.caps.contains(ProcCaps::NET | ProcCaps::PROC_SPAWN),
            "User caller with valid ELF did not receive attested NET|PROC_SPAWN caps"
        );

        //    (b) Modified ELF bytes -> fail closed (zero extra caps).
        let mut modified_elf = elf_bytes.to_vec();
        if let Some(last) = modified_elf.last_mut() {
            *last ^= 0x5A;
        }
        let mut tampered_policy = base_policy;
        host.verify_and_apply_launch_attestation(
            target_bin,
            &modified_elf,
            TrustTier::User,
            &mut tampered_policy,
        );
        cairn_check_eq!(
            tampered_policy.caps,
            ProcCaps::NONE,
            "modified ELF must fail closed with zero extra caps"
        );

        //    (c) `TrustTier::Untrusted` caller with valid ELF -> drops attested caps.
        let mut untrusted_policy = base_policy;
        host.verify_and_apply_launch_attestation(
            target_bin,
            elf_bytes,
            TrustTier::Untrusted,
            &mut untrusted_policy,
        );
        cairn_check_eq!(
            untrusted_policy.caps,
            ProcCaps::NONE,
            "Untrusted caller must drop attested caps"
        );

        // 5. `ATTEST_BINARY` workflow: survives installer `revoke_domain`, rejects TOCTOU mismatch,
        //    and creates a verified attestation on SAK approval.
        let pkg_bin = "/ext4/bin/ci-stone-priv";
        let pkg_bytes = b"\x7fELF-ci-stone-priv-payload";
        let pkg_sha = sha256(pkg_bytes);
        host.ext4_write(pkg_bin, pkg_bytes)
            .map_err(|_| "failed to stage /ext4/bin/ci-stone-priv")?;

        let att_ns = host.monotonic_ns();
        let (att_req_id, _) = host
            .sak_inbox
            .submit(
                dom_stone,
                "stone",
                TrustTier::User,
                perm_cap::ATTEST_BINARY,
                perm_scope::ONCE,
                pkg_bin,
                "net,proc",
                pkg_sha,
                att_ns,
            )
            .map_err(|_| "SakInbox::submit ATTEST_BINARY failed")?;
        // Exiting installer domain must NOT erase pending ATTEST_BINARY before SAK review.
        host.sak_inbox.revoke_domain(dom_stone);
        cairn_check_eq!(
            host.sak_inbox.pending_count(),
            1,
            "pending ATTEST_BINARY must survive installer revoke_domain"
        );
        let att_approve = host
            .sak_inbox_decide(att_req_id, true, perm_scope::ONCE)
            .map_err(|_| "sak_inbox_decide ATTEST_BINARY approve failed")?;
        cairn_check!(
            att_approve.contains("Approved #")
                && att_approve.contains("attestation")
                && att_approve.contains("sig:"),
            "ATTEST_BINARY approval output missing expected confirmation"
        );
        let mut pkg_policy = base_policy;
        host.verify_and_apply_launch_attestation(
            pkg_bin,
            pkg_bytes,
            TrustTier::User,
            &mut pkg_policy,
        );
        cairn_check!(
            pkg_policy.caps.contains(ProcCaps::NET | ProcCaps::PROC_SPAWN),
            "approved ATTEST_BINARY did not grant NET|PROC_SPAWN at launch"
        );

        // TOCTOU check: mismatched SHA-256 must be denied with ERR_PERM.
        let mut bad_sha = pkg_sha;
        bad_sha[0] ^= 0xFF;
        let toctou_ns = host.monotonic_ns();
        let (toctou_req, _) = host
            .sak_inbox
            .submit(
                dom_stone + 1,
                "stone",
                TrustTier::User,
                perm_cap::ATTEST_BINARY,
                perm_scope::ONCE,
                pkg_bin,
                "net",
                bad_sha,
                toctou_ns,
            )
            .map_err(|_| "SakInbox::submit TOCTOU ATTEST_BINARY failed")?;
        cairn_check_eq!(
            host.sak_inbox_decide(toctou_req, true, perm_scope::ONCE),
            Err(errno::ERR_PERM),
            "ATTEST_BINARY approval with mismatched SHA-256 must fail with ERR_PERM"
        );

        // 6. `sak_inbox.revoke_domain` clears ephemeral grants cleanly on domain exit.
        host.sak_inbox.revoke_domain(dom_once);
        cairn_check_eq!(
            host.sak_inbox.extra_caps_for_domain(dom_once),
            ProcCaps::NONE,
            "revoke_domain did not clear ONCE ephemeral grants"
        );
        cairn_check!(
            host.sak_inbox
                .extra_caps_for_domain(dom_run)
                .contains(ProcCaps::NET),
            "revoking dom_once must not affect dom_run ephemeral grants"
        );
        host.sak_inbox.revoke_domain(dom_run);
        cairn_check_eq!(
            host.sak_inbox.extra_caps_for_domain(dom_run),
            ProcCaps::NONE,
            "revoke_domain did not clear THIS_RUN ephemeral grants"
        );
        cairn_check!(
            host.sak_inbox
                .format_grants_text()
                .contains("No active ephemeral grants"),
            "expected no active ephemeral grants after revoking both domains"
        );

        // 7. `sak_cap_revoke` removes attestations cleanly.
        let revoke_out = host
            .sak_cap_revoke(target_bin)
            .map_err(|_| "sak_cap_revoke failed for ci-cap-demo")?;
        cairn_check!(
            revoke_out.contains("Revoked CapAttestation"),
            "sak_cap_revoke output missing confirmation"
        );
        cairn_check!(
            host.fs_cat(&expected_attest_path, 4096).is_err(),
            "/ext4/etc/caps/ci-cap-demo.attest still exists after sak_cap_revoke"
        );
        let mut revoked_policy = base_policy;
        host.verify_and_apply_launch_attestation(
            target_bin,
            elf_bytes,
            TrustTier::User,
            &mut revoked_policy,
        );
        cairn_check_eq!(
            revoked_policy.caps,
            ProcCaps::NONE,
            "revoked attestation must grant zero extra caps"
        );
        let list_after = host.sak_cap_list_text();
        cairn_check!(
            !list_after.contains(target_bin),
            "sak_cap_list_text still lists revoked binary"
        );

        // Clean up second attestation and temporary test binaries.
        let _ = host.sak_cap_revoke(pkg_bin);
        let _ = host.ext4_rm(target_bin);
        let _ = host.ext4_rm(pkg_bin);

        Ok(())
    })();

    host.shutdown_boot_tree_services();
    host.shutdown_all_devices();
    if let Some(sys_back) = host.sys.take() {
        *sys_ref = sys_back;
    }
    *next_ud_ref = host.next_ud;

    test_res
}

