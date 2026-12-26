#![no_std]
#![no_main]

//! Cairn OS Dual-Mode Root Supervisor domain (`init`).
//!
//! - Uses a demand-zero [`cairn_std::DemandZeroHeap`] backed by `OP_ANON_RANGE_ADD`
//!   for full `alloc` (`Vec`, `String`, `Box`) without touching physical RAM upfront.
//! - Maps `initrd.tar` read-only via `OP_BOOT_MODULE_MAP` and spawns every child
//!   domain purely in userspace via [`cairn_std::elf::spawn_elf_from_bytes`]
//!   (`OP_DOMAIN_CREATE` + `OP_MEM_ALLOC` + strict-W^X `OP_MEM_MAP` + `OP_VCORE_START`).
//! - Queries `OP_SYS_INFO(3)` (`BOOT_MODE_AND_CLOCK`) to select between:
//!   - `boot_mode == 0`: CI integration test suite (11 tests) followed by `OP_SYSTEM_SHUTDOWN`.
//!   - `boot_mode == 1`: Interactive fish-like `cairn-sh` capability shell.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::hint::{black_box, spin_loop};
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use cairn_fs::fat::SECTOR_SIZE;
use cairn_fs::virtio::DMA_LEN;
use cairn_fs::{FatKind, FatVolume, VirtioBlkDriver};
use cairn_sh::{
    ShellCapEntry, ShellDomainEntry, ShellFsEntry, ShellHost, ShellPciDev, ShellSysInfo,
    ShellTapSnapshot,
};
use cairn_std::{
    DEFAULT_LOADER_SCRATCH_VA, DemandZeroHeap, SpawnConfig, TarArchive, spawn_elf_from_bytes,
};
use cairn_test::{
    CapId, Console, ConsumerControl, Cqe, DomainTelemetry, FLIGHT_RECORDER_SLOTS, FlightRecord,
    FlightRecorderPage, PAGE_SIZE, ProducerControl, SlabView, Sqe, SystemRing, TestCtx, TestSuite,
    TrustTier, UserBootstrap, boot_module_id, cairn_check, cairn_check_eq, cap_rights, cqe_flags,
    domain_state, enter_flags, errno, fault_reply, iommu_kind, pci_query, ring_enter, spawn_role,
    sqe_anon_range_add, sqe_boot_module_info, sqe_boot_module_map, sqe_cap_inspect, sqe_cap_revoke,
    sqe_console_read_inline, sqe_flight_recorder_map, sqe_flags, sqe_inspect_domain,
    sqe_pci_enum_info, sqe_quota_split, sqe_ring_tap_attach, sqe_ring_tap_detach, sqe_sys_info,
    sqe_system_shutdown, sqe_telemetry_map, sys_info_query,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

// Demand-zero heap & userspace VA map (all disjoint from kernel-placed rings/slab/stack).
const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 8 * 1024 * 1024;
const INITRD_VA: u64 = 0x0000_0000_0C00_0000;
const DMA_BUF_VA: u64 = 0x0000_0000_0A00_0000;
const BAR_MAP_BASE_VA: u64 = 0x0000_0000_0B00_0000;
const DMA_IOVA: u64 = 0x0000_0000_2400_0000;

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

// Shell child quota slots (separate L2 range from test suite slots).
const SHELL_QUOTA_SLOT_START: u32 = 64;
const SHELL_QUOTA_SLOT_END: u32 = 128;

const MAX_BOOT_MODULES: u32 = 16;
const MAX_PCI_DEVICES: u32 = 32;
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
const SHELL_TELEMETRY_SCRATCH_VA: u64 = 0x0000_0000_0403_0000;
const SHELL_FLIGHT_SCRATCH_VA: u64 = 0x0000_0000_0404_0000;
const RING_TAP_BASE_VA: u64 = 0x0000_0000_0410_0000;

const MAX_IPC_POLL_ITERS: usize = 200_000;
const MAX_FAULT_POLL_ITERS: usize = 200_000;
const MAX_DRIVER_POLL_ITERS: usize = 200_000;
const SQPOLL_BATCH_LEN: usize = 16;
const SQPOLL_UD_BASE: u64 = 0x5000_0000_0000_0000;
const MAX_SQPOLL_SPIN_ITERS: usize = 50_000_000;

const INPUT_POLL_SLICE_NS: u64 = 5_000_000; // 5 ms sleep slice for snappy interactive RX

static DMA_BUF_READY: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Default)]
struct DiscoveredEnv {
    online_cpus: u64,
}

#[inline]
fn bump_ud(next_ud: &mut u64) -> u64 {
    let ud = *next_ud;
    *next_ud = ud.wrapping_add(1);
    ud
}

fn submit_checked(sys: &mut SystemRing, sqe: Sqe) -> Result<Cqe, i64> {
    let cqe = sys.submit_sync(sqe)?;
    if cqe.result < 0 {
        Err(cqe.result)
    } else {
        Ok(cqe)
    }
}

fn ensure_dma_buffer_backed(sys: &mut SystemRing, next_ud: &mut u64) -> Result<(), i64> {
    if DMA_BUF_READY.load(Ordering::Acquire) {
        return Ok(());
    }
    let _ = submit_checked(
        sys,
        sqe_anon_range_add(
            CapId::SELF_DOMAIN,
            DMA_BUF_VA,
            DMA_LEN,
            bump_ud(next_ud),
        ),
    )?;
    // Touch both 4 KiB pages once so demand-zero backs them with physical frames before OP_IOMMU_MAP.
    unsafe {
        ptr::write_volatile(DMA_BUF_VA as *mut u8, 0);
        ptr::write_volatile((DMA_BUF_VA + PAGE_SIZE as u64) as *mut u8, 0);
    }
    DMA_BUF_READY.store(true, Ordering::Release);
    Ok(())
}

fn discover_and_map_initrd(
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Option<(u32, &'static [u8])> {
    let mut initrd_idx: Option<u32> = None;
    for idx in 0..MAX_BOOT_MODULES {
        match sys.submit_sync(sqe_boot_module_info(idx, bump_ud(next_ud))) {
            Ok(cqe) if cqe.result > 0 => {
                if cqe.aux32 == boot_module_id::INITRD {
                    initrd_idx = Some(idx);
                    break;
                }
            }
            _ => break,
        }
    }
    let mod_idx = initrd_idx?;
    let map_cqe = submit_checked(
        sys,
        sqe_boot_module_map(mod_idx, INITRD_VA, bump_ud(next_ud)),
    )
    .ok()?;
    let size = map_cqe.result as usize;
    if size == 0 {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(INITRD_VA as *const u8, size) };
    Some((mod_idx, slice))
}

fn spawn_elf_from_initrd(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
    elf_name: &str,
    quota_cap: CapId,
    tier: TrustTier,
    ipc_group: u32,
    role: u64,
) -> Result<CapId, &'static str> {
    let elf_bytes = archive
        .find(elf_name)
        .ok_or("requested ELF missing from initrd.tar")?;
    let cfg = SpawnConfig {
        quota_cap,
        trust_tier: tier,
        ipc_group,
        role,
        loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
    };
    let (sys, next_ud) = ctx.sys_and_next_ud();
    let (dom_cap, _dom_id) =
        spawn_elf_from_bytes(sys, elf_bytes, cfg, next_ud).map_err(|_| "userspace ELF spawn failed")?;
    Ok(dom_cap)
}

// ---------------------------------------------------------------------------
// CI Integration Test Suite (11 Tests)
// ---------------------------------------------------------------------------

fn test_sys_info_and_boot_modules(
    ctx: &mut TestCtx<'_>,
    env: &mut DiscoveredEnv,
    archive: TarArchive<'_>,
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
        "ping.elf",
        "pong.elf",
        "fault-probe.elf",
        "virtio-blk.elf",
    ] {
        let data = archive.find(required);
        cairn_check!(
            matches!(data, Some(b) if !b.is_empty()),
            "required initrd.tar member missing or empty"
        );
    }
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

fn test_zero_copy_spsc_ipc_ping_pong(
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

    let ping_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "ping.elf",
        CAP_PING_QUOTA,
        TrustTier::User,
        IPC_PAIR_GROUP,
        spawn_role::IPC_PRODUCER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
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
        IPC_PAIR_GROUP,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(ping_cap, sqe_flags::FORCE_CASCADE);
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

fn test_op_fault_demand_zero_and_pager_ring(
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
        0,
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

fn test_dag_park_wait_and_deadlock_watchdog(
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
        0,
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
        0,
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

    ctx.ring_tap_attach(IPC_PAIR_GROUP, RING_TAP_BASE_VA, 0)
        .map_err(|_| "OP_RING_TAP_ATTACH(strict) failed")?;

    for page in 0..4usize {
        let ptr = (RING_TAP_BASE_VA as usize + page * PAGE_SIZE) as *const u32;
        let word = unsafe { core::ptr::read_volatile(ptr) };
        let _ = black_box(word);
    }

    ctx.ring_tap_detach(IPC_PAIR_GROUP)
        .map_err(|_| "OP_RING_TAP_DETACH(strict) failed")?;

    ctx.ring_tap_attach(IPC_PAIR_GROUP, RING_TAP_BASE_VA, sqe_flags::TAP_RESYNC_MODE)
        .map_err(|_| "OP_RING_TAP_ATTACH(TAP_RESYNC_MODE) failed")?;
    ctx.ring_tap_detach(IPC_PAIR_GROUP)
        .map_err(|_| "OP_RING_TAP_DETACH(TAP_RESYNC_MODE) failed")?;

    Ok(())
}

fn test_pcie_iommu_and_virtio_blk_dma(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let pci0 = ctx
        .pci_enum_info(0, pci_query::IDENTITY, 0)
        .map_err(|_| "OP_PCI_ENUM_INFO(0, IDENTITY) failed")?;
    cairn_check!(pci0.result > 0, "expected >= 1 PCIe device from userspace");

    let bq = ctx
        .quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_VIRTIO_BLK_QUOTA,
        )
        .map_err(|_| "splitting virtio-blk child quota failed")?;
    cairn_check_eq!(bq, CAP_VIRTIO_BLK_QUOTA, "unexpected virtio-blk quota slot");

    let blk_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "virtio-blk.elf",
        CAP_VIRTIO_BLK_QUOTA,
        TrustTier::System,
        0,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_VIRTIO_BLK_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err(e);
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

fn test_userspace_elf_loader_and_fat_fs_read(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    // 1. Verify DemandZeroHeap lazy growth + reclamation across multiple 4 KiB pages.
    let base_used = HEAP.bytes_used();
    {
        let mut words: Vec<u64> = Vec::with_capacity(1024);
        for i in 0..1024u64 {
            words.push(i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
        let mut banner = String::from("cairn-");
        banner.push_str("demand-zero-heap-ok");
        cairn_check_eq!(banner.as_str(), "cairn-demand-zero-heap-ok");
        cairn_check_eq!(words[0], 0);
        cairn_check_eq!(words[1023], 1023u64.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        cairn_check!(
            HEAP.bytes_used() >= base_used + 8192,
            "expected DemandZeroHeap bytes_used >= +8192"
        );
        cairn_check!(
            HEAP.bytes_committed() >= 8192,
            "expected DemandZeroHeap bytes_committed >= 8192"
        );
    }
    cairn_check!(
        HEAP.bytes_used() <= base_used,
        "expected DemandZeroHeap bytes_used to drop after Vec/String free"
    );

    // 2. Verify OP_CAP_INSPECT on CapId::SELF_DOMAIN standard self slots (0, 2, 3).
    for slot in [
        CapId::SELF_DOMAIN.raw(),
        CapId::SELF_QUOTA.raw(),
        CapId::SELF_SYSTEM_RING.raw(),
    ] {
        let cqe = ctx
            .cap_inspect(CapId::SELF_DOMAIN, slot)
            .map_err(|_| "OP_CAP_INSPECT on SELF_DOMAIN failed")?;
        cairn_check!(cqe.result > 0, "expected occupied standard self capability slot");
        cairn_check!(cqe.aux32 != 0, "expected non-zero capability rights on self slot");
    }

    // 3. Mount the live QEMU ESP disk over the native hardware IOMMU & read limine.conf.
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_backed(sys, next_ud)
        .map_err(|_| "OP_ANON_RANGE_ADD for VirtioBlkDriver DMA buffer failed")?;

    let mut drv =
        VirtioBlkDriver::probe_and_init(sys, next_ud, BAR_MAP_BASE_VA, DMA_BUF_VA, DMA_IOVA)
            .map_err(|_| "VirtioBlkDriver::probe_and_init failed")?;

    let fs_res: Result<(), &'static str> = (|| {
        cairn_check!(drv.capacity_sectors() > 0, "virtio-blk capacity_sectors == 0");
        cairn_check!(
            drv.iommu_kind() >= iommu_kind::ARM_SMMUV3
                && drv.iommu_kind() <= iommu_kind::RISCV_IOMMU,
            "expected native hardware IOMMU for VirtioBlkDriver"
        );

        let vol = FatVolume::mount(&mut drv).map_err(|_| "FatVolume::mount failed")?;

        let mut saw_limine_conf = false;
        let listed = vol
            .list_dir(&mut drv, "/boot/limine", |entry| {
                if !entry.is_dir && entry.name_str().eq_ignore_ascii_case("limine.conf") {
                    saw_limine_conf = true;
                }
            })
            .map_err(|_| "FatVolume::list_dir(/boot/limine) failed")?;
        cairn_check!(listed >= 1, "expected >= 1 entry in /boot/limine");
        cairn_check!(saw_limine_conf, "limine.conf not listed in /boot/limine");

        let mut buf = vec![0u8; 4096];
        let n = vol
            .read_file(&mut drv, "/boot/limine/limine.conf", &mut buf)
            .map_err(|_| "FatVolume::read_file(/boot/limine/limine.conf) failed")?;
        cairn_check!(n > 0, "limine.conf read returned 0 bytes");
        let text = core::str::from_utf8(&buf[..n])
            .map_err(|_| "limine.conf is not valid UTF-8")?;
        cairn_check!(
            text.contains("protocol: limine"),
            "limine.conf missing expected 'protocol: limine'"
        );
        Ok(())
    })();

    let shutdown_res = drv.shutdown_and_unmap(sys, next_ud);
    fs_res?;
    shutdown_res.map_err(|_| "VirtioBlkDriver::shutdown_and_unmap failed")?;
    Ok(())
}

fn run_all_tests(suite: &mut TestSuite, archive: TarArchive<'_>) {
    let mut env = DiscoveredEnv::default();

    suite.run("sys_info_and_boot_modules", |ctx| {
        test_sys_info_and_boot_modules(ctx, &mut env, archive)
    });
    suite.run("quota_split_and_oom_denial", |ctx| {
        test_quota_split_and_oom_denial(ctx)
    });
    suite.run("cdt_mint_attenuation_and_cascade_revoke", |ctx| {
        test_cdt_mint_attenuation_and_cascade_revoke(ctx)
    });
    suite.run("zero_copy_spsc_ipc_ping_pong", |ctx| {
        test_zero_copy_spsc_ipc_ping_pong(ctx, archive)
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
        test_op_fault_demand_zero_and_pager_ring(ctx, archive)
    });
    suite.run("dag_park_wait_and_deadlock_watchdog", |ctx| {
        test_dag_park_wait_and_deadlock_watchdog(ctx, archive)
    });
    suite.run("telemetry_flight_recorder_and_ring_tap", |ctx| {
        test_telemetry_flight_recorder_and_ring_tap(ctx)
    });
    suite.run("pcie_iommu_and_virtio_blk_dma", |ctx| {
        test_pcie_iommu_and_virtio_blk_dma(ctx, archive)
    });
    suite.run("cairn_std_async_and_linear_slab", |ctx| {
        test_cairn_std_async_and_linear_slab(ctx)
    });
    suite.run("userspace_elf_loader_and_fat_fs_read", |ctx| {
        test_userspace_elf_loader_and_fat_fs_read(ctx)
    });
}

// ---------------------------------------------------------------------------
// Interactive `cairn-sh` ShellHost Implementation
// ---------------------------------------------------------------------------

struct TrackedDomain {
    alias: String,
    cap_id: CapId,
    domain_id: u32,
    trust_tier: TrustTier,
    quota_cap: Option<CapId>,
}

struct InitShellHost {
    boot: UserBootstrap,
    sys: Option<SystemRing>,
    slab: SlabView,
    next_ud: u64,
    archive: TarArchive<'static>,
    rx_buf: [u8; 8],
    rx_head: usize,
    rx_len: usize,
    tracked: Vec<TrackedDomain>,
    blk: Option<(VirtioBlkDriver, FatVolume)>,
}

impl InitShellHost {
    fn new(
        boot: UserBootstrap,
        sys: SystemRing,
        slab: SlabView,
        next_ud: u64,
        archive: TarArchive<'static>,
    ) -> Self {
        let mut tracked = Vec::new();
        tracked.push(TrackedDomain {
            alias: String::from("init"),
            cap_id: CapId::SELF_DOMAIN,
            domain_id: boot.domain_id,
            trust_tier: TrustTier::System,
            quota_cap: None,
        });
        Self {
            boot,
            sys: Some(sys),
            slab,
            next_ud,
            archive,
            rx_buf: [0; 8],
            rx_head: 0,
            rx_len: 0,
            tracked,
            blk: None,
        }
    }

    #[inline]
    fn sys_mut(&mut self) -> &mut SystemRing {
        self.sys.as_mut().expect("SystemRing missing")
    }

    #[inline]
    fn alloc_ud(&mut self) -> u64 {
        bump_ud(&mut self.next_ud)
    }

    fn submit(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
        let cqe = self.sys_mut().submit_sync(sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe)
        }
    }

    fn unmap_self_page(&mut self, va: u64) {
        let ud = self.alloc_ud();
        let _ = self.sys_mut().submit_sync(cairn_std::elf::sqe_mem_unmap(
            CapId::SELF_DOMAIN,
            va,
            PAGE_SIZE as u64,
            ud,
        ));
    }

    fn poll_console_rx(&mut self) -> usize {
        if self.rx_head < self.rx_len {
            return self.rx_len - self.rx_head;
        }
        let ud = self.alloc_ud();
        match self.submit(sqe_console_read_inline(ud)) {
            Ok(cqe) if cqe.result > 0 => {
                let count = (cqe.result as usize).min(8);
                self.rx_buf = cqe.aux64.to_le_bytes();
                self.rx_head = 0;
                self.rx_len = count;
                count
            }
            _ => 0,
        }
    }

    fn ensure_blk_mounted(&mut self) -> Result<(), i64> {
        if self.blk.is_some() {
            return Ok(());
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_dma_buffer_backed(sys, &mut self.next_ud)?;
        let mut drv = VirtioBlkDriver::probe_and_init(
            sys,
            &mut self.next_ud,
            BAR_MAP_BASE_VA,
            DMA_BUF_VA,
            DMA_IOVA,
        )?;
        match FatVolume::mount(&mut drv) {
            Ok(vol) => {
                self.blk = Some((drv, vol));
                Ok(())
            }
            Err(e) => {
                let _ = drv.shutdown_and_unmap(sys, &mut self.next_ud);
                Err(e)
            }
        }
    }

    fn shutdown_blk_if_mounted(&mut self) {
        if let Some((drv, _vol)) = self.blk.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = drv.shutdown_and_unmap(sys, &mut self.next_ud);
        }
    }

    fn alloc_shell_quota_slot(&mut self) -> Result<CapId, i64> {
        for slot in SHELL_QUOTA_SLOT_START..SHELL_QUOTA_SLOT_END {
            let ud = self.alloc_ud();
            let cqe = self.submit(sqe_cap_inspect(CapId::SELF_DOMAIN, slot, ud))?;
            if cqe.result == 0 {
                return Ok(CapId(slot));
            }
        }
        Err(errno::ERR_NOMEM)
    }

    fn unique_alias(&self, requested: Option<&str>, elf_name: &str, dom_id: u32) -> String {
        let base = if let Some(a) = requested {
            String::from(a)
        } else {
            let stem = elf_name
                .rsplit('/')
                .next()
                .unwrap_or(elf_name)
                .strip_suffix(".elf")
                .unwrap_or(elf_name);
            String::from(stem)
        };
        if !self.tracked.iter().any(|d| d.alias == base) {
            base
        } else {
            format!("{base}-{dom_id}")
        }
    }
}

fn arch_name() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
    #[cfg(target_arch = "riscv64")]
    {
        "riscv64"
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    {
        "unknown"
    }
}

fn fat_kind_name(kind: FatKind) -> &'static str {
    match kind {
        FatKind::Fat12 => "FAT12",
        FatKind::Fat16 => "FAT16",
        FatKind::Fat32 => "FAT32",
    }
}

impl ShellHost for InitShellHost {
    fn read_byte(&mut self) -> Option<u8> {
        if self.rx_head >= self.rx_len && self.poll_console_rx() == 0 {
            return None;
        }
        let b = self.rx_buf[self.rx_head];
        self.rx_head += 1;
        Some(b)
    }

    fn write_str(&mut self, s: &str) {
        let slab = self.slab;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let mut console = Console::new(sys, slab, &mut self.next_ud);
        let _ = console.write_str(s);
        console.flush();
    }

    fn wait_for_input_or_timeout(&mut self, timeout_ms: u64) {
        if self.poll_console_rx() > 0 {
            return;
        }
        let start = self.monotonic_ns();
        let end = start.saturating_add(timeout_ms.saturating_mul(1_000_000));
        loop {
            if self.poll_console_rx() > 0 {
                return;
            }
            let now = self.monotonic_ns();
            if now >= end {
                return;
            }
            let slice_deadline = now.saturating_add(INPUT_POLL_SLICE_NS).min(end).max(1);
            let _ = ring_enter(enter_flags::WAIT, 1, slice_deadline);
        }
    }

    fn monotonic_ns(&mut self) -> u64 {
        let ud = self.alloc_ud();
        match self.submit(sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, ud)) {
            Ok(cqe) => cqe.aux64,
            Err(_) => 0,
        }
    }

    fn sys_info(&mut self) -> ShellSysInfo {
        let ud0 = self.alloc_ud();
        let (online_cpus, total_frames) =
            match self.submit(sqe_sys_info(sys_info_query::CPUS_AND_FRAMES, ud0)) {
                Ok(cqe) => (cqe.result as u32, cqe.aux64),
                Err(_) => (1, 0),
            };
        let ud1 = self.alloc_ud();
        let (free_frames, sqpoll_serviced) =
            match self.submit(sqe_sys_info(sys_info_query::FREE_AND_SQPOLL, ud1)) {
                Ok(cqe) => (cqe.result as u64, cqe.aux64),
                Err(_) => (0, 0),
            };
        let ud3 = self.alloc_ud();
        let iommu_kind = match self.submit(sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, ud3)) {
            Ok(cqe) => cqe.aux32,
            Err(_) => iommu_kind::IDENTITY_FALLBACK,
        };
        ShellSysInfo {
            online_cpus,
            total_frames,
            free_frames,
            sqpoll_serviced,
            iommu_kind,
            arch_name: arch_name(),
        }
    }

    fn pci_devices(&mut self) -> Vec<ShellPciDev> {
        let mut out = Vec::new();
        for dev_idx in 0..MAX_PCI_DEVICES {
            let ud = self.alloc_ud();
            let Ok(id_cqe) = self.submit(sqe_pci_enum_info(dev_idx, pci_query::IDENTITY, 0, ud))
            else {
                break;
            };
            let packed_vd = id_cqe.result as u64;
            let vendor_id = ((packed_vd >> 16) & 0xFFFF) as u16;
            let device_id = (packed_vd & 0xFFFF) as u16;
            let bdf_irq = id_cqe.aux32;
            let bus = ((bdf_irq >> 16) & 0xFF) as u8;
            let dev = ((bdf_irq >> 11) & 0x1F) as u8;
            let func = ((bdf_irq >> 8) & 0x07) as u8;
            let irq_line = (bdf_irq & 0xFF) as u8;
            let class = ((id_cqe.aux64 >> 16) & 0xFF) as u8;
            let subclass = ((id_cqe.aux64 >> 8) & 0xFF) as u8;

            let ud_bar = self.alloc_ud();
            let (bar0, bar0_size) =
                match self.submit(sqe_pci_enum_info(dev_idx, pci_query::BAR_INFO, 0, ud_bar)) {
                    Ok(cqe) => (cqe.aux64, cqe.result as u64),
                    Err(_) => (0, 0),
                };

            let ud_vc = self.alloc_ud();
            let has_virtio_caps = self
                .submit(sqe_pci_enum_info(dev_idx, pci_query::VIRTIO_CAP, 1, ud_vc))
                .is_ok();

            out.push(ShellPciDev {
                idx: dev_idx,
                bus,
                dev,
                func,
                vendor_id,
                device_id,
                class,
                subclass,
                irq_line,
                bar0,
                bar0_size,
                has_virtio_caps,
            });
        }
        out
    }

    fn list_domains(&mut self) -> Vec<ShellDomainEntry> {
        let snapshot: Vec<(String, CapId, u32, TrustTier)> = self
            .tracked
            .iter()
            .map(|d| (d.alias.clone(), d.cap_id, d.domain_id, d.trust_tier))
            .collect();

        let mut out = Vec::with_capacity(snapshot.len());
        for (alias, cap_id, domain_id, trust_tier) in snapshot {
            let ud_ins = self.alloc_ud();
            let state = match self.submit(sqe_inspect_domain(cap_id, ud_ins)) {
                Ok(cqe) => cqe.result,
                Err(_) => domain_state::EXITED,
            };

            let mut ring_enters = 0u64;
            let mut sqes_processed = 0u64;
            let mut faults_inline = 0u64;
            let mut faults_pager = 0u64;
            let mut quota_used = 0u64;
            let mut quota_limit = 0u64;
            let mut tap_active = false;

            let ud_tel = self.alloc_ud();
            if self
                .submit(sqe_telemetry_map(cap_id, SHELL_TELEMETRY_SCRATCH_VA, ud_tel))
                .is_ok()
            {
                let telem = unsafe { &*(SHELL_TELEMETRY_SCRATCH_VA as *const DomainTelemetry) };
                ring_enters = telem.ring_enters.load(Ordering::Acquire);
                sqes_processed = telem.sqes_processed.load(Ordering::Acquire);
                faults_inline = telem.page_faults_inline.load(Ordering::Acquire);
                faults_pager = telem.page_faults_pager.load(Ordering::Acquire);
                quota_used = telem.quota_used_bytes.load(Ordering::Acquire);
                quota_limit = telem.quota_limit_bytes.load(Ordering::Acquire);
                tap_active = telem.tap_active.load(Ordering::Acquire) != 0;
                self.unmap_self_page(SHELL_TELEMETRY_SCRATCH_VA);
            }

            out.push(ShellDomainEntry {
                alias,
                cap_id: cap_id.raw(),
                domain_id,
                trust_tier,
                state,
                ring_enters,
                sqes_processed,
                faults_inline,
                faults_pager,
                quota_used,
                quota_limit,
                tap_active,
            });
        }
        out
    }

    fn inspect_caps(&mut self, target_cap: CapId) -> Result<Vec<ShellCapEntry>, i64> {
        let mut entries = Vec::new();
        for slot in 0..128u32 {
            let ud = self.alloc_ud();
            let cqe = self.submit(sqe_cap_inspect(target_cap, slot, ud))?;
            if cqe.result > 0 {
                entries.push(ShellCapEntry {
                    slot,
                    kind_tag: cqe.result as u16,
                    rights: cqe.aux32,
                    cdt_node: (cqe.aux64 >> 32) as u32,
                    object_id: (cqe.aux64 & 0xFFFF_FFFF) as u32,
                    revoking: (cqe.flags & cqe_flags::REVOKED) != 0,
                });
            }
        }
        Ok(entries)
    }

    fn read_flight_records(&mut self, target_cap: CapId) -> Result<(Vec<FlightRecord>, u64), i64> {
        let ud = self.alloc_ud();
        let _ = self.submit(sqe_flight_recorder_map(
            target_cap,
            SHELL_FLIGHT_SCRATCH_VA,
            ud,
        ))?;

        let flight = unsafe { &*(SHELL_FLIGHT_SCRATCH_VA as *const FlightRecorderPage) };
        let write_seq = flight.write_seq.load(Ordering::Acquire);
        let mut cursor = write_seq.saturating_sub(FLIGHT_RECORDER_SLOTS as u64);
        let mut records = Vec::new();
        while let Some((rec, _dropped)) = flight.read_next(&mut cursor) {
            if rec.event_kind != 0 {
                records.push(rec);
            }
        }

        self.unmap_self_page(SHELL_FLIGHT_SCRATCH_VA);
        Ok((records, write_seq))
    }

    fn tap_snapshot(&mut self, ipc_group: u32) -> Result<ShellTapSnapshot, i64> {
        let ud_att = self.alloc_ud();
        let _ = self.submit(sqe_ring_tap_attach(ipc_group, RING_TAP_BASE_VA, 0, ud_att))?;

        let (
            upstream_sq_tail,
            upstream_cq_head,
            upstream_sq_head,
            upstream_cq_tail,
            downstream_sq_tail,
            downstream_cq_head,
            downstream_sq_head,
            downstream_cq_tail,
            slab_preview,
        ) = unsafe {
            let up_prod = &*(RING_TAP_BASE_VA as *const ProducerControl);
            let up_cons = &*((RING_TAP_BASE_VA + 0x1000) as *const ConsumerControl);
            let dn_prod = &*((RING_TAP_BASE_VA + 0x2000) as *const ProducerControl);
            let dn_cons = &*((RING_TAP_BASE_VA + 0x3000) as *const ConsumerControl);

            let slab_ptr = (RING_TAP_BASE_VA + 0x4000) as *const u8;
            let mut preview = Vec::with_capacity(64);
            for i in 0..64usize {
                preview.push(ptr::read_volatile(slab_ptr.add(i)));
            }
            (
                up_prod.sq_tail.load(Ordering::Acquire),
                up_prod.cq_head.load(Ordering::Acquire),
                up_cons.sq_head.load(Ordering::Acquire),
                up_cons.cq_tail.load(Ordering::Acquire),
                dn_prod.sq_tail.load(Ordering::Acquire),
                dn_prod.cq_head.load(Ordering::Acquire),
                dn_cons.sq_head.load(Ordering::Acquire),
                dn_cons.cq_tail.load(Ordering::Acquire),
                preview,
            )
        };

        let ud_det = self.alloc_ud();
        let _ = self.submit(sqe_ring_tap_detach(ipc_group, ud_det));

        Ok(ShellTapSnapshot {
            ipc_group,
            upstream_sq_tail,
            upstream_sq_head,
            upstream_cq_tail,
            upstream_cq_head,
            downstream_sq_tail,
            downstream_sq_head,
            downstream_cq_tail,
            downstream_cq_head,
            slab_preview,
        })
    }

    fn list_initrd(&mut self) -> Vec<(String, usize)> {
        let mut out = Vec::new();
        for entry in self.archive.iter() {
            if !entry.is_dir {
                out.push((String::from(entry.name), entry.data.len()));
            }
        }
        out
    }

    fn spawn_from_initrd(
        &mut self,
        elf_name: &str,
        alias: Option<&str>,
        tier: TrustTier,
        quota_bytes: u64,
    ) -> Result<(String, CapId, u32), i64> {
        let elf_bytes = self.archive.find(elf_name).ok_or(errno::ERR_INVAL)?;
        let quota_slot = self.alloc_shell_quota_slot()?;

        let ud_qs = self.alloc_ud();
        let _ = self.submit(sqe_quota_split(
            CapId::SELF_QUOTA,
            quota_bytes,
            quota_slot,
            ud_qs,
        ))?;

        let cfg = SpawnConfig::standalone(quota_slot, tier);
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        let (cap_id, domain_id) = match spawn_res {
            Ok(v) => v,
            Err(e) => {
                let ud_rev = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(quota_slot, sqe_flags::FORCE_CASCADE, ud_rev));
                return Err(e);
            }
        };

        let assigned_alias = self.unique_alias(alias, elf_name, domain_id);
        self.tracked.push(TrackedDomain {
            alias: assigned_alias.clone(),
            cap_id,
            domain_id,
            trust_tier: tier,
            quota_cap: Some(quota_slot),
        });
        Ok((assigned_alias, cap_id, domain_id))
    }

    fn revoke_cap(&mut self, cap_id: CapId) -> Result<u64, i64> {
        if cap_id == CapId::SELF_DOMAIN {
            return Err(errno::ERR_PERM);
        }
        let ud = self.alloc_ud();
        let cqe = self.submit(sqe_cap_revoke(cap_id, sqe_flags::FORCE_CASCADE, ud))?;
        let mut total = cqe.result as u64;

        if let Some(pos) = self.tracked.iter().position(|d| d.cap_id == cap_id) {
            let removed = self.tracked.remove(pos);
            if let Some(qcap) = removed.quota_cap {
                let ud_q = self.alloc_ud();
                if let Ok(qcqe) = self.submit(sqe_cap_revoke(qcap, sqe_flags::FORCE_CASCADE, ud_q)) {
                    total = total.saturating_add(qcqe.result as u64);
                }
            }
        }
        Ok(total)
    }

    fn blk_info(&mut self) -> Result<(u64, u32, String), i64> {
        self.ensure_blk_mounted()?;
        let (drv, vol) = self.blk.as_ref().ok_or(errno::ERR_INVAL)?;
        let label = vol.label();
        let summary = if label.is_empty() {
            format!("{} (part LBA {})", fat_kind_name(vol.kind()), vol.partition_lba())
        } else {
            format!(
                "{} (part LBA {}, label \"{}\")",
                fat_kind_name(vol.kind()),
                vol.partition_lba(),
                label
            )
        };
        Ok((drv.capacity_sectors(), drv.iommu_kind(), summary))
    }

    fn blk_read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], i64> {
        self.ensure_blk_mounted()?;
        let (drv, _vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        let mut buf = [0u8; SECTOR_SIZE];
        drv.read_sector(lba, &mut buf)?;
        Ok(buf)
    }

    fn fs_ls(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64> {
        self.ensure_blk_mounted()?;
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        let mut entries = Vec::new();
        vol.list_dir(drv, path, |e| {
            entries.push(ShellFsEntry {
                name: String::from(e.name_str()),
                size: e.size,
                is_dir: e.is_dir,
            });
        })?;
        Ok(entries)
    }

    fn fs_cat(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
        self.ensure_blk_mounted()?;
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = vol.stat(drv, path)?;
        if meta.is_dir {
            return Err(errno::ERR_INVAL);
        }
        let read_len = (meta.size as usize).min(max_bytes);
        let mut buf = vec![0u8; read_len];
        let n = vol.read_file(drv, path, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn boot_tree_source(&mut self) -> Option<String> {
        let bytes = self.archive.find("boot.tree")?;
        core::str::from_utf8(bytes).ok().map(String::from)
    }

    fn run_self_tests(&mut self) -> (u32, u32, u32) {
        // Release our mounted virtio-blk driver so tests 9 & 11 own the device cleanly.
        self.shutdown_blk_if_mounted();

        let sys = self.sys.take().expect("SystemRing missing");
        let mut suite = TestSuite::with_next_ud(self.boot, sys, self.slab, self.next_ud);
        run_all_tests(&mut suite, self.archive);
        let (counts, sys, next_ud) = suite.finish_without_shutdown();
        self.sys = Some(sys);
        self.next_ud = next_ud;
        (counts.passed, counts.failed, counts.skipped)
    }

    fn shutdown(&mut self, exit_code: u32) -> ! {
        self.shutdown_blk_if_mounted();
        let ud = self.alloc_ud();
        let sqe = sqe_system_shutdown(exit_code, ud);
        let sys = self.sys_mut();
        let _ = sys.push_sqe(sqe);
        let _ = sys.submit();
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }
}

// ---------------------------------------------------------------------------
// Root Supervisor Entrypoint
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let slab = unsafe { boot.slab_view() };

    // Install 8 MiB demand-zero anonymous heap backed by M3 inline demand-zero faults.
    let _ = HEAP.init_via_system_ring(&mut sys, HEAP_BASE_VA, HEAP_SIZE_BYTES, 1);

    let mut next_ud = 0x1000u64;

    // Map initrd.tar read-only at INITRD_VA before choosing CI vs interactive shell mode.
    let initrd_slice: &'static [u8] = discover_and_map_initrd(&mut sys, &mut next_ud)
        .map(|(_, s)| s)
        .unwrap_or(&[]);
    let archive = TarArchive::new(initrd_slice);

    // Query boot_mode (0 = CI test suite, 1 = interactive shell via `module_cmdline: shell`).
    let boot_mode = match submit_checked(
        &mut sys,
        sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, bump_ud(&mut next_ud)),
    ) {
        Ok(cqe) => cqe.result,
        Err(_) => 0,
    };

    if boot_mode == 1 {
        let mut host = InitShellHost::new(boot, sys, slab, next_ud, archive);
        cairn_sh::run_shell(&mut host)
    } else {
        let mut suite = TestSuite::with_next_ud(boot, sys, slab, next_ud);
        run_all_tests(&mut suite, archive);
        suite.finish()
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
