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
//!   - `boot_mode == 0`: CI integration test suite (23 tests) followed by `OP_SYSTEM_SHUTDOWN`.
//!   - `boot_mode == 1`: Interactive fish-like `cairn-sh` capability shell.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::hint::{black_box, spin_loop};
use core::panic::PanicInfo;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU8, Ordering};

use cairn_abi::kmsg::{
    KernelLogPage, MAX_TELEMETRY_CPUS, SystemTelemetryPage, cpu_role, kmsg_level,
};
use cairn_ext4::{Ext4Stat, Ext4Volume};
use cairn_fs::fat::SECTOR_SIZE;
use cairn_fs::virtio::DMA_LEN;
use cairn_fs::{FatKind, FatVolume, VirtioBlkDriver, VirtioRngDriver};
use cairn_log::{RotatingLogger, RotationPolicy};
use cairn_net::{DMA_LEN as NET_DMA_LEN, Ipv4Addr, NetConfig, NetStack, VirtioNetDriver};
use cairn_posix::{
    CLOCK_MONOTONIC, Dirent, EACCES, EINVAL, ENOENT, ENOTEMPTY, O_CREAT, O_DIRECTORY, O_RDONLY,
    O_RDWR, O_TRUNC, POLLIN, PROT_READ, PROT_WRITE, PollFd, PosixClock, PosixEnv, PosixMount,
    PosixResult, SEEK_CUR, SEEK_SET, Stat, from_cairn_errno,
};
use cairn_rt::{InflightSlotSet, RingConsumer, RingProducer};
use cairn_sh::{
    ShellCapEntry, ShellCpuStat, ShellDomainEntry, ShellFsEntry, ShellHost, ShellKmsgEntry,
    ShellNetInfo, ShellPciDev, ShellStoreObj, ShellStoreSnap, ShellSysInfo, ShellSystemTelemetry,
    ShellTapSnapshot, domain_state_name, iommu_kind_name, parse_boot_tree, trust_tier_name,
};
use cairn_std::{
    DEFAULT_LOADER_SCRATCH_VA, DemandZeroHeap, SpawnConfig, TarArchive, spawn_elf_from_bytes,
};
use cairn_store::CairnStore;
use cairn_svc::{
    BlkServiceClient, BrokerClient, BrokerRecord, LAUNCH_FLAG_INTERACTIVE, LAUNCH_SLAB_SLOT_IDX,
    LaunchGrant, LaunchProp, LaunchPropValue, NetServiceClient, TtyServiceClient,
    encode_launch_block_with_props, proc_op,
};
use cairn_test::{
    CapId, Console, ConsumerControl, Cqe, DomainTelemetry, FLIGHT_RECORDER_SLOTS, FlightRecord,
    FlightRecorderPage, PAGE_SIZE, ProducerControl, SlabView, Sqe, SystemRing, TestCtx, TestSuite,
    TrustTier, UserBootstrap, boot_module_id, cairn_check, cairn_check_eq, cap_rights, cqe_flags,
    domain_state, enter_flags, errno, fault_reply, iommu_kind, opcode, pci_query, ring_enter,
    spawn_role, sqe_anon_range_add, sqe_boot_module_info, sqe_boot_module_map, sqe_cap_inspect,
    sqe_cap_revoke, sqe_console_read_inline, sqe_flight_recorder_map, sqe_flags,
    sqe_inspect_domain, sqe_pci_enum_info, sqe_quota_split, sqe_ring_tap_attach,
    sqe_ring_tap_detach, sqe_sys_info, sqe_system_shutdown, sqe_telemetry_map, sys_info_query,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

// Demand-zero heap & userspace VA map (all disjoint from kernel-placed rings/slab/stack).
const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 8 * 1024 * 1024;
const INITRD_VA: u64 = 0x0000_0000_4000_0000;

// Disjoint DMA buffer, BAR mapping, and non-identity IOVA windows for 3 concurrent
// VirtIO-PCI block devices (blk0 = ESP FAT, blk1 = RW ext4, blk2 = RW cairn-store).
const BLK0_DMA_VA: u64 = 0x0000_0000_0A00_0000;
const BLK0_BAR_VA: u64 = 0x0000_0000_0B00_0000;
const BLK0_IOVA: u64 = 0x0000_0000_2400_0000;

const BLK1_DMA_VA: u64 = 0x0000_0000_0A01_0000;
const BLK1_BAR_VA: u64 = 0x0000_0000_0B80_0000;
const BLK1_IOVA: u64 = 0x0000_0000_2500_0000;

const BLK2_DMA_VA: u64 = 0x0000_0000_0A02_0000;
const BLK2_BAR_VA: u64 = 0x0000_0000_0D00_0000;
const BLK2_IOVA: u64 = 0x0000_0000_2600_0000;

// Disjoint 16-page (64 KiB) DMA buffer, BAR window, and non-identity IOVA for VirtIO-PCI net.
const NET_DMA_VA: u64 = 0x0000_0000_0A10_0000;
const NET_BAR_VA: u64 = 0x0000_0000_0D80_0000;
const NET_IOVA: u64 = 0x0000_0000_2800_0000;

// Disjoint 2-page (8 KiB) DMA buffer, BAR window, and non-identity IOVA for VirtIO-PCI RNG.
const RNG_DMA_VA: u64 = 0x0000_0000_0A12_0000;
const RNG_BAR_VA: u64 = 0x0000_0000_0DE0_0000;
const RNG_IOVA: u64 = 0x0000_0000_2900_0000;

// Out-of-process `blk-svc` SPSC ring + 64 KiB shared BufferSlab (18 pages = 0x0E00_0000..0x0E01_2000).
const BLK_SVC_IPC_GROUP: u32 = 10;
const BLK_SVC_RING_VA: u64 = 0x0000_0000_0E00_0000;
const BLK_SVC_SLAB_SLOTS: u32 = 16;
const BLK_SVC_RING_LEN_BYTES: u64 = ((2 + BLK_SVC_SLAB_SLOTS as usize) * PAGE_SIZE) as u64;
const RING_CREATE_FLAG_RESET: u16 = 1;

// Out-of-process `tty-svc` SPSC ring + 64 KiB shared BufferSlab (18 pages = 0x0E10_0000..0x0E11_2000).
const TTY_SVC_IPC_GROUP: u32 = 11;
const TTY_SVC_RING_VA: u64 = 0x0000_0000_0E10_0000;

// Standalone BufferSlab mapping scratch VA for slab mapping selftest.
const TEST_SLAB_VA: u64 = 0x0000_0000_0E20_0000;

// Standalone program `cairn.proc.v1` SPSC ring + shared BufferSlab (18 pages = 0x0E30_0000..0x0E31_2000).
const EXEC_IPC_GROUP: u32 = 12;
const EXEC_RING_VA: u64 = 0x0000_0000_0E30_0000;

// Out-of-process `brokerd.elf` SPSC ring + shared BufferSlab (18 pages = 0x0E40_0000..0x0E41_2000).
const BROKER_IPC_GROUP: u32 = 13;
const BROKER_RING_VA: u64 = 0x0000_0000_0E40_0000;
const NET_SVC_IPC_GROUP: u32 = 14;
const NET_SVC_RING_VA: u64 = 0x0000_0000_0E50_0000;
const SH_IPC_GROUP: u32 = 15;
const SH_RING_VA: u64 = 0x0000_0000_0E60_0000;

// Kernel read-only log ring (`kmsg`) and `htop`-style system telemetry page VAs.
const KMSG_VA: u64 = 0x0000_0000_0420_0000;
const SYS_TELEM_VA: u64 = 0x0000_0000_0421_0000;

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
const CAP_BLK_SVC_QUOTA: CapId = CapId(54);
const CAP_SMP_PROBE_A_QUOTA: CapId = CapId(55);
const CAP_SMP_PROBE_B_QUOTA: CapId = CapId(56);
const CAP_QSBR_CHURN_QUOTA: CapId = CapId(57);
const CAP_TTY_SVC_QUOTA: CapId = CapId(58);
const CAP_RESTART_PROBE_QUOTA: CapId = CapId(59);
const CAP_ESCROW_RECV_SLOT: CapId = CapId(60);
const CAP_BROKER_QUOTA: CapId = CapId(61);
const CAP_EXEC_TEST_QUOTA: CapId = CapId(62);
const CAP_EXEC_ENDPOINT: CapId = CapId(63);

// Shell child quota slots (separate L2 range from test suite slots).
const SHELL_QUOTA_SLOT_START: u32 = 64;
const SHELL_QUOTA_SLOT_END: u32 = 120;
const CAP_NET_SVC_QUOTA: CapId = CapId(121);
const CAP_SH_TEST_QUOTA: CapId = CapId(122);
const CAP_SH_ENDPOINT: CapId = CapId(123);
const CAP_SHELL_BROKER_QUOTA: CapId = CapId(124);
const CAP_SHELL_TTY_QUOTA: CapId = CapId(125);
const CAP_SHELL_USER_QUOTA: CapId = CapId(126);

const MAX_BOOT_MODULES: u32 = 16;
const MAX_PCI_DEVICES: u32 = 32;
const CHILD_DOMAIN_QUOTA_BYTES: u64 = 16 * 1024 * 1024;

#[inline]
fn proportional_child_quota(total_frames: u64) -> u64 {
    let ram_bytes = total_frames.saturating_mul(PAGE_SIZE as u64);
    (ram_bytes / 16).clamp(16 * 1024 * 1024, 512 * 1024 * 1024)
}
const IPC_PAIR_GROUP: u32 = 1;

const PING_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0001;
const PONG_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0002;
const FAULT_PROBE_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0004;
const VIRTIO_BLK_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0005;
const SMP_PROBE_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0008;
const SUCCESS_MARKER_MASK: u64 = 0xFFFF_FFFF_0000_0000;
const SUCCESS_MARKER_PREFIX: u64 = 0xCAFE_BABE_0000_0000;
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

const INPUT_POLL_SLICE_NS: u64 = 35_000_000; // 35 ms sleep slice for low idle wakeups + snappy RX

static DMA_BUF_READY_MASK: AtomicU8 = AtomicU8::new(0);
static RO_PAGE_READY_MASK: AtomicU8 = AtomicU8::new(0);
const RO_PAGE_KMSG_BIT: u8 = 1 << 0;
const RO_PAGE_SYS_TELEM_BIT: u8 = 1 << 1;

fn ensure_kmsg_mapped(sys: &mut SystemRing, next_ud: &mut u64) -> Result<&'static KernelLogPage, i64> {
    if (RO_PAGE_READY_MASK.load(Ordering::Acquire) & RO_PAGE_KMSG_BIT) == 0 {
        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_KMSG_MAP,
                user_data: bump_ud(next_ud),
                args: [KMSG_VA, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        RO_PAGE_READY_MASK.fetch_or(RO_PAGE_KMSG_BIT, Ordering::Release);
    }
    Ok(unsafe { &*(KMSG_VA as *const KernelLogPage) })
}

fn ensure_sys_telemetry_mapped(
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<&'static SystemTelemetryPage, i64> {
    if (RO_PAGE_READY_MASK.load(Ordering::Acquire) & RO_PAGE_SYS_TELEM_BIT) == 0 {
        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_SYS_TELEMETRY_MAP,
                user_data: bump_ud(next_ud),
                args: [SYS_TELEM_VA, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        RO_PAGE_READY_MASK.fetch_or(RO_PAGE_SYS_TELEM_BIT, Ordering::Release);
    }
    Ok(unsafe { &*(SYS_TELEM_VA as *const SystemTelemetryPage) })
}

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

fn ensure_dma_buffer_at(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dma_va: u64,
) -> Result<(), i64> {
    let (bit, len): (u8, u64) = match dma_va {
        BLK0_DMA_VA => (1 << 0, DMA_LEN),
        BLK1_DMA_VA => (1 << 1, DMA_LEN),
        BLK2_DMA_VA => (1 << 2, DMA_LEN),
        NET_DMA_VA => (1 << 3, NET_DMA_LEN),
        RNG_DMA_VA => (1 << 4, 2 * (PAGE_SIZE as u64)),
        _ => return Err(errno::ERR_INVAL),
    };
    if (DMA_BUF_READY_MASK.load(Ordering::Acquire) & bit) != 0 {
        return Ok(());
    }
    let _ = submit_checked(
        sys,
        sqe_anon_range_add(CapId::SELF_DOMAIN, dma_va, len, bump_ud(next_ud)),
    )?;
    // Touch every 4 KiB page once so demand-zero backs them with physical frames before OP_IOMMU_MAP.
    let pages = (len as usize) / PAGE_SIZE;
    for p in 0..pages {
        unsafe {
            ptr::write_volatile((dma_va + (p * PAGE_SIZE) as u64) as *mut u64, 0);
        }
    }
    DMA_BUF_READY_MASK.fetch_or(bit, Ordering::Release);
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
// CI Integration Test Suite (23 Tests)
// ---------------------------------------------------------------------------

fn test_sys_info_and_boot_modules(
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
        "brokerd",
        "dmesg",
        "top",
        "lspci",
        "edit",
        "httpd",
        "sh",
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
    ensure_dma_buffer_at(sys, next_ud, BLK0_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK0 DMA buffer failed")?;

    let mut drv =
        VirtioBlkDriver::probe_and_init(sys, next_ud, BLK0_BAR_VA, BLK0_DMA_VA, BLK0_IOVA)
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

const EXT4_MOTD_BYTES: &[u8] = b"Hello from Cairn ext4 over hardware IOMMU!\n";

fn test_ext4_rw_interop_over_hardware_iommu(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, BLK1_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK1 DMA buffer failed")?;

    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 1, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA)
        .map_err(|_| "VirtioBlkDriver::probe_nth(blk1) failed")?;
    if drv.capacity_sectors() == 0
        || drv.iommu_kind() < iommu_kind::ARM_SMMUV3
        || drv.iommu_kind() > iommu_kind::RISCV_IOMMU
    {
        let _ = drv.shutdown_and_unmap(sys, next_ud);
        return Err("blk1 missing capacity or native hardware IOMMU");
    }

    let mut vol = Ext4Volume::format(drv, "cairn-ext4").map_err(|_| "Ext4Volume::format failed")?;

    // 10 KiB multi-block payload spanning 3 x 4 KiB blocks.
    let mut big_payload = Vec::with_capacity(10 * 1024);
    for i in 0..(10 * 1024usize) {
        big_payload.push(((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8);
    }

    let write_res: Result<(), &'static str> = (|| {
        vol.mkdir("/etc").map_err(|_| "ext4 mkdir(/etc) failed")?;
        vol.write_file("/etc/motd", EXT4_MOTD_BYTES)
            .map_err(|_| "ext4 write_file(/etc/motd) failed")?;
        vol.write_file("/etc/big.bin", &big_payload)
            .map_err(|_| "ext4 write_file(/etc/big.bin) failed")?;
        vol.symlink("/etc/motd", "/etc/motd.lnk")
            .map_err(|_| "ext4 symlink(/etc/motd.lnk) failed")?;

        let target = vol
            .readlink("/etc/motd.lnk")
            .map_err(|_| "ext4 readlink(/etc/motd.lnk) failed")?;
        cairn_check_eq!(target.as_str(), "/etc/motd", "ext4 symlink target mismatch");

        let entries = vol
            .list_dir("/etc")
            .map_err(|_| "ext4 list_dir(/etc) failed")?;
        cairn_check!(
            entries.iter().any(|e| e.name == "motd" && !e.is_dir),
            "/etc/motd missing from list_dir"
        );
        cairn_check!(
            entries.iter().any(|e| e.name == "big.bin" && !e.is_dir),
            "/etc/big.bin missing from list_dir"
        );
        cairn_check!(
            entries.iter().any(|e| e.name == "motd.lnk" && e.is_symlink),
            "/etc/motd.lnk missing from list_dir"
        );
        Ok(())
    })();

    let drv = vol.into_inner();
    if let Err(e) = write_res {
        let _ = drv.shutdown_and_unmap(sys, next_ud);
        return Err(e);
    }

    // Remount fresh from raw VirtIO block device to verify full on-disk persistence.
    let mut vol = Ext4Volume::mount(drv).map_err(|_| "Ext4Volume::mount (remount) failed")?;
    let verify_res: Result<(), &'static str> = (|| {
        cairn_check_eq!(vol.label(), "cairn-ext4", "ext4 volume label mismatch");

        let motd = vol
            .read_file("/etc/motd")
            .map_err(|_| "ext4 read_file(/etc/motd) after remount failed")?;
        cairn_check_eq!(
            motd.as_slice(),
            EXT4_MOTD_BYTES,
            "ext4 /etc/motd mismatch after remount"
        );

        let via_lnk = vol
            .read_file("/etc/motd.lnk")
            .map_err(|_| "ext4 read_file(/etc/motd.lnk) after remount failed")?;
        cairn_check_eq!(
            via_lnk.as_slice(),
            EXT4_MOTD_BYTES,
            "ext4 symlink follow read mismatch after remount"
        );

        let big_read = vol
            .read_file("/etc/big.bin")
            .map_err(|_| "ext4 read_file(/etc/big.bin) after remount failed")?;
        cairn_check_eq!(
            big_read.len(),
            big_payload.len(),
            "ext4 /etc/big.bin length mismatch after remount"
        );
        cairn_check!(
            big_read == big_payload,
            "ext4 /etc/big.bin byte-for-byte mismatch after remount"
        );
        Ok(())
    })();

    let shutdown_res = vol.into_inner().shutdown_and_unmap(sys, next_ud);
    verify_res?;
    shutdown_res.map_err(|_| "blk1 shutdown_and_unmap failed")?;
    Ok(())
}

fn test_cairn_store_cow_tags_and_snapshots(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, BLK2_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK2 DMA buffer failed")?;

    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 2, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA)
        .map_err(|_| "VirtioBlkDriver::probe_nth(blk2) failed")?;
    if drv.capacity_sectors() == 0
        || drv.iommu_kind() < iommu_kind::ARM_SMMUV3
        || drv.iommu_kind() > iommu_kind::RISCV_IOMMU
    {
        let _ = drv.shutdown_and_unmap(sys, next_ud);
        return Err("blk2 missing capacity or native hardware IOMMU");
    }

    let mut store = CairnStore::format(drv).map_err(|_| "CairnStore::format failed")?;

    let phase1: Result<(), &'static str> = (|| {
        let httpd_id = store
            .put_named(
                "httpd.conf",
                &[("tag", "config"), ("app", "httpd"), ("created_at", "100")],
                b"port = 8080\n",
            )
            .map_err(|_| "store.put_named(httpd.conf) failed")?;

        let secret_id = store
            .put_named("secret.key", &[("tag", "secret")], b"sealed-key")
            .map_err(|_| "store.put_named(secret.key) failed")?;
        store
            .seal(secret_id)
            .map_err(|_| "store.seal(secret.key) failed")?;

        cairn_check_eq!(
            store.write_all(secret_id, b"tampered"),
            Err(errno::ERR_PERM),
            "write_all on sealed object must fail with ERR_PERM"
        );
        cairn_check_eq!(
            store.delete(secret_id),
            Err(errno::ERR_PERM),
            "delete on sealed object must fail with ERR_PERM"
        );

        let hits = store.query(&[("tag", "config"), ("app", "httpd")]);
        cairn_check_eq!(hits.len(), 1, "expected exactly 1 tag query match");
        cairn_check_eq!(hits[0].id, httpd_id, "tag query returned wrong ObjId");
        cairn_check_eq!(hits[0].name(), Some("httpd.conf"), "tag query name mismatch");

        store
            .snapshot("v1")
            .map_err(|_| "store.snapshot(v1) failed")?;

        store
            .update(httpd_id, |b| {
                b.extend_from_slice(b"workers = 4\n");
                Ok(())
            })
            .map_err(|_| "store.update(httpd.conf) failed")?;

        let updated = store
            .read_all(httpd_id)
            .map_err(|_| "store.read_all after update failed")?;
        cairn_check_eq!(
            updated.as_slice(),
            b"port = 8080\nworkers = 4\n",
            "updated httpd.conf content mismatch"
        );

        let aborted = store.update(httpd_id, |b| {
            b.extend_from_slice(b"corrupt = true\n");
            Err(errno::ERR_INVAL)
        });
        cairn_check_eq!(
            aborted,
            Err(errno::ERR_INVAL),
            "aborted transactional update must propagate error"
        );
        let untouched = store
            .read_all(httpd_id)
            .map_err(|_| "store.read_all after aborted update failed")?;
        cairn_check_eq!(
            untouched.as_slice(),
            b"port = 8080\nworkers = 4\n",
            "aborted update mutated persisted object"
        );

        store
            .rollback("v1")
            .map_err(|_| "store.rollback(v1) failed")?;
        let reverted = store
            .read_all(httpd_id)
            .map_err(|_| "store.read_all after rollback failed")?;
        cairn_check_eq!(
            reverted.as_slice(),
            b"port = 8080\n",
            "rollback did not revert httpd.conf to v1"
        );
        Ok(())
    })();

    let drv = store.into_inner();
    if let Err(e) = phase1 {
        let _ = drv.shutdown_and_unmap(sys, next_ud);
        return Err(e);
    }

    // Remount fresh from raw VirtIO disk and verify CRC32C reads, seal, and snapshot persistence.
    let mut store = CairnStore::mount(drv).map_err(|_| "CairnStore::mount (remount) failed")?;
    let phase2: Result<(), &'static str> = (|| {
        let httpd = store
            .find_by_name("httpd.conf")
            .ok_or("httpd.conf missing after remount")?
            .id;
        let data = store
            .read_all(httpd)
            .map_err(|_| "CRC32C read_all(httpd.conf) after remount failed")?;
        cairn_check_eq!(
            data.as_slice(),
            b"port = 8080\n",
            "httpd.conf content mismatch after remount"
        );

        let secret = store
            .find_by_name("secret.key")
            .ok_or("secret.key missing after remount")?;
        cairn_check!(secret.sealed, "secret.key seal did not persist after remount");
        let secret_id = secret.id;
        cairn_check_eq!(
            store.delete(secret_id),
            Err(errno::ERR_PERM),
            "sealed secret.key deletable after remount"
        );

        let snaps = store.list_snapshots();
        cairn_check!(
            snaps.iter().any(|s| s.name == "v1"),
            "snapshot v1 did not persist after remount"
        );
        Ok(())
    })();

    let shutdown_res = store.into_inner().shutdown_and_unmap(sys, next_ud);
    phase2?;
    shutdown_res.map_err(|_| "blk2 shutdown_and_unmap failed")?;
    Ok(())
}

struct Ext4PosixMount<'a>(&'a mut Ext4Volume<VirtioBlkDriver>);

#[inline]
fn ext4_stat_to_posix(st: Ext4Stat) -> Stat {
    Stat {
        st_ino: st.ino as u64,
        st_mode: st.mode as u32,
        st_nlink: st.links as u32,
        st_size: st.size,
    }
}

#[inline]
fn map_ext4_path_err(e: i64) -> i32 {
    match e {
        errno::ERR_INVAL => ENOENT,
        errno::ERR_BUSY => ENOTEMPTY,
        other => from_cairn_errno(other),
    }
}

impl PosixMount for Ext4PosixMount<'_> {
    fn stat(&mut self, path: &str) -> PosixResult<Stat> {
        self.0
            .stat(path)
            .map(ext4_stat_to_posix)
            .map_err(map_ext4_path_err)
    }

    fn list_dir(&mut self, path: &str) -> PosixResult<Vec<Dirent>> {
        let entries = self.0.list_dir(path).map_err(map_ext4_path_err)?;
        Ok(entries
            .into_iter()
            .map(|e| Dirent {
                d_ino: e.ino as u64,
                d_name: e.name,
                is_dir: e.is_dir,
            })
            .collect())
    }

    fn create_file(&mut self, path: &str) -> PosixResult<u64> {
        self.0
            .create_file(path)
            .map(|ino| ino as u64)
            .map_err(map_ext4_path_err)
    }

    fn read_at(&mut self, ino: u64, offset: u64, dst: &mut [u8]) -> PosixResult<usize> {
        let ino32 = u32::try_from(ino).map_err(|_| EINVAL)?;
        self.0.read_at(ino32, offset, dst).map_err(from_cairn_errno)
    }

    fn write_at(&mut self, ino: u64, offset: u64, src: &[u8]) -> PosixResult<usize> {
        let ino32 = u32::try_from(ino).map_err(|_| EINVAL)?;
        self.0
            .write_at(ino32, offset, src)
            .map_err(from_cairn_errno)
    }

    fn truncate(&mut self, ino: u64, new_size: u64) -> PosixResult<()> {
        let ino32 = u32::try_from(ino).map_err(|_| EINVAL)?;
        self.0.truncate(ino32, new_size).map_err(from_cairn_errno)
    }

    fn stat_ino(&mut self, ino: u64) -> PosixResult<Stat> {
        let ino32 = u32::try_from(ino).map_err(|_| EINVAL)?;
        self.0
            .stat_ino(ino32)
            .map(ext4_stat_to_posix)
            .map_err(map_ext4_path_err)
    }

    fn mkdir(&mut self, path: &str) -> PosixResult<()> {
        self.0
            .mkdir(path)
            .map(|_| ())
            .map_err(map_ext4_path_err)
    }

    fn unlink(&mut self, path: &str) -> PosixResult<()> {
        self.0.unlink(path).map_err(map_ext4_path_err)
    }
}

struct SystemClock<'a> {
    sys: &'a mut SystemRing,
    next_ud: &'a mut u64,
}

impl PosixClock for SystemClock<'_> {
    fn monotonic_ns(&mut self) -> u64 {
        let sqe = sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, bump_ud(self.next_ud));
        match submit_checked(self.sys, sqe) {
            Ok(cqe) => cqe.aux64,
            Err(_) => 0,
        }
    }
}

fn test_posix_level1_shim_on_ext4_and_pipes(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, BLK1_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK1 DMA buffer failed")?;

    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 1, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA)
        .map_err(|_| "VirtioBlkDriver::probe_nth(blk1) failed")?;
    let mut vol = Ext4Volume::mount(drv).map_err(|_| "Ext4Volume::mount(blk1) failed")?;

    let posix_res: Result<(), &'static str> = {
        let mut posix = PosixEnv::new(
            Ext4PosixMount(&mut vol),
            SystemClock { sys, next_ud },
        );

        (|| {
            // 1. Read /etc/motd created in Test 12 through POSIX open + read.
            let motd_fd = posix
                .open("/etc/motd", O_RDONLY, 0)
                .map_err(|_| "posix open(/etc/motd) failed")?;
            let mut motd_buf = [0u8; 64];
            let n = posix
                .read(motd_fd, &mut motd_buf)
                .map_err(|_| "posix read(/etc/motd) failed")?;
            cairn_check_eq!(
                &motd_buf[..n],
                EXT4_MOTD_BYTES,
                "posix /etc/motd read content mismatch"
            );
            posix
                .close(motd_fd)
                .map_err(|_| "posix close(/etc/motd) failed")?;

            // 2. Strict capability confinement rejects escaping mount root with EACCES.
            cairn_check_eq!(
                posix.open("/etc/../../secret", O_RDONLY, 0),
                Err(EACCES),
                "capability confinement must reject /etc/../../secret with EACCES"
            );

            // 3. Full POSIX RW file + dir lifecycle on live ext4 over hardware IOMMU.
            posix
                .mkdir("/posix", 0o755)
                .map_err(|_| "posix mkdir(/posix) failed")?;
            let fd = posix
                .open("/posix/hello.txt", O_RDWR | O_CREAT | O_TRUNC, 0o644)
                .map_err(|_| "posix open(/posix/hello.txt, O_CREAT) failed")?;
            let payload = b"posix-on-ext4";
            let nw = posix
                .write(fd, payload)
                .map_err(|_| "posix write(/posix/hello.txt) failed")?;
            cairn_check_eq!(nw, payload.len(), "posix write short count");

            let off = posix
                .lseek(fd, 0, SEEK_SET)
                .map_err(|_| "posix lseek(0, SEEK_SET) failed")?;
            cairn_check_eq!(off, 0, "posix lseek(0) mismatch");

            let mut rbuf = [0u8; 32];
            let nr = posix
                .read(fd, &mut rbuf)
                .map_err(|_| "posix read(/posix/hello.txt) failed")?;
            cairn_check_eq!(&rbuf[..nr], payload, "posix read mismatch");

            let mut pbuf = [0u8; 7];
            let np = posix
                .pread(fd, &mut pbuf, 6)
                .map_err(|_| "posix pread failed")?;
            cairn_check_eq!(&pbuf[..np], b"on-ext4", "posix pread content mismatch");
            cairn_check_eq!(
                posix.lseek(fd, 0, SEEK_CUR),
                Ok(payload.len() as u64),
                "posix pread altered file cursor"
            );

            let st = posix.fstat(fd).map_err(|_| "posix fstat failed")?;
            cairn_check!(st.is_file(), "posix fstat expected regular file");
            cairn_check_eq!(st.st_size, payload.len() as u64, "posix fstat size mismatch");
            posix.close(fd).map_err(|_| "posix close(fd) failed")?;

            let dirfd = posix
                .open("/posix", O_RDONLY | O_DIRECTORY, 0)
                .map_err(|_| "posix open(/posix, O_DIRECTORY) failed")?;
            let entries = posix
                .readdir(dirfd)
                .map_err(|_| "posix readdir(/posix) failed")?;
            cairn_check!(
                entries.iter().any(|e| e.d_name == "hello.txt" && !e.is_dir),
                "posix readdir missing hello.txt"
            );
            posix
                .close(dirfd)
                .map_err(|_| "posix close(dirfd) failed")?;

            posix
                .unlink("/posix/hello.txt")
                .map_err(|_| "posix unlink(/posix/hello.txt) failed")?;
            cairn_check_eq!(
                posix.stat("/posix/hello.txt"),
                Err(ENOENT),
                "unlinked file still present"
            );
            posix
                .unlink("/posix")
                .map_err(|_| "posix unlink(/posix) failed")?;

            // 4. Userspace pipe + poll + mmap_anon + clock_gettime(CLOCK_MONOTONIC).
            let (rfd, wfd) = posix.pipe().map_err(|_| "posix pipe() failed")?;
            let pw = posix
                .write(wfd, b"ring-pipe")
                .map_err(|_| "posix pipe write failed")?;
            cairn_check_eq!(pw, 9, "posix pipe write count mismatch");

            let mut pfds = [PollFd {
                fd: rfd,
                events: POLLIN,
                revents: 0,
            }];
            let ready = posix
                .poll(&mut pfds, 0)
                .map_err(|_| "posix poll(POLLIN) failed")?;
            cairn_check_eq!(ready, 1, "posix poll expected 1 ready fd");
            cairn_check!(
                (pfds[0].revents & POLLIN) != 0,
                "posix poll missing POLLIN revent"
            );

            let mut pipe_out = [0u8; 16];
            let pr = posix
                .read(rfd, &mut pipe_out)
                .map_err(|_| "posix pipe read failed")?;
            cairn_check_eq!(&pipe_out[..pr], b"ring-pipe", "posix pipe read mismatch");
            posix.close(rfd).map_err(|_| "posix close(rfd) failed")?;
            posix.close(wfd).map_err(|_| "posix close(wfd) failed")?;

            let map_id = posix
                .mmap_anon(4096, PROT_READ | PROT_WRITE)
                .map_err(|_| "posix mmap_anon failed")?;
            posix
                .mmap_slice_mut(map_id)
                .map_err(|_| "posix mmap_slice_mut failed")?[..4]
                .copy_from_slice(b"M5OK");
            let mapped = posix
                .mmap_slice(map_id)
                .map_err(|_| "posix mmap_slice failed")?;
            cairn_check_eq!(&mapped[..4], b"M5OK", "posix mmap readback mismatch");
            posix.munmap(map_id).map_err(|_| "posix munmap failed")?;

            let ts = posix
                .clock_gettime(CLOCK_MONOTONIC)
                .map_err(|_| "posix clock_gettime(CLOCK_MONOTONIC) failed")?;
            cairn_check!(
                ts.tv_sec >= 0 && ts.tv_nsec >= 0 && ts.tv_nsec < 1_000_000_000,
                "invalid CLOCK_MONOTONIC timespec"
            );
            cairn_check!(
                ts.tv_sec > 0 || ts.tv_nsec > 0,
                "expected non-zero CLOCK_MONOTONIC uptime"
            );
            Ok(())
        })()
    };

    let shutdown_res = vol.into_inner().shutdown_and_unmap(sys, next_ud);
    posix_res?;
    shutdown_res.map_err(|_| "blk1 shutdown_and_unmap failed")?;
    Ok(())
}

fn attach_producer_ring(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    ipc_group: u32,
    base_va: u64,
) -> Result<(RingProducer, SlabView, CapId), i64> {
    let ring_cqe = submit_checked(
        sys,
        Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: RING_CREATE_FLAG_RESET,
            cap_or_grant: ipc_group,
            user_data: bump_ud(next_ud),
            args: [base_va, 1, 0, 0],
            ..Sqe::default()
        },
    )?;

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        return Err(errno::ERR_INVAL);
    }

    let prod = unsafe {
        RingProducer::new(
            NonNull::new_unchecked(base_va as *mut ProducerControl),
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((base_va + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (base_va + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            BLK_SVC_SLAB_SLOTS,
        )
    };
    Ok((prod, slab, db_cap))
}

fn attach_consumer_ring(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    ipc_group: u32,
    base_va: u64,
    ep_slot: CapId,
) -> Result<(RingConsumer, SlabView, CapId), i64> {
    let ring_cqe = submit_checked(
        sys,
        Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: RING_CREATE_FLAG_RESET,
            cap_or_grant: ipc_group,
            user_data: bump_ud(next_ud),
            args: [base_va, 0, ep_slot.raw() as u64, 0],
            ..Sqe::default()
        },
    )?;

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        return Err(errno::ERR_INVAL);
    }

    let cons = unsafe {
        RingConsumer::new(
            NonNull::new_unchecked(base_va as *mut ProducerControl),
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((base_va + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (base_va + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            BLK_SVC_SLAB_SLOTS,
        )
    };
    Ok((cons, slab, db_cap))
}

fn unmap_peer_ring(sys: &mut SystemRing, next_ud: &mut u64, base_va: u64) {
    let _ = sys.submit_sync(cairn_std::elf::sqe_mem_unmap(
        CapId::SELF_DOMAIN,
        base_va,
        BLK_SVC_RING_LEN_BYTES,
        bump_ud(next_ud),
    ));
}

fn unmap_blk_svc_ring(sys: &mut SystemRing, next_ud: &mut u64) {
    unmap_peer_ring(sys, next_ud, BLK_SVC_RING_VA);
}

#[derive(Clone, Copy)]
struct EscrowGrantReq {
    tag: u32,
    src_cap: CapId,
    rights: u32,
    seq_token: u64,
}

#[derive(Clone, Copy, Debug)]
struct ProcRunResult {
    exit_code: i64,
    faulted: bool,
    timed_out: bool,
    used_proc_ipc: bool,
    domain_id: u32,
}

trait ProcIo {
    fn write_stdout(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bytes: &[u8],
    ) -> Result<usize, i64>;
    fn read_stdin(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        out: &mut [u8],
    ) -> Result<usize, i64>;
    fn store_get(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<Vec<u8>, i64>;
    fn store_put(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64>;
    fn fs_read(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, i64>;
    fn fs_write(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64>;

    fn list_domains(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Result<Vec<cairn_svc::proc::ProcDomainRecord>, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn revoke_domain(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _cap_id: CapId,
    ) -> Result<u64, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_dns_resolve(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _hostname: &str,
    ) -> Result<[u8; 4], i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_connect(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _ip: [u8; 4],
        _port: u16,
    ) -> Result<u32, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_listen(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _port: u16,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_accept(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _port: u16,
        _max_polls: u32,
    ) -> Result<(u32, [u8; 4], u16), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_send(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _conn_id: u32,
        _data: &[u8],
    ) -> Result<usize, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_recv(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _conn_id: u32,
        _out: &mut [u8],
    ) -> Result<usize, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_close(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _conn_id: u32,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_udp_send(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _dst_ip: [u8; 4],
        _dst_port: u16,
        _src_port: u16,
        _data: &[u8],
    ) -> Result<usize, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_udp_recv(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _local_port: u16,
        _out: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), i64> {
        Err(errno::ERR_NOSYS)
    }
}

struct CaptureProcIo<'a> {
    capture_stdout: Option<&'a mut Vec<u8>>,
    console_slab: SlabView,
    store: Option<&'a mut CairnStore<VirtioBlkDriver>>,
    ext4: Option<&'a mut Ext4Volume<VirtioBlkDriver>>,
    fat: Option<&'a mut (VirtioBlkDriver, FatVolume)>,
}

impl ProcIo for CaptureProcIo<'_> {
    fn write_stdout(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bytes: &[u8],
    ) -> Result<usize, i64> {
        if let Some(buf) = self.capture_stdout.as_mut() {
            buf.extend_from_slice(bytes);
            return Ok(bytes.len());
        }
        if let Ok(s) = core::str::from_utf8(bytes) {
            let mut console = Console::new(sys, self.console_slab, next_ud);
            let _ = console.write_str(s);
            console.flush();
        }
        Ok(bytes.len())
    }

    fn read_stdin(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _out: &mut [u8],
    ) -> Result<usize, i64> {
        Ok(0)
    }

    fn store_get(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        name: &str,
    ) -> Result<Vec<u8>, i64> {
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = store.find_by_name(name).ok_or(errno::ERR_INVAL)?;
        let id = meta.id;
        store.read_all(id)
    }

    fn store_put(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.put_named(name, &[], data).map(|_| ())
    }

    fn fs_read(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        path: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let mut data = ext4.read_file(sub)?;
            if data.len() > max_len {
                data.truncate(max_len);
            }
            return Ok(data);
        }
        let (drv, vol) = self.fat.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = vol.stat(drv, path)?;
        if meta.is_dir {
            return Err(errno::ERR_INVAL);
        }
        let read_len = (meta.size as usize).min(max_len);
        let mut buf = vec![0u8; read_len];
        let n = vol.read_file(drv, path, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn fs_write(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.write_file(sub, data)
    }
}

fn push_proc_cqe(peer: &mut RingConsumer, sys: &mut SystemRing, cqe: Cqe) {
    while peer.push_cqe(cqe).is_err() {
        peer.flush_cq();
        let _ = sys.yield_now();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_proc_program<IO: ProcIo>(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    elf_bytes: &[u8],
    args: &[&str],
    escrow_reqs: &[EscrowGrantReq],
    quota_cap: CapId,
    tier: TrustTier,
    interactive: bool,
    io: &mut IO,
) -> Result<ProcRunResult, i64> {
    run_proc_program_with_props(
        sys,
        next_ud,
        elf_bytes,
        args,
        &[],
        escrow_reqs,
        quota_cap,
        tier,
        interactive,
        io,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_proc_program_with_props<IO: ProcIo>(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    elf_bytes: &[u8],
    args: &[&str],
    props: &[LaunchProp<'_>],
    escrow_reqs: &[EscrowGrantReq],
    quota_cap: CapId,
    tier: TrustTier,
    interactive: bool,
    io: &mut IO,
) -> Result<ProcRunResult, i64> {
    let (mut peer_cons, mut slab, db_cap) = attach_consumer_ring(
        sys,
        next_ud,
        EXEC_IPC_GROUP,
        EXEC_RING_VA,
        CAP_EXEC_ENDPOINT,
    )?;

    let cleanup_ring_and_ep =
        |sys: &mut SystemRing, next_ud: &mut u64, db_cap: CapId, grants: &[LaunchGrant]| {
            for g in grants {
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_CANCEL_GRANT,
                    cap_or_grant: g.grant_id,
                    user_data: bump_ud(next_ud),
                    ..Sqe::default()
                });
            }
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: CAP_EXEC_ENDPOINT.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            });
            let _ = sys.submit_sync(sqe_cap_revoke(
                db_cap,
                sqe_flags::FORCE_CASCADE,
                bump_ud(next_ud),
            ));
            unmap_peer_ring(sys, next_ud, EXEC_RING_VA);
        };

    // Pre-stage any capability escrow grants on CAP_EXEC_ENDPOINT before starting the child.
    let mut staged_grants: Vec<LaunchGrant> = Vec::with_capacity(escrow_reqs.len());
    for req in escrow_reqs {
        match submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_SEND,
                cap_or_grant: CAP_EXEC_ENDPOINT.raw(),
                user_data: bump_ud(next_ud),
                args: [req.src_cap.raw() as u64, req.rights as u64, req.seq_token, 0],
                ..Sqe::default()
            },
        ) {
            Ok(cqe) => staged_grants.push(LaunchGrant {
                tag: req.tag,
                grant_id: cqe.result as u32,
                seq_token: req.seq_token,
            }),
            Err(e) => {
                cleanup_ring_and_ep(sys, next_ud, db_cap, &staged_grants);
                return Err(e);
            }
        }
    }

    // Encode LaunchBlock (args, flags, grants) into shared BufferSlab slot 15.
    let launch_flags = if interactive {
        LAUNCH_FLAG_INTERACTIVE
    } else {
        0
    };
    let encode_res = match slab.slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, slab.slot_size()) {
        Some(dst) => encode_launch_block_with_props(dst, launch_flags, args, &staged_grants, props),
        None => Err(errno::ERR_INVAL),
    };
    if let Err(e) = encode_res {
        cleanup_ring_and_ep(sys, next_ud, db_cap, &staged_grants);
        return Err(e);
    }

    // Split dedicated child quota and spawn the child as IPC_PRODUCER on EXEC_IPC_GROUP.
    if let Err(e) = submit_checked(
        sys,
        sqe_quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            quota_cap,
            bump_ud(next_ud),
        ),
    ) {
        cleanup_ring_and_ep(sys, next_ud, db_cap, &staged_grants);
        return Err(e);
    }

    let cfg = SpawnConfig {
        quota_cap,
        trust_tier: tier,
        ipc_group: EXEC_IPC_GROUP,
        role: spawn_role::IPC_PRODUCER,
        loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
    };
    let (dom_cap, dom_id) = match spawn_elf_from_bytes(sys, elf_bytes, cfg, next_ud) {
        Ok(v) => v,
        Err(e) => {
            let _ = sys.submit_sync(sqe_cap_revoke(
                quota_cap,
                sqe_flags::FORCE_CASCADE,
                bump_ud(next_ud),
            ));
            cleanup_ring_and_ep(sys, next_ud, db_cap, &staged_grants);
            return Err(e);
        }
    };

    let mut inflight = InflightSlotSet::new();
    let mut exit_code: i64 = 0;
    let mut faulted = false;
    let mut timed_out = false;
    let mut used_proc_ipc = false;
    let mut idle_iters: usize = 0;
    let expected_slab_slot = slab.slab_slot();
    let expected_slab_gen = slab.slab_gen();

    let mut drain_peer_sq = |peer_cons: &mut RingConsumer,
                             slab: &mut SlabView,
                             sys: &mut SystemRing,
                             next_ud: &mut u64,
                             io: &mut IO,
                             exit_code: &mut i64,
                             used_proc_ipc: &mut bool|
     -> (bool, bool) {
        peer_cons.clear_notify_on_empty();
        let mut handled = false;
        let mut exited = false;

        while let Some(sqe) = peer_cons.pop_sqe() {
            handled = true;
            *used_proc_ipc = true;
            let reply = match sqe.opcode {
                proc_op::WRITE_STDOUT => {
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::slab(
                            sqe.user_data,
                            errno::ERR_INVAL,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::slab(
                            sqe.user_data,
                            errno::ERR_DUP_SLOT,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else {
                        let res = if sqe.len == 0 {
                            0
                        } else {
                            match slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                                Some(src) => match io.write_stdout(sys, next_ud, src) {
                                    Ok(n) => n as i64,
                                    Err(e) => e,
                                },
                                None => errno::ERR_INVAL,
                            }
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    }
                }

                proc_op::READ_STDIN => {
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::slab(
                            sqe.user_data,
                            errno::ERR_INVAL,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::slab(
                            sqe.user_data,
                            errno::ERR_DUP_SLOT,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else {
                        let res = if !interactive || sqe.len == 0 {
                            0
                        } else {
                            match slab.slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                                Some(dst) => match io.read_stdin(sys, next_ud, dst) {
                                    Ok(n) => n as i64,
                                    Err(e) => e,
                                },
                                None => errno::ERR_INVAL,
                            }
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    }
                }

                proc_op::STORE_GET | proc_op::FS_READ => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = sqe.args[1] as u32;
                    let byte_offset = sqe.args[2] as usize;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || sqe.len == 0
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                        || slab.validate_range(dst_slot, 0, dst_max).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else if dst_slot != sqe.slot_idx && !inflight.acquire(dst_slot) {
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let key_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .map(String::from);
                        let cqe = match key_opt {
                            Some(key) => {
                                let read_res = if sqe.opcode == proc_op::STORE_GET {
                                    io.store_get(sys, next_ud, &key)
                                } else {
                                    let need = byte_offset.saturating_add(dst_max as usize);
                                    io.fs_read(sys, next_ud, &key, need)
                                };
                                match read_res {
                                    Ok(data) => {
                                        let slice = if byte_offset >= data.len() {
                                            &[][..]
                                        } else {
                                            &data[byte_offset..]
                                        };
                                        let copy_len = slice.len().min(dst_max as usize);
                                        let ok = if copy_len == 0 {
                                            true
                                        } else {
                                            slab.write_from(dst_slot, 0, &slice[..copy_len])
                                        };
                                        if ok {
                                            Cqe::slab(
                                                sqe.user_data,
                                                copy_len as i64,
                                                0,
                                                sqe.slab_slot,
                                                sqe.slab_gen,
                                                dst_slot,
                                                0,
                                            )
                                        } else {
                                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                        }
                                    }
                                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        if dst_slot != sqe.slot_idx {
                            let _ = inflight.release(dst_slot);
                        }
                        let _ = inflight.release(sqe.slot_idx);
                        cqe
                    }
                }

                proc_op::STORE_PUT | proc_op::FS_WRITE => {
                    let src_slot = sqe.args[0] as u32;
                    let payload_len = sqe.args[1] as u32;
                    let append = (sqe.args[2] & 1) != 0;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || sqe.len == 0
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                        || slab.validate_range(src_slot, 0, payload_len).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else if src_slot != sqe.slot_idx && !inflight.acquire(src_slot) {
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let key_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .map(String::from);
                        let payload_opt = if payload_len == 0 {
                            Some(Vec::new())
                        } else {
                            slab.slot_slice(src_slot, 0, payload_len).map(<[u8]>::to_vec)
                        };
                        let res = match (key_opt, payload_opt) {
                            (Some(key), Some(payload)) => {
                                let write_res = if sqe.opcode == proc_op::STORE_PUT {
                                    if append {
                                        let mut cur = io
                                            .store_get(sys, next_ud, &key)
                                            .unwrap_or_default();
                                        cur.extend_from_slice(&payload);
                                        io.store_put(sys, next_ud, &key, &cur)
                                    } else {
                                        io.store_put(sys, next_ud, &key, &payload)
                                    }
                                } else if append {
                                    let mut cur = io
                                        .fs_read(sys, next_ud, &key, 4 * 1024 * 1024)
                                        .unwrap_or_default();
                                    cur.extend_from_slice(&payload);
                                    io.fs_write(sys, next_ud, &key, &cur)
                                } else {
                                    io.fs_write(sys, next_ud, &key, &payload)
                                };
                                match write_res {
                                    Ok(()) => errno::OK,
                                    Err(e) => e,
                                }
                            }
                            _ => errno::ERR_INVAL,
                        };
                        if src_slot != sqe.slot_idx {
                            let _ = inflight.release(src_slot);
                        }
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                }

                proc_op::LIST_DOMAINS => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(dst_slot) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let reply = match io.list_domains(sys, next_ud) {
                            Ok(records) => {
                                let max_recs = dst_max / cairn_svc::proc::ProcDomainRecord::SIZE;
                                let count = records.len().min(max_recs);
                                let mut raw = [0u8; cairn_svc::proc::ProcDomainRecord::SIZE];
                                let mut ok = true;
                                for (i, rec) in records.iter().take(count).enumerate() {
                                    rec.write_bytes(&mut raw);
                                    let off = (i * cairn_svc::proc::ProcDomainRecord::SIZE) as u32;
                                    if !slab.write_from(dst_slot, off, &raw) {
                                        ok = false;
                                        break;
                                    }
                                }
                                if ok {
                                    let bytes = count * cairn_svc::proc::ProcDomainRecord::SIZE;
                                    Cqe::slab(
                                        sqe.user_data,
                                        bytes as i64,
                                        0,
                                        expected_slab_slot,
                                        expected_slab_gen,
                                        dst_slot,
                                        0,
                                    )
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        };
                        let _ = inflight.release(dst_slot);
                        reply
                    }
                }

                proc_op::REVOKE_DOMAIN => {
                    let target_cap = CapId(sqe.args[0] as u32);
                    match io.revoke_domain(sys, next_ud, target_cap) {
                        Ok(count) => Cqe::simple(sqe.user_data, count as i64, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                proc_op::NET_DNS_RESOLVE => {
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || sqe.len == 0
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let host_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .map(String::from);
                        let reply = match host_opt {
                            Some(hostname) => match io.net_dns_resolve(sys, next_ud, &hostname) {
                                Ok(ip) => Cqe {
                                    user_data: sqe.user_data,
                                    result: errno::OK,
                                    flags: 0,
                                    aux32: u32::from_be_bytes(ip),
                                    aux64: 0,
                                },
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::NET_TCP_CONNECT => {
                    let ip = (sqe.args[0] as u32).to_be_bytes();
                    let port = sqe.args[1] as u16;
                    match io.net_tcp_connect(sys, next_ud, ip, port) {
                        Ok(cid) => Cqe::simple(sqe.user_data, cid as i64, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                proc_op::NET_TCP_LISTEN => {
                    let port = sqe.args[0] as u16;
                    match io.net_tcp_listen(sys, next_ud, port) {
                        Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                proc_op::NET_TCP_ACCEPT => {
                    let port = sqe.args[0] as u16;
                    let max_polls = sqe.args[1] as u32;
                    match io.net_tcp_accept(sys, next_ud, port, max_polls) {
                        Ok((cid, peer_ip, peer_port)) => Cqe {
                            user_data: sqe.user_data,
                            result: cid as i64,
                            flags: 0,
                            aux32: u32::from_be_bytes(peer_ip),
                            aux64: peer_port as u64,
                        },
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                proc_op::NET_TCP_SEND => {
                    let conn_id = sqe.args[0] as u32;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let data_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        let reply = match data_opt {
                            Some(data) => match io.net_tcp_send(sys, next_ud, conn_id, &data) {
                                Ok(n) => Cqe::simple(sqe.user_data, n as i64, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::NET_TCP_RECV => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    let conn_id = sqe.args[2] as u32;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(dst_slot) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let mut tmp = vec![0u8; dst_max];
                        let reply = match io.net_tcp_recv(sys, next_ud, conn_id, &mut tmp) {
                            Ok(n) => {
                                let n = n.min(dst_max);
                                if n == 0 || slab.write_from(dst_slot, 0, &tmp[..n]) {
                                    Cqe::slab(
                                        sqe.user_data,
                                        n as i64,
                                        0,
                                        expected_slab_slot,
                                        expected_slab_gen,
                                        dst_slot,
                                        0,
                                    )
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        };
                        let _ = inflight.release(dst_slot);
                        reply
                    }
                }

                proc_op::NET_TCP_CLOSE => {
                    let conn_id = sqe.args[0] as u32;
                    match io.net_tcp_close(sys, next_ud, conn_id) {
                        Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                proc_op::NET_UDP_SEND => {
                    let dst_ip = (sqe.args[0] as u32).to_be_bytes();
                    let dst_port = sqe.args[1] as u16;
                    let src_port = sqe.args[2] as u16;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let data_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        let reply = match data_opt {
                            Some(data) => match io.net_udp_send(
                                sys, next_ud, dst_ip, dst_port, src_port, &data,
                            ) {
                                Ok(n) => Cqe::simple(sqe.user_data, n as i64, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::NET_UDP_RECV => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    let local_port = sqe.args[2] as u16;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(dst_slot) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let mut tmp = vec![0u8; dst_max];
                        let reply = match io.net_udp_recv(sys, next_ud, local_port, &mut tmp) {
                            Ok((n, src_ip, src_port)) => {
                                let n = n.min(dst_max);
                                if n == 0 || slab.write_from(dst_slot, 0, &tmp[..n]) {
                                    Cqe {
                                        user_data: sqe.user_data,
                                        result: n as i64,
                                        flags: cqe_flags::SLAB,
                                        aux32: u32::from_be_bytes(src_ip),
                                        aux64: src_port as u64,
                                    }
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        };
                        let _ = inflight.release(dst_slot);
                        reply
                    }
                }

                proc_op::EXIT => {
                    *exit_code = sqe.args[0] as i64;
                    exited = true;
                    Cqe::simple(sqe.user_data, errno::OK, 0)
                }

                _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
            };

            push_proc_cqe(peer_cons, sys, reply);
            if exited {
                break;
            }
        }

        if handled {
            peer_cons.commit_sq();
            peer_cons.flush_cq();
            if db_cap != CapId::INVALID {
                let db_ud = bump_ud(next_ud);
                if sys.push_doorbell_ring(db_cap, db_ud).is_ok() {
                    let _ = sys.submit();
                    let _ = sys.drain_cq(|_| {});
                }
            }
        }

        (handled, exited)
    };

    loop {
        let (handled, exited) = drain_peer_sq(
            &mut peer_cons,
            &mut slab,
            sys,
            next_ud,
            io,
            &mut exit_code,
            &mut used_proc_ipc,
        );
        if exited {
            break;
        }
        if handled {
            idle_iters = 0;
            continue;
        }

        idle_iters += 1;
        let _ = sys.drain_cq(|_| {});

        // Periodically inspect the child domain so interactive TUIs stay snappy while
        // still detecting faults, clean exits, and legacy marker ELFs (e.g. smp-probe).
        if (idle_iters & 15) == 0 {
            if let Ok(info) = submit_checked(sys, sqe_inspect_domain(dom_cap, bump_ud(next_ud))) {
                let mut done = false;
                if info.result == domain_state::FAULTED {
                    exit_code = -1;
                    faulted = true;
                    done = true;
                } else if info.result == domain_state::EXITED {
                    exit_code = 0;
                    done = true;
                } else {
                    let marker = info.aux64;
                    if (marker & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                        let mut code = (marker & 0xFFFF) as i64;
                        if code == 0 {
                            code = 1;
                        }
                        exit_code = code;
                        done = true;
                    } else if (marker & SUCCESS_MARKER_MASK) == SUCCESS_MARKER_PREFIX {
                        exit_code = 0;
                        done = true;
                    }
                }
                if done {
                    // Drain any final buffered stdout/exit SQE before tearing down.
                    let _ = drain_peer_sq(
                        &mut peer_cons,
                        &mut slab,
                        sys,
                        next_ud,
                        io,
                        &mut exit_code,
                        &mut used_proc_ipc,
                    );
                    break;
                }
            }
        }

        if !interactive && idle_iters >= MAX_IPC_POLL_ITERS {
            exit_code = -2;
            timed_out = true;
            break;
        }

        let _ = sys.yield_now();
    }

    // Clean teardown: revoke child domain, doorbell, close endpoint, revoke quota, unmap ring.
    let _ = sys.submit_sync(sqe_cap_revoke(
        dom_cap,
        sqe_flags::FORCE_CASCADE,
        bump_ud(next_ud),
    ));
    let _ = sys.submit_sync(sqe_cap_revoke(
        db_cap,
        sqe_flags::FORCE_CASCADE,
        bump_ud(next_ud),
    ));
    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_CLOSE,
        cap_or_grant: CAP_EXEC_ENDPOINT.raw(),
        user_data: bump_ud(next_ud),
        ..Sqe::default()
    });
    let _ = sys.submit_sync(sqe_cap_revoke(
        quota_cap,
        sqe_flags::FORCE_CASCADE,
        bump_ud(next_ud),
    ));
    unmap_peer_ring(sys, next_ud, EXEC_RING_VA);

    Ok(ProcRunResult {
        exit_code,
        faulted,
        timed_out,
        used_proc_ipc,
        domain_id: dom_id,
    })
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn test_out_of_process_blk_svc_and_cairn_store_over_spsc_ring(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let (prod, slab, db_cap) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        attach_producer_ring(sys, next_ud, BLK_SVC_IPC_GROUP, BLK_SVC_RING_VA)
            .map_err(|_| "OP_RING_CREATE(blk-svc producer) failed")?
    };

    let bsq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_BLK_SVC_QUOTA) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_blk_svc_ring(sys, next_ud);
            return Err("splitting blk-svc child quota failed");
        }
    };
    cairn_check_eq!(bsq, CAP_BLK_SVC_QUOTA, "unexpected blk-svc quota slot");

    let blk_svc_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "blk-svc.elf",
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
            unmap_blk_svc_ring(sys, next_ud);
            return Err(e);
        }
    };

    let mut client = BlkServiceClient::new(prod, slab, db_cap);
    let run_res: Result<(), &'static str> = (|| {
        let (cap_sectors, kind) = client
            .attach(ctx.sys(), 2)
            .map_err(|_| "blk-svc ATTACH(blk2) failed")?;
        cairn_check!(cap_sectors > 0, "blk-svc reported capacity_sectors == 0");
        cairn_check!(
            kind >= iommu_kind::ARM_SMMUV3 && kind <= iommu_kind::RISCV_IOMMU,
            "blk-svc did not attach behind native hardware IOMMU"
        );

        let (info_sectors, info_kind) = client
            .info(ctx.sys())
            .map_err(|_| "blk-svc INFO failed")?;
        cairn_check_eq!(info_sectors, cap_sectors, "blk-svc INFO capacity mismatch");
        cairn_check_eq!(info_kind, kind, "blk-svc INFO iommu_kind mismatch");

        let mut desc_buf = [0u8; 512];
        let desc_len = client
            .describe(ctx.sys(), &mut desc_buf)
            .map_err(|_| "blk-svc SVC_OP_DESCRIBE failed")?;
        let desc = core::str::from_utf8(&desc_buf[..desc_len])
            .map_err(|_| "blk-svc SVC_OP_DESCRIBE returned non-UTF-8")?;
        cairn_check!(
            desc.contains("blk-svc") && desc.contains("cairn.blk.v1"),
            "blk-svc SVC_OP_DESCRIBE missing expected service/protocol fields"
        );

        // Mount CairnStore 100% out-of-process over zero-copy SPSC ring + shared BufferSlab.
        {
            let remote_dev = client.as_block_device(ctx.sys());
            let mut store = CairnStore::mount(remote_dev)
                .map_err(|_| "CairnStore::mount over out-of-process blk-svc failed")?;

            let httpd = store
                .find_by_name("httpd.conf")
                .ok_or("httpd.conf missing on out-of-process blk-svc store")?
                .id;
            let httpd_data = store
                .read_all(httpd)
                .map_err(|_| "out-of-process CRC32C read_all(httpd.conf) failed")?;
            cairn_check_eq!(
                httpd_data.as_slice(),
                b"port = 8080\n",
                "out-of-process httpd.conf content mismatch"
            );

            const IPC_OBJ_DATA: &[u8] = b"zero-copy spsc blk-svc!";
            let ipc_id = store
                .put_named("ipc_verified.txt", &[("tag", "ipc")], IPC_OBJ_DATA)
                .map_err(|_| "out-of-process store.put_named(ipc_verified.txt) failed")?;
            let ipc_readback = store
                .read_all(ipc_id)
                .map_err(|_| "out-of-process CRC32C read_all(ipc_verified.txt) failed")?;
            cairn_check_eq!(
                ipc_readback.as_slice(),
                IPC_OBJ_DATA,
                "out-of-process ipc_verified.txt content mismatch"
            );
        }

        client
            .shutdown_service(ctx.sys())
            .map_err(|_| "blk-svc SHUTDOWN failed")?;
        Ok(())
    })();

    let r_blk_svc = ctx.cap_revoke(blk_svc_cap, sqe_flags::FORCE_CASCADE);
    let r_db = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
    let r_quota = ctx.cap_revoke(CAP_BLK_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        unmap_blk_svc_ring(sys, next_ud);
    }

    run_res?;
    cairn_check!(
        matches!(r_blk_svc, Ok(n) if n >= 1),
        "revoking blk-svc domain failed"
    );
    cairn_check!(
        matches!(r_db, Ok(n) if n >= 1),
        "revoking blk-svc doorbell cap failed"
    );
    cairn_check!(
        matches!(r_quota, Ok(n) if n >= 1),
        "revoking blk-svc quota failed"
    );
    Ok(())
}

fn test_virtio_net_iommu_arp_and_icmp_ping_gateway(
    ctx: &mut TestCtx<'_>,
) -> Result<(), &'static str> {
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, NET_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for NET DMA buffer failed")?;

    let drv = VirtioNetDriver::probe_and_init(sys, next_ud, NET_BAR_VA, NET_DMA_VA, NET_IOVA)
        .map_err(|_| "VirtioNetDriver::probe_and_init failed")?;
    if drv.iommu_kind() < iommu_kind::ARM_SMMUV3 || drv.iommu_kind() > iommu_kind::RISCV_IOMMU {
        let _ = drv.shutdown_and_unmap(sys, next_ud);
        return Err("VirtioNetDriver missing native hardware IOMMU");
    }

    let mut stack = NetStack::new(drv, NetConfig::qemu_slirp());
    let ping_res: Result<(), &'static str> = (|| {
        let echoed = stack
            .ping(Ipv4Addr::QEMU_GATEWAY, 1, 200_000, || {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            })
            .map_err(|_| "ICMP ping to QEMU gateway 10.0.2.2 failed")?;
        cairn_check_eq!(echoed, 1, "ICMP echo reply sequence mismatch");
        Ok(())
    })();

    let shutdown_res = stack.into_device().shutdown_and_unmap(sys, next_ud);
    ping_res?;
    shutdown_res.map_err(|_| "VirtioNetDriver::shutdown_and_unmap failed")?;
    Ok(())
}

fn test_fpu_simd_and_tls_isolation_and_multi_vcore_smp(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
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
        0,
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
        0,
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

fn test_first_class_slab_qsbr_reclaim_and_va_hardening(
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
            0,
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

fn test_irq_as_cqe_kmsg_sys_telemetry_and_logd_rotation(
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

fn test_boot_tree_supervisor_autostart_and_fault_restart(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    // 1. Parse declarative boot.tree from initrd.tar and verify tty0 + blk0 services.
    let tree_bytes = archive
        .find("boot.tree")
        .ok_or("boot.tree missing from initrd.tar")?;
    let tree_src = core::str::from_utf8(tree_bytes).map_err(|_| "boot.tree not valid UTF-8")?;
    let roots = parse_boot_tree(tree_src).map_err(|_| "parse_boot_tree(boot.tree) failed")?;
    let root = roots.first().ok_or("boot.tree has no root supervisor")?;
    let has_tty0 = root
        .children
        .iter()
        .any(|c| c.name == "tty0" && matches!(c.elf.as_deref(), Some("tty-svc" | "tty-svc.elf")));
    let has_blk0 = root
        .children
        .iter()
        .any(|c| c.name == "blk0" && matches!(c.elf.as_deref(), Some("blk-svc" | "blk-svc.elf")));
    cairn_check!(has_tty0, "boot.tree missing tty0 (tty-svc) service");
    cairn_check!(has_blk0, "boot.tree missing blk0 (blk-svc) service");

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

fn test_brokerd_service_registry_and_escrow_cap_launch(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    // 1. Out-of-process brokerd.elf service registry RPCs over BROKER_IPC_GROUP.
    let (prod, slab, db_cap) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        attach_producer_ring(sys, next_ud, BROKER_IPC_GROUP, BROKER_RING_VA)
            .map_err(|_| "OP_RING_CREATE(brokerd producer) failed")?
    };

    let bq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_BROKER_QUOTA) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_peer_ring(sys, next_ud, BROKER_RING_VA);
            return Err("splitting brokerd child quota failed");
        }
    };
    cairn_check_eq!(bq, CAP_BROKER_QUOTA, "unexpected brokerd quota slot");

    let broker_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "brokerd.elf",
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
            .map_err(|_| "brokerd register(tty0) failed")?;
        broker
            .register(ctx.sys(), &blk_rec)
            .map_err(|_| "brokerd register(blk0) failed")?;

        let found = broker
            .lookup(ctx.sys(), "tty0")
            .map_err(|_| "brokerd lookup(tty0) failed")?;
        cairn_check_eq!(
            found.protocol_str(),
            "cairn.tty.v1",
            "brokerd lookup(tty0) protocol mismatch"
        );
        cairn_check_eq!(
            found.ipc_group,
            TTY_SVC_IPC_GROUP,
            "brokerd lookup(tty0) ipc_group mismatch"
        );

        let mut list_buf = [BrokerRecord::default(); 8];
        let count = broker
            .list(ctx.sys(), &mut list_buf)
            .map_err(|_| "brokerd list() failed")?;
        cairn_check_eq!(count, 2, "brokerd list() expected 2 registered services");

        let mut desc_buf = [0u8; 512];
        let desc_len = broker
            .describe(ctx.sys(), &mut desc_buf)
            .map_err(|_| "brokerd SVC_OP_DESCRIBE failed")?;
        let desc = core::str::from_utf8(&desc_buf[..desc_len])
            .map_err(|_| "brokerd SVC_OP_DESCRIBE non-UTF-8")?;
        cairn_check!(
            desc.contains("brokerd") && desc.contains("cairn.broker.v1"),
            "brokerd SVC_OP_DESCRIBE missing service/protocol fields"
        );

        broker
            .unregister(ctx.sys(), "blk0")
            .map_err(|_| "brokerd unregister(blk0) failed")?;
        cairn_check!(
            broker.lookup(ctx.sys(), "blk0").is_err(),
            "brokerd lookup(blk0) must fail after unregister"
        );

        broker
            .shutdown_service(ctx.sys())
            .map_err(|_| "brokerd SHUTDOWN failed")?;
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
        "revoking brokerd domain failed"
    );
    cairn_check!(
        matches!(r_db, Ok(n) if n >= 1),
        "revoking brokerd doorbell failed"
    );
    cairn_check!(
        matches!(r_bq, Ok(n) if n >= 1),
        "revoking brokerd quota failed"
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

fn test_standalone_elf_programs_dmesg_lspci_top_argv(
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

fn test_standalone_edit_elf_and_store_bin_execution(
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

fn test_multilang_c11_cpp20_zig_and_net_svc_elf_execution(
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

fn test_micropython_layer1_and_user_sh_sak_isolation(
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
    sh_res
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
    suite.run("ext4_rw_interop_over_hardware_iommu", |ctx| {
        test_ext4_rw_interop_over_hardware_iommu(ctx)
    });
    suite.run("cairn_store_cow_tags_and_snapshots", |ctx| {
        test_cairn_store_cow_tags_and_snapshots(ctx)
    });
    suite.run("posix_level1_shim_on_ext4_and_pipes", |ctx| {
        test_posix_level1_shim_on_ext4_and_pipes(ctx)
    });
    suite.run("out_of_process_blk_svc_and_cairn_store_over_spsc_ring", |ctx| {
        test_out_of_process_blk_svc_and_cairn_store_over_spsc_ring(ctx, archive)
    });
    suite.run("virtio_net_iommu_arp_and_icmp_ping_gateway", |ctx| {
        test_virtio_net_iommu_arp_and_icmp_ping_gateway(ctx)
    });
    suite.run("fpu_simd_and_tls_isolation_and_multi_vcore_smp", |ctx| {
        test_fpu_simd_and_tls_isolation_and_multi_vcore_smp(ctx, archive)
    });
    suite.run("first_class_slab_qsbr_reclaim_and_va_hardening", |ctx| {
        test_first_class_slab_qsbr_reclaim_and_va_hardening(ctx, archive)
    });
    suite.run("irq_as_cqe_kmsg_sys_telemetry_and_logd_rotation", |ctx| {
        test_irq_as_cqe_kmsg_sys_telemetry_and_logd_rotation(ctx)
    });
    suite.run("boot_tree_supervisor_autostart_and_fault_restart", |ctx| {
        test_boot_tree_supervisor_autostart_and_fault_restart(ctx, archive)
    });
    suite.run("brokerd_service_registry_and_escrow_cap_launch", |ctx| {
        test_brokerd_service_registry_and_escrow_cap_launch(ctx, archive)
    });
    suite.run("standalone_elf_programs_dmesg_lspci_top_argv", |ctx| {
        test_standalone_elf_programs_dmesg_lspci_top_argv(ctx, archive)
    });
    suite.run("standalone_edit_elf_and_store_bin_execution", |ctx| {
        test_standalone_edit_elf_and_store_bin_execution(ctx, archive)
    });
    suite.run("multilang_c11_cpp20_zig_and_net_svc_elf_execution", |ctx| {
        test_multilang_c11_cpp20_zig_and_net_svc_elf_execution(ctx, archive)
    });
    suite.run("micropython_layer1_and_user_sh_sak_isolation", |ctx| {
        test_micropython_layer1_and_user_sh_sak_isolation(ctx, archive)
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
    launch_env: Vec<(String, String)>,
}

fn ensure_blk_opt(
    blk: &mut Option<(VirtioBlkDriver, FatVolume)>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if blk.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, BLK0_DMA_VA)?;
    let mut drv =
        VirtioBlkDriver::probe_and_init(sys, next_ud, BLK0_BAR_VA, BLK0_DMA_VA, BLK0_IOVA)?;
    match FatVolume::mount(&mut drv) {
        Ok(vol) => {
            *blk = Some((drv, vol));
            Ok(())
        }
        Err(e) => {
            let _ = drv.shutdown_and_unmap(sys, next_ud);
            Err(e)
        }
    }
}

fn ensure_ext4_opt(
    ext4: &mut Option<Ext4Volume<VirtioBlkDriver>>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if ext4.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, BLK1_DMA_VA)?;
    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 1, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA)?;
    let vol = Ext4Volume::open_or_format(drv, "cairn-ext4")?;
    *ext4 = Some(vol);
    Ok(())
}

fn ensure_store_opt(
    store: &mut Option<CairnStore<VirtioBlkDriver>>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if store.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, BLK2_DMA_VA)?;
    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 2, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA)?;
    let opened = CairnStore::open_or_format(drv)?;
    *store = Some(opened);
    Ok(())
}

fn ensure_net_opt(
    net: &mut Option<NetStack<VirtioNetDriver>>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if net.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, NET_DMA_VA)?;
    let drv = VirtioNetDriver::probe_and_init(sys, next_ud, NET_BAR_VA, NET_DMA_VA, NET_IOVA)?;
    *net = Some(NetStack::new(drv, NetConfig::qemu_slirp()));
    Ok(())
}

struct ShellProcIo<'a> {
    slab: SlabView,
    tty: &'a mut Option<(TtyServiceClient, CapId, CapId)>,
    rx_buf: &'a mut [u8; 64],
    rx_head: &'a mut usize,
    rx_len: &'a mut usize,
    blk: &'a mut Option<(VirtioBlkDriver, FatVolume)>,
    ext4: &'a mut Option<Ext4Volume<VirtioBlkDriver>>,
    store: &'a mut Option<CairnStore<VirtioBlkDriver>>,
    net: &'a mut Option<NetStack<VirtioNetDriver>>,
    tracked: &'a mut Vec<TrackedDomain>,
    allow_sys_ops: bool,
    capture_stdout: Option<&'a mut String>,
}

impl ProcIo for ShellProcIo<'_> {
    fn write_stdout(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bytes: &[u8],
    ) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if let Some(buf) = self.capture_stdout.as_mut() {
            buf.push_str(&String::from_utf8_lossy(bytes));
            return Ok(bytes.len());
        }
        if let Some((tty, _, _)) = self.tty.as_mut() {
            if let Ok(n) = tty.write(sys, bytes) {
                return Ok(n);
            }
        }
        if let Ok(s) = core::str::from_utf8(bytes) {
            let mut console = Console::new(sys, self.slab, next_ud);
            let _ = console.write_str(s);
            console.flush();
        }
        Ok(bytes.len())
    }

    fn read_stdin(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut copied = 0usize;
        while copied < out.len() && *self.rx_head < *self.rx_len {
            out[copied] = self.rx_buf[*self.rx_head];
            *self.rx_head += 1;
            copied += 1;
        }
        if copied >= out.len() {
            return Ok(copied);
        }

        if let Some((tty, _, _)) = self.tty.as_mut() {
            if let Ok(n) = tty.read(sys, &mut out[copied..]) {
                return Ok(copied + n);
            }
        }

        match submit_checked(sys, sqe_console_read_inline(bump_ud(next_ud))) {
            Ok(cqe) if cqe.result > 0 => {
                let count = (cqe.result as usize).min(8);
                let raw = cqe.aux64.to_le_bytes();
                let take = count.min(out.len() - copied);
                out[copied..copied + take].copy_from_slice(&raw[..take]);
                copied += take;
                let rem = count - take;
                if rem > 0 {
                    self.rx_buf[..rem].copy_from_slice(&raw[take..count]);
                    *self.rx_head = 0;
                    *self.rx_len = rem;
                }
            }
            _ => {}
        }
        Ok(copied)
    }

    fn store_get(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<Vec<u8>, i64> {
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = store.find_by_name(name).ok_or(errno::ERR_INVAL)?;
        let id = meta.id;
        store.read_all(id)
    }

    fn store_put(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.put_named(name, &[], data).map(|_| ())
    }

    fn fs_read(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            ensure_ext4_opt(self.ext4, sys, next_ud)?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let mut data = ext4.read_file(sub)?;
            if data.len() > max_len {
                data.truncate(max_len);
            }
            return Ok(data);
        }
        ensure_blk_opt(self.blk, sys, next_ud)?;
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = vol.stat(drv, path)?;
        if meta.is_dir {
            return Err(errno::ERR_INVAL);
        }
        let read_len = (meta.size as usize).min(max_len);
        let mut buf = vec![0u8; read_len];
        let n = vol.read_file(drv, path, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn fs_write(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        ensure_ext4_opt(self.ext4, sys, next_ud)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.write_file(sub, data)
    }

    fn list_domains(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<Vec<cairn_svc::proc::ProcDomainRecord>, i64> {
        if !self.allow_sys_ops {
            return Err(errno::ERR_PERM);
        }
        let mut out = Vec::with_capacity(self.tracked.len());
        for d in self.tracked.iter() {
            let state = match submit_checked(sys, sqe_inspect_domain(d.cap_id, bump_ud(next_ud))) {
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
            if submit_checked(
                sys,
                sqe_telemetry_map(d.cap_id, SHELL_TELEMETRY_SCRATCH_VA, bump_ud(next_ud)),
            )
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
                let _ = submit_checked(
                    sys,
                    cairn_std::elf::sqe_mem_unmap(
                        CapId::SELF_DOMAIN,
                        SHELL_TELEMETRY_SCRATCH_VA,
                        PAGE_SIZE as u64,
                        bump_ud(next_ud),
                    ),
                );
            }
            let tier_u8 = d.trust_tier as u8;
            let mut rec = cairn_svc::proc::ProcDomainRecord {
                cap_id: d.cap_id.raw(),
                domain_id: d.domain_id,
                trust_tier: tier_u8,
                state: state.clamp(0, 255) as u8,
                tap_active: u8::from(tap_active),
                alias_len: 0,
                _pad: 0,
                ring_enters,
                sqes_processed,
                faults_inline,
                faults_pager,
                quota_used,
                quota_limit,
                alias: [0u8; 32],
            };
            rec.set_alias(&d.alias);
            out.push(rec);
        }
        Ok(out)
    }

    fn revoke_domain(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        cap_id: CapId,
    ) -> Result<u64, i64> {
        if !self.allow_sys_ops || cap_id == CapId::SELF_DOMAIN {
            return Err(errno::ERR_PERM);
        }
        let cqe = submit_checked(
            sys,
            sqe_cap_revoke(cap_id, sqe_flags::FORCE_CASCADE, bump_ud(next_ud)),
        )?;
        self.tracked.retain(|d| d.cap_id != cap_id);
        Ok(cqe.result.max(0) as u64)
    }

    fn net_dns_resolve(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        hostname: &str,
    ) -> Result<[u8; 4], i64> {
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let ip = stack.dns_resolve(Ipv4Addr::QEMU_DNS, hostname, 200_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(ip.octets())
    }

    fn net_tcp_connect(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        ip: [u8; 4],
        port: u16,
    ) -> Result<u32, i64> {
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let cid = stack.tcp_connect(Ipv4Addr(ip), port, 200_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(cid as u32)
    }

    fn net_tcp_listen(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        port: u16,
    ) -> Result<(), i64> {
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_listen(port);
        Ok(())
    }

    fn net_tcp_accept(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        port: u16,
        max_polls: u32,
    ) -> Result<(u32, [u8; 4], u16), i64> {
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let polls = (max_polls as usize).clamp(1, 200_000);
        for _ in 0..polls {
            let _ = stack.poll_once();
            if let Some(cid) = stack.tcp_accept(port) {
                let (peer_ip, peer_port) = stack
                    .tcp_peer_addr(cid)
                    .unwrap_or((Ipv4Addr::UNSPECIFIED, 0));
                return Ok((cid as u32, peer_ip.octets(), peer_port));
            }
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        }
        Err(errno::ERR_AGAIN)
    }

    fn net_tcp_send(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
        data: &[u8],
    ) -> Result<usize, i64> {
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_send(conn_id as usize, data)
    }

    fn net_tcp_recv(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_recv_into(conn_id as usize, out, 200_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })
    }

    fn net_tcp_close(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
    ) -> Result<(), i64> {
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_close(conn_id as usize)
    }

    fn net_udp_send(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        dst_ip: [u8; 4],
        dst_port: u16,
        src_port: u16,
        data: &[u8],
    ) -> Result<usize, i64> {
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.udp_send(Ipv4Addr(dst_ip), src_port, dst_port, data, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(data.len())
    }

    fn net_udp_recv(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        local_port: u16,
        out: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), i64> {
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        for _ in 0..50_000 {
            let _ = stack.poll_once();
            if let Some((src_ip, src_port, payload)) = stack.udp_recv(local_port) {
                let n = payload.len().min(out.len());
                out[..n].copy_from_slice(&payload[..n]);
                return Ok((n, src_ip.octets(), src_port));
            }
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        }
        Err(errno::ERR_AGAIN)
    }
}

struct InitShellHost {
    boot: UserBootstrap,
    sys: Option<SystemRing>,
    slab: SlabView,
    next_ud: u64,
    archive: TarArchive<'static>,
    rx_buf: [u8; 64],
    rx_head: usize,
    rx_len: usize,
    tracked: Vec<TrackedDomain>,
    broker: Option<(BrokerClient, CapId, CapId)>,
    tty: Option<(TtyServiceClient, CapId, CapId)>,
    blk: Option<(VirtioBlkDriver, FatVolume)>,
    ext4: Option<Ext4Volume<VirtioBlkDriver>>,
    store: Option<CairnStore<VirtioBlkDriver>>,
    net: Option<NetStack<VirtioNetDriver>>,
    rng: Option<VirtioRngDriver>,
    kmsg_log_cursor: u64,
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
            launch_env: Vec::new(),
        });
        Self {
            boot,
            sys: Some(sys),
            slab,
            next_ud,
            archive,
            rx_buf: [0; 64],
            rx_head: 0,
            rx_len: 0,
            tracked,
            broker: None,
            tty: None,
            blk: None,
            ext4: None,
            store: None,
            net: None,
            rng: None,
            kmsg_log_cursor: 0,
        }
    }

    fn autostart_boot_tree_services(&mut self) {
        let mut broker_dom_id: u32 = 0;
        let mut tty_dom_id: u32 = 0;

        // 1. Autostart out-of-process brokerd.elf on BROKER_IPC_GROUP.
        if self.broker.is_none()
            && let Some(elf_bytes) = self.archive.find("brokerd.elf")
        {
            let attach_res = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                attach_producer_ring(sys, &mut self.next_ud, BROKER_IPC_GROUP, BROKER_RING_VA)
            };
            if let Ok((prod, slab, db_cap)) = attach_res {
                let ud_qs = self.alloc_ud();
                if self
                    .submit(sqe_quota_split(
                        CapId::SELF_QUOTA,
                        CHILD_DOMAIN_QUOTA_BYTES,
                        CAP_SHELL_BROKER_QUOTA,
                        ud_qs,
                    ))
                    .is_ok()
                {
                    let cfg = SpawnConfig {
                        quota_cap: CAP_SHELL_BROKER_QUOTA,
                        trust_tier: TrustTier::System,
                        ipc_group: BROKER_IPC_GROUP,
                        role: spawn_role::IPC_CONSUMER,
                        loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
                    };
                    let spawn_res = {
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
                    };
                    if let Ok((dom_cap, dom_id)) = spawn_res {
                        broker_dom_id = dom_id;
                        self.broker = Some((BrokerClient::new(prod, slab, db_cap), dom_cap, db_cap));
                        self.tracked.push(TrackedDomain {
                            alias: String::from("brokerd"),
                            cap_id: dom_cap,
                            domain_id: dom_id,
                            trust_tier: TrustTier::System,
                            quota_cap: Some(CAP_SHELL_BROKER_QUOTA),
                            launch_env: Vec::new(),
                        });
                    } else {
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_SHELL_BROKER_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            db_cap,
                            sqe_flags::FORCE_CASCADE,
                            ud_db,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, BROKER_RING_VA);
                    }
                } else {
                    let ud_db = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    unmap_peer_ring(sys, &mut self.next_ud, BROKER_RING_VA);
                }
            }
        }

        // 2. Autostart out-of-process tty-svc.elf on TTY_SVC_IPC_GROUP and attach console IRQ.
        if self.tty.is_none()
            && let Some(elf_bytes) = self.archive.find("tty-svc.elf")
        {
            let attach_res = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                attach_producer_ring(sys, &mut self.next_ud, TTY_SVC_IPC_GROUP, TTY_SVC_RING_VA)
            };
            if let Ok((prod, slab, db_cap)) = attach_res {
                let ud_qs = self.alloc_ud();
                if self
                    .submit(sqe_quota_split(
                        CapId::SELF_QUOTA,
                        CHILD_DOMAIN_QUOTA_BYTES,
                        CAP_SHELL_TTY_QUOTA,
                        ud_qs,
                    ))
                    .is_ok()
                {
                    let cfg = SpawnConfig {
                        quota_cap: CAP_SHELL_TTY_QUOTA,
                        trust_tier: TrustTier::System,
                        ipc_group: TTY_SVC_IPC_GROUP,
                        role: spawn_role::IPC_CONSUMER,
                        loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
                    };
                    let spawn_res = {
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
                    };
                    if let Ok((dom_cap, dom_id)) = spawn_res {
                        let mut tty_client = TtyServiceClient::new(prod, slab, db_cap);
                        let irq_ok = {
                            let sys = self.sys.as_mut().expect("SystemRing missing");
                            tty_client.attach_irq(sys).is_ok()
                        };
                        if irq_ok {
                            tty_dom_id = dom_id;
                            self.tty = Some((tty_client, dom_cap, db_cap));
                            self.tracked.push(TrackedDomain {
                                alias: String::from("tty0"),
                                cap_id: dom_cap,
                                domain_id: dom_id,
                                trust_tier: TrustTier::System,
                                quota_cap: Some(CAP_SHELL_TTY_QUOTA),
                                launch_env: Vec::new(),
                            });
                        } else {
                            let sys = self.sys.as_mut().expect("SystemRing missing");
                            let _ = tty_client.shutdown_service(sys);
                            let ud_d = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                dom_cap,
                                sqe_flags::FORCE_CASCADE,
                                ud_d,
                            ));
                            let ud_q = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                CAP_SHELL_TTY_QUOTA,
                                sqe_flags::FORCE_CASCADE,
                                ud_q,
                            ));
                            let ud_db = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                db_cap,
                                sqe_flags::FORCE_CASCADE,
                                ud_db,
                            ));
                            let sys = self.sys.as_mut().expect("SystemRing missing");
                            unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
                        }
                    } else {
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_SHELL_TTY_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            db_cap,
                            sqe_flags::FORCE_CASCADE,
                            ud_db,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
                    }
                } else {
                    let ud_db = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
                }
            }
        }

        // 3. Register core boot-tree services in brokerd.
        if let Some((broker, _, _)) = self.broker.as_mut() {
            let init_dom_id = self.boot.domain_id;
            let records = [
                BrokerRecord::new(
                    "brokerd",
                    "cairn.broker.v1",
                    BROKER_IPC_GROUP,
                    broker_dom_id,
                    TrustTier::System as u8,
                    1,
                ),
                BrokerRecord::new(
                    "tty0",
                    "cairn.tty.v1",
                    TTY_SVC_IPC_GROUP,
                    tty_dom_id,
                    TrustTier::System as u8,
                    if tty_dom_id != 0 { 1 } else { 0 },
                ),
                BrokerRecord::new(
                    "blk0",
                    "cairn.blk.v1",
                    BLK_SVC_IPC_GROUP,
                    init_dom_id,
                    TrustTier::System as u8,
                    1,
                ),
                BrokerRecord::new(
                    "ext4",
                    "cairn.fs.ext4.v1",
                    0,
                    init_dom_id,
                    TrustTier::System as u8,
                    1,
                ),
                BrokerRecord::new(
                    "store",
                    "cairn.store.v1",
                    0,
                    init_dom_id,
                    TrustTier::System as u8,
                    1,
                ),
                BrokerRecord::new(
                    "net0",
                    "cairn.net.v1",
                    0,
                    init_dom_id,
                    TrustTier::System as u8,
                    1,
                ),
            ];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            for rec in &records {
                let _ = broker.register(sys, rec);
            }
        }
    }

    fn shutdown_boot_tree_services(&mut self) {
        if let Some((mut tty, dom_cap, db_cap)) = self.tty.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = tty.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_SHELL_TTY_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut broker, dom_cap, db_cap)) = self.broker.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = broker.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_SHELL_BROKER_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, BROKER_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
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
        if let Some((tty, _, _)) = self.tty.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if let Ok(n) = tty.read(sys, &mut self.rx_buf) {
                if n > 0 {
                    self.rx_head = 0;
                    self.rx_len = n;
                }
                return n;
            }
        }
        let ud = self.alloc_ud();
        match self.submit(sqe_console_read_inline(ud)) {
            Ok(cqe) if cqe.result > 0 => {
                let count = (cqe.result as usize).min(8);
                let raw = cqe.aux64.to_le_bytes();
                self.rx_buf[..count].copy_from_slice(&raw[..count]);
                self.rx_head = 0;
                self.rx_len = count;
                count
            }
            _ => 0,
        }
    }

    fn ensure_blk_mounted(&mut self) -> Result<(), i64> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_blk_opt(&mut self.blk, sys, &mut self.next_ud)
    }

    fn ensure_ext4(&mut self) -> Result<(), i64> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_ext4_opt(&mut self.ext4, sys, &mut self.next_ud)
    }

    fn ensure_store(&mut self) -> Result<(), i64> {
        let was_none = self.store.is_none();
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_store_opt(&mut self.store, sys, &mut self.next_ud)?;
        if was_none
            && let Some(default_tree) = self.archive.find("boot.tree")
            && let Some(store) = self.store.as_mut()
            && store.find_by_name("boot.tree").is_none()
        {
            let _ = store.put_named(
                "boot.tree",
                &[("tag", "config"), ("tag", "system")],
                default_tree,
            );
        }
        Ok(())
    }

    fn ensure_net(&mut self) -> Result<(), i64> {
        if self.net.is_some() {
            return Ok(());
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_dma_buffer_at(sys, &mut self.next_ud, NET_DMA_VA)?;
        let drv = VirtioNetDriver::probe_and_init(
            sys,
            &mut self.next_ud,
            NET_BAR_VA,
            NET_DMA_VA,
            NET_IOVA,
        )?;
        self.net = Some(NetStack::new(drv, NetConfig::qemu_slirp()));
        Ok(())
    }

    fn ensure_rng(&mut self) -> Result<(), i64> {
        if self.rng.is_some() {
            return Ok(());
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_dma_buffer_at(sys, &mut self.next_ud, RNG_DMA_VA)?;
        let drv = VirtioRngDriver::probe_and_init(
            sys,
            &mut self.next_ud,
            RNG_BAR_VA,
            RNG_DMA_VA,
            RNG_IOVA,
        )?;
        self.rng = Some(drv);
        Ok(())
    }

    fn shutdown_all_devices(&mut self) {
        if let Some(rng) = self.rng.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = rng.shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some((drv, _vol)) = self.blk.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = drv.shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some(vol) = self.ext4.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = vol.into_inner().shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some(store) = self.store.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = store.into_inner().shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some(net) = self.net.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = net.into_device().shutdown_and_unmap(sys, &mut self.next_ud);
        }
    }

    fn describe_blk_svc_live(&mut self) -> Result<String, i64> {
        // Release any in-process blk0 mount so out-of-process blk-svc owns PCI blk0 cleanly.
        if let Some((drv, _vol)) = self.blk.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = drv.shutdown_and_unmap(sys, &mut self.next_ud);
        }

        let elf_bytes = self.archive.find("blk-svc.elf").ok_or(errno::ERR_INVAL)?;
        let quota_slot = self.alloc_shell_quota_slot()?;

        let (prod, slab, db_cap) = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            attach_producer_ring(sys, &mut self.next_ud, BLK_SVC_IPC_GROUP, BLK_SVC_RING_VA)?
        };

        let ud_qs = self.alloc_ud();
        if let Err(e) = self.submit(sqe_quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            quota_slot,
            ud_qs,
        )) {
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_blk_svc_ring(sys, &mut self.next_ud);
            return Err(e);
        }

        let cfg = SpawnConfig {
            quota_cap: quota_slot,
            trust_tier: TrustTier::System,
            ipc_group: BLK_SVC_IPC_GROUP,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        let (dom_cap, dom_id) = match spawn_res {
            Ok(v) => v,
            Err(e) => {
                let ud_q = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(quota_slot, sqe_flags::FORCE_CASCADE, ud_q));
                let ud_db = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_blk_svc_ring(sys, &mut self.next_ud);
                return Err(e);
            }
        };

        let mut client = BlkServiceClient::new(prod, slab, db_cap);
        let desc_res: Result<String, i64> = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            (|| {
                let _ = client.attach(sys, 0)?;
                let mut desc_buf = [0u8; 512];
                let desc_len = client.describe(sys, &mut desc_buf)?;
                let _ = client.shutdown_service(sys);
                let live = core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{}domain   : {dom_id} (ipc_group={BLK_SVC_IPC_GROUP}, tier=system)",
                    live
                ))
            })()
        };

        let ud_dom = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_dom));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(quota_slot, sqe_flags::FORCE_CASCADE, ud_q));
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_blk_svc_ring(sys, &mut self.next_ud);
        }

        desc_res
    }

    fn describe_tty_svc_live(&mut self) -> Result<String, i64> {
        let elf_bytes = self.archive.find("tty-svc.elf").ok_or(errno::ERR_INVAL)?;
        let quota_slot = self.alloc_shell_quota_slot()?;

        let (prod, slab, db_cap) = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            attach_producer_ring(sys, &mut self.next_ud, TTY_SVC_IPC_GROUP, TTY_SVC_RING_VA)?
        };

        let ud_qs = self.alloc_ud();
        if let Err(e) = self.submit(sqe_quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            quota_slot,
            ud_qs,
        )) {
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
            return Err(e);
        }

        let cfg = SpawnConfig {
            quota_cap: quota_slot,
            trust_tier: TrustTier::System,
            ipc_group: TTY_SVC_IPC_GROUP,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        let (dom_cap, dom_id) = match spawn_res {
            Ok(v) => v,
            Err(e) => {
                let ud_q = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(quota_slot, sqe_flags::FORCE_CASCADE, ud_q));
                let ud_db = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut client = TtyServiceClient::new(prod, slab, db_cap);
        let desc_res: Result<String, i64> = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            (|| {
                let _ = client.attach_irq(sys)?;
                let mut desc_buf = [0u8; 512];
                let desc_len = client.describe(sys, &mut desc_buf)?;
                let _ = client.shutdown_service(sys);
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{}domain   : {dom_id} (ipc_group={TTY_SVC_IPC_GROUP}, tier=system)",
                    live
                ))
            })()
        };

        let ud_dom = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_dom));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(quota_slot, sqe_flags::FORCE_CASCADE, ud_q));
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
        }

        desc_res
    }

    fn has_ext4_disk(&mut self) -> bool {
        if self.ext4.is_some() {
            return true;
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        VirtioBlkDriver::count_blk_devices(sys, &mut self.next_ud) >= 2
    }

    fn resolve_store_obj_id(&self, name: &str) -> Result<u64, i64> {
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        if let Some(meta) = store.find_by_name(name) {
            return Ok(meta.id);
        }
        if let Some(id_str) = name.strip_prefix('#')
            && let Ok(id) = id_str.parse::<u64>()
            && store.meta(id).is_ok()
        {
            return Ok(id);
        }
        Err(errno::ERR_INVAL)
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

    fn exec_program_inner(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        capture_stdout: Option<&mut String>,
    ) -> Result<Option<i64>, i64> {
        let elf_candidate = if name.ends_with(".elf") {
            String::from(name)
        } else {
            format!("{name}.elf")
        };

        let owned_elf: Vec<u8>;
        let elf_slice: &[u8] = if let Some(bytes) = self
            .archive
            .find(name)
            .or_else(|| self.archive.find(&elf_candidate))
        {
            bytes
        } else {
            if self.ensure_store().is_err() {
                return Ok(None);
            }
            let stem = name.strip_suffix(".elf").unwrap_or(name);
            let found_id = self.store.as_ref().and_then(|store| {
                store
                    .query(&[("tag", "bin")])
                    .into_iter()
                    .find(|m| {
                        matches!(
                            m.name(),
                            Some(n) if n == name || n == stem || n == elf_candidate.as_str()
                        )
                    })
                    .map(|m| m.id)
            });
            let Some(obj_id) = found_id else {
                return Ok(None);
            };
            owned_elf = self
                .store
                .as_mut()
                .ok_or(errno::ERR_INVAL)?
                .read_all(obj_id)?;
            &owned_elf
        };

        let stem = name.strip_suffix(".elf").unwrap_or(name);
        let tier = match stem {
            "dmesg" | "lspci" | "top" => TrustTier::System,
            _ => TrustTier::User,
        };

        let typed_props: Vec<LaunchProp<'_>> = raw_props
            .iter()
            .map(|&(k, v)| {
                let value = if v == "true" {
                    LaunchPropValue::Bool(true)
                } else if v == "false" {
                    LaunchPropValue::Bool(false)
                } else if let Ok(n) = v.parse::<i64>() {
                    LaunchPropValue::Int(n)
                } else {
                    LaunchPropValue::Str(v)
                };
                LaunchProp { key: k, value }
            })
            .collect();

        let quota_slot = self.alloc_shell_quota_slot()?;
        let interactive = capture_stdout.is_none();
        let res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let mut io = ShellProcIo {
                slab: self.slab,
                tty: &mut self.tty,
                rx_buf: &mut self.rx_buf,
                rx_head: &mut self.rx_head,
                rx_len: &mut self.rx_len,
                blk: &mut self.blk,
                ext4: &mut self.ext4,
                store: &mut self.store,
                net: &mut self.net,
                tracked: &mut self.tracked,
                allow_sys_ops: tier == TrustTier::System,
                capture_stdout,
            };
            run_proc_program_with_props(
                sys,
                &mut self.next_ud,
                elf_slice,
                args,
                &typed_props,
                &[],
                quota_slot,
                tier,
                interactive,
                &mut io,
            )?
        };

        if res.faulted {
            let msg = format!(
                "\x1b[31m{name}\x1b[0m (domain {}) faulted\r\n",
                res.domain_id
            );
            self.write_str(&msg);
        } else if !res.used_proc_ipc && res.exit_code == 0 {
            let msg = format!(
                "\x1b[32m{name}\x1b[0m (domain {}) completed OK\r\n",
                res.domain_id
            );
            self.write_str(&msg);
        }

        Ok(Some(res.exit_code))
    }

    /// Execute a program strictly at `TrustTier::User` on behalf of the least-privilege `sh` domain.
    /// Rejects `System`-only inspection tools (`dmesg`, `lspci`, `top`) with `ERR_PERM`.
    fn exec_user_only_program(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        capture_stdout: Option<&mut String>,
    ) -> Result<Option<i64>, i64> {
        let stem = name.strip_suffix(".elf").unwrap_or(name);
        if matches!(stem, "dmesg" | "lspci" | "top") {
            return Err(errno::ERR_PERM);
        }
        self.exec_program_inner(name, args, raw_props, capture_stdout)
    }

    /// Read available console bytes upstream of `User sh`, intercepting `SAK_BYTE` (`Ctrl+]` / `0x1D`)
    /// so `sh` can never observe, forge, or suppress the Secure Attention Key.
    fn read_console_filtered(&mut self, max_bytes: usize, out: &mut [u8]) -> (usize, bool) {
        let limit = max_bytes.min(out.len());
        let mut copied = 0usize;
        let mut saw_sak = false;
        while copied < limit {
            let Some(b) = self.read_byte() else {
                break;
            };
            if b == cairn_sh::SAK_BYTE {
                saw_sak = true;
                break;
            }
            out[copied] = b;
            copied += 1;
        }
        (copied, saw_sak)
    }

    /// Handle one `cairn.sh.v1` User-tier RPC SQE from the isolated `sh` domain.
    /// Returns `(reply_cqe, sak_triggered)`.
    fn handle_sh_rpc_sqe(&mut self, sqe: Sqe, mut slab: SlabView) -> (Cqe, bool) {
        use cairn_svc::sh_rpc::{
            SH_EXEC_FLAG_CAPTURE_STDOUT, SH_HTTP_FLAG_TLS, SH_REQ_SLOT_IDX, SH_RESP_SLOT_IDX,
            ShNetInfo, ShSysInfo, WireReader, WireWriter, encode_exec_response, encode_fs_entry,
            encode_initrd_entry, encode_snap_entry, encode_store_obj_record, sh_op,
        };

        let slot_size = slab.slot_size() as usize;
        let req_bytes: Vec<u8> = if sqe.len > 0
            && sqe.slab_slot == slab.slab_slot()
            && sqe.slab_gen == slab.slab_gen()
            && let Some(slice) = slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
        {
            slice.to_vec()
        } else {
            Vec::new()
        };

        let mut reply_slab = |bytes: &[u8]| -> Cqe {
            let n = bytes.len().min(slot_size);
            if n == 0 || slab.write_from(SH_RESP_SLOT_IDX, 0, &bytes[..n]) {
                Cqe::slab(
                    sqe.user_data,
                    n as i64,
                    0,
                    slab.slab_slot(),
                    slab.slab_gen(),
                    SH_RESP_SLOT_IDX,
                    0,
                )
            } else {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            }
        };

        match sqe.opcode {
            sh_op::CONSOLE_WRITE => {
                if let Ok(s) = core::str::from_utf8(&req_bytes) {
                    self.write_str(s);
                }
                (
                    Cqe::slab(
                        sqe.user_data,
                        req_bytes.len() as i64,
                        0,
                        slab.slab_slot(),
                        slab.slab_gen(),
                        SH_REQ_SLOT_IDX,
                        0,
                    ),
                    false,
                )
            }
            sh_op::CONSOLE_READ => {
                let want = (sqe.len as usize).min(slot_size);
                let mut buf = vec![0u8; want];
                let (n, sak) = self.read_console_filtered(want, &mut buf);
                (reply_slab(&buf[..n]), sak)
            }
            sh_op::CONSOLE_WAIT => {
                let timeout_ms = sqe.args[0].min(100);
                let want = (sqe.len as usize).min(slot_size);
                let mut buf = vec![0u8; want];
                let (mut n, mut sak) = self.read_console_filtered(want, &mut buf);
                if n == 0 && !sak && timeout_ms > 0 {
                    self.wait_for_input_or_timeout(timeout_ms);
                    let (n2, sak2) = self.read_console_filtered(want, &mut buf);
                    n = n2;
                    sak = sak2;
                }
                (reply_slab(&buf[..n]), sak)
            }
            sh_op::MONOTONIC_NS => (
                Cqe {
                    user_data: sqe.user_data,
                    result: errno::OK,
                    flags: 0,
                    aux32: 0,
                    aux64: self.monotonic_ns(),
                },
                false,
            ),
            sh_op::SYS_INFO => {
                let info = self.sys_info();
                let wire = ShSysInfo {
                    online_cpus: info.online_cpus,
                    iommu_kind: info.iommu_kind,
                    total_frames: info.total_frames,
                    free_frames: info.free_frames,
                    sqpoll_serviced: info.sqpoll_serviced,
                };
                (reply_slab(&wire.to_bytes()), false)
            }
            sh_op::WALL_CLOCK => match self.wall_clock_unix_secs() {
                Some(secs) => (
                    Cqe {
                        user_data: sqe.user_data,
                        result: 1,
                        flags: 0,
                        aux32: 0,
                        aux64: secs,
                    },
                    false,
                ),
                None => (Cqe::simple(sqe.user_data, 0, 0), false),
            },
            sh_op::RANDOM_BYTES => {
                let want = (sqe.len as usize).min(slot_size);
                let mut buf = vec![0u8; want];
                match self.random_bytes(&mut buf) {
                    Ok(n) => (reply_slab(&buf[..n]), false),
                    Err(e) => (Cqe::simple(sqe.user_data, e, 0), false),
                }
            }
            sh_op::LIST_INITRD => {
                let list = self.list_initrd();
                let mut out = vec![0u8; slot_size];
                let mut w = WireWriter::new(&mut out);
                let _ = w.write_u16(0);
                let mut count = 0u16;
                for (name, size) in list {
                    if !encode_initrd_entry(&mut w, &name, size as u32) {
                        break;
                    }
                    count = count.saturating_add(1);
                }
                let _ = w.patch_u16(0, count);
                let len = w.finish();
                (reply_slab(&out[..len]), false)
            }
            sh_op::FS_LS => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_str16() {
                    Some(path) => match self.fs_ls(path) {
                        Ok(entries) => {
                            let max_resp = (sqe.args[0] as usize).clamp(4, slot_size);
                            let mut out = vec![0u8; max_resp];
                            let mut w = WireWriter::new(&mut out);
                            let _ = w.write_u16(0);
                            let mut count = 0u16;
                            for e in entries {
                                if !encode_fs_entry(&mut w, &e.name, e.size, e.is_dir) {
                                    break;
                                }
                                count = count.saturating_add(1);
                            }
                            let _ = w.patch_u16(0, count);
                            let len = w.finish();
                            reply_slab(&out[..len])
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::FS_CAT => {
                let mut r = WireReader::new(&req_bytes);
                let max_resp = (sqe.args[0] as usize).min(slot_size);
                let cqe = match r.read_str16() {
                    Some(path) => match self.fs_cat(path, max_resp) {
                        Ok(data) => reply_slab(&data[..data.len().min(max_resp)]),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::EXT4_MKDIR => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(p) => self.ext4_mkdir(p).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::EXT4_WRITE => {
                let mut r = WireReader::new(&req_bytes);
                let res = match (r.read_str16(), r.read_bytes16()) {
                    (Some(p), Some(d)) => self.ext4_write(p, d).err().unwrap_or(errno::OK),
                    _ => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::EXT4_RM => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(p) => self.ext4_rm(p).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_QUERY => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_u16() {
                    Some(fc) => {
                        let mut filters: Vec<(&str, &str)> = Vec::new();
                        let mut ok = true;
                        for _ in 0..fc {
                            if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                filters.push((k, v));
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        if !ok {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        } else {
                            match self.store_query(&filters) {
                                Ok(objs) => {
                                    let max_resp = (sqe.args[0] as usize).clamp(4, slot_size);
                                    let mut out = vec![0u8; max_resp];
                                    let mut w = WireWriter::new(&mut out);
                                    let _ = w.write_u16(0);
                                    let mut count = 0u16;
                                    for o in &objs {
                                        let tag_refs: Vec<(&str, &str)> = o
                                            .tags
                                            .iter()
                                            .map(|(k, v)| (k.as_str(), v.as_str()))
                                            .collect();
                                        if !encode_store_obj_record(
                                            &mut w,
                                            o.id,
                                            &o.name,
                                            o.size as u64,
                                            o.generation,
                                            o.sealed,
                                            &tag_refs,
                                        ) {
                                            break;
                                        }
                                        count = count.saturating_add(1);
                                    }
                                    let _ = w.patch_u16(0, count);
                                    let len = w.finish();
                                    reply_slab(&out[..len])
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_PUT => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match (r.read_str16(), r.read_u16()) {
                    (Some(name), Some(tc)) => {
                        let mut tags: Vec<(&str, &str)> = Vec::new();
                        let mut ok = true;
                        for _ in 0..tc {
                            if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                tags.push((k, v));
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        match (ok, r.read_bytes16()) {
                            (true, Some(data)) => match self.store_put(name, &tags, data) {
                                Ok(id) => Cqe::simple(sqe.user_data, id as i64, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_APPEND => {
                let mut r = WireReader::new(&req_bytes);
                let res = match (r.read_str16(), r.read_bytes16()) {
                    (Some(n), Some(d)) => self.store_append(n, d).err().unwrap_or(errno::OK),
                    _ => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_GET => {
                let mut r = WireReader::new(&req_bytes);
                let max_resp = (sqe.args[0] as usize).min(slot_size);
                let cqe = match r.read_str16() {
                    Some(name) => match self.store_get(name) {
                        Ok(data) => reply_slab(&data[..data.len().min(max_resp)]),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_TAG_EDIT => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match (r.read_str16(), r.read_u16()) {
                    (Some(name), Some(ac)) => {
                        let mut add = Vec::new();
                        let mut ok = true;
                        for _ in 0..ac {
                            if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                add.push((k, v));
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        let mut rem = Vec::new();
                        if ok {
                            if let Some(rc) = r.read_u16() {
                                for _ in 0..rc {
                                    if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                        rem.push((k, v));
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                            } else {
                                ok = false;
                            }
                        }
                        if !ok {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        } else {
                            match self.store_tag_edit(name, &add, &rem) {
                                Ok(updated) => {
                                    let max_resp = (sqe.args[0] as usize).clamp(4, slot_size);
                                    let mut out = vec![0u8; max_resp];
                                    let mut w = WireWriter::new(&mut out);
                                    let refs: Vec<(&str, &str)> = updated
                                        .iter()
                                        .map(|(k, v)| (k.as_str(), v.as_str()))
                                        .collect();
                                    let _ = w.write_kv_list(&refs);
                                    let len = w.finish();
                                    reply_slab(&out[..len])
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_SEAL => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(n) => self.store_seal(n).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_DELETE => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(n) => self.store_delete(n).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_SNAP_CREATE => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_str16() {
                    Some(n) => match self.store_snap_create(n) {
                        Ok(txg) => Cqe::simple(sqe.user_data, txg as i64, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_SNAP_LIST => {
                let cqe = match self.store_snap_list() {
                    Ok(snaps) => {
                        let max_resp = (sqe.len as usize).clamp(4, slot_size);
                        let mut out = vec![0u8; max_resp];
                        let mut w = WireWriter::new(&mut out);
                        let _ = w.write_u16(0);
                        let mut count = 0u16;
                        for s in snaps {
                            if !encode_snap_entry(&mut w, &s.name, s.txg, s.object_count as u32) {
                                break;
                            }
                            count = count.saturating_add(1);
                        }
                        let _ = w.patch_u16(0, count);
                        let len = w.finish();
                        reply_slab(&out[..len])
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_ROLLBACK => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(n) => self.store_rollback(n).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::NET_INFO => {
                let cqe = match self.net_info() {
                    Ok(ni) => {
                        let wire = ShNetInfo {
                            mac: ni.mac,
                            _pad: [0; 2],
                            ip: ni.ip,
                            mask: ni.mask,
                            gateway: ni.gateway,
                            iommu_kind: ni.iommu_kind,
                        };
                        reply_slab(&wire.to_bytes())
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::NET_DNS_RESOLVE => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_str16() {
                    Some(host) => match self.net_dns_resolve(host) {
                        Ok(ip) => Cqe {
                            user_data: sqe.user_data,
                            result: errno::OK,
                            flags: 0,
                            aux32: u32::from_be_bytes(ip),
                            aux64: 0,
                        },
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::NET_PING => {
                let ip = (sqe.args[0] as u32).to_be_bytes();
                let seq = sqe.args[1] as u16;
                let cqe = match self.net_ping(ip, seq) {
                    Ok(rtt_us) => Cqe::simple(sqe.user_data, rtt_us as i64, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::NET_HTTP_GET => {
                let mut r = WireReader::new(&req_bytes);
                let ip = (sqe.args[0] as u32).to_be_bytes();
                let port = sqe.args[1] as u16;
                let use_tls = (sqe.args[2] & SH_HTTP_FLAG_TLS) != 0;
                let max_resp = (sqe.args[3] as usize).min(slot_size);
                let cqe = match (r.read_str16(), r.read_str16()) {
                    (Some(host_hdr), Some(path)) => {
                        let res = if use_tls {
                            self.net_https_get(ip, port, host_hdr, path)
                        } else {
                            self.net_http_get(ip, port, host_hdr, path)
                        };
                        match res {
                            Ok(bytes) => reply_slab(&bytes[..bytes.len().min(max_resp)]),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::EXEC_USER_PROGRAM => {
                let mut r = WireReader::new(&req_bytes);
                let capture = (sqe.args[0] & SH_EXEC_FLAG_CAPTURE_STDOUT) != 0;
                let max_resp = (sqe.args[1] as usize).clamp(16, slot_size);
                let cqe = match (r.read_str16(), r.read_u16()) {
                    (Some(name), Some(argc)) => {
                        let mut arg_strs: Vec<&str> = Vec::new();
                        let mut ok = true;
                        for _ in 0..argc {
                            if let Some(a) = r.read_str16() {
                                arg_strs.push(a);
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        let mut env_pairs: Vec<(&str, &str)> = Vec::new();
                        if ok {
                            if let Some(ec) = r.read_u16() {
                                for _ in 0..ec {
                                    if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                        env_pairs.push((k, v));
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                            } else {
                                ok = false;
                            }
                        }
                        if !ok {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        } else {
                            let mut cap_buf = String::new();
                            let exec_res = if capture {
                                self.exec_user_only_program(
                                    name,
                                    &arg_strs,
                                    &env_pairs,
                                    Some(&mut cap_buf),
                                )
                            } else {
                                self.exec_user_only_program(name, &arg_strs, &env_pairs, None)
                            };
                            match exec_res {
                                Ok(opt_code) => {
                                    let (found, code) = match opt_code {
                                        Some(c) => (true, c),
                                        None => (false, 0),
                                    };
                                    let mut out = vec![0u8; max_resp];
                                    let max_cap = max_resp.saturating_sub(16);
                                    let cap_slice = &cap_buf.as_bytes()[..cap_buf.len().min(max_cap)];
                                    match encode_exec_response(&mut out, found, code, cap_slice) {
                                        Some(len) => reply_slab(&out[..len]),
                                        None => Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0),
                                    }
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            _ => (Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0), false),
        }
    }

    /// Run Cairn's least-privilege standalone `TrustTier::User` shell (`sh`) supervised by `init`,
    /// intercepting `Ctrl+]` (`0x1D`, Secure Attention Key) upstream to toggle cleanly into
    /// `cairn_sh::run_admin_session` (Trusted Admin Console) and back.
    fn run_user_shell_with_sak(&mut self) -> ! {
        let Some(sh_elf) = self.archive.find("sh") else {
            cairn_sh::run_shell(self);
        };
        let sh_quota_bytes = proportional_child_quota(self.sys_info().total_frames);

        loop {
            let attach_res = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                attach_consumer_ring(sys, &mut self.next_ud, SH_IPC_GROUP, SH_RING_VA, CAP_SH_ENDPOINT)
            };
            let Ok((mut peer_cons, slab, db_cap)) = attach_res else {
                cairn_sh::run_shell(self);
            };

            let ud_qs = self.alloc_ud();
            if self
                .submit(sqe_quota_split(
                    CapId::SELF_QUOTA,
                    sh_quota_bytes,
                    CAP_SHELL_USER_QUOTA,
                    ud_qs,
                ))
                .is_err()
            {
                let ud_e = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(CAP_SH_ENDPOINT, sqe_flags::FORCE_CASCADE, ud_e));
                let ud_d = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_d));
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, SH_RING_VA);
                cairn_sh::run_shell(self);
            }

            let cfg = SpawnConfig {
                quota_cap: CAP_SHELL_USER_QUOTA,
                trust_tier: TrustTier::User,
                ipc_group: SH_IPC_GROUP,
                role: spawn_role::IPC_PRODUCER,
                loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
            };
            let spawn_res = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                spawn_elf_from_bytes(sys, sh_elf, cfg, &mut self.next_ud)
            };
            let Ok((sh_cap, sh_dom_id)) = spawn_res else {
                let ud_q = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(CAP_SHELL_USER_QUOTA, sqe_flags::FORCE_CASCADE, ud_q));
                let ud_e = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(CAP_SH_ENDPOINT, sqe_flags::FORCE_CASCADE, ud_e));
                let ud_d = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_d));
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, SH_RING_VA);
                cairn_sh::run_shell(self);
            };

            self.tracked.push(TrackedDomain {
                alias: String::from("sh"),
                cap_id: sh_cap,
                domain_id: sh_dom_id,
                trust_tier: TrustTier::User,
                quota_cap: Some(CAP_SHELL_USER_QUOTA),
                launch_env: Vec::new(),
            });

            let mut idle_polls = 0u32;
            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut sak_requested = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    idle_polls = 0;
                    let (reply, sak) = self.handle_sh_rpc_sqe(sqe, slab);
                    if sak {
                        sak_requested = true;
                    }
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    push_proc_cqe(&mut peer_cons, sys, reply);
                }

                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                    let ud = self.alloc_ud();
                    let _ = self.submit(Sqe {
                        opcode: opcode::OP_DOORBELL_RING,
                        cap_or_grant: db_cap.raw(),
                        user_data: ud,
                        ..Sqe::default()
                    });
                }

                if sak_requested {
                    cairn_sh::run_admin_session(self);
                    self.write_str("\x1b[32m[SAK] Returned to least-privilege User sh (press Ctrl+] anytime for Admin).\x1b[0m\r\n");
                    continue;
                }

                // Periodically verify `sh` is still alive; respawn cleanly on fault/exit.
                idle_polls = idle_polls.wrapping_add(1);
                if idle_polls % 64 == 0 {
                    let ud_ins = self.alloc_ud();
                    match self.submit(sqe_inspect_domain(sh_cap, ud_ins)) {
                        Ok(cqe)
                            if cqe.result == domain_state::FAULTED
                                || cqe.result == domain_state::EXITED =>
                        {
                            self.write_str(&format!(
                                "\r\n\x1b[33m[init] User sh (dom={sh_dom_id}) terminated (state={}); restarting...\x1b[0m\r\n",
                                domain_state_name(cqe.result)
                            ));
                            break;
                        }
                        Err(_) => break,
                        _ => {}
                    }
                }

                if !handled {
                    if idle_polls < 32 {
                        let _ = ring_enter(enter_flags::YIELD, 0, 0);
                    } else {
                        let active_bitmap = unsafe { self.boot.active_bitmap() };
                        let _ = active_bitmap.drain_range(1, |_| {});
                        if let Some(sys) = self.sys.as_mut() {
                            let _ = sys.drain_cq(|_| {});
                        }
                        let now = self.monotonic_ns();
                        let deadline = now.saturating_add(10_000_000); // 10 ms tickless park
                        let _ = ring_enter(enter_flags::WAIT, 1, deadline);
                    }
                }
            }

            self.tracked.retain(|d| d.cap_id != sh_cap);
            let ud_c = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(sh_cap, sqe_flags::FORCE_CASCADE, ud_c));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(CAP_SHELL_USER_QUOTA, sqe_flags::FORCE_CASCADE, ud_q));
            let ud_e = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(CAP_SH_ENDPOINT, sqe_flags::FORCE_CASCADE, ud_e));
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_d));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, SH_RING_VA);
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

fn strip_ext4_prefix(path: &str) -> Option<&str> {
    if path == "/ext4" || path == "/ext4/" {
        Some("/")
    } else if path.starts_with("/ext4/") {
        Some(&path[5..])
    } else {
        None
    }
}

fn ext4_subpath(path: &str) -> &str {
    strip_ext4_prefix(path).unwrap_or(path)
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
        if s.is_empty() {
            return;
        }
        if let Some((tty, _, _)) = self.tty.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if tty.write(sys, s.as_bytes()).is_ok() {
                return;
            }
        }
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
        let active_bitmap = unsafe { self.boot.active_bitmap() };
        loop {
            if self.poll_console_rx() > 0 {
                return;
            }
            let now = self.monotonic_ns();
            if now >= end {
                return;
            }
            // Drain any already-consumed doorbell bits and System CQEs before parking so
            // Ring-0 puts Core 0 into WFI/HLT instead of returning immediately.
            let _ = active_bitmap.drain_range(1, |_| {});
            if let Some(sys) = self.sys.as_mut() {
                let _ = sys.drain_cq(|_| {});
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

    fn program_abi_layer(&mut self, name: &str) -> &'static str {
        self.archive
            .find(name)
            .map(|b| cairn_std::elf::cairn_abi_layer(b).as_str())
            .unwrap_or("native")
    }

    fn spawn_from_initrd(
        &mut self,
        elf_name: &str,
        alias: Option<&str>,
        tier: TrustTier,
        quota_bytes: u64,
    ) -> Result<(String, CapId, u32), i64> {
        self.spawn_from_initrd_with_env(elf_name, alias, tier, quota_bytes, &[])
    }

    fn spawn_from_initrd_with_env(
        &mut self,
        elf_name: &str,
        alias: Option<&str>,
        tier: TrustTier,
        quota_bytes: u64,
        launch_env: &[(&str, &str)],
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
            launch_env: launch_env
                .iter()
                .map(|&(k, v)| (String::from(k), String::from(v)))
                .collect(),
        });
        Ok((assigned_alias, cap_id, domain_id))
    }

    fn revoke_cap(&mut self, cap_id: CapId) -> Result<u64, i64> {
        if cap_id == CapId::SELF_DOMAIN {
            return Err(errno::ERR_PERM);
        }

        // If revoking a live autostarted service (tty0 or brokerd), detach its ring cleanly.
        let mut extra_db_unmap: Option<(CapId, u64)> = None;
        if let Some((_, tty_dom, tty_db)) = &self.tty
            && *tty_dom == cap_id
        {
            let db = *tty_db;
            let (mut tty, _, _) = self.tty.take().expect("tty missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = tty.shutdown_service(sys);
            extra_db_unmap = Some((db, TTY_SVC_RING_VA));
        } else if let Some((_, brk_dom, brk_db)) = &self.broker
            && *brk_dom == cap_id
        {
            let db = *brk_db;
            let (mut broker, _, _) = self.broker.take().expect("broker missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = broker.shutdown_service(sys);
            extra_db_unmap = Some((db, BROKER_RING_VA));
        }

        let ud = self.alloc_ud();
        let cqe = self.submit(sqe_cap_revoke(cap_id, sqe_flags::FORCE_CASCADE, ud))?;
        let mut total = cqe.result as u64;

        if let Some((db_cap, ring_va)) = extra_db_unmap {
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, ring_va);
        }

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
        if let Some(sub) = strip_ext4_prefix(path) {
            self.ensure_ext4()?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let raw = ext4.list_dir(sub)?;
            let mut entries = Vec::new();
            for e in raw {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                let size = if e.is_dir {
                    0
                } else {
                    ext4.stat_ino(e.ino)
                        .map(|s| s.size.min(u32::MAX as u64) as u32)
                        .unwrap_or(0)
                };
                entries.push(ShellFsEntry {
                    name: e.name,
                    size,
                    is_dir: e.is_dir,
                });
            }
            return Ok(entries);
        }

        self.ensure_blk_mounted()?;
        let mut entries = Vec::new();
        {
            let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
            vol.list_dir(drv, path, |e| {
                entries.push(ShellFsEntry {
                    name: String::from(e.name_str()),
                    size: e.size,
                    is_dir: e.is_dir,
                });
            })?;
        }

        if (path == "/" || path.is_empty())
            && self.has_ext4_disk()
            && !entries.iter().any(|e| e.name == "ext4")
        {
            entries.push(ShellFsEntry {
                name: String::from("ext4"),
                size: 0,
                is_dir: true,
            });
        }
        Ok(entries)
    }

    fn fs_cat(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            self.ensure_ext4()?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let mut bytes = ext4.read_file(sub)?;
            if bytes.len() > max_bytes {
                bytes.truncate(max_bytes);
            }
            return Ok(bytes);
        }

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
        if self.ensure_store().is_ok()
            && let Some(store) = self.store.as_mut()
            && let Some(meta) = store.find_by_name("boot.tree")
            && let Ok(bytes) = store.read_all(meta.id)
            && let Ok(text) = String::from_utf8(bytes)
        {
            return Some(text);
        }
        let bytes = self.archive.find("boot.tree")?;
        core::str::from_utf8(bytes).ok().map(String::from)
    }

    fn store_query(&mut self, filters: &[(&str, &str)]) -> Result<Vec<ShellStoreObj>, i64> {
        self.ensure_store()?;
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        let out = store
            .query(filters)
            .into_iter()
            .map(|m| {
                let name = m
                    .name()
                    .map(String::from)
                    .unwrap_or_else(|| format!("#{}", m.id));
                let tags = m.tags.into_iter().map(|t| (t.key, t.val)).collect();
                ShellStoreObj {
                    id: m.id,
                    name,
                    size: m.size,
                    generation: m.generation,
                    sealed: m.sealed,
                    tags,
                }
            })
            .collect();
        Ok(out)
    }

    fn store_put(
        &mut self,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        let has_created_at = tags.iter().any(|(k, _)| *k == "created_at");
        let ts_str = if has_created_at {
            String::new()
        } else {
            format!("{}", self.monotonic_ns() / 1_000_000)
        };
        self.ensure_store()?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        if has_created_at {
            store.put_named(name, tags, data)
        } else {
            let mut merged: Vec<(&str, &str)> = Vec::with_capacity(tags.len() + 1);
            merged.extend_from_slice(tags);
            merged.push(("created_at", ts_str.as_str()));
            store.put_named(name, &merged, data)
        }
    }

    fn store_append(&mut self, name: &str, data: &[u8]) -> Result<(), i64> {
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.append(id, data)
    }

    fn store_get(&mut self, name: &str) -> Result<Vec<u8>, i64> {
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.read_all(id)
    }

    fn store_tag_edit(
        &mut self,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>, i64> {
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        for &(k, v) in add {
            store.add_tag(id, k, v)?;
        }
        for &(k, v) in remove {
            store.remove_tag(id, k, v)?;
        }
        let meta = store.meta(id)?;
        Ok(meta
            .tags
            .iter()
            .map(|t| (t.key.clone(), t.val.clone()))
            .collect())
    }

    fn store_seal(&mut self, name: &str) -> Result<(), i64> {
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.seal(id)
    }

    fn store_delete(&mut self, name: &str) -> Result<(), i64> {
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.delete(id)
    }

    fn store_snap_create(&mut self, name: &str) -> Result<u64, i64> {
        self.ensure_store()?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.snapshot(name)
    }

    fn store_snap_list(&mut self) -> Result<Vec<ShellStoreSnap>, i64> {
        self.ensure_store()?;
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        Ok(store
            .list_snapshots()
            .into_iter()
            .map(|s| ShellStoreSnap {
                name: s.name,
                txg: s.txg,
                object_count: s.object_count,
            })
            .collect())
    }

    fn store_rollback(&mut self, name: &str) -> Result<(), i64> {
        self.ensure_store()?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.rollback(name)
    }

    fn ext4_mkdir(&mut self, path: &str) -> Result<(), i64> {
        self.ensure_ext4()?;
        let sub = ext4_subpath(path);
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.mkdir(sub).map(|_| ())
    }

    fn ext4_write(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        self.ensure_ext4()?;
        let sub = ext4_subpath(path);
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.write_file(sub, data)
    }

    fn ext4_rm(&mut self, path: &str) -> Result<(), i64> {
        self.ensure_ext4()?;
        let sub = ext4_subpath(path);
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.unlink(sub)
    }

    fn net_info(&mut self) -> Result<ShellNetInfo, i64> {
        self.ensure_net()?;
        let stack = self.net.as_ref().ok_or(errno::ERR_INVAL)?;
        let cfg = stack.config();
        Ok(ShellNetInfo {
            mac: stack.mac(),
            ip: cfg.ip.octets(),
            mask: cfg.mask.octets(),
            gateway: cfg.gateway.octets(),
            iommu_kind: stack.device().iommu_kind(),
        })
    }

    fn net_ping(&mut self, dst_ip: [u8; 4], seq: u16) -> Result<u64, i64> {
        self.ensure_net()?;
        let t0 = self.monotonic_ns();
        {
            let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
            let _ = stack.ping(Ipv4Addr(dst_ip), seq, 200_000, || {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            })?;
        }
        let t1 = self.monotonic_ns();
        Ok(t1.saturating_sub(t0) / 1_000)
    }

    fn net_http_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        self.ensure_net()?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.http_get(Ipv4Addr(dst_ip), port, host_hdr, path, 500_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })
    }

    fn net_dns_resolve(&mut self, hostname: &str) -> Result<[u8; 4], i64> {
        self.ensure_net()?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let ip = stack.dns_resolve(Ipv4Addr::QEMU_DNS, hostname, 250_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(ip.octets())
    }

    fn net_https_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        let mut entropy = [0u8; 64];
        if self.ensure_rng().is_ok()
            && let Some(rng) = self.rng.as_mut()
            && rng.fill_bytes(&mut entropy).is_ok()
        {
            // Hardware entropy from virtio-rng-pci.
        } else {
            // Deterministic fallback mixing monotonic clock if RNG device isn't attached.
            let mut seed = self.monotonic_ns() ^ 0x9E37_79B9_7F4A_7C15;
            for chunk in entropy.chunks_exact_mut(8) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                chunk.copy_from_slice(&seed.to_le_bytes());
            }
        }
        self.ensure_net()?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.https_get(
            Ipv4Addr(dst_ip),
            port,
            host_hdr,
            path,
            entropy,
            1_000_000,
            || {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            },
        )
    }

    fn describe_service(&mut self, target: &str) -> Result<String, i64> {
        match target {
            "init" | "@0" => {
                let info = self.sys_info();
                Ok(format!(
                    "service: init (Root Supervisor)\n\
                     domain_id: {} (cap=@0, tier=system, arch={}, abi=0x{:08x})\n\
                     cpus: {} | iommu: {}\n\
                     services: brokerd, tty0, blk0, ext4, store, net0\n\
                     capabilities: ELF64 loader, CDT supervisor, SPSC ring manager, cairn-sh",
                    self.boot.domain_id,
                    info.arch_name,
                    cairn_sys::CAIRN_ABI_VERSION,
                    info.online_cpus,
                    iommu_kind_name(info.iommu_kind),
                ))
            }
            "brokerd" => {
                let Some((broker, dom_cap, _)) = self.broker.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = broker.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                let mut out = format!(
                    "{live}domain   : {dom_id} (ipc_group={BROKER_IPC_GROUP}, tier=system)\n"
                );
                let mut recs = [BrokerRecord::default(); 16];
                if let Ok(count) = broker.list(sys, &mut recs) {
                    out.push_str("registered:\n");
                    for rec in &recs[..count] {
                        let _ = writeln!(
                            out,
                            "  - {:<10} proto={:<18} group={} dom={}",
                            rec.name_str(),
                            rec.protocol_str(),
                            rec.ipc_group,
                            rec.domain_id
                        );
                    }
                }
                Ok(out)
            }
            "tty0" | "tty-svc" => {
                if let Some((tty, dom_cap, _)) = self.tty.as_mut() {
                    let dom_cap = *dom_cap;
                    let dom_id = self
                        .tracked
                        .iter()
                        .find(|d| d.cap_id == dom_cap)
                        .map(|d| d.domain_id)
                        .unwrap_or(0);
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    let mut desc_buf = [0u8; 512];
                    let desc_len = tty.describe(sys, &mut desc_buf)?;
                    let live = core::str::from_utf8(&desc_buf[..desc_len])
                        .map_err(|_| errno::ERR_INVAL)?;
                    return Ok(format!(
                        "{live}domain   : {dom_id} (ipc_group={TTY_SVC_IPC_GROUP}, tier=system)"
                    ));
                }
                self.describe_tty_svc_live()
            }
            "blk0" | "blk-svc" => match self.describe_blk_svc_live() {
                Ok(desc) => Ok(desc),
                Err(_) => {
                    let (sectors, kind, summary) = self.blk_info()?;
                    Ok(format!(
                        "service: blk0 (in-process VirtIO-PCI fallback)\n\
                         iommu: {} (kind={kind})\n\
                         geometry: {sectors} sectors | fs: {summary}",
                        iommu_kind_name(kind),
                    ))
                }
            },
            "ext4" => {
                self.ensure_ext4()?;
                let ext4 = self.ext4.as_ref().ok_or(errno::ERR_INVAL)?;
                Ok(format!(
                    "service: ext4 (RW interop volume on blk1)\n\
                     label: \"{}\" | mount: /ext4\n\
                     operations: mkdir, read_file, write_file, unlink, stat, list_dir, symlink",
                    ext4.label(),
                ))
            }
            "store" | "cairn-store" => {
                self.ensure_store()?;
                let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
                let obj_count = store.query(&[]).len();
                let snap_count = store.list_snapshots().len();
                Ok(format!(
                    "service: store (cairn-store pathless CoW object store on blk2)\n\
                     objects: {obj_count} | snapshots: {snap_count} | integrity: CRC32C\n\
                     operations: put, get, append, tag, query, seal, delete, snapshot, rollback",
                ))
            }
            "net0" => {
                let info = self.net_info()?;
                Ok(format!(
                    "service: net0 (VirtIO-PCI 1.0 modern NIC + userspace TCP/IP)\n\
                     mac: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n\
                     ipv4: {}.{}.{}.{} / {}.{}.{}.{} gw {}.{}.{}.{}\n\
                     iommu: {} (kind={})\n\
                     protocols: Ethernet II, ARP, IPv4, ICMP, UDP, TCP, HTTP/1.0",
                    info.mac[0],
                    info.mac[1],
                    info.mac[2],
                    info.mac[3],
                    info.mac[4],
                    info.mac[5],
                    info.ip[0],
                    info.ip[1],
                    info.ip[2],
                    info.ip[3],
                    info.mask[0],
                    info.mask[1],
                    info.mask[2],
                    info.mask[3],
                    info.gateway[0],
                    info.gateway[1],
                    info.gateway[2],
                    info.gateway[3],
                    iommu_kind_name(info.iommu_kind),
                    info.iommu_kind,
                ))
            }
            other => {
                let found = if let Some(cap_str) = other.strip_prefix('@') {
                    let cap_num = cap_str.parse::<u32>().map_err(|_| errno::ERR_INVAL)?;
                    self.tracked
                        .iter()
                        .find(|d| d.cap_id.raw() == cap_num)
                        .map(|d| (d.alias.clone(), d.cap_id, d.domain_id, d.trust_tier))
                } else {
                    self.tracked
                        .iter()
                        .find(|d| d.alias == other)
                        .map(|d| (d.alias.clone(), d.cap_id, d.domain_id, d.trust_tier))
                };
                let (alias, cap_id, dom_id, tier) = found.ok_or(errno::ERR_INVAL)?;
                let ud = self.alloc_ud();
                let state = match self.submit(sqe_inspect_domain(cap_id, ud)) {
                    Ok(cqe) => cqe.result,
                    Err(_) => domain_state::EXITED,
                };
                Ok(format!(
                    "service: {alias}\n\
                     cap: @{} | domain_id: {dom_id} | tier: {} | state: {}",
                    cap_id.raw(),
                    trust_tier_name(tier),
                    domain_state_name(state),
                ))
            }
        }
    }

    fn system_telemetry(&mut self) -> Option<ShellSystemTelemetry> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let page = ensure_sys_telemetry_mapped(sys, &mut self.next_ud).ok()?;
        let online_cpus = page.online_cpus.load(Ordering::Acquire);
        let cpu_count = (online_cpus as usize).clamp(1, MAX_TELEMETRY_CPUS);
        let mut cpus = Vec::with_capacity(cpu_count);
        for i in 0..cpu_count {
            let c = &page.cpus[i];
            cpus.push(ShellCpuStat {
                cpu_id: i as u32,
                online: c.online.load(Ordering::Acquire) != 0,
                role: c.role.load(Ordering::Acquire),
                current_domain_id: c.current_domain_id.load(Ordering::Acquire),
                user_ticks: c.user_ticks.load(Ordering::Acquire),
                kernel_ticks: c.kernel_ticks.load(Ordering::Acquire),
                sqpoll_ticks: c.sqpoll_ticks.load(Ordering::Acquire),
                idle_ticks: c.idle_ticks.load(Ordering::Acquire),
            });
        }
        Some(ShellSystemTelemetry {
            online_cpus,
            iommu_kind: page.iommu_kind.load(Ordering::Acquire),
            iommu_domains: page.iommu_domains.load(Ordering::Acquire),
            active_rings: page.active_rings.load(Ordering::Acquire),
            active_domains: page.active_domains.load(Ordering::Acquire),
            active_vcores: page.active_vcores.load(Ordering::Acquire),
            running_vcores: page.running_vcores.load(Ordering::Acquire),
            total_frames: page.total_frames.load(Ordering::Acquire),
            free_frames: page.free_frames.load(Ordering::Acquire),
            slab_frames: page.slab_frames.load(Ordering::Acquire),
            qsbr_epoch: page.qsbr_epoch.load(Ordering::Acquire),
            qsbr_quarantined: page.qsbr_quarantined.load(Ordering::Acquire),
            sqpoll_total_ops: page.sqpoll_total_ops.load(Ordering::Acquire),
            trap_total_count: page.trap_total_count.load(Ordering::Acquire),
            uptime_ns: page.uptime_ns.load(Ordering::Acquire),
            cpus,
        })
    }

    fn read_kmsg(&mut self) -> Result<(Vec<ShellKmsgEntry>, u64), i64> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let page = ensure_kmsg_mapped(sys, &mut self.next_ud)?;
        let mut cursor = 0u64;
        let mut total_dropped = 0u64;
        let mut entries = Vec::new();
        while let Some((entry, dropped)) = page.read_next(&mut cursor) {
            total_dropped = total_dropped.saturating_add(dropped);
            entries.push(ShellKmsgEntry {
                timestamp_ns: entry.timestamp_ns,
                cpu_id: entry.cpu_id,
                level: entry.level,
                subsys: entry.subsys,
                text: String::from(entry.as_str()),
            });
        }
        Ok((entries, total_dropped))
    }

    fn read_service_logs(&mut self, service: &str, max_lines: usize) -> Result<Vec<String>, i64> {
        self.ensure_store()?;
        let mut logger = RotatingLogger::default();
        if service == "kmsg" {
            let kmsg = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                ensure_kmsg_mapped(sys, &mut self.next_ud)?
            };
            let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
            let _ = logger.ingest_kmsg(store, kmsg, &mut self.kmsg_log_cursor);
        }
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        logger.read_service_logs(store, service, max_lines)
    }

    fn exec_program(&mut self, name: &str, args: &[&str]) -> Result<Option<i64>, i64> {
        self.exec_program_with_props(name, args, &[])
    }

    fn exec_program_with_props(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
    ) -> Result<Option<i64>, i64> {
        self.exec_program_inner(name, args, raw_props, None)
    }

    fn exec_program_capture(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        captured_out: &mut String,
    ) -> Result<Option<i64>, i64> {
        self.exec_program_inner(name, args, raw_props, Some(captured_out))
    }

    fn inspect_domain_env(&mut self, target: &str) -> Result<Vec<(String, String)>, i64> {
        let cap = if let Some(raw) = target.strip_prefix('@') {
            raw.parse::<u32>()
                .map(CapId)
                .map_err(|_| errno::ERR_INVAL)?
        } else if let Ok(slot) = target.parse::<u32>() {
            CapId(slot)
        } else {
            self.tracked
                .iter()
                .find(|d| d.alias == target)
                .map(|d| d.cap_id)
                .ok_or(errno::ERR_BADCAP)?
        };
        // Enforce capability-gated inspection: caller must hold `cap_rights::INSPECT` on this domain cap.
        let ud = self.alloc_ud();
        let cqe = self.submit(sqe_cap_inspect(CapId::SELF_DOMAIN, cap.raw(), ud))?;
        if cqe.result <= 0 {
            return Err(errno::ERR_BADCAP);
        }
        let rights = cqe.aux32;
        if (rights & cap_rights::INSPECT) == 0 {
            return Err(errno::ERR_PERM);
        }
        if let Some(dom) = self.tracked.iter().find(|d| d.cap_id == cap) {
            Ok(dom.launch_env.clone())
        } else {
            Err(errno::ERR_BADCAP)
        }
    }

    fn wall_clock_unix_secs(&mut self) -> Option<u64> {
        let ud = self.alloc_ud();
        match self.submit(sqe_sys_info(4, ud)) {
            Ok(cqe) if cqe.result >= 0 && cqe.aux64 > 0 => Some(cqe.aux64),
            _ => None,
        }
    }

    fn random_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        self.ensure_rng()?;
        let rng = self.rng.as_mut().ok_or(errno::ERR_NOSYS)?;
        rng.fill_bytes(dst)
    }

    fn run_self_tests(&mut self) -> (u32, u32, u32) {
        // Release autostarted services and mounted PCI/IOMMU drivers so all 23 tests own
        // IRQs, IPC groups, and PCI devices cleanly.
        self.shutdown_boot_tree_services();
        self.shutdown_all_devices();

        let sys = self.sys.take().expect("SystemRing missing");
        let mut suite = TestSuite::with_next_ud(self.boot, sys, self.slab, self.next_ud);
        run_all_tests(&mut suite, self.archive);
        let (counts, sys, next_ud) = suite.finish_without_shutdown();
        self.sys = Some(sys);
        self.next_ud = next_ud;
        self.autostart_boot_tree_services();
        (counts.passed, counts.failed, counts.skipped)
    }

    fn shutdown(&mut self, exit_code: u32) -> ! {
        self.shutdown_boot_tree_services();
        self.shutdown_all_devices();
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

    // Install 8 MiB demand-zero anonymous heap backed by inline demand-zero faults.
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
        host.autostart_boot_tree_services();
        host.run_user_shell_with_sak()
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
