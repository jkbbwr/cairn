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
//!   - `boot_mode == 0`: CI integration test suite (29 tests) followed by `OP_SYSTEM_SHUTDOWN`.
//!   - `boot_mode == 1`: Interactive fish-like `cairn-sh` capability shell.

extern crate alloc;

mod proc_host;
mod sh_host;
mod supervisor;
mod tests;

use core::panic::PanicInfo;

use cairn_std::{DemandZeroHeap, TarArchive};
use cairn_test::{
    CapId, Cqe, PAGE_SIZE, Sqe, SystemRing, TestSuite, UserBootstrap, enter_flags, ring_enter,
    sqe_sys_info, sys_info_query,
};

use crate::sh_host::InitShellHost;
use crate::supervisor::discover_and_map_initrd;
use crate::tests::run_all_tests;

#[global_allocator]
pub(crate) static HEAP: DemandZeroHeap = DemandZeroHeap::new();

// Demand-zero heap & userspace VA map (all disjoint from kernel-placed rings/slab/stack).
pub(crate) const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
pub(crate) const HEAP_SIZE_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const INITRD_VA: u64 = 0x0000_0000_4000_0000;

// Disjoint DMA buffer, BAR mapping, and non-identity IOVA windows for 3 concurrent
// VirtIO-PCI block devices (blk0 = ESP FAT, blk1 = RW ext4, blk2 = RW cairn-store).
pub(crate) const BLK0_DMA_VA: u64 = 0x0000_0000_0A00_0000;
pub(crate) const BLK0_BAR_VA: u64 = 0x0000_0000_0B00_0000;
pub(crate) const BLK0_IOVA: u64 = 0x0000_0000_2400_0000;

pub(crate) const BLK1_DMA_VA: u64 = 0x0000_0000_0A01_0000;
pub(crate) const BLK1_BAR_VA: u64 = 0x0000_0000_0B80_0000;
pub(crate) const BLK1_IOVA: u64 = 0x0000_0000_2500_0000;

pub(crate) const BLK2_DMA_VA: u64 = 0x0000_0000_0A02_0000;
pub(crate) const BLK2_BAR_VA: u64 = 0x0000_0000_0D00_0000;
pub(crate) const BLK2_IOVA: u64 = 0x0000_0000_2600_0000;

// Disjoint 16-page (64 KiB) DMA buffer, BAR window, and non-identity IOVA for VirtIO-PCI net.
pub(crate) const NET_DMA_VA: u64 = 0x0000_0000_0A10_0000;
pub(crate) const NET_BAR_VA: u64 = 0x0000_0000_0D80_0000;
pub(crate) const NET_IOVA: u64 = 0x0000_0000_2800_0000;

// Disjoint 2-page (8 KiB) DMA buffer, BAR window, and non-identity IOVA for VirtIO-PCI RNG.
pub(crate) const RNG_DMA_VA: u64 = 0x0000_0000_0A12_0000;
pub(crate) const RNG_BAR_VA: u64 = 0x0000_0000_0DE0_0000;
pub(crate) const RNG_IOVA: u64 = 0x0000_0000_2900_0000;

// Service ring VA slot allocator (`0x0E00_0000` + `slot * 1 MiB` stride, guaranteed disjoint).
pub(crate) const SERVICE_RING_VA_BASE: u64 = 0x0000_0000_0E00_0000;
pub(crate) const SERVICE_RING_VA_STRIDE: u64 = 0x0000_0000_0010_0000;

#[inline]
pub(crate) const fn service_ring_va(slot: u64) -> u64 {
    SERVICE_RING_VA_BASE + slot * SERVICE_RING_VA_STRIDE
}

// Out-of-process `blk-svc` SPSC ring + 64 KiB shared BufferSlab (18 pages = 0x0E00_0000..0x0E01_2000).
pub(crate) const BLK_SVC_RING_VA: u64 = service_ring_va(0);
pub(crate) const BLK_SVC_SLAB_SLOTS: u32 = 16;
pub(crate) const BLK_SVC_RING_LEN_BYTES: u64 = ((2 + BLK_SVC_SLAB_SLOTS as usize) * PAGE_SIZE) as u64;
pub(crate) const RING_CREATE_FLAG_RESET: u16 = 1;

// Out-of-process service & shell SPSC ring + shared BufferSlab virtual address windows.
pub(crate) const TTY_SVC_RING_VA: u64 = service_ring_va(1);
pub(crate) const TEST_SLAB_VA: u64 = service_ring_va(2);
pub(crate) const EXEC_RING_VA: u64 = service_ring_va(3);
pub(crate) const BROKER_RING_VA: u64 = service_ring_va(4);
pub(crate) const NET_SVC_RING_VA: u64 = service_ring_va(5);
pub(crate) const SH_RING_VA: u64 = service_ring_va(6);
pub(crate) const STORE_SVC_RING_VA: u64 = service_ring_va(7);
pub(crate) const FB_SVC_RING_VA: u64 = service_ring_va(9);

// Asynchronous background `&` program pool (`cairn.proc.v1` SPSC rings, 4 concurrent slots: 10..14).
pub(crate) const MAX_BG_JOBS: usize = 4;
pub(crate) const BG_RING_VA_BASE: u64 = service_ring_va(10);
pub(crate) const BG_RING_VA_STRIDE: u64 = SERVICE_RING_VA_STRIDE;

// Per-slot GUI client `cairn.proc.v1` SPSC rings (8 × 1 MiB in `0x0700_0000..0x0780_0000`).
pub(crate) const GUI_PROC_RING_VA_BASE: u64 = 0x0000_0000_0700_0000;
pub(crate) const GUI_PROC_RING_VA_STRIDE: u64 = SERVICE_RING_VA_STRIDE;

// Per-slot GUI paired `cairn.sh.v1` SPSC rings (8 × 1 MiB in `0x0780_0000..0x0800_0000`).
pub(crate) const GUI_SH_RING_VA_BASE: u64 = 0x0000_0000_0780_0000;
pub(crate) const GUI_SH_RING_VA_STRIDE: u64 = SERVICE_RING_VA_STRIDE;

pub(crate) const VAULT_SVC_RING_VA: u64 = service_ring_va(16);
pub(crate) const PTY_SVC_RING_VA: u64 = service_ring_va(17);
pub(crate) const USB_SVC_RING_VA: u64 = service_ring_va(18);
pub(crate) const FS_SVC_RING_VA: u64 = service_ring_va(19);
pub(crate) const TIME_SVC_RING_VA: u64 = service_ring_va(20);
pub(crate) const LOG_SVC_RING_VA: u64 = service_ring_va(21);
pub(crate) const SESSION_SVC_RING_VA: u64 = service_ring_va(22);
pub(crate) const CRASH_SVC_RING_VA: u64 = service_ring_va(23);
pub(crate) const DNS_SVC_RING_VA: u64 = service_ring_va(24);
pub(crate) const DEV_SVC_RING_VA: u64 = service_ring_va(25);
pub(crate) const AUDIO_SVC_RING_VA: u64 = service_ring_va(26);

/// High-bit flag passed in `BlkServiceClient::attach` ordinal to attach a PCIe NVMe 1.4
/// controller instead of VirtIO-PCI block.
pub(crate) const BLK_ATTACH_NVME_FLAG: usize = 1 << 31;

// Kernel read-only log ring (`kmsg`) and `htop`-style system telemetry page VAs.
pub(crate) const KMSG_VA: u64 = 0x0000_0000_0420_0000;
pub(crate) const SYS_TELEM_VA: u64 = 0x0000_0000_0421_0000;

// Non-overlapping CSpace slots within the initial L2 slab (slots 32..63), well
// above bootstrap capabilities (0..31) and dynamically allocated domain caps.
pub(crate) const CAP_QUOTA_SMALL: CapId = CapId(32);
pub(crate) const CAP_QUOTA_OVERFLOW: CapId = CapId(33);

pub(crate) const CAP_CDT_PARENT: CapId = CapId(40);
pub(crate) const CAP_CDT_CHILD: CapId = CapId(41);
pub(crate) const CAP_CDT_GRANDCHILD: CapId = CapId(42);
pub(crate) const CAP_CDT_SCRATCH: CapId = CapId(43);

pub(crate) const CAP_PING_QUOTA: CapId = CapId(48);
pub(crate) const CAP_PONG_QUOTA: CapId = CapId(49);
pub(crate) const CAP_FAULT_PROBE_QUOTA: CapId = CapId(50);
pub(crate) const CAP_DAG_QUOTA_A: CapId = CapId(51);
pub(crate) const CAP_DAG_QUOTA_B: CapId = CapId(52);
pub(crate) const CAP_VIRTIO_BLK_QUOTA: CapId = CapId(53);
pub(crate) const CAP_BLK_SVC_QUOTA: CapId = CapId(54);
pub(crate) const CAP_SMP_PROBE_A_QUOTA: CapId = CapId(55);
pub(crate) const CAP_SMP_PROBE_B_QUOTA: CapId = CapId(56);
pub(crate) const CAP_QSBR_CHURN_QUOTA: CapId = CapId(57);
pub(crate) const CAP_TTY_SVC_QUOTA: CapId = CapId(58);
pub(crate) const CAP_RESTART_PROBE_QUOTA: CapId = CapId(59);
pub(crate) const CAP_ESCROW_RECV_SLOT: CapId = CapId(60);
pub(crate) const CAP_BROKER_QUOTA: CapId = CapId(61);
pub(crate) const CAP_EXEC_TEST_QUOTA: CapId = CapId(62);

// Shell child & system service quota CapId slots (placed high in init's 4096-slot CSpace,
// well above dynamic kernel auto-allocated domain/endpoint/doorbell caps in slots 0..511
// so `OP_QUOTA_SPLIT` can never collide with `OP_ENDPOINT_CREATE` -> `ERR_BUSY`).
pub(crate) const SHELL_QUOTA_SLOT_START: u32 = 512;
pub(crate) const SHELL_QUOTA_SLOT_END: u32 = 640;
const SERVICE_QUOTA_SLOT_BASE: u32 = 640;

#[inline]
const fn service_quota_cap(idx: u32) -> CapId {
    CapId(SERVICE_QUOTA_SLOT_BASE + idx)
}

pub(crate) const CAP_NET_SVC_QUOTA: CapId = service_quota_cap(0);
pub(crate) const CAP_SH_TEST_QUOTA: CapId = service_quota_cap(1);
pub(crate) const CAP_SHELL_BROKER_QUOTA: CapId = service_quota_cap(3);
pub(crate) const CAP_SHELL_TTY_QUOTA: CapId = service_quota_cap(4);
pub(crate) const CAP_SHELL_USER_QUOTA: CapId = service_quota_cap(5);
pub(crate) const CAP_STORE_SVC_QUOTA: CapId = service_quota_cap(6);
pub(crate) const CAP_STORE_SEALED_MAP: CapId = service_quota_cap(8);
pub(crate) const CAP_SHELL_STORE_QUOTA: CapId = service_quota_cap(9);
pub(crate) const CAP_SHELL_NET_QUOTA: CapId = service_quota_cap(11);
pub(crate) const CAP_FB_SVC_QUOTA: CapId = service_quota_cap(15);
pub(crate) const CAP_VAULT_SVC_QUOTA: CapId = service_quota_cap(16);
pub(crate) const CAP_PTY_SVC_QUOTA: CapId = service_quota_cap(17);
pub(crate) const CAP_USB_SVC_QUOTA: CapId = service_quota_cap(18);
pub(crate) const CAP_HID_SVC_QUOTA: CapId = service_quota_cap(19);
pub(crate) const CAP_FS_SVC_QUOTA: CapId = service_quota_cap(20);
pub(crate) const CAP_TIME_SVC_QUOTA: CapId = service_quota_cap(21);
pub(crate) const CAP_LOG_SVC_QUOTA: CapId = service_quota_cap(22);
pub(crate) const CAP_SESSION_SVC_QUOTA: CapId = service_quota_cap(23);
pub(crate) const CAP_CRASH_SVC_QUOTA: CapId = service_quota_cap(24);
pub(crate) const CAP_DNS_SVC_QUOTA: CapId = service_quota_cap(25);
pub(crate) const CAP_DEV_SVC_QUOTA: CapId = service_quota_cap(26);
pub(crate) const CAP_AUDIO_SVC_QUOTA: CapId = service_quota_cap(27);

pub(crate) const MAX_BOOT_MODULES: u32 = 16;
pub(crate) const MAX_PCI_DEVICES: u32 = 32;
pub(crate) const CHILD_DOMAIN_QUOTA_BYTES: u64 = 16 * 1024 * 1024;

#[inline]
pub(crate) fn proportional_child_quota(total_frames: u64) -> u64 {
    let ram_bytes = total_frames.saturating_mul(PAGE_SIZE as u64);
    (ram_bytes / 16).clamp(16 * 1024 * 1024, 512 * 1024 * 1024)
}

pub(crate) const PING_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0001;
pub(crate) const PONG_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0002;
pub(crate) const FAULT_PROBE_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0004;
pub(crate) const VIRTIO_BLK_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0005;
pub(crate) const SMP_PROBE_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0008;
pub(crate) const SUCCESS_MARKER_MASK: u64 = 0xFFFF_FFFF_0000_0000;
pub(crate) const SUCCESS_MARKER_PREFIX: u64 = 0xCAFE_BABE_0000_0000;
pub(crate) const FAIL_MARKER_MASK: u64 = 0xFFFF_FFFF_0000_0000;
pub(crate) const FAIL_MARKER_PREFIX: u64 = 0xDEAD_BEEF_0000_0000;

pub(crate) const PAGER_COOKIE: u64 = 0xFACE_0001;
pub(crate) const FAULT_PROBE_PAGER_VA: u64 = 0x0000_0000_0600_0000;
pub(crate) const PROBE_TELEMETRY_VA: u64 = 0x0000_0000_0400_0000;
pub(crate) const INIT_TELEMETRY_VA: u64 = 0x0000_0000_0401_0000;
pub(crate) const INIT_FLIGHT_RECORDER_VA: u64 = 0x0000_0000_0402_0000;
pub(crate) const SHELL_TELEMETRY_SCRATCH_VA: u64 = 0x0000_0000_0403_0000;
pub(crate) const SHELL_FLIGHT_SCRATCH_VA: u64 = 0x0000_0000_0404_0000;
pub(crate) const RING_TAP_BASE_VA: u64 = 0x0000_0000_0410_0000;

pub(crate) const MAX_IPC_POLL_ITERS: usize = 200_000;
pub(crate) const MAX_FAULT_POLL_ITERS: usize = 200_000;
pub(crate) const MAX_DRIVER_POLL_ITERS: usize = 200_000;
pub(crate) const SQPOLL_BATCH_LEN: usize = 16;
pub(crate) const SQPOLL_UD_BASE: u64 = 0x5000_0000_0000_0000;
pub(crate) const MAX_SQPOLL_SPIN_ITERS: usize = 50_000_000;

pub(crate) const INPUT_POLL_SLICE_NS: u64 = 35_000_000; // 35 ms sleep slice for low idle wakeups + snappy RX

#[inline]
pub(crate) fn bump_ud(next_ud: &mut u64) -> u64 {
    let ud = *next_ud;
    *next_ud = ud.wrapping_add(1);
    ud
}

pub(crate) fn submit_checked(sys: &mut SystemRing, sqe: Sqe) -> Result<Cqe, i64> {
    let cqe = sys.submit_sync(sqe)?;
    if cqe.result < 0 {
        Err(cqe.result)
    } else {
        Ok(cqe)
    }
}

// ---------------------------------------------------------------------------
// Root Supervisor Entrypoint
// ---------------------------------------------------------------------------

static INIT_BOOT_PTR: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static INIT_TOPPLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    INIT_BOOT_PTR.store(boot_ptr, core::sync::atomic::Ordering::Release);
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

    // Query boot_mode (0 = CI test suite, 1 = interactive shell, 2 = bench, 3 = live GUI).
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
    } else if boot_mode == 2 {
        run_bench_mode(sys, slab, next_ud, archive)
    } else if boot_mode == 3 {
        let mut host = InitShellHost::new(boot, sys, slab, next_ud, archive);
        host.autostart_boot_tree_services();
        host.run_gui_mode()
    } else {
        let mut suite = TestSuite::with_next_ud(boot, sys, slab, next_ud);
        run_all_tests(&mut suite, archive);
        suite.finish()
    }
}

struct BenchProcIo<'a> {
    console_slab: cairn_test::SlabView,
    archive: TarArchive<'a>,
}

impl proc_host::ProcIo for BenchProcIo<'_> {
    fn write_stdout(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bytes: &[u8],
    ) -> Result<usize, i64> {
        use core::fmt::Write as _;
        if let Ok(s) = core::str::from_utf8(bytes) {
            let mut console = cairn_test::Console::new(sys, self.console_slab, next_ud);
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
    ) -> Result<alloc::vec::Vec<u8>, i64> {
        let bytes = self
            .archive
            .find(name)
            .ok_or(cairn_test::errno::ERR_INVAL)?;
        Ok(bytes.to_vec())
    }

    fn store_put(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
        _data: &[u8],
    ) -> Result<(), i64> {
        Err(cairn_test::errno::ERR_NOSYS)
    }

    fn fs_read(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        path: &str,
        max_len: usize,
    ) -> Result<alloc::vec::Vec<u8>, i64> {
        let trimmed = path.trim_start_matches('/');
        let bytes = self
            .archive
            .find(trimmed)
            .ok_or(cairn_test::errno::ERR_INVAL)?;
        let n = bytes.len().min(max_len);
        Ok(bytes[..n].to_vec())
    }

    fn fs_write(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _path: &str,
        _data: &[u8],
    ) -> Result<(), i64> {
        Err(cairn_test::errno::ERR_NOSYS)
    }
}

fn run_bench_mode(
    mut sys: SystemRing,
    slab: cairn_test::SlabView,
    mut next_ud: u64,
    archive: TarArchive<'static>,
) -> ! {
    use core::fmt::Write as _;
    let bench_quota = cairn_test::CapId(135);
    let mut io = BenchProcIo {
        console_slab: slab,
        archive,
    };

    // Single-program fast-launch hook (`just run-app <pkg>`): if `initrd.tar` contains
    // `run.cmd`, execute that exact program + argv and immediately shut down with its exit code.
    if let Some(cmd_bytes) = archive.find("run.cmd") {
        let mut shutdown_code: u32 = 1;
        if let Ok(cmd_text) = core::str::from_utf8(cmd_bytes) {
            let line = cmd_text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
                .unwrap_or("");
            let tokens: alloc::vec::Vec<&str> = line.split_whitespace().collect();
            if let Some(&prog) = tokens.first() {
                let stem = prog.strip_suffix(".elf").unwrap_or(prog);
                let with_ext = alloc::format!("{stem}.elf");
                let elf_opt = archive
                    .find(prog)
                    .or_else(|| archive.find(stem))
                    .or_else(|| archive.find(&with_ext));
                match elf_opt {
                    Some(elf) => {
                        let tier = match stem {
                            "dmesg" | "lspci" | "top" => cairn_test::TrustTier::System,
                            _ => cairn_test::TrustTier::User,
                        };
                        let argv: &[&str] = if cairn_std::elf::cairn_abi_layer(elf)
                            == cairn_std::elf::CairnAbiLayer::CompatL1
                        {
                            &tokens[..]
                        } else {
                            &tokens[1..]
                        };
                        match proc_host::run_proc_program(
                            &mut sys,
                            &mut next_ud,
                            elf,
                            argv,
                            &[],
                            bench_quota,
                            tier,
                            false,
                            &mut io,
                        ) {
                            Ok(res) => {
                                if res.faulted {
                                    let summary = proc_host::format_crash_summary(prog, elf, &res);
                                    let mut console =
                                        cairn_test::Console::new(&mut sys, slab, &mut next_ud);
                                    let _ = writeln!(console, "{summary}");
                                    console.flush();
                                    shutdown_code = 1;
                                } else if res.timed_out {
                                    let mut console =
                                        cairn_test::Console::new(&mut sys, slab, &mut next_ud);
                                    let _ = writeln!(console, "[run] {prog} timed out");
                                    console.flush();
                                    shutdown_code = 1;
                                } else if res.exit_code == 0 {
                                    shutdown_code = 0;
                                } else if res.exit_code > 0 {
                                    shutdown_code = (res.exit_code as u64).min(255) as u32;
                                } else {
                                    shutdown_code = 1;
                                }
                            }
                            Err(e) => {
                                let mut console =
                                    cairn_test::Console::new(&mut sys, slab, &mut next_ud);
                                let _ = writeln!(console, "[run] {prog} spawn error: {e}");
                                console.flush();
                            }
                        }
                    }
                    None => {
                        let mut console = cairn_test::Console::new(&mut sys, slab, &mut next_ud);
                        let _ = writeln!(console, "[run] missing initrd entry: {prog}");
                        console.flush();
                    }
                }
            }
        }
        let _ = submit_checked(
            &mut sys,
            cairn_test::sqe_system_shutdown(shutdown_code, bump_ud(&mut next_ud)),
        );
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }

    for (name, argv) in [
        ("bench", &["bench"][..]),
        ("bench-l1", &["bench-l1", "L1"][..]),
        ("linux-emu", &["linux-emu", "bench-linux", "L2"][..]),
    ] {
        match archive.find(name) {
            Some(elf) => {
                match proc_host::run_proc_program(
                    &mut sys,
                    &mut next_ud,
                    elf,
                    argv,
                    &[],
                    bench_quota,
                    cairn_test::TrustTier::User,
                    false,
                    &mut io,
                ) {
                    Ok(res) if res.faulted => {
                        let summary = proc_host::format_crash_summary(name, elf, &res);
                        let mut console = cairn_test::Console::new(&mut sys, slab, &mut next_ud);
                        let _ = writeln!(console, "{summary}");
                        console.flush();
                    }
                    Ok(res) if res.exit_code != 0 || res.timed_out => {
                        let mut console = cairn_test::Console::new(&mut sys, slab, &mut next_ud);
                        let _ = writeln!(
                            console,
                            "[bench] {name} finished exit={} faulted={} timed_out={}",
                            res.exit_code, res.faulted, res.timed_out
                        );
                        console.flush();
                    }
                    Err(e) => {
                        let mut console = cairn_test::Console::new(&mut sys, slab, &mut next_ud);
                        let _ = writeln!(console, "[bench] {name} spawn error: {e}");
                        console.flush();
                    }
                    Ok(_) => {}
                }
            }
            None => {
                let mut console = cairn_test::Console::new(&mut sys, slab, &mut next_ud);
                let _ = writeln!(console, "[bench] missing initrd entry: {name}");
                console.flush();
            }
        }
    }

    {
        let mut console = cairn_test::Console::new(&mut sys, slab, &mut next_ud);
        let _ = writeln!(console, "[BENCH-DONE]");
        console.flush();
    }
    let _ = submit_checked(
        &mut sys,
        cairn_test::sqe_system_shutdown(0, bump_ud(&mut next_ud)),
    );
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

/// Safely captures up to `out.len()` userspace frame-pointer return addresses in `init`.
#[inline(never)]
pub(crate) fn capture_init_backtrace(out: &mut [u64]) -> usize {
    let mut fp: u64;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mov {}, x29", out(reg) fp, options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("mv {}, s0", out(reg) fp, options(nomem, nostack, preserves_flags));
    }

    let mut count = 0usize;
    let mut cur_fp = fp;
    while count < out.len() {
        if cur_fp < 0x10000 || (cur_fp & 7) != 0 || cur_fp >= 0x0000_8000_0000_0000 {
            break;
        }
        #[cfg(target_arch = "riscv64")]
        let (prev_fp_va, ret_va) = match (cur_fp.checked_sub(16), cur_fp.checked_sub(8)) {
            (Some(p), Some(r)) if p >= 0x10000 => (p, r),
            _ => break,
        };
        #[cfg(not(target_arch = "riscv64"))]
        let (prev_fp_va, ret_va) = match cur_fp.checked_add(8) {
            Some(r) => (cur_fp, r),
            None => break,
        };
        let (prev_fp, ret_pc) = unsafe {
            (
                core::ptr::read_volatile(prev_fp_va as *const u64),
                core::ptr::read_volatile(ret_va as *const u64),
            )
        };
        if ret_pc < 0x1000 || ret_pc >= 0x0000_8000_0000_0000 {
            break;
        }
        out[count] = ret_pc;
        count += 1;
        if prev_fp <= cur_fp || prev_fp.saturating_sub(cur_fp) > 128 * 1024 {
            break;
        }
        cur_fp = prev_fp;
    }
    count
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    use core::fmt::Write as _;
    if !INIT_TOPPLED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        let bp = INIT_BOOT_PTR.load(core::sync::atomic::Ordering::Acquire);
        if bp != 0 {
            let boot = unsafe { UserBootstrap::from_entry_arg(bp) };
            let mut sys = unsafe { boot.system_ring() };
            let slab = unsafe { boot.slab_view() };
            let mut ud = 0xDEAD_0000_0000_0001u64;
            let mut console = cairn_test::Console::new(&mut sys, slab, &mut ud);
            let _ = writeln!(console, "");
            let _ = writeln!(
                console,
                "\x1b[1;31m========================================================================\x1b[0m"
            );
            let _ = writeln!(
                console,
                "\x1b[1;37;41m  !! CAIRN TOPPLED !!  \x1b[0m  \x1b[1;33mRoot supervisor (init) encountered a fatal panic\x1b[0m"
            );
            let _ = writeln!(
                console,
                "\x1b[1;31m========================================================================\x1b[0m"
            );
            let _ = writeln!(console, "                                      \x1b[1;31m*\x1b[0m \x1b[1;33m.\x1b[0m");
            let _ = writeln!(console, "                 \x1b[1;33m.-\"\"\"-.\x1b[0m           \x1b[1;31m*bonk!*\x1b[0m");
            let _ = writeln!(console, "                \x1b[1;33m/ \x1b[1;31mx   x\x1b[1;33m \\\x1b[0m        \x1b[1;36m. '\x1b[0m  \x1b[33m\\\x1b[0m");
            let _ = writeln!(console, "                \x1b[1;33m\\   \x1b[1;37m^\x1b[1;33m   /\x1b[0m     \x1b[1;36m. '\x1b[0m");
            let _ = writeln!(console, "           \x1b[37m.-----\x1b[1;33m'-...-'\x1b[37m----.\x1b[0m        \x1b[36m/\\\x1b[0m");
            let _ = writeln!(console, "         \x1b[37m.'   \x1b[1;36m[CAIRN-OS]\x1b[37m    '.\x1b[0m     \x1b[36m/  \\\x1b[0m");
            let _ = writeln!(console, "       \x1b[90m.'\x1b[37m   .-------------.   \x1b[90m'.\x1b[0m     \x1b[1;33m.---.\x1b[0m");
            let _ = writeln!(console, "      \x1b[90m/   .'  \x1b[36m~ ~ ~ ~ ~ ~\x1b[90m  '.   \\\x1b[0m   \x1b[33m( \x1b[1;37mo\x1b[33m )\x1b[0m  \x1b[90m.  .\x1b[0m");
            let _ = writeln!(console, "     \x1b[90m/__/_____________________\\__\\\x1b[0m   \x1b[33m'---'\x1b[0m   \x1b[37m(o)\x1b[0m");
            let _ = writeln!(console, "   \x1b[1;34m~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\x1b[0m");
            if let Some(loc) = info.location() {
                let _ = writeln!(
                    console,
                    "  \x1b[1mWhere  :\x1b[0m \x1b[33m{}:{}:{}\x1b[0m",
                    loc.file(),
                    loc.line(),
                    loc.column()
                );
            }
            let _ = writeln!(console, "  \x1b[1mDetail :\x1b[0m {}", info.message());
            let mut bt = [0u64; 10];
            let bt_len = capture_init_backtrace(&mut bt);
            let _ = writeln!(console, "  \x1b[1;36mStack  :\x1b[0m \x1b[2m(init supervisor frame-pointer backtrace)\x1b[0m");
            for (i, &pc) in bt[..bt_len].iter().enumerate() {
                let _ = writeln!(console, "           \x1b[1;33m#{i:02}\x1b[0m  \x1b[37m{pc:#018x}\x1b[0m");
            }
            let _ = writeln!(
                console,
                "\x1b[1;31m========================================================================\x1b[0m"
            );
            console.flush();
        }
    }
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
