#![no_std]
#![no_main]

//! Cairn OS isolated Dynamic Device Hotplug & Power Topology Service
//! (`dev-svc`, protocol `cairn.dev.v1`).
//!
//! Runs as an isolated PIE `#![no_std]` domain managing live hardware topology:
//! - Enumerates initial PCIe devices at startup via `sqe_pci_enum_info` (`OP_PCI_ENUM_INFO`)
//!   and populates [`DevEngine`] with Cairn's default driver matching rules
//! - Tracks PCI/USB/Platform/VirtIO attach/detach lifecycle, driver domain binding with
//!   double-bind prevention, and monotonic hotplug events (`POLL_EVENTS`)
//! - Tracks system AC/battery/thermal/power state and emits `ThermalWarn` above `85°C`
//! - Uses Ring-0's read-only [`ClockVdsoPage`] for zero-syscall event timestamps
//! - Uses race-free Dekker + `OP_WAIT_ANY` idle parking and universal `SVC_OP_DESCRIBE`.

extern crate alloc;

use core::panic::PanicInfo;
use core::ptr::NonNull;

use cairn_abi::{
    CLOCK_VDSO_MAGIC, CapId, ClockVdsoPage, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl,
    RingConsumer, Sqe, opcode, pci_query,
};
use cairn_rt::{SlabView, SystemRing, UserBootstrap, sqe_clock_vdso_map};
use cairn_std::DemandZeroHeap;
use cairn_svc::dev::{
    DEV_SVC_SHUTDOWN_MARKER, DevEngine, DeviceBus, dev_op, pack_pci_bdf, sqe_pci_enum_info,
};
use cairn_svc::{DEFAULT_MAX_BATCH, RpcServer, ServerAction};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 4 * 1024 * 1024;

/// Virtual address used when attaching to `CapId::BOOTSTRAP_ENDPOINT` via `OP_RING_CREATE`.
const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0400_0000;
const DEFAULT_SLAB_SLOTS: u32 = 16;

/// Maximum PCIe device indices probed via `OP_PCI_ENUM_INFO` at startup.
const MAX_PCI_DEVICES: u32 = 32;

/// Idle `OP_WAIT_ANY` wakeup horizon (`100 ms`).
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 100_000_000;

const SYS_UD_DOORBELL_BASE: u64 = 0xDE70_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0DE0;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

/// Maps Ring-0's read-only [`ClockVdsoPage`] for zero-syscall monotonic timestamps.
fn map_clock_vdso(sys: &mut SystemRing, next_ud: &mut u64) -> Option<*const ClockVdsoPage> {
    let cqe = sys
        .submit_sync(sqe_clock_vdso_map(0, bump_ud(next_ud)))
        .ok()?;
    if cqe.result < 0 || cqe.aux64 == 0 {
        return None;
    }
    let ptr = cqe.aux64 as *const ClockVdsoPage;
    // SAFETY: Ring-0 mapped a read-only, page-aligned `ClockVdsoPage` at `cqe.aux64`.
    let page = unsafe { &*ptr };
    if page.magic == CLOCK_VDSO_MAGIC {
        Some(ptr)
    } else {
        None
    }
}

/// Reads monotonic nanoseconds from `ClockVdsoPage`, falling back to a monotonic counter.
#[inline]
fn read_mono_ns(vdso: Option<*const ClockVdsoPage>, fallback_ns: &mut u64) -> u64 {
    if let Some(ptr) = vdso {
        // SAFETY: `ptr` was validated with `CLOCK_VDSO_MAGIC` and stays mapped for domain lifetime.
        if let Some(ns) = unsafe { (&*ptr).read_mono_ns() } {
            if ns > *fallback_ns {
                *fallback_ns = ns;
            }
            return *fallback_ns;
        }
    }
    *fallback_ns = fallback_ns.saturating_add(1_000);
    *fallback_ns
}

/// Enumerates initial PCIe ECAM devices from Ring-0 via `sqe_pci_enum_info` and registers
/// each discovered device into `engine` (running driver matching and emitting `Attached`).
fn enumerate_initial_pci_devices(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    vdso: Option<*const ClockVdsoPage>,
    fallback_ns: &mut u64,
    engine: &mut DevEngine,
) {
    for dev_idx in 0..MAX_PCI_DEVICES {
        let Ok(cqe) = sys.submit_sync(sqe_pci_enum_info(
            dev_idx,
            pci_query::IDENTITY,
            0,
            bump_ud(next_ud),
        )) else {
            break;
        };
        if cqe.result < 0 {
            break;
        }
        let packed_vd = cqe.result as u64;
        let vendor_id = ((packed_vd >> 16) & 0xFFFF) as u16;
        let device_id = (packed_vd & 0xFFFF) as u16;
        let bdf_irq = cqe.aux32;
        let bus = ((bdf_irq >> 16) & 0xFF) as u8;
        let dev = ((bdf_irq >> 11) & 0x1F) as u8;
        let func = ((bdf_irq >> 8) & 0x07) as u8;
        let class_code = (cqe.aux64 & 0x00FF_FFFF) as u32;
        let bdf = pack_pci_bdf(bus, dev, func);

        let now_ns = read_mono_ns(vdso, fallback_ns);
        let _ = engine.register_device(
            DeviceBus::Pci,
            vendor_id,
            device_id,
            class_code,
            bdf,
            now_ns,
        );
    }
}

/// Attaches the bootstrap SPSC consumer ring via pre-mapped `UserBootstrap` descriptors
/// or dynamically via `OP_RING_CREATE` on `CapId::BOOTSTRAP_ENDPOINT`.
fn attach_bootstrap_server(
    boot: &UserBootstrap,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Option<RpcServer> {
    if boot.peer_prod_va != 0
        && boot.peer_cons_va != 0
        && boot.peer_sq_va != 0
        && boot.peer_cq_va != 0
        && boot.peer_ring_len != 0
        && boot.slab_va != 0
        && boot.slab_slot_size != 0
    {
        return Some(
            unsafe { RpcServer::from_bootstrap(boot, 0) }.with_doorbell_tag(SYS_UD_DOORBELL_BASE),
        );
    }

    let ep_cap = if boot.cap_endpoint_cap != 0 && boot.cap_endpoint_cap != CapId::INVALID.raw() {
        CapId(boot.cap_endpoint_cap)
    } else {
        CapId::BOOTSTRAP_ENDPOINT
    };

    let ring_cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: 0,
            cap_or_grant: ep_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [BOOTSTRAP_RING_VA, 0, 0, 0], // consumer role
            ..Sqe::default()
        })
        .ok()?;
    if ring_cqe.result < 0 {
        return None;
    }

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        return None;
    }

    let cons = unsafe {
        RingConsumer::new(
            NonNull::new_unchecked(BOOTSTRAP_RING_VA as *mut ProducerControl),
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (BOOTSTRAP_RING_VA + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            DEFAULT_SLAB_SLOTS,
        )
    };
    Some(RpcServer::new(cons, slab, db_cap, 1).with_doorbell_tag(SYS_UD_DOORBELL_BASE))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut next_ud: u64 = 1;

    // 1. Initialize demand-zero heap before building device tables.
    if HEAP
        .init_via_system_ring(&mut sys, HEAP_BASE_VA, HEAP_SIZE_BYTES, bump_ud(&mut next_ud))
        .is_err()
    {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    // 2. Attach bootstrap SPSC service ring (pre-mapped or via BOOTSTRAP_ENDPOINT).
    let Some(mut server) = attach_bootstrap_server(&boot, &mut sys, &mut next_ud) else {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2);
    };

    // 3. Map Ring-0 read-only ClockVdsoPage for zero-syscall hotplug event timestamps.
    let vdso = map_clock_vdso(&mut sys, &mut next_ud);
    let mut fallback_mono_ns: u64 = 1_000_000;

    // 4. Initialize engine with default Cairn driver rules & perform initial PCIe scan.
    let mut engine = DevEngine::with_default_rules();
    enumerate_initial_pci_devices(&mut sys, &mut next_ud, vdso, &mut fallback_mono_ns, &mut engine);

    // 5. Serve `cairn.dev.v1` SPSC requests with Dekker + `OP_WAIT_ANY` idle parking.
    let is_privileged = true;
    loop {
        server.drain_wakeups(&mut sys, active_bitmap, |_| {});

        let (batch, batch_len) = server
            .poll_batch::<DEFAULT_MAX_BATCH>(|op| op == dev_op::SHUTDOWN, DevEngine::prepare_sqe);

        if batch_len > 0 {
            let mut should_shutdown = false;
            for &(sqe, err) in &batch[..batch_len] {
                let now_ns = read_mono_ns(vdso, &mut fallback_mono_ns);
                let action = engine.handle_sqe(&mut server, &sqe, err, is_privileged, now_ns);
                let reply = match action {
                    ServerAction::Reply(cqe) => cqe,
                    ServerAction::Shutdown(cqe) => {
                        should_shutdown = true;
                        cqe
                    }
                };
                server.push_cqe_retry(reply);
            }

            server.commit_and_notify(&mut sys);
            if should_shutdown {
                break;
            }
            continue;
        }

        if server.peer_mut().arm_notify_and_check_empty()
            && !active_bitmap.any_pending(server.watch_words())
        {
            let wait_ud = bump_ud(&mut next_ud);
            let _ = sys.wait_any(
                [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                IDLE_WAIT_ANY_TIMEOUT_NS,
                wait_ud,
            );
        }
    }

    RpcServer::shutdown_and_park(&mut sys, DEV_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
