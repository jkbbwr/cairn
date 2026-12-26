#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process VirtIO-GPU 2D display service (`fb-svc`, `cairn.fb.v1`).
//!
//! Runs as a standalone `TrustTier::System` service domain over `cairn_svc::rpc::RpcServer`:
//! - Probes a VirtIO-PCI 1.0 modern 2D GPU (`0x1AF4:0x1050`) behind an isolated `IommuDomain`.
//! - Falls back cleanly to an in-memory software BGRX framebuffer (`640×480`) when running
//!   headless without `-device virtio-gpu-pci`.
//! - Renders a Cairn OS display status banner on startup, serves `INFO`, `CLEAR`,
//!   `FILL_RECT`, `DRAW_TEXT`, `FLUSH`, `SVC_OP_DESCRIBE`, and `SHUTDOWN`, and unmaps
//!   hardware DMA mappings cleanly on exit.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::ptr;

use cairn_abi::iommu_kind;
use cairn_gpu::{
    CTRL_DMA_LEN, Canvas, DEFAULT_FALLBACK_HEIGHT, DEFAULT_FALLBACK_WIDTH, DirtyRect,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VirtioGpuDriver,
};
use cairn_rt::{CapId, Cqe, PAGE_SIZE, Sqe, SystemRing, UserBootstrap, errno, opcode};
use cairn_std::DemandZeroHeap;
use cairn_svc::fb::{
    FB_INFO_SIZE, FB_SVC_PROTOCOL, FB_SVC_SHUTDOWN_MARKER, FbInfo, decode_draw_text_req,
    encode_fb_info, fb_op, unpack_u32_pair,
};
use cairn_svc::{
    DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE, ServerAction,
    TextWriter,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const BAR_MAP_BASE_VA: u64 = 0x0000_0000_0700_0000;
const CTRL_DMA_VA: u64 = 0x0000_0000_0A00_0000;
const CTRL_DMA_IOVA: u64 = 0x0000_0000_2A00_0000;
const FB_DMA_VA: u64 = 0x0000_0000_0C00_0000;
const FB_DMA_IOVA: u64 = 0x0000_0000_2C00_0000;
const FB_MAX_BYTES: usize = 4 * 1024 * 1024;
const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 4 * 1024 * 1024;

const SYS_UD_DOORBELL_BASE: u64 = 0xFB10_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0C00;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

fn iommu_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "SMMUv3",
        iommu_kind::INTEL_VTD => "VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V",
        _ => "identity",
    }
}

/// Headless software fallback framebuffer when no VirtIO-GPU PCI device is present.
struct SoftwareFb {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
    dirty: Option<DirtyRect>,
}

impl SoftwareFb {
    fn new(width: u32, height: u32) -> Self {
        let len = (width as usize) * (height as usize);
        Self {
            width,
            height,
            pixels: vec![0u32; len],
            dirty: DirtyRect::new(0, 0, width, height),
        }
    }

    fn canvas_mut(&mut self) -> Canvas<'_> {
        Canvas::with_dirty_tracker(
            self.width,
            self.height,
            self.width,
            &mut self.pixels,
            &mut self.dirty,
        )
    }

    fn present(&mut self) {
        self.dirty = None;
    }
}

enum FbBackend {
    VirtioGpu(VirtioGpuDriver),
    Software(SoftwareFb),
}

impl FbBackend {
    fn info(&self) -> FbInfo {
        match self {
            Self::VirtioGpu(gpu) => FbInfo {
                width: gpu.width(),
                height: gpu.height(),
                stride: gpu.stride(),
                format: gpu.format(),
            },
            Self::Software(sw) => FbInfo {
                width: sw.width,
                height: sw.height,
                stride: sw.width,
                format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            },
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::VirtioGpu(_) => "virtio-gpu-pci (2D BGRX)",
            Self::Software(_) => "software framebuffer (headless)",
        }
    }

    fn iommu_kind(&self) -> u32 {
        match self {
            Self::VirtioGpu(gpu) => gpu.iommu_kind(),
            Self::Software(_) => iommu_kind::IDENTITY_FALLBACK,
        }
    }

    fn canvas_mut(&mut self) -> Canvas<'_> {
        match self {
            Self::VirtioGpu(gpu) => gpu.canvas_mut(),
            Self::Software(sw) => sw.canvas_mut(),
        }
    }

    fn present(&mut self) -> Result<(), i64> {
        match self {
            Self::VirtioGpu(gpu) => gpu.present(),
            Self::Software(sw) => {
                sw.present();
                Ok(())
            }
        }
    }

    fn shutdown(self, sys: &mut SystemRing, next_ud: &mut u64) -> Result<(), i64> {
        match self {
            Self::VirtioGpu(gpu) => gpu.shutdown_and_unmap(sys, next_ud),
            Self::Software(_) => Ok(()),
        }
    }
}

struct FbState {
    backend: Option<FbBackend>,
    next_ud: u64,
    flushes: u64,
    requests_served: u64,
}

fn write_describe(
    dst: &mut [u8],
    info: FbInfo,
    backend_label: &str,
    iommu: u32,
    flushes: u64,
    requests_served: u64,
) -> usize {
    let mut w = TextWriter::new(dst);
    w.write_str("service  : fb-svc\n");
    w.write_str("protocol : ");
    w.write_str(FB_SVC_PROTOCOL);
    w.write_str(
        "\nops      : INFO(1) CLEAR(2) FILL_RECT(3) DRAW_TEXT(4) FLUSH(5) SHUTDOWN(6) DESCRIBE(65535)\n",
    );
    w.write_str("backend  : ");
    w.write_str(backend_label);
    w.write_str("\nmode     : ");
    w.write_u64(info.width as u64);
    w.write_str("x");
    w.write_u64(info.height as u64);
    w.write_str(" BGRX8888\niommu    : ");
    w.write_str(iommu_name(iommu));
    w.write_str("\nflushes  : ");
    w.write_u64(flushes);
    w.write_str("\nrequests : ");
    w.write_u64(requests_served);
    w.write_str("\n");
    w.written()
}

fn add_anon_range(sys: &mut SystemRing, next_ud: &mut u64, va: u64, len: u64) -> Result<(), i64> {
    let cqe = sys.submit_sync(Sqe {
        opcode: opcode::OP_ANON_RANGE_ADD,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: bump_ud(next_ud),
        args: [va, len, 0, 0],
        ..Sqe::default()
    })?;
    if cqe.result < 0 {
        Err(cqe.result)
    } else {
        Ok(())
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, 0) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    let mut next_ud: u64 = 1;

    // 1. Initialize demand-zero heap (used if falling back to the software framebuffer).
    if HEAP
        .init_via_system_ring(
            &mut sys,
            HEAP_BASE_VA,
            HEAP_SIZE_BYTES,
            bump_ud(&mut next_ud),
        )
        .is_err()
    {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    // 2. Register demand-zero DMA regions for VirtIO-GPU controlq + scanout framebuffer.
    let mut gpu_backend = None;
    if add_anon_range(&mut sys, &mut next_ud, CTRL_DMA_VA, CTRL_DMA_LEN).is_ok()
        && add_anon_range(&mut sys, &mut next_ud, FB_DMA_VA, FB_MAX_BYTES as u64).is_ok()
    {
        // Pre-fault controlq DMA pages before OP_IOMMU_MAP.
        let ctrl_pages = (CTRL_DMA_LEN / PAGE_SIZE as u64) as usize;
        for page in 0..ctrl_pages {
            unsafe {
                ptr::write_volatile((CTRL_DMA_VA + (page * PAGE_SIZE) as u64) as *mut u64, 0);
            }
        }

        if let Ok(drv) = VirtioGpuDriver::probe_and_init(
            &mut sys,
            &mut next_ud,
            BAR_MAP_BASE_VA,
            CTRL_DMA_VA,
            CTRL_DMA_IOVA,
            FB_DMA_VA,
            FB_DMA_IOVA,
            FB_MAX_BYTES,
        ) {
            gpu_backend = Some(FbBackend::VirtioGpu(drv));
        }
    }

    let mut backend = gpu_backend.unwrap_or_else(|| {
        FbBackend::Software(SoftwareFb::new(
            DEFAULT_FALLBACK_WIDTH,
            DEFAULT_FALLBACK_HEIGHT,
        ))
    });

    // 3. Draw the Cairn OS display status banner and present the initial frame.
    let label = backend.label();
    backend.canvas_mut().draw_cairn_banner(label);
    let initial_flushes = if backend.present().is_ok() { 1 } else { 0 };

    let mut state = FbState {
        backend: Some(backend),
        next_ud,
        flushes: initial_flushes,
        requests_served: 0,
    };

    server.run_loop::<DEFAULT_MAX_BATCH, FbState>(
        &mut sys,
        active_bitmap,
        &mut state,
        |_st, _idx| {},
        |_st, _sys| {},
        |sqe, slab, inflight| match sqe.opcode {
            fb_op::INFO => {
                if (sqe.len as usize) < FB_INFO_SIZE {
                    errno::ERR_INVAL
                } else {
                    RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                }
            }
            fb_op::DRAW_TEXT => RpcServer::acquire_slab_range(slab, inflight, sqe, true),
            _ => errno::OK,
        },
        |op| op == fb_op::SHUTDOWN,
        |st, srv, sys, sqe, err| {
            let mut is_shutdown = false;
            let reply = match sqe.opcode {
                fb_op::INFO => {
                    if err != errno::OK {
                        Cqe::slab(
                            sqe.user_data,
                            err,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else {
                        let result = match st.backend.as_ref() {
                            Some(be) => {
                                let info = be.info();
                                match srv.slab_mut().slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    FB_INFO_SIZE as u32,
                                ) {
                                    Some(dst) => match encode_fb_info(&info, dst) {
                                        Some(n) => n as i64,
                                        None => errno::ERR_INVAL,
                                    },
                                    None => errno::ERR_INVAL,
                                }
                            }
                            None => errno::ERR_INVAL,
                        };
                        let _ = srv.release_slot(sqe.slot_idx);
                        Cqe::slab(
                            sqe.user_data,
                            result,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    }
                }

                fb_op::CLEAR => {
                    let result = match st.backend.as_mut() {
                        Some(be) => {
                            be.canvas_mut().clear(sqe.args[0] as u32);
                            errno::OK
                        }
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, result, 0)
                }

                fb_op::FILL_RECT => {
                    let (x, y) = unpack_u32_pair(sqe.args[0]);
                    let (w, h) = unpack_u32_pair(sqe.args[1]);
                    let rgb = sqe.args[2] as u32;
                    let result = match st.backend.as_mut() {
                        Some(be) => {
                            be.canvas_mut().fill_rect(x, y, w, h, rgb);
                            errno::OK
                        }
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, result, 0)
                }

                fb_op::DRAW_TEXT => {
                    if err != errno::OK {
                        Cqe::slab(
                            sqe.user_data,
                            err,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else {
                        let result = match srv
                            .slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        {
                            Some(src) => match decode_draw_text_req(src) {
                                Some(req) => match st.backend.as_mut() {
                                    Some(be) => {
                                        be.canvas_mut().draw_str(
                                            req.x, req.y, req.text, req.fg, req.bg,
                                        );
                                        errno::OK
                                    }
                                    None => errno::ERR_INVAL,
                                },
                                None => errno::ERR_INVAL,
                            },
                            None => errno::ERR_INVAL,
                        };
                        let _ = srv.release_slot(sqe.slot_idx);
                        Cqe::slab(
                            sqe.user_data,
                            result,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    }
                }

                fb_op::FLUSH => {
                    let result = match st.backend.as_mut() {
                        Some(be) => match be.present() {
                            Ok(()) => {
                                st.flushes = st.flushes.saturating_add(1);
                                errno::OK
                            }
                            Err(e) => e,
                        },
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, result, 0)
                }

                SVC_OP_DESCRIBE => {
                    let (info, label, kind) = match st.backend.as_ref() {
                        Some(be) => (be.info(), be.label(), be.iommu_kind()),
                        None => (
                            FbInfo::default(),
                            "none",
                            iommu_kind::IDENTITY_FALLBACK,
                        ),
                    };
                    let flushes = st.flushes;
                    let reqs = st.requests_served;
                    srv.handle_describe(&sqe, err, DEFAULT_DESCRIBE_MAX_LEN, |dst| {
                        write_describe(dst, info, label, kind, flushes, reqs)
                    })
                }

                fb_op::SHUTDOWN => {
                    is_shutdown = true;
                    let res = match st.backend.take() {
                        Some(be) => match be.shutdown(sys, &mut st.next_ud) {
                            Ok(()) => errno::OK,
                            Err(e) => e,
                        },
                        None => errno::OK,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }

                _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
            };

            st.requests_served = st.requests_served.saturating_add(1);
            if is_shutdown {
                ServerAction::Shutdown(reply)
            } else {
                ServerAction::Reply(reply)
            }
        },
    );

    RpcServer::shutdown_and_park(&mut sys, FB_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
