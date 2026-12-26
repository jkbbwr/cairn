#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process VirtIO-GPU 2D Capability Compositor & display service
//! (`fb-svc`, `cairn.fb.v1`).
//!
//! Runs as a standalone `TrustTier::System` service domain over `cairn_svc::rpc::RpcServer`:
//! - Probes VirtIO-PCI 1.0 modern 2D GPU (`0x1AF4:0x1050`) + up to two VirtIO-Input PCI
//!   devices (`0x1AF4:0x1052`, keyboard & mouse/tablet) behind isolated `IommuDomain`s.
//! - Falls back cleanly to a `640×480` in-memory software BGRX framebuffer when headless.
//! - Maintains up to 8 tiled windows with unspoofable `TrustTier`-colored borders/badges,
//!   zero-copy read-only `MemoryObject` surface blitting via `OP_MEM_MAP(va=0)`,
//!   focus-gated `POLL_INPUT` delivery in slab slot 1, and a `Ctrl+]` `[SAK ADMIN]`
//!   trusted-path top bar indicator.
//! - Preserves 100% backwards compatibility with legacy `INFO`, `CLEAR`, `FILL_RECT`,
//!   `DRAW_TEXT`, `FLUSH`, `SVC_OP_DESCRIBE`, and `SHUTDOWN` RPCs.

extern crate alloc;

mod compositor;

use alloc::vec;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::ptr;

use cairn_abi::iommu_kind;
use cairn_gpu::{
    CTRL_DMA_LEN, Canvas, DEFAULT_FALLBACK_HEIGHT, DEFAULT_FALLBACK_WIDTH, DirtyRect,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VirtioGpuDriver,
};
use cairn_input::{INPUT_DMA_LEN, KeymapState, VirtioInputDriver};
use cairn_rt::{CapId, Cqe, PAGE_SIZE, Sqe, SystemRing, UserBootstrap, errno, opcode};
use cairn_std::DemandZeroHeap;
use cairn_svc::fb::{
    FB_INFO_SIZE, FB_SVC_PROTOCOL, FB_SVC_SHUTDOWN_MARKER, FbInfo, decode_draw_text_req,
    decode_surface_create_req, encode_fb_info, fb_op, trust_tier_from_u8, unpack_u32_pair,
};
use cairn_svc::{
    DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE, ServerAction,
    TextWriter,
};

use crate::compositor::Compositor;

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const GPU_BAR_MAP_BASE_VA: u64 = 0x0000_0000_0700_0000;
const INPUT_BAR_MAP_BASE_VA: u64 = 0x0000_0000_0800_0000;
const INPUT_BAR_DEVICE_STRIDE: u64 = 0x0000_0000_0100_0000;
const MAX_INPUT_DEVICES: usize = 2;

const CTRL_DMA_VA: u64 = 0x0000_0000_0A00_0000;
const CTRL_DMA_IOVA: u64 = 0x0000_0000_2A00_0000;
const INPUT_DMA_BASE_VA: u64 = 0x0000_0000_0A10_0000;
const INPUT_DMA_BASE_IOVA: u64 = 0x0000_0000_2A10_0000;
const INPUT_DMA_STRIDE: u64 = 0x0000_0000_0010_0000;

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
    inputs: Vec<VirtioInputDriver>,
    keymap: KeymapState,
    compositor: Compositor,
    next_ud: u64,
    flushes: u64,
    requests_served: u64,
}

impl FbState {
    fn poll_hardware_inputs(&mut self) {
        if self.inputs.is_empty() {
            return;
        }
        let Some(be) = self.backend.as_ref() else {
            return;
        };
        let info = be.info();
        let mut chrome_dirty = false;
        for drv in &mut self.inputs {
            while let Some(ev) = drv.poll_event_with(&mut self.keymap) {
                if self
                    .compositor
                    .handle_input_event(ev, info.width, info.height)
                {
                    chrome_dirty = true;
                }
            }
        }
        if chrome_dirty {
            if let Some(be) = self.backend.as_mut() {
                let mut canvas = be.canvas_mut();
                self.compositor.redraw_chrome(&mut canvas);
                if be.present().is_ok() {
                    self.flushes = self.flushes.saturating_add(1);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_describe(
    dst: &mut [u8],
    info: FbInfo,
    backend_label: &str,
    iommu: u32,
    input_count: usize,
    surface_count: usize,
    focused_surface: Option<u32>,
    sak_active: bool,
    flushes: u64,
    requests_served: u64,
) -> usize {
    let mut w = TextWriter::new(dst);
    w.write_str("service  : fb-svc (Capability Compositor)\n");
    w.write_str("protocol : ");
    w.write_str(FB_SVC_PROTOCOL);
    w.write_str(
        "\nops      : INFO(1) CLEAR(2) FILL_RECT(3) DRAW_TEXT(4) FLUSH(5) SHUTDOWN(6) SURFACE_CREATE(7) SURFACE_ATTACH_MEM(8) SURFACE_PRESENT(9) SURFACE_DESTROY(10) POLL_INPUT(11) SET_FOCUS(12) DESCRIBE(65535)\n",
    );
    w.write_str("backend  : ");
    w.write_str(backend_label);
    w.write_str("\nmode     : ");
    w.write_u64(info.width as u64);
    w.write_str("x");
    w.write_u64(info.height as u64);
    w.write_str(" BGRX8888\niommu    : ");
    w.write_str(iommu_name(iommu));
    w.write_str("\ninputs   : ");
    w.write_u64(input_count as u64);
    w.write_str("\nsurfaces : ");
    w.write_u64(surface_count as u64);
    w.write_str("\nfocus    : ");
    match focused_surface {
        Some(id) => w.write_u64(id as u64),
        None => w.write_str("none"),
    }
    w.write_str("\nsak      : ");
    w.write_str(if sak_active { "ACTIVE" } else { "off" });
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

fn prefault_pages(base_va: u64, byte_len: u64) {
    let pages = (byte_len / PAGE_SIZE as u64) as usize;
    for page in 0..pages {
        unsafe {
            ptr::write_volatile((base_va + (page * PAGE_SIZE) as u64) as *mut u64, 0);
        }
    }
}

fn probe_input_devices(sys: &mut SystemRing, next_ud: &mut u64) -> Vec<VirtioInputDriver> {
    let mut drivers = Vec::new();
    let total = VirtioInputDriver::count_input_devices(sys, next_ud).min(MAX_INPUT_DEVICES);
    for ord in 0..total {
        let dma_va = INPUT_DMA_BASE_VA + (ord as u64) * INPUT_DMA_STRIDE;
        let dma_iova = INPUT_DMA_BASE_IOVA + (ord as u64) * INPUT_DMA_STRIDE;
        let bar_va = INPUT_BAR_MAP_BASE_VA + (ord as u64) * INPUT_BAR_DEVICE_STRIDE;
        if add_anon_range(sys, next_ud, dma_va, INPUT_DMA_LEN).is_err() {
            continue;
        }
        prefault_pages(dma_va, INPUT_DMA_LEN);
        if let Ok(drv) =
            VirtioInputDriver::probe_nth(sys, next_ud, ord, bar_va, dma_va, dma_iova)
        {
            drivers.push(drv);
        }
    }
    drivers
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

    // 1. Initialize demand-zero heap (used for compositor tables & software framebuffer fallback).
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

    // 2. Register demand-zero DMA regions and probe VirtIO-GPU 2D PCI device.
    let mut gpu_backend = None;
    if add_anon_range(&mut sys, &mut next_ud, CTRL_DMA_VA, CTRL_DMA_LEN).is_ok()
        && add_anon_range(&mut sys, &mut next_ud, FB_DMA_VA, FB_MAX_BYTES as u64).is_ok()
    {
        prefault_pages(CTRL_DMA_VA, CTRL_DMA_LEN);
        if let Ok(drv) = VirtioGpuDriver::probe_and_init(
            &mut sys,
            &mut next_ud,
            GPU_BAR_MAP_BASE_VA,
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

    // 3. Probe VirtIO-Input PCI devices (keyboard + mouse/tablet) if attached.
    let inputs = probe_input_devices(&mut sys, &mut next_ud);

    // 4. Initialize the Capability Compositor and render the initial frame + top bar.
    let info = backend.info();
    let compositor = Compositor::new(CapId(boot.cap_endpoint_cap), info.width, info.height);
    let label = backend.label();
    {
        let mut canvas = backend.canvas_mut();
        compositor.redraw_all(&mut canvas, label);
    }
    let initial_flushes = if backend.present().is_ok() { 1 } else { 0 };

    let mut state = FbState {
        backend: Some(backend),
        inputs,
        keymap: KeymapState::new(),
        compositor,
        next_ud,
        flushes: initial_flushes,
        requests_served: 0,
    };

    server.run_loop::<DEFAULT_MAX_BATCH, FbState>(
        &mut sys,
        active_bitmap,
        &mut state,
        |_st, _idx| {},
        |st, _sys| st.poll_hardware_inputs(),
        |sqe, slab, inflight| match sqe.opcode {
            fb_op::INFO => {
                if (sqe.len as usize) < FB_INFO_SIZE {
                    errno::ERR_INVAL
                } else {
                    RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                }
            }
            fb_op::DRAW_TEXT | fb_op::SURFACE_CREATE | fb_op::POLL_INPUT => {
                RpcServer::acquire_slab_range(slab, inflight, sqe, true)
            }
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

                fb_op::SURFACE_CREATE => {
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
                            Some(src) => match decode_surface_create_req(src) {
                                Some(req) => match st.backend.as_mut() {
                                    Some(be) => {
                                        let info = be.info();
                                        let tier = trust_tier_from_u8(req.trust_tier);
                                        match st.compositor.create_surface(
                                            req.width,
                                            req.height,
                                            tier,
                                            req.title,
                                            info.width,
                                            info.height,
                                        ) {
                                            Ok(sid) => {
                                                let label = be.label();
                                                {
                                                    let mut canvas = be.canvas_mut();
                                                    st.compositor.redraw_all(&mut canvas, label);
                                                }
                                                if be.present().is_ok() {
                                                    st.flushes = st.flushes.saturating_add(1);
                                                }
                                                sid as i64
                                            }
                                            Err(e) => e,
                                        }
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

                fb_op::SURFACE_ATTACH_MEM => {
                    let surface_id = sqe.args[0] as u32;
                    let (w, h) = unpack_u32_pair(sqe.args[1]);
                    let token = sqe.args[2];
                    let res = match st.compositor.attach_surface_mem(
                        sys,
                        &mut st.next_ud,
                        surface_id,
                        w,
                        h,
                        sqe.cap_or_grant,
                        token,
                    ) {
                        Ok(()) => errno::OK,
                        Err(e) => e,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }

                fb_op::SURFACE_PRESENT => {
                    let surface_id = sqe.args[0] as u32;
                    let (dx, dy) = unpack_u32_pair(sqe.args[1]);
                    let (dw, dh) = unpack_u32_pair(sqe.args[2]);
                    let res = match st.backend.as_mut() {
                        Some(be) => {
                            let blit_res = {
                                let mut canvas = be.canvas_mut();
                                st.compositor.present_surface_dirty(
                                    &mut canvas,
                                    surface_id,
                                    dx,
                                    dy,
                                    dw,
                                    dh,
                                )
                            };
                            match blit_res {
                                Ok(()) => match be.present() {
                                    Ok(()) => {
                                        st.flushes = st.flushes.saturating_add(1);
                                        errno::OK
                                    }
                                    Err(e) => e,
                                },
                                Err(e) => e,
                            }
                        }
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }

                fb_op::SURFACE_DESTROY => {
                    let surface_id = sqe.args[0] as u32;
                    let res = match st.backend.as_mut() {
                        Some(be) => {
                            let info = be.info();
                            match st.compositor.destroy_surface(
                                sys,
                                &mut st.next_ud,
                                surface_id,
                                info.width,
                                info.height,
                            ) {
                                Ok(()) => {
                                    let label = be.label();
                                    {
                                        let mut canvas = be.canvas_mut();
                                        st.compositor.redraw_all(&mut canvas, label);
                                    }
                                    if be.present().is_ok() {
                                        st.flushes = st.flushes.saturating_add(1);
                                    }
                                    errno::OK
                                }
                                Err(e) => e,
                            }
                        }
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }

                fb_op::POLL_INPUT => {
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
                        st.poll_hardware_inputs();
                        let surface_id = sqe.args[0] as u32;
                        let result = match srv.slab_mut().slot_slice_mut(
                            sqe.slot_idx,
                            sqe.slab_offset,
                            sqe.len,
                        ) {
                            Some(dst) => {
                                st.compositor.drain_focused_input(surface_id, dst) as i64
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

                fb_op::SET_FOCUS => {
                    let surface_id = sqe.args[0] as u32;
                    let res = match st.compositor.set_focus(surface_id) {
                        Ok(()) => {
                            if let Some(be) = st.backend.as_mut() {
                                {
                                    let mut canvas = be.canvas_mut();
                                    st.compositor.redraw_chrome(&mut canvas);
                                }
                                if be.present().is_ok() {
                                    st.flushes = st.flushes.saturating_add(1);
                                }
                            }
                            errno::OK
                        }
                        Err(e) => e,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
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
                    let input_count = st.inputs.len();
                    let surface_count = st.compositor.surface_count();
                    let focused_surface = st.compositor.focused_surface_id();
                    let sak_active = st.compositor.sak_active();
                    let flushes = st.flushes;
                    let reqs = st.requests_served;
                    srv.handle_describe(&sqe, err, DEFAULT_DESCRIBE_MAX_LEN, |dst| {
                        write_describe(
                            dst,
                            info,
                            label,
                            kind,
                            input_count,
                            surface_count,
                            focused_surface,
                            sak_active,
                            flushes,
                            reqs,
                        )
                    })
                }

                fb_op::SHUTDOWN => {
                    is_shutdown = true;
                    st.compositor.destroy_all(sys, &mut st.next_ud);
                    for drv in st.inputs.drain(..) {
                        let _ = drv.shutdown_and_unmap(sys, &mut st.next_ud);
                    }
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
