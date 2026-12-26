#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Cairn OS isolated out-of-process VirtIO-GPU 2D Capability Compositor & display service
//! (`fb-svc`, `cairn.fb.v1`).
//!
//! Runs as a standalone `TrustTier::System` service domain over `cairn_svc::rpc::RpcServer`:
//! - Probes VirtIO-PCI 1.0 modern 2D GPU (`0x1AF4:0x1050`) + up to two VirtIO-Input PCI
//!   devices (`0x1AF4:0x1052`, keyboard & mouse/tablet) behind isolated `IommuDomain`s.
//! - Maps Ring-0's read-only `SystemTelemetryPage` (`OP_SYS_TELEMETRY_MAP(0)`) and
//!   `ClockVdsoPage` (`OP_CLOCK_VDSO_MAP(0)`) at startup for zero-syscall live CPU/RAM/clock
//!   status bar meters and the toggleable `260px` right-hand Dashboard Drawer.
//! - Enforces unspoofable `TrustTier` chrome (clamping unprivileged `SURFACE_CREATE` to
//!   `>= TrustTier::User`), gates legacy raw-FB RPCs against drawing over the `32px` top bar
//!   or active managed surfaces, provides focus-gated 4 KiB clipboard (`CLIPBOARD_SET`/
//!   `CLIPBOARD_GET`), emits `INPUT_EVENT_RESIZE` on `retile()`, and suspends non-admin input
//!   when `Ctrl+]` `[SAK ADMIN]` is active.
//! - Uses periodic 50 ms `OP_WAIT_ANY` wakeups so VirtIO-Input events, mouse cursor movement,
//!   and live status bar telemetry/clock widgets update smoothly even with no client RPCs.

extern crate alloc;

mod compositor;

use alloc::vec;
use alloc::vec::Vec;
#[cfg(not(test))]
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::Ordering;

use cairn_abi::{
    CLOCK_VDSO_MAGIC, ClockVdsoPage, MAX_TELEMETRY_CPUS, SystemTelemetryPage, iommu_kind,
};
use cairn_gpu::{
    CTRL_DMA_LEN, Canvas, DEFAULT_FALLBACK_HEIGHT, DEFAULT_FALLBACK_WIDTH, DirtyRect,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VirtioGpuDriver,
};
use cairn_input::{INPUT_DMA_LEN, KeymapState, VirtioInputDriver};
use cairn_rt::{
    CapId, Cqe, PAGE_SIZE, Sqe, SystemRing, UserBootstrap, errno, opcode, sqe_clock_vdso_map,
};
#[cfg(not(test))]
use cairn_std::DemandZeroHeap;
use cairn_svc::fb::{
    FB_INFO_SIZE, FB_SVC_PROTOCOL, FB_SVC_SHUTDOWN_MARKER, FbInfo, MAX_CLIPBOARD_BYTES,
    decode_draw_text_req, decode_surface_create_req, encode_fb_info, fb_op, pack_u32_pair,
    trust_tier_from_u8, unpack_u32_pair,
};
use cairn_svc::{
    DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE, ServerAction,
    TextWriter,
};

use crate::compositor::{Compositor, LiveTelemetry, MAX_SURFACES, TOP_BAR_HEIGHT};

#[cfg(not(test))]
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
const FB_MAX_BYTES: usize = 16 * 1024 * 1024;
#[cfg(not(test))]
const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
#[cfg(not(test))]
const HEAP_SIZE_BYTES: usize = 24 * 1024 * 1024;

const SYS_UD_DOORBELL_BASE: u64 = 0xFB10_0000_0000_0000;
#[cfg(not(test))]
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0C00;

/// Periodic `OP_WAIT_ANY` wakeup horizon (`50 ms`) for smooth input & live widget refreshes.
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 50_000_000;

/// Minimum interval (`500 ms`) between live status bar / dashboard metric redraws.
const WIDGET_REFRESH_INTERVAL_NS: u64 = 500_000_000;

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

/// Samples Ring-0's mapped `SystemTelemetryPage` and `ClockVdsoPage` (with `OP_SYS_INFO(4)`
/// wall-clock seeding) to compute live per-CPU utilization, RAM usage, and `HH:MM:SS` clock.
struct TelemetrySampler {
    telemetry_va: Option<u64>,
    vdso_va: Option<u64>,
    fallback_wall_unix_secs: u64,
    fallback_wall_mono_ns: u64,
    prev_cpu_busy: [u64; MAX_TELEMETRY_CPUS],
    prev_cpu_total: [u64; MAX_TELEMETRY_CPUS],
    last_sample_mono_ns: u64,
    last_clock_sec: u64,
    tick_counter: u64,
}

impl TelemetrySampler {
    fn init(sys: &mut SystemRing, next_ud: &mut u64) -> Self {
        let telemetry_va = sys
            .submit_sync(Sqe {
                opcode: opcode::OP_SYS_TELEMETRY_MAP,
                user_data: bump_ud(next_ud),
                args: [0, 0, 0, 0],
                ..Sqe::default()
            })
            .ok()
            .and_then(|cqe| (cqe.result > 0 && cqe.aux64 != 0).then_some(cqe.aux64));

        let vdso_va = sys
            .submit_sync(sqe_clock_vdso_map(0, bump_ud(next_ud)))
            .ok()
            .and_then(|cqe| {
                if cqe.result > 0 && cqe.aux64 != 0 {
                    let page = unsafe { &*(cqe.aux64 as *const ClockVdsoPage) };
                    (page.magic == CLOCK_VDSO_MAGIC).then_some(cqe.aux64)
                } else {
                    None
                }
            });

        // Seed wall-clock Unix seconds via OP_SYS_INFO(4) (also refreshes ClockVdsoPage).
        let fallback_wall_unix_secs = sys
            .submit_sync(Sqe {
                opcode: opcode::OP_SYS_INFO,
                user_data: bump_ud(next_ud),
                args: [4, 0, 0, 0],
                ..Sqe::default()
            })
            .ok()
            .filter(|c| c.result >= 0)
            .map(|c| c.aux64)
            .unwrap_or(0);

        let mut sampler = Self {
            telemetry_va,
            vdso_va,
            fallback_wall_unix_secs,
            fallback_wall_mono_ns: 0,
            prev_cpu_busy: [0; MAX_TELEMETRY_CPUS],
            prev_cpu_total: [0; MAX_TELEMETRY_CPUS],
            last_sample_mono_ns: 0,
            last_clock_sec: u64::MAX,
            tick_counter: 0,
        };
        sampler.fallback_wall_mono_ns = sampler.read_mono_ns();
        sampler
    }

    fn read_mono_ns(&self) -> u64 {
        if let Some(va) = self.vdso_va {
            let page = unsafe { &*(va as *const ClockVdsoPage) };
            if let Some(ns) = page.read_mono_ns() {
                return ns;
            }
            let fb = page.fallback_mono_ns.load(Ordering::Acquire);
            if fb > 0 {
                return fb;
            }
        }
        if let Some(va) = self.telemetry_va {
            let page = unsafe { &*(va as *const SystemTelemetryPage) };
            return page.uptime_ns.load(Ordering::Acquire);
        }
        0
    }

    fn read_wall_unix_secs(&self, now_mono_ns: u64) -> u64 {
        if let Some(va) = self.vdso_va {
            let page = unsafe { &*(va as *const ClockVdsoPage) };
            let base_secs = page.wall_unix_secs.load(Ordering::Acquire);
            if base_secs > 0 {
                let base_mono = page.wall_mono_ns.load(Ordering::Acquire);
                let delta_s = now_mono_ns.saturating_sub(base_mono) / 1_000_000_000;
                return base_secs.saturating_add(delta_s);
            }
        }
        if self.fallback_wall_unix_secs > 0 {
            let delta_s = now_mono_ns.saturating_sub(self.fallback_wall_mono_ns) / 1_000_000_000;
            return self.fallback_wall_unix_secs.saturating_add(delta_s);
        }
        0
    }

    /// Captures a fresh [`LiveTelemetry`] snapshot if `force` is true or if >= 500 ms (or a
    /// wall-clock second boundary) has elapsed since the previous refresh.
    fn maybe_sample(&mut self, force: bool) -> Option<LiveTelemetry> {
        self.tick_counter = self.tick_counter.wrapping_add(1);
        let now_mono = self.read_mono_ns();
        let wall_secs = self.read_wall_unix_secs(now_mono);
        let display_sec = if wall_secs > 0 {
            wall_secs
        } else {
            now_mono / 1_000_000_000
        };

        let elapsed = now_mono.saturating_sub(self.last_sample_mono_ns);
        let fallback_periodic = now_mono == 0 && (self.tick_counter % 10) == 0;
        if !force
            && elapsed < WIDGET_REFRESH_INTERVAL_NS
            && display_sec == self.last_clock_sec
            && !fallback_periodic
        {
            return None;
        }

        self.last_sample_mono_ns = now_mono;
        self.last_clock_sec = display_sec;

        let mut out = LiveTelemetry {
            wall_unix_secs: wall_secs,
            uptime_ns: now_mono,
            ..LiveTelemetry::default()
        };

        if let Some(va) = self.telemetry_va {
            let page = unsafe { &*(va as *const SystemTelemetryPage) };
            let online = page.online_cpus.load(Ordering::Acquire);
            let cpu_count = (online as usize).clamp(1, MAX_TELEMETRY_CPUS);
            out.online_cpus = online.max(1);
            out.total_frames = page.total_frames.load(Ordering::Acquire);
            out.free_frames = page.free_frames.load(Ordering::Acquire);
            out.slab_frames = page.slab_frames.load(Ordering::Acquire);
            out.active_domains = page.active_domains.load(Ordering::Acquire);
            out.active_vcores = page.active_vcores.load(Ordering::Acquire);
            out.running_vcores = page.running_vcores.load(Ordering::Acquire);
            out.sqpoll_total_ops = page.sqpoll_total_ops.load(Ordering::Acquire);
            out.trap_total_count = page.trap_total_count.load(Ordering::Acquire);
            let page_uptime = page.uptime_ns.load(Ordering::Acquire);
            if page_uptime > out.uptime_ns {
                out.uptime_ns = page_uptime;
            }

            let mut ipi_sum = 0u64;
            for i in 0..cpu_count {
                let c = &page.cpus[i];
                let user = c.user_ticks.load(Ordering::Acquire);
                let kern = c.kernel_ticks.load(Ordering::Acquire);
                let sqp = c.sqpoll_ticks.load(Ordering::Acquire);
                let idle = c.idle_ticks.load(Ordering::Acquire);
                ipi_sum = ipi_sum.saturating_add(c.ipi_count.load(Ordering::Acquire));

                let busy = user.saturating_add(kern).saturating_add(sqp);
                let total = busy.saturating_add(idle);
                let d_busy = busy.saturating_sub(self.prev_cpu_busy[i]);
                let d_total = total.saturating_sub(self.prev_cpu_total[i]);
                self.prev_cpu_busy[i] = busy;
                self.prev_cpu_total[i] = total;

                let pct = if d_total > 0 {
                    ((d_busy.saturating_mul(100)) / d_total).min(100) as u8
                } else if total > 0 {
                    ((busy.saturating_mul(100)) / total).min(100) as u8
                } else {
                    0
                };
                out.cpu_util_pct[i] = pct;
            }
            out.irq_ipi_count = ipi_sum;
        }

        Some(out)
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
    telemetry: TelemetrySampler,
    next_ud: u64,
    flushes: u64,
    requests_served: u64,
}

impl FbState {
    fn poll_hardware_inputs(&mut self, sys: &mut SystemRing) {
        if self.inputs.is_empty() {
            return;
        }
        let Some(be) = self.backend.as_ref() else {
            return;
        };
        let info = be.info();
        let mut redraw_all = false;
        let mut redraw_chrome = false;
        let mut cursor_moved = false;
        let mut close_ids: Vec<u32> = Vec::new();

        for drv in &mut self.inputs {
            while let Some(ev) = drv.poll_event_with(&mut self.keymap) {
                let outcome = self
                    .compositor
                    .handle_input_event(ev, info.width, info.height);
                redraw_all |= outcome.redraw_all;
                redraw_chrome |= outcome.redraw_chrome;
                cursor_moved |= outcome.cursor_moved;
                if let Some(cid) = outcome.close_surface_id {
                    close_ids.push(cid);
                }
            }
        }

        for sid in close_ids {
            if self
                .compositor
                .destroy_surface(sys, &mut self.next_ud, sid, info.width, info.height)
                .is_ok()
            {
                redraw_all = true;
            }
        }

        if redraw_all || redraw_chrome || cursor_moved {
            if let Some(be) = self.backend.as_mut() {
                let label = be.label();
                {
                    let mut canvas = be.canvas_mut();
                    if redraw_all {
                        self.compositor.redraw_all(&mut canvas, label);
                    } else if redraw_chrome {
                        self.compositor.redraw_chrome(&mut canvas);
                    } else {
                        self.compositor.refresh_cursor(&mut canvas);
                    }
                }
                if be.present().is_ok() {
                    self.flushes = self.flushes.saturating_add(1);
                }
            }
        }
    }

    fn tick_live_widgets(&mut self) {
        let Some(snapshot) = self.telemetry.maybe_sample(false) else {
            return;
        };
        self.compositor.set_telemetry(snapshot);
        if let Some(be) = self.backend.as_mut() {
            {
                let mut canvas = be.canvas_mut();
                self.compositor.redraw_live_widgets(&mut canvas);
            }
            if be.present().is_ok() {
                self.flushes = self.flushes.saturating_add(1);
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
    workspace: u8,
    dashboard_open: bool,
    sak_active: bool,
    spawn_requests: u64,
    flushes: u64,
    requests_served: u64,
) -> usize {
    let mut w = TextWriter::new(dst);
    w.write_str("service  : fb-svc (Capability Compositor)\n");
    w.write_str("protocol : ");
    w.write_str(FB_SVC_PROTOCOL);
    w.write_str(
        "\nops      : INFO(1) CLEAR(2) FILL_RECT(3) DRAW_TEXT(4) FLUSH(5) SHUTDOWN(6) SURFACE_CREATE(7) SURFACE_ATTACH_MEM(8) SURFACE_PRESENT(9) SURFACE_DESTROY(10) POLL_INPUT(11) SET_FOCUS(12) CLIPBOARD_SET(13) CLIPBOARD_GET(14) SURFACE_RESIZE_INFO(15) TOGGLE_DASHBOARD(16) DESCRIBE(65535)\n",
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
    w.write_str("/");
    w.write_u64(MAX_SURFACES as u64);
    w.write_str("\nfocus    : ");
    match focused_surface {
        Some(id) => w.write_u64(id as u64),
        None => w.write_str("none"),
    }
    w.write_str("\nws/dash  : ");
    w.write_u64((workspace + 1) as u64);
    w.write_str(if dashboard_open { " / open" } else { " / closed" });
    w.write_str("\nsak      : ");
    w.write_str(if sak_active { "ACTIVE" } else { "off" });
    w.write_str("\nspawns   : ");
    w.write_u64(spawn_requests);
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

fn dispatch_sqe(
    st: &mut FbState,
    srv: &mut RpcServer,
    sys: &mut SystemRing,
    sqe: Sqe,
    err: i64,
) -> ServerAction {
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
                    let info = be.info();
                    match st.compositor.legacy_drawable_bounds(info.width, info.height) {
                        Some((bx, by, bw, bh)) => {
                            let mut canvas = be.canvas_mut();
                            st.compositor.begin_canvas_update(&mut canvas);
                            canvas.fill_rect(bx, by, bw, bh, sqe.args[0] as u32);
                            st.compositor.draw_top_bar(&mut canvas);
                            st.compositor.draw_dashboard_drawer(&mut canvas);
                            st.compositor.finish_canvas_update(&mut canvas);
                            errno::OK
                        }
                        None => errno::ERR_PERM,
                    }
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
                    let info = be.info();
                    match st.compositor.legacy_drawable_bounds(info.width, info.height) {
                        Some((bx, by, bw, bh)) => {
                            let x0 = x.max(bx);
                            let y0 = y.max(by);
                            let x1 = x.saturating_add(w).min(bx.saturating_add(bw));
                            let y1 = y.saturating_add(h).min(by.saturating_add(bh));
                            if x1 <= x0 || y1 <= y0 {
                                if y < TOP_BAR_HEIGHT && y.saturating_add(h) <= TOP_BAR_HEIGHT {
                                    errno::ERR_PERM
                                } else {
                                    errno::OK
                                }
                            } else {
                                let mut canvas = be.canvas_mut();
                                st.compositor.begin_canvas_update(&mut canvas);
                                canvas.fill_rect(x0, y0, x1 - x0, y1 - y0, rgb);
                                st.compositor.finish_canvas_update(&mut canvas);
                                errno::OK
                            }
                        }
                        None => errno::ERR_PERM,
                    }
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
                                let info = be.info();
                                match st.compositor.legacy_drawable_bounds(info.width, info.height)
                                {
                                    Some((_, by, bw, _)) => {
                                        if req.y < by || req.x >= bw {
                                            errno::ERR_PERM
                                        } else {
                                            let mut canvas = be.canvas_mut();
                                            st.compositor.begin_canvas_update(&mut canvas);
                                            canvas.draw_str(
                                                req.x, req.y, req.text, req.fg, req.bg,
                                            );
                                            // Re-stamp dashboard drawer if text spilled across edge.
                                            st.compositor.draw_dashboard_drawer(&mut canvas);
                                            st.compositor.finish_canvas_update(&mut canvas);
                                            errno::OK
                                        }
                                    }
                                    None => errno::ERR_PERM,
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
                st.poll_hardware_inputs(sys);
                let surface_id = sqe.args[0] as u32;
                let result = match srv.slab_mut().slot_slice_mut(
                    sqe.slot_idx,
                    sqe.slab_offset,
                    sqe.len,
                ) {
                    Some(dst) => st.compositor.drain_focused_input(surface_id, dst) as i64,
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
            let res = match st.backend.as_mut() {
                Some(be) => {
                    let info = be.info();
                    match st.compositor.set_focus(surface_id, info.width, info.height) {
                        Ok(ws_changed) => {
                            let label = be.label();
                            {
                                let mut canvas = be.canvas_mut();
                                if ws_changed {
                                    st.compositor.redraw_all(&mut canvas, label);
                                } else {
                                    st.compositor.redraw_chrome(&mut canvas);
                                }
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

        fb_op::CLIPBOARD_SET => {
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
                let surface_id = sqe.args[0] as u32;
                let result = if (sqe.len as usize) > MAX_CLIPBOARD_BYTES {
                    errno::ERR_INVAL
                } else if sqe.len == 0 {
                    match st.compositor.clipboard_set(surface_id, &[]) {
                        Ok(()) => errno::OK,
                        Err(e) => e,
                    }
                } else {
                    match srv.slab().slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                        Some(src) => match st.compositor.clipboard_set(surface_id, src) {
                            Ok(()) => errno::OK,
                            Err(e) => e,
                        },
                        None => errno::ERR_INVAL,
                    }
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

        fb_op::CLIPBOARD_GET => {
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
                let surface_id = sqe.args[0] as u32;
                let result = match srv.slab_mut().slot_slice_mut(
                    sqe.slot_idx,
                    sqe.slab_offset,
                    sqe.len,
                ) {
                    Some(dst) => match st.compositor.clipboard_get(surface_id, dst) {
                        Ok(n) => n as i64,
                        Err(e) => e,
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

        fb_op::SURFACE_RESIZE_INFO => {
            let surface_id = sqe.args[0] as u32;
            match st.compositor.surface_content_size(surface_id) {
                Ok((cw, ch)) => Cqe {
                    user_data: sqe.user_data,
                    result: errno::OK,
                    flags: 0,
                    aux32: 0,
                    aux64: pack_u32_pair(cw, ch),
                },
                Err(e) => Cqe::simple(sqe.user_data, e, 0),
            }
        }

        fb_op::TOGGLE_DASHBOARD => {
            let mode = sqe.args[0];
            let res = match st.backend.as_mut() {
                Some(be) => {
                    let info = be.info();
                    let open = st
                        .compositor
                        .set_dashboard_mode(mode, info.width, info.height);
                    let label = be.label();
                    {
                        let mut canvas = be.canvas_mut();
                        st.compositor.redraw_all(&mut canvas, label);
                    }
                    if be.present().is_ok() {
                        st.flushes = st.flushes.saturating_add(1);
                    }
                    if open { 1 } else { 0 }
                }
                None => errno::ERR_INVAL,
            };
            Cqe::simple(sqe.user_data, res, 0)
        }

        SVC_OP_DESCRIBE => {
            let (info, label, kind) = match st.backend.as_ref() {
                Some(be) => (be.info(), be.label(), be.iommu_kind()),
                None => (FbInfo::default(), "none", iommu_kind::IDENTITY_FALLBACK),
            };
            let input_count = st.inputs.len();
            let surface_count = st.compositor.surface_count();
            let focused_surface = st.compositor.focused_surface_id();
            let workspace = st.compositor.active_workspace();
            let dashboard_open = st.compositor.dashboard_open();
            let sak_active = st.compositor.sak_active();
            let spawn_requests = st.compositor.spawn_requests();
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
                    workspace,
                    dashboard_open,
                    sak_active,
                    spawn_requests,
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
}

#[cfg(not(test))]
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

    // 2. Map SystemTelemetryPage & ClockVdsoPage at startup for live status bar & dashboard.
    let mut telemetry = TelemetrySampler::init(&mut sys, &mut next_ud);

    // 3. Register demand-zero DMA regions and probe VirtIO-GPU 2D PCI device.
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

    // 4. Probe VirtIO-Input PCI devices (keyboard + mouse/tablet) if attached.
    let inputs = probe_input_devices(&mut sys, &mut next_ud);

    // 5. Initialize the Capability Compositor, capture initial telemetry, and render initial frame.
    let info = backend.info();
    let mut compositor = Compositor::new(CapId(boot.cap_endpoint_cap), info.width, info.height);
    if let Some(snap) = telemetry.maybe_sample(true) {
        compositor.set_telemetry(snap);
    }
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
        telemetry,
        next_ud,
        flushes: initial_flushes,
        requests_served: 0,
    };

    // 6. Event loop with periodic 50 ms OP_WAIT_ANY wakeups so VirtIO-Input events and
    //    live status bar clock/CPU/RAM widgets stay smooth even with zero client RPCs.
    loop {
        server.drain_wakeups(&mut sys, active_bitmap, |_idx| {});
        state.poll_hardware_inputs(&mut sys);
        state.tick_live_widgets();

        let (batch, batch_len) = server.poll_batch::<DEFAULT_MAX_BATCH>(
            |op| op == fb_op::SHUTDOWN,
            |sqe, slab, inflight| match sqe.opcode {
                fb_op::INFO => {
                    if (sqe.len as usize) < FB_INFO_SIZE {
                        errno::ERR_INVAL
                    } else {
                        RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                    }
                }
                fb_op::DRAW_TEXT
                | fb_op::SURFACE_CREATE
                | fb_op::POLL_INPUT
                | fb_op::CLIPBOARD_GET => RpcServer::acquire_slab_range(slab, inflight, sqe, true),
                fb_op::CLIPBOARD_SET => {
                    RpcServer::acquire_slab_range(slab, inflight, sqe, false)
                }
                _ => errno::OK,
            },
        );

        if batch_len > 0 {
            let mut should_shutdown = false;
            for &(sqe, err) in &batch[..batch_len] {
                let reply = match dispatch_sqe(&mut state, &mut server, &mut sys, sqe, err) {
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
            let wait_ud = bump_ud(&mut state.next_ud);
            let _ = sys.wait_any(
                [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                IDLE_WAIT_ANY_TIMEOUT_NS,
                wait_ud,
            );
        }
    }

    RpcServer::shutdown_and_park(&mut sys, FB_SVC_SHUTDOWN_MARKER)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
