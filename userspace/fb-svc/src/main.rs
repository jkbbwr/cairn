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
//!   status bar meters and the toggleable `280px` right-hand Dashboard Drawer.
//! - Enforces unspoofable `TrustTier` chrome (clamping unprivileged `SURFACE_CREATE` to
//!   `>= TrustTier::User`), isolates all client rendering to zero-copy read-only `Surface`
//!   capabilities (`SURFACE_CREATE` + `SURFACE_ATTACH_MEM` + `SURFACE_PRESENT`), provides
//!   focus-gated 4 KiB clipboard (`CLIPBOARD_SET`/`CLIPBOARD_GET`), emits `INPUT_EVENT_RESIZE`
//!   on `retile()`, and suspends non-admin input when `Ctrl+]` `[SAK ADMIN]` is active.
//! - Uses periodic `OP_WAIT_ANY` wakeups (33 ms idle / 8 ms active input) so VirtIO-Input
//!   events, cursor movement, and status bar telemetry/clock widgets update without client RPCs.

extern crate alloc;

mod compositor;
mod png;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
#[cfg(not(test))]
use core::panic::PanicInfo;
use core::ptr;
#[cfg(test)]
use core::ptr::NonNull;
use core::sync::atomic::Ordering;

#[cfg(test)]
use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer};
use cairn_abi::{MAX_TELEMETRY_CPUS, SystemTelemetryPage, TrustTier, iommu_kind};
use cairn_gpu::{
    CTRL_DMA_LEN, Canvas, DEFAULT_FALLBACK_HEIGHT, DEFAULT_FALLBACK_WIDTH, DirtyRect,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VirtioGpuDriver,
};
use cairn_input::{INPUT_DMA_LEN, InputEvent, KeymapState, VirtioInputDriver};
use cairn_rt::{
    CapId, ClockVdso, Cqe, InflightSlotSet, PAGE_SIZE, SlabView, Sqe, SystemRing, UserBootstrap,
    bump_ud, errno, opcode,
};
#[cfg(not(test))]
use cairn_std::DemandZeroHeap;
use cairn_svc::fb::{
    FB_INFO_SIZE, FB_INPUT_EVENT_SIZE, FB_SVC_PROTOCOL, FB_SVC_SHUTDOWN_MARKER, FbInfo,
    FbInputEvent, MAX_CLIPBOARD_BYTES, MAX_FB_CLIENTS, decode_fb_input_events,
    decode_surface_create_req, encode_fb_info, fb_input_kind, fb_op, fb_spawn_app, pack_u32_pair,
    trust_tier_from_u8, unpack_u32_pair,
};
use cairn_svc::{
    ClientSlotConfig, ClientSlotTable, DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer,
    SVC_OP_DESCRIBE, ServerAction, TextWriter, WireReader, lifecycle_mailbox_from_slab,
};

use crate::compositor::{Compositor, LiveTelemetry, MAX_SURFACES};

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

// Multi-client SPSC ring/slab mapping window (`64 GiB` pool, kernel auto-allocated CapIds).
const FB_CLIENT_SLOT_CONFIG: ClientSlotConfig = ClientSlotConfig {
    ring_va_base: cairn_rt::RING_VA_POOL_BASE,
    ring_stride: cairn_rt::RING_VA_POOL_STRIDE,
    ep_cap_base: 0,
    doorbell_tag_base: SYS_UD_CLIENT_DOORBELL_BASE,
    // Attach without RING_CREATE_RESET so init's staged LaunchBlock in slot 15 remains intact.
    ring_create_flags: 0,
    default_slot_size: 0,
};

struct FbClientMeta {
    max_trust_tier: TrustTier,
    pending_cqe: Option<Cqe>,
    backpressured: bool,
    backpressured_since_ns: u64,
}

type FbClientTable = ClientSlotTable<FbClientMeta, MAX_FB_CLIENTS>;


const SYS_UD_DOORBELL_BASE: u64 = 0xFB10_0000_0000_0000;
const SYS_UD_CLIENT_DOORBELL_BASE: u64 = 0xFB20_0000_0000_0000;
#[cfg(not(test))]
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0C00;

/// Maximum queued application launch requests buffered for the supervisor.
const MAX_PENDING_SPAWNS: usize = 64;

/// Idle `OP_WAIT_ANY` wakeup horizon (`33 ms` / ~30 Hz) when no recent pointer/key activity.
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 33_000_000;

/// Active-input `OP_WAIT_ANY` wakeup horizon (`8 ms` / 125 Hz) while pointer/keyboard is active.
const ACTIVE_INPUT_TIMEOUT_NS: u64 = 8_000_000;

/// Duration (`250 ms`) after the latest input event to keep 125 Hz input responsiveness.
const ACTIVE_INPUT_WINDOW_NS: u64 = 250_000_000;

/// Minimum interval (`500 ms`) between live status bar / dashboard metric redraws.
const WIDGET_REFRESH_INTERVAL_NS: u64 = 500_000_000;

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
    clock: ClockVdso,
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

        let clock = ClockVdso::map(sys, next_ud);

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
            clock,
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
        if let Some(ns) = self.clock.try_mono_ns() {
            return ns;
        }
        if let Some(fb) = self.clock.kernel_fallback_mono_ns() {
            return fb;
        }
        if let Some(va) = self.telemetry_va {
            let page = unsafe { &*(va as *const SystemTelemetryPage) };
            return page.uptime_ns.load(Ordering::Acquire);
        }
        0
    }

    fn read_wall_unix_secs(&self, now_mono_ns: u64) -> u64 {
        if let Some(secs) = self.clock.wall_unix_secs(now_mono_ns) {
            return secs;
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
                let prev_total = self.prev_cpu_total[i];
                let d_busy = busy.saturating_sub(self.prev_cpu_busy[i]);
                let d_total = total.saturating_sub(prev_total);
                self.prev_cpu_busy[i] = busy;
                self.prev_cpu_total[i] = total;

                let pct = if d_total > 0 {
                    ((d_busy.saturating_mul(100)) / d_total).min(100) as u8
                } else if prev_total > 0 {
                    // Core remained parked in WFI for the entire sample interval (0% busy).
                    0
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

/// Identifies the RPC channel that submitted an SQE to `fb-svc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientOrigin {
    /// Privileged root supervisor control channel.
    Supervisor,
    /// Independent GUI client domain connected on multi-client slot `0..MAX_FB_CLIENTS`.
    Client {
        slot: usize,
        endpoint_cap: CapId,
        max_trust_tier: TrustTier,
    },
}

impl ClientOrigin {
    #[inline]
    const fn is_supervisor(self) -> bool {
        matches!(self, Self::Supervisor)
    }

    #[inline]
    const fn owner_slot(self) -> Option<usize> {
        match self {
            Self::Supervisor => None,
            Self::Client { slot, .. } => Some(slot),
        }
    }

    #[inline]
    const fn max_trust_tier(self) -> TrustTier {
        match self {
            Self::Supervisor => TrustTier::User,
            Self::Client { max_trust_tier, .. } => max_trust_tier,
        }
    }

    #[inline]
    const fn can_query_domains(self) -> bool {
        match self {
            Self::Supervisor => true,
            Self::Client { max_trust_tier, .. } => {
                matches!(max_trust_tier, TrustTier::Kernel | TrustTier::System)
            }
        }
    }

    #[inline]
    const fn can_inject_input(self) -> bool {
        match self {
            Self::Supervisor => true,
            Self::Client { max_trust_tier, .. } => {
                matches!(max_trust_tier, TrustTier::Kernel | TrustTier::System)
            }
        }
    }
}

/// Converts a wire [`FbInputEvent`] injected via [`fb_op::INJECT_INPUT`] into a canonical
/// [`cairn_input::InputEvent`] for the compositor's unified input pipeline.
#[inline]
fn fb_input_event_to_input_event(ev: FbInputEvent) -> Option<InputEvent> {
    match ev.kind {
        fb_input_kind::KEY => Some(InputEvent::Key {
            code: ev.code as u16,
            ascii: ev.ascii(),
            pressed: ev.pressed(),
            ctrl: ev.ctrl(),
            shift: ev.shift(),
            alt: ev.alt(),
        }),
        fb_input_kind::POINTER_MOVE => Some(InputEvent::PointerMove {
            x: ev.x,
            y: ev.y,
            abs: ev.is_abs(),
        }),
        fb_input_kind::POINTER_BUTTON => Some(InputEvent::PointerButton {
            button: ev.ascii_or_btn,
            pressed: ev.pressed(),
        }),
        fb_input_kind::POINTER_SCROLL => Some(InputEvent::PointerScroll { dy: ev.y }),
        fb_input_kind::SAK_TOGGLE => Some(InputEvent::SakToggle),
        _ => None,
    }
}

struct FbState {
    backend: Option<FbBackend>,
    inputs: Vec<VirtioInputDriver>,
    keymap: KeymapState,
    compositor: Compositor,
    telemetry: TelemetrySampler,
    supervisor_ep_cap: CapId,
    pending_spawns: VecDeque<(u32, Option<String>)>,
    closed_client_mask: u32,
    active_client_mask: u32,
    published_domains: Vec<u8>,
    pending_screenshot: Option<Vec<u8>>,
    toppled: bool,
    frame_dirty: bool,
    last_input_mono_ns: u64,
    next_ud: u64,
    flushes: u64,
    requests_served: u64,
}

impl FbState {
    #[inline]
    fn mark_frame_dirty(&mut self) {
        self.frame_dirty = true;
    }

    /// Flushes all accumulated dirty rectangles for this compositor turn in a single
    /// coalesced VirtIO-GPU `present()` call (no-op if nothing changed).
    fn flush_frame_if_dirty(&mut self) -> Result<(), i64> {
        if !self.frame_dirty {
            return Ok(());
        }
        let Some(be) = self.backend.as_mut() else {
            self.frame_dirty = false;
            return Ok(());
        };
        be.present()?;
        self.frame_dirty = false;
        self.flushes = self.flushes.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn current_wait_timeout_ns(&mut self) -> u64 {
        let now_ns = self.telemetry.clock.mono_ns();
        if self.last_input_mono_ns != 0
            && now_ns.saturating_sub(self.last_input_mono_ns) < ACTIVE_INPUT_WINDOW_NS
        {
            ACTIVE_INPUT_TIMEOUT_NS
        } else {
            IDLE_WAIT_ANY_TIMEOUT_NS
        }
    }
    fn queue_spawn_app_internal(&mut self, app_kind: u32, allow_sak: bool) -> Result<(), i64> {
        let allowed = app_kind == fb_spawn_app::TERM
            || app_kind == fb_spawn_app::MONITOR
            || app_kind == fb_spawn_app::CLOCK
            || app_kind == fb_spawn_app::TRACKER
            || (allow_sak
                && (app_kind == fb_spawn_app::SAK_ADMIN
                    || app_kind == fb_spawn_app::SCREENSHOT));
        if !allowed {
            return Err(errno::ERR_INVAL);
        }
        if self.pending_spawns.len() >= MAX_PENDING_SPAWNS {
            return Err(errno::ERR_BUSY);
        }
        self.pending_spawns.push_back((app_kind, None));
        Ok(())
    }

    fn queue_spawn_named(&mut self, name: String) -> Result<(), i64> {
        if name.is_empty() || name.len() > 48 {
            return Err(errno::ERR_INVAL);
        }
        if self.pending_spawns.len() >= MAX_PENDING_SPAWNS {
            return Err(errno::ERR_BUSY);
        }
        self.pending_spawns
            .push_back((fb_spawn_app::BY_NAME, Some(name)));
        Ok(())
    }

    fn apply_input_events(&mut self, sys: &mut SystemRing, events: &[InputEvent]) {
        if self.toppled || events.is_empty() {
            return;
        }
        self.last_input_mono_ns = self.telemetry.clock.mono_ns();
        let Some(be) = self.backend.as_ref() else {
            return;
        };
        let info = be.info();
        let mut redraw_all = false;
        let mut redraw_chrome = false;
        let mut cursor_moved = false;
        let mut screenshot_requested = false;
        let mut close_ids: Vec<u32> = Vec::new();
        let mut spawn_reqs: Vec<(u32, Option<String>)> = Vec::new();

        for &ev in events {
            let outcome = self
                .compositor
                .handle_input_event(ev, info.width, info.height);
            redraw_all |= outcome.redraw_all;
            redraw_chrome |= outcome.redraw_chrome;
            cursor_moved |= outcome.cursor_moved;
            screenshot_requested |= outcome.screenshot_requested;
            if let Some(cid) = outcome.close_surface_id {
                close_ids.push(cid);
            }
            if outcome.close_admin_surfaces {
                for admin_sid in self.compositor.admin_surface_ids() {
                    if !close_ids.contains(&admin_sid) {
                        close_ids.push(admin_sid);
                    }
                }
                self.pending_spawns
                    .retain(|(kind, _)| *kind != fb_spawn_app::SAK_ADMIN);
            }
            if let Some(app_name) = outcome.spawn_app_name {
                spawn_reqs.push((fb_spawn_app::BY_NAME, Some(app_name)));
            } else if let Some(app_kind) = outcome.spawn_app_kind {
                spawn_reqs.push((app_kind, None));
            }
        }

        for (app_kind, maybe_name) in spawn_reqs {
            if let Some(name) = maybe_name {
                let _ = self.queue_spawn_named(name);
            } else {
                let _ = self.queue_spawn_app_internal(app_kind, true);
            }
        }

        for sid in close_ids {
            if let Ok(closed_owner) = self.compositor.destroy_surface_for_client(
                sys,
                &mut self.next_ud,
                None,
                sid,
                info.width,
                info.height,
            ) {
                if let Some(slot) = closed_owner {
                    if slot < MAX_FB_CLIENTS {
                        self.closed_client_mask |= 1u32 << slot;
                    }
                }
                redraw_all = true;
            }
        }

        if redraw_all || redraw_chrome || cursor_moved {
            if redraw_all {
                self.compositor.validate_surfaces_mem(sys, &mut self.next_ud);
            }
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
                self.mark_frame_dirty();
            }
        }

        if screenshot_requested {
            if let Some(be) = self.backend.as_mut() {
                let png_bytes = {
                    let mut canvas = be.canvas_mut();
                    self.compositor.begin_canvas_update(&mut canvas);
                    let encoded = png::encode_bgrx_to_png(
                        canvas.pixels(),
                        canvas.width(),
                        canvas.height(),
                        canvas.stride(),
                    );
                    self.compositor.finish_canvas_update(&mut canvas);
                    encoded
                };
                if !png_bytes.is_empty() {
                    self.pending_screenshot = Some(png_bytes);
                    let _ = self.queue_spawn_app_internal(fb_spawn_app::SCREENSHOT, true);
                }
            }
        }
    }

    fn poll_hardware_inputs(&mut self, sys: &mut SystemRing) {
        if self.inputs.is_empty() || self.backend.is_none() {
            return;
        }
        let mut events: Vec<InputEvent> = Vec::new();
        for drv in &mut self.inputs {
            while let Some(ev) = drv.poll_event_with(&mut self.keymap) {
                events.push(ev);
            }
        }
        self.apply_input_events(sys, &events);
    }

    fn tick_live_widgets(&mut self, backpressured_since: &[u64; MAX_FB_CLIENTS]) {
        if self.toppled {
            return;
        }
        let now_ns = self.telemetry.read_mono_ns();
        let anr_changed = self.compositor.update_anr_states(now_ns, backpressured_since);
        let toast_expired = self.compositor.expire_toasts(now_ns);
        let mut had_snap = false;
        if let Some(snapshot) = self.telemetry.maybe_sample(false) {
            self.compositor.set_telemetry(snapshot);
            had_snap = true;
        }
        if anr_changed || toast_expired {
            if let Some(be) = self.backend.as_mut() {
                let label = be.label();
                {
                    let mut canvas = be.canvas_mut();
                    self.compositor.redraw_all(&mut canvas, label);
                }
                self.mark_frame_dirty();
            }
        } else if had_snap
            && let Some(be) = self.backend.as_mut()
        {
            {
                let mut canvas = be.canvas_mut();
                self.compositor.redraw_live_widgets(&mut canvas);
            }
            self.mark_frame_dirty();
        }
    }
}

fn attach_client_slot(
    st: &mut FbState,
    clients: &mut FbClientTable,
    sys: &mut SystemRing,
    slot: usize,
    grant_id: u32,
    escrow_seq_token: u64,
    max_trust_tier: TrustTier,
) -> Result<(), i64> {
    clients.attach_at(
        sys,
        &mut st.next_ud,
        st.supervisor_ep_cap,
        slot,
        grant_id,
        escrow_seq_token,
        0,
        |_, _, _| {
            Ok(FbClientMeta {
                max_trust_tier,
                pending_cqe: None,
                backpressured: false,
                backpressured_since_ns: 0,
            })
        },
    )?;
    st.active_client_mask |= 1u32 << slot;
    st.closed_client_mask &= !(1u32 << slot);
    Ok(())
}

fn detach_client_slot(
    st: &mut FbState,
    clients: &mut FbClientTable,
    sys: &mut SystemRing,
    slot: usize,
) -> Result<(), i64> {
    if slot >= MAX_FB_CLIENTS {
        return Err(errno::ERR_INVAL);
    }

    // Remove any surfaces still owned by this client slot and re-tile cleanly.
    if let Some(be) = st.backend.as_mut() {
        let info = be.info();
        if st
            .compositor
            .destroy_client_surfaces(sys, &mut st.next_ud, slot, info.width, info.height)
        {
            st.compositor.validate_surfaces_mem(sys, &mut st.next_ud);
            let label = be.label();
            {
                let mut canvas = be.canvas_mut();
                st.compositor.redraw_all(&mut canvas, label);
            }
            st.mark_frame_dirty();
        }
    }

    let _ = clients.detach(slot, sys, &mut st.next_ud)?;
    st.active_client_mask &= !(1u32 << slot);
    st.closed_client_mask &= !(1u32 << slot);
    Ok(())
}

fn prepare_fb_sqe(sqe: &Sqe, slab: &SlabView, inflight: &mut InflightSlotSet) -> i64 {
    match sqe.opcode {
        fb_op::INFO => {
            if (sqe.len as usize) < FB_INFO_SIZE {
                errno::ERR_INVAL
            } else {
                RpcServer::acquire_slab_range(slab, inflight, sqe, true)
            }
        }
        fb_op::SURFACE_CREATE
        | fb_op::POLL_INPUT
        | fb_op::CLIPBOARD_GET
        | fb_op::QUERY_DOMAINS
        | fb_op::READ_SCREENSHOT => RpcServer::acquire_slab_range(slab, inflight, sqe, true),
        fb_op::CLIPBOARD_SET
        | fb_op::PUBLISH_DOMAINS
        | fb_op::INJECT_INPUT
        | fb_op::PUBLISH_LAUNCHER
        | fb_op::SHOW_TOPPLE
        | fb_op::SURFACE_SET_TITLE
        | fb_op::POST_TOAST => {
            RpcServer::acquire_slab_range(slab, inflight, sqe, false)
        }
        fb_op::SPAWN_APP => {
            if sqe.args[0] as u32 == fb_spawn_app::BY_NAME {
                RpcServer::acquire_slab_range(slab, inflight, sqe, false)
            } else {
                errno::OK
            }
        }
        _ => errno::OK,
    }
}

#[allow(clippy::too_many_arguments)]
fn write_describe(
    dst: &mut [u8],
    info: FbInfo,
    backend_label: &str,
    iommu: u32,
    input_count: usize,
    active_clients: usize,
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
    w.write_str("service  : fb-svc (Multi-Client Capability Compositor)\n");
    w.write_str("protocol : ");
    w.write_str(FB_SVC_PROTOCOL);
    w.write_str(
        "\nops      : INFO(1) FLUSH(5) SHUTDOWN(6) SURFACE_CREATE(7) SURFACE_ATTACH_MEM(8) SURFACE_PRESENT(9) SURFACE_DESTROY(10) POLL_INPUT(11) SET_FOCUS(12) CLIPBOARD_SET(13) CLIPBOARD_GET(14) SURFACE_RESIZE_INFO(15) TOGGLE_DASHBOARD(16) ATTACH_CLIENT(17) DETACH_CLIENT(18) POLL_SPAWN_REQ(19) SPAWN_APP(20) PUBLISH_DOMAINS(21) QUERY_DOMAINS(22) INJECT_INPUT(23) PUBLISH_LAUNCHER(24) SHOW_TOPPLE(25) SURFACE_SET_TITLE(26) PUBLISH_SAK_INBOX_COUNT(27) POST_TOAST(28) READ_SCREENSHOT(29) DESCRIBE(65535)\n",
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
    w.write_str("\nclients  : ");
    w.write_u64(active_clients as u64);
    w.write_str("/");
    w.write_u64(MAX_FB_CLIENTS as u64);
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

#[allow(clippy::too_many_arguments)]
fn dispatch_sqe(
    st: &mut FbState,
    mut clients: Option<&mut FbClientTable>,
    srv: &mut RpcServer,
    origin: ClientOrigin,
    sys: &mut SystemRing,
    sqe: Sqe,
    err: i64,
) -> ServerAction {
    let mut is_shutdown = false;
    let owner = origin.owner_slot();
    let endpoint_cap = match origin {
        ClientOrigin::Supervisor => st.supervisor_ep_cap,
        ClientOrigin::Client { endpoint_cap, .. } => endpoint_cap,
    };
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

        fb_op::FLUSH => {
            let result = match st.backend.as_mut() {
                Some(be) => match be.present() {
                    Ok(()) => {
                        st.frame_dirty = false;
                        st.flushes = st.flushes.saturating_add(1);
                        errno::OK
                    }
                    Err(e) => {
                        st.frame_dirty = true;
                        e
                    }
                },
                None => {
                    st.frame_dirty = false;
                    errno::ERR_INVAL
                }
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
                                match st.compositor.create_surface_for_client(
                                    owner,
                                    origin.max_trust_tier(),
                                    req.width,
                                    req.height,
                                    tier,
                                    req.title,
                                    info.width,
                                    info.height,
                                ) {
                                    Ok(sid) => {
                                        st.compositor.validate_surfaces_mem(sys, &mut st.next_ud);
                                        let label = be.label();
                                        {
                                            let mut canvas = be.canvas_mut();
                                            st.compositor.redraw_all(&mut canvas, label);
                                        }
                                        st.mark_frame_dirty();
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
            let res = match st.compositor.attach_surface_mem_for_client(
                sys,
                &mut st.next_ud,
                owner,
                endpoint_cap,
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
            let res = match st.compositor.validate_surface_mem_for_client(
                sys,
                &mut st.next_ud,
                owner,
                surface_id,
            ) {
                Err(e) => e,
                Ok(()) => match st.backend.as_mut() {
                    Some(be) => {
                        let blit_res = {
                            let mut canvas = be.canvas_mut();
                            st.compositor.present_surface_dirty_for_client(
                                &mut canvas,
                                owner,
                                surface_id,
                                dx,
                                dy,
                                dw,
                                dh,
                            )
                        };
                        match blit_res {
                            Ok(()) => {
                                if st.compositor.mark_surface_responsive(owner, surface_id) {
                                    let label = be.label();
                                    let mut canvas = be.canvas_mut();
                                    st.compositor.redraw_all(&mut canvas, label);
                                }
                                st.mark_frame_dirty();
                                errno::OK
                            }
                            Err(e) => e,
                        }
                    }
                    None => errno::ERR_INVAL,
                },
            };
            Cqe::simple(sqe.user_data, res, 0)
        }

        fb_op::SURFACE_SET_TITLE => {
            let cqe = if err != errno::OK {
                Cqe::simple(sqe.user_data, err, 0)
            } else {
                let surface_id = sqe.args[0] as u32;
                let title_opt = srv
                    .slab()
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .map(|b| {
                        let clamped = &b[..b.len().min(cairn_svc::fb::MAX_SURFACE_TITLE_LEN)];
                        String::from_utf8_lossy(clamped).into_owned()
                    });
                match (title_opt, st.backend.as_mut()) {
                    (Some(title), Some(be)) => {
                        let upd_res = {
                            let mut canvas = be.canvas_mut();
                            st.compositor.set_surface_title_for_client(
                                &mut canvas,
                                owner,
                                surface_id,
                                &title,
                            )
                        };
                        match upd_res {
                            Ok(true) => {
                                st.mark_frame_dirty();
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::OK,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                            Ok(false) => Cqe::slab(
                                sqe.user_data,
                                errno::OK,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            ),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                }
            };
            if err == errno::OK {
                let _ = srv.release_slot(sqe.slot_idx);
            }
            cqe
        }

        fb_op::SURFACE_DESTROY => {
            let surface_id = sqe.args[0] as u32;
            let res = match st.backend.as_mut() {
                Some(be) => {
                    let info = be.info();
                    match st.compositor.destroy_surface_for_client(
                        sys,
                        &mut st.next_ud,
                        owner,
                        surface_id,
                        info.width,
                        info.height,
                    ) {
                        Ok(_) => {
                            st.compositor.validate_surfaces_mem(sys, &mut st.next_ud);
                            let label = be.label();
                            {
                                let mut canvas = be.canvas_mut();
                                st.compositor.redraw_all(&mut canvas, label);
                            }
                            st.mark_frame_dirty();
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
                    Some(dst) => match st.compositor.drain_client_input(owner, surface_id, dst) {
                        Ok(n) => {
                            if st.compositor.mark_surface_responsive(owner, surface_id)
                                && let Some(be) = st.backend.as_mut()
                            {
                                let label = be.label();
                                {
                                    let mut canvas = be.canvas_mut();
                                    st.compositor.redraw_all(&mut canvas, label);
                                }
                                st.mark_frame_dirty();
                            }
                            n as i64
                        }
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

        fb_op::SET_FOCUS => {
            let surface_id = sqe.args[0] as u32;
            let res = if !origin.is_supervisor() {
                errno::ERR_PERM
            } else {
                match st.backend.as_mut() {
                    Some(be) => {
                        let info = be.info();
                        match st.compositor.set_focus(surface_id, info.width, info.height) {
                            Ok(ws_changed) => {
                                let need_full = ws_changed || st.compositor.is_monocle();
                                if need_full {
                                    st.compositor.validate_surfaces_mem(sys, &mut st.next_ud);
                                }
                                let label = be.label();
                                {
                                    let mut canvas = be.canvas_mut();
                                    if need_full {
                                        st.compositor.retile(info.width, info.height);
                                        st.compositor.redraw_all(&mut canvas, label);
                                    } else {
                                        st.compositor.redraw_chrome(&mut canvas);
                                    }
                                }
                                st.mark_frame_dirty();
                                errno::OK
                            }
                            Err(e) => e,
                        }
                    }
                    None => errno::ERR_INVAL,
                }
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
                    match st.compositor.clipboard_set_for_client(owner, surface_id, &[]) {
                        Ok(()) => errno::OK,
                        Err(e) => e,
                    }
                } else {
                    match srv.slab().slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                        Some(src) => {
                            match st.compositor.clipboard_set_for_client(owner, surface_id, src) {
                                Ok(()) => {
                                    if !st.toppled
                                        && let Some(be) = st.backend.as_mut()
                                    {
                                        {
                                            let mut canvas = be.canvas_mut();
                                            st.compositor.redraw_live_widgets(&mut canvas);
                                        }
                                        st.mark_frame_dirty();
                                    }
                                    errno::OK
                                }
                                Err(e) => e,
                            }
                        }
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
                    Some(dst) => match st.compositor.clipboard_get_for_client(owner, surface_id, dst) {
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
            match st.compositor.surface_content_size_for_client(owner, surface_id) {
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
            let res = if !origin.is_supervisor() {
                errno::ERR_PERM
            } else {
                match st.backend.as_mut() {
                    Some(be) => {
                        let info = be.info();
                        let open = st
                            .compositor
                            .set_dashboard_mode(mode, info.width, info.height);
                        st.compositor.validate_surfaces_mem(sys, &mut st.next_ud);
                        let label = be.label();
                        {
                            let mut canvas = be.canvas_mut();
                            st.compositor.redraw_all(&mut canvas, label);
                        }
                        st.mark_frame_dirty();
                        if open { 1 } else { 0 }
                    }
                    None => errno::ERR_INVAL,
                }
            };
            Cqe::simple(sqe.user_data, res, 0)
        }

        fb_op::ATTACH_CLIENT => {
            let res = if !origin.is_supervisor() {
                errno::ERR_PERM
            } else if let Some(table) = clients.as_deref_mut() {
                let slot = sqe.args[0] as usize;
                let max_tier = trust_tier_from_u8(sqe.args[1] as u8);
                let grant_id = sqe.cap_or_grant;
                let seq_token = sqe.args[2];
                match attach_client_slot(st, table, sys, slot, grant_id, seq_token, max_tier) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                }
            } else {
                errno::ERR_INVAL
            };
            Cqe::simple(sqe.user_data, res, 0)
        }

        fb_op::DETACH_CLIENT => {
            let res = if !origin.is_supervisor() {
                errno::ERR_PERM
            } else if let Some(table) = clients.as_deref_mut() {
                let slot = sqe.args[0] as usize;
                match detach_client_slot(st, table, sys, slot) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                }
            } else {
                errno::ERR_INVAL
            };
            Cqe::simple(sqe.user_data, res, 0)
        }

        fb_op::POLL_SPAWN_REQ => {
            if !origin.is_supervisor() {
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                st.poll_hardware_inputs(sys);
                let (next_app, maybe_name) = st
                    .pending_spawns
                    .pop_front()
                    .unwrap_or((fb_spawn_app::NONE, None));
                let mut name_len = 0u64;
                if next_app == fb_spawn_app::BY_NAME
                    && let Some(ref name) = maybe_name
                {
                    let bytes = name.as_bytes();
                    if srv.slab_mut().write_from(0, 0, bytes) {
                        name_len = bytes.len() as u64;
                    }
                }
                let closed_mask = st.closed_client_mask;
                st.closed_client_mask = 0;
                Cqe {
                    user_data: sqe.user_data,
                    result: next_app as i64,
                    flags: 0,
                    aux32: closed_mask,
                    aux64: (name_len << 32) | (st.active_client_mask as u64),
                }
            }
        }

        fb_op::SPAWN_APP => {
            let app_kind = sqe.args[0] as u32;
            let is_by_name = app_kind == fb_spawn_app::BY_NAME;
            let allow_sys_sak_shell =
                app_kind == fb_spawn_app::SAK_ADMIN && origin.can_query_domains();
            // Root supervisor may enqueue any spawn; TrustTier::System clients (such as `sak-ui`)
            // may additionally request `SAK_ADMIN` (`term --sak`). Unprivileged clients are denied.
            let res = if !origin.is_supervisor() && !allow_sys_sak_shell {
                errno::ERR_PERM
            } else if is_by_name {
                if err != errno::OK {
                    err
                } else {
                    let req_len = (sqe.len as usize).min(sqe.args[1] as usize).min(48);
                    if req_len == 0 {
                        errno::ERR_INVAL
                    } else if let Some(src) =
                        srv.slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, req_len as u32)
                    {
                        if let Ok(name) = core::str::from_utf8(src) {
                            let trimmed = name.trim();
                            match st.queue_spawn_named(String::from(trimmed)) {
                                Ok(()) => errno::OK,
                                Err(e) => e,
                            }
                        } else {
                            errno::ERR_INVAL
                        }
                    } else {
                        errno::ERR_INVAL
                    }
                }
            } else {
                match st.queue_spawn_app_internal(app_kind, allow_sys_sak_shell) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                }
            };
            if is_by_name {
                if err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                Cqe::slab(
                    sqe.user_data,
                    res,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                )
            } else {
                Cqe::simple(sqe.user_data, res, 0)
            }
        }

        fb_op::PUBLISH_LAUNCHER => {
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
            } else if !origin.is_supervisor() {
                let _ = srv.release_slot(sqe.slot_idx);
                let detail = cairn_abi::ErrorDetail::new(
                    cairn_abi::ErrorSubsys::Fb,
                    cairn_abi::ErrorKind::CapDenied,
                    errno::ERR_PERM,
                    "PUBLISH_LAUNCHER requires root supervisor channel",
                )
                .with_hint("only init supervisor may publish the Start Menu catalog");
                srv.reply_error_detail(sqe.user_data, sqe.slot_idx, &detail)
            } else {
                let result = if sqe.len == 0 {
                    st.compositor.set_launcher_items(Vec::new());
                    0
                } else {
                    match srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(cairn_svc::fb::decode_fb_launcher_entries)
                    {
                        Some(entries) => {
                            let count = entries.len() as i64;
                            st.compositor.set_launcher_items(entries);
                            count
                        }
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

        fb_op::SHOW_TOPPLE => {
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
            } else if !origin.is_supervisor() {
                let _ = srv.release_slot(sqe.slot_idx);
                Cqe::slab(
                    sqe.user_data,
                    errno::ERR_PERM,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                )
            } else {
                let text = if sqe.len == 0 {
                    String::from("Cause  : Fatal System Topple\nDetail : Halted by supervisor")
                } else {
                    srv.slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(|s| String::from_utf8_lossy(s).into_owned())
                        .unwrap_or_else(|| String::from("Cause  : Fatal System Topple"))
                };
                let _ = srv.release_slot(sqe.slot_idx);
                st.toppled = true;
                st.frame_dirty = false;
                if let Some(be) = st.backend.as_mut() {
                    {
                        let mut canvas = be.canvas_mut();
                        st.compositor.render_topple_screen(&mut canvas, &text);
                    }
                    if be.present().is_ok() {
                        st.flushes = st.flushes.saturating_add(1);
                    }
                }
                Cqe::slab(
                    sqe.user_data,
                    errno::OK,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                )
            }
        }

        fb_op::PUBLISH_DOMAINS => {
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
                let result = if !origin.is_supervisor() {
                    errno::ERR_PERM
                } else if sqe.len == 0 {
                    st.published_domains.clear();
                    errno::OK
                } else {
                    match srv.slab().slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                        Some(src) => {
                            st.published_domains.clear();
                            st.published_domains.extend_from_slice(src);
                            errno::OK
                        }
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

        fb_op::QUERY_DOMAINS => {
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
            } else if !origin.can_query_domains() {
                let _ = srv.release_slot(sqe.slot_idx);
                let detail = cairn_abi::ErrorDetail::new(
                    cairn_abi::ErrorSubsys::Fb,
                    cairn_abi::ErrorKind::CapDenied,
                    errno::ERR_PERM,
                    "QUERY_DOMAINS requires TrustTier::System channel",
                )
                .with_hint("tag GUI monitor binary with tier=system in cairn-store");
                srv.reply_error_detail(sqe.user_data, sqe.slot_idx, &detail)
            } else {
                let result = match srv.slab_mut().slot_slice_mut(
                    sqe.slot_idx,
                    sqe.slab_offset,
                    sqe.len,
                ) {
                    Some(dst) => {
                        let n = st.published_domains.len().min(dst.len());
                        dst[..n].copy_from_slice(&st.published_domains[..n]);
                        n as i64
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

        fb_op::INJECT_INPUT => {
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
                let (result, events_to_apply) = if !origin.can_inject_input() {
                    (errno::ERR_PERM, Vec::new())
                } else if sqe.len == 0 && sqe.args[0] == 0 {
                    (0, Vec::new())
                } else if (sqe.len as usize) % FB_INPUT_EVENT_SIZE != 0 {
                    (errno::ERR_INVAL, Vec::new())
                } else {
                    let wire_count = (sqe.len as usize) / FB_INPUT_EVENT_SIZE;
                    let req_count = sqe.args[0] as usize;
                    if req_count != 0 && req_count != wire_count {
                        (errno::ERR_INVAL, Vec::new())
                    } else {
                        match srv.slab().slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                            Some(src) => {
                                let mut raw = vec![FbInputEvent::default(); wire_count];
                                let decoded = decode_fb_input_events(src, &mut raw);
                                let mut mapped = Vec::with_capacity(decoded);
                                for &ev in &raw[..decoded] {
                                    if let Some(inp) = fb_input_event_to_input_event(ev) {
                                        mapped.push(inp);
                                    }
                                }
                                (decoded as i64, mapped)
                            }
                            None => (errno::ERR_INVAL, Vec::new()),
                        }
                    }
                };
                let _ = srv.release_slot(sqe.slot_idx);
                if !events_to_apply.is_empty() {
                    st.apply_input_events(sys, &events_to_apply);
                }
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

        SVC_OP_DESCRIBE => {
            let (info, label, kind) = match st.backend.as_ref() {
                Some(be) => (be.info(), be.label(), be.iommu_kind()),
                None => (FbInfo::default(), "none", iommu_kind::IDENTITY_FALLBACK),
            };
            let input_count = st.inputs.len();
            let active_clients = st.active_client_mask.count_ones() as usize;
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
                    active_clients,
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

        fb_op::PUBLISH_SAK_INBOX_COUNT => {
            if !origin.is_supervisor() {
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                let count = sqe.args[0].min(u32::MAX as u64) as u32;
                if st.compositor.set_sak_inbox_count(count)
                    && !st.toppled
                    && let Some(be) = st.backend.as_mut()
                {
                    {
                        let mut canvas = be.canvas_mut();
                        st.compositor.redraw_live_widgets(&mut canvas);
                    }
                    st.mark_frame_dirty();
                }
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
        }

        fb_op::POST_TOAST => {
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
                let res = if !origin.is_supervisor() {
                    errno::ERR_PERM
                } else if let Some(src) =
                    srv.slab().slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                {
                    let mut r = WireReader::new(src);
                    match (r.read_str16(), r.read_str16()) {
                        (Some(title), Some(body)) => {
                            let accent = sqe.args[0] as u32;
                            st.compositor.push_toast(title, body, accent);
                            if !st.toppled
                                && let Some(be) = st.backend.as_mut()
                            {
                                {
                                    let mut canvas = be.canvas_mut();
                                    st.compositor.redraw_live_widgets(&mut canvas);
                                }
                                st.mark_frame_dirty();
                            }
                            errno::OK
                        }
                        _ => errno::ERR_INVAL,
                    }
                } else {
                    errno::ERR_INVAL
                };
                let _ = srv.release_slot(sqe.slot_idx);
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

        fb_op::READ_SCREENSHOT => {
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
                let offset = sqe.args[0] as usize;
                let (res, total_len) = if !origin.is_supervisor() {
                    (errno::ERR_PERM, 0u64)
                } else if let Some(buf) = st.pending_screenshot.as_ref() {
                    let total = buf.len();
                    if offset > total {
                        (errno::ERR_INVAL, total as u64)
                    } else if let Some(dst) = srv.slab_mut().slot_slice_mut(
                        sqe.slot_idx,
                        sqe.slab_offset,
                        sqe.len,
                    ) {
                        let avail = total - offset;
                        let n = avail.min(dst.len());
                        dst[..n].copy_from_slice(&buf[offset..offset + n]);
                        let done = offset + n >= total;
                        if done {
                            st.pending_screenshot = None;
                        }
                        (n as i64, total as u64)
                    } else {
                        (errno::ERR_INVAL, total as u64)
                    }
                } else {
                    (errno::ERR_AGAIN, 0u64)
                };
                let _ = srv.release_slot(sqe.slot_idx);
                Cqe::slab(
                    sqe.user_data,
                    res,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    total_len as u32,
                )
            }
        }

        fb_op::SHUTDOWN => {
            if !origin.is_supervisor() {
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                is_shutdown = true;
                // Unmap all client surfaces without triggering any redraws, and keep client
                // peer rings mapped until the supervisor stops all GUI clients (otherwise a
                // still-running client like `term` faults reading its detached ring page).
                st.compositor.destroy_all(sys, &mut st.next_ud);
                st.frame_dirty = false;
                st.active_client_mask = 0;
                st.closed_client_mask = 0;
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
    if HEAP.init_default(&mut sys).is_err() {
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
    let supervisor_ep_cap = CapId(boot.cap_endpoint_cap);
    let mut compositor = Compositor::new(supervisor_ep_cap, info.width, info.height);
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
        supervisor_ep_cap,
        pending_spawns: VecDeque::with_capacity(MAX_PENDING_SPAWNS),
        closed_client_mask: 0,
        active_client_mask: 0,
        published_domains: Vec::new(),
        pending_screenshot: None,
        toppled: false,
        frame_dirty: false,
        last_input_mono_ns: 0,
        next_ud,
        flushes: initial_flushes,
        requests_served: 0,
    };

    let mut clients = FbClientTable::new(FB_CLIENT_SLOT_CONFIG);

    // 6. Multi-client event loop: polls supervisor control ring + all active client rings (0..8)
    //    + VirtIO-Input + 33 ms OP_WAIT_ANY timer with race-free Dekker idle arming,
    //    bounded direct-client CQ backpressure, ANR detection, and supervisor heartbeat.
    loop {
        let loop_now_ns = state.telemetry.read_mono_ns();
        state.compositor.set_clock_ns(loop_now_ns);
        if let Some(mb) = lifecycle_mailbox_from_slab(server.slab()) {
            mb.beat(loop_now_ns);
        }

        server.drain_wakeups(&mut sys, active_bitmap, |_idx| {});
        clients.clear_all_notify_on_empty();
        state.poll_hardware_inputs(&mut sys);

        let mut any_work = false;
        let mut should_shutdown = false;

        // 6a. Poll privileged supervisor control ring.
        let (sup_batch, sup_len) =
            server.poll_batch::<DEFAULT_MAX_BATCH>(|op| op == fb_op::SHUTDOWN, prepare_fb_sqe);
        if sup_len > 0 {
            any_work = true;
            for &(sqe, err) in &sup_batch[..sup_len] {
                let reply = match dispatch_sqe(
                    &mut state,
                    Some(&mut clients),
                    &mut server,
                    ClientOrigin::Supervisor,
                    &mut sys,
                    sqe,
                    err,
                ) {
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
        }

        // 6b. Poll all active independent GUI client rings (0..MAX_FB_CLIENTS).
        //     Never call unbounded `push_cqe_retry` on direct clients: bound popped SQEs to
        //     available CQ space and stash any undeliverable reply so a frozen or malicious
        //     GUI app cannot wedge the compositor, cursor, or `Ctrl+]` SAK.
        let mut any_backpressured = false;
        let mut backpressured_since = [0u64; MAX_FB_CLIENTS];
        for slot in 0..MAX_FB_CLIENTS {
            let Some(mut client) = clients.take(slot) else {
                continue;
            };
            client.meta.backpressured = false;
            let mut client_did_work = false;

            if let Some(pending) = client.meta.pending_cqe {
                if client.server.peer_mut().push_cqe(pending).is_ok() {
                    client.meta.pending_cqe = None;
                    client_did_work = true;
                } else {
                    client.server.peer_mut().flush_cq();
                    client.meta.backpressured = true;
                    if client.meta.backpressured_since_ns == 0 && loop_now_ns > 0 {
                        client.meta.backpressured_since_ns = loop_now_ns;
                    }
                    backpressured_since[slot] = client.meta.backpressured_since_ns;
                    any_backpressured = true;
                    clients.restore(slot, client);
                    continue;
                }
            }

            let cq_free = client.server.peer_mut().cq_free_slots() as usize;
            if cq_free == 0 {
                if client_did_work {
                    any_work = true;
                    client.server.commit_and_notify(&mut sys);
                }
                if client.server.peer_mut().has_pending_sq() {
                    client.meta.backpressured = true;
                    if client.meta.backpressured_since_ns == 0 && loop_now_ns > 0 {
                        client.meta.backpressured_since_ns = loop_now_ns;
                    }
                    backpressured_since[slot] = client.meta.backpressured_since_ns;
                    any_backpressured = true;
                } else {
                    client.meta.backpressured_since_ns = 0;
                }
                clients.restore(slot, client);
                continue;
            }

            let origin = ClientOrigin::Client {
                slot,
                endpoint_cap: client.endpoint_cap,
                max_trust_tier: client.meta.max_trust_tier,
            };
            let max_pop = cq_free.min(DEFAULT_MAX_BATCH);
            for _ in 0..max_pop {
                let (batch, batch_len) = client
                    .server
                    .poll_batch::<1>(|_| false, prepare_fb_sqe);
                if batch_len == 0 {
                    break;
                }
                client_did_work = true;
                let (sqe, err) = batch[0];
                let reply = match dispatch_sqe(
                    &mut state,
                    None,
                    &mut client.server,
                    origin,
                    &mut sys,
                    sqe,
                    err,
                ) {
                    ServerAction::Reply(cqe) | ServerAction::Shutdown(cqe) => cqe,
                };
                if client.server.peer_mut().push_cqe(reply).is_err() {
                    client.meta.pending_cqe = Some(reply);
                    client.meta.backpressured = true;
                    if client.meta.backpressured_since_ns == 0 && loop_now_ns > 0 {
                        client.meta.backpressured_since_ns = loop_now_ns;
                    }
                    backpressured_since[slot] = client.meta.backpressured_since_ns;
                    any_backpressured = true;
                    break;
                }
            }
            if !client.meta.backpressured {
                client.meta.backpressured_since_ns = 0;
            }
            if client_did_work {
                any_work = true;
                client.server.commit_and_notify(&mut sys);
            }
            clients.restore(slot, client);
        }

        state.tick_live_widgets(&backpressured_since);

        // 6b-flush. Present all dirty blits/chrome/cursor/widget updates accumulated in this
        //           event-loop turn via ONE coalesced pipelined VirtIO-GPU flush.
        let _ = state.flush_frame_if_dirty();

        if any_work {
            continue;
        }

        // 6c. Race-free multi-ring Dekker idle park: arm SQ_NOTIFY_ON_EMPTY on supervisor AND
        //     every non-backpressured active client ring before checking active_bitmap.
        let wait_timeout = if any_backpressured {
            state.current_wait_timeout_ns().min(ACTIVE_INPUT_TIMEOUT_NS)
        } else {
            state.current_wait_timeout_ns()
        };
        clients.park_with_wait_any_filtered(
            &mut server,
            &mut sys,
            active_bitmap,
            &mut state.next_ud,
            wait_timeout,
            |m| m.backpressured,
        );
    }

    RpcServer::shutdown_and_park(&mut sys, FB_SVC_SHUTDOWN_MARKER)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{RingProducer, TrustTier};
    use cairn_svc::fb::{
        FB_DOMAIN_RECORD_SIZE, FbDomainRecord, decode_fb_domain_records, encode_fb_domain_records,
    };
    use std::boxed::Box;

    struct TestRing {
        prod: *mut ProducerControl,
        cons: *mut ConsumerControl,
        sq: Box<[Sqe]>,
        cq: Box<[Cqe]>,
    }

    impl TestRing {
        fn new() -> Self {
            Self {
                prod: Box::into_raw(Box::new(ProducerControl::new())),
                cons: Box::into_raw(Box::new(ConsumerControl::new())),
                sq: vec![Sqe::default(); 16].into_boxed_slice(),
                cq: vec![Cqe::default(); 16].into_boxed_slice(),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            unsafe {
                (
                    RingProducer::new(
                        NonNull::new_unchecked(self.prod),
                        NonNull::new_unchecked(self.cons),
                        NonNull::new_unchecked(self.sq.as_mut_ptr()),
                        16,
                        NonNull::new_unchecked(self.cq.as_mut_ptr()),
                        16,
                    ),
                    RingConsumer::new(
                        NonNull::new_unchecked(self.prod),
                        NonNull::new_unchecked(self.cons),
                        NonNull::new_unchecked(self.sq.as_mut_ptr()),
                        16,
                        NonNull::new_unchecked(self.cq.as_mut_ptr()),
                        16,
                    ),
                )
            }
        }
    }

    impl Drop for TestRing {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.prod));
                drop(Box::from_raw(self.cons));
            }
        }
    }

    fn make_test_state() -> FbState {
        let be = FbBackend::Software(SoftwareFb::new(1280, 800));
        let info = be.info();
        let comp = Compositor::new(CapId::INVALID, info.width, info.height);
        FbState {
            backend: Some(be),
            inputs: Vec::new(),
            keymap: KeymapState::new(),
            compositor: comp,
            telemetry: TelemetrySampler {
                telemetry_va: None,
                clock: ClockVdso::empty(),
                fallback_wall_unix_secs: 0,
                fallback_wall_mono_ns: 0,
                prev_cpu_busy: [0; MAX_TELEMETRY_CPUS],
                prev_cpu_total: [0; MAX_TELEMETRY_CPUS],
                last_sample_mono_ns: 0,
                last_clock_sec: 0,
                tick_counter: 0,
            },
            supervisor_ep_cap: CapId::INVALID,
            pending_spawns: VecDeque::new(),
            closed_client_mask: 0,
            active_client_mask: 0,
            published_domains: Vec::new(),
            pending_screenshot: None,
            toppled: false,
            frame_dirty: false,
            last_input_mono_ns: 0,
            next_ud: 1,
            flushes: 0,
            requests_served: 0,
        }
    }

    #[test]
    fn multi_client_permission_gating_spawn_queue_and_domain_snapshot() {
        let mut st = make_test_state();
        let mut sys_ring_mem = TestRing::new();
        let (sys_prod, _) = sys_ring_mem.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_mem = TestRing::new();
        let (_, peer_cons) = peer_mem.split();
        let mut slab_mem = vec![0u8; 4096 * 2].into_boxed_slice();
        let slab = unsafe { SlabView::new(slab_mem.as_mut_ptr(), 1, 1, 4096, 2) };
        let mut srv = RpcServer::new(peer_cons, slab, CapId::INVALID, 1);

        let user_client = ClientOrigin::Client {
            slot: 0,
            endpoint_cap: CapId::INVALID,
            max_trust_tier: TrustTier::User,
        };
        let sys_client = ClientOrigin::Client {
            slot: 1,
            endpoint_cap: CapId::INVALID,
            max_trust_tier: TrustTier::System,
        };

        // Unimplemented raw-FB draw opcodes (2, 3, 4) return ERR_NOSYS.
        for legacy_op in [2u16, 3, 4] {
            let act = dispatch_sqe(
                &mut st,
                None,
                &mut srv,
                ClientOrigin::Supervisor,
                &mut sys,
                Sqe {
                    opcode: legacy_op,
                    user_data: 99,
                    ..Sqe::default()
                },
                errno::OK,
            );
            assert_eq!(act, ServerAction::Reply(Cqe::simple(99, errno::ERR_NOSYS, 0)));
        }

        // Non-supervisor clients cannot ATTACH_CLIENT, DETACH_CLIENT, POLL_SPAWN_REQ, or SHUTDOWN.
        for op in [
            fb_op::ATTACH_CLIENT,
            fb_op::DETACH_CLIENT,
            fb_op::POLL_SPAWN_REQ,
            fb_op::SHUTDOWN,
        ] {
            let act = dispatch_sqe(
                &mut st,
                None,
                &mut srv,
                user_client,
                &mut sys,
                Sqe {
                    opcode: op,
                    user_data: 1,
                    ..Sqe::default()
                },
                errno::OK,
            );
            assert_eq!(act, ServerAction::Reply(Cqe::simple(1, errno::ERR_PERM, 0)));
        }

        // Non-supervisor clients cannot invoke SPAWN_APP (prevents arbitrary binary / System-tier escalation).
        let sp_denied = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            user_client,
            &mut sys,
            Sqe {
                opcode: fb_op::SPAWN_APP,
                user_data: 20,
                args: [fb_spawn_app::MONITOR as u64, 0, 0, 0],
                ..Sqe::default()
            },
            errno::OK,
        );
        assert_eq!(sp_denied, ServerAction::Reply(Cqe::simple(20, errno::ERR_PERM, 0)));

        // Supervisor requests SPAWN_APP(MONITOR) and SPAWN_APP(CLOCK) -> supervisor pops them via POLL_SPAWN_REQ.
        let sp = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            ClientOrigin::Supervisor,
            &mut sys,
            Sqe {
                opcode: fb_op::SPAWN_APP,
                user_data: 2,
                args: [fb_spawn_app::MONITOR as u64, 0, 0, 0],
                ..Sqe::default()
            },
            errno::OK,
        );
        assert_eq!(sp, ServerAction::Reply(Cqe::simple(2, errno::OK, 0)));

        let sp_clk = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            ClientOrigin::Supervisor,
            &mut sys,
            Sqe {
                opcode: fb_op::SPAWN_APP,
                user_data: 22,
                args: [fb_spawn_app::CLOCK as u64, 0, 0, 0],
                ..Sqe::default()
            },
            errno::OK,
        );
        assert_eq!(sp_clk, ServerAction::Reply(Cqe::simple(22, errno::OK, 0)));

        st.active_client_mask = 0b0011;
        st.closed_client_mask = 0b0001;
        let poll = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            ClientOrigin::Supervisor,
            &mut sys,
            Sqe {
                opcode: fb_op::POLL_SPAWN_REQ,
                user_data: 3,
                ..Sqe::default()
            },
            errno::OK,
        );
        assert_eq!(
            poll,
            ServerAction::Reply(Cqe {
                user_data: 3,
                result: fb_spawn_app::MONITOR as i64,
                flags: 0,
                aux32: 0b0001,
                aux64: 0b0011,
            })
        );
        assert_eq!(st.closed_client_mask, 0);

        let poll_clk = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            ClientOrigin::Supervisor,
            &mut sys,
            Sqe {
                opcode: fb_op::POLL_SPAWN_REQ,
                user_data: 23,
                ..Sqe::default()
            },
            errno::OK,
        );
        assert_eq!(
            poll_clk,
            ServerAction::Reply(Cqe {
                user_data: 23,
                result: fb_spawn_app::CLOCK as i64,
                flags: 0,
                aux32: 0,
                aux64: 0b0011,
            })
        );

        // Supervisor publishes domain telemetry -> User client denied (ERR_PERM), System client succeeds.
        let rec = FbDomainRecord::new(
            4,
            TrustTier::System,
            1,
            false,
            999,
            2,
            2 * 1024 * 1024,
            16 * 1024 * 1024,
            120,
            "fb",
        );
        let written = {
            let dst = srv.slab_mut().slot_slice_mut(0, 0, 4096).unwrap();
            encode_fb_domain_records(&[rec], dst)
        };
        assert_eq!(written, FB_DOMAIN_RECORD_SIZE);
        let pub_sqe = Sqe {
            opcode: fb_op::PUBLISH_DOMAINS,
            user_data: 4,
            slab_slot: 1,
            slab_gen: 1,
            slot_idx: 0,
            slab_offset: 0,
            len: written as u32,
            ..Sqe::default()
        };
        let slab_copy = *srv.slab();
        assert_eq!(
            prepare_fb_sqe(&pub_sqe, &slab_copy, srv.inflight_mut()),
            errno::OK
        );
        let pub_act = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            ClientOrigin::Supervisor,
            &mut sys,
            pub_sqe,
            errno::OK,
        );
        assert!(matches!(pub_act, ServerAction::Reply(c) if c.result == errno::OK));

        // User-tier client calling QUERY_DOMAINS gets ERR_PERM.
        let q_sqe = Sqe {
            opcode: fb_op::QUERY_DOMAINS,
            user_data: 5,
            slab_slot: 1,
            slab_gen: 1,
            slot_idx: 0,
            slab_offset: 0,
            len: 256,
            ..Sqe::default()
        };
        assert_eq!(
            prepare_fb_sqe(&q_sqe, &slab_copy, srv.inflight_mut()),
            errno::OK
        );
        let q_user = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            user_client,
            &mut sys,
            q_sqe,
            errno::OK,
        );
        assert!(matches!(q_user, ServerAction::Reply(c) if c.result == errno::ERR_PERM));

        // System-tier client calling QUERY_DOMAINS receives the published record.
        assert_eq!(
            prepare_fb_sqe(&q_sqe, &slab_copy, srv.inflight_mut()),
            errno::OK
        );
        let q_sys = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            sys_client,
            &mut sys,
            q_sqe,
            errno::OK,
        );
        assert!(matches!(q_sys, ServerAction::Reply(c) if c.result == FB_DOMAIN_RECORD_SIZE as i64));
        let mut decoded = [FbDomainRecord::default(); 2];
        let src = srv.slab().slot_slice(0, 0, FB_DOMAIN_RECORD_SIZE as u32).unwrap();
        assert_eq!(decode_fb_domain_records(src, &mut decoded), 1);
        assert_eq!(decoded[0], rec);

        // PUBLISH_LAUNCHER: User client denied (ERR_PERM); supervisor updates Start Menu dynamically.
        let launcher_entries = alloc::vec![
            cairn_svc::fb::FbLauncherEntry {
                action: cairn_svc::fb::fb_launcher_action::SPAWN_NAME,
                accent_rgb: 0,
                name: String::from("synthlab"),
                label: String::from("Synth Lab"),
                desc: String::from("Dynamic GUI app from cairn-store"),
                icon: String::from("SL"),
            },
            cairn_svc::fb::FbLauncherEntry {
                action: cairn_svc::fb::fb_launcher_action::TOGGLE_DASHBOARD,
                accent_rgb: 0x001D_4ED8,
                name: String::new(),
                label: String::from("System Dashboard"),
                desc: String::from("Toggle telemetry drawer"),
                icon: String::from("≡"),
            },
        ];
        let launcher_len = {
            let dst = srv.slab_mut().slot_slice_mut(0, 0, 4096).unwrap();
            cairn_svc::fb::encode_fb_launcher_entries(&launcher_entries, dst).unwrap()
        };
        let pub_launch_sqe = Sqe {
            opcode: fb_op::PUBLISH_LAUNCHER,
            user_data: 24,
            slab_slot: 1,
            slab_gen: 1,
            slot_idx: 0,
            slab_offset: 0,
            len: launcher_len as u32,
            ..Sqe::default()
        };
        assert_eq!(
            prepare_fb_sqe(&pub_launch_sqe, &slab_copy, srv.inflight_mut()),
            errno::OK
        );
        let denied_launch = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            user_client,
            &mut sys,
            pub_launch_sqe,
            errno::OK,
        );
        match denied_launch {
            ServerAction::Reply(c) => {
                assert_eq!(c.result, errno::ERR_PERM);
                assert_ne!(c.flags & cairn_abi::cqe_flags::ERROR_DETAIL, 0);
                let raw = srv.slab().slot_slice(c.slot_idx(), 0, c.slab_extra()).unwrap();
                let detail = cairn_abi::ErrorDetail::decode(raw).expect("fb ErrorDetail");
                assert_eq!(detail.subsys, cairn_abi::ErrorSubsys::Fb);
                assert_eq!(detail.kind, cairn_abi::ErrorKind::CapDenied);
            }
            _ => panic!("expected Reply for denied PUBLISH_LAUNCHER"),
        }

        // Re-populate slot 0 with the supervisor's launcher catalog (separate client slab in production).
        let _ = {
            let dst = srv.slab_mut().slot_slice_mut(0, 0, 4096).unwrap();
            cairn_svc::fb::encode_fb_launcher_entries(&launcher_entries, dst).unwrap()
        };
        assert_eq!(
            prepare_fb_sqe(&pub_launch_sqe, &slab_copy, srv.inflight_mut()),
            errno::OK
        );
        let ok_launch = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            ClientOrigin::Supervisor,
            &mut sys,
            pub_launch_sqe,
            errno::OK,
        );
        assert!(matches!(ok_launch, ServerAction::Reply(c) if c.result == 2));
        assert_eq!(st.compositor.launcher_item_count(), 2);

        // Open Start Menu and click item 0 ("synthlab") -> queues BY_NAME("synthlab").
        let fb_info = st.backend.as_ref().unwrap().info();
        let to_abs = |px: u32, max_dim: u32| -> i32 {
            ((px as u64 * cairn_input::VIRTIO_INPUT_ABS_MAX as u64) / (max_dim.saturating_sub(1).max(1) as u64)) as i32
        };
        let start_btn = Compositor::top_bar_start_button_rect();
        let item0 = st.compositor.launcher_item_rect(0);
        let click_seq = [
            cairn_input::InputEvent::PointerMove {
                x: to_abs(start_btn.x + 10, fb_info.width),
                y: to_abs(start_btn.y + 8, fb_info.height),
                abs: true,
            },
            cairn_input::InputEvent::PointerButton {
                button: 0,
                pressed: true,
            },
            cairn_input::InputEvent::PointerMove {
                x: to_abs(item0.x + 12, fb_info.width),
                y: to_abs(item0.y + 12, fb_info.height),
                abs: true,
            },
            cairn_input::InputEvent::PointerButton {
                button: 0,
                pressed: true,
            },
        ];
        st.apply_input_events(&mut sys, &click_seq);
        let poll_dyn = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            ClientOrigin::Supervisor,
            &mut sys,
            Sqe {
                opcode: fb_op::POLL_SPAWN_REQ,
                user_data: 25,
                ..Sqe::default()
            },
            errno::OK,
        );
        match poll_dyn {
            ServerAction::Reply(cqe) => {
                assert_eq!(cqe.result, fb_spawn_app::BY_NAME as i64);
                let name_len = (cqe.aux64 >> 32) as usize;
                let mut name_buf = [0u8; 32];
                assert!(srv.slab().read_into(0, 0, &mut name_buf[..name_len]));
                assert_eq!(&name_buf[..name_len], b"synthlab");
            }
            _ => panic!("expected Reply for POLL_SPAWN_REQ"),
        }

        // INJECT_INPUT: User-tier client denied (ERR_PERM); System-tier client feeds compositor.
        use cairn_svc::fb::encode_fb_input_events;
        let injected = [
            FbInputEvent::pointer_move(100, 50, false),
            FbInputEvent::sak_toggle(),
        ];
        let inj_bytes = {
            let dst = srv.slab_mut().slot_slice_mut(0, 0, 4096).unwrap();
            encode_fb_input_events(&injected, dst)
        };
        let inj_sqe = Sqe {
            opcode: fb_op::INJECT_INPUT,
            user_data: 6,
            slab_slot: 1,
            slab_gen: 1,
            slot_idx: 0,
            slab_offset: 0,
            len: inj_bytes as u32,
            args: [injected.len() as u64, 0, 0, 0],
            ..Sqe::default()
        };
        assert_eq!(
            prepare_fb_sqe(&inj_sqe, &slab_copy, srv.inflight_mut()),
            errno::OK
        );
        let inj_user = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            user_client,
            &mut sys,
            inj_sqe,
            errno::OK,
        );
        assert!(matches!(inj_user, ServerAction::Reply(c) if c.result == errno::ERR_PERM));
        assert!(!st.compositor.sak_active());

        assert_eq!(
            prepare_fb_sqe(&inj_sqe, &slab_copy, srv.inflight_mut()),
            errno::OK
        );
        let inj_sys = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            sys_client,
            &mut sys,
            inj_sqe,
            errno::OK,
        );
        assert!(matches!(inj_sys, ServerAction::Reply(c) if c.result == 2));
        assert!(st.compositor.sak_active());

        // Supervisor-initiated SPAWN_APP (e.g. launching `gtop` from SAK) is allowed while
        // SAK is active, whereas unprivileged clients remain strictly blocked.
        let sup_sak = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            ClientOrigin::Supervisor,
            &mut sys,
            Sqe {
                opcode: fb_op::SPAWN_APP,
                user_data: 30,
                args: [fb_spawn_app::MONITOR as u64, 0, 0, 0],
                ..Sqe::default()
            },
            errno::OK,
        );
        assert_eq!(sup_sak, ServerAction::Reply(Cqe::simple(30, errno::OK, 0)));

        // System-tier clients (e.g. `sak-ui`) may request SAK_ADMIN (`term --sak`), while User
        // clients remain strictly denied.
        let user_sak_shell = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            user_client,
            &mut sys,
            Sqe {
                opcode: fb_op::SPAWN_APP,
                user_data: 31,
                args: [fb_spawn_app::SAK_ADMIN as u64, 0, 0, 0],
                ..Sqe::default()
            },
            errno::OK,
        );
        assert_eq!(
            user_sak_shell,
            ServerAction::Reply(Cqe::simple(31, errno::ERR_PERM, 0))
        );
        let sys_sak_shell = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            sys_client,
            &mut sys,
            Sqe {
                opcode: fb_op::SPAWN_APP,
                user_data: 32,
                args: [fb_spawn_app::SAK_ADMIN as u64, 0, 0, 0],
                ..Sqe::default()
            },
            errno::OK,
        );
        assert_eq!(
            sys_sak_shell,
            ServerAction::Reply(Cqe::simple(32, errno::OK, 0))
        );

        // POST_TOAST: denied for User client, accepted for Supervisor.
        let toast_len = {
            let dst = srv.slab_mut().slot_slice_mut(0, 0, 4096).unwrap();
            let mut w = cairn_svc::WireWriter::new(dst);
            assert!(w.write_str16("Screenshot Saved"));
            assert!(w.write_str16("screenshot-42.png"));
            w.finish()
        };
        let toast_sqe = Sqe {
            opcode: fb_op::POST_TOAST,
            user_data: 33,
            slab_slot: 1,
            slab_gen: 1,
            slot_idx: 0,
            slab_offset: 0,
            len: toast_len as u32,
            args: [0x0022_C55E, 0, 0, 0],
            ..Sqe::default()
        };
        assert_eq!(
            prepare_fb_sqe(&toast_sqe, &slab_copy, srv.inflight_mut()),
            errno::OK
        );
        let toast_denied = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            user_client,
            &mut sys,
            toast_sqe,
            errno::OK,
        );
        assert!(matches!(toast_denied, ServerAction::Reply(c) if c.result == errno::ERR_PERM));

        assert_eq!(
            prepare_fb_sqe(&toast_sqe, &slab_copy, srv.inflight_mut()),
            errno::OK
        );
        let toast_ok = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            ClientOrigin::Supervisor,
            &mut sys,
            toast_sqe,
            errno::OK,
        );
        assert!(matches!(toast_ok, ServerAction::Reply(c) if c.result == errno::OK));
        assert!(st.compositor.toast_count() >= 1);

        // Super+Shift+S captures a valid PNG and queues fb_spawn_app::SCREENSHOT; READ_SCREENSHOT
        // drains it in chunks and clears pending_screenshot once complete.
        st.pending_spawns.clear();
        let shot_keys = [
            cairn_input::InputEvent::Key {
                code: cairn_input::KEY_LEFTMETA,
                ascii: None,
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            cairn_input::InputEvent::Key {
                code: cairn_input::KEY_S,
                ascii: Some(b'S'),
                pressed: true,
                ctrl: false,
                shift: true,
                alt: false,
            },
        ];
        st.apply_input_events(&mut sys, &shot_keys);
        assert!(st.pending_screenshot.is_some());
        let poll_shot = dispatch_sqe(
            &mut st,
            None,
            &mut srv,
            ClientOrigin::Supervisor,
            &mut sys,
            Sqe {
                opcode: fb_op::POLL_SPAWN_REQ,
                user_data: 34,
                ..Sqe::default()
            },
            errno::OK,
        );
        assert!(matches!(
            poll_shot,
            ServerAction::Reply(c) if c.result == fb_spawn_app::SCREENSHOT as i64
        ));

        let mut png_out = Vec::new();
        let mut total_expected = usize::MAX;
        while png_out.len() < total_expected {
            let read_sqe = Sqe {
                opcode: fb_op::READ_SCREENSHOT,
                user_data: 35,
                slab_slot: 1,
                slab_gen: 1,
                slot_idx: 0,
                slab_offset: 0,
                len: 4096,
                args: [png_out.len() as u64, 0, 0, 0],
                ..Sqe::default()
            };
            assert_eq!(
                prepare_fb_sqe(&read_sqe, &slab_copy, srv.inflight_mut()),
                errno::OK
            );
            let cqe = match dispatch_sqe(
                &mut st,
                None,
                &mut srv,
                ClientOrigin::Supervisor,
                &mut sys,
                read_sqe,
                errno::OK,
            ) {
                ServerAction::Reply(c) => c,
                _ => panic!("expected Reply for READ_SCREENSHOT"),
            };
            assert!(cqe.result > 0);
            total_expected = cqe.slab_extra() as usize;
            let chunk = srv
                .slab()
                .slot_slice(0, 0, cqe.result as u32)
                .expect("screenshot chunk");
            png_out.extend_from_slice(chunk);
        }
        assert!(png_out.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));
        assert!(st.pending_screenshot.is_none());
    }
}
