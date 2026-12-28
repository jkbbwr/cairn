//! Userspace VirtIO-PCI 1.0 modern 2D GPU driver (`VirtioGpuDriver`).
//!
//! Built directly on [`cairn_virtio::VirtioPciTransport`] and
//! [`cairn_virtio::SplitVirtqueue`], using hardware IOMMU DMA isolation for both the
//! controlq command/response ring and the scanout framebuffer backing memory.

use core::mem::size_of;
use core::ptr;
use core::slice;

use cairn_abi::errno;
use cairn_rt::pci::{iommu_map_range, iommu_unmap_range};
use cairn_rt::{PAGE_SIZE, SystemRing};
use cairn_virtio::{
    DEFAULT_QUEUE_SIZE, DeviceCfgMode, ProbeConfig, SplitVirtqueue, VIRTQ_DESC_F_WRITE,
    VirtioPciTransport, count_virtio_pci_devices, dma_rmb, dma_wmb,
};

use crate::canvas::{Canvas, DirtyRect, DirtyTracker, MAX_DIRTY_RECTS};
use crate::proto::{
    VIRTIO_DEV_GPU_MODERN, VIRTIO_GPU_CMD_GET_DISPLAY_INFO, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
    VIRTIO_GPU_MAX_SCANOUTS, VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_RESP_OK_NODATA,
    VirtioGpuCtrlHdr, VirtioGpuRect, VirtioGpuResourceAttachBackingSingle,
    VirtioGpuResourceCreate2d, VirtioGpuResourceDetachBacking, VirtioGpuResourceFlush,
    VirtioGpuResourceUnref, VirtioGpuRespDisplayInfo, VirtioGpuSetScanout,
    VirtioGpuTransferToHost2d,
};

/// Size in bytes of the 4-page contiguous controlq DMA buffer required by [`VirtioGpuDriver`].
pub const CTRL_DMA_LEN: u64 = 16 * 1024;

/// Maximum single `OP_IOMMU_MAP` / `OP_IOMMU_UNMAP` chunk size supported by the Cairn kernel.
pub use cairn_rt::pci::IOMMU_MAP_CHUNK;

/// Fallback display width when `GET_DISPLAY_INFO` reports no active scanout dimensions.
pub const DEFAULT_FALLBACK_WIDTH: u32 = 640;
/// Fallback display height when `GET_DISPLAY_INFO` reports no active scanout dimensions.
pub const DEFAULT_FALLBACK_HEIGHT: u32 = 480;

/// Primary 2D resource ID created by [`VirtioGpuDriver`].
pub const PRIMARY_RESOURCE_ID: u32 = 1;

// Split virtqueue 0 (controlq) layout inside the 16 KiB control DMA buffer.
const QUEUE_SIZE: usize = DEFAULT_QUEUE_SIZE;
const DESC_OFF: usize = 0x0000;
const AVAIL_OFF: usize = 0x0200;
const USED_OFF: usize = 0x0400;
const CMD_OFF: usize = 0x1000;
const RESP_OFF: usize = 0x2000;

/// Per-command slot stride inside the 4 KiB command region (`0x1000..0x2000`).
/// Largest pipelined command (`VirtioGpuTransferToHost2d`) is 56 bytes -> 64-byte alignment.
const PIPE_CMD_STRIDE: usize = 64;
/// Per-response slot stride inside the 4 KiB response region (`0x2000..0x3000`).
/// `VirtioGpuCtrlHdr` is 24 bytes -> 32-byte alignment.
const PIPE_RESP_STRIDE: usize = 32;
/// Maximum 2-descriptor command chains pipelined in a single VirtIO `controlq` kick (`8` for a
/// 16-entry virtqueue: e.g., up to `7` `TRANSFER_TO_HOST_2D` + `1` coalesced `RESOURCE_FLUSH`).
const MAX_PIPELINED_CHAINS: usize = QUEUE_SIZE / 2;

const _: () = {
    assert!(size_of::<VirtioGpuTransferToHost2d>() <= PIPE_CMD_STRIDE);
    assert!(size_of::<VirtioGpuResourceFlush>() <= PIPE_CMD_STRIDE);
    assert!(size_of::<VirtioGpuCtrlHdr>() <= PIPE_RESP_STRIDE);
    assert!(MAX_PIPELINED_CHAINS * PIPE_CMD_STRIDE <= (RESP_OFF - CMD_OFF));
    assert!(MAX_PIPELINED_CHAINS * PIPE_RESP_STRIDE <= (CTRL_DMA_LEN as usize - RESP_OFF));
};

#[inline]
const fn align_up_page(len: u64) -> u64 {
    let mask = (PAGE_SIZE as u64) - 1;
    (len.saturating_add(mask)) & !mask
}

/// Picks the active display mode from `GET_DISPLAY_INFO`, clamping safely to `fb_max_bytes`.
pub fn select_display_mode(
    info: &VirtioGpuRespDisplayInfo,
    fb_max_bytes: usize,
) -> Result<(u32, u32, u32), i64> {
    let mut chosen: Option<(u32, u32, u32)> = None;
    for i in 0..VIRTIO_GPU_MAX_SCANOUTS {
        let pm = info.pmodes[i];
        if pm.enabled != 0 && pm.r.width > 0 && pm.r.height > 0 {
            chosen = Some((i as u32, pm.r.width, pm.r.height));
            break;
        }
    }
    let (scanout_id, mut width, mut height) =
        chosen.unwrap_or((0, DEFAULT_FALLBACK_WIDTH, DEFAULT_FALLBACK_HEIGHT));

    let needed = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4));
    if needed.map_or(true, |b| b > fb_max_bytes) {
        // Fall back to 640×480 if it fits in the caller's backing region.
        let fallback_bytes =
            (DEFAULT_FALLBACK_WIDTH as usize) * (DEFAULT_FALLBACK_HEIGHT as usize) * 4;
        if fallback_bytes <= fb_max_bytes {
            width = DEFAULT_FALLBACK_WIDTH;
            height = DEFAULT_FALLBACK_HEIGHT;
        } else {
            return Err(errno::ERR_INVAL);
        }
    }

    Ok((scanout_id, width, height))
}

/// Userspace VirtIO-PCI 1.0 modern 2D GPU display driver with IOMMU DMA isolation and
/// incremental dirty-rectangle presentation.
pub struct VirtioGpuDriver {
    transport: VirtioPciTransport,
    controlq: SplitVirtqueue<QUEUE_SIZE>,
    width: u32,
    height: u32,
    scanout_id: u32,
    resource_id: u32,
    fb_va: *mut u32,
    fb_iova: u64,
    fb_mapped_len: u64,
    dirty: DirtyTracker,
    faulted: bool,
}

impl VirtioGpuDriver {
    /// Counts the number of VirtIO-GPU PCIe devices (`0x1AF4:0x1050`) across PCIe indices `0..32`.
    pub fn count_gpu_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
        count_virtio_pci_devices(sys, next_ud, VIRTIO_DEV_GPU_MODERN, VIRTIO_DEV_GPU_MODERN)
    }

    /// Discovers the first `virtio-gpu-pci` device (ordinal `0`), sets up `controlq` (queue 0),
    /// queries `GET_DISPLAY_INFO`, IOMMU-maps the backing framebuffer, creates a 2D BGRX
    /// resource, attaches its backing IOVA, and binds it to the active scanout.
    ///
    /// Both `ctrl_dma_va` (at least [`CTRL_DMA_LEN`] bytes) and `fb_user_va` (at least
    /// `fb_max_bytes`, page-aligned) must already be mapped in the caller's address space
    /// (for example via `OP_ANON_RANGE_ADD`).
    #[allow(clippy::too_many_arguments)]
    pub fn probe_and_init(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar_map_base_va: u64,
        ctrl_dma_va: u64,
        ctrl_dma_iova: u64,
        fb_user_va: u64,
        fb_iova: u64,
        fb_max_bytes: usize,
    ) -> Result<Self, i64> {
        Self::probe_nth(
            sys,
            next_ud,
            0,
            bar_map_base_va,
            ctrl_dma_va,
            ctrl_dma_iova,
            fb_user_va,
            fb_iova,
            fb_max_bytes,
        )
    }

    /// Discovers and initializes the `gpu_ordinal`-th `virtio-gpu-pci` device.
    #[allow(clippy::too_many_arguments)]
    pub fn probe_nth(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        gpu_ordinal: usize,
        bar_map_base_va: u64,
        ctrl_dma_va: u64,
        ctrl_dma_iova: u64,
        fb_user_va: u64,
        fb_iova: u64,
        fb_max_bytes: usize,
    ) -> Result<Self, i64> {
        if fb_user_va == 0
            || fb_iova == 0
            || (fb_user_va & 0xFFF) != 0
            || (fb_iova & 0xFFF) != 0
            || fb_max_bytes < PAGE_SIZE
        {
            return Err(errno::ERR_INVAL);
        }

        let transport = VirtioPciTransport::probe_and_attach(
            sys,
            next_ud,
            ProbeConfig {
                transitional_id: VIRTIO_DEV_GPU_MODERN,
                modern_id: VIRTIO_DEV_GPU_MODERN,
                ordinal: gpu_ordinal,
                bar_map_base_va,
                dma_user_va: ctrl_dma_va,
                dma_iova: ctrl_dma_iova,
                dma_len: CTRL_DMA_LEN,
                device_cfg: DeviceCfgMode::Optional,
                require_hw_iommu: false,
            },
        )?;

        let mut controlq = match unsafe { Self::init_transport(&transport) } {
            Ok(q) => q,
            Err(e) => {
                transport.abort_and_unmap(sys, next_ud);
                return Err(e);
            }
        };

        // Step 1: Query host display geometry via GET_DISPLAY_INFO.
        let disp_info = match Self::cmd_get_display_info(&transport, &mut controlq) {
            Ok(info) => info,
            Err(e) => {
                transport.abort_and_unmap(sys, next_ud);
                return Err(e);
            }
        };
        let (scanout_id, width, height) = match select_display_mode(&disp_info, fb_max_bytes) {
            Ok(mode) => mode,
            Err(e) => {
                transport.abort_and_unmap(sys, next_ud);
                return Err(e);
            }
        };

        // Step 2: Map only the required framebuffer pages into the hardware IOMMU domain.
        let fb_byte_len = (width as u64) * (height as u64) * 4;
        let fb_mapped_len = align_up_page(fb_byte_len);
        if (fb_mapped_len as usize) > fb_max_bytes {
            transport.abort_and_unmap(sys, next_ud);
            return Err(errno::ERR_INVAL);
        }
        if let Err(e) = iommu_map_range(
            sys,
            next_ud,
            transport.iommu_cap(),
            fb_user_va,
            fb_iova,
            fb_mapped_len,
        ) {
            transport.abort_and_unmap(sys, next_ud);
            return Err(e);
        }

        // Zero the framebuffer memory before attaching it to the GPU resource.
        let fb_va = fb_user_va as *mut u32;
        let pixel_count = (width as usize) * (height as usize);
        unsafe {
            ptr::write_bytes(fb_va, 0, pixel_count);
        }
        dma_wmb();

        // Step 3: RESOURCE_CREATE_2D -> RESOURCE_ATTACH_BACKING -> SET_SCANOUT.
        let setup_res = Self::setup_2d_scanout(
            &transport,
            &mut controlq,
            scanout_id,
            PRIMARY_RESOURCE_ID,
            width,
            height,
            fb_iova,
            fb_byte_len as u32,
        );
        if let Err(e) = setup_res {
            let _ = unsafe { transport.reset() };
            let _ = iommu_unmap_range(sys, next_ud, transport.iommu_cap(), fb_iova, fb_mapped_len);
            transport.abort_and_unmap(sys, next_ud);
            return Err(e);
        }

        Ok(Self {
            transport,
            controlq,
            width,
            height,
            scanout_id,
            resource_id: PRIMARY_RESOURCE_ID,
            fb_va,
            fb_iova,
            fb_mapped_len,
            dirty: DirtyTracker::full(width, height),
            faulted: false,
        })
    }

    /// Initializes a [`VirtioGpuDriver`] from an already-configured [`VirtioPciTransport`],
    /// `controlq`, and pre-mapped backing framebuffer (useful for host unit tests and custom
    /// transport harnesses).
    ///
    /// Executes `GET_DISPLAY_INFO` -> `RESOURCE_CREATE_2D` -> `RESOURCE_ATTACH_BACKING` ->
    /// `SET_SCANOUT` over `controlq`.
    ///
    /// # Safety
    /// `transport`, `controlq`, and `fb_va` (`fb_max_bytes` bytes) must be valid and properly
    /// aligned for the lifetime of the returned driver.
    pub unsafe fn init_over_transport(
        transport: VirtioPciTransport,
        mut controlq: SplitVirtqueue<QUEUE_SIZE>,
        fb_va: *mut u32,
        fb_iova: u64,
        fb_max_bytes: usize,
    ) -> Result<Self, i64> {
        let disp_info = Self::cmd_get_display_info(&transport, &mut controlq)?;
        let (scanout_id, width, height) = select_display_mode(&disp_info, fb_max_bytes)?;
        let fb_byte_len = (width as u64) * (height as u64) * 4;
        Self::setup_2d_scanout(
            &transport,
            &mut controlq,
            scanout_id,
            PRIMARY_RESOURCE_ID,
            width,
            height,
            fb_iova,
            fb_byte_len as u32,
        )?;
        Ok(Self {
            transport,
            controlq,
            width,
            height,
            scanout_id,
            resource_id: PRIMARY_RESOURCE_ID,
            fb_va,
            fb_iova,
            fb_mapped_len: align_up_page(fb_byte_len),
            dirty: DirtyTracker::full(width, height),
            faulted: false,
        })
    }

    unsafe fn init_transport(
        transport: &VirtioPciTransport,
    ) -> Result<SplitVirtqueue<QUEUE_SIZE>, i64> {
        let _ = unsafe { transport.negotiate_features(0, 0)? };
        let controlq = unsafe { transport.setup_queue(0, DESC_OFF, AVAIL_OFF, USED_OFF)? };
        // Polled synchronous controlq: suppress per-command completion IRQs.
        unsafe { controlq.set_interrupts_enabled(false) };
        unsafe { transport.set_driver_ok() };
        Ok(controlq)
    }

    #[allow(clippy::too_many_arguments)]
    fn setup_2d_scanout(
        transport: &VirtioPciTransport,
        controlq: &mut SplitVirtqueue<QUEUE_SIZE>,
        scanout_id: u32,
        resource_id: u32,
        width: u32,
        height: u32,
        fb_iova: u64,
        fb_byte_len: u32,
    ) -> Result<(), i64> {
        let create = VirtioGpuResourceCreate2d::new(
            resource_id,
            VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            width,
            height,
        );
        Self::exec_nodata(transport, controlq, &create)?;

        let attach = VirtioGpuResourceAttachBackingSingle::new(resource_id, fb_iova, fb_byte_len);
        Self::exec_nodata(transport, controlq, &attach)?;

        let scanout = VirtioGpuSetScanout::new(
            scanout_id,
            resource_id,
            VirtioGpuRect::new(0, 0, width, height),
        );
        Self::exec_nodata(transport, controlq, &scanout)?;
        Ok(())
    }

    /// Submits a typed command `req` and reads back a typed response `Resp` over `controlq`.
    fn exec_cmd<Req: Copy, Resp: Copy>(
        transport: &VirtioPciTransport,
        controlq: &mut SplitVirtqueue<QUEUE_SIZE>,
        req: &Req,
    ) -> Result<Resp, i64> {
        let dma_va = transport.dma_va();
        let dma_iova = transport.dma_iova();
        let req_len = size_of::<Req>() as u32;
        let resp_len = size_of::<Resp>() as u32;

        unsafe {
            ptr::write_volatile(dma_va.add(CMD_OFF) as *mut Req, *req);
            ptr::write_bytes(dma_va.add(RESP_OFF), 0, size_of::<Resp>());
            dma_wmb();

            controlq.write_chain(
                0,
                &[
                    (dma_iova + CMD_OFF as u64, req_len, 0),
                    (dma_iova + RESP_OFF as u64, resp_len, VIRTQ_DESC_F_WRITE),
                ],
            );
            controlq.submit_and_wait(0)?;
            dma_rmb();
            Ok(ptr::read_volatile(dma_va.add(RESP_OFF) as *const Resp))
        }
    }

    fn exec_nodata<Req: Copy>(
        transport: &VirtioPciTransport,
        controlq: &mut SplitVirtqueue<QUEUE_SIZE>,
        req: &Req,
    ) -> Result<(), i64> {
        let resp: VirtioGpuCtrlHdr = Self::exec_cmd(transport, controlq, req)?;
        if resp.hdr_type == VIRTIO_GPU_RESP_OK_NODATA {
            Ok(())
        } else {
            Err(errno::ERR_INVAL)
        }
    }

    fn cmd_get_display_info(
        transport: &VirtioPciTransport,
        controlq: &mut SplitVirtqueue<QUEUE_SIZE>,
    ) -> Result<VirtioGpuRespDisplayInfo, i64> {
        let req = VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_GET_DISPLAY_INFO);
        let resp: VirtioGpuRespDisplayInfo = Self::exec_cmd(transport, controlq, &req)?;
        if resp.hdr.hdr_type == VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
            Ok(resp)
        } else {
            Err(errno::ERR_INVAL)
        }
    }

    /// Active scanout width in pixels.
    #[inline]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Active scanout height in pixels.
    #[inline]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Framebuffer row stride in pixels (equal to `width`).
    #[inline]
    pub const fn stride(&self) -> u32 {
        self.width
    }

    /// VirtIO-GPU pixel format (`VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM`).
    #[inline]
    pub const fn format(&self) -> u32 {
        VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM
    }

    /// Active scanout index (`0..16`).
    #[inline]
    pub const fn scanout_id(&self) -> u32 {
        self.scanout_id
    }

    /// Attached hardware IOMMU backend kind (`cairn_abi::iommu_kind::*`).
    #[inline]
    pub const fn iommu_kind(&self) -> u32 {
        self.transport.iommu_kind()
    }

    /// IOMMU-mapped base IOVA of the framebuffer backing memory.
    #[inline]
    pub const fn fb_iova(&self) -> u64 {
        self.fb_iova
    }

    /// Current dirty bounding rectangle pending presentation, if any.
    #[inline]
    pub const fn dirty_rect(&self) -> Option<DirtyRect> {
        self.dirty.union_rect()
    }

    /// Returns a [`Canvas`] view over the backing framebuffer that automatically accumulates
    /// multi-rectangle dirty updates for [`Self::present`].
    #[inline]
    pub fn canvas_mut(&mut self) -> Canvas<'_> {
        let len = (self.width as usize) * (self.height as usize);
        let pixels = unsafe { slice::from_raw_parts_mut(self.fb_va, len) };
        Canvas::with_dirty_list(self.width, self.height, self.width, pixels, &mut self.dirty)
    }

    /// Resets the VirtIO-GPU PCI device and reinitializes `controlq` and the 2D scanout
    /// resource after a `controlq` timeout or fatal error so in-flight descriptors are never
    /// overwritten while still owned by the device.
    pub fn reset_and_reinit(&mut self) -> Result<(), i64> {
        let _ = unsafe { self.transport.reset() };
        let mut controlq = unsafe { Self::init_transport(&self.transport)? };
        let fb_byte_len = (self.width as u64) * (self.height as u64) * 4;
        Self::setup_2d_scanout(
            &self.transport,
            &mut controlq,
            self.scanout_id,
            self.resource_id,
            self.width,
            self.height,
            self.fb_iova,
            fb_byte_len as u32,
        )?;
        self.controlq = controlq;
        self.faulted = false;
        self.dirty = DirtyTracker::full(self.width, self.height);
        Ok(())
    }

    /// Transfers each disjoint accumulated dirty rectangle (`TRANSFER_TO_HOST_2D`) and emits a
    /// **single** coalesced `RESOURCE_FLUSH` covering their union bounding box.
    ///
    /// Pipelining up to `7` transfers + `1` flush (`8` descriptor chains) into one VirtIO kick
    /// minimizes both VM exits and QEMU host display (`dpy_gfx_update`) redraws per frame.
    ///
    /// Returns `Ok(())` immediately as a no-op if no pixels have changed since the last flush.
    pub fn present(&mut self) -> Result<(), i64> {
        if self.faulted {
            self.reset_and_reinit()?;
        }
        let mut rects = [DirtyRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }; MAX_DIRTY_RECTS];
        let count = self.dirty.take_rects(&mut rects);
        if count == 0 {
            return Ok(());
        }

        // Compute the union bounding box across all dirty rects for a single host flush.
        let mut min_x = rects[0].x;
        let mut min_y = rects[0].y;
        let mut max_x = rects[0].x.saturating_add(rects[0].width);
        let mut max_y = rects[0].y.saturating_add(rects[0].height);
        for rect in &rects[1..count] {
            min_x = min_x.min(rect.x);
            min_y = min_y.min(rect.y);
            max_x = max_x.max(rect.x.saturating_add(rect.width));
            max_y = max_y.max(rect.y.saturating_add(rect.height));
        }
        let union_gpu_rect = VirtioGpuRect::new(
            min_x,
            min_y,
            max_x.saturating_sub(min_x),
            max_y.saturating_sub(min_y),
        );

        // Ensure all CPU framebuffer pixel stores are visible to PCIe DMA before submitting.
        dma_wmb();

        let dma_va = self.transport.dma_va();
        let dma_iova = self.transport.dma_iova();
        let xfer_len = size_of::<VirtioGpuTransferToHost2d>() as u32;
        let flush_len = size_of::<VirtioGpuResourceFlush>() as u32;
        let resp_len = size_of::<VirtioGpuCtrlHdr>() as u32;

        let mut pos = 0usize;
        let mut flushed = false;
        while pos < count || !flushed {
            let remaining = count - pos;
            let include_flush = remaining < MAX_PIPELINED_CHAINS;
            let batch_xfers = remaining.min(MAX_PIPELINED_CHAINS);
            let total_cmds = batch_xfers + usize::from(include_flush);

            unsafe {
                for i in 0..batch_xfers {
                    let rect = rects[pos + i];
                    let gpu_rect = rect.to_gpu_rect();
                    let offset = ((rect.y as u64) * (self.width as u64) + (rect.x as u64)) * 4;

                    let cmd_off = CMD_OFF + i * PIPE_CMD_STRIDE;
                    let resp_off = RESP_OFF + i * PIPE_RESP_STRIDE;
                    let transfer =
                        VirtioGpuTransferToHost2d::new(self.resource_id, gpu_rect, offset);
                    ptr::write_volatile(
                        dma_va.add(cmd_off) as *mut VirtioGpuTransferToHost2d,
                        transfer,
                    );
                    ptr::write_bytes(dma_va.add(resp_off), 0, size_of::<VirtioGpuCtrlHdr>());
                    let head = (i * 2) as u16;
                    self.controlq.write_chain(
                        head,
                        &[
                            (dma_iova + cmd_off as u64, xfer_len, 0),
                            (dma_iova + resp_off as u64, resp_len, VIRTQ_DESC_F_WRITE),
                        ],
                    );
                    self.controlq.push_avail_staged(head);
                }

                if include_flush {
                    let s = batch_xfers;
                    let cmd_off = CMD_OFF + s * PIPE_CMD_STRIDE;
                    let resp_off = RESP_OFF + s * PIPE_RESP_STRIDE;
                    let flush = VirtioGpuResourceFlush::new(self.resource_id, union_gpu_rect);
                    ptr::write_volatile(
                        dma_va.add(cmd_off) as *mut VirtioGpuResourceFlush,
                        flush,
                    );
                    ptr::write_bytes(dma_va.add(resp_off), 0, size_of::<VirtioGpuCtrlHdr>());
                    let head = (s * 2) as u16;
                    self.controlq.write_chain(
                        head,
                        &[
                            (dma_iova + cmd_off as u64, flush_len, 0),
                            (dma_iova + resp_off as u64, resp_len, VIRTQ_DESC_F_WRITE),
                        ],
                    );
                    self.controlq.push_avail_staged(head);
                    flushed = true;
                }

                // Publish all staged descriptor chains and ring the VirtIO doorbell ONCE.
                self.controlq.commit_avail();
                self.controlq.notify();

                // Drain all completions for this pipelined batch.
                for _ in 0..total_cmds {
                    if let Err(e) = self.controlq.wait_used() {
                        // Chains remain in-flight in the device; refuse to overwrite live
                        // descriptors or DMA buffers until reset + reinit succeeds.
                        self.faulted = true;
                        self.dirty = DirtyTracker::full(self.width, self.height);
                        return Err(e);
                    }
                }
                dma_rmb();

                for s in 0..total_cmds {
                    let resp_off = RESP_OFF + s * PIPE_RESP_STRIDE;
                    let resp =
                        ptr::read_volatile(dma_va.add(resp_off) as *const VirtioGpuCtrlHdr);
                    if resp.hdr_type != VIRTIO_GPU_RESP_OK_NODATA {
                        return Err(errno::ERR_INVAL);
                    }
                }
            }

            pos += batch_xfers;
        }

        Ok(())
    }

    /// Marks the entire framebuffer dirty and presents it to the host display.
    pub fn present_full(&mut self) -> Result<(), i64> {
        self.dirty = DirtyTracker::full(self.width, self.height);
        self.present()
    }

    /// Detaches the scanout/backing resource, resets the VirtIO-GPU PCI device, and unmaps
    /// the framebuffer and controlq DMA regions from the hardware IOMMU domain.
    pub fn shutdown_and_unmap(
        mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        // Best-effort VirtIO-GPU 2D resource teardown before resetting the PCI device.
        if !self.faulted {
            let disable_scanout =
                VirtioGpuSetScanout::new(self.scanout_id, 0, VirtioGpuRect::new(0, 0, 0, 0));
            let _ = Self::exec_nodata(&self.transport, &mut self.controlq, &disable_scanout);

            let detach = VirtioGpuResourceDetachBacking::new(self.resource_id);
            let _ = Self::exec_nodata(&self.transport, &mut self.controlq, &detach);

            let unref = VirtioGpuResourceUnref::new(self.resource_id);
            let _ = Self::exec_nodata(&self.transport, &mut self.controlq, &unref);
        }

        // Always reset the PCI device BEFORE unmapping framebuffer IOMMU pages so the device
        // cannot perform DMA against unmapped backing pages if detach/unref failed or timed out.
        let _ = unsafe { self.transport.reset() };

        let fb_unmap = iommu_unmap_range(
            sys,
            next_ud,
            self.transport.iommu_cap(),
            self.fb_iova,
            self.fb_mapped_len,
        );
        let ctrl_unmap = self.transport.shutdown_and_unmap(sys, next_ud);
        fb_unmap.and(ctrl_unmap)
    }
}
