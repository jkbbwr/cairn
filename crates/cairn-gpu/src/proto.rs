//! VirtIO-GPU 2D specification wire structures and constants (VirtIO 1.2 §5.7).

use core::mem::{offset_of, size_of};

/// Modern VirtIO-GPU PCI device ID (`0x1040 + 16 = 0x1050`).
pub const VIRTIO_DEV_GPU_MODERN: u16 = 0x1050;

/// Maximum number of display scanouts reported by `VIRTIO_GPU_CMD_GET_DISPLAY_INFO`.
pub const VIRTIO_GPU_MAX_SCANOUTS: usize = 16;

/// Control header flag requesting a host fence on completion.
pub const VIRTIO_GPU_FLAG_FENCE: u32 = 1 << 0;

// 2D control command types (VirtIO 1.2 §5.7.6.7).
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
pub const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;

// Control response types (VirtIO 1.2 §5.7.6.7).
pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;

// Error response types (VirtIO 1.2 §5.7.6.7).
pub const VIRTIO_GPU_RESP_ERR_UNSPEC: u32 = 0x1200;
pub const VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
pub const VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
pub const VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
pub const VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID: u32 = 0x1204;
pub const VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

// 2D resource pixel formats (`enum virtio_gpu_formats`).
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM: u32 = 3;
pub const VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM: u32 = 4;
pub const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: u32 = 67;
pub const VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM: u32 = 68;
pub const VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM: u32 = 121;
pub const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM: u32 = 134;

/// Common 24-byte header prefixed to every VirtIO-GPU control request and response.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuCtrlHdr {
    pub hdr_type: u32,
    pub flags: u32,
    pub fence_id: u64,
    pub ctx_id: u32,
    pub ring_idx: u8,
    pub padding: [u8; 3],
}

impl VirtioGpuCtrlHdr {
    /// Creates a control header with command/response type `hdr_type` and zeroed metadata.
    #[inline]
    pub const fn new(hdr_type: u32) -> Self {
        Self {
            hdr_type,
            flags: 0,
            fence_id: 0,
            ctx_id: 0,
            ring_idx: 0,
            padding: [0; 3],
        }
    }
}

/// 2D pixel rectangle (`x, y, width, height`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl VirtioGpuRect {
    /// Creates a new rectangle.
    #[inline]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
}

/// Single display scanout descriptor within [`VirtioGpuRespDisplayInfo`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuDisplayOne {
    pub r: VirtioGpuRect,
    pub enabled: u32,
    pub flags: u32,
}

/// Response payload for `VIRTIO_GPU_CMD_GET_DISPLAY_INFO` (`VIRTIO_GPU_RESP_OK_DISPLAY_INFO`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioGpuRespDisplayInfo {
    pub hdr: VirtioGpuCtrlHdr,
    pub pmodes: [VirtioGpuDisplayOne; VIRTIO_GPU_MAX_SCANOUTS],
}

impl Default for VirtioGpuRespDisplayInfo {
    fn default() -> Self {
        Self {
            hdr: VirtioGpuCtrlHdr::default(),
            pmodes: [VirtioGpuDisplayOne::default(); VIRTIO_GPU_MAX_SCANOUTS],
        }
    }
}

/// Request payload for `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuResourceCreate2d {
    pub hdr: VirtioGpuCtrlHdr,
    pub resource_id: u32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
}

impl VirtioGpuResourceCreate2d {
    /// Creates a `RESOURCE_CREATE_2D` request.
    #[inline]
    pub const fn new(resource_id: u32, format: u32, width: u32, height: u32) -> Self {
        Self {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D),
            resource_id,
            format,
            width,
            height,
        }
    }
}

/// Backing memory scatter-gather entry following [`VirtioGpuResourceAttachBacking`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuMemEntry {
    pub addr: u64,
    pub length: u32,
    pub padding: u32,
}

impl VirtioGpuMemEntry {
    /// Creates a single backing memory segment at device IOVA `addr` of `length` bytes.
    #[inline]
    pub const fn new(addr: u64, length: u32) -> Self {
        Self {
            addr,
            length,
            padding: 0,
        }
    }
}

/// Request header for `VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING`.
///
/// Followed immediately in the controlq out-buffer by `nr_entries` [`VirtioGpuMemEntry`] records.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuResourceAttachBacking {
    pub hdr: VirtioGpuCtrlHdr,
    pub resource_id: u32,
    pub nr_entries: u32,
}

impl VirtioGpuResourceAttachBacking {
    /// Creates a `RESOURCE_ATTACH_BACKING` request header.
    #[inline]
    pub const fn new(resource_id: u32, nr_entries: u32) -> Self {
        Self {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING),
            resource_id,
            nr_entries,
        }
    }
}

/// Request payload for `VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuResourceDetachBacking {
    pub hdr: VirtioGpuCtrlHdr,
    pub resource_id: u32,
    pub padding: u32,
}

impl VirtioGpuResourceDetachBacking {
    /// Creates a `RESOURCE_DETACH_BACKING` request.
    #[inline]
    pub const fn new(resource_id: u32) -> Self {
        Self {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING),
            resource_id,
            padding: 0,
        }
    }
}

/// Request payload for `VIRTIO_GPU_CMD_SET_SCANOUT`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuSetScanout {
    pub hdr: VirtioGpuCtrlHdr,
    pub r: VirtioGpuRect,
    pub scanout_id: u32,
    pub resource_id: u32,
}

impl VirtioGpuSetScanout {
    /// Creates a `SET_SCANOUT` request binding `resource_id` to `scanout_id`.
    #[inline]
    pub const fn new(scanout_id: u32, resource_id: u32, r: VirtioGpuRect) -> Self {
        Self {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_SET_SCANOUT),
            r,
            scanout_id,
            resource_id,
        }
    }
}

/// Request payload for `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuTransferToHost2d {
    pub hdr: VirtioGpuCtrlHdr,
    pub r: VirtioGpuRect,
    pub offset: u64,
    pub resource_id: u32,
    pub padding: u32,
}

impl VirtioGpuTransferToHost2d {
    /// Creates a `TRANSFER_TO_HOST_2D` request.
    ///
    /// `offset` is the byte offset into the backing framebuffer corresponding to `(r.x, r.y)`.
    #[inline]
    pub const fn new(resource_id: u32, r: VirtioGpuRect, offset: u64) -> Self {
        Self {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D),
            r,
            offset,
            resource_id,
            padding: 0,
        }
    }
}

/// Request payload for `VIRTIO_GPU_CMD_RESOURCE_FLUSH`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuResourceFlush {
    pub hdr: VirtioGpuCtrlHdr,
    pub r: VirtioGpuRect,
    pub resource_id: u32,
    pub padding: u32,
}

impl VirtioGpuResourceFlush {
    /// Creates a `RESOURCE_FLUSH` request.
    #[inline]
    pub const fn new(resource_id: u32, r: VirtioGpuRect) -> Self {
        Self {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_FLUSH),
            r,
            resource_id,
            padding: 0,
        }
    }
}

/// Request payload for `VIRTIO_GPU_CMD_RESOURCE_UNREF`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuResourceUnref {
    pub hdr: VirtioGpuCtrlHdr,
    pub resource_id: u32,
    pub padding: u32,
}

impl VirtioGpuResourceUnref {
    /// Creates a `RESOURCE_UNREF` request.
    #[inline]
    pub const fn new(resource_id: u32) -> Self {
        Self {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_UNREF),
            resource_id,
            padding: 0,
        }
    }
}

/// Contiguous single-segment `RESOURCE_ATTACH_BACKING` request + [`VirtioGpuMemEntry`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioGpuResourceAttachBackingSingle {
    pub attach: VirtioGpuResourceAttachBacking,
    pub entry: VirtioGpuMemEntry,
}

impl VirtioGpuResourceAttachBackingSingle {
    /// Builds a single-entry `RESOURCE_ATTACH_BACKING` command for contiguous IOVA backing.
    #[inline]
    pub const fn new(resource_id: u32, addr: u64, length: u32) -> Self {
        Self {
            attach: VirtioGpuResourceAttachBacking::new(resource_id, 1),
            entry: VirtioGpuMemEntry::new(addr, length),
        }
    }
}

const _: () = {
    assert!(size_of::<VirtioGpuCtrlHdr>() == 24);
    assert!(offset_of!(VirtioGpuCtrlHdr, hdr_type) == 0);
    assert!(offset_of!(VirtioGpuCtrlHdr, flags) == 4);
    assert!(offset_of!(VirtioGpuCtrlHdr, fence_id) == 8);
    assert!(offset_of!(VirtioGpuCtrlHdr, ctx_id) == 16);
    assert!(offset_of!(VirtioGpuCtrlHdr, ring_idx) == 20);

    assert!(size_of::<VirtioGpuRect>() == 16);
    assert!(size_of::<VirtioGpuDisplayOne>() == 24);
    assert!(size_of::<VirtioGpuRespDisplayInfo>() == 24 + 16 * 24);

    assert!(size_of::<VirtioGpuResourceCreate2d>() == 40);
    assert!(size_of::<VirtioGpuMemEntry>() == 16);
    assert!(size_of::<VirtioGpuResourceAttachBacking>() == 32);
    assert!(size_of::<VirtioGpuResourceAttachBackingSingle>() == 48);
    assert!(size_of::<VirtioGpuResourceDetachBacking>() == 32);
    assert!(size_of::<VirtioGpuSetScanout>() == 48);
    assert!(size_of::<VirtioGpuTransferToHost2d>() == 56);
    assert!(offset_of!(VirtioGpuTransferToHost2d, offset) == 40);
    assert!(offset_of!(VirtioGpuTransferToHost2d, resource_id) == 48);
    assert!(size_of::<VirtioGpuResourceFlush>() == 48);
    assert!(size_of::<VirtioGpuResourceUnref>() == 32);
};
