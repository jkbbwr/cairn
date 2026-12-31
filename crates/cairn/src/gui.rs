//! Shared native GUI windowing & zero-copy `MemoryObject` pixel surface helpers
//! (`cairn::gui`) over `cairn.fb.v1` + `cairn-gpu`.
//!
//! Provides `fb-svc` connection setup, `OP_MEM_ALLOC`/`OP_MEM_MAP` backbuffer
//! management, 4 MiB quota resize fallback, lifecycle cancellation polling, and teardown
//! for graphical Cairn applications.

use core::ptr::NonNull;
use core::slice;

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, TrustTier,
    cap_rights, opcode,
};
use cairn_rt::{SlabView, SystemRing};
use cairn_svc::fb::FbServiceClient;

pub use cairn_gpu::{Canvas, DirtyRect, canvas::Rect};
pub use cairn_svc::fb::{FbInputEvent, MAX_CLIPBOARD_BYTES, fb_input_kind};

use crate::error::{Error, Result};
use crate::lifecycle::{self, LifecycleEvent, LifecycleState};
use crate::std::env;

const EVENT_QUEUE_CAP: usize = 32;

/// Configuration for opening a [`GuiWindow`] on `fb-svc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuiWindowConfig<'a> {
    pub title: &'a str,
    pub tier: TrustTier,
    pub default_width: u32,
    pub default_height: u32,
    pub min_width: u32,
    pub min_height: u32,
    pub max_width: u32,
    pub max_height: u32,
    /// Upper 32-bit application tag mixed into `OP_CAP_SEND` escrow sequence tokens.
    pub token_tag: u32,
}

impl<'a> GuiWindowConfig<'a> {
    /// Creates a [`GuiWindowConfig`] with `TrustTier::User`, `240×180` minimum bounds,
    /// and `1920×1200` maximum bounds.
    pub const fn new(title: &'a str, default_width: u32, default_height: u32) -> Self {
        Self {
            title,
            tier: TrustTier::User,
            default_width,
            default_height,
            min_width: 240,
            min_height: 180,
            max_width: 1920,
            max_height: 1200,
            token_tag: 0x4755_4957, // "GUIW"
        }
    }

    #[inline]
    pub const fn with_tier(mut self, tier: TrustTier) -> Self {
        self.tier = tier;
        self
    }

    #[inline]
    pub const fn with_min_size(mut self, min_width: u32, min_height: u32) -> Self {
        self.min_width = min_width;
        self.min_height = min_height;
        self
    }

    #[inline]
    pub const fn with_max_size(mut self, max_width: u32, max_height: u32) -> Self {
        self.max_width = max_width;
        self.max_height = max_height;
        self
    }

    #[inline]
    pub const fn with_token_tag(mut self, token_tag: u32) -> Self {
        self.token_tag = token_tag;
        self
    }

    /// Clamps `(w, h)` safely into `[min..=max]`.
    #[inline]
    pub const fn clamp_size(&self, w: u32, h: u32) -> (u32, u32) {
        let min_w = if self.min_width == 0 { 1 } else { self.min_width };
        let min_h = if self.min_height == 0 { 1 } else { self.min_height };
        let max_w = if self.max_width < min_w { min_w } else { self.max_width };
        let max_h = if self.max_height < min_h { min_h } else { self.max_height };
        let cw = if w < min_w {
            min_w
        } else if w > max_w {
            max_w
        } else {
            w
        };
        let ch = if h < min_h {
            min_h
        } else if h > max_h {
            max_h
        } else {
            h
        };
        (cw, ch)
    }
}

/// Validates an `OP_MEM_MAP` completion for a pixel surface backbuffer of `byte_len` bytes.
///
/// Ensures the mapping succeeded, returned a non-zero VA, and mapped **at least** `byte_len`
/// bytes (preventing out-of-bounds slice construction if the kernel returns a shorter mapping).
#[inline]
pub const fn validate_map_result(map_result: i64, mapped_va: u64, byte_len: usize) -> bool {
    if byte_len == 0 || mapped_va == 0 {
        return false;
    }
    if byte_len > (i64::MAX as usize) {
        return false;
    }
    map_result >= (byte_len as i64)
}

/// Computes a proportionally scaled fallback surface size (`3/4` of requested width/height,
/// clamped to `[min..=max]`) for tight 4 MiB domain memory quotas when simultaneous old+new
/// surface allocation during a resize exceeds quota.
#[inline]
pub const fn compute_quota_fallback_size(
    w: u32,
    h: u32,
    min_w: u32,
    min_h: u32,
    max_w: u32,
    max_h: u32,
) -> (u32, u32) {
    let fw = (w.saturating_mul(3)) / 4;
    let fh = (h.saturating_mul(3)) / 4;
    let cw = if fw < min_w {
        min_w
    } else if fw > max_w {
        max_w
    } else {
        fw
    };
    let ch = if fh < min_h {
        min_h
    } else if fh > max_h {
        max_h
    } else {
        fh
    };
    (cw, ch)
}

/// Packs an `OP_CAP_SEND` escrow sequence token from `(tag, seq, surface_id)`.
#[inline]
pub const fn escrow_token(tag: u32, seq: u64, surface_id: u32) -> u64 {
    ((tag as u64) << 32) | ((seq & 0xFFFF) << 16) | ((surface_id as u64) & 0xFFFF)
}

/// Zero-copy `MemoryObject`-backed `B8G8R8X8` pixel surface mapped RW in the client domain
/// and shared RO (`READ | MAP`) with `fb-svc`.
pub struct SurfaceMemory {
    width: u32,
    height: u32,
    cap: CapId,
    va: u64,
    len: u64,
    released: bool,
}

impl SurfaceMemory {
    /// Allocates and maps a page-aligned `MemoryObject` large enough for `(width, height)`
    /// 32-bit BGRX pixels.
    ///
    /// Strictly validates `map_cqe.result >= byte_len as i64` and `map_cqe.aux64 != 0`;
    /// cleans up any partial mapping and capability slot on failure.
    pub fn allocate(width: u32, height: u32) -> Option<Self> {
        let byte_len = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
        if byte_len == 0 || byte_len > (i64::MAX as usize) {
            return None;
        }
        let pages = (byte_len as u64).div_ceil(PAGE_SIZE as u64).max(1);

        crate::__rt::with_runtime(|rt| {
            let alloc_ud = rt.alloc_ud();
            let alloc_cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_MEM_ALLOC,
                    cap_or_grant: CapId::SELF_QUOTA.raw(),
                    user_data: alloc_ud,
                    args: [pages, 0, 0, 0],
                    ..Sqe::default()
                })
                .ok()?;
            if alloc_cqe.result < 0 {
                return None;
            }
            let cap = CapId(alloc_cqe.result as u32);

            let map_ud = rt.alloc_ud();
            let map_cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_MEM_MAP,
                    cap_or_grant: cap.raw(),
                    user_data: map_ud,
                    args: [
                        CapId::SELF_DOMAIN.raw() as u64,
                        0,
                        (cap_rights::READ | cap_rights::WRITE) as u64,
                        0,
                    ],
                    ..Sqe::default()
                })
                .ok()?;

            if !validate_map_result(map_cqe.result, map_cqe.aux64, byte_len) {
                if map_cqe.result > 0 && map_cqe.aux64 != 0 {
                    let unmap_ud = rt.alloc_ud();
                    let _ = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_MEM_UNMAP,
                        cap_or_grant: CapId::SELF_DOMAIN.raw(),
                        user_data: unmap_ud,
                        args: [map_cqe.aux64, map_cqe.result as u64, 0, 0],
                        ..Sqe::default()
                    });
                }
                let close_ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_CLOSE,
                    cap_or_grant: cap.raw(),
                    user_data: close_ud,
                    ..Sqe::default()
                });
                return None;
            }

            Some(Self {
                width,
                height,
                cap,
                va: map_cqe.aux64,
                len: map_cqe.result as u64,
                released: false,
            })
        })
        .flatten()
    }

    #[inline]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[inline]
    pub const fn height(&self) -> u32 {
        self.height
    }

    #[inline]
    pub const fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    #[inline]
    pub const fn cap(&self) -> CapId {
        self.cap
    }

    #[inline]
    pub fn pixels(&self) -> &[u32] {
        let count = (self.width as usize) * (self.height as usize);
        unsafe { slice::from_raw_parts(self.va as *const u32, count) }
    }

    #[inline]
    pub fn pixels_mut(&mut self) -> &mut [u32] {
        let count = (self.width as usize) * (self.height as usize);
        unsafe { slice::from_raw_parts_mut(self.va as *mut u32, count) }
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let va = self.va;
        let len = self.len;
        let cap = self.cap;
        let _ = crate::__rt::with_runtime(|rt| {
            let unmap_ud = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: unmap_ud,
                args: [va, len, 0, 0],
                ..Sqe::default()
            });
            let close_ud = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: cap.raw(),
                user_data: close_ud,
                ..Sqe::default()
            });
        });
    }

    /// Explicitly unmaps and closes this surface's `MemoryObject`.
    pub fn release(mut self) {
        self.release_inner();
    }
}

impl Drop for SurfaceMemory {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Returns `true` if `fb-svc` launch environment properties (`FB_GRANT_ID`, `FB_PROD_VA`,
/// or `FB_ENDPOINT_CAP`) are present in this process's `LaunchBlock`.
pub fn has_fb_env() -> bool {
    env::var::<u64>("FB_GRANT_ID").is_some_and(|v| v != 0)
        || env::var::<u64>("FB_PROD_VA").is_some_and(|v| v != 0)
        || env::var::<CapId>("FB_ENDPOINT_CAP").is_some_and(|c| c != CapId::INVALID)
}

/// Connects an [`FbServiceClient`] from the standard `FB_*` launch properties populated by
/// `init` when launching graphical applications under `fb-svc`.
///
/// Prefers the unified capability-grant path (`FB_GRANT_ID` / `FB_SEQ_TOKEN` escrowed over
/// `CapId::BOOTSTRAP_ENDPOINT` so `cairn.proc.v1` remains the universal bootstrap ring for
/// every CLI and GUI process), falling back to legacy direct `FB_PROD_VA` mapping if present.
///
/// Returns `(client, endpoint_cap)` or `None` if not launched in a graphical session.
pub fn connect_fb_from_env() -> Option<(FbServiceClient, CapId)> {
    const FB_RING_VA: u64 = 0x0000_0000_0C40_0000;
    const DEFAULT_FB_SLAB_SLOTS: u32 = 16;

    if let Some(grant_id) = env::var::<u64>("FB_GRANT_ID").filter(|&v| v > 0) {
        let seq_tok = env::var::<u64>("FB_SEQ_TOKEN").unwrap_or(0);
        return crate::__rt::with_runtime(|rt| {
            let ud_recv = rt.alloc_ud();
            let recv = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_CAP_RECV,
                    cap_or_grant: CapId::BOOTSTRAP_ENDPOINT.raw(),
                    user_data: ud_recv,
                    // dst_slot = 0: kernel auto-allocates any free CSpace slot.
                    args: [grant_id, 0, seq_tok, 0],
                    ..Sqe::default()
                })
                .ok()?;
            if recv.result <= 0 {
                return None;
            }
            let fb_ep_cap = CapId(recv.result as u32);
            let ud_ring = rt.alloc_ud();
            let ring_cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_RING_CREATE,
                    flags: 0,
                    cap_or_grant: fb_ep_cap.raw(),
                    user_data: ud_ring,
                    // role=1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
                    args: [FB_RING_VA, 1, 0, 0],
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
            if ring_len < 2 || !ring_len.is_power_of_two() || slot_size < PAGE_SIZE as u32 {
                return None;
            }
            let ring = unsafe {
                RingProducer::new(
                    NonNull::new(FB_RING_VA as usize as *mut ProducerControl)?,
                    NonNull::new((FB_RING_VA + PAGE_SIZE as u64) as usize as *mut ConsumerControl)?,
                    NonNull::new((FB_RING_VA + 64) as usize as *mut Sqe)?,
                    ring_len,
                    NonNull::new((FB_RING_VA + PAGE_SIZE as u64 + 64) as usize as *mut Cqe)?,
                    ring_len,
                )
            };
            let slab = unsafe {
                SlabView::new(
                    (FB_RING_VA + (2 * PAGE_SIZE) as u64) as usize as *mut u8,
                    slab_slot,
                    slab_gen,
                    slot_size,
                    DEFAULT_FB_SLAB_SLOTS,
                )
            };
            Some((
                FbServiceClient::new(ring, slab, db_cap).with_endpoint(fb_ep_cap),
                fb_ep_cap,
            ))
        })
        .flatten();
    }

    let prod_va = env::var::<u64>("FB_PROD_VA")?;
    let cons_va = env::var::<u64>("FB_CONS_VA")?;
    let sq_va = env::var::<u64>("FB_SQ_VA")?;
    let cq_va = env::var::<u64>("FB_CQ_VA")?;
    let ring_len = env::var::<u64>("FB_RING_LEN")? as u32;
    let slab_va = env::var::<u64>("FB_SLAB_VA")?;
    let slab_slot = env::var::<u64>("FB_SLAB_SLOT")? as u16;
    let slab_gen = env::var::<u64>("FB_SLAB_GEN")? as u16;
    let slab_slot_size = env::var::<u64>("FB_SLAB_SLOT_SIZE")? as u32;
    let slab_slot_count = env::var::<u64>("FB_SLAB_SLOT_COUNT")? as u32;
    let doorbell = env::var::<CapId>("FB_DOORBELL_CAP").unwrap_or(CapId::INVALID);
    let endpoint = env::var::<CapId>("FB_ENDPOINT_CAP").unwrap_or(CapId::INVALID);

    if prod_va == 0
        || cons_va == 0
        || sq_va == 0
        || cq_va == 0
        || ring_len == 0
        || slab_va == 0
        || slab_slot_size == 0
        || slab_slot_count < 2
    {
        return None;
    }

    let ring = unsafe {
        RingProducer::new(
            NonNull::new(prod_va as *mut ProducerControl)?,
            NonNull::new(cons_va as *mut ConsumerControl)?,
            NonNull::new(sq_va as *mut Sqe)?,
            ring_len,
            NonNull::new(cq_va as *mut Cqe)?,
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            slab_va as *mut u8,
            slab_slot,
            slab_gen,
            slab_slot_size,
            slab_slot_count,
        )
    };
    Some((
        FbServiceClient::new(ring, slab, doorbell).with_endpoint(endpoint),
        endpoint,
    ))
}

/// High-level native graphical window bound to an `fb-svc` compositor surface and backed
/// by a zero-copy `MemoryObject` pixel buffer.
pub struct GuiWindow {
    fb: FbServiceClient,
    endpoint_cap: CapId,
    surface_id: u32,
    surface: SurfaceMemory,
    attach_seq: u64,
    min_width: u32,
    min_height: u32,
    max_width: u32,
    max_height: u32,
    token_tag: u32,
    event_buf: [FbInputEvent; EVENT_QUEUE_CAP],
    event_head: usize,
    event_len: usize,
    closed: bool,
}

impl GuiWindow {
    /// Returns `true` if `fb-svc` launch environment properties are present.
    #[inline]
    pub fn has_fb_env() -> bool {
        has_fb_env()
    }

    /// Opens a compositor window on `fb-svc`, queries the compositor's initial tile
    /// dimensions, allocates a validated `MemoryObject` backbuffer (with 4 MiB quota
    /// fallback), attaches it read-only via `OP_CAP_SEND`, and sets `LifecycleState::Running`.
    pub fn open(cfg: GuiWindowConfig<'_>) -> Result<Self> {
        let (mut fb, endpoint_cap) = connect_fb_from_env()
            .ok_or(Error::NotAvailable("fb-svc channel (launch inside `just gui`)"))?;
        let (def_w, def_h) = cfg.clamp_size(cfg.default_width, cfg.default_height);

        let surface_id = crate::__rt::try_with_runtime(|rt| {
            let sys_ring: &mut SystemRing = rt.sys;
            fb.surface_create(sys_ring, def_w, def_h, cfg.tier, cfg.title)
                .map_err(Error::Errno)
        })?;

        // Query compositor-assigned tile dimensions immediately so our first allocation
        // matches the exact tile geometry without an extra reallocation.
        let (init_w, init_h) =
            crate::__rt::with_runtime(|rt| fb.surface_resize_info(rt.sys, surface_id))
                .and_then(core::result::Result::ok)
                .filter(|&(w, h)| w >= cfg.min_width && h >= cfg.min_height)
                .map(|(w, h)| cfg.clamp_size(w, h))
                .unwrap_or((def_w, def_h));

        let (fb_w, fb_h) = compute_quota_fallback_size(
            init_w,
            init_h,
            cfg.min_width,
            cfg.min_height,
            cfg.max_width,
            cfg.max_height,
        );
        let surface = SurfaceMemory::allocate(init_w, init_h)
            .or_else(|| SurfaceMemory::allocate(def_w, def_h))
            .or_else(|| SurfaceMemory::allocate(fb_w, fb_h))
            .or_else(|| SurfaceMemory::allocate(cfg.min_width, cfg.min_height));

        let Some(surface) = surface else {
            let _ = crate::__rt::with_runtime(|rt| {
                let _ = fb.surface_destroy(rt.sys, surface_id);
            });
            return Err(Error::NotAvailable("MemoryObject backing"));
        };

        let attach_seq: u64 = 1;
        let token = escrow_token(cfg.token_tag, attach_seq, surface_id);
        let attach_res = crate::__rt::try_with_runtime(|rt| {
            fb.surface_attach_mem(
                rt.sys,
                surface_id,
                surface.width(),
                surface.height(),
                surface.cap(),
                token,
            )
            .map_err(Error::Errno)
        });

        if let Err(e) = attach_res {
            let _ = crate::__rt::with_runtime(|rt| {
                let _ = fb.surface_destroy(rt.sys, surface_id);
            });
            surface.release();
            return Err(e);
        }

        lifecycle::set_state(LifecycleState::Running);

        Ok(Self {
            fb,
            endpoint_cap,
            surface_id,
            surface,
            attach_seq,
            min_width: cfg.min_width,
            min_height: cfg.min_height,
            max_width: cfg.max_width,
            max_height: cfg.max_height,
            token_tag: cfg.token_tag,
            event_buf: [FbInputEvent::default(); EVENT_QUEUE_CAP],
            event_head: 0,
            event_len: 0,
            closed: false,
        })
    }

    #[inline]
    pub const fn surface_id(&self) -> u32 {
        self.surface_id
    }

    #[inline]
    pub const fn endpoint_cap(&self) -> CapId {
        self.endpoint_cap
    }

    #[inline]
    pub const fn width(&self) -> u32 {
        self.surface.width()
    }

    #[inline]
    pub const fn height(&self) -> u32 {
        self.surface.height()
    }

    #[inline]
    pub const fn size(&self) -> (u32, u32) {
        self.surface.size()
    }

    #[inline]
    pub fn fb(&self) -> &FbServiceClient {
        &self.fb
    }

    #[inline]
    pub fn fb_mut(&mut self) -> &mut FbServiceClient {
        &mut self.fb
    }

    #[inline]
    pub fn pixels(&self) -> &[u32] {
        self.surface.pixels()
    }

    #[inline]
    pub fn pixels_mut(&mut self) -> &mut [u32] {
        self.surface.pixels_mut()
    }

    /// Borrows the backbuffer as a [`cairn_gpu::Canvas`] ready for 2D drawing.
    #[inline]
    pub fn canvas(&mut self) -> Canvas<'_> {
        let w = self.surface.width();
        let h = self.surface.height();
        Canvas::new(w, h, w, self.surface.pixels_mut())
    }

    /// Presents the entire window surface `(0, 0, width, height)` to `fb-svc`.
    /// Returns `false` if the surface has been closed or presentation failed.
    pub fn present(&mut self) -> bool {
        let (w, h) = self.size();
        self.present_rect(0, 0, w, h)
    }

    /// Presents a specific dirty rectangle `(x, y, w, h)` to `fb-svc`.
    /// Returns `false` if the surface has been closed or presentation failed.
    pub fn present_rect(&mut self, x: u32, y: u32, w: u32, h: u32) -> bool {
        if self.closed || w == 0 || h == 0 {
            return !self.closed;
        }
        let sid = self.surface_id;
        crate::__rt::with_runtime(|rt| {
            match self.fb.surface_present(rt.sys, sid, x, y, w, h) {
                Ok(()) | Err(cairn_abi::errno::ERR_PERM) | Err(cairn_abi::errno::ERR_AGAIN) => {
                    true
                }
                Err(_) => false,
            }
        })
        .unwrap_or(false)
    }

    /// Presents a [`DirtyRect`] returned by [`Canvas`] or a renderer.
    #[inline]
    pub fn present_dirty(&mut self, rect: DirtyRect) -> bool {
        self.present_rect(rect.x, rect.y, rect.width, rect.height)
    }

    /// Reallocates and reattaches the backing `MemoryObject` for `(new_w, new_h)` with
    /// automatic clamping and a 4 MiB quota fallback (`3/4` proportional shrink).
    ///
    /// Returns `true` if the surface dimensions changed and the new backing was attached.
    pub fn resize(&mut self, new_w: u32, new_h: u32) -> bool {
        let clamped_w = new_w.clamp(self.min_width, self.max_width);
        let clamped_h = new_h.clamp(self.min_height, self.max_height);
        if clamped_w == self.surface.width() && clamped_h == self.surface.height() {
            return false;
        }
        let (fb_w, fb_h) = compute_quota_fallback_size(
            clamped_w,
            clamped_h,
            self.min_width,
            self.min_height,
            self.max_width,
            self.max_height,
        );
        let new_surf = SurfaceMemory::allocate(clamped_w, clamped_h).or_else(|| {
            if fb_w != self.surface.width() || fb_h != self.surface.height() {
                SurfaceMemory::allocate(fb_w, fb_h)
            } else {
                None
            }
        });
        let Some(new_surf) = new_surf else {
            return false;
        };

        self.attach_seq = self.attach_seq.wrapping_add(1);
        let token = escrow_token(self.token_tag, self.attach_seq, self.surface_id);
        let sid = self.surface_id;
        let ok = crate::__rt::with_runtime(|rt| {
            self.fb
                .surface_attach_mem(
                    rt.sys,
                    sid,
                    new_surf.width(),
                    new_surf.height(),
                    new_surf.cap(),
                    token,
                )
                .is_ok()
        })
        .unwrap_or(false);

        if ok {
            let old = core::mem::replace(&mut self.surface, new_surf);
            old.release();
            true
        } else {
            new_surf.release();
            false
        }
    }

    /// Polls a batch of compositor input events into `out`.
    ///
    /// Returns `Err(...)` when the window has been closed by compositor chrome (`[x]` / `Super+Q`).
    pub fn poll_events(&mut self, out: &mut [FbInputEvent]) -> Result<usize> {
        if self.closed {
            return Err(Error::NotAvailable("window closed"));
        }
        let sid = self.surface_id;
        match crate::__rt::with_runtime(|rt| self.fb.poll_input(rt.sys, sid, out)) {
            Some(Ok(count)) => Ok(count),
            Some(Err(e)) => Err(Error::Errno(e)),
            None => Err(Error::NotAvailable("runtime unavailable")),
        }
    }

    /// Writes `data` (up to [`MAX_CLIPBOARD_BYTES`]) into the compositor-owned capability
    /// clipboard. Only permitted while this window holds compositor focus.
    pub fn clipboard_set(&mut self, data: &[u8]) -> Result<()> {
        if self.closed {
            return Err(Error::NotAvailable("window closed"));
        }
        let sid = self.surface_id;
        match crate::__rt::with_runtime(|rt| self.fb.clipboard_set(rt.sys, sid, data)) {
            Some(Ok(())) => Ok(()),
            Some(Err(e)) => Err(Error::Errno(e)),
            None => Err(Error::NotAvailable("runtime unavailable")),
        }
    }

    /// Reads the compositor-owned capability clipboard into `out`, returning the number of
    /// bytes read. Strictly gated to the currently focused window.
    pub fn clipboard_get(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.closed {
            return Err(Error::NotAvailable("window closed"));
        }
        let sid = self.surface_id;
        match crate::__rt::with_runtime(|rt| self.fb.clipboard_get(rt.sys, sid, out)) {
            Some(Ok(n)) => Ok(n),
            Some(Err(e)) => Err(Error::Errno(e)),
            None => Err(Error::NotAvailable("runtime unavailable")),
        }
    }

    /// Requests the compositor to spawn the Trusted Path SAK Admin Shell (`term --sak`).
    /// Strictly gated by `fb-svc` to `TrustTier::System` GUI surfaces (e.g. `sak-ui`).
    pub fn request_sak_shell(&mut self) -> Result<()> {
        if self.closed {
            return Err(Error::NotAvailable("window closed"));
        }
        match crate::__rt::with_runtime(|rt| {
            self.fb
                .request_spawn_app(rt.sys, cairn_svc::fb::fb_spawn_app::SAK_ADMIN)
        }) {
            Some(Ok(())) => Ok(()),
            Some(Err(e)) => Err(Error::Errno(e)),
            None => Err(Error::NotAvailable("runtime unavailable")),
        }
    }

    /// Polls the next queued [`FbInputEvent`] (fetching a fresh batch from `fb-svc` only when
    /// the local queue is empty).
    ///
    /// Returns `Ok(None)` when no input events are pending, or `Err(...)` if the compositor
    /// closed the window.
    pub fn poll_event(&mut self) -> Result<Option<FbInputEvent>> {
        if self.event_head < self.event_len {
            let ev = self.event_buf[self.event_head];
            self.event_head += 1;
            return Ok(Some(ev));
        }
        self.event_head = 0;
        self.event_len = 0;
        if self.closed {
            return Err(Error::NotAvailable("window closed"));
        }
        let sid = self.surface_id;
        let count = match crate::__rt::with_runtime(|rt| {
            self.fb.poll_input(rt.sys, sid, &mut self.event_buf)
        }) {
            Some(Ok(n)) => n,
            Some(Err(e)) => return Err(Error::Errno(e)),
            None => return Err(Error::NotAvailable("runtime unavailable")),
        };
        if count == 0 {
            return Ok(None);
        }
        self.event_len = count.min(EVENT_QUEUE_CAP);
        self.event_head = 1;
        Ok(Some(self.event_buf[0]))
    }

    /// Polls `cairn::lifecycle` for supervisor cancellation events (`Interrupt`, `Stop`,
    /// `Shutdown`), acknowledging them cleanly with `LifecycleState::Draining` (and non-cancel
    /// events with `LifecycleState::Running`).
    ///
    /// Returns `true` if the application should exit its main loop.
    pub fn handle_lifecycle(&mut self) -> bool {
        while let Some(ev) = lifecycle::try_next() {
            match ev.event() {
                LifecycleEvent::Interrupt
                | LifecycleEvent::Stop { .. }
                | LifecycleEvent::Shutdown { .. } => {
                    ev.ack(LifecycleState::Draining);
                    return true;
                }
                _ => {
                    ev.ack(LifecycleState::Running);
                }
            }
        }
        lifecycle::is_cancelled()
    }

    /// Parks cleanly via `SystemRing::park_until_wakeup` until `timeout_ns` elapses or a
    /// kernel/lifecycle doorbell notification arrives (zero busy-spinning by construction).
    pub fn wait_timeout_ns(&mut self, timeout_ns: u64) {
        let _ = crate::__rt::with_runtime(|rt| {
            let ud = rt.alloc_ud();
            let _ = rt.sys.park_until_wakeup(timeout_ns, ud);
        });
    }

    fn destroy_inner(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let sid = self.surface_id;
        let _ = crate::__rt::with_runtime(|rt| {
            let _ = self.fb.surface_destroy(rt.sys, sid);
        });
        self.surface.release_inner();
    }

    /// Explicitly destroys the compositor surface and releases its `MemoryObject`.
    pub fn close(mut self) {
        self.destroy_inner();
    }
}

impl Drop for GuiWindow {
    fn drop(&mut self) {
        self.destroy_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_map_result_rejects_short_and_null_mappings() {
        let byte_len = 760 * 540 * 4;
        // Result >= 0 but smaller than byte_len must be rejected.
        assert!(!validate_map_result(0, 0x1000_0000, byte_len));
        assert!(!validate_map_result((byte_len - 4096) as i64, 0x1000_0000, byte_len));
        assert!(!validate_map_result(-5, 0x1000_0000, byte_len));
        assert!(!validate_map_result(byte_len as i64, 0, byte_len));
        assert!(!validate_map_result(4096, 0x1000_0000, 0));

        // Exact or page-rounded-up lengths with non-zero VA succeed.
        assert!(validate_map_result(byte_len as i64, 0x1000_0000, byte_len));
        assert!(validate_map_result(
            (byte_len + 4096) as i64,
            0x1000_0000,
            byte_len
        ));
    }

    #[test]
    fn config_clamping_fallback_and_escrow_tokens() {
        let cfg = GuiWindowConfig::new("Demo", 640, 480)
            .with_tier(TrustTier::System)
            .with_min_size(320, 240)
            .with_max_size(1280, 800)
            .with_token_tag(0x5452_4B52);

        assert_eq!(cfg.tier, TrustTier::System);
        assert_eq!(cfg.clamp_size(100, 100), (320, 240));
        assert_eq!(cfg.clamp_size(2000, 1000), (1280, 800));
        assert_eq!(cfg.clamp_size(800, 600), (800, 600));

        assert_eq!(
            compute_quota_fallback_size(800, 600, 320, 240, 1280, 800),
            (600, 450)
        );
        assert_eq!(
            compute_quota_fallback_size(340, 260, 320, 240, 1280, 800),
            (320, 240)
        );

        let tok = escrow_token(0x5452_4B52, 3, 7);
        assert_eq!(tok, 0x5452_4B52_0003_0007);

        // Without runtime initialized on host, env check returns false cleanly.
        assert!(!has_fb_env());
        assert!(!GuiWindow::has_fb_env());
    }
}
