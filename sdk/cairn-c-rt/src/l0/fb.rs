//! Cairn OS Layer-0 GUI Framebuffer & Compositor C ABI (`cairn.fb.v1`).
//!
//! Connects native C/C++/Zig applications directly to `fb-svc` over the zero-copy
//! SPSC ring, shared `BufferSlab`, and read-only `MemoryObject` surface escrow
//! channel provisioned by `init`, while handling `LifecycleMailbox` health/stop
//! notifications automatically during `cairn_fb_poll_event`.

use core::ffi::{CStr, c_char};
use core::ptr::{self, NonNull};

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, TrustTier,
    cap_rights, errno, opcode,
};
use cairn_rt::SlabView;
use cairn_svc::fb::{FbInputEvent, FbServiceClient, MAX_SURFACE_TITLE_LEN};
use cairn_svc::{
    LAUNCH_SLAB_SLOT_IDX, LaunchPropValue, LaunchView, LifecycleEvent, LifecycleState,
    lifecycle_mailbox_from_slab,
};

use crate::{AppState, RUNTIME};

/// Window open flags matching `CAIRN_FB_FLAG_*` in `include/cairn_app.h`.
pub const CAIRN_FB_FLAG_RESIZABLE: u32 = 1 << 0;
pub const CAIRN_FB_FLAG_FIXED_SIZE: u32 = 1 << 1;

/// Event kind discriminants matching `CAIRN_FB_EVENT_*` in `include/cairn_app.h`.
pub const CAIRN_FB_EVENT_NONE: u8 = 0;
pub const CAIRN_FB_EVENT_KEY: u8 = 1;
pub const CAIRN_FB_EVENT_POINTER_MOVE: u8 = 2;
pub const CAIRN_FB_EVENT_POINTER_BUTTON: u8 = 3;
pub const CAIRN_FB_EVENT_SAK_TOGGLE: u8 = 4;
pub const CAIRN_FB_EVENT_RESIZE: u8 = 5;
pub const CAIRN_FB_EVENT_POINTER_SCROLL: u8 = 6;
pub const CAIRN_FB_EVENT_CLOSE: u8 = 7;

const FB_EVENT_QUEUE_CAP: usize = 32;
const MIN_SURFACE_DIM: u32 = 64;
const MAX_SURFACE_DIM: u32 = 1920;

/// C-ABI window descriptor populated by [`cairn_fb_window_open`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CairnFbWindow {
    pub pixels: *mut u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub surface_id: u32,
    pub mem_cap: u32,
    pub mem_len: u64,
    pub flags: u32,
    pub _reserved: u32,
}

impl CairnFbWindow {
    pub const fn zeroed() -> Self {
        Self {
            pixels: ptr::null_mut(),
            width: 0,
            height: 0,
            stride: 0,
            surface_id: 0,
            mem_cap: CapId::INVALID.raw(),
            mem_len: 0,
            flags: 0,
            _reserved: 0,
        }
    }
}

/// C-ABI input/compositor/lifecycle event populated by [`cairn_fb_poll_event`].
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CairnFbEvent {
    pub kind: u8,
    pub flags: u8,
    pub ascii_or_btn: u8,
    pub reserved: u8,
    pub code: u32,
    pub x: i32,
    pub y: i32,
}

/// Per-domain `fb-svc` client connection and buffered input queue stored in `AppState`.
pub(crate) struct FbClientState {
    client: FbServiceClient,
    attach_seq: u64,
    events: [FbInputEvent; FB_EVENT_QUEUE_CAP],
    ev_head: usize,
    ev_len: usize,
    close_pending: bool,
}

impl FbClientState {
    fn new(client: FbServiceClient) -> Self {
        Self {
            client,
            attach_seq: 1,
            events: [FbInputEvent::default(); FB_EVENT_QUEUE_CAP],
            ev_head: 0,
            ev_len: 0,
            close_pending: false,
        }
    }

    #[inline]
    fn pop_buffered(&mut self) -> Option<FbInputEvent> {
        if self.ev_head < self.ev_len {
            let ev = self.events[self.ev_head];
            self.ev_head += 1;
            if self.ev_head >= self.ev_len {
                self.ev_head = 0;
                self.ev_len = 0;
            }
            Some(ev)
        } else {
            None
        }
    }
}

fn prop_u64(view: &LaunchView<'_>, key: &str) -> Option<u64> {
    match view.prop_by_key(key)? {
        LaunchPropValue::Int(v) if v >= 0 => Some(v as u64),
        _ => None,
    }
}

fn prop_cap(view: &LaunchView<'_>, key: &str) -> Option<CapId> {
    match view.prop_by_key(key)? {
        LaunchPropValue::Cap(c) => Some(c),
        LaunchPropValue::Int(v) if v >= 0 => Some(CapId(v as u32)),
        _ => None,
    }
}

fn connect_fb_from_launch(state: &mut AppState) -> Option<FbServiceClient> {
    const FB_RING_VA: u64 = 0x0000_0000_0C40_0000;
    const DEFAULT_FB_SLAB_SLOTS: u32 = 16;

    // 1. Unified PROC-first launch: claim `FB_GRANT_ID` over `BOOTSTRAP_ENDPOINT`.
    let grant_info = state
        .with_launch_view(|view| {
            let gid = prop_u64(&view, "FB_GRANT_ID").filter(|&v| v > 0)?;
            let seq = prop_u64(&view, "FB_SEQ_TOKEN").unwrap_or(0);
            Some((gid, seq))
        })
        .flatten();
    if let Some((grant_id, seq_tok)) = grant_info {
        let ud_recv = state.rt.next_user_data();
        let recv = state
            .rt
            .sys()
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
        let ud_ring = state.rt.next_user_data();
        let ring_cqe = state
            .rt
            .sys()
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
        return Some(FbServiceClient::new(ring, slab, db_cap).with_endpoint(fb_ep_cap));
    }

    // 2. Direct-bootstrap fallback (`FB_PROD_VA`).
    state.with_launch_view(|view| {
        let prod_va = prop_u64(&view, "FB_PROD_VA")?;
        let cons_va = prop_u64(&view, "FB_CONS_VA")?;
        let sq_va = prop_u64(&view, "FB_SQ_VA")?;
        let cq_va = prop_u64(&view, "FB_CQ_VA")?;
        let ring_len = prop_u64(&view, "FB_RING_LEN")? as u32;
        let slab_va = prop_u64(&view, "FB_SLAB_VA")?;
        let slab_slot = prop_u64(&view, "FB_SLAB_SLOT")? as u16;
        let slab_gen = prop_u64(&view, "FB_SLAB_GEN")? as u16;
        let slot_size = prop_u64(&view, "FB_SLAB_SLOT_SIZE")? as u32;
        let slot_count = prop_u64(&view, "FB_SLAB_SLOT_COUNT")? as u32;
        let db_cap = prop_cap(&view, "FB_DOORBELL_CAP").unwrap_or(CapId::INVALID);
        let ep_cap = prop_cap(&view, "FB_ENDPOINT_CAP").unwrap_or(CapId::INVALID);

        if prod_va == 0
            || cons_va == 0
            || sq_va == 0
            || cq_va == 0
            || ring_len < 2
            || !ring_len.is_power_of_two()
            || slab_va == 0
            || slot_size == 0
            || slot_count < 2
        {
            return None;
        }

        // SAFETY: `FB_*` properties describe the supervisor-mapped `fb-svc` SPSC ring/slab.
        let ring = unsafe {
            RingProducer::new(
                NonNull::new(prod_va as usize as *mut ProducerControl)?,
                NonNull::new(cons_va as usize as *mut ConsumerControl)?,
                NonNull::new(sq_va as usize as *mut Sqe)?,
                ring_len,
                NonNull::new(cq_va as usize as *mut Cqe)?,
                ring_len,
            )
        };
        let slab = unsafe {
            SlabView::new(
                slab_va as usize as *mut u8,
                slab_slot,
                slab_gen,
                slot_size,
                slot_count,
            )
        };
        Some(FbServiceClient::new(ring, slab, db_cap).with_endpoint(ep_cap))
    })?
}

fn alloc_surface_mem(state: &mut AppState, width: u32, height: u32) -> Result<(CapId, u64, u64), i64> {
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or(errno::ERR_INVAL)?;
    let byte_len = pixel_count.checked_mul(4).ok_or(errno::ERR_INVAL)?;
    let pages = (byte_len as u64).div_ceil(PAGE_SIZE as u64).max(1);

    let ud_alloc = state.rt.next_user_data();
    let alloc = state.rt.sys().submit_sync(Sqe {
        opcode: opcode::OP_MEM_ALLOC,
        cap_or_grant: CapId::SELF_QUOTA.raw(),
        user_data: ud_alloc,
        args: [pages, 0, 0, 0],
        ..Sqe::default()
    })?;
    if alloc.result < 0 {
        return Err(alloc.result);
    }
    let cap = CapId(alloc.result as u32);

    let ud_map = state.rt.next_user_data();
    let map = state.rt.sys().submit_sync(Sqe {
        opcode: opcode::OP_MEM_MAP,
        cap_or_grant: cap.raw(),
        user_data: ud_map,
        args: [
            CapId::SELF_DOMAIN.raw() as u64,
            0,
            (cap_rights::READ | cap_rights::WRITE) as u64,
            0,
        ],
        ..Sqe::default()
    })?;
    if map.result < 0 || map.aux64 == 0 {
        let ud_close = state.rt.next_user_data();
        let _ = state.rt.sys().submit_sync(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: cap.raw(),
            user_data: ud_close,
            ..Sqe::default()
        });
        return Err(if map.result < 0 {
            map.result
        } else {
            errno::ERR_NOMEM
        });
    }

    let mapped_len = pages * (PAGE_SIZE as u64);
    Ok((cap, map.aux64, mapped_len))
}

fn free_surface_mem(state: &mut AppState, va: u64, len: u64, cap: u32) {
    if va != 0 && len != 0 {
        let ud = state.rt.next_user_data();
        let _ = state.rt.sys().submit_sync(Sqe {
            opcode: opcode::OP_MEM_UNMAP,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: ud,
            args: [va, len, 0, 0],
            ..Sqe::default()
        });
    }
    if cap != CapId::INVALID.raw() {
        let ud = state.rt.next_user_data();
        let _ = state.rt.sys().submit_sync(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: cap,
            user_data: ud,
            ..Sqe::default()
        });
    }
}

fn with_lifecycle_mailbox<R>(
    state: &AppState,
    f: impl FnOnce(&cairn_svc::LifecycleMailbox) -> R,
) -> Option<R> {
    if let Some(mb) = state.proc.as_ref().and_then(|pc| pc.lifecycle_mailbox()) {
        return Some(f(mb));
    }
    let boot = state.rt.bootstrap();
    if boot.slab_va == 0 || boot.slab_slot_count <= LAUNCH_SLAB_SLOT_IDX {
        return None;
    }
    // SAFETY: Bootstrap slab pointers were validated during runtime init.
    let slab = unsafe { boot.slab_view() };
    let mb = lifecycle_mailbox_from_slab(&slab)?;
    Some(f(mb))
}

fn poll_lifecycle_for_gui(state: &AppState) -> bool {
    with_lifecycle_mailbox(state, |mb| {
        let mut should_close = false;
        while let Some((seq, ev)) = mb.take_next() {
            let is_cancel = matches!(
                ev,
                LifecycleEvent::Stop { .. }
                    | LifecycleEvent::Shutdown { .. }
                    | LifecycleEvent::Interrupt
            );
            mb.ack(
                seq,
                if is_cancel {
                    LifecycleState::Draining
                } else {
                    LifecycleState::Running
                },
            );
            if is_cancel {
                should_close = true;
            }
        }
        should_close
    })
    .unwrap_or(false)
}

fn mark_lifecycle_running(state: &AppState) {
    let _ = with_lifecycle_mailbox(state, |mb| {
        mb.set_state(LifecycleState::Running);
    });
}

/// Opens a native Cairn GUI window on `fb-svc` (`cairn.fb.v1`), allocates a zero-copy
/// `MemoryObject` pixel backbuffer (falling back to half-resolution if memory quota is tight),
/// attaches it read-only to the compositor, and populates `*out`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fb_window_open(
    title: *const c_char,
    w: u32,
    h: u32,
    flags: u32,
    out: *mut CairnFbWindow,
) -> i64 {
    if out.is_null() {
        return errno::ERR_INVAL;
    }
    unsafe {
        out.write(CairnFbWindow::zeroed());
    }

    let raw_title = if title.is_null() {
        "Cairn App"
    } else {
        match unsafe { CStr::from_ptr(title).to_str() } {
            Ok(s) if !s.is_empty() => s,
            Ok(_) => "Cairn App",
            Err(_) => return errno::ERR_INVAL,
        }
    };
    let title_str = if raw_title.len() > MAX_SURFACE_TITLE_LEN {
        let tb = raw_title.as_bytes();
        let mut end = MAX_SURFACE_TITLE_LEN;
        while end > 0 && (tb[end] & 0xC0) == 0x80 {
            end -= 1;
        }
        core::str::from_utf8(&tb[..end]).unwrap_or("Cairn App")
    } else {
        raw_title
    };

    let req_w = w.clamp(MIN_SURFACE_DIM, MAX_SURFACE_DIM);
    let req_h = h.clamp(MIN_SURFACE_DIM, MAX_SURFACE_DIM);

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        if state.fb.is_none() {
            let Some(client) = connect_fb_from_launch(state) else {
                return errno::ERR_NOSYS;
            };
            state.fb = Some(FbClientState::new(client));
        }

        let surface_id = {
            let Some(fb) = state.fb.as_mut() else {
                return errno::ERR_NOSYS;
            };
            match fb
                .client
                .surface_create(state.rt.sys(), req_w, req_h, TrustTier::User, title_str)
            {
                Ok(id) => id,
                Err(e) => return e,
            }
        };

        let mut actual_w = req_w;
        let mut actual_h = req_h;
        if (flags & CAIRN_FB_FLAG_FIXED_SIZE) == 0 {
            if let Some(fb) = state.fb.as_mut() {
                if let Ok((tw, th)) = fb.client.surface_resize_info(state.rt.sys(), surface_id)
                    && tw >= MIN_SURFACE_DIM
                    && th >= MIN_SURFACE_DIM
                {
                    actual_w = tw.clamp(MIN_SURFACE_DIM, MAX_SURFACE_DIM);
                    actual_h = th.clamp(MIN_SURFACE_DIM, MAX_SURFACE_DIM);
                }
            }
        }

        // Allocate zero-copy MemoryObject backbuffer, falling back cleanly if tight quota
        // (e.g. 4 MiB child domain) prevents full-resolution allocation.
        let (mem_cap, mem_va, mem_len) = match alloc_surface_mem(state, actual_w, actual_h) {
            Ok(m) => m,
            Err(_) => {
                let half_w = (actual_w / 2).max(MIN_SURFACE_DIM);
                let half_h = (actual_h / 2).max(MIN_SURFACE_DIM);
                actual_w = half_w;
                actual_h = half_h;
                match alloc_surface_mem(state, actual_w, actual_h) {
                    Ok(m) => m,
                    Err(e) => {
                        if let Some(fb) = state.fb.as_mut() {
                            let _ = fb.client.surface_destroy(state.rt.sys(), surface_id);
                        }
                        return e;
                    }
                }
            }
        };

        let attach_res = {
            let Some(fb) = state.fb.as_mut() else {
                free_surface_mem(state, mem_va, mem_len, mem_cap.raw());
                return errno::ERR_NOSYS;
            };
            fb.attach_seq = fb.attach_seq.wrapping_add(1);
            let token = 0x4346_4200_0000_0000u64 | (fb.attach_seq << 16) | (surface_id as u64);
            fb.client.surface_attach_mem(
                state.rt.sys(),
                surface_id,
                actual_w,
                actual_h,
                mem_cap,
                token,
            )
        };
        if let Err(e) = attach_res {
            if let Some(fb) = state.fb.as_mut() {
                let _ = fb.client.surface_destroy(state.rt.sys(), surface_id);
            }
            free_surface_mem(state, mem_va, mem_len, mem_cap.raw());
            return e;
        }

        mark_lifecycle_running(state);

        unsafe {
            out.write(CairnFbWindow {
                pixels: mem_va as usize as *mut u32,
                width: actual_w,
                height: actual_h,
                stride: actual_w,
                surface_id,
                mem_cap: mem_cap.raw(),
                mem_len,
                flags,
                _reserved: 0,
            });
        }
        errno::OK
    })
}

/// Presents a dirty rectangle `(x, y, w, h)` from `win->pixels` to `fb-svc`.
/// If `w == 0` or `h == 0`, presents the entire window frame `(0, 0, win->width, win->height)`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fb_present(
    win: *mut CairnFbWindow,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
) -> i64 {
    if win.is_null() {
        return errno::ERR_INVAL;
    }
    let wcopy = unsafe { *win };
    if wcopy.pixels.is_null() || wcopy.width == 0 || wcopy.height == 0 {
        return errno::ERR_INVAL;
    }
    let (dx, dy, dw, dh) = if w == 0 || h == 0 {
        (0, 0, wcopy.width, wcopy.height)
    } else {
        (x, y, w, h)
    };

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(fb) = state.fb.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match fb
            .client
            .surface_present(state.rt.sys(), wcopy.surface_id, dx, dy, dw, dh)
        {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Updates the window title bar text for `win` via `fb-svc` (`SURFACE_SET_TITLE`).
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fb_set_title(
    win: *mut CairnFbWindow,
    title: *const c_char,
) -> i64 {
    if win.is_null() || title.is_null() {
        return errno::ERR_INVAL;
    }
    let wcopy = unsafe { *win };
    if wcopy.surface_id == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(title_str) = (unsafe { CStr::from_ptr(title).to_str() }) else {
        return errno::ERR_INVAL;
    };

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(fb) = state.fb.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match fb
            .client
            .surface_set_title(state.rt.sys(), wcopy.surface_id, title_str)
        {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

fn resize_window_surface(
    state: &mut AppState,
    win: &mut CairnFbWindow,
    req_w: u32,
    req_h: u32,
) {
    if (win.flags & CAIRN_FB_FLAG_FIXED_SIZE) != 0 || win.surface_id == 0 {
        return;
    }
    let mut actual_w = req_w.clamp(MIN_SURFACE_DIM, MAX_SURFACE_DIM);
    let mut actual_h = req_h.clamp(MIN_SURFACE_DIM, MAX_SURFACE_DIM);
    if actual_w == win.width && actual_h == win.height {
        return;
    }

    let (new_cap, new_va, new_len) = match alloc_surface_mem(state, actual_w, actual_h) {
        Ok(m) => m,
        Err(_) => {
            actual_w = (actual_w / 2).max(MIN_SURFACE_DIM);
            actual_h = (actual_h / 2).max(MIN_SURFACE_DIM);
            if actual_w == win.width && actual_h == win.height {
                return;
            }
            match alloc_surface_mem(state, actual_w, actual_h) {
                Ok(m) => m,
                Err(_) => return,
            }
        }
    };

    let attach_res = {
        let Some(fb) = state.fb.as_mut() else {
            free_surface_mem(state, new_va, new_len, new_cap.raw());
            return;
        };
        fb.attach_seq = fb.attach_seq.wrapping_add(1);
        let token = 0x4346_4200_0000_0000u64 | (fb.attach_seq << 16) | (win.surface_id as u64);
        fb.client.surface_attach_mem(
            state.rt.sys(),
            win.surface_id,
            actual_w,
            actual_h,
            new_cap,
            token,
        )
    };
    if attach_res.is_err() {
        free_surface_mem(state, new_va, new_len, new_cap.raw());
        return;
    }

    let old_va = win.pixels as usize as u64;
    let old_len = win.mem_len;
    let old_cap = win.mem_cap;
    win.pixels = new_va as usize as *mut u32;
    win.width = actual_w;
    win.height = actual_h;
    win.stride = actual_w;
    win.mem_cap = new_cap.raw();
    win.mem_len = new_len;
    free_surface_mem(state, old_va, old_len, old_cap);
}

fn emit_fb_event(
    state: &mut AppState,
    win: *mut CairnFbWindow,
    out: *mut CairnFbEvent,
    ev: FbInputEvent,
) {
    let mut x = ev.x;
    let mut y = ev.y;
    if ev.kind == CAIRN_FB_EVENT_RESIZE && ev.x > 0 && ev.y > 0 {
        let wref = unsafe { &mut *win };
        resize_window_surface(state, wref, ev.x as u32, ev.y as u32);
        x = wref.width as i32;
        y = wref.height as i32;
    }
    unsafe {
        out.write(CairnFbEvent {
            kind: ev.kind,
            flags: ev.flags,
            ascii_or_btn: ev.ascii_or_btn,
            reserved: ev.reserved,
            code: ev.code,
            x,
            y,
        });
    }
}

/// Non-blocking poll for keyboard, mouse, resize, or lifecycle close events on `win`.
/// Automatically reallocates & reattaches the surface backbuffer on resize and acknowledges
/// supervisor lifecycle pings so long-running GUI loops remain healthy.
///
/// Returns `1` when an event was written to `*out`, `0` when idle, or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fb_poll_event(
    win: *mut CairnFbWindow,
    out: *mut CairnFbEvent,
) -> i64 {
    if win.is_null() || out.is_null() {
        return errno::ERR_INVAL;
    }
    let surface_id = unsafe { (*win).surface_id };

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };

        if poll_lifecycle_for_gui(state) {
            if let Some(fb) = state.fb.as_mut() {
                fb.close_pending = true;
            }
        }

        let Some(fb) = state.fb.as_mut() else {
            return errno::ERR_NOSYS;
        };

        if fb.close_pending {
            fb.close_pending = false;
            unsafe {
                out.write(CairnFbEvent {
                    kind: CAIRN_FB_EVENT_CLOSE,
                    flags: 0,
                    ascii_or_btn: 0,
                    reserved: 0,
                    code: 0,
                    x: 0,
                    y: 0,
                });
            }
            return 1;
        }

        if let Some(ev) = fb.pop_buffered() {
            emit_fb_event(state, win, out, ev);
            return 1;
        }

        let n = match fb
            .client
            .poll_input(state.rt.sys(), surface_id, &mut fb.events)
        {
            Ok(n) => n,
            Err(e) if e == errno::ERR_INVAL => {
                // Surface was closed by compositor chrome ([x] or Super+Q).
                unsafe {
                    out.write(CairnFbEvent {
                        kind: CAIRN_FB_EVENT_CLOSE,
                        flags: 0,
                        ascii_or_btn: 0,
                        reserved: 0,
                        code: 0,
                        x: 0,
                        y: 0,
                    });
                }
                return 1;
            }
            Err(e) => return e,
        };
        if n == 0 {
            return 0;
        }
        fb.ev_head = 0;
        fb.ev_len = n;
        if let Some(ev) = fb.pop_buffered() {
            emit_fb_event(state, win, out, ev);
            1
        } else {
            0
        }
    })
}

/// Cleanly destroys the compositor surface, unmaps the backbuffer, and closes its `MemoryObject`
/// capability. Safe to call on an already-closed window.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fb_window_close(win: *mut CairnFbWindow) -> i64 {
    if win.is_null() {
        return errno::ERR_INVAL;
    }
    let wcopy = unsafe { *win };
    unsafe {
        win.write(CairnFbWindow::zeroed());
    }
    if wcopy.pixels.is_null() && wcopy.mem_cap == CapId::INVALID.raw() {
        return errno::OK;
    }

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        if let Some(fb) = state.fb.as_mut() {
            let _ = fb.client.surface_destroy(state.rt.sys(), wcopy.surface_id);
        }
        free_surface_mem(
            state,
            wcopy.pixels as usize as u64,
            wcopy.mem_len,
            wcopy.mem_cap,
        );
        errno::OK
    })
}
