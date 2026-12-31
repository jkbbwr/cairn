//! Low-level Cairn OS zero-copy GUI window & input surface (`cairn-window`).
//!
//! Thin, safe Rust `std` wrapper around `libcairn_c_rt`'s `cairn_fb_*` C ABI (`cairn.fb.v1`).
//! Exposes a writable BGRX8888 (`0x00RRGGBB`) pixel buffer, input events, dirty-rect
//! presentation, and clean RAII teardown — with zero widgets, zero layout, and zero
//! GPU driver dependencies so any higher-level UI framework (`cairn-egui`, custom UI,
//! software renderers) can sit cleanly on top.

#![allow(unexpected_cfgs)]
#![cfg_attr(not(target_os = "cairn"), allow(dead_code, unused_imports))]

use std::ffi::CString;
use std::io;
use std::slice;

pub const FLAG_RESIZABLE: u32 = 1 << 0;
pub const FLAG_FIXED_SIZE: u32 = 1 << 1;

const EVENT_NONE: u8 = 0;
const EVENT_KEY: u8 = 1;
const EVENT_POINTER_MOVE: u8 = 2;
const EVENT_POINTER_BUTTON: u8 = 3;
const EVENT_SAK_TOGGLE: u8 = 4;
const EVENT_RESIZE: u8 = 5;
const EVENT_POINTER_SCROLL: u8 = 6;
const EVENT_CLOSE: u8 = 7;

const MOD_PRESSED: u8 = 1 << 0;
const MOD_CTRL: u8 = 1 << 1;
const MOD_SHIFT: u8 = 1 << 2;
const MOD_ALT: u8 = 1 << 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct CairnFbWindow {
    pixels: *mut u32,
    width: u32,
    height: u32,
    stride: u32,
    surface_id: u32,
    mem_cap: u32,
    mem_len: u64,
    flags: u32,
    _reserved: u32,
}

impl CairnFbWindow {
    const fn zeroed() -> Self {
        Self {
            pixels: core::ptr::null_mut(),
            width: 0,
            height: 0,
            stride: 0,
            surface_id: 0,
            mem_cap: u32::MAX,
            mem_len: 0,
            flags: 0,
            _reserved: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CairnFbEvent {
    kind: u8,
    flags: u8,
    ascii_or_btn: u8,
    reserved: u8,
    code: u32,
    x: i32,
    y: i32,
}

#[cfg(target_os = "cairn")]
unsafe extern "C" {
    fn cairn_fb_window_open(
        title: *const core::ffi::c_char,
        w: u32,
        h: u32,
        flags: u32,
        out: *mut CairnFbWindow,
    ) -> i64;
    fn cairn_fb_present(win: *mut CairnFbWindow, x: u32, y: u32, w: u32, h: u32) -> i64;
    fn cairn_fb_set_title(win: *mut CairnFbWindow, title: *const core::ffi::c_char) -> i64;
    fn cairn_fb_poll_event(win: *mut CairnFbWindow, out: *mut CairnFbEvent) -> i64;
    fn cairn_fb_window_close(win: *mut CairnFbWindow) -> i64;
}

/// Active keyboard modifiers reported alongside input events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Modifiers {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
}

impl Modifiers {
    #[inline]
    const fn from_flags(flags: u8) -> Self {
        Self {
            ctrl: (flags & MOD_CTRL) != 0,
            shift: (flags & MOD_SHIFT) != 0,
            alt: (flags & MOD_ALT) != 0,
        }
    }
}

/// Mouse/pointer button identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerButton {
    Primary,
    Secondary,
    Middle,
    Other(u8),
}

impl PointerButton {
    #[inline]
    const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Primary,
            1 => Self::Secondary,
            2 => Self::Middle,
            other => Self::Other(other),
        }
    }
}

/// Window, keyboard, and pointer events delivered by Cairn's `fb-svc` compositor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowEvent {
    Key {
        code: u32,
        ascii: u8,
        pressed: bool,
        mods: Modifiers,
    },
    PointerMove {
        x: i32,
        y: i32,
        mods: Modifiers,
    },
    PointerButton {
        button: PointerButton,
        pressed: bool,
        x: i32,
        y: i32,
        mods: Modifiers,
    },
    PointerScroll {
        dx: i32,
        dy: i32,
        mods: Modifiers,
    },
    Resize {
        width: u32,
        height: u32,
    },
    SakToggle,
    Close,
}

/// Native zero-copy BGRX8888 (`0x00RRGGBB`) Cairn OS window.
pub struct Window {
    raw: CairnFbWindow,
    open: bool,
}

impl Window {
    /// Opens a new window on Cairn's `fb-svc` compositor.
    pub fn open(title: &str, width: u32, height: u32, resizable: bool) -> io::Result<Self> {
        #[cfg(target_os = "cairn")]
        {
            let ctitle = CString::new(title)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "title contains NUL"))?;
            let flags = if resizable {
                FLAG_RESIZABLE
            } else {
                FLAG_FIXED_SIZE
            };
            let mut raw = CairnFbWindow::zeroed();
            let rc = unsafe { cairn_fb_window_open(ctitle.as_ptr(), width, height, flags, &mut raw) };
            if rc < 0 || raw.pixels.is_null() {
                return Err(io::Error::from_raw_os_error(rc as i32));
            }
            Ok(Self { raw, open: true })
        }
        #[cfg(not(target_os = "cairn"))]
        {
            let _ = (title, width, height, resizable);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "cairn-window requires target_os = \"cairn\"",
            ))
        }
    }

    #[inline]
    pub fn width(&self) -> u32 {
        self.raw.width
    }

    #[inline]
    pub fn height(&self) -> u32 {
        self.raw.height
    }

    #[inline]
    pub fn stride(&self) -> u32 {
        self.raw.stride
    }

    /// Mutable BGRX8888 (`0x00RRGGBB`) pixel slice of length `stride * height`.
    #[inline]
    pub fn pixels_mut(&mut self) -> &mut [u32] {
        let len = (self.raw.stride as usize).saturating_mul(self.raw.height as usize);
        if self.raw.pixels.is_null() || len == 0 {
            return &mut [];
        }
        // SAFETY: `cairn_fb_window_open` (and resize inside `cairn_fb_poll_event`) maps
        // at least `stride * height * 4` writable bytes at `self.raw.pixels`.
        unsafe { slice::from_raw_parts_mut(self.raw.pixels, len) }
    }

    /// Polls one pending event (non-blocking). Automatically handles surface reallocation
    /// on resize and supervisor lifecycle pings inside `cairn_fb_poll_event`.
    pub fn poll_event(&mut self) -> Option<WindowEvent> {
        #[cfg(target_os = "cairn")]
        {
            let mut ev = CairnFbEvent::default();
            let rc = unsafe { cairn_fb_poll_event(&mut self.raw, &mut ev) };
            if rc <= 0 {
                return None;
            }
            let mods = Modifiers::from_flags(ev.flags);
            let pressed = (ev.flags & MOD_PRESSED) != 0;
            match ev.kind {
                EVENT_NONE => None,
                EVENT_KEY => Some(WindowEvent::Key {
                    code: ev.code,
                    ascii: ev.ascii_or_btn,
                    pressed,
                    mods,
                }),
                EVENT_POINTER_MOVE => Some(WindowEvent::PointerMove {
                    x: ev.x,
                    y: ev.y,
                    mods,
                }),
                EVENT_POINTER_BUTTON => Some(WindowEvent::PointerButton {
                    button: PointerButton::from_raw(ev.ascii_or_btn),
                    pressed,
                    x: ev.x,
                    y: ev.y,
                    mods,
                }),
                EVENT_POINTER_SCROLL => Some(WindowEvent::PointerScroll {
                    dx: ev.x,
                    dy: ev.y,
                    mods,
                }),
                EVENT_RESIZE => Some(WindowEvent::Resize {
                    width: self.raw.width,
                    height: self.raw.height,
                }),
                EVENT_SAK_TOGGLE => Some(WindowEvent::SakToggle),
                EVENT_CLOSE => Some(WindowEvent::Close),
                _ => None,
            }
        }
        #[cfg(not(target_os = "cairn"))]
        {
            None
        }
    }

    /// Presents dirty rectangle `(x, y, w, h)` to `fb-svc`.
    pub fn present(&mut self, x: u32, y: u32, w: u32, h: u32) -> io::Result<()> {
        #[cfg(target_os = "cairn")]
        {
            let rc = unsafe { cairn_fb_present(&mut self.raw, x, y, w, h) };
            if rc < 0 {
                Err(io::Error::from_raw_os_error(rc as i32))
            } else {
                Ok(())
            }
        }
        #[cfg(not(target_os = "cairn"))]
        {
            let _ = (x, y, w, h);
            Ok(())
        }
    }

    /// Presents the entire window surface to `fb-svc`.
    #[inline]
    pub fn present_all(&mut self) -> io::Result<()> {
        self.present(0, 0, self.raw.width, self.raw.height)
    }

    /// Updates the window title bar text on `fb-svc`.
    pub fn set_title(&mut self, title: &str) -> io::Result<()> {
        #[cfg(target_os = "cairn")]
        {
            let ctitle = CString::new(title)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "title contains NUL"))?;
            let rc = unsafe { cairn_fb_set_title(&mut self.raw, ctitle.as_ptr()) };
            if rc < 0 {
                Err(io::Error::from_raw_os_error(rc as i32))
            } else {
                Ok(())
            }
        }
        #[cfg(not(target_os = "cairn"))]
        {
            let _ = title;
            Ok(())
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        if self.open {
            self.open = false;
            #[cfg(target_os = "cairn")]
            unsafe {
                let _ = cairn_fb_window_close(&mut self.raw);
            }
        }
    }
}

/// Packs `(r, g, b)` into Cairn's native BGRX8888 (`0x00RRGGBB`) pixel format.
#[inline]
pub const fn pack_bgrx(r: u8, g: u8, b: u8) -> u32 {
    ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}
