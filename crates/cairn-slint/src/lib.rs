#![cfg_attr(not(test), no_std)]
//! Reusable `#![no_std]` + `alloc` Slint platform & zero-copy software renderer
//! adapter for Cairn OS (`cairn-slint`).
//!
//! Connects [`slint::platform::software_renderer::MinimalSoftwareWindow`] directly to a
//! Cairn [`cairn::gui::GuiWindow`] over `cairn.fb.v1`:
//! - **Zero-copy `B8G8R8X8` rendering** via [`BgrxPixel`] (`#[repr(transparent)]`) straight
//!   into the window's shared `MemoryObject` pixel buffer.
//! - **Incremental dirty-rect presentation** translating Slint's `DirtyRegion` into
//!   `GuiWindow::present_rect(x, y, w, h)` so `fb-svc` & VirtIO-GPU only transfer changed pixels.
//! - **Full input + dynamic resize translation**: pointer move/buttons/scroll wheel,
//!   keyboard (printable ASCII + special navigation/editing keys), and `fb_input_kind::RESIZE`.
//! - **Zero-syscall monotonic clock & zero-busy-spin idle sleep**: drives Slint timers &
//!   animations from `ClockVdso` and parks in `OP_WAIT_ANY` until the next timer/input event.

extern crate alloc;

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use core::cell::RefCell;
use core::time::Duration;

use cairn::error::Result;
use cairn::gui::{FbInputEvent, GuiWindow, GuiWindowConfig, fb_input_kind};
use cairn_input::{
    KEY_BACKSPACE, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_HOME, KEY_LEFT,
    KEY_LEFTALT, KEY_LEFTCTRL, KEY_LEFTSHIFT, KEY_PAGEDOWN, KEY_PAGEUP, KEY_RIGHT, KEY_RIGHTALT,
    KEY_RIGHTCTRL, KEY_RIGHTSHIFT, KEY_TAB, KEY_UP,
};
use slint::platform::software_renderer::{
    MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType, TargetPixel,
};
use slint::platform::{Key, Platform, PlatformError, PointerEventButton, WindowAdapter, WindowEvent};
use slint::{LogicalPosition, PhysicalSize, SharedString};

pub use cairn::gui::{GuiWindow as CairnGuiWindow, GuiWindowConfig as CairnGuiWindowConfig};
pub use slint;

/// Active animation / timer wake ceiling (`16 ms` ≈ 60 Hz).
const ACTIVE_FRAME_NS: u64 = 16_000_000;
/// Idle wake ceiling (`33 ms` ≈ 30 Hz) when no Slint timers or animations are pending.
const IDLE_POLL_NS: u64 = 33_000_000;

/// Zero-copy `B8G8R8X8` pixel (`0xFFRRGGBB` in little-endian `u32`) implementing Slint's
/// [`TargetPixel`] directly over Cairn's `GuiWindow::pixels_mut()` slice.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BgrxPixel(pub u32);

impl BgrxPixel {
    #[inline]
    pub const fn from_rgb_u8(r: u8, g: u8, b: u8) -> Self {
        Self(0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32))
    }

    #[inline]
    pub const fn r(self) -> u8 {
        ((self.0 >> 16) & 0xFF) as u8
    }

    #[inline]
    pub const fn g(self) -> u8 {
        ((self.0 >> 8) & 0xFF) as u8
    }

    #[inline]
    pub const fn b(self) -> u8 {
        (self.0 & 0xFF) as u8
    }
}

impl TargetPixel for BgrxPixel {
    #[inline]
    fn blend(&mut self, color: PremultipliedRgbaColor) {
        let a = color.alpha as u32;
        if a == 0 {
            return;
        }
        if a == 255 {
            *self = Self::from_rgb_u8(color.red, color.green, color.blue);
            return;
        }
        let inv_a = 255 - a;
        let dr = self.r() as u32;
        let dg = self.g() as u32;
        let db = self.b() as u32;
        // Premultiplied Porter-Duff "over": out = src + dst * (1 - alpha)
        let r = (color.red as u32 + (dr * inv_a + 127) / 255).min(255) as u8;
        let g = (color.green as u32 + (dg * inv_a + 127) / 255).min(255) as u8;
        let b = (color.blue as u32 + (db * inv_a + 127) / 255).min(255) as u8;
        *self = Self::from_rgb_u8(r, g, b);
    }

    #[inline]
    fn from_rgb(red: u8, green: u8, blue: u8) -> Self {
        Self::from_rgb_u8(red, green, blue)
    }

    #[inline]
    fn background() -> Self {
        Self(0xFF0B_1020)
    }
}

/// Reinterprets a `&mut [u32]` BGRX framebuffer slice as `&mut [BgrxPixel]` with zero copy.
#[inline]
pub fn pixels_as_bgrx_mut(pixels: &mut [u32]) -> &mut [BgrxPixel] {
    // SAFETY: `BgrxPixel` is `#[repr(transparent)]` over `u32` (identical size & alignment).
    unsafe { core::slice::from_raw_parts_mut(pixels.as_mut_ptr() as *mut BgrxPixel, pixels.len()) }
}

/// Translates a Cairn [`FbInputEvent`] into a Slint [`WindowEvent`], updating tracked
/// `(pointer_x, pointer_y)` cursor state in place.
///
/// Returns `None` for events handled directly by the host loop (such as `RESIZE` or `SAK_TOGGLE`).
pub fn translate_input_event(
    ev: FbInputEvent,
    pointer_x: &mut f32,
    pointer_y: &mut f32,
    win_w: u32,
    win_h: u32,
) -> Option<WindowEvent> {
    match ev.kind {
        fb_input_kind::POINTER_MOVE => {
            if ev.is_abs() {
                *pointer_x = (ev.x as f32).clamp(0.0, win_w.saturating_sub(1) as f32);
                *pointer_y = (ev.y as f32).clamp(0.0, win_h.saturating_sub(1) as f32);
            } else {
                *pointer_x = (*pointer_x + ev.x as f32).clamp(0.0, win_w.saturating_sub(1) as f32);
                *pointer_y = (*pointer_y + ev.y as f32).clamp(0.0, win_h.saturating_sub(1) as f32);
            }
            Some(WindowEvent::PointerMoved {
                position: LogicalPosition::new(*pointer_x, *pointer_y),
            })
        }

        fb_input_kind::POINTER_BUTTON => {
            let button = match ev.ascii_or_btn {
                0 => PointerEventButton::Left,
                1 => PointerEventButton::Right,
                2 => PointerEventButton::Middle,
                _ => PointerEventButton::Other,
            };
            let position = LogicalPosition::new(*pointer_x, *pointer_y);
            if ev.pressed() {
                Some(WindowEvent::PointerPressed { position, button })
            } else {
                Some(WindowEvent::PointerReleased { position, button })
            }
        }

        fb_input_kind::POINTER_SCROLL => {
            let position = LogicalPosition::new(*pointer_x, *pointer_y);
            // Cairn `y > 0` = scroll up; scale wheel ticks to comfortable logical pixel deltas.
            let delta_y = (ev.y as f32) * 36.0;
            Some(WindowEvent::PointerScrolled {
                position,
                delta_x: 0.0,
                delta_y,
            })
        }

        fb_input_kind::KEY => {
            let text = map_key_text(ev.code as u16, ev.ascii(), ev.shift())?;
            if ev.pressed() {
                Some(WindowEvent::KeyPressed { text })
            } else {
                Some(WindowEvent::KeyReleased { text })
            }
        }

        _ => None,
    }
}

/// Maps a Cairn evdev keycode + optional translated ASCII byte to Slint's [`SharedString`] key representation.
pub fn map_key_text(code: u16, ascii: Option<u8>, shift: bool) -> Option<SharedString> {
    let special: Option<Key> = match code {
        KEY_BACKSPACE => Some(Key::Backspace),
        KEY_TAB => Some(if shift { Key::Backtab } else { Key::Tab }),
        KEY_ENTER => Some(Key::Return),
        KEY_ESC => Some(Key::Escape),
        KEY_DELETE => Some(Key::Delete),
        KEY_HOME => Some(Key::Home),
        KEY_END => Some(Key::End),
        KEY_PAGEUP => Some(Key::PageUp),
        KEY_PAGEDOWN => Some(Key::PageDown),
        KEY_LEFT => Some(Key::LeftArrow),
        KEY_RIGHT => Some(Key::RightArrow),
        KEY_UP => Some(Key::UpArrow),
        KEY_DOWN => Some(Key::DownArrow),
        KEY_LEFTCTRL | KEY_RIGHTCTRL => Some(Key::Control),
        KEY_LEFTSHIFT | KEY_RIGHTSHIFT => Some(Key::Shift),
        KEY_LEFTALT | KEY_RIGHTALT => Some(Key::Alt),
        _ => None,
    };
    if let Some(k) = special {
        return Some(k.into());
    }
    let ch = ascii.map(|b| b as char)?;
    if ch.is_ascii_graphic() || ch == ' ' {
        let mut buf = [0u8; 4];
        Some(SharedString::from(ch.encode_utf8(&mut buf) as &str))
    } else {
        None
    }
}

/// Clips a Slint dirty region bounding box `(x, y, w, h)` to the window dimensions `(win_w, win_h)`.
#[inline]
pub fn clip_dirty_rect(
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    win_w: u32,
    win_h: u32,
) -> Option<(u32, u32, u32, u32)> {
    if w == 0 || h == 0 || win_w == 0 || win_h == 0 {
        return None;
    }
    let x0 = x.max(0) as u32;
    let y0 = y.max(0) as u32;
    if x0 >= win_w || y0 >= win_h {
        return None;
    }
    let x1 = (x.saturating_add(w as i32)).min(win_w as i32).max(0) as u32;
    let y1 = (y.saturating_add(h as i32)).min(win_h as i32).max(0) as u32;
    let cw = x1.saturating_sub(x0);
    let ch = y1.saturating_sub(y0);
    if cw == 0 || ch == 0 {
        None
    } else {
        Some((x0, y0, cw, ch))
    }
}

struct CairnSlintPlatform {
    window: Rc<MinimalSoftwareWindow>,
    start_ns: u64,
    clipboard: Rc<RefCell<String>>,
}

impl Platform for CairnSlintPlatform {
    fn create_window_adapter(&self) -> core::result::Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.window.clone())
    }

    fn duration_since_start(&self) -> Duration {
        let now_ns = cairn::std::time::now_ns();
        Duration::from_nanos(now_ns.saturating_sub(self.start_ns))
    }

    fn set_clipboard_text(&self, text: &str, _clipboard: slint::platform::Clipboard) {
        let mut cb = self.clipboard.borrow_mut();
        cb.clear();
        cb.push_str(text);
    }

    fn clipboard_text(&self, _clipboard: slint::platform::Clipboard) -> Option<String> {
        let cb = self.clipboard.borrow();
        if cb.is_empty() {
            None
        } else {
            Some(cb.clone())
        }
    }
}

/// Owns a Cairn [`GuiWindow`] paired with Slint's [`MinimalSoftwareWindow`] and drives the
/// zero-copy event, timer, and dirty-rect rendering loop.
pub struct CairnSlintHost {
    gui: GuiWindow,
    slint_window: Rc<MinimalSoftwareWindow>,
    clipboard: Rc<RefCell<String>>,
    last_synced_clip: String,
    pointer_x: f32,
    pointer_y: f32,
    force_full_present: bool,
}

impl CairnSlintHost {
    /// Opens a Cairn compositor window and installs Cairn's Slint [`Platform`] backend.
    ///
    /// Call this BEFORE instantiating your generated Slint component (`AppWindow::new()`).
    pub fn init(cfg: GuiWindowConfig<'_>) -> Result<Self> {
        let gui = GuiWindow::open(cfg)?;
        let (w, h) = gui.size();
        let slint_window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
        slint_window.set_size(PhysicalSize::new(w, h));
        let clipboard = Rc::new(RefCell::new(String::new()));

        let platform = CairnSlintPlatform {
            window: slint_window.clone(),
            start_ns: cairn::std::time::now_ns(),
            clipboard: clipboard.clone(),
        };
        let _ = slint::platform::set_platform(Box::new(platform));

        Ok(Self {
            gui,
            slint_window,
            clipboard,
            last_synced_clip: String::new(),
            pointer_x: (w as f32) * 0.5,
            pointer_y: (h as f32) * 0.5,
            force_full_present: true,
        })
    }

    /// Returns a reference to the underlying Slint [`MinimalSoftwareWindow`].
    #[inline]
    pub fn slint_window(&self) -> &Rc<MinimalSoftwareWindow> {
        &self.slint_window
    }

    /// Returns current `(width, height)` in pixels.
    #[inline]
    pub fn size(&self) -> (u32, u32) {
        self.gui.size()
    }

    /// Syncs any Slint-written clipboard text out to `fb-svc`'s capability clipboard.
    fn sync_clipboard_to_compositor(&mut self) {
        let cur = self.clipboard.borrow();
        if *cur != self.last_synced_clip {
            self.last_synced_clip.clear();
            self.last_synced_clip.push_str(&cur);
            let bytes = self.last_synced_clip.as_bytes();
            let sid = self.gui.surface_id();
            let fb = self.gui.fb_mut();
            let _ = cairn::__rt::with_runtime(|rt| {
                let _ = fb.clipboard_set(rt.sys, sid, bytes);
            });
        }
    }

    /// Runs the Slint event & dirty-rect render loop until the user closes the window
    /// (`[x]` / `Super+Q`) or the supervisor signals cancellation (`cairn::lifecycle`).
    ///
    /// `on_tick` is invoked once per loop iteration before rendering so applications can
    /// refresh live Cairn OS telemetry or asynchronous service state.
    pub fn run<F: FnMut()>(&mut self, mut on_tick: F) {
        loop {
            if self.gui.handle_lifecycle() {
                break;
            }

            // 1. Drain all pending compositor input & resize events into Slint.
            let mut closed = false;
            let mut got_input = false;
            loop {
                match self.gui.poll_event() {
                    Ok(Some(ev)) => {
                        got_input = true;
                        if ev.kind == fb_input_kind::RESIZE {
                            let nw = ev.x.max(1) as u32;
                            let nh = ev.y.max(1) as u32;
                            if self.gui.resize(nw, nh) {
                                let (aw, ah) = self.gui.size();
                                self.slint_window.set_size(PhysicalSize::new(aw, ah));
                                self.slint_window.request_redraw();
                                self.force_full_present = true;
                            }
                            continue;
                        }
                        let (w, h) = self.gui.size();
                        if let Some(wev) = translate_input_event(
                            ev,
                            &mut self.pointer_x,
                            &mut self.pointer_y,
                            w,
                            h,
                        ) {
                            self.slint_window.dispatch_event(wev);
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        closed = true;
                        break;
                    }
                }
            }
            if closed {
                break;
            }

            // 2. Drive Slint timers, animations, and app periodic hook.
            slint::platform::update_timers_and_animations();
            on_tick();
            self.sync_clipboard_to_compositor();

            // 3. Software-render directly into `GuiWindow`'s zero-copy BGRX MemoryObject
            //    and present ONLY the dirty bounding rectangle to `fb-svc`.
            let (w, h) = self.gui.size();
            let stride = w as usize;
            let mut dirty_rect: Option<(u32, u32, u32, u32)> = None;
            let rendered = self.slint_window.draw_if_needed(|renderer| {
                let bgrx = pixels_as_bgrx_mut(self.gui.pixels_mut());
                let region = renderer.render(bgrx, stride);
                let origin = region.bounding_box_origin();
                let size = region.bounding_box_size();
                dirty_rect = clip_dirty_rect(origin.x, origin.y, size.width, size.height, w, h);
            });

            if rendered {
                let ok = if self.force_full_present {
                    self.force_full_present = false;
                    self.gui.present()
                } else if let Some((dx, dy, dw, dh)) = dirty_rect {
                    self.gui.present_rect(dx, dy, dw, dh)
                } else {
                    true
                };
                if !ok {
                    break;
                }
            }

            // 4. Adaptive zero-busy-spin sleep until next Slint timer or compositor input.
            if !got_input && !self.slint_window.has_active_animations() {
                let sleep_ns = match slint::platform::duration_until_next_timer_update() {
                    Some(d) => (d.as_nanos().min(IDLE_POLL_NS as u128) as u64).max(1_000_000),
                    None => IDLE_POLL_NS,
                };
                self.gui.wait_timeout_ns(sleep_ns);
            } else if self.slint_window.has_active_animations() {
                self.gui.wait_timeout_ns(ACTIVE_FRAME_NS);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bgrx_pixel_from_rgb_and_alpha_blending() {
        let mut dst = BgrxPixel::from_rgb(100, 150, 200);
        assert_eq!(dst.0, 0xFF64_96C8);
        assert_eq!((dst.r(), dst.g(), dst.b()), (100, 150, 200));

        // Transparent source leaves destination unchanged.
        dst.blend(PremultipliedRgbaColor {
            alpha: 0,
            red: 255,
            green: 0,
            blue: 0,
        });
        assert_eq!((dst.r(), dst.g(), dst.b()), (100, 150, 200));

        // 50% premultiplied red over (100, 150, 200).
        dst.blend(PremultipliedRgbaColor {
            alpha: 128,
            red: 128,
            green: 0,
            blue: 0,
        });
        assert!(dst.r() >= 175 && dst.r() <= 180);
        assert!(dst.g() >= 73 && dst.g() <= 77);
        assert!(dst.b() >= 98 && dst.b() <= 102);

        // Opaque source overwrites completely.
        dst.blend(PremultipliedRgbaColor {
            alpha: 255,
            red: 12,
            green: 34,
            blue: 56,
        });
        assert_eq!((dst.r(), dst.g(), dst.b()), (12, 34, 56));
    }

    #[test]
    fn translate_pointer_scroll_and_keys() {
        let mut px = 10.0;
        let mut py = 20.0;

        let mv = translate_input_event(FbInputEvent::pointer_move(120, 80, true), &mut px, &mut py, 640, 480);
        assert_eq!(
            mv,
            Some(WindowEvent::PointerMoved {
                position: LogicalPosition::new(120.0, 80.0),
            })
        );
        assert_eq!((px, py), (120.0, 80.0));

        let dn = translate_input_event(FbInputEvent::pointer_button(0, true), &mut px, &mut py, 640, 480);
        assert_eq!(
            dn,
            Some(WindowEvent::PointerPressed {
                position: LogicalPosition::new(120.0, 80.0),
                button: PointerEventButton::Left,
            })
        );

        let key = translate_input_event(
            FbInputEvent::key(KEY_ENTER, Some(b'\n'), true, false, false, false),
            &mut px,
            &mut py,
            640,
            480,
        );
        assert_eq!(
            key,
            Some(WindowEvent::KeyPressed {
                text: Key::Return.into(),
            })
        );

        let ch = translate_input_event(
            FbInputEvent::key(cairn_input::KEY_A, Some(b'a'), true, false, false, false),
            &mut px,
            &mut py,
            640,
            480,
        );
        assert_eq!(
            ch,
            Some(WindowEvent::KeyPressed {
                text: SharedString::from("a"),
            })
        );
    }

    #[test]
    fn clip_dirty_rect_clamps_bounds() {
        assert_eq!(clip_dirty_rect(-10, -5, 40, 20, 640, 480), Some((0, 0, 30, 15)));
        assert_eq!(clip_dirty_rect(600, 460, 100, 100, 640, 480), Some((600, 460, 40, 20)));
        assert_eq!(clip_dirty_rect(700, 10, 20, 20, 640, 480), None);
        assert_eq!(clip_dirty_rect(10, 10, 0, 20, 640, 480), None);
    }
}
