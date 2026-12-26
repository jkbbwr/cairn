//! `#![no_std]` Linux evdev keycode-to-ASCII/special-key translator and pointer event
//! aggregator with Secure Attention Key (`Ctrl+]`) detection.

use crate::proto::{
    ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_ABS, EV_KEY, EV_REL, EV_SYN, KEY_0, KEY_1,
    KEY_2, KEY_3, KEY_4, KEY_5, KEY_6, KEY_7, KEY_8, KEY_9, KEY_A, KEY_APOSTROPHE, KEY_B,
    KEY_BACKSLASH, KEY_BACKSPACE, KEY_C, KEY_CAPSLOCK, KEY_COMMA, KEY_D, KEY_DELETE, KEY_DOT,
    KEY_E, KEY_ENTER, KEY_EQUAL, KEY_ESC, KEY_F, KEY_G, KEY_GRAVE, KEY_H, KEY_I, KEY_J, KEY_K,
    KEY_L, KEY_LEFTALT, KEY_LEFTBRACE, KEY_LEFTCTRL, KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_M,
    KEY_MINUS, KEY_N, KEY_O, KEY_P, KEY_Q, KEY_R, KEY_RIGHTALT, KEY_RIGHTBRACE, KEY_RIGHTCTRL,
    KEY_RIGHTMETA, KEY_RIGHTSHIFT, KEY_S, KEY_SEMICOLON, KEY_SLASH, KEY_SPACE, KEY_T, KEY_TAB,
    KEY_U, KEY_V, KEY_W, KEY_X, KEY_Y, KEY_Z, REL_WHEEL, REL_X, REL_Y, SYN_REPORT,
    VirtioInputEvent,
};

/// Modifier bitmask: Shift is held.
pub const MOD_SHIFT: u8 = 1 << 0;
/// Modifier bitmask: Ctrl is held.
pub const MOD_CTRL: u8 = 1 << 1;
/// Modifier bitmask: Alt is held.
pub const MOD_ALT: u8 = 1 << 2;
/// Modifier bitmask: Super / Meta (Win / Cmd) is held.
pub const MOD_SUPER: u8 = 1 << 3;
/// Alias for [`MOD_SUPER`].
pub const MOD_META: u8 = MOD_SUPER;
/// Modifier bitmask: CapsLock is active.
pub const MOD_CAPS_LOCK: u8 = 1 << 4;

/// High-level translated input event emitted by [`KeymapState`] and [`crate::VirtioInputDriver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputEvent {
    /// Keyboard press, repeat, or release event with modifier state and optional ASCII byte.
    Key {
        /// Raw Linux evdev keycode (`KEY_*`).
        code: u16,
        /// Translated ASCII byte, if the key produces one.
        ascii: Option<u8>,
        /// `true` on press or auto-repeat, `false` on release.
        pressed: bool,
        /// `true` if either Left or Right Ctrl is held.
        ctrl: bool,
        /// `true` if either Left or Right Shift is held.
        shift: bool,
        /// `true` if either Left or Right Alt is held.
        alt: bool,
    },
    /// Pointer movement event (`abs = false`: relative delta; `abs = true`: absolute tablet coordinate).
    PointerMove {
        x: i32,
        y: i32,
        abs: bool,
    },
    /// Pointer button press/release (`0` = left, `1` = right, `2` = middle).
    PointerButton {
        button: u8,
        pressed: bool,
    },
    /// Pointer scroll wheel event (`dy > 0` scroll up, `dy < 0` scroll down).
    PointerScroll {
        dy: i32,
    },
    /// Secure Attention Key (`Ctrl+]`, evdev `KEY_RIGHTBRACE = 27` while Ctrl is held).
    SakToggle,
}

/// Tracks modifier state (Left/Right Shift, Ctrl, Alt, Super/Meta, CapsLock) and coalesces
/// multi-axis `EV_REL`/`EV_ABS` packets across `EV_SYN` boundaries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeymapState {
    left_shift: bool,
    right_shift: bool,
    left_ctrl: bool,
    right_ctrl: bool,
    left_alt: bool,
    right_alt: bool,
    left_meta: bool,
    right_meta: bool,
    caps_lock: bool,
    rel_dx: i32,
    rel_dy: i32,
    rel_dirty: bool,
    abs_x: i32,
    abs_y: i32,
    abs_dirty: bool,
}

impl KeymapState {
    /// Creates a clean [`KeymapState`] with all modifiers released.
    #[inline]
    pub const fn new() -> Self {
        Self {
            left_shift: false,
            right_shift: false,
            left_ctrl: false,
            right_ctrl: false,
            left_alt: false,
            right_alt: false,
            left_meta: false,
            right_meta: false,
            caps_lock: false,
            rel_dx: 0,
            rel_dy: 0,
            rel_dirty: false,
            abs_x: 0,
            abs_y: 0,
            abs_dirty: false,
        }
    }

    /// `true` if either Shift key is currently held.
    #[inline]
    pub const fn shift(&self) -> bool {
        self.left_shift || self.right_shift
    }

    /// `true` if either Ctrl key is currently held.
    #[inline]
    pub const fn ctrl(&self) -> bool {
        self.left_ctrl || self.right_ctrl
    }

    /// `true` if either Alt key is currently held.
    #[inline]
    pub const fn alt(&self) -> bool {
        self.left_alt || self.right_alt
    }

    /// `true` if either Super/Meta key (`KEY_LEFTMETA` / `KEY_RIGHTMETA`) is currently held.
    #[inline]
    pub const fn super_key(&self) -> bool {
        self.left_meta || self.right_meta
    }

    /// Alias for [`Self::super_key`].
    #[inline]
    pub const fn meta(&self) -> bool {
        self.super_key()
    }

    /// `true` if CapsLock is currently latched on.
    #[inline]
    pub const fn caps_lock(&self) -> bool {
        self.caps_lock
    }

    /// Returns the active modifier bitmask (`MOD_SHIFT`, `MOD_CTRL`, `MOD_ALT`,
    /// `MOD_SUPER`/`MOD_META`, `MOD_CAPS_LOCK`).
    #[inline]
    pub const fn modifiers(&self) -> u8 {
        let mut mask = 0u8;
        if self.shift() {
            mask |= MOD_SHIFT;
        }
        if self.ctrl() {
            mask |= MOD_CTRL;
        }
        if self.alt() {
            mask |= MOD_ALT;
        }
        if self.super_key() {
            mask |= MOD_SUPER;
        }
        if self.caps_lock {
            mask |= MOD_CAPS_LOCK;
        }
        mask
    }

    /// Processes a raw 8-byte [`VirtioInputEvent`] and emits a translated [`InputEvent`]
    /// when a complete key, button, scroll, SAK, or synchronized pointer packet is ready.
    pub fn process(&mut self, ev: VirtioInputEvent) -> Option<InputEvent> {
        match ev.event_type {
            EV_KEY => self.process_key(ev.code, ev.value),
            EV_REL => {
                match ev.code {
                    REL_X => {
                        self.rel_dx = self.rel_dx.saturating_add(ev.value as i32);
                        self.rel_dirty = true;
                    }
                    REL_Y => {
                        self.rel_dy = self.rel_dy.saturating_add(ev.value as i32);
                        self.rel_dirty = true;
                    }
                    REL_WHEEL => {
                        let dy = ev.value as i32;
                        if dy != 0 {
                            return Some(InputEvent::PointerScroll { dy });
                        }
                    }
                    _ => {}
                }
                None
            }
            EV_ABS => {
                match ev.code {
                    ABS_X => {
                        self.abs_x = ev.value as i32;
                        self.abs_dirty = true;
                    }
                    ABS_Y => {
                        self.abs_y = ev.value as i32;
                        self.abs_dirty = true;
                    }
                    _ => {}
                }
                None
            }
            EV_SYN if ev.code == SYN_REPORT => self.flush_pointer(),
            _ => None,
        }
    }

    /// Flushes any accumulated pointer movement (`EV_ABS` preferred if both pending).
    pub fn flush_pointer(&mut self) -> Option<InputEvent> {
        if self.abs_dirty {
            self.abs_dirty = false;
            return Some(InputEvent::PointerMove {
                x: self.abs_x,
                y: self.abs_y,
                abs: true,
            });
        }
        if self.rel_dirty {
            self.rel_dirty = false;
            let x = self.rel_dx;
            let y = self.rel_dy;
            self.rel_dx = 0;
            self.rel_dy = 0;
            return Some(InputEvent::PointerMove { x, y, abs: false });
        }
        None
    }

    fn process_key(&mut self, code: u16, value: u32) -> Option<InputEvent> {
        let pressed = value != 0;
        let is_initial_press = value == 1;

        // Pointer buttons carried in EV_KEY space.
        match code {
            BTN_LEFT => {
                return Some(InputEvent::PointerButton { button: 0, pressed });
            }
            BTN_RIGHT => {
                return Some(InputEvent::PointerButton { button: 1, pressed });
            }
            BTN_MIDDLE => {
                return Some(InputEvent::PointerButton { button: 2, pressed });
            }
            _ => {}
        }

        // Update modifier key states.
        match code {
            KEY_LEFTSHIFT => self.left_shift = pressed,
            KEY_RIGHTSHIFT => self.right_shift = pressed,
            KEY_LEFTCTRL => self.left_ctrl = pressed,
            KEY_RIGHTCTRL => self.right_ctrl = pressed,
            KEY_LEFTALT => self.left_alt = pressed,
            KEY_RIGHTALT => self.right_alt = pressed,
            KEY_LEFTMETA => self.left_meta = pressed,
            KEY_RIGHTMETA => self.right_meta = pressed,
            KEY_CAPSLOCK => {
                if is_initial_press {
                    self.caps_lock = !self.caps_lock;
                }
            }
            _ => {}
        }

        let ctrl = self.ctrl();
        let shift = self.shift();
        let alt = self.alt();

        // Trusted-path Secure Attention Key: Ctrl+] (KEY_RIGHTBRACE = 27) on initial press.
        if code == KEY_RIGHTBRACE && ctrl && is_initial_press {
            return Some(InputEvent::SakToggle);
        }

        let ascii = self.translate_ascii(code, ctrl, shift);
        Some(InputEvent::Key {
            code,
            ascii,
            pressed,
            ctrl,
            shift,
            alt,
        })
    }

    /// Translates a US-QWERTY Linux evdev keycode into an ASCII byte using the active
    /// `ctrl`, `shift`, and `caps_lock` state.
    pub const fn translate_ascii(&self, code: u16, ctrl: bool, shift: bool) -> Option<u8> {
        let letter: Option<u8> = match code {
            KEY_A => Some(b'a'),
            KEY_B => Some(b'b'),
            KEY_C => Some(b'c'),
            KEY_D => Some(b'd'),
            KEY_E => Some(b'e'),
            KEY_F => Some(b'f'),
            KEY_G => Some(b'g'),
            KEY_H => Some(b'h'),
            KEY_I => Some(b'i'),
            KEY_J => Some(b'j'),
            KEY_K => Some(b'k'),
            KEY_L => Some(b'l'),
            KEY_M => Some(b'm'),
            KEY_N => Some(b'n'),
            KEY_O => Some(b'o'),
            KEY_P => Some(b'p'),
            KEY_Q => Some(b'q'),
            KEY_R => Some(b'r'),
            KEY_S => Some(b's'),
            KEY_T => Some(b't'),
            KEY_U => Some(b'u'),
            KEY_V => Some(b'v'),
            KEY_W => Some(b'w'),
            KEY_X => Some(b'x'),
            KEY_Y => Some(b'y'),
            KEY_Z => Some(b'z'),
            _ => None,
        };

        if let Some(ch) = letter {
            if ctrl {
                return Some(ch - b'a' + 1);
            }
            let upper = shift ^ self.caps_lock;
            return Some(if upper { ch - b'a' + b'A' } else { ch });
        }

        // Digits, punctuation, and control keys (CapsLock does not shift non-letters).
        let (normal, shifted) = match code {
            KEY_1 => (b'1', b'!'),
            KEY_2 => (b'2', b'@'),
            KEY_3 => (b'3', b'#'),
            KEY_4 => (b'4', b'$'),
            KEY_5 => (b'5', b'%'),
            KEY_6 => (b'6', b'^'),
            KEY_7 => (b'7', b'&'),
            KEY_8 => (b'8', b'*'),
            KEY_9 => (b'9', b'('),
            KEY_0 => (b'0', b')'),
            KEY_MINUS => (b'-', b'_'),
            KEY_EQUAL => (b'=', b'+'),
            KEY_LEFTBRACE => (b'[', b'{'),
            KEY_RIGHTBRACE => (b']', b'}'),
            KEY_SEMICOLON => (b';', b':'),
            KEY_APOSTROPHE => (b'\'', b'"'),
            KEY_GRAVE => (b'`', b'~'),
            KEY_BACKSLASH => (b'\\', b'|'),
            KEY_COMMA => (b',', b'<'),
            KEY_DOT => (b'.', b'>'),
            KEY_SLASH => (b'/', b'?'),
            KEY_SPACE => (b' ', b' '),
            KEY_ENTER => (b'\n', b'\n'),
            KEY_BACKSPACE => (0x08, 0x08),
            KEY_TAB => (b'\t', b'\t'),
            KEY_ESC => (0x1B, 0x1B),
            KEY_DELETE => (0x7F, 0x7F),
            _ => return None,
        };

        Some(if shift { shifted } else { normal })
    }
}
