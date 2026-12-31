//! Pure `#![no_std]` USB HID 1.11 keyboard, mouse, and generic HID Report Descriptor
//! parsers translating directly into Cairn's canonical `cairn_input::InputEvent` stream.

use cairn_input::proto::{
    EV_KEY, KEY_0, KEY_1, KEY_2, KEY_3, KEY_4, KEY_5, KEY_6, KEY_7, KEY_8, KEY_9, KEY_A,
    KEY_APOSTROPHE, KEY_B, KEY_BACKSLASH, KEY_BACKSPACE, KEY_C, KEY_CAPSLOCK, KEY_COMMA, KEY_D,
    KEY_DELETE, KEY_DOT, KEY_DOWN, KEY_E, KEY_END, KEY_ENTER, KEY_EQUAL, KEY_ESC, KEY_F, KEY_G,
    KEY_GRAVE, KEY_H, KEY_HOME, KEY_I, KEY_INSERT, KEY_J, KEY_K, KEY_L, KEY_LEFT, KEY_LEFTALT,
    KEY_LEFTBRACE, KEY_LEFTCTRL, KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_M, KEY_MINUS, KEY_N, KEY_O,
    KEY_P, KEY_PAGEDOWN, KEY_PAGEUP, KEY_Q, KEY_R, KEY_RESERVED, KEY_RIGHT, KEY_RIGHTALT,
    KEY_RIGHTBRACE, KEY_RIGHTCTRL, KEY_RIGHTMETA, KEY_RIGHTSHIFT, KEY_S, KEY_SEMICOLON, KEY_SLASH,
    KEY_SPACE, KEY_T, KEY_TAB, KEY_U, KEY_UP, KEY_V, KEY_W, KEY_X, KEY_Y, KEY_Z,
    VIRTIO_INPUT_ABS_MAX, VirtioInputEvent,
};
use cairn_input::{InputEvent, KeymapState};

// Standard Linux evdev function keycodes F1..F12 (not exported by cairn_input::proto).
pub const KEY_F1: u16 = 59;
pub const KEY_F2: u16 = 60;
pub const KEY_F3: u16 = 61;
pub const KEY_F4: u16 = 62;
pub const KEY_F5: u16 = 63;
pub const KEY_F6: u16 = 64;
pub const KEY_F7: u16 = 65;
pub const KEY_F8: u16 = 66;
pub const KEY_F9: u16 = 67;
pub const KEY_F10: u16 = 68;
pub const KEY_F11: u16 = 87;
pub const KEY_F12: u16 = 88;

/// USB HID Boot Interface Subclass (`0x01`).
pub const HID_SUBCLASS_BOOT: u8 = 0x01;
/// USB HID Boot Protocol Keyboard (`0x01`).
pub const HID_PROTOCOL_KEYBOARD: u8 = 0x01;
/// USB HID Boot Protocol Mouse (`0x02`).
pub const HID_PROTOCOL_MOUSE: u8 = 0x02;

/// USB HID Usage Page `0x07` ErrorRollOver phantom keycode.
pub const HID_KEY_ERROR_ROLLOVER: u8 = 0x01;

/// Complete USB HID Usage Page `0x07` (Keyboard/Keypad) -> Linux evdev `KEY_*` lookup table.
pub const HID_USAGE_TO_EVDEV: [u16; 256] = {
    let mut lut = [KEY_RESERVED; 256];
    // Letters A..Z (0x04..=0x1D)
    lut[0x04] = KEY_A;
    lut[0x05] = KEY_B;
    lut[0x06] = KEY_C;
    lut[0x07] = KEY_D;
    lut[0x08] = KEY_E;
    lut[0x09] = KEY_F;
    lut[0x0A] = KEY_G;
    lut[0x0B] = KEY_H;
    lut[0x0C] = KEY_I;
    lut[0x0D] = KEY_J;
    lut[0x0E] = KEY_K;
    lut[0x0F] = KEY_L;
    lut[0x10] = KEY_M;
    lut[0x11] = KEY_N;
    lut[0x12] = KEY_O;
    lut[0x13] = KEY_P;
    lut[0x14] = KEY_Q;
    lut[0x15] = KEY_R;
    lut[0x16] = KEY_S;
    lut[0x17] = KEY_T;
    lut[0x18] = KEY_U;
    lut[0x19] = KEY_V;
    lut[0x1A] = KEY_W;
    lut[0x1B] = KEY_X;
    lut[0x1C] = KEY_Y;
    lut[0x1D] = KEY_Z;

    // Digits 1..0 (0x1E..=0x27)
    lut[0x1E] = KEY_1;
    lut[0x1F] = KEY_2;
    lut[0x20] = KEY_3;
    lut[0x21] = KEY_4;
    lut[0x22] = KEY_5;
    lut[0x23] = KEY_6;
    lut[0x24] = KEY_7;
    lut[0x25] = KEY_8;
    lut[0x26] = KEY_9;
    lut[0x27] = KEY_0;

    // Control & punctuation (0x28..=0x39)
    lut[0x28] = KEY_ENTER;
    lut[0x29] = KEY_ESC;
    lut[0x2A] = KEY_BACKSPACE;
    lut[0x2B] = KEY_TAB;
    lut[0x2C] = KEY_SPACE;
    lut[0x2D] = KEY_MINUS;
    lut[0x2E] = KEY_EQUAL;
    lut[0x2F] = KEY_LEFTBRACE;
    lut[0x30] = KEY_RIGHTBRACE;
    lut[0x31] = KEY_BACKSLASH;
    lut[0x32] = KEY_BACKSLASH; // Non-US # and ~
    lut[0x33] = KEY_SEMICOLON;
    lut[0x34] = KEY_APOSTROPHE;
    lut[0x35] = KEY_GRAVE;
    lut[0x36] = KEY_COMMA;
    lut[0x37] = KEY_DOT;
    lut[0x38] = KEY_SLASH;
    lut[0x39] = KEY_CAPSLOCK;

    // Function keys F1..F12 (0x3A..=0x45)
    lut[0x3A] = KEY_F1;
    lut[0x3B] = KEY_F2;
    lut[0x3C] = KEY_F3;
    lut[0x3D] = KEY_F4;
    lut[0x3E] = KEY_F5;
    lut[0x3F] = KEY_F6;
    lut[0x40] = KEY_F7;
    lut[0x41] = KEY_F8;
    lut[0x42] = KEY_F9;
    lut[0x43] = KEY_F10;
    lut[0x44] = KEY_F11;
    lut[0x45] = KEY_F12;

    // Navigation & arrow keys (0x49..=0x52)
    lut[0x49] = KEY_INSERT;
    lut[0x4A] = KEY_HOME;
    lut[0x4B] = KEY_PAGEUP;
    lut[0x4C] = KEY_DELETE;
    lut[0x4D] = KEY_END;
    lut[0x4E] = KEY_PAGEDOWN;
    lut[0x4F] = KEY_RIGHT;
    lut[0x50] = KEY_LEFT;
    lut[0x51] = KEY_DOWN;
    lut[0x52] = KEY_UP;

    // Modifier keys (0xE0..=0xE7)
    lut[0xE0] = KEY_LEFTCTRL;
    lut[0xE1] = KEY_LEFTSHIFT;
    lut[0xE2] = KEY_LEFTALT;
    lut[0xE3] = KEY_LEFTMETA;
    lut[0xE4] = KEY_RIGHTCTRL;
    lut[0xE5] = KEY_RIGHTSHIFT;
    lut[0xE6] = KEY_RIGHTALT;
    lut[0xE7] = KEY_RIGHTMETA;

    lut
};

/// Translates a USB HID Usage Page `0x07` usage code into a Linux evdev `KEY_*` constant
/// (returns `KEY_RESERVED = 0` for unmapped usages).
#[inline]
pub const fn hid_usage_to_evdev(usage: u8) -> u16 {
    HID_USAGE_TO_EVDEV[usage as usize]
}

const BOOT_MOD_KEYS: [u16; 8] = [
    KEY_LEFTCTRL,
    KEY_LEFTSHIFT,
    KEY_LEFTALT,
    KEY_LEFTMETA,
    KEY_RIGHTCTRL,
    KEY_RIGHTSHIFT,
    KEY_RIGHTALT,
    KEY_RIGHTMETA,
];

// ============================================================================
// Boot Keyboard Parser (8-byte report, 6KRO diffing, Ctrl+] SAK, release_all)
// ============================================================================

/// Stateful decoder for 8-byte USB HID Boot Protocol Keyboard reports
/// (`[mod_mask, reserved, k0, k1, k2, k3, k4, k5]`).
///
/// Feeds translated evdev transitions through [`KeymapState`], emitting `InputEvent::Key`
/// press/release diffs and `InputEvent::SakToggle` on initial `Ctrl+]` press only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootKeyboardParser {
    keymap: KeymapState,
    prev_mods: u8,
    prev_keys: [u8; 6],
    last_pressed_evdev: u16,
}

impl BootKeyboardParser {
    /// Creates a clean [`BootKeyboardParser`] with no keys or modifiers held.
    #[inline]
    pub const fn new() -> Self {
        Self {
            keymap: KeymapState::new(),
            prev_mods: 0,
            prev_keys: [0; 6],
            last_pressed_evdev: KEY_RESERVED,
        }
    }

    /// Returns a reference to the internal [`KeymapState`].
    #[inline]
    pub const fn keymap(&self) -> &KeymapState {
        &self.keymap
    }

    /// Returns the most recently pressed non-modifier evdev keycode (if still held),
    /// for driving software key-repeat timers.
    #[inline]
    pub const fn repeat_candidate(&self) -> Option<u16> {
        if self.last_pressed_evdev != KEY_RESERVED {
            Some(self.last_pressed_evdev)
        } else {
            None
        }
    }

    /// Emits a software auto-repeat event (`value = 2`) for `evdev_code`.
    ///
    /// Because `KeymapState` only fires `InputEvent::SakToggle` on `value == 1`,
    /// auto-repeating `Ctrl+]` never double-toggles SAK.
    pub fn repeat_key(&mut self, evdev_code: u16) -> Option<InputEvent> {
        if evdev_code == KEY_RESERVED {
            return None;
        }
        self.keymap.process(VirtioInputEvent::new(EV_KEY, evdev_code, 2))
    }

    /// Decodes an 8-byte USB HID Boot Keyboard report into `out`, returning the number of
    /// [`InputEvent`] items written.
    ///
    /// - Reports shorter than 8 bytes are ignored (`0`).
    /// - Reports containing `ErrorRollOver` (`0x01`) in any key slot are ignored without
    ///   releasing currently held keys.
    pub fn parse_report(&mut self, report: &[u8], out: &mut [InputEvent]) -> usize {
        if report.len() < 8 {
            return 0;
        }
        let mods = report[0];
        let keys = [
            report[2], report[3], report[4], report[5], report[6], report[7],
        ];

        // Ignore phantom ErrorRollOver frames (do not drop held keys).
        if keys.contains(&HID_KEY_ERROR_ROLLOVER) {
            return 0;
        }

        let mut written = 0usize;

        // 1. Apply modifier transitions first so new non-modifier keys see updated Ctrl/Shift/Alt/Super.
        // Only commit a modifier bit to `prev_mods` when its event fits in `out` so a small
        // caller buffer never loses a release/press transition.
        let mod_diff = mods ^ self.prev_mods;
        if mod_diff != 0 {
            for bit in 0..8usize {
                let mask = 1u8 << bit;
                if (mod_diff & mask) != 0 {
                    if written >= out.len() {
                        break;
                    }
                    let pressed = (mods & mask) != 0;
                    let evdev = BOOT_MOD_KEYS[bit];
                    if let Some(ev) =
                        self.keymap
                            .process(VirtioInputEvent::new(EV_KEY, evdev, u32::from(pressed)))
                    {
                        out[written] = ev;
                        written += 1;
                    }
                    self.prev_mods ^= mask;
                }
            }
        }

        let mut next_prev_keys = [0u8; 6];
        let mut next_len = 0usize;

        // 2. Emit releases for keys in prev_keys that are no longer in keys.
        for &old_k in &self.prev_keys {
            if old_k < 0x04 {
                continue;
            }
            if keys.contains(&old_k) {
                if next_len < 6 && !next_prev_keys[..next_len].contains(&old_k) {
                    next_prev_keys[next_len] = old_k;
                    next_len += 1;
                }
                continue;
            }
            let evdev = hid_usage_to_evdev(old_k);
            if evdev != KEY_RESERVED {
                if written >= out.len() {
                    // Defer this release to the next report so the key never gets stuck.
                    if next_len < 6 && !next_prev_keys[..next_len].contains(&old_k) {
                        next_prev_keys[next_len] = old_k;
                        next_len += 1;
                    }
                    continue;
                }
                if self.last_pressed_evdev == evdev {
                    self.last_pressed_evdev = KEY_RESERVED;
                }
                if let Some(ev) = self.keymap.process(VirtioInputEvent::new(EV_KEY, evdev, 0)) {
                    out[written] = ev;
                    written += 1;
                }
            }
        }

        // 3. Emit initial presses (value = 1) for newly pressed keys.
        for &new_k in &keys {
            if new_k >= 0x04 && !self.prev_keys.contains(&new_k) {
                let evdev = hid_usage_to_evdev(new_k);
                if evdev != KEY_RESERVED {
                    if written >= out.len() {
                        // Defer press until the next report rather than marking it held silently.
                        continue;
                    }
                    self.last_pressed_evdev = evdev;
                    if let Some(ev) = self.keymap.process(VirtioInputEvent::new(EV_KEY, evdev, 1)) {
                        out[written] = ev;
                        written += 1;
                    }
                }
                if next_len < 6 && !next_prev_keys[..next_len].contains(&new_k) {
                    next_prev_keys[next_len] = new_k;
                    next_len += 1;
                }
            }
        }

        self.prev_keys = next_prev_keys;
        written
    }

    /// Synthesizes release events for every currently held key and modifier (used on hot-plug
    /// disconnect to guarantee zero stuck keys).
    pub fn release_all(&mut self, out: &mut [InputEvent]) -> usize {
        let mut written = 0usize;

        for slot in &mut self.prev_keys {
            let k = *slot;
            if k >= 0x04 {
                let evdev = hid_usage_to_evdev(k);
                if evdev != KEY_RESERVED {
                    if written >= out.len() {
                        continue;
                    }
                    if let Some(ev) = self.keymap.process(VirtioInputEvent::new(EV_KEY, evdev, 0)) {
                        out[written] = ev;
                        written += 1;
                    }
                }
                *slot = 0;
            }
        }
        if self.prev_keys == [0; 6] {
            self.last_pressed_evdev = KEY_RESERVED;
        }

        let mods = self.prev_mods;
        if mods != 0 {
            for bit in 0..8usize {
                let mask = 1u8 << bit;
                if (mods & mask) != 0 {
                    if written >= out.len() {
                        break;
                    }
                    let evdev = BOOT_MOD_KEYS[bit];
                    if let Some(ev) = self.keymap.process(VirtioInputEvent::new(EV_KEY, evdev, 0)) {
                        out[written] = ev;
                        written += 1;
                    }
                    self.prev_mods &= !mask;
                }
            }
        }

        written
    }
}

// ============================================================================
// Boot Mouse Parser (3/4-byte relative report)
// ============================================================================

/// Stateful decoder for 3- or 4-byte USB HID Boot Protocol Mouse reports
/// (`[buttons, dx: i8, dy: i8, (wheel: i8)]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootMouseParser {
    prev_buttons: u8,
}

impl BootMouseParser {
    /// Creates a clean [`BootMouseParser`] with no buttons pressed.
    #[inline]
    pub const fn new() -> Self {
        Self { prev_buttons: 0 }
    }

    /// Decodes a 3- or 4-byte Boot Mouse report into `out`, returning event count written.
    pub fn parse_report(&mut self, report: &[u8], out: &mut [InputEvent]) -> usize {
        if report.len() < 3 {
            return 0;
        }
        let buttons = report[0] & 0x07;
        let dx = report[1] as i8 as i32;
        let dy = report[2] as i8 as i32;
        let wheel = if report.len() >= 4 {
            report[3] as i8 as i32
        } else {
            0
        };

        let mut written = 0usize;

        if (dx != 0 || dy != 0) && written < out.len() {
            out[written] = InputEvent::PointerMove {
                x: dx,
                y: dy,
                abs: false,
            };
            written += 1;
        }

        let diff = buttons ^ self.prev_buttons;
        if diff != 0 {
            for b in 0..3u8 {
                let mask = 1u8 << b;
                if (diff & mask) != 0 {
                    if written < out.len() {
                        out[written] = InputEvent::PointerButton {
                            button: b,
                            pressed: (buttons & mask) != 0,
                        };
                        written += 1;
                        self.prev_buttons ^= mask;
                    }
                }
            }
        }

        if wheel != 0 && written < out.len() {
            out[written] = InputEvent::PointerScroll { dy: wheel };
            written += 1;
        }

        written
    }

    /// Synthesizes release events for all currently pressed mouse buttons on disconnect.
    pub fn release_all(&mut self, out: &mut [InputEvent]) -> usize {
        let mut written = 0usize;
        let buttons = self.prev_buttons;
        for b in 0..3u8 {
            let mask = 1u8 << b;
            if (buttons & mask) != 0 && written < out.len() {
                out[written] = InputEvent::PointerButton {
                    button: b,
                    pressed: false,
                };
                written += 1;
                self.prev_buttons &= !mask;
            }
        }
        written
    }
}

// ============================================================================
// Minimal #![no_std] HID Report Descriptor Parser (QEMU usb-tablet & mice)
// ============================================================================

/// Extracted bitfield layout for a single HID pointer axis (`X`, `Y`, or `Wheel`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidAxisField {
    /// Bit offset from start of report payload (after optional Report ID byte).
    pub bit_offset: u16,
    /// Bit width (`1..=32`).
    pub bit_size: u8,
    /// Signed logical minimum.
    pub logical_min: i32,
    /// Signed logical maximum.
    pub logical_max: i32,
    /// `true` for Relative axis (`Input` bit 2), `false` for Absolute.
    pub is_relative: bool,
}

impl HidAxisField {
    /// Extracts the signed/unsigned integer value of this field from `payload`
    /// (excluding any leading Report ID byte).
    pub fn extract(&self, payload: &[u8]) -> Option<i32> {
        if self.bit_size == 0 || self.bit_size > 32 {
            return None;
        }
        let end_bit = (self.bit_offset as usize).checked_add(self.bit_size as usize)?;
        if end_bit > payload.len().saturating_mul(8) {
            return None;
        }
        let mut raw = 0u32;
        for i in 0..(self.bit_size as usize) {
            let bit_idx = (self.bit_offset as usize) + i;
            let byte = payload[bit_idx / 8];
            let bit = ((byte >> (bit_idx % 8)) & 1) as u32;
            raw |= bit << i;
        }
        if self.logical_min < 0 && self.bit_size < 32 {
            let sign_bit = 1u32 << (self.bit_size - 1);
            if (raw & sign_bit) != 0 {
                raw |= !((1u32 << self.bit_size) - 1);
            }
        }
        Some(raw as i32)
    }

    /// Normalizes an absolute axis value from `[logical_min, logical_max]` into
    /// `0..=VIRTIO_INPUT_ABS_MAX` (`0..=32767`).
    #[inline]
    pub fn normalize_abs(&self, raw: i32) -> i32 {
        let min = self.logical_min as i64;
        let max = self.logical_max as i64;
        if max <= min {
            return 0;
        }
        let clamped = (raw as i64).clamp(min, max);
        let scaled = ((clamped - min) * (VIRTIO_INPUT_ABS_MAX as i64)) / (max - min);
        scaled.clamp(0, VIRTIO_INPUT_ABS_MAX as i64) as i32
    }
}

/// Minimal `#![no_std]` USB HID 1.11 Report Descriptor parser for absolute tablets
/// (e.g., QEMU `usb-tablet`) and modern scroll-wheel mice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidReportParser {
    pub has_report_id: bool,
    pub report_id: u8,
    pub button_bit_offset: u16,
    pub button_count: u8,
    pub x_axis: Option<HidAxisField>,
    pub y_axis: Option<HidAxisField>,
    pub wheel_axis: Option<HidAxisField>,
    pub total_bits: u16,
    prev_buttons: u8,
    last_abs_x: i32,
    last_abs_y: i32,
    has_abs_pos: bool,
}

#[derive(Clone, Copy, Default)]
struct GlobalState {
    usage_page: u32,
    logical_min: i32,
    /// Raw unsigned encoding and byte width of the most recent Logical Maximum item,
    /// resolved lazily against `logical_min` at Main Input item time so out-of-order
    /// Logical Maximum / Logical Minimum pairs (HID 1.11 §6.2.2.7) decode accurately.
    logical_max_raw: u32,
    logical_max_len: u8,
    report_size: u32,
    report_count: u32,
    report_id: Option<u8>,
}

impl GlobalState {
    #[inline]
    fn resolved_logical_max(&self) -> i32 {
        if self.logical_min >= 0 {
            self.logical_max_raw as i32
        } else {
            match self.logical_max_len {
                0 => 0,
                1 => (self.logical_max_raw as u8) as i8 as i32,
                2 => (self.logical_max_raw as u16) as i16 as i32,
                4 => self.logical_max_raw as i32,
                _ => 0,
            }
        }
    }
}

#[inline]
fn read_item_unsigned(data: &[u8]) -> u32 {
    match data.len() {
        0 => 0,
        1 => data[0] as u32,
        2 => u16::from_le_bytes([data[0], data[1]]) as u32,
        4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        _ => 0,
    }
}

#[inline]
fn read_item_signed(data: &[u8]) -> i32 {
    match data.len() {
        0 => 0,
        1 => data[0] as i8 as i32,
        2 => i16::from_le_bytes([data[0], data[1]]) as i32,
        4 => i32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        _ => 0,
    }
}

impl HidReportParser {
    /// Parses a USB HID 1.11 Report Descriptor byte stream, extracting button bitfields
    /// (Usage Page `0x09`), X/Y axes (Usage Page `0x01`, Usages `0x30`/`0x31`), and Wheel
    /// axis (`0x38`).
    ///
    /// Returns `None` if the descriptor contains no usable pointer axes (`X` or `Y`).
    pub fn parse_descriptor(desc: &[u8]) -> Option<Self> {
        let mut global = GlobalState::default();
        let mut stack = [GlobalState::default(); 4];
        let mut stack_depth = 0usize;

        let mut usages = [0u32; 16];
        let mut usage_count = 0usize;
        let mut usage_min: Option<u32> = None;
        let mut usage_max: Option<u32> = None;

        #[derive(Clone, Copy, Default)]
        struct ReportCandidate {
            used: bool,
            report_id: Option<u8>,
            bit_cursor: u16,
            parser: HidReportParser,
        }

        const MAX_REPORT_CANDIDATES: usize = 8;
        let mut candidates = [ReportCandidate::default(); MAX_REPORT_CANDIDATES];

        let mut i = 0usize;
        while i < desc.len() {
            let prefix = desc[i];
            i += 1;

            // Long Item (0xFE): next byte = bDataSize, following byte = bLongItemTag.
            if prefix == 0xFE {
                if i + 2 > desc.len() {
                    break;
                }
                let data_size = desc[i] as usize;
                i = i.saturating_add(2).saturating_add(data_size);
                continue;
            }

            let size_code = prefix & 0x03;
            let data_len = match size_code {
                0 => 0usize,
                1 => 1usize,
                2 => 2usize,
                _ => 4usize,
            };
            if i + data_len > desc.len() {
                break;
            }
            let data = &desc[i..i + data_len];
            i += data_len;

            let item_type = (prefix >> 2) & 0x03;
            let tag = (prefix >> 4) & 0x0F;

            match item_type {
                // Global items
                1 => match tag {
                    0x0 => global.usage_page = read_item_unsigned(data),
                    0x1 => global.logical_min = read_item_signed(data),
                    0x2 => {
                        global.logical_max_raw = read_item_unsigned(data);
                        global.logical_max_len = data.len() as u8;
                    }
                    0x7 => global.report_size = read_item_unsigned(data),
                    0x8 => {
                        let rid = read_item_unsigned(data) as u8;
                        global.report_id = Some(rid);
                    }
                    0x9 => global.report_count = read_item_unsigned(data),
                    0xA => {
                        if stack_depth < stack.len() {
                            stack[stack_depth] = global;
                            stack_depth += 1;
                        }
                    }
                    0xB => {
                        if stack_depth > 0 {
                            stack_depth -= 1;
                            global = stack[stack_depth];
                        }
                    }
                    _ => {}
                },
                // Local items
                2 => match tag {
                    0x0 => {
                        if usage_count < usages.len() {
                            usages[usage_count] = read_item_unsigned(data);
                            usage_count += 1;
                        }
                    }
                    0x1 => usage_min = Some(read_item_unsigned(data)),
                    0x2 => usage_max = Some(read_item_unsigned(data)),
                    _ => {}
                },
                // Main items
                0 => {
                    if tag == 0x8 {
                        // Input item
                        let flags = read_item_unsigned(data);
                        let is_const = (flags & (1 << 0)) != 0;
                        let is_var = (flags & (1 << 1)) != 0;
                        let is_rel = (flags & (1 << 2)) != 0;

                        let count = global.report_count.min(64) as usize;
                        let size = global.report_size.min(32) as u8;
                        let advance_bits = global
                            .report_count
                            .saturating_mul(global.report_size)
                            .min(u16::MAX as u32) as u16;

                        if size > 0 && count > 0 {
                            // Find or allocate per-Report-ID candidate parser so multi-Report-ID
                            // descriptors (e.g., Report ID 1 = keyboard, Report ID 2 = pointer)
                            // track independent bit cursors and latch onto the pointer report.
                            let mut cand_idx = None;
                            for (idx, c) in candidates.iter().enumerate() {
                                if c.used && c.report_id == global.report_id {
                                    cand_idx = Some(idx);
                                    break;
                                }
                            }
                            if cand_idx.is_none() {
                                for (idx, c) in candidates.iter_mut().enumerate() {
                                    if !c.used {
                                        c.used = true;
                                        c.report_id = global.report_id;
                                        c.bit_cursor = 0;
                                        c.parser = Self::default();
                                        if let Some(rid) = global.report_id {
                                            c.parser.has_report_id = true;
                                            c.parser.report_id = rid;
                                        }
                                        cand_idx = Some(idx);
                                        break;
                                    }
                                }
                            }
                            if cand_idx.is_none() {
                                // Table full: recycle a slot that has not found pointer axes yet.
                                for (idx, c) in candidates.iter_mut().enumerate() {
                                    if c.parser.x_axis.is_none() && c.parser.y_axis.is_none() {
                                        c.used = true;
                                        c.report_id = global.report_id;
                                        c.bit_cursor = 0;
                                        c.parser = Self::default();
                                        if let Some(rid) = global.report_id {
                                            c.parser.has_report_id = true;
                                            c.parser.report_id = rid;
                                        }
                                        cand_idx = Some(idx);
                                        break;
                                    }
                                }
                            }

                            if let Some(idx) = cand_idx {
                                let cand = &mut candidates[idx];
                                if !is_const && is_var {
                                    if global.usage_page == 0x09 && cand.parser.button_count == 0 {
                                        // Usage Page 0x09: Button bitfield
                                        cand.parser.button_bit_offset = cand.bit_cursor;
                                        cand.parser.button_count = (count.min(8)) as u8;
                                    } else if global.usage_page == 0x01 && global.report_size <= 32 {
                                        // Usage Page 0x01: Generic Desktop (X=0x30, Y=0x31, Wheel=0x38)
                                        let logical_max = global.resolved_logical_max();
                                        for field_idx in 0..count {
                                            let usage = if field_idx < usage_count {
                                                usages[field_idx]
                                            } else if let (Some(umin), Some(umax)) =
                                                (usage_min, usage_max)
                                            {
                                                let u = umin.saturating_add(field_idx as u32);
                                                if u <= umax { u } else { 0 }
                                            } else if usage_count > 0 {
                                                usages[usage_count - 1]
                                            } else {
                                                0
                                            };
                                            let field_bit = cand.bit_cursor
                                                .saturating_add((field_idx as u16) * (size as u16));
                                            let axis = HidAxisField {
                                                bit_offset: field_bit,
                                                bit_size: size,
                                                logical_min: global.logical_min,
                                                logical_max,
                                                is_relative: is_rel,
                                            };
                                            match usage & 0xFFFF {
                                                0x30 if cand.parser.x_axis.is_none() => {
                                                    cand.parser.x_axis = Some(axis);
                                                }
                                                0x31 if cand.parser.y_axis.is_none() => {
                                                    cand.parser.y_axis = Some(axis);
                                                }
                                                0x38 if cand.parser.wheel_axis.is_none() => {
                                                    cand.parser.wheel_axis = Some(axis);
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                }
                                cand.bit_cursor = cand.bit_cursor.saturating_add(advance_bits);
                                cand.parser.total_bits = cand.bit_cursor;
                            }
                        }
                    }

                    // Local state is cleared after every Main item (HID 1.11 §6.2.2.8).
                    usage_count = 0;
                    usage_min = None;
                    usage_max = None;
                }
                _ => {}
            }
        }

        // Prefer a Report ID defining both X and Y pointer axes; otherwise accept either.
        for c in &candidates {
            if c.used && c.parser.x_axis.is_some() && c.parser.y_axis.is_some() {
                return Some(c.parser);
            }
        }
        for c in &candidates {
            if c.used && (c.parser.x_axis.is_some() || c.parser.y_axis.is_some()) {
                return Some(c.parser);
            }
        }
        None
    }

    /// Returns `true` if this parsed layout reports absolute pointer coordinates (e.g. `usb-tablet`).
    #[inline]
    pub const fn is_absolute(&self) -> bool {
        match (self.x_axis, self.y_axis) {
            (Some(x), _) => !x.is_relative,
            (_, Some(y)) => !y.is_relative,
            _ => false,
        }
    }

    /// Parses a raw HID Input Report using the discovered descriptor layout, emitting
    /// `PointerMove`, `PointerButton`, and `PointerScroll` events into `out`.
    pub fn parse_report(&mut self, report: &[u8], out: &mut [InputEvent]) -> usize {
        let payload = if self.has_report_id {
            if report.is_empty() || report[0] != self.report_id {
                return 0;
            }
            &report[1..]
        } else {
            report
        };

        let mut written = 0usize;

        // 1. Buttons (bits 0..3 -> left=0, right=1, middle=2).
        if self.button_count > 0 {
            let max_btns = self.button_count.min(3);
            let mut buttons = 0u8;
            for b in 0..max_btns {
                let bit_idx = (self.button_bit_offset as usize) + (b as usize);
                if bit_idx / 8 < payload.len() && ((payload[bit_idx / 8] >> (bit_idx % 8)) & 1) != 0
                {
                    buttons |= 1u8 << b;
                }
            }
            let diff = buttons ^ self.prev_buttons;
            if diff != 0 {
                for b in 0..max_btns {
                    if (diff & (1u8 << b)) != 0 && written < out.len() {
                        out[written] = InputEvent::PointerButton {
                            button: b,
                            pressed: (buttons & (1u8 << b)) != 0,
                        };
                        written += 1;
                    }
                }
                self.prev_buttons = buttons;
            }
        }

        // 2. X / Y Pointer Axes.
        let is_abs = self.is_absolute();
        let x_val = self.x_axis.and_then(|f| {
            let raw = f.extract(payload)?;
            Some(if f.is_relative {
                raw
            } else {
                f.normalize_abs(raw)
            })
        });
        let y_val = self.y_axis.and_then(|f| {
            let raw = f.extract(payload)?;
            Some(if f.is_relative {
                raw
            } else {
                f.normalize_abs(raw)
            })
        });

        if is_abs {
            let nx = x_val.unwrap_or(self.last_abs_x);
            let ny = y_val.unwrap_or(self.last_abs_y);
            if (!self.has_abs_pos || nx != self.last_abs_x || ny != self.last_abs_y)
                && written < out.len()
            {
                self.last_abs_x = nx;
                self.last_abs_y = ny;
                self.has_abs_pos = true;
                out[written] = InputEvent::PointerMove {
                    x: nx,
                    y: ny,
                    abs: true,
                };
                written += 1;
            }
        } else {
            let dx = x_val.unwrap_or(0);
            let dy = y_val.unwrap_or(0);
            if (dx != 0 || dy != 0) && written < out.len() {
                out[written] = InputEvent::PointerMove {
                    x: dx,
                    y: dy,
                    abs: false,
                };
                written += 1;
            }
        }

        // 3. Scroll Wheel Axis.
        if let Some(wheel) = self.wheel_axis {
            if let Some(dy) = wheel.extract(payload) {
                if dy != 0 && written < out.len() {
                    out[written] = InputEvent::PointerScroll { dy };
                    written += 1;
                }
            }
        }

        written
    }

    /// Synthesizes release events for all currently pressed buttons on hot-plug disconnect.
    pub fn release_all(&mut self, out: &mut [InputEvent]) -> usize {
        let mut written = 0usize;
        let buttons = self.prev_buttons;
        for b in 0..3u8 {
            if (buttons & (1u8 << b)) != 0 && written < out.len() {
                out[written] = InputEvent::PointerButton {
                    button: b,
                    pressed: false,
                };
                written += 1;
            }
        }
        self.prev_buttons = 0;
        written
    }
}
