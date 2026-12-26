//! VirtIO-Input PCI 1.0 protocol constants, Linux evdev event types/codes,
//! and the 8-byte `virtio_input_event` DMA wire structure (VirtIO 1.2 §5.8).

use core::mem::{align_of, offset_of, size_of};

/// VirtIO PCI vendor ID (`0x1AF4`).
pub const VIRTIO_VENDOR_ID: u16 = cairn_virtio::VIRTIO_VENDOR_ID;

/// VirtIO-Input modern PCI device ID (`0x1040 + 18 = 0x1052`).
pub const VIRTIO_DEV_INPUT_MODERN: u16 = 0x1052;

/// VirtIO-Input event queue index (`eventq = 0`, device-to-driver RX events).
pub const VIRTIO_INPUT_EVENTQ: u16 = 0;

/// VirtIO-Input status queue index (`statusq = 1`, driver-to-device LED/status).
pub const VIRTIO_INPUT_STATUSQ: u16 = 1;

// Linux evdev event types (`VirtioInputEvent::event_type`).
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;

// Synchronization codes (`EV_SYN`).
pub const SYN_REPORT: u16 = 0x00;

// Relative pointer axes (`EV_REL`).
pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const REL_WHEEL: u16 = 0x08;

// Absolute pointer/tablet axes (`EV_ABS`).
pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;

/// Maximum coordinate value reported by QEMU `virtio-tablet-pci` (`0..=32767`).
pub const VIRTIO_INPUT_ABS_MAX: i32 = 32767;

// Pointer button codes (`EV_KEY`).
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

// Linux evdev keyboard keycodes (`EV_KEY`).
pub const KEY_RESERVED: u16 = 0;
pub const KEY_ESC: u16 = 1;
pub const KEY_1: u16 = 2;
pub const KEY_2: u16 = 3;
pub const KEY_3: u16 = 4;
pub const KEY_4: u16 = 5;
pub const KEY_5: u16 = 6;
pub const KEY_6: u16 = 7;
pub const KEY_7: u16 = 8;
pub const KEY_8: u16 = 9;
pub const KEY_9: u16 = 10;
pub const KEY_0: u16 = 11;
pub const KEY_MINUS: u16 = 12;
pub const KEY_EQUAL: u16 = 13;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_Q: u16 = 16;
pub const KEY_W: u16 = 17;
pub const KEY_E: u16 = 18;
pub const KEY_R: u16 = 19;
pub const KEY_T: u16 = 20;
pub const KEY_Y: u16 = 21;
pub const KEY_U: u16 = 22;
pub const KEY_I: u16 = 23;
pub const KEY_O: u16 = 24;
pub const KEY_P: u16 = 25;
pub const KEY_LEFTBRACE: u16 = 26;
pub const KEY_RIGHTBRACE: u16 = 27;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_A: u16 = 30;
pub const KEY_S: u16 = 31;
pub const KEY_D: u16 = 32;
pub const KEY_F: u16 = 33;
pub const KEY_G: u16 = 34;
pub const KEY_H: u16 = 35;
pub const KEY_J: u16 = 36;
pub const KEY_K: u16 = 37;
pub const KEY_L: u16 = 38;
pub const KEY_SEMICOLON: u16 = 39;
pub const KEY_APOSTROPHE: u16 = 40;
pub const KEY_GRAVE: u16 = 41;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_BACKSLASH: u16 = 43;
pub const KEY_Z: u16 = 44;
pub const KEY_X: u16 = 45;
pub const KEY_C: u16 = 46;
pub const KEY_V: u16 = 47;
pub const KEY_B: u16 = 48;
pub const KEY_N: u16 = 49;
pub const KEY_M: u16 = 50;
pub const KEY_COMMA: u16 = 51;
pub const KEY_DOT: u16 = 52;
pub const KEY_SLASH: u16 = 53;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_SPACE: u16 = 57;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGEUP: u16 = 104;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_END: u16 = 107;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGEDOWN: u16 = 109;
pub const KEY_INSERT: u16 = 110;
pub const KEY_DELETE: u16 = 111;
pub const KEY_LEFTMETA: u16 = 125;
pub const KEY_RIGHTMETA: u16 = 126;

/// Raw 8-byte VirtIO-Input event written by the device into an `eventq` RX buffer
/// (VirtIO 1.2 §5.8.6, little-endian `struct virtio_input_event`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioInputEvent {
    /// Linux evdev event type (`EV_SYN`, `EV_KEY`, `EV_REL`, `EV_ABS`).
    pub event_type: u16,
    /// Linux evdev event code (`KEY_*`, `BTN_*`, `REL_*`, `ABS_*`).
    pub code: u16,
    /// Event value (`0` = release, `1` = press, `2` = repeat, or signed axis delta/position).
    pub value: u32,
}

impl VirtioInputEvent {
    /// Constructs a new raw [`VirtioInputEvent`].
    #[inline]
    pub const fn new(event_type: u16, code: u16, value: u32) -> Self {
        Self {
            event_type,
            code,
            value,
        }
    }
}

const _: () = {
    assert!(size_of::<VirtioInputEvent>() == 8);
    assert!(align_of::<VirtioInputEvent>() == 4);
    assert!(offset_of!(VirtioInputEvent, event_type) == 0);
    assert!(offset_of!(VirtioInputEvent, code) == 2);
    assert!(offset_of!(VirtioInputEvent, value) == 4);
};
