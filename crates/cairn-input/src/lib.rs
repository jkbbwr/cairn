#![no_std]
//! Pure `#![no_std]` VirtIO-Input PCIe 1.0 driver (keyboard & pointer/tablet)
//! layered on `cairn-virtio`, with Linux evdev keycode translation and
//! `Ctrl+]` Secure Attention Key (`SakToggle`) detection.

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod driver;
pub mod keymap;
pub mod proto;

pub use driver::{INPUT_DMA_LEN, VirtioInputDriver};
pub use keymap::{
    InputEvent, KeymapState, MOD_ALT, MOD_CAPS_LOCK, MOD_CTRL, MOD_META, MOD_SHIFT, MOD_SUPER,
};
pub use proto::{
    ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_ABS, EV_KEY, EV_REL, EV_SYN, KEY_0, KEY_1,
    KEY_2, KEY_3, KEY_4, KEY_5, KEY_6, KEY_7, KEY_8, KEY_9, KEY_A, KEY_APOSTROPHE, KEY_B,
    KEY_BACKSLASH, KEY_BACKSPACE, KEY_C, KEY_CAPSLOCK, KEY_COMMA, KEY_D, KEY_DELETE, KEY_DOT,
    KEY_DOWN, KEY_E, KEY_END, KEY_ENTER, KEY_EQUAL, KEY_ESC, KEY_F, KEY_G, KEY_GRAVE, KEY_H,
    KEY_HOME, KEY_I, KEY_INSERT, KEY_J, KEY_K, KEY_L, KEY_LEFT, KEY_LEFTALT, KEY_LEFTBRACE,
    KEY_LEFTCTRL, KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_M, KEY_MINUS, KEY_N, KEY_O, KEY_P,
    KEY_PAGEDOWN, KEY_PAGEUP, KEY_Q, KEY_R, KEY_RESERVED, KEY_RIGHT, KEY_RIGHTALT, KEY_RIGHTBRACE,
    KEY_RIGHTCTRL, KEY_RIGHTMETA, KEY_RIGHTSHIFT, KEY_S, KEY_SEMICOLON, KEY_SLASH, KEY_SPACE,
    KEY_T, KEY_TAB, KEY_U, KEY_UP, KEY_V, KEY_W, KEY_X, KEY_Y, KEY_Z, REL_WHEEL, REL_X, REL_Y,
    SYN_REPORT, VIRTIO_DEV_INPUT_MODERN, VIRTIO_INPUT_ABS_MAX, VIRTIO_INPUT_EVENTQ,
    VIRTIO_INPUT_STATUSQ, VIRTIO_VENDOR_ID, VirtioInputEvent,
};

#[cfg(test)]
mod tests {
    use core::mem::size_of;
    use core::ptr;
    use std::boxed::Box;

    use cairn_abi::iommu_kind;
    use cairn_rt::CapId;
    use cairn_virtio::{
        DEFAULT_QUEUE_SIZE, SplitVirtqueue, VIRTQ_DESC_F_WRITE, VirtioPciTransport, VirtqAvail,
        VirtqDesc, VirtqUsed, VirtqUsedElem, dma_wmb, is_virtio_device_identity,
    };

    use super::*;

    #[repr(align(4096))]
    struct AlignedInputDma([u8; INPUT_DMA_LEN as usize]);

    #[test]
    fn virtio_input_event_size_and_pci_identity() {
        assert_eq!(size_of::<VirtioInputEvent>(), 8);
        assert!(is_virtio_device_identity(
            0x1AF4_1052,
            VIRTIO_DEV_INPUT_MODERN,
            VIRTIO_DEV_INPUT_MODERN,
        ));
        assert!(!is_virtio_device_identity(
            0x1AF4_1050,
            VIRTIO_DEV_INPUT_MODERN,
            VIRTIO_DEV_INPUT_MODERN,
        ));
    }

    #[test]
    fn keymap_shift_ctrl_capslock_and_special_keys() {
        let mut km = KeymapState::new();

        // Plain lowercase letter.
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_A, 1)),
            Some(InputEvent::Key {
                code: KEY_A,
                ascii: Some(b'a'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            })
        );

        // Hold Left Shift -> uppercase letter and shifted digit/punctuation.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTSHIFT, 1));
        assert!(km.shift());
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_A, 1)),
            Some(InputEvent::Key {
                code: KEY_A,
                ascii: Some(b'A'),
                pressed: true,
                ctrl: false,
                shift: true,
                alt: false,
            })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_1, 1)),
            Some(InputEvent::Key {
                code: KEY_1,
                ascii: Some(b'!'),
                pressed: true,
                ctrl: false,
                shift: true,
                alt: false,
            })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_SLASH, 1)),
            Some(InputEvent::Key {
                code: KEY_SLASH,
                ascii: Some(b'?'),
                pressed: true,
                ctrl: false,
                shift: true,
                alt: false,
            })
        );
        // Release Left Shift.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTSHIFT, 0));
        assert!(!km.shift());

        // Toggle CapsLock on: letters become uppercase, digits stay unshifted.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_CAPSLOCK, 1));
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_CAPSLOCK, 0));
        assert!(km.caps_lock());
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_Z, 1)),
            Some(InputEvent::Key {
                code: KEY_Z,
                ascii: Some(b'Z'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_1, 1)),
            Some(InputEvent::Key {
                code: KEY_1,
                ascii: Some(b'1'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            })
        );

        // CapsLock + Right Shift -> lowercase letter again.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_RIGHTSHIFT, 1));
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_Z, 1)),
            Some(InputEvent::Key {
                code: KEY_Z,
                ascii: Some(b'z'),
                pressed: true,
                ctrl: false,
                shift: true,
                alt: false,
            })
        );
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_RIGHTSHIFT, 0));
        // Toggle CapsLock back off.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_CAPSLOCK, 1));
        assert!(!km.caps_lock());

        // Ctrl+C -> ASCII ETX (0x03).
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTCTRL, 1));
        assert!(km.ctrl());
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_C, 1)),
            Some(InputEvent::Key {
                code: KEY_C,
                ascii: Some(0x03),
                pressed: true,
                ctrl: true,
                shift: false,
                alt: false,
            })
        );
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTCTRL, 0));

        // Special keys: Enter, Backspace, Tab, Escape, Arrow Up.
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_ENTER, 1)),
            Some(InputEvent::Key {
                code: KEY_ENTER,
                ascii: Some(b'\n'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_BACKSPACE, 1)),
            Some(InputEvent::Key {
                code: KEY_BACKSPACE,
                ascii: Some(0x08),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_TAB, 1)),
            Some(InputEvent::Key {
                code: KEY_TAB,
                ascii: Some(b'\t'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_ESC, 1)),
            Some(InputEvent::Key {
                code: KEY_ESC,
                ascii: Some(0x1B),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_UP, 1)),
            Some(InputEvent::Key {
                code: KEY_UP,
                ascii: None,
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            })
        );
    }

    #[test]
    fn keymap_ctrl_rightbrace_triggers_sak_toggle() {
        let mut km = KeymapState::new();

        // Plain ']' without Ctrl does NOT trigger SAK.
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_RIGHTBRACE, 1)),
            Some(InputEvent::Key {
                code: KEY_RIGHTBRACE,
                ascii: Some(b']'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            })
        );

        // Hold Left Ctrl + press KEY_RIGHTBRACE (27) -> SakToggle.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTCTRL, 1));
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_RIGHTBRACE, 1)),
            Some(InputEvent::SakToggle)
        );
        // Key repeat (value = 2) and release (value = 0) do NOT double-toggle SAK.
        assert_ne!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_RIGHTBRACE, 2)),
            Some(InputEvent::SakToggle)
        );
        assert_ne!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_RIGHTBRACE, 0)),
            Some(InputEvent::SakToggle)
        );
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTCTRL, 0));

        // Right Ctrl + ']' also triggers SakToggle.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_RIGHTCTRL, 1));
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, KEY_RIGHTBRACE, 1)),
            Some(InputEvent::SakToggle)
        );
    }

    #[test]
    fn keymap_pointer_relative_absolute_and_buttons() {
        let mut km = KeymapState::new();

        // Relative mouse move coalesced on EV_SYN.
        assert_eq!(km.process(VirtioInputEvent::new(EV_REL, REL_X, (-5i32) as u32)), None);
        assert_eq!(km.process(VirtioInputEvent::new(EV_REL, REL_Y, 12)), None);
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0)),
            Some(InputEvent::PointerMove {
                x: -5,
                y: 12,
                abs: false,
            })
        );
        // Subsequent empty EV_SYN produces nothing.
        assert_eq!(km.process(VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0)), None);

        // Absolute tablet move coalesced on EV_SYN.
        assert_eq!(km.process(VirtioInputEvent::new(EV_ABS, ABS_X, 16384)), None);
        assert_eq!(km.process(VirtioInputEvent::new(EV_ABS, ABS_Y, 8192)), None);
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0)),
            Some(InputEvent::PointerMove {
                x: 16384,
                y: 8192,
                abs: true,
            })
        );

        // Pointer buttons (left, right, middle).
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, BTN_LEFT, 1)),
            Some(InputEvent::PointerButton {
                button: 0,
                pressed: true,
            })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, BTN_RIGHT, 1)),
            Some(InputEvent::PointerButton {
                button: 1,
                pressed: true,
            })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_KEY, BTN_MIDDLE, 0)),
            Some(InputEvent::PointerButton {
                button: 2,
                pressed: false,
            })
        );
    }

    #[test]
    fn keymap_super_meta_modifier_and_scroll_wheel() {
        let mut km = KeymapState::new();
        assert_eq!(km.modifiers(), 0);
        assert!(!km.super_key());
        assert!(!km.meta());
        assert_eq!(MOD_SUPER, MOD_META);

        // Left Meta (KEY_LEFTMETA = 125) sets MOD_SUPER / MOD_META.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTMETA, 1));
        assert!(km.super_key());
        assert!(km.meta());
        assert_eq!(km.modifiers(), MOD_SUPER);

        // Combine with Shift & Ctrl.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTSHIFT, 1));
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTCTRL, 1));
        assert_eq!(km.modifiers(), MOD_SUPER | MOD_SHIFT | MOD_CTRL);

        // Holding Right Meta while releasing Left Meta keeps MOD_SUPER active.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_RIGHTMETA, 1));
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTMETA, 0));
        assert!(km.super_key());
        assert_ne!(km.modifiers() & MOD_SUPER, 0);

        // Release Right Meta, Shift, Ctrl -> modifiers return to 0.
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_RIGHTMETA, 0));
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTSHIFT, 0));
        let _ = km.process(VirtioInputEvent::new(EV_KEY, KEY_LEFTCTRL, 0));
        assert!(!km.super_key());
        assert_eq!(km.modifiers(), 0);

        // Scroll wheel up (+1), down (-3), and zero (ignored).
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_REL, REL_WHEEL, 1)),
            Some(InputEvent::PointerScroll { dy: 1 })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_REL, REL_WHEEL, (-3i32) as u32)),
            Some(InputEvent::PointerScroll { dy: -3 })
        );
        assert_eq!(km.process(VirtioInputEvent::new(EV_REL, REL_WHEEL, 0)), None);

        // Combined pointer move + scroll wheel in one SYN frame drops neither event.
        assert_eq!(km.process(VirtioInputEvent::new(EV_REL, REL_X, 7)), None);
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_REL, REL_WHEEL, 2)),
            Some(InputEvent::PointerScroll { dy: 2 })
        );
        assert_eq!(
            km.process(VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0)),
            Some(InputEvent::PointerMove {
                x: 7,
                y: 0,
                abs: false,
            })
        );
    }

    #[test]
    fn virtio_input_driver_preposts_and_reposts_rx_descriptors() {
        let mut dma = Box::new(AlignedInputDma([0u8; INPUT_DMA_LEN as usize]));
        let mut notify = 0xFFFFu16;
        let base = dma.0.as_mut_ptr();
        let iova = 0x2A10_0000u64;

        let transport = unsafe {
            VirtioPciTransport::from_raw(
                3,
                CapId(7),
                iommu_kind::ARM_SMMUV3,
                ptr::null_mut(),
                &mut notify as *mut u16 as *mut u8,
                2,
                None,
                None,
                base,
                iova,
                INPUT_DMA_LEN,
            )
        };
        let eventq: SplitVirtqueue<DEFAULT_QUEUE_SIZE> = unsafe {
            SplitVirtqueue::from_raw(
                VIRTIO_INPUT_EVENTQ,
                base as *mut VirtqDesc,
                base.add(0x0200) as *mut VirtqAvail<DEFAULT_QUEUE_SIZE>,
                base.add(0x0400) as *const VirtqUsed<DEFAULT_QUEUE_SIZE>,
                &mut notify as *mut u16,
            )
        };

        let mut drv = unsafe {
            VirtioInputDriver::init_over_transport(transport, eventq)
                .expect("init_over_transport")
        };
        assert_eq!(drv.iommu_kind(), iommu_kind::ARM_SMMUV3);
        assert_eq!(drv.pci_index(), 3);
        assert_eq!(notify, VIRTIO_INPUT_EVENTQ);

        // Verify all 16 RX descriptors were pre-posted with VIRTQ_DESC_F_WRITE and len == 8.
        let avail = unsafe { base.add(0x0200) as *const VirtqAvail<DEFAULT_QUEUE_SIZE> };
        let used = unsafe { base.add(0x0400) as *mut VirtqUsed<DEFAULT_QUEUE_SIZE> };
        let descs = base as *const VirtqDesc;
        assert_eq!(
            unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) },
            DEFAULT_QUEUE_SIZE as u16
        );
        for i in 0..DEFAULT_QUEUE_SIZE {
            let d = unsafe { ptr::read_volatile(descs.add(i)) };
            assert_eq!(d.addr, iova + (0x1000 + i * 8) as u64);
            assert_eq!(d.len, 8);
            assert_eq!(d.flags, VIRTQ_DESC_F_WRITE);
        }

        // No events completed yet.
        assert_eq!(drv.poll_event(), None);

        // Simulate device delivering LeftCtrl press (slot 0) + RightBrace press (slot 1) -> SakToggle.
        let rx0 = unsafe { base.add(0x1000) as *mut VirtioInputEvent };
        let rx1 = unsafe { base.add(0x1008) as *mut VirtioInputEvent };
        unsafe {
            ptr::write_volatile(rx0, VirtioInputEvent::new(EV_KEY, KEY_LEFTCTRL, 1));
            ptr::write_volatile(rx1, VirtioInputEvent::new(EV_KEY, KEY_RIGHTBRACE, 1));
            ptr::write_volatile(
                ptr::addr_of_mut!((*used).ring[0]),
                VirtqUsedElem { id: 0, len: 8 },
            );
            ptr::write_volatile(
                ptr::addr_of_mut!((*used).ring[1]),
                VirtqUsedElem { id: 1, len: 8 },
            );
            dma_wmb();
            ptr::write_volatile(ptr::addr_of_mut!((*used).idx), 2);
        }

        // First poll consumes slot 0 (LeftCtrl key press) and re-posts slot 0.
        let ev0 = drv.poll_event().expect("ctrl key event");
        assert_eq!(
            ev0,
            InputEvent::Key {
                code: KEY_LEFTCTRL,
                ascii: None,
                pressed: true,
                ctrl: true,
                shift: false,
                alt: false,
            }
        );
        assert_eq!(
            unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) },
            (DEFAULT_QUEUE_SIZE + 1) as u16
        );

        // Second poll consumes slot 1 (Ctrl+]) -> SakToggle and re-posts slot 1.
        assert_eq!(drv.poll_event(), Some(InputEvent::SakToggle));
        assert_eq!(
            unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) },
            (DEFAULT_QUEUE_SIZE + 2) as u16
        );
        assert_eq!(drv.poll_event(), None);
    }
}
