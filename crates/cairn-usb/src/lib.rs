#![no_std]
//! Pure `#![no_std]` xHCI 1.2 host controller, USB 2.0/3.0 descriptor, and USB HID 1.11
//! protocol library for Cairn OS.
//!
//! Modules:
//! - [`xhci`]: xHCI 1.2 register offsets, 16-byte `Trb` builders & event parsers, 32/64-byte
//!   context layouts (`SlotContext`, `EndpointContext`, `InputControlContext`), `ErstEntry`,
//!   and `TrbRing` / `EventRing` ring engines.
//! - [`desc`]: Bounds-checked USB 2.0/3.0 descriptor parsers (`DeviceDescriptor`,
//!   `ConfigDescriptor`, `InterfaceDescriptor`, `EndpointDescriptor`, `HidDescriptor`) and
//!   `SetupPacket` builders.
//! - [`hid`]: USB HID Usage Page `0x07` -> evdev LUT, `BootKeyboardParser` (with `Ctrl+]` SAK
//!   and `release_all()`), `BootMouseParser`, and minimal `#![no_std]` `HidReportParser`
//!   (supporting QEMU `usb-tablet` absolute normalization and scroll-wheel mice).

#[cfg(test)]
extern crate std;

pub mod desc;
pub mod hid;
pub mod xhci;

pub use desc::{
    ConfigDescriptor, DeviceDescriptor, EndpointDescriptor, HidDescriptor, InterfaceDescriptor,
    MAX_ENDPOINTS_PER_IFACE, MAX_INTERFACES_PER_CONFIG, ParsedConfig, ParsedEndpoint,
    ParsedInterface, SetupPacket, desc_type, ep_xfer_type, parse_config_interfaces, usb_class,
    usb_req,
};
pub use hid::{
    BootKeyboardParser, BootMouseParser, HID_KEY_ERROR_ROLLOVER, HID_PROTOCOL_KEYBOARD,
    HID_PROTOCOL_MOUSE, HID_SUBCLASS_BOOT, HID_USAGE_TO_EVDEV, HidAxisField, HidReportParser,
    KEY_F1, KEY_F2, KEY_F3, KEY_F4, KEY_F5, KEY_F6, KEY_F7, KEY_F8, KEY_F9, KEY_F10, KEY_F11,
    KEY_F12, hid_usage_to_evdev,
};
pub use xhci::{
    CapRegs, CommandCompletion, EndpointContext, ErstEntry, EventRing, InputControlContext,
    PortStatusChange, SlotContext, TransferEvent, Trb, TrbRing, USBLEGSUP_BIOS_OWNED,
    USBLEGSUP_OS_OWNED, XECP_ID_LEGACY_SUPPORT, XHCI_PCI_CLASS, XHCI_PCI_PACKED_CLASS,
    XHCI_PCI_PROG_IF, XHCI_PCI_SUBCLASS, XhciEvent, cap_reg, cc, context_stride, crcr,
    dci_from_ep_addr, dev_ctx_ep_offset, dev_ctx_size, dev_ctx_slot_offset, dma_mb, dma_rmb,
    dma_wmb, doorbell_offset, ep_type, input_ctx_control_offset, input_ctx_ep_offset,
    input_ctx_size, input_ctx_slot_offset, is_xhci_pci_class, op_reg, port_speed, portsc, rt_reg,
    setup_trt, trb_type, usbcmd, usbsts,
};

#[cfg(test)]
mod tests {
    use core::mem::{align_of, size_of};
    use core::ptr;
    use std::boxed::Box;

    use cairn_input::InputEvent;
    use cairn_input::proto::{
        KEY_A, KEY_C, KEY_ENTER, KEY_LEFTCTRL, KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_RIGHTBRACE,
        KEY_RIGHTCTRL, KEY_UP, VIRTIO_INPUT_ABS_MAX,
    };

    use super::*;

    #[repr(align(64))]
    struct AlignedTrbBuf<const N: usize>([Trb; N]);

    #[test]
    fn xhci_struct_layouts_and_offsets() {
        assert_eq!(size_of::<Trb>(), 16);
        assert_eq!(align_of::<Trb>(), 16);
        assert_eq!(size_of::<ErstEntry>(), 16);
        assert_eq!(size_of::<InputControlContext>(), 32);
        assert_eq!(size_of::<SlotContext>(), 32);
        assert_eq!(size_of::<EndpointContext>(), 32);

        // 32-byte vs 64-byte context strides (HCCPARAMS1.CSZ).
        assert_eq!(context_stride(false), 32);
        assert_eq!(context_stride(true), 64);
        assert_eq!(input_ctx_slot_offset(false), 32);
        assert_eq!(input_ctx_slot_offset(true), 64);
        assert_eq!(input_ctx_ep_offset(false, 1), 64);
        assert_eq!(input_ctx_ep_offset(true, 1), 128);
        assert_eq!(input_ctx_ep_offset(false, 3), 128);
        assert_eq!(input_ctx_ep_offset(true, 3), 256);
        assert_eq!(dev_ctx_ep_offset(false, 1), 32);
        assert_eq!(dev_ctx_ep_offset(true, 1), 64);
        assert_eq!(input_ctx_size(false), 33 * 32);
        assert_eq!(input_ctx_size(true), 33 * 64);
        assert_eq!(dev_ctx_size(false), 32 * 32);
        assert_eq!(dev_ctx_size(true), 32 * 64);

        // PCI class matching & DCI / Doorbell / Port offsets.
        assert!(is_xhci_pci_class(0x0C_03_30));
        assert!(!is_xhci_pci_class(0x0C_03_20)); // EHCI
        assert_eq!(dci_from_ep_addr(0x00), 1);
        assert_eq!(dci_from_ep_addr(0x80), 1);
        assert_eq!(dci_from_ep_addr(0x01), 2);
        assert_eq!(dci_from_ep_addr(0x81), 3);
        assert_eq!(dci_from_ep_addr(0x82), 5);
        assert_eq!(doorbell_offset(0x2000, 0), 0x2000);
        assert_eq!(doorbell_offset(0x2000, 3), 0x200C);
        assert_eq!(op_reg::portsc(1), 0x400);
        assert_eq!(op_reg::portsc(4), 0x430);
        assert_eq!(rt_reg::interrupter_reg(0, rt_reg::IR_ERDP), 0x38);

        // PORTSC write_clear must never set PED (bit 1).
        let cur = portsc::CCS | portsc::PED | portsc::PP | portsc::CSC | portsc::PRC;
        let cleared = portsc::write_clear(cur, portsc::CSC | portsc::PRC);
        assert_eq!(cleared & portsc::PED, 0);
        assert_ne!(cleared & portsc::PP, 0);
        assert_ne!(cleared & portsc::CSC, 0);
        assert_ne!(cleared & portsc::PRC, 0);
    }

    #[test]
    fn xhci_trb_builders_and_event_parsing() {
        let setup = SetupPacket::get_device_descriptor(18);
        let t_setup = Trb::setup_stage(setup.to_le_u64(), setup_trt::IN_DATA);
        assert_eq!(t_setup.trb_type(), trb_type::SETUP_STAGE);
        assert_eq!(t_setup.status, 8);
        assert_eq!(t_setup.param, setup.to_le_u64());

        let t_data = Trb::data_stage(0x2603_4000, 18, true, false);
        assert_eq!(t_data.trb_type(), trb_type::DATA_STAGE);
        assert_eq!(t_data.status, 18);
        assert_ne!(t_data.control & (1 << 16), 0); // DIR = IN

        let t_status = Trb::status_stage(false, true);
        assert_eq!(t_status.trb_type(), trb_type::STATUS_STAGE);
        assert_eq!(t_status.control & (1 << 16), 0); // DIR = OUT
        assert_ne!(t_status.control & (1 << 5), 0); // IOC = 1

        let t_addr = Trb::address_device(0x2600_3000, 5, false);
        assert_eq!(t_addr.trb_type(), trb_type::ADDRESS_DEVICE);
        assert_eq!((t_addr.control >> 24) & 0xFF, 5);

        let t_noop = Trb::noop_cmd();
        assert_eq!(t_noop.trb_type(), trb_type::NOOP_CMD);

        // Transfer Event parsing.
        let ev_xfer = Trb::raw(
            0x2602_4010,
            ((cc::SHORT_PACKET as u32) << 24) | 2,
            ((trb_type::TRANSFER_EVENT as u32) << 10) | (3 << 16) | (2 << 24) | 1,
        );
        assert_eq!(
            ev_xfer.parse_event(),
            XhciEvent::TransferEvent(TransferEvent {
                trb_ptr: 0x2602_4010,
                residual_len: 2,
                completion_code: cc::SHORT_PACKET,
                event_data: false,
                ep_id: 3,
                slot_id: 2,
            })
        );

        // Command Completion Event parsing.
        let ev_cmd = Trb::raw(
            0x2600_1000,
            (cc::SUCCESS as u32) << 24,
            ((trb_type::COMMAND_COMPLETION as u32) << 10) | (4 << 24) | 1,
        );
        assert_eq!(
            ev_cmd.parse_event(),
            XhciEvent::CommandCompletion(CommandCompletion {
                trb_ptr: 0x2600_1000,
                param: 0,
                completion_code: cc::SUCCESS,
                slot_id: 4,
            })
        );

        // Port Status Change Event parsing.
        let ev_psc = Trb::raw(
            3u64 << 24,
            (cc::SUCCESS as u32) << 24,
            ((trb_type::PORT_STATUS_CHANGE as u32) << 10) | 1,
        );
        assert_eq!(
            ev_psc.parse_event(),
            XhciEvent::PortStatusChange(PortStatusChange {
                port_id: 3,
                completion_code: cc::SUCCESS,
            })
        );
    }

    #[test]
    fn trb_ring_wraparound_and_cycle_toggle() {
        let mut buf = Box::new(AlignedTrbBuf([Trb::default(); 4]));
        let base_iova = 0x2600_1000u64;
        let mut ring =
            unsafe { TrbRing::init(buf.0.as_mut_ptr(), base_iova, 4).expect("TrbRing::init") };
        assert!(ring.pcs());
        assert_eq!(ring.usable_slots(), 3);

        // Push 3 TRBs -> fills slots 0, 1, 2 with PCS=1, arms Link TRB (slot 3) with PCS=1,
        // wraps enqueue_idx to 0 and toggles PCS to false.
        assert_eq!(ring.push(Trb::noop_cmd()), base_iova);
        assert_eq!(ring.push(Trb::noop_cmd()), base_iova + 16);
        assert!(ring.pcs());
        assert_eq!(ring.push(Trb::noop_cmd()), base_iova + 32);
        assert_eq!(ring.enqueue_idx(), 0);
        assert!(!ring.pcs());
        assert!(buf.0[0].cycle());
        assert!(buf.0[1].cycle());
        assert!(buf.0[2].cycle());
        assert_eq!(buf.0[3].trb_type(), trb_type::LINK);
        assert!(buf.0[3].cycle());
        assert_eq!(buf.0[3].param, base_iova);

        // Second cycle pushes with PCS=0, then toggles PCS back to true.
        assert_eq!(ring.push(Trb::enable_slot(0)), base_iova);
        assert!(!buf.0[0].cycle());
        assert_eq!(ring.push(Trb::enable_slot(0)), base_iova + 16);
        assert_eq!(ring.push(Trb::enable_slot(0)), base_iova + 32);
        assert!(ring.pcs());
        assert!(!buf.0[3].cycle());
    }

    #[test]
    fn event_ring_wraparound_and_ccs_toggle() {
        let mut buf = Box::new(AlignedTrbBuf([Trb::default(); 16]));
        let base_iova = 0x2600_2000u64;
        let mut er =
            unsafe { EventRing::init(buf.0.as_mut_ptr(), base_iova, 16).expect("EventRing::init") };
        assert!(er.ccs());
        assert_eq!(er.pop(), None);

        // Deliver 16 events with cycle=1 -> wraps dequeue_idx to 0 and toggles CCS to false.
        for i in 0..16usize {
            let ev = Trb::raw(
                (i as u64 + 1) << 24,
                (cc::SUCCESS as u32) << 24,
                ((trb_type::PORT_STATUS_CHANGE as u32) << 10) | 1,
            );
            unsafe { ptr::write_volatile(buf.0.as_mut_ptr().add(i), ev) };
            let popped = er.pop().expect("event");
            assert_eq!(
                popped.parse_event(),
                XhciEvent::PortStatusChange(PortStatusChange {
                    port_id: (i + 1) as u8,
                    completion_code: cc::SUCCESS,
                })
            );
        }
        assert_eq!(er.dequeue_idx(), 0);
        assert!(!er.ccs());
        assert_eq!(er.erdp_iova(), base_iova);

        // Slot 0 still has old cycle=1, so pop must return None until HC writes cycle=0.
        assert_eq!(er.pop(), None);
        let ev2 = Trb::raw(
            9u64 << 24,
            (cc::SUCCESS as u32) << 24,
            (trb_type::PORT_STATUS_CHANGE as u32) << 10, // cycle = 0
        );
        unsafe { ptr::write_volatile(buf.0.as_mut_ptr(), ev2) };
        let popped = er.pop().expect("second-pass event");
        assert_eq!(
            popped.parse_event(),
            XhciEvent::PortStatusChange(PortStatusChange {
                port_id: 9,
                completion_code: cc::SUCCESS,
            })
        );
        assert_eq!(er.erdp_iova(), base_iova + 16);
    }

    #[test]
    fn usb_descriptor_parsing_composite_hid_and_malformed() {
        // Device descriptor for QEMU usb-kbd (0627:0001).
        let dev_desc: [u8; 18] = [
            18, 1, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x27, 0x06, 0x01, 0x00, 0x00, 0x00, 1, 2, 3,
            1,
        ];
        assert_eq!(DeviceDescriptor::parse_ep0_mps(&dev_desc[..8]), Some(8));
        let dd = DeviceDescriptor::parse(&dev_desc).expect("device desc");
        assert_eq!(dd.vendor_id, 0x0627);
        assert_eq!(dd.product_id, 0x0001);
        assert_eq!(dd.max_packet_size0, 8);
        assert_eq!(dd.num_configurations, 1);

        // Configuration + Interface (HID Boot Keyboard) + HID Descriptor + Interrupt IN EP.
        let cfg_blob: [u8; 34] = [
            // Config (9 bytes, total_length = 34)
            9, 2, 34, 0, 1, 1, 0, 0xA0, 50,
            // Interface 0: class 0x03 (HID), subclass 0x01 (Boot), protocol 0x01 (Keyboard)
            9, 4, 0, 0, 1, 0x03, 0x01, 0x01, 0,
            // HID Descriptor (9 bytes, report descriptor length = 63)
            9, 0x21, 0x11, 0x01, 0x00, 1, 0x22, 63, 0,
            // Endpoint 0x81 IN, Interrupt (0x03), MPS = 8, interval = 10 ms
            7, 5, 0x81, 0x03, 8, 0, 10,
        ];
        let parsed = parse_config_interfaces(&cfg_blob).expect("parse config");
        assert_eq!(parsed.config.configuration_value, 1);
        assert_eq!(parsed.interface_count, 1);
        let iface = parsed.interfaces[0].expect("iface 0");
        assert_eq!(iface.iface_num, 0);
        assert_eq!(iface.class, usb_class::HID);
        assert_eq!(iface.subclass, HID_SUBCLASS_BOOT);
        assert_eq!(iface.protocol, HID_PROTOCOL_KEYBOARD);
        assert_eq!(iface.hid_report_len, 63);
        let ep = iface.find_intr_in().expect("intr in ep");
        assert_eq!(ep.ep_addr, 0x81);
        assert_eq!(ep.ep_type, ep_xfer_type::INTERRUPT);
        assert_eq!(ep.max_packet, 8);
        assert_eq!(ep.interval, 10);

        // Malformed zero-length sub-descriptor must terminate safely without looping.
        let malformed: [u8; 13] = [9, 2, 13, 0, 1, 1, 0, 0x80, 50, 0, 4, 0, 0];
        let parsed_bad = parse_config_interfaces(&malformed).expect("graceful parse");
        assert_eq!(parsed_bad.interface_count, 0);
    }

    #[test]
    fn hid_boot_keyboard_sak_rollover_and_release_all() {
        assert_eq!(hid_usage_to_evdev(0x04), KEY_A);
        assert_eq!(hid_usage_to_evdev(0x28), KEY_ENTER);
        assert_eq!(hid_usage_to_evdev(0x30), KEY_RIGHTBRACE);
        assert_eq!(hid_usage_to_evdev(0x3A), KEY_F1);
        assert_eq!(hid_usage_to_evdev(0x45), KEY_F12);
        assert_eq!(hid_usage_to_evdev(0x52), KEY_UP);
        assert_eq!(hid_usage_to_evdev(0xE0), KEY_LEFTCTRL);
        assert_eq!(hid_usage_to_evdev(0xE3), KEY_LEFTMETA);

        let mut kbd = BootKeyboardParser::new();
        let mut events = [InputEvent::SakToggle; 16];

        // Press Shift + 'a' -> LeftShift press + 'A' press.
        let n = kbd.parse_report(&[0x02, 0, 0x04, 0, 0, 0, 0, 0], &mut events);
        assert_eq!(n, 2);
        assert_eq!(
            events[0],
            InputEvent::Key {
                code: KEY_LEFTSHIFT,
                ascii: None,
                pressed: true,
                ctrl: false,
                shift: true,
                alt: false,
            }
        );
        assert_eq!(
            events[1],
            InputEvent::Key {
                code: KEY_A,
                ascii: Some(b'A'),
                pressed: true,
                ctrl: false,
                shift: true,
                alt: false,
            }
        );

        // ErrorRollOver phantom frame is ignored without releasing Shift or 'A'.
        assert_eq!(
            kbd.parse_report(&[0x02, 0, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01], &mut events),
            0
        );
        assert!(kbd.keymap().shift());

        // Release Shift + 'a'.
        let n = kbd.parse_report(&[0, 0, 0, 0, 0, 0, 0, 0], &mut events);
        assert_eq!(n, 2);

        // Press LeftCtrl + ']' (0x30) -> LeftCtrl press + SakToggle.
        let n = kbd.parse_report(&[0x01, 0, 0x30, 0, 0, 0, 0, 0], &mut events);
        assert_eq!(n, 2);
        assert_eq!(
            events[0],
            InputEvent::Key {
                code: KEY_LEFTCTRL,
                ascii: None,
                pressed: true,
                ctrl: true,
                shift: false,
                alt: false,
            }
        );
        assert_eq!(events[1], InputEvent::SakToggle);

        // Repeat of KEY_RIGHTBRACE while Ctrl is held must not double-toggle SAK.
        assert_ne!(kbd.repeat_key(KEY_RIGHTBRACE), Some(InputEvent::SakToggle));

        // Identical steady-state report emits 0 events (no spurious re-trigger).
        assert_eq!(kbd.parse_report(&[0x01, 0, 0x30, 0, 0, 0, 0, 0], &mut events), 0);

        // Hot-plug disconnect synthesizes releases for both ']' and LeftCtrl.
        let n = kbd.release_all(&mut events);
        assert_eq!(n, 2);
        assert!(!kbd.keymap().ctrl());
        assert_eq!(kbd.repeat_candidate(), None);

        // RightCtrl + 'c' -> ASCII ETX (0x03).
        let n = kbd.parse_report(&[0x10, 0, 0x06, 0, 0, 0, 0, 0], &mut events);
        assert_eq!(n, 2);
        assert_eq!(
            events[0],
            InputEvent::Key {
                code: KEY_RIGHTCTRL,
                ascii: None,
                pressed: true,
                ctrl: true,
                shift: false,
                alt: false,
            }
        );
        assert_eq!(
            events[1],
            InputEvent::Key {
                code: KEY_C,
                ascii: Some(0x03),
                pressed: true,
                ctrl: true,
                shift: false,
                alt: false,
            }
        );
    }

    #[test]
    fn hid_boot_mouse_and_qemu_usb_tablet_report_descriptor() {
        // 4-byte Boot Mouse report (left button down, dx=-4, dy=7, wheel=+2).
        let mut mouse = BootMouseParser::new();
        let mut events = [InputEvent::SakToggle; 8];
        let n = mouse.parse_report(&[0x01, (-4i8) as u8, 7, 2], &mut events);
        assert_eq!(n, 3);
        assert_eq!(
            events[0],
            InputEvent::PointerMove {
                x: -4,
                y: 7,
                abs: false,
            }
        );
        assert_eq!(
            events[1],
            InputEvent::PointerButton {
                button: 0,
                pressed: true,
            }
        );
        assert_eq!(events[2], InputEvent::PointerScroll { dy: 2 });

        // Disconnect releases held left button.
        let n = mouse.release_all(&mut events);
        assert_eq!(n, 1);
        assert_eq!(
            events[0],
            InputEvent::PointerButton {
                button: 0,
                pressed: false,
            }
        );

        // Real QEMU `usb-tablet` HID Report Descriptor (buttons[3]+pad[5], abs X/Y 0..32767 16-bit, wheel i8).
        let qemu_tablet_desc: &[u8] = &[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x02, // Usage (Mouse)
            0xA1, 0x01, // Collection (Application)
            0x09, 0x01, //   Usage (Pointer)
            0xA1, 0x00, //   Collection (Physical)
            0x05, 0x09, //     Usage Page (Button)
            0x19, 0x01, //     Usage Minimum (1)
            0x29, 0x03, //     Usage Maximum (3)
            0x15, 0x00, //     Logical Minimum (0)
            0x25, 0x01, //     Logical Maximum (1)
            0x95, 0x03, //     Report Count (3)
            0x75, 0x01, //     Report Size (1)
            0x81, 0x02, //     Input (Data, Var, Abs)
            0x95, 0x01, //     Report Count (1)
            0x75, 0x05, //     Report Size (5)
            0x81, 0x01, //     Input (Const)
            0x05, 0x01, //     Usage Page (Generic Desktop)
            0x09, 0x30, //     Usage (X)
            0x09, 0x31, //     Usage (Y)
            0x15, 0x00, //     Logical Minimum (0)
            0x26, 0xFF, 0x7F, // Logical Maximum (32767)
            0x35, 0x00, //     Physical Minimum (0)
            0x46, 0xFF, 0x7F, // Physical Maximum (32767)
            0x75, 0x10, //     Report Size (16)
            0x95, 0x02, //     Report Count (2)
            0x81, 0x02, //     Input (Data, Var, Abs)
            0x05, 0x01, //     Usage Page (Generic Desktop)
            0x09, 0x38, //     Usage (Wheel)
            0x15, 0x81, //     Logical Minimum (-127)
            0x25, 0x7F, //     Logical Maximum (127)
            0x75, 0x08, //     Report Size (8)
            0x95, 0x01, //     Report Count (1)
            0x81, 0x06, //     Input (Data, Var, Rel)
            0xC0, //       End Collection
            0xC0, //     End Collection
        ];

        let mut tablet = HidReportParser::parse_descriptor(qemu_tablet_desc)
            .expect("parse qemu usb-tablet descriptor");
        assert!(tablet.is_absolute());
        assert_eq!(tablet.button_count, 3);
        assert_eq!(tablet.x_axis.unwrap().logical_max, 32767);
        assert_eq!(tablet.y_axis.unwrap().bit_offset, 24);
        assert_eq!(tablet.wheel_axis.unwrap().bit_offset, 40);

        // Report: Right button (bit 1), X=16384 (0x4000), Y=8192 (0x2000), Wheel=-1 (0xFF).
        let report: [u8; 6] = [0x02, 0x00, 0x40, 0x00, 0x20, 0xFF];
        let n = tablet.parse_report(&report, &mut events);
        assert_eq!(n, 3);
        assert_eq!(
            events[0],
            InputEvent::PointerButton {
                button: 1,
                pressed: true,
            }
        );
        assert_eq!(
            events[1],
            InputEvent::PointerMove {
                x: 16384,
                y: 8192,
                abs: true,
            }
        );
        assert_eq!(events[2], InputEvent::PointerScroll { dy: -1 });

        // Test non-32767 absolute range normalization (e.g. 0..=4095 touchpad -> 0..=32767).
        let axis_4k = HidAxisField {
            bit_offset: 0,
            bit_size: 16,
            logical_min: 0,
            logical_max: 4095,
            is_relative: false,
        };
        assert_eq!(axis_4k.normalize_abs(0), 0);
        assert_eq!(axis_4k.normalize_abs(4095), VIRTIO_INPUT_ABS_MAX);
        assert_eq!(axis_4k.normalize_abs(2048), 16387);
    }

    #[test]
    fn hid_descriptor_unclamped_cursor_out_of_order_bounds_and_short_buffer_no_stuck_keys() {
        // 1. Out-of-order Logical Maximum (0xFF = -1 signed) before Logical Minimum (0x81 = -127)
        //    plus a large 80-bit constant padding item (count=80 > 64, size=1) before X/Y axes.
        let desc: &[u8] = &[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x02, // Usage (Mouse)
            0xA1, 0x01, // Collection (Application)
            // 80 bits of constant padding (count=80, size=1 -> must advance cursor by 80, not 64)
            0x75, 0x01, // Report Size (1)
            0x95, 0x50, // Report Count (80)
            0x81, 0x03, // Input (Const, Var)
            // Out-of-order Logical Max (0x7F = 127) BEFORE Logical Min (0x81 = -127)
            0x09, 0x30, // Usage (X)
            0x09, 0x31, // Usage (Y)
            0x25, 0x7F, // Logical Maximum (127)
            0x15, 0x81, // Logical Minimum (-127)
            0x75, 0x08, // Report Size (8)
            0x95, 0x02, // Report Count (2)
            0x81, 0x06, // Input (Data, Var, Rel)
            0xC0, // End Collection
        ];
        let parsed = HidReportParser::parse_descriptor(desc).expect("parse descriptor");
        let x = parsed.x_axis.expect("x axis");
        let y = parsed.y_axis.expect("y axis");
        assert_eq!(x.bit_offset, 80, "must advance by full unclamped 80 bits");
        assert_eq!(y.bit_offset, 88);
        assert_eq!(x.logical_min, -127);
        assert_eq!(x.logical_max, 127);

        // 2. Small output buffer (cap=1) must not drop release transitions and leave keys stuck.
        let mut kb = BootKeyboardParser::new();
        let mut one = [InputEvent::PointerScroll { dy: 0 }; 1];
        // Press A (0x04) and C (0x06) with only 1 output slot -> only A committed first.
        let n1 = kb.parse_report(&[0, 0, 0x04, 0x06, 0, 0, 0, 0], &mut one);
        assert_eq!(n1, 1);
        // Next report still holds A and C -> C press is now delivered.
        let n2 = kb.parse_report(&[0, 0, 0x04, 0x06, 0, 0, 0, 0], &mut one);
        assert_eq!(n2, 1);
        // Release both A and C with cap=1 -> first delivers A release, second delivers C release.
        let r1 = kb.parse_report(&[0; 8], &mut one);
        assert_eq!(r1, 1);
        let r2 = kb.parse_report(&[0; 8], &mut one);
        assert_eq!(r2, 1);
        let r3 = kb.parse_report(&[0; 8], &mut one);
        assert_eq!(r3, 0);
    }
}
