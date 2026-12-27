//! Bounds-checked `#![no_std]` USB 2.0/3.0 descriptor parsers and standard setup packet builders.

use crate::xhci::port_speed;

/// USB Standard Descriptor Types (USB 2.0 Table 9-5 / HID 1.11 §7.1).
pub mod desc_type {
    pub const DEVICE: u8 = 1;
    pub const CONFIGURATION: u8 = 2;
    pub const STRING: u8 = 3;
    pub const INTERFACE: u8 = 4;
    pub const ENDPOINT: u8 = 5;
    pub const HID: u8 = 0x21;
    pub const HID_REPORT: u8 = 0x22;
}

/// USB Interface Class Codes.
pub mod usb_class {
    pub const PER_INTERFACE: u8 = 0x00;
    pub const AUDIO: u8 = 0x01;
    pub const CDC: u8 = 0x02;
    pub const HID: u8 = 0x03;
    pub const MASS_STORAGE: u8 = 0x08;
    pub const HUB: u8 = 0x09;
    pub const VENDOR: u8 = 0xFF;
}

/// USB Standard & HID Class Request Codes (`bRequest`).
pub mod usb_req {
    pub const GET_STATUS: u8 = 0x00;
    pub const CLEAR_FEATURE: u8 = 0x01;
    pub const SET_FEATURE: u8 = 0x03;
    pub const SET_ADDRESS: u8 = 0x05;
    pub const GET_DESCRIPTOR: u8 = 0x06;
    pub const SET_DESCRIPTOR: u8 = 0x07;
    pub const GET_CONFIGURATION: u8 = 0x08;
    pub const SET_CONFIGURATION: u8 = 0x09;
    pub const GET_INTERFACE: u8 = 0x0A;
    pub const SET_INTERFACE: u8 = 0x0B;

    /// HID Class `GET_REPORT` (`bmRequestType = 0xA1`).
    pub const HID_GET_REPORT: u8 = 0x01;
    /// HID Class `SET_REPORT` (`bmRequestType = 0x21`).
    pub const HID_SET_REPORT: u8 = 0x09;
    /// HID Class `SET_IDLE` (`bmRequestType = 0x21`).
    pub const HID_SET_IDLE: u8 = 0x0A;
    /// HID Class `SET_PROTOCOL` (`bmRequestType = 0x21`; `wValue = 0` Boot, `1` Report).
    pub const HID_SET_PROTOCOL: u8 = 0x0B;
}

/// Endpoint transfer types (`EndpointDescriptor::bm_attributes & 0x03`).
pub mod ep_xfer_type {
    pub const CONTROL: u8 = 0;
    pub const ISOCHRONOUS: u8 = 1;
    pub const BULK: u8 = 2;
    pub const INTERRUPT: u8 = 3;
}

/// Maximum interfaces extracted from a single Configuration descriptor.
pub const MAX_INTERFACES_PER_CONFIG: usize = 8;
/// Maximum endpoints extracted per Interface descriptor.
pub const MAX_ENDPOINTS_PER_IFACE: usize = 4;

/// 8-byte USB Control Setup Packet (USB 2.0 §9.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetupPacket {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
}

impl SetupPacket {
    /// Constructs a new [`SetupPacket`].
    #[inline]
    pub const fn new(
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        w_length: u16,
    ) -> Self {
        Self {
            bm_request_type,
            b_request,
            w_value,
            w_index,
            w_length,
        }
    }

    /// Encodes the 8-byte setup packet as a little-endian `u64` for xHCI Setup Stage TRB `param`.
    #[inline]
    pub const fn to_le_u64(&self) -> u64 {
        (self.bm_request_type as u64)
            | ((self.b_request as u64) << 8)
            | ((self.w_value as u64) << 16)
            | ((self.w_index as u64) << 32)
            | ((self.w_length as u64) << 48)
    }

    /// Decodes a little-endian `u64` setup packet back into a [`SetupPacket`].
    #[inline]
    pub const fn from_le_u64(raw: u64) -> Self {
        Self {
            bm_request_type: (raw & 0xFF) as u8,
            b_request: ((raw >> 8) & 0xFF) as u8,
            w_value: ((raw >> 16) & 0xFFFF) as u16,
            w_index: ((raw >> 32) & 0xFFFF) as u16,
            w_length: ((raw >> 48) & 0xFFFF) as u16,
        }
    }

    /// `true` if Data Stage direction is Device-to-Host (`IN`, bit 7 of `bmRequestType`).
    #[inline]
    pub const fn is_in(&self) -> bool {
        (self.bm_request_type & 0x80) != 0
    }

    /// Builds `GET_DESCRIPTOR(Device, len)`.
    #[inline]
    pub const fn get_device_descriptor(len: u16) -> Self {
        Self::new(
            0x80,
            usb_req::GET_DESCRIPTOR,
            (desc_type::DEVICE as u16) << 8,
            0,
            len,
        )
    }

    /// Builds `GET_DESCRIPTOR(Configuration, index, len)`.
    #[inline]
    pub const fn get_config_descriptor(index: u8, len: u16) -> Self {
        Self::new(
            0x80,
            usb_req::GET_DESCRIPTOR,
            ((desc_type::CONFIGURATION as u16) << 8) | (index as u16),
            0,
            len,
        )
    }

    /// Builds `SET_CONFIGURATION(config_value)`.
    #[inline]
    pub const fn set_configuration(config_value: u8) -> Self {
        Self::new(0x00, usb_req::SET_CONFIGURATION, config_value as u16, 0, 0)
    }

    /// Builds `GET_DESCRIPTOR(HID Report, iface_num, len)`.
    #[inline]
    pub const fn get_hid_report_descriptor(iface_num: u8, len: u16) -> Self {
        Self::new(
            0x81,
            usb_req::GET_DESCRIPTOR,
            (desc_type::HID_REPORT as u16) << 8,
            iface_num as u16,
            len,
        )
    }

    /// Builds HID `SET_PROTOCOL` (`protocol = 0` Boot, `1` Report).
    #[inline]
    pub const fn hid_set_protocol(iface_num: u8, protocol: u8) -> Self {
        Self::new(
            0x21,
            usb_req::HID_SET_PROTOCOL,
            protocol as u16,
            iface_num as u16,
            0,
        )
    }

    /// Builds HID `SET_IDLE(duration, report_id)`.
    #[inline]
    pub const fn hid_set_idle(iface_num: u8, duration: u8, report_id: u8) -> Self {
        Self::new(
            0x21,
            usb_req::HID_SET_IDLE,
            ((duration as u16) << 8) | (report_id as u16),
            iface_num as u16,
            0,
        )
    }
}

/// Decoded USB Device Descriptor (18 bytes, USB 2.0 Table 9-8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceDescriptor {
    pub bcd_usb: u16,
    pub device_class: u8,
    pub device_subclass: u8,
    pub device_protocol: u8,
    pub max_packet_size0: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub manufacturer_idx: u8,
    pub product_idx: u8,
    pub serial_idx: u8,
    pub num_configurations: u8,
}

impl DeviceDescriptor {
    /// Minimum wire size of a complete Device Descriptor.
    pub const LEN: usize = 18;

    /// Parses the initial 8-byte Device Descriptor prefix to extract `bMaxPacketSize0`.
    pub fn parse_ep0_mps(buf: &[u8]) -> Option<u16> {
        if buf.len() < 8 || buf[0] < 8 || buf[1] != desc_type::DEVICE {
            return None;
        }
        let bcd_usb = u16::from_le_bytes([buf[2], buf[3]]);
        let raw = buf[7];
        if bcd_usb >= 0x0300 {
            // USB 3.x encodes bMaxPacketSize0 as a power of 2 (e.g., 9 -> 512).
            if raw <= 10 {
                Some(1u16 << raw)
            } else {
                None
            }
        } else if raw == 0 {
            None
        } else {
            Some(raw as u16)
        }
    }

    /// Parses a complete 18-byte USB Device Descriptor.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::LEN || (buf[0] as usize) < Self::LEN || buf[1] != desc_type::DEVICE {
            return None;
        }
        Some(Self {
            bcd_usb: u16::from_le_bytes([buf[2], buf[3]]),
            device_class: buf[4],
            device_subclass: buf[5],
            device_protocol: buf[6],
            max_packet_size0: buf[7],
            vendor_id: u16::from_le_bytes([buf[8], buf[9]]),
            product_id: u16::from_le_bytes([buf[10], buf[11]]),
            bcd_device: u16::from_le_bytes([buf[12], buf[13]]),
            manufacturer_idx: buf[14],
            product_idx: buf[15],
            serial_idx: buf[16],
            num_configurations: buf[17],
        })
    }
}

/// Decoded USB Configuration Descriptor (9 bytes, USB 2.0 Table 9-10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigDescriptor {
    pub total_length: u16,
    pub num_interfaces: u8,
    pub configuration_value: u8,
    pub configuration_idx: u8,
    pub attributes: u8,
    pub max_power: u8,
}

impl ConfigDescriptor {
    /// Wire size of a Configuration Descriptor header.
    pub const LEN: usize = 9;

    /// Parses a 9-byte USB Configuration Descriptor header.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::LEN
            || (buf[0] as usize) < Self::LEN
            || buf[1] != desc_type::CONFIGURATION
        {
            return None;
        }
        let total_length = u16::from_le_bytes([buf[2], buf[3]]);
        if (total_length as usize) < Self::LEN {
            return None;
        }
        Some(Self {
            total_length,
            num_interfaces: buf[4],
            configuration_value: buf[5],
            configuration_idx: buf[6],
            attributes: buf[7],
            max_power: buf[8],
        })
    }
}

/// Decoded USB Interface Descriptor (9 bytes, USB 2.0 Table 9-12).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterfaceDescriptor {
    pub interface_number: u8,
    pub alternate_setting: u8,
    pub num_endpoints: u8,
    pub interface_class: u8,
    pub interface_subclass: u8,
    pub interface_protocol: u8,
    pub interface_idx: u8,
}

impl InterfaceDescriptor {
    /// Wire size of an Interface Descriptor.
    pub const LEN: usize = 9;

    /// Parses a 9-byte USB Interface Descriptor.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::LEN
            || (buf[0] as usize) < Self::LEN
            || buf[1] != desc_type::INTERFACE
        {
            return None;
        }
        Some(Self {
            interface_number: buf[2],
            alternate_setting: buf[3],
            num_endpoints: buf[4],
            interface_class: buf[5],
            interface_subclass: buf[6],
            interface_protocol: buf[7],
            interface_idx: buf[8],
        })
    }
}

/// Decoded USB Endpoint Descriptor (7 bytes, USB 2.0 Table 9-13).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EndpointDescriptor {
    pub ep_addr: u8,
    pub attributes: u8,
    pub max_packet: u16,
    pub interval: u8,
}

impl EndpointDescriptor {
    /// Wire size of an Endpoint Descriptor.
    pub const LEN: usize = 7;

    /// Parses a 7-byte USB Endpoint Descriptor.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::LEN
            || (buf[0] as usize) < Self::LEN
            || buf[1] != desc_type::ENDPOINT
        {
            return None;
        }
        Some(Self {
            ep_addr: buf[2],
            attributes: buf[3],
            max_packet: u16::from_le_bytes([buf[4], buf[5]]) & 0x07FF,
            interval: buf[6],
        })
    }

    /// Returns the 2-bit transfer type (`ep_xfer_type::*`).
    #[inline]
    pub const fn ep_type(&self) -> u8 {
        self.attributes & 0x03
    }

    /// `true` for IN (Device-to-Host) endpoints (`ep_addr & 0x80 != 0`).
    #[inline]
    pub const fn is_in(&self) -> bool {
        (self.ep_addr & 0x80) != 0
    }

    /// 4-bit endpoint number (`0..=15`).
    #[inline]
    pub const fn ep_num(&self) -> u8 {
        self.ep_addr & 0x0F
    }

    /// Converts USB `bInterval` into an xHCI Endpoint Context `Interval` value (125 us exponent,
    /// xHCI 1.2 §6.2.3.6).
    pub const fn xhci_interval(&self, speed: u8) -> u8 {
        if self.ep_type() != ep_xfer_type::INTERRUPT && self.ep_type() != ep_xfer_type::ISOCHRONOUS {
            return 0;
        }
        match speed {
            port_speed::HIGH | port_speed::SUPER | port_speed::SUPER_PLUS => {
                // High/SuperSpeed bInterval is 1..=16 representing 2^(bInterval - 1) microframes.
                if self.interval == 0 {
                    0
                } else if self.interval > 16 {
                    15
                } else {
                    self.interval - 1
                }
            }
            _ => {
                // Low/FullSpeed bInterval is 1..=255 ms -> convert to 2^exp * 125 us (1 ms = 8 * 125 us -> exp 3).
                let ms = if self.interval == 0 { 1 } else { self.interval };
                let uframes = (ms as u32) * 8;
                let mut exp = 3u8;
                while exp < 10 && (1u32 << (exp + 1)) <= uframes {
                    exp += 1;
                }
                exp
            }
        }
    }
}

/// Decoded USB HID Class Descriptor (`bDescriptorType == 0x21`, HID 1.11 §6.2.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidDescriptor {
    pub bcd_hid: u16,
    pub country_code: u8,
    pub num_descriptors: u8,
    pub report_desc_type: u8,
    pub report_desc_len: u16,
}

impl HidDescriptor {
    /// Minimum wire size of a HID Descriptor (1 subordinate descriptor entry).
    pub const MIN_LEN: usize = 9;

    /// Parses a USB HID Class Descriptor and locates its Report Descriptor (`0x22`) length.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::MIN_LEN
            || (buf[0] as usize) < Self::MIN_LEN
            || (buf[0] as usize) > buf.len()
            || buf[1] != desc_type::HID
        {
            return None;
        }
        let desc_len = buf[0] as usize;
        let bcd_hid = u16::from_le_bytes([buf[2], buf[3]]);
        let country_code = buf[4];
        let num_descriptors = buf[5];

        let mut report_desc_type = buf[6];
        let mut report_desc_len = u16::from_le_bytes([buf[7], buf[8]]);

        // Walk subordinate descriptor entries (3 bytes each starting at offset 6) for 0x22.
        let mut off = 6usize;
        let mut idx = 0u8;
        while idx < num_descriptors && off + 3 <= desc_len {
            let sub_type = buf[off];
            let sub_len = u16::from_le_bytes([buf[off + 1], buf[off + 2]]);
            if sub_type == desc_type::HID_REPORT {
                report_desc_type = sub_type;
                report_desc_len = sub_len;
                break;
            }
            off += 3;
            idx += 1;
        }

        Some(Self {
            bcd_hid,
            country_code,
            num_descriptors,
            report_desc_type,
            report_desc_len,
        })
    }
}

/// Summarized endpoint extracted by [`parse_config_interfaces`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub ep_addr: u8,
    pub ep_type: u8,
    pub max_packet: u16,
    pub interval: u8,
}

impl ParsedEndpoint {
    /// `true` if this endpoint is IN (Device-to-Host).
    #[inline]
    pub const fn is_in(&self) -> bool {
        (self.ep_addr & 0x80) != 0
    }

    /// 4-bit endpoint number (`0..=15`).
    #[inline]
    pub const fn ep_num(&self) -> u8 {
        self.ep_addr & 0x0F
    }
}

/// Summarized interface and its discovered endpoints returned by [`parse_config_interfaces`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParsedInterface {
    pub iface_num: u8,
    pub alt_setting: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub hid_report_len: u16,
    pub endpoints: [Option<ParsedEndpoint>; MAX_ENDPOINTS_PER_IFACE],
    pub endpoint_count: usize,
}

impl ParsedInterface {
    /// Returns the first Interrupt IN endpoint on this interface, if any.
    pub fn find_intr_in(&self) -> Option<ParsedEndpoint> {
        self.endpoints[..self.endpoint_count]
            .iter()
            .flatten()
            .copied()
            .find(|ep| ep.ep_type == ep_xfer_type::INTERRUPT && ep.is_in())
    }

    /// Returns the first Interrupt OUT endpoint on this interface, if any.
    pub fn find_intr_out(&self) -> Option<ParsedEndpoint> {
        self.endpoints[..self.endpoint_count]
            .iter()
            .flatten()
            .copied()
            .find(|ep| ep.ep_type == ep_xfer_type::INTERRUPT && !ep.is_in())
    }

    /// Returns the first Bulk IN endpoint on this interface, if any.
    pub fn find_bulk_in(&self) -> Option<ParsedEndpoint> {
        self.endpoints[..self.endpoint_count]
            .iter()
            .flatten()
            .copied()
            .find(|ep| ep.ep_type == ep_xfer_type::BULK && ep.is_in())
    }

    /// Returns the first Bulk OUT endpoint on this interface, if any.
    pub fn find_bulk_out(&self) -> Option<ParsedEndpoint> {
        self.endpoints[..self.endpoint_count]
            .iter()
            .flatten()
            .copied()
            .find(|ep| ep.ep_type == ep_xfer_type::BULK && !ep.is_in())
    }
}

/// Result of [`parse_config_interfaces`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedConfig {
    pub config: ConfigDescriptor,
    pub interfaces: [Option<ParsedInterface>; MAX_INTERFACES_PER_CONFIG],
    pub interface_count: usize,
}

impl ParsedConfig {
    /// Iterates over all discovered interfaces.
    pub fn iter(&self) -> impl Iterator<Item = &ParsedInterface> {
        self.interfaces[..self.interface_count]
            .iter()
            .filter_map(Option::as_ref)
    }
}

/// Parses a complete USB Configuration descriptor blob into its header and discovered
/// alternate-0 interfaces, HID class descriptors, and endpoints.
///
/// Strictly bounds-checked against malformed or zero-length sub-descriptors.
pub fn parse_config_interfaces(buf: &[u8]) -> Option<ParsedConfig> {
    let config = ConfigDescriptor::parse(buf)?;
    let limit = (config.total_length as usize).min(buf.len());
    let mut offset = buf[0] as usize;
    if offset < ConfigDescriptor::LEN || offset > limit {
        return None;
    }

    let mut interfaces: [Option<ParsedInterface>; MAX_INTERFACES_PER_CONFIG] = [None; MAX_INTERFACES_PER_CONFIG];
    let mut interface_count = 0usize;
    let mut current_iface_idx: Option<usize> = None;

    while offset + 2 <= limit {
        let len = buf[offset] as usize;
        let ty = buf[offset + 1];
        if len < 2 || offset + len > limit {
            break;
        }
        let sub = &buf[offset..offset + len];

        match ty {
            desc_type::INTERFACE => {
                if let Some(id) = InterfaceDescriptor::parse(sub) {
                    if id.alternate_setting == 0 && interface_count < MAX_INTERFACES_PER_CONFIG {
                        let idx = interface_count;
                        interfaces[idx] = Some(ParsedInterface {
                            iface_num: id.interface_number,
                            alt_setting: id.alternate_setting,
                            class: id.interface_class,
                            subclass: id.interface_subclass,
                            protocol: id.interface_protocol,
                            hid_report_len: 0,
                            endpoints: [None; MAX_ENDPOINTS_PER_IFACE],
                            endpoint_count: 0,
                        });
                        interface_count += 1;
                        current_iface_idx = Some(idx);
                    } else {
                        // Skip non-zero alternate settings so their endpoints don't pollute alt 0.
                        current_iface_idx = None;
                    }
                }
            }
            desc_type::HID => {
                if let (Some(idx), Some(hid)) = (current_iface_idx, HidDescriptor::parse(sub)) {
                    if let Some(iface) = interfaces[idx].as_mut() {
                        if hid.report_desc_type == desc_type::HID_REPORT {
                            iface.hid_report_len = hid.report_desc_len;
                        }
                    }
                }
            }
            desc_type::ENDPOINT => {
                if let (Some(idx), Some(ep)) = (current_iface_idx, EndpointDescriptor::parse(sub)) {
                    if let Some(iface) = interfaces[idx].as_mut() {
                        if iface.endpoint_count < MAX_ENDPOINTS_PER_IFACE {
                            let ep_idx = iface.endpoint_count;
                            iface.endpoints[ep_idx] = Some(ParsedEndpoint {
                                ep_addr: ep.ep_addr,
                                ep_type: ep.ep_type(),
                                max_packet: ep.max_packet,
                                interval: ep.interval,
                            });
                            iface.endpoint_count += 1;
                        }
                    }
                }
            }
            _ => {}
        }

        offset += len;
    }

    Some(ParsedConfig {
        config,
        interfaces,
        interface_count,
    })
}
