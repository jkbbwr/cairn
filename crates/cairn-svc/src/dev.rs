//! Dynamic Device Hotplug, Driver Rule Matching & Power/Thermal Topology Service
//! protocol (`dev-svc`, protocol `cairn.dev.v1`), pure `#![no_std]` [`DevEngine`],
//! PCI/USB addressing helpers, and [`DevServiceClient`].
//!
//! Coordinates live hardware topology across PCIe, USB, VirtIO, and Platform buses:
//! - Maintains authoritative [`DeviceRecord`] entries (`dev_id`, bus, vendor/device IDs,
//!   class code, BDF/USB address, lifecycle state, bound driver & domain ID, attach timestamp).
//! - Matches newly discovered devices against prioritized [`DriverRule`] entries supporting
//!   `0xFFFF` wildcards and arbitrary `(class_mask, class_match)` bitmasks.
//! - Prevents double-binding of any device to multiple driver domains (`ERR_BUSY`) and
//!   emits monotonic [`HotplugEvent`] sequences (`Attached`, `Detached`, `DriverBound`,
//!   `DriverFaulted`, `ThermalWarn`, `PowerStateChanged`) so supervisors can spawn drivers
//!   and revoke capabilities on detach.
//! - Tracks system AC/battery/thermal/power state and automatically emits
//!   [`HotplugEventKind::ThermalWarn`] whenever temperature exceeds `85°C` (`85_000 m°C`).

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, errno, opcode};
use cairn_rt::{InflightSlotSet, SlabView, UserBootstrap};

use crate::rpc::{DEFAULT_DESCRIBE_MAX_LEN, RpcClient, RpcServer, ServerAction, SysRingOps};
use crate::wire::{TextWriter, WireReader, WireWriter};

/// Wire protocol identifier advertised by `dev-svc` in `broker-svc` and `SVC_OP_DESCRIBE`.
pub const DEV_SVC_PROTOCOL: &str = "cairn.dev.v1";

/// Completion marker emitted via `OP_NOP` by `dev-svc` upon clean shutdown.
pub const DEV_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0026;

/// Default shared `BufferSlab` slot used for outbound client RPC requests.
pub const DEV_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot used for inbound server RPC responses.
pub const DEV_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values on the client `SystemRing`.
const SYS_DOORBELL_UD_TAG: u64 = 0xDE70_0000_0000_0000;

/// Wildcard vendor/device ID matcher in [`DriverRule`].
pub const DEV_WILDCARD_ID: u16 = 0xFFFF;

/// Thermal warning threshold in milli-Celsius (`85°C` = `85_000 m°C`).
/// Temperatures strictly greater than this emit [`HotplugEventKind::ThermalWarn`].
pub const DEV_THERMAL_WARN_MILLI_C: i32 = 85_000;

/// Battery percentage sentinel indicating no battery present / unknown (e.g. desktop / VM).
pub const DEV_BATTERY_UNKNOWN: u8 = 0xFF;

/// Maximum tracked devices in [`DevEngine`].
pub const DEV_MAX_DEVICES: usize = 256;

/// Maximum driver matching rules in [`DevEngine`].
pub const DEV_MAX_RULES: usize = 128;

/// Maximum retained hotplug events in [`DevEngine`]'s monotonic ring log.
pub const DEV_MAX_EVENT_LOG: usize = 256;

/// Wire byte size of [`PowerState`] (`bool(1) + u8(1) + i32(4) + u8(1) = 7`).
pub const DEV_POWER_STATE_WIRE_SIZE: usize = 7;

/// Packs a PCIe `(bus, dev, func)` triple into a compact 32-bit BDF address.
#[inline]
pub const fn pack_pci_bdf(bus: u8, dev: u8, func: u8) -> u32 {
    ((bus as u32) << 8) | (((dev as u32) & 0x1F) << 3) | ((func as u32) & 0x07)
}

/// Unpacks a compact PCIe BDF address into `(bus, dev, func)`.
#[inline]
pub const fn unpack_pci_bdf(bdf: u32) -> (u8, u8, u8) {
    (
        ((bdf >> 8) & 0xFF) as u8,
        ((bdf >> 3) & 0x1F) as u8,
        (bdf & 0x07) as u8,
    )
}

/// Packs a USB `(port, slot)` pair into a 32-bit device address (`(port << 8) | slot`).
#[inline]
pub const fn pack_usb_addr(port: u8, slot: u8) -> u32 {
    ((port as u32) << 8) | (slot as u32)
}

/// Unpacks a USB device address into `(port, slot)`.
#[inline]
pub const fn unpack_usb_addr(addr: u32) -> (u8, u8) {
    (((addr >> 8) & 0xFF) as u8, (addr & 0xFF) as u8)
}

/// Builds a Ring-0 `OP_PCI_ENUM_INFO` SQE for PCIe device enumeration in `dev-svc`.
#[inline]
pub const fn sqe_pci_enum_info(dev_idx: u32, query: u64, sub_idx: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_PCI_ENUM_INFO,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [dev_idx as u64, query, sub_idx, 0],
    }
}

/// Wire opcodes for Cairn's Dynamic Device Hotplug & Power Topology Service (`cairn.dev.v1`).
pub mod dev_op {
    /// System/Bus-driver gated: register a PCI/USB/Platform/VirtIO device, run driver
    /// matching, and emit [`HotplugEventKind::Attached`](super::HotplugEventKind::Attached).
    /// - Request (`slot 0`): `[bus: u8][vendor_id: u16][device_id: u16][class_code: u32][address: u32]`.
    /// - Response (`slot 1`): `[dev_id: u32][has_match: bool]([driver_elf: str16][quota_bytes: u64])?`.
    pub const REGISTER_DEVICE: u16 = 1;

    /// System/Bus-driver gated: mark `args[0] = dev_id` as `Detached`, clear any bound
    /// driver, and emit [`HotplugEventKind::Detached`](super::HotplugEventKind::Detached)
    /// so supervisors and drivers revoke hardware capabilities.
    /// - Request: no slab payload, `args[0] = dev_id`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const DETACH_DEVICE: u16 = 2;

    /// System/Bus-driver gated: bind a driver domain to `dev_id` (rejects double-bind
    /// with `ERR_BUSY` and detached devices with `ERR_REVOKED`).
    /// - Request (`slot 0`): `[dev_id: u32][domain_id: u32][driver_name: str16]`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const BIND_DRIVER: u16 = 3;

    /// System/Bus-driver gated: unbind the active driver from `args[0] = dev_id`.
    /// `args[1] != 0` marks the device `Faulted` and emits `HotplugEventKind::DriverFaulted`.
    /// - Request: no slab payload, `args[0] = dev_id`, `args[1] = faulted_flag`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const UNBIND_DRIVER: u16 = 4;

    /// Admin/System gated: register a [`DriverRule`](super::DriverRule).
    /// - Request (`slot 0`): `[match_bus: u8][vendor_id: u16][device_id: u16][class_mask: u32][class_match: u32][quota_bytes: u64][driver_elf: str16]`.
    /// - Response: `Cqe::simple(ud, total_rules as i64, 0)`.
    pub const ADD_DRIVER_RULE: u16 = 5;

    /// Match an existing device (`args[0] = dev_id`) against registered driver rules.
    /// - Request (`slot 1`): `args[0] = dev_id`, `len = max_resp_bytes`.
    /// - Response (`slot 1`): `[has_match: bool]([driver_elf: str16][quota_bytes: u64])?`.
    pub const MATCH_DEVICE: u16 = 6;

    /// List tracked devices, optionally filtered by `args[0] = bus` (`0` = all buses).
    /// - Request (`slot 1`): `args[0] = bus_filter`, `len = max_resp_bytes`.
    /// - Response (`slot 1`): `[count: u16]([DeviceRecord]...)*`.
    pub const LIST_DEVICES: u16 = 7;

    /// Poll monotonic hotplug / power / thermal events strictly newer than `args[0] = since_seq`.
    /// - Request (`slot 1`): `args[0] = since_seq`, `len = max_resp_bytes`.
    /// - Response (`slot 1`): `[count: u16]([HotplugEvent]...)*`.
    pub const POLL_EVENTS: u16 = 8;

    /// Query current system [`PowerState`](super::PowerState).
    /// - Request (`slot 1`): `len = max_resp_bytes`.
    /// - Response (`slot 1`): 7-byte encoded [`PowerState`](super::PowerState).
    pub const GET_POWER_STATE: u16 = 9;

    /// Admin/System gated: update system AC/battery/thermal/power state.
    /// Emits `PowerStateChanged` on state transition and `ThermalWarn` if `thermal_milli_c > 85_000`.
    /// - Request (`slot 0`): 7-byte encoded [`PowerState`](super::PowerState).
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const UPDATE_POWER_STATE: u16 = 10;

    /// Admin/System gated: cleanly shut down `dev-svc`.
    /// - Request: no slab payload.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const SHUTDOWN: u16 = 11;

    /// Universal service self-description (`0xFFFF`).
    pub const DESCRIBE: u16 = crate::SVC_OP_DESCRIBE;
}

/// Hardware bus type hosting a device.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceBus {
    Pci = 1,
    Usb = 2,
    Platform = 3,
    Virtio = 4,
}

impl DeviceBus {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Pci),
            2 => Some(Self::Usb),
            3 => Some(Self::Platform),
            4 => Some(Self::Virtio),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pci => "pci",
            Self::Usb => "usb",
            Self::Platform => "platform",
            Self::Virtio => "virtio",
        }
    }
}

/// Lifecycle state of a tracked hardware device.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceState {
    Discovered = 1,
    DriverBound = 2,
    Detached = 3,
    Faulted = 4,
}

impl DeviceState {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Discovered),
            2 => Some(Self::DriverBound),
            3 => Some(Self::Detached),
            4 => Some(Self::Faulted),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discovered => "discovered",
            Self::DriverBound => "driver-bound",
            Self::Detached => "detached",
            Self::Faulted => "faulted",
        }
    }
}

/// Tracked hardware device record in [`DevEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    pub dev_id: u32,
    pub bus: DeviceBus,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u32,
    /// Bus-specific address: packed BDF for PCI, `(port << 8) | slot` for USB.
    pub address: u32,
    pub state: DeviceState,
    pub bound_driver: String,
    pub bound_domain_id: u32,
    pub attached_mono_ns: u64,
}

impl DeviceRecord {
    pub fn write_wire(&self, w: &mut WireWriter<'_>) -> bool {
        let mark = w.checkpoint();
        if !w.write_u32(self.dev_id)
            || !w.write_u8(self.bus as u8)
            || !w.write_u16(self.vendor_id)
            || !w.write_u16(self.device_id)
            || !w.write_u32(self.class_code)
            || !w.write_u32(self.address)
            || !w.write_u8(self.state as u8)
            || !w.write_str16(&self.bound_driver)
            || !w.write_u32(self.bound_domain_id)
            || !w.write_u64(self.attached_mono_ns)
        {
            w.rewind(mark);
            return false;
        }
        true
    }

    pub fn read_wire(r: &mut WireReader<'_>) -> Option<Self> {
        Some(Self {
            dev_id: r.read_u32()?,
            bus: DeviceBus::from_u8(r.read_u8()?)?,
            vendor_id: r.read_u16()?,
            device_id: r.read_u16()?,
            class_code: r.read_u32()?,
            address: r.read_u32()?,
            state: DeviceState::from_u8(r.read_u8()?)?,
            bound_driver: r.read_str16()?.to_string(),
            bound_domain_id: r.read_u32()?,
            attached_mono_ns: r.read_u64()?,
        })
    }
}

/// Declarative driver matching rule with wildcard IDs (`0xFFFF`) and class bitmasks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverRule {
    pub match_bus: DeviceBus,
    /// PCI/USB vendor ID (`0xFFFF` = wildcard).
    pub vendor_id: u16,
    /// PCI/USB device/product ID (`0xFFFF` = wildcard).
    pub device_id: u16,
    /// Bitmask applied to `DeviceRecord::class_code` prior to comparing against `class_match`.
    pub class_mask: u32,
    /// Expected masked class code value (`(dev.class_code & class_mask) == (class_match & class_mask)`).
    pub class_match: u32,
    /// Driver ELF binary name to launch (e.g. `"net-svc.elf"`, `"usb-svc.elf"`).
    pub driver_elf: String,
    /// Memory quota in bytes granted to the spawned isolated driver domain.
    pub quota_bytes: u64,
}

impl DriverRule {
    /// Returns `true` if this rule matches `dev`.
    #[inline]
    pub fn matches(&self, dev: &DeviceRecord) -> bool {
        if self.match_bus != dev.bus {
            return false;
        }
        if self.vendor_id != DEV_WILDCARD_ID && self.vendor_id != dev.vendor_id {
            return false;
        }
        if self.device_id != DEV_WILDCARD_ID && self.device_id != dev.device_id {
            return false;
        }
        (dev.class_code & self.class_mask) == (self.class_match & self.class_mask)
    }

    /// Specificity rank so exact `(vendor, device)` rules beat broad class/wildcard rules.
    #[inline]
    fn specificity(&self) -> u32 {
        let mut score = 0u32;
        if self.vendor_id != DEV_WILDCARD_ID {
            score += 100;
        }
        if self.device_id != DEV_WILDCARD_ID {
            score += 100;
        }
        score += self.class_mask.count_ones();
        score
    }
}

/// Suggested driver ELF + domain quota returned by rule matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverMatch {
    pub driver_elf: String,
    pub quota_bytes: u64,
}

impl DriverMatch {
    fn write_opt_wire(opt: Option<&Self>, w: &mut WireWriter<'_>) -> bool {
        let mark = w.checkpoint();
        match opt {
            None => w.write_bool(false),
            Some(m) => {
                if !w.write_bool(true)
                    || !w.write_str16(&m.driver_elf)
                    || !w.write_u64(m.quota_bytes)
                {
                    w.rewind(mark);
                    return false;
                }
                true
            }
        }
    }

    fn read_opt_wire(r: &mut WireReader<'_>) -> Option<Option<Self>> {
        if !r.read_bool()? {
            return Some(None);
        }
        let driver_elf = r.read_str16()?.to_string();
        let quota_bytes = r.read_u64()?;
        Some(Some(Self {
            driver_elf,
            quota_bytes,
        }))
    }
}

/// Kind of hotplug, driver lifecycle, thermal, or power event.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotplugEventKind {
    Attached = 1,
    Detached = 2,
    DriverBound = 3,
    DriverFaulted = 4,
    ThermalWarn = 5,
    PowerStateChanged = 6,
}

impl HotplugEventKind {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Attached),
            2 => Some(Self::Detached),
            3 => Some(Self::DriverBound),
            4 => Some(Self::DriverFaulted),
            5 => Some(Self::ThermalWarn),
            6 => Some(Self::PowerStateChanged),
            _ => None,
        }
    }
}

/// Monotonically sequenced event record consumed by supervisors via [`dev_op::POLL_EVENTS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotplugEvent {
    pub seq: u64,
    pub kind: HotplugEventKind,
    pub dev_id: u32,
    pub mono_ns: u64,
    pub detail: String,
}

impl HotplugEvent {
    pub fn write_wire(&self, w: &mut WireWriter<'_>) -> bool {
        let mark = w.checkpoint();
        if !w.write_u64(self.seq)
            || !w.write_u8(self.kind as u8)
            || !w.write_u32(self.dev_id)
            || !w.write_u64(self.mono_ns)
            || !w.write_str16(&self.detail)
        {
            w.rewind(mark);
            return false;
        }
        true
    }

    pub fn read_wire(r: &mut WireReader<'_>) -> Option<Self> {
        Some(Self {
            seq: r.read_u64()?,
            kind: HotplugEventKind::from_u8(r.read_u8()?)?,
            dev_id: r.read_u32()?,
            mono_ns: r.read_u64()?,
            detail: r.read_str16()?.to_string(),
        })
    }
}

/// Coarse system-wide power management state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemPowerState {
    Active = 1,
    Idle = 2,
    SuspendPending = 3,
    ShutdownPending = 4,
}

impl SystemPowerState {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Active),
            2 => Some(Self::Idle),
            3 => Some(Self::SuspendPending),
            4 => Some(Self::ShutdownPending),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Idle => "idle",
            Self::SuspendPending => "suspend-pending",
            Self::ShutdownPending => "shutdown-pending",
        }
    }
}

/// System AC power, battery, thermal sensor, and power-lifecycle snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerState {
    pub ac_online: bool,
    /// Battery charge percentage `0..=100`, or [`DEV_BATTERY_UNKNOWN`] (`255`) when absent.
    pub battery_percent: u8,
    /// Primary thermal zone reading in milli-Celsius (e.g. `45_000` = `45.0°C`).
    pub thermal_milli_c: i32,
    pub system_state: SystemPowerState,
}

impl Default for PowerState {
    fn default() -> Self {
        Self {
            ac_online: true,
            battery_percent: DEV_BATTERY_UNKNOWN,
            thermal_milli_c: 40_000,
            system_state: SystemPowerState::Active,
        }
    }
}

impl PowerState {
    pub fn write_wire(&self, w: &mut WireWriter<'_>) -> bool {
        let mark = w.checkpoint();
        if !w.write_bool(self.ac_online)
            || !w.write_u8(self.battery_percent)
            || !w.write_u32(self.thermal_milli_c as u32)
            || !w.write_u8(self.system_state as u8)
        {
            w.rewind(mark);
            return false;
        }
        true
    }

    pub fn read_wire(r: &mut WireReader<'_>) -> Option<Self> {
        let ac_online = r.read_bool()?;
        let battery_percent = r.read_u8()?;
        let thermal_milli_c = r.read_u32()? as i32;
        let system_state = SystemPowerState::from_u8(r.read_u8()?)?;
        Some(Self {
            ac_online,
            battery_percent,
            thermal_milli_c,
            system_state,
        })
    }
}

/// Response returned by [`DevEngine::register_device`] and [`DevServiceClient::register_device`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterDeviceOutcome {
    pub dev_id: u32,
    pub matched_driver: Option<DriverMatch>,
}

// ============================================================================
// Pure `#![no_std]` Device Hotplug & Power Topology Engine
// ============================================================================

/// Pure `#![no_std]` dynamic device topology, hotplug matching, and power/thermal engine.
pub struct DevEngine {
    devices: Vec<DeviceRecord>,
    rules: Vec<DriverRule>,
    events: VecDeque<HotplugEvent>,
    power: PowerState,
    next_dev_id: u32,
    next_event_seq: u64,
}

impl Default for DevEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl DevEngine {
    /// Creates an empty [`DevEngine`] with default AC/Active power state.
    pub fn new() -> Self {
        Self {
            devices: Vec::new(),
            rules: Vec::new(),
            events: VecDeque::new(),
            power: PowerState::default(),
            next_dev_id: 1,
            next_event_seq: 1,
        }
    }

    /// Creates a [`DevEngine`] pre-populated with Cairn's standard PCIe/VirtIO driver rules.
    pub fn with_default_rules() -> Self {
        let mut engine = Self::new();
        let defaults = [
            // VirtIO-Net (transitional & modern)
            DriverRule {
                match_bus: DeviceBus::Pci,
                vendor_id: 0x1AF4,
                device_id: 0x1000,
                class_mask: 0,
                class_match: 0,
                driver_elf: String::from("net-svc.elf"),
                quota_bytes: 16 * 1024 * 1024,
            },
            DriverRule {
                match_bus: DeviceBus::Pci,
                vendor_id: 0x1AF4,
                device_id: 0x1041,
                class_mask: 0,
                class_match: 0,
                driver_elf: String::from("net-svc.elf"),
                quota_bytes: 16 * 1024 * 1024,
            },
            // VirtIO-Blk (transitional & modern)
            DriverRule {
                match_bus: DeviceBus::Pci,
                vendor_id: 0x1AF4,
                device_id: 0x1001,
                class_mask: 0,
                class_match: 0,
                driver_elf: String::from("blk-svc.elf"),
                quota_bytes: 8 * 1024 * 1024,
            },
            DriverRule {
                match_bus: DeviceBus::Pci,
                vendor_id: 0x1AF4,
                device_id: 0x1042,
                class_mask: 0,
                class_match: 0,
                driver_elf: String::from("blk-svc.elf"),
                quota_bytes: 8 * 1024 * 1024,
            },
            // VirtIO-GPU
            DriverRule {
                match_bus: DeviceBus::Pci,
                vendor_id: 0x1AF4,
                device_id: 0x1050,
                class_mask: 0,
                class_match: 0,
                driver_elf: String::from("fb-svc.elf"),
                quota_bytes: 32 * 1024 * 1024,
            },
            // PCIe xHCI USB Host Controller (class 0x0C, subclass 0x03, prog_if 0x30)
            DriverRule {
                match_bus: DeviceBus::Pci,
                vendor_id: DEV_WILDCARD_ID,
                device_id: DEV_WILDCARD_ID,
                class_mask: 0x00FF_FFFF,
                class_match: 0x000C_0330,
                driver_elf: String::from("usb-svc.elf"),
                quota_bytes: 8 * 1024 * 1024,
            },
            // NVMe Storage Controller (class 0x01, subclass 0x08, prog_if 0x02)
            DriverRule {
                match_bus: DeviceBus::Pci,
                vendor_id: DEV_WILDCARD_ID,
                device_id: DEV_WILDCARD_ID,
                class_mask: 0x00FF_FFFF,
                class_match: 0x0001_0802,
                driver_elf: String::from("blk-svc.elf"),
                quota_bytes: 8 * 1024 * 1024,
            },
            // USB HID (class 0x03)
            DriverRule {
                match_bus: DeviceBus::Usb,
                vendor_id: DEV_WILDCARD_ID,
                device_id: DEV_WILDCARD_ID,
                class_mask: 0x00FF_0000,
                class_match: 0x0003_0000,
                driver_elf: String::from("hid-svc.elf"),
                quota_bytes: 4 * 1024 * 1024,
            },
        ];
        for rule in defaults {
            let _ = engine.add_driver_rule(rule);
        }
        engine
    }

    fn emit_event(&mut self, kind: HotplugEventKind, dev_id: u32, mono_ns: u64, detail: String) {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        if self.events.len() >= DEV_MAX_EVENT_LOG {
            let _ = self.events.pop_front();
        }
        self.events.push_back(HotplugEvent {
            seq,
            kind,
            dev_id,
            mono_ns,
            detail,
        });
    }

    /// Registers a new [`DriverRule`], returning the total number of registered rules.
    pub fn add_driver_rule(&mut self, rule: DriverRule) -> Result<usize, i64> {
        if rule.driver_elf.is_empty() || rule.driver_elf.len() > 128 {
            return Err(errno::ERR_INVAL);
        }
        if self.rules.len() >= DEV_MAX_RULES {
            return Err(errno::ERR_NOMEM);
        }
        self.rules.push(rule);
        Ok(self.rules.len())
    }

    /// Matches a [`DeviceRecord`] against all registered [`DriverRule`]s, choosing the
    /// highest-specificity matching rule (breaking ties by registration order).
    pub fn match_record(&self, dev: &DeviceRecord) -> Option<DriverMatch> {
        let mut best: Option<(&DriverRule, u32)> = None;
        for rule in &self.rules {
            if !rule.matches(dev) {
                continue;
            }
            let spec = rule.specificity();
            match best {
                None => best = Some((rule, spec)),
                Some((_, best_spec)) if spec > best_spec => best = Some((rule, spec)),
                _ => {}
            }
        }
        best.map(|(r, _)| DriverMatch {
            driver_elf: r.driver_elf.clone(),
            quota_bytes: r.quota_bytes,
        })
    }

    /// Matches a tracked device by `dev_id`.
    pub fn match_device(&self, dev_id: u32) -> Result<Option<DriverMatch>, i64> {
        let dev = self
            .devices
            .iter()
            .find(|d| d.dev_id == dev_id)
            .ok_or(errno::ERR_INVAL)?;
        Ok(self.match_record(dev))
    }

    /// Registers a newly discovered PCI/USB/Platform/VirtIO device, runs driver matching,
    /// and emits [`HotplugEventKind::Attached`].
    pub fn register_device(
        &mut self,
        bus: DeviceBus,
        vendor_id: u16,
        device_id: u16,
        class_code: u32,
        address: u32,
        mono_ns: u64,
    ) -> Result<RegisterDeviceOutcome, i64> {
        // Reject duplicate live device at the same (bus, address).
        if self
            .devices
            .iter()
            .any(|d| d.bus == bus && d.address == address && d.state != DeviceState::Detached)
        {
            return Err(errno::ERR_BUSY);
        }
        if self.devices.len() >= DEV_MAX_DEVICES {
            return Err(errno::ERR_NOMEM);
        }
        let dev_id = self.next_dev_id;
        self.next_dev_id = self.next_dev_id.saturating_add(1);
        let rec = DeviceRecord {
            dev_id,
            bus,
            vendor_id,
            device_id,
            class_code,
            address,
            state: DeviceState::Discovered,
            bound_driver: String::new(),
            bound_domain_id: 0,
            attached_mono_ns: mono_ns,
        };
        let matched = self.match_record(&rec);
        let detail = match &matched {
            Some(m) => format!(
                "{} {:04x}:{:04x} class={:06x} match={}",
                bus.as_str(),
                vendor_id,
                device_id,
                class_code,
                m.driver_elf
            ),
            None => format!(
                "{} {:04x}:{:04x} class={:06x}",
                bus.as_str(),
                vendor_id,
                device_id,
                class_code
            ),
        };
        self.devices.push(rec);
        self.emit_event(HotplugEventKind::Attached, dev_id, mono_ns, detail);
        Ok(RegisterDeviceOutcome {
            dev_id,
            matched_driver: matched,
        })
    }

    /// Detaches `dev_id`, clearing any bound driver and emitting [`HotplugEventKind::Detached`]
    /// so supervisors can immediately revoke the driver's hardware capabilities.
    pub fn detach_device(&mut self, dev_id: u32, mono_ns: u64) -> Result<(), i64> {
        let dev = self
            .devices
            .iter_mut()
            .find(|d| d.dev_id == dev_id)
            .ok_or(errno::ERR_INVAL)?;
        if dev.state == DeviceState::Detached {
            return Err(errno::ERR_REVOKED);
        }
        let prev_driver = core::mem::take(&mut dev.bound_driver);
        let prev_dom = dev.bound_domain_id;
        dev.bound_domain_id = 0;
        dev.state = DeviceState::Detached;
        let detail = if prev_driver.is_empty() {
            String::from("detached")
        } else {
            format!("detached driver={prev_driver} domain={prev_dom}")
        };
        self.emit_event(HotplugEventKind::Detached, dev_id, mono_ns, detail);
        Ok(())
    }

    /// Records exclusive ownership of `dev_id` by `(driver_name, domain_id)`.
    ///
    /// Prevents double-binding (`ERR_BUSY`) and binding to detached devices (`ERR_REVOKED`).
    pub fn bind_driver(
        &mut self,
        dev_id: u32,
        driver_name: &str,
        domain_id: u32,
        mono_ns: u64,
    ) -> Result<(), i64> {
        if driver_name.is_empty() || driver_name.len() > 128 || domain_id == 0 {
            return Err(errno::ERR_INVAL);
        }
        let dev = self
            .devices
            .iter_mut()
            .find(|d| d.dev_id == dev_id)
            .ok_or(errno::ERR_INVAL)?;
        match dev.state {
            DeviceState::Detached => return Err(errno::ERR_REVOKED),
            DeviceState::DriverBound => return Err(errno::ERR_BUSY),
            DeviceState::Discovered | DeviceState::Faulted => {}
        }
        dev.state = DeviceState::DriverBound;
        dev.bound_driver = String::from(driver_name);
        dev.bound_domain_id = domain_id;
        let detail = format!("bound driver={driver_name} domain={domain_id}");
        self.emit_event(HotplugEventKind::DriverBound, dev_id, mono_ns, detail);
        Ok(())
    }

    /// Unbinds the current driver from `dev_id`. If `faulted == true`, transitions the
    /// device to [`DeviceState::Faulted`] and emits [`HotplugEventKind::DriverFaulted`].
    pub fn unbind_driver(&mut self, dev_id: u32, faulted: bool, mono_ns: u64) -> Result<(), i64> {
        let dev = self
            .devices
            .iter_mut()
            .find(|d| d.dev_id == dev_id)
            .ok_or(errno::ERR_INVAL)?;
        if dev.state != DeviceState::DriverBound {
            return Err(errno::ERR_AGAIN);
        }
        let prev_driver = core::mem::take(&mut dev.bound_driver);
        let prev_dom = dev.bound_domain_id;
        dev.bound_domain_id = 0;
        dev.state = if faulted {
            DeviceState::Faulted
        } else {
            DeviceState::Discovered
        };
        if faulted {
            let detail = format!("faulted driver={prev_driver} domain={prev_dom}");
            self.emit_event(HotplugEventKind::DriverFaulted, dev_id, mono_ns, detail);
        }
        Ok(())
    }

    /// Lists devices, optionally filtered by `bus_filter`.
    pub fn list_devices(&self, bus_filter: Option<DeviceBus>) -> Vec<DeviceRecord> {
        self.devices
            .iter()
            .filter(|d| bus_filter.is_none_or(|b| d.bus == b))
            .cloned()
            .collect()
    }

    /// Returns all retained hotplug events with `event.seq > since_seq`.
    pub fn poll_events(&self, since_seq: u64) -> Vec<HotplugEvent> {
        self.events
            .iter()
            .filter(|e| e.seq > since_seq)
            .cloned()
            .collect()
    }

    /// Returns the current system power/thermal state snapshot.
    pub const fn power_state(&self) -> PowerState {
        self.power
    }

    /// Updates the system power/thermal state.
    ///
    /// Emits [`HotplugEventKind::PowerStateChanged`] when `system_state` transitions,
    /// and [`HotplugEventKind::ThermalWarn`] whenever `thermal_milli_c > 85_000` (`> 85°C`).
    pub fn update_power_state(&mut self, new_state: PowerState, mono_ns: u64) -> Result<(), i64> {
        if new_state.battery_percent > 100 && new_state.battery_percent != DEV_BATTERY_UNKNOWN {
            return Err(errno::ERR_INVAL);
        }
        let prev = self.power;
        self.power = new_state;

        if prev.system_state != new_state.system_state {
            let detail = format!(
                "power {} -> {} ac={} batt={}",
                prev.system_state.as_str(),
                new_state.system_state.as_str(),
                new_state.ac_online,
                new_state.battery_percent
            );
            self.emit_event(HotplugEventKind::PowerStateChanged, 0, mono_ns, detail);
        }
        if new_state.thermal_milli_c > DEV_THERMAL_WARN_MILLI_C {
            let deg_c = new_state.thermal_milli_c / 1000;
            let frac = (new_state.thermal_milli_c % 1000).abs();
            let detail = format!("thermal_warn {deg_c}.{frac:03}C (>85C)");
            self.emit_event(HotplugEventKind::ThermalWarn, 0, mono_ns, detail);
        }
        Ok(())
    }

    /// Formats the universal `SVC_OP_DESCRIBE` payload for `dev-svc`.
    pub fn write_describe(&self, dst: &mut [u8]) -> usize {
        let mut tw = TextWriter::new(dst);
        let bound_count = self
            .devices
            .iter()
            .filter(|d| d.state == DeviceState::DriverBound)
            .count();
        tw.write_str("service  : dev-svc\n");
        tw.write_str("protocol : ");
        tw.write_str(DEV_SVC_PROTOCOL);
        tw.write_str("\ndevices  : ");
        tw.write_u64(self.devices.len() as u64);
        tw.write_str(" tracked, ");
        tw.write_u64(bound_count as u64);
        tw.write_str(" bound, ");
        tw.write_u64(self.rules.len() as u64);
        tw.write_str(" rules\nevents   : seq=");
        tw.write_u64(self.next_event_seq.saturating_sub(1));
        tw.write_str("\npower    : ");
        tw.write_str(self.power.system_state.as_str());
        tw.write_str(" ac=");
        tw.write_str(if self.power.ac_online { "1" } else { "0" });
        tw.write_str(" temp_mc=");
        if self.power.thermal_milli_c < 0 {
            tw.write_str("-");
            tw.write_u64(self.power.thermal_milli_c.unsigned_abs() as u64);
        } else {
            tw.write_u64(self.power.thermal_milli_c as u64);
        }
        tw.write_str("\n");
        tw.written()
    }

    /// Returns `true` if `op` acquires a shared `BufferSlab` slot up-front.
    #[inline]
    pub const fn op_uses_slab(op: u16) -> bool {
        matches!(
            op,
            dev_op::REGISTER_DEVICE
                | dev_op::BIND_DRIVER
                | dev_op::ADD_DRIVER_RULE
                | dev_op::MATCH_DEVICE
                | dev_op::LIST_DEVICES
                | dev_op::POLL_EVENTS
                | dev_op::GET_POWER_STATE
                | dev_op::UPDATE_POWER_STATE
        )
    }

    /// `RpcServer::poll_batch` SQE preparation callback for `cairn.dev.v1`.
    pub fn prepare_sqe(sqe: &Sqe, slab: &SlabView, inflight: &mut InflightSlotSet) -> i64 {
        if Self::op_uses_slab(sqe.opcode) {
            RpcServer::acquire_slab_range(slab, inflight, sqe, true)
        } else {
            errno::OK
        }
    }

    /// Dispatches one `cairn.dev.v1` SQE through [`DevEngine`].
    pub fn handle_sqe(
        &mut self,
        server: &mut RpcServer,
        sqe: &Sqe,
        acquire_err: i64,
        is_privileged: bool,
        now_mono_ns: u64,
    ) -> ServerAction {
        if sqe.opcode == dev_op::DESCRIBE {
            return ServerAction::Reply(server.handle_describe(
                sqe,
                acquire_err,
                DEFAULT_DESCRIBE_MAX_LEN,
                |dst| self.write_describe(dst),
            ));
        }

        let uses_slab = Self::op_uses_slab(sqe.opcode);
        let action = if uses_slab && acquire_err != errno::OK {
            ServerAction::Reply(Cqe::slab(
                sqe.user_data,
                acquire_err,
                0,
                sqe.slab_slot,
                sqe.slab_gen,
                sqe.slot_idx,
                0,
            ))
        } else {
            self.dispatch_inner(server.slab_mut(), sqe, is_privileged, now_mono_ns)
        };

        if uses_slab && acquire_err == errno::OK {
            let _ = server.release_slot(sqe.slot_idx);
        }
        action
    }

    fn dispatch_inner(
        &mut self,
        slab: &mut SlabView,
        sqe: &Sqe,
        is_privileged: bool,
        now_mono_ns: u64,
    ) -> ServerAction {
        match sqe.opcode {
            dev_op::REGISTER_DEVICE => {
                if !is_privileged {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(bus) = r.read_u8().and_then(DeviceBus::from_u8) else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(vendor_id) = r.read_u16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(device_id) = r.read_u16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(class_code) = r.read_u32() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(address) = r.read_u32() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let outcome = match self.register_device(
                    bus,
                    vendor_id,
                    device_id,
                    class_code,
                    address,
                    now_mono_ns,
                ) {
                    Ok(o) => o,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let max_resp = slab.slot_size();
                ServerAction::Reply(write_resp_slot(
                    slab,
                    sqe,
                    DEV_RESP_SLOT_IDX,
                    max_resp,
                    |w| {
                        w.write_u32(outcome.dev_id)
                            && DriverMatch::write_opt_wire(outcome.matched_driver.as_ref(), w)
                    },
                ))
            }
            dev_op::DETACH_DEVICE => {
                if !is_privileged {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let dev_id = sqe.args[0] as u32;
                let code = match self.detach_device(dev_id, now_mono_ns) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            dev_op::BIND_DRIVER => {
                if !is_privileged {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(dev_id) = r.read_u32() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(domain_id) = r.read_u32() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(driver_name) = r.read_str16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let code = match self.bind_driver(dev_id, driver_name, domain_id, now_mono_ns) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            dev_op::UNBIND_DRIVER => {
                if !is_privileged {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let dev_id = sqe.args[0] as u32;
                let faulted = sqe.args[1] != 0;
                let code = match self.unbind_driver(dev_id, faulted, now_mono_ns) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            dev_op::ADD_DRIVER_RULE => {
                if !is_privileged {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(match_bus) = r.read_u8().and_then(DeviceBus::from_u8) else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(vendor_id) = r.read_u16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(device_id) = r.read_u16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(class_mask) = r.read_u32() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(class_match) = r.read_u32() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(quota_bytes) = r.read_u64() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(driver_elf) = r.read_str16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let code = match self.add_driver_rule(DriverRule {
                    match_bus,
                    vendor_id,
                    device_id,
                    class_mask,
                    class_match,
                    driver_elf: driver_elf.to_string(),
                    quota_bytes,
                }) {
                    Ok(count) => count as i64,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            dev_op::MATCH_DEVICE => {
                let dev_id = sqe.args[0] as u32;
                let matched = match self.match_device(dev_id) {
                    Ok(m) => m,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let limit = sqe.len.min(slab.slot_size());
                ServerAction::Reply(write_resp_slot(slab, sqe, sqe.slot_idx, limit, |w| {
                    DriverMatch::write_opt_wire(matched.as_ref(), w)
                }))
            }
            dev_op::LIST_DEVICES => {
                let bus_filter = match sqe.args[0] as u8 {
                    0 => None,
                    b => match DeviceBus::from_u8(b) {
                        Some(bus) => Some(bus),
                        None => {
                            return ServerAction::Reply(Cqe::simple(
                                sqe.user_data,
                                errno::ERR_INVAL,
                                0,
                            ));
                        }
                    },
                };
                let list = self.list_devices(bus_filter);
                let limit = sqe.len.min(slab.slot_size());
                ServerAction::Reply(write_resp_slot(slab, sqe, sqe.slot_idx, limit, |w| {
                    let count_off = w.pos();
                    if !w.write_u16(0) {
                        return false;
                    }
                    let mut written = 0u16;
                    for d in &list {
                        if !d.write_wire(w) {
                            break;
                        }
                        written += 1;
                    }
                    w.patch_u16(count_off, written)
                }))
            }
            dev_op::POLL_EVENTS => {
                let since_seq = sqe.args[0];
                let list = self.poll_events(since_seq);
                let limit = sqe.len.min(slab.slot_size());
                ServerAction::Reply(write_resp_slot(slab, sqe, sqe.slot_idx, limit, |w| {
                    let count_off = w.pos();
                    if !w.write_u16(0) {
                        return false;
                    }
                    let mut written = 0u16;
                    for ev in &list {
                        if !ev.write_wire(w) {
                            break;
                        }
                        written += 1;
                    }
                    w.patch_u16(count_off, written)
                }))
            }
            dev_op::GET_POWER_STATE => {
                let ps = self.power;
                let limit = sqe.len.min(slab.slot_size());
                ServerAction::Reply(write_resp_slot(slab, sqe, sqe.slot_idx, limit, |w| {
                    ps.write_wire(w)
                }))
            }
            dev_op::UPDATE_POWER_STATE => {
                if !is_privileged {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(ps) = PowerState::read_wire(&mut r) else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let code = match self.update_power_state(ps, now_mono_ns) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            dev_op::SHUTDOWN => {
                if !is_privileged {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
            }
            _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
        }
    }
}

fn read_req_copy(slab: &SlabView, sqe: &Sqe) -> Result<Vec<u8>, i64> {
    let mut buf = vec![0u8; sqe.len as usize];
    if !slab.read_into(sqe.slot_idx, sqe.slab_offset, &mut buf) {
        return Err(errno::ERR_INVAL);
    }
    Ok(buf)
}

fn write_resp_slot(
    slab: &mut SlabView,
    sqe: &Sqe,
    resp_slot: u32,
    max_len: u32,
    encode: impl FnOnce(&mut WireWriter<'_>) -> bool,
) -> Cqe {
    let Some(dst) = slab.slot_slice_mut(resp_slot, DEFAULT_IO_SLAB_OFFSET, max_len) else {
        return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
    };
    let mut w = WireWriter::new(dst);
    if !encode(&mut w) {
        return Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0);
    }
    let written = w.finish() as i64;
    Cqe::slab(
        sqe.user_data,
        written,
        0,
        slab.slab_slot(),
        slab.slab_gen(),
        resp_slot,
        0,
    )
}

// ============================================================================
// Typed SPSC RPC Client (`DevServiceClient`)
// ============================================================================

/// Out-of-process `cairn.dev.v1` client handle backed by [`RpcClient`].
pub struct DevServiceClient {
    rpc: RpcClient,
}

impl DevServiceClient {
    /// Creates a new [`DevServiceClient`] over an established peer SPSC ring and shared slab.
    #[inline]
    pub const fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`DevServiceClient`] from a producer domain's [`UserBootstrap`].
    ///
    /// # Safety
    /// Same safety invariants as [`RpcClient::from_bootstrap`].
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 2)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self { rpc })
    }

    #[inline]
    pub const fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    #[inline]
    pub fn rpc_mut(&mut self) -> &mut RpcClient {
        &mut self.rpc
    }

    fn write_req(&mut self, encode: impl FnOnce(&mut WireWriter<'_>) -> bool) -> Result<u32, i64> {
        let slot_size = self.rpc.slab().slot_size();
        let Some(dst) =
            self.rpc
                .slab_mut()
                .slot_slice_mut(DEV_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
        else {
            return Err(errno::ERR_INVAL);
        };
        let mut w = WireWriter::new(dst);
        if !encode(&mut w) {
            return Err(errno::ERR_OVERFLOW);
        }
        Ok(w.finish() as u32)
    }

    fn read_resp_bytes(&self, cqe: &Cqe, expected_slot: u32) -> Result<Vec<u8>, i64> {
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(cqe, expected_slot)?;
        let len = cqe.result as usize;
        let mut buf = vec![0u8; len];
        if len > 0
            && !self
                .rpc
                .slab()
                .read_into(expected_slot, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(buf)
    }

    /// Registers a hardware device (System/Bus-driver gated) and returns `(dev_id, matched_driver)`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_device<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        bus: DeviceBus,
        vendor_id: u16,
        device_id: u16,
        class_code: u32,
        address: u32,
    ) -> Result<RegisterDeviceOutcome, i64> {
        let req_len = self.write_req(|w| {
            w.write_u8(bus as u8)
                && w.write_u16(vendor_id)
                && w.write_u16(device_id)
                && w.write_u32(class_code)
                && w.write_u32(address)
        })?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dev_op::REGISTER_DEVICE,
            ud,
            DEV_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, DEV_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        let dev_id = r.read_u32().ok_or(errno::ERR_INVAL)?;
        let matched_driver = DriverMatch::read_opt_wire(&mut r).ok_or(errno::ERR_INVAL)?;
        Ok(RegisterDeviceOutcome {
            dev_id,
            matched_driver,
        })
    }

    /// Detaches `dev_id` (System/Bus-driver gated), emitting `HotplugEventKind::Detached`.
    pub fn detach_device<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dev_id: u32,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: dev_op::DETACH_DEVICE,
            user_data: ud,
            args: [dev_id as u64, 0, 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Binds a driver domain to `dev_id` (System/Bus-driver gated, prevents double-bind).
    pub fn bind_driver<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dev_id: u32,
        driver_name: &str,
        domain_id: u32,
    ) -> Result<(), i64> {
        let req_len = self.write_req(|w| {
            w.write_u32(dev_id) && w.write_u32(domain_id) && w.write_str16(driver_name)
        })?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dev_op::BIND_DRIVER,
            ud,
            DEV_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Unbinds the driver owning `dev_id` (optionally marking the device `Faulted`).
    pub fn unbind_driver<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dev_id: u32,
        faulted: bool,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: dev_op::UNBIND_DRIVER,
            user_data: ud,
            args: [dev_id as u64, u64::from(faulted), 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Adds a declarative [`DriverRule`] (Admin/System gated), returning the total rule count.
    pub fn add_driver_rule<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        rule: &DriverRule,
    ) -> Result<usize, i64> {
        let req_len = self.write_req(|w| {
            w.write_u8(rule.match_bus as u8)
                && w.write_u16(rule.vendor_id)
                && w.write_u16(rule.device_id)
                && w.write_u32(rule.class_mask)
                && w.write_u32(rule.class_match)
                && w.write_u64(rule.quota_bytes)
                && w.write_str16(&rule.driver_elf)
        })?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dev_op::ADD_DRIVER_RULE,
            ud,
            DEV_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Matches a tracked device against registered driver rules.
    pub fn match_device<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dev_id: u32,
    ) -> Result<Option<DriverMatch>, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dev_op::MATCH_DEVICE,
            ud,
            DEV_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [dev_id as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, DEV_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        DriverMatch::read_opt_wire(&mut r).ok_or(errno::ERR_INVAL)
    }

    /// Lists tracked devices, optionally filtered by `bus_filter`.
    pub fn list_devices<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        bus_filter: Option<DeviceBus>,
    ) -> Result<Vec<DeviceRecord>, i64> {
        let max_len = self.rpc.slab().slot_size();
        let filter_arg = bus_filter.map(|b| b as u64).unwrap_or(0);
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dev_op::LIST_DEVICES,
            ud,
            DEV_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [filter_arg, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, DEV_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(DeviceRecord::read_wire(&mut r).ok_or(errno::ERR_INVAL)?);
        }
        Ok(out)
    }

    /// Polls monotonic hotplug/power/thermal events with `seq > since_seq`.
    pub fn poll_events<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        since_seq: u64,
    ) -> Result<Vec<HotplugEvent>, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dev_op::POLL_EVENTS,
            ud,
            DEV_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [since_seq, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, DEV_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(HotplugEvent::read_wire(&mut r).ok_or(errno::ERR_INVAL)?);
        }
        Ok(out)
    }

    /// Queries the current system power/thermal state.
    pub fn get_power_state<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
    ) -> Result<PowerState, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dev_op::GET_POWER_STATE,
            ud,
            DEV_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            DEV_POWER_STATE_WIRE_SIZE as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, DEV_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        PowerState::read_wire(&mut r).ok_or(errno::ERR_INVAL)
    }

    /// Updates the system power/thermal state (Admin/System gated).
    pub fn update_power_state<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        state: PowerState,
    ) -> Result<(), i64> {
        let req_len = self.write_req(|w| state.write_wire(w))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dev_op::UPDATE_POWER_STATE,
            ud,
            DEV_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Queries the universal `SVC_OP_DESCRIBE` self-description payload.
    pub fn describe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, DEV_RESP_SLOT_IDX, out)
    }

    /// Requests clean shutdown of `dev-svc` (Admin/System gated).
    pub fn shutdown_service<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: dev_op::SHUTDOWN,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

// ============================================================================
// Host Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::thread;

    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer, pci_query};
    use cairn_rt::SystemRing;

    const RING_LEN: usize = 32;
    const SLAB_SLOT_SIZE: u32 = 4096;
    const SLAB_SLOT_COUNT: u32 = 4;
    const SLAB_SLOT: u16 = 6;
    const SLAB_GEN: u16 = 3;

    struct RingBacking {
        prod: Box<ProducerControl>,
        cons: Box<ConsumerControl>,
        sq: Box<[Sqe; RING_LEN]>,
        cq: Box<[Cqe; RING_LEN]>,
    }

    impl RingBacking {
        fn new() -> Self {
            Self {
                prod: Box::new(ProducerControl::new()),
                cons: Box::new(ConsumerControl::new()),
                sq: Box::new([Sqe::default(); RING_LEN]),
                cq: Box::new([Cqe::default(); RING_LEN]),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            let p_ptr = NonNull::from(&mut *self.prod);
            let c_ptr = NonNull::from(&mut *self.cons);
            let sq_ptr = NonNull::new(self.sq.as_mut_ptr()).unwrap();
            let cq_ptr = NonNull::new(self.cq.as_mut_ptr()).unwrap();
            unsafe {
                (
                    RingProducer::new(p_ptr, c_ptr, sq_ptr, RING_LEN as u32, cq_ptr, RING_LEN as u32),
                    RingConsumer::new(p_ptr, c_ptr, sq_ptr, RING_LEN as u32, cq_ptr, RING_LEN as u32),
                )
            }
        }
    }

    #[test]
    fn pci_usb_attach_detach_hotplug_event_sequence() {
        let mut engine = DevEngine::with_default_rules();
        let bdf = pack_pci_bdf(0, 3, 0);
        assert_eq!(unpack_pci_bdf(bdf), (0, 3, 0));

        // Register PCIe xHCI controller -> matches usb-svc.elf by class mask.
        let pci_out = engine
            .register_device(DeviceBus::Pci, 0x1B36, 0x000D, 0x000C_0330, bdf, 1000)
            .expect("register xhci");
        assert_eq!(pci_out.dev_id, 1);
        assert_eq!(
            pci_out.matched_driver,
            Some(DriverMatch {
                driver_elf: String::from("usb-svc.elf"),
                quota_bytes: 8 * 1024 * 1024,
            })
        );

        // Register USB HID keyboard on port=2, slot=5 -> matches hid-svc.elf.
        let usb_addr = pack_usb_addr(2, 5);
        assert_eq!(unpack_usb_addr(usb_addr), (2, 5));
        let usb_out = engine
            .register_device(DeviceBus::Usb, 0x0627, 0x0001, 0x0003_0101, usb_addr, 2000)
            .expect("register usb hid");
        assert_eq!(usb_out.dev_id, 2);
        assert_eq!(
            usb_out.matched_driver.as_ref().map(|m| m.driver_elf.as_str()),
            Some("hid-svc.elf")
        );

        // Bind driver to USB HID, then detach -> must clear binding & emit Detached event.
        engine
            .bind_driver(usb_out.dev_id, "hid-svc.elf", 42, 3000)
            .expect("bind hid");
        engine
            .detach_device(usb_out.dev_id, 4000)
            .expect("detach hid");

        let events = engine.poll_events(0);
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].seq, 1);
        assert_eq!(events[0].kind, HotplugEventKind::Attached);
        assert_eq!(events[0].dev_id, 1);
        assert_eq!(events[1].seq, 2);
        assert_eq!(events[1].kind, HotplugEventKind::Attached);
        assert_eq!(events[1].dev_id, 2);
        assert_eq!(events[2].seq, 3);
        assert_eq!(events[2].kind, HotplugEventKind::DriverBound);
        assert_eq!(events[3].seq, 4);
        assert_eq!(events[3].kind, HotplugEventKind::Detached);
        assert!(events[3].detail.contains("domain=42"));

        // Re-plugging a new USB device on the same (port, slot) succeeds after detach.
        let replug = engine
            .register_device(DeviceBus::Usb, 0x0627, 0x0002, 0x0003_0102, usb_addr, 5000)
            .expect("replug usb");
        assert_eq!(replug.dev_id, 3);
        let tail = engine.poll_events(3);
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].kind, HotplugEventKind::Detached);
        assert_eq!(tail[1].kind, HotplugEventKind::Attached);
    }

    #[test]
    fn driver_rule_matching_wildcards_class_masks_and_specificity() {
        let mut engine = DevEngine::new();
        // Generic Ethernet class rule (class=0x02, subclass=0x00, any prog_if).
        engine
            .add_driver_rule(DriverRule {
                match_bus: DeviceBus::Pci,
                vendor_id: DEV_WILDCARD_ID,
                device_id: DEV_WILDCARD_ID,
                class_mask: 0x00FF_FF00,
                class_match: 0x0002_0000,
                driver_elf: String::from("generic-eth.elf"),
                quota_bytes: 4 * 1024 * 1024,
            })
            .unwrap();
        // More specific Intel e1000 vendor+device rule added AFTER generic rule.
        engine
            .add_driver_rule(DriverRule {
                match_bus: DeviceBus::Pci,
                vendor_id: 0x8086,
                device_id: 0x100E,
                class_mask: 0x00FF_0000,
                class_match: 0x0002_0000,
                driver_elf: String::from("e1000-svc.elf"),
                quota_bytes: 12 * 1024 * 1024,
            })
            .unwrap();

        let e1000 = engine
            .register_device(DeviceBus::Pci, 0x8086, 0x100E, 0x0002_0000, pack_pci_bdf(0, 4, 0), 10)
            .unwrap();
        assert_eq!(
            e1000.matched_driver.as_ref().map(|m| m.driver_elf.as_str()),
            Some("e1000-svc.elf")
        );

        let rtl = engine
            .register_device(DeviceBus::Pci, 0x10EC, 0x8139, 0x0002_0099, pack_pci_bdf(0, 5, 0), 20)
            .unwrap();
        assert_eq!(
            rtl.matched_driver.as_ref().map(|m| m.driver_elf.as_str()),
            Some("generic-eth.elf")
        );

        let audio = engine
            .register_device(DeviceBus::Pci, 0x8086, 0x2415, 0x0004_0100, pack_pci_bdf(0, 6, 0), 30)
            .unwrap();
        assert_eq!(audio.matched_driver, None);
    }

    #[test]
    fn double_bind_prevention_and_fault_unbind() {
        let mut engine = DevEngine::new();
        let dev = engine
            .register_device(DeviceBus::Virtio, 0x1AF4, 0x1041, 0x0002_0000, 1, 100)
            .unwrap();

        engine
            .bind_driver(dev.dev_id, "net-svc.elf", 11, 200)
            .expect("first bind");
        // Second bind must fail with ERR_BUSY!
        assert_eq!(
            engine.bind_driver(dev.dev_id, "rogue-net.elf", 99, 300),
            Err(errno::ERR_BUSY)
        );

        // Unbind with faulted=true emits DriverFaulted and allows recovery re-bind.
        engine
            .unbind_driver(dev.dev_id, true, 400)
            .expect("fault unbind");
        let evs = engine.poll_events(0);
        assert_eq!(evs.last().unwrap().kind, HotplugEventKind::DriverFaulted);

        engine
            .bind_driver(dev.dev_id, "net-svc.elf", 12, 500)
            .expect("rebind after fault");

        // Detach prevents future binding with ERR_REVOKED.
        engine.detach_device(dev.dev_id, 600).unwrap();
        assert_eq!(
            engine.bind_driver(dev.dev_id, "net-svc.elf", 13, 700),
            Err(errno::ERR_REVOKED)
        );
    }

    #[test]
    fn thermal_warning_over_85c_and_power_state_events() {
        let mut engine = DevEngine::new();
        // Exactly 85.000°C does NOT warn (strictly > 85°C).
        engine
            .update_power_state(
                PowerState {
                    ac_online: false,
                    battery_percent: 72,
                    thermal_milli_c: 85_000,
                    system_state: SystemPowerState::Active,
                },
                1_000,
            )
            .unwrap();
        assert!(engine.poll_events(0).is_empty());

        // 85.001°C (> 85°C) + transition to Idle emits BOTH PowerStateChanged and ThermalWarn!
        engine
            .update_power_state(
                PowerState {
                    ac_online: false,
                    battery_percent: 65,
                    thermal_milli_c: 85_500,
                    system_state: SystemPowerState::Idle,
                },
                2_000,
            )
            .unwrap();
        let evs = engine.poll_events(0);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].kind, HotplugEventKind::PowerStateChanged);
        assert_eq!(evs[1].kind, HotplugEventKind::ThermalWarn);
        assert!(evs[1].detail.contains("85.500C"));

        // Invalid battery > 100 (and != 255) rejected.
        assert_eq!(
            engine.update_power_state(
                PowerState {
                    ac_online: true,
                    battery_percent: 101,
                    thermal_milli_c: 40_000,
                    system_state: SystemPowerState::Active,
                },
                3_000,
            ),
            Err(errno::ERR_INVAL)
        );

        // Sanity-check `sqe_pci_enum_info` helper encoding.
        let pci_sqe = sqe_pci_enum_info(3, pci_query::IDENTITY, 0, 77);
        assert_eq!(pci_sqe.opcode, opcode::OP_PCI_ENUM_INFO);
        assert_eq!(pci_sqe.args, [3, pci_query::IDENTITY, 0, 0]);
        assert_eq!(pci_sqe.user_data, 77);
    }

    #[test]
    fn loopback_spsc_client_end_to_end() {
        let mut client_sys_backing = RingBacking::new();
        let (client_sys_prod, _) = client_sys_backing.split();
        let mut client_sys = SystemRing::new(client_sys_prod);

        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, _) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        let server_thread = thread::spawn(move || {
            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId::INVALID, 1);
            let mut engine = DevEngine::with_default_rules();
            let mut clock_ns = 1_000_000u64;

            loop {
                let (batch, n) =
                    server.poll_batch::<4>(|op| op == dev_op::SHUTDOWN, DevEngine::prepare_sqe);
                let mut stop = false;
                for &(sqe, err) in &batch[..n] {
                    clock_ns += 1_000;
                    let action = engine.handle_sqe(&mut server, &sqe, err, true, clock_ns);
                    let cqe = match action {
                        ServerAction::Reply(c) => c,
                        ServerAction::Shutdown(c) => {
                            stop = true;
                            c
                        }
                    };
                    server.push_cqe_retry(cqe);
                }
                if n > 0 {
                    server.commit_and_notify(&mut srv_sys);
                } else {
                    thread::yield_now();
                }
                if stop {
                    break;
                }
            }
        });

        let mut client = DevServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        // Add a custom Platform driver rule.
        let rule_count = client
            .add_driver_rule(
                &mut client_sys,
                &DriverRule {
                    match_bus: DeviceBus::Platform,
                    vendor_id: 0xCA17,
                    device_id: DEV_WILDCARD_ID,
                    class_mask: 0,
                    class_match: 0,
                    driver_elf: String::from("rtc-svc.elf"),
                    quota_bytes: 2 * 1024 * 1024,
                },
            )
            .expect("add rule");
        assert!(rule_count >= 9);

        // Register PCI VirtIO-Net + Platform RTC.
        let net_dev = client
            .register_device(
                &mut client_sys,
                DeviceBus::Pci,
                0x1AF4,
                0x1041,
                0x0002_0000,
                pack_pci_bdf(0, 1, 0),
            )
            .expect("register virtio-net");
        assert_eq!(
            net_dev.matched_driver.as_ref().map(|m| m.driver_elf.as_str()),
            Some("net-svc.elf")
        );

        let rtc_dev = client
            .register_device(&mut client_sys, DeviceBus::Platform, 0xCA17, 0x0001, 0, 0x0901_0000)
            .expect("register rtc");
        assert_eq!(
            client.match_device(&mut client_sys, rtc_dev.dev_id).unwrap(),
            Some(DriverMatch {
                driver_elf: String::from("rtc-svc.elf"),
                quota_bytes: 2 * 1024 * 1024,
            })
        );

        // Bind & double-bind check.
        client
            .bind_driver(&mut client_sys, net_dev.dev_id, "net-svc.elf", 7)
            .expect("bind net");
        assert_eq!(
            client.bind_driver(&mut client_sys, net_dev.dev_id, "other.elf", 8),
            Err(errno::ERR_BUSY)
        );

        // List filtered by PCI bus.
        let pci_only = client
            .list_devices(&mut client_sys, Some(DeviceBus::Pci))
            .expect("list pci");
        assert_eq!(pci_only.len(), 1);
        assert_eq!(pci_only[0].bound_domain_id, 7);

        let all = client.list_devices(&mut client_sys, None).expect("list all");
        assert_eq!(all.len(), 2);

        // Unbind cleanly & detach.
        client
            .unbind_driver(&mut client_sys, net_dev.dev_id, false)
            .expect("unbind net");
        client
            .detach_device(&mut client_sys, net_dev.dev_id)
            .expect("detach net");

        // Thermal warning > 85°C + Power state update & readback.
        let hot = PowerState {
            ac_online: true,
            battery_percent: 90,
            thermal_milli_c: 91_250,
            system_state: SystemPowerState::SuspendPending,
        };
        client
            .update_power_state(&mut client_sys, hot)
            .expect("update power");
        assert_eq!(client.get_power_state(&mut client_sys).unwrap(), hot);

        let evs = client.poll_events(&mut client_sys, 0).expect("poll events");
        assert!(evs.iter().any(|e| e.kind == HotplugEventKind::Attached));
        assert!(evs.iter().any(|e| e.kind == HotplugEventKind::DriverBound));
        assert!(evs.iter().any(|e| e.kind == HotplugEventKind::Detached));
        assert!(evs.iter().any(|e| e.kind == HotplugEventKind::PowerStateChanged));
        assert!(evs.iter().any(|e| e.kind == HotplugEventKind::ThermalWarn));

        // Universal SVC_OP_DESCRIBE.
        let mut desc_buf = [0u8; 512];
        let dlen = client
            .describe(&mut client_sys, &mut desc_buf)
            .expect("describe");
        let desc = core::str::from_utf8(&desc_buf[..dlen]).unwrap();
        assert!(desc.contains("dev-svc"));
        assert!(desc.contains(DEV_SVC_PROTOCOL));
        assert!(desc.contains("suspend-pending"));

        client.shutdown_service(&mut client_sys).expect("shutdown");
        server_thread.join().expect("dev server thread panicked");
    }

    #[test]
    fn non_privileged_mutations_rejected() {
        let mut engine = DevEngine::new();
        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr();
        let mut peer_backing = RingBacking::new();
        let (_prod, cons) = peer_backing.split();
        let srv_slab = unsafe {
            SlabView::new(slab_base, SLAB_SLOT, SLAB_GEN, SLAB_SLOT_SIZE, SLAB_SLOT_COUNT)
        };
        let mut server = RpcServer::new(cons, srv_slab, CapId::INVALID, 1);

        for op in [
            dev_op::DETACH_DEVICE,
            dev_op::UNBIND_DRIVER,
            dev_op::SHUTDOWN,
        ] {
            let sqe = Sqe {
                opcode: op,
                user_data: 1,
                ..Sqe::default()
            };
            let act = engine.handle_sqe(&mut server, &sqe, errno::OK, false, 0);
            match act {
                ServerAction::Reply(cqe) => assert_eq!(cqe.result, errno::ERR_PERM),
                ServerAction::Shutdown(_) => panic!("non-privileged must not shutdown"),
            }
        }
    }
}
