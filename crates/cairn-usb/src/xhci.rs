//! Pure `#![no_std]` xHCI 1.2 register definitions, TRB builders & event parsers,
//! 32/64-byte context layouts, ERST, and `TrbRing` / `EventRing` state machines.

use core::mem::{align_of, offset_of, size_of};
use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};

/// PCI Class Code for Serial Bus Controller (`0x0C`).
pub const XHCI_PCI_CLASS: u8 = 0x0C;
/// PCI Subclass Code for USB Controller (`0x03`).
pub const XHCI_PCI_SUBCLASS: u8 = 0x03;
/// PCI Programming Interface for xHCI (`0x30`).
pub const XHCI_PCI_PROG_IF: u8 = 0x30;
/// Packed `(class << 16) | (subclass << 8) | prog_if` returned by `OP_PCI_ENUM_INFO` (`0x0C0330`).
pub const XHCI_PCI_PACKED_CLASS: u64 = ((XHCI_PCI_CLASS as u64) << 16)
    | ((XHCI_PCI_SUBCLASS as u64) << 8)
    | (XHCI_PCI_PROG_IF as u64);

/// Returns `true` if a packed `OP_PCI_ENUM_INFO` `aux64` class triple matches PCIe xHCI (`0x0C:0x03:0x30`).
#[inline]
pub const fn is_xhci_pci_class(packed_class: u64) -> bool {
    (packed_class & 0x00FF_FFFF) == XHCI_PCI_PACKED_CLASS
}

// ============================================================================
// Architecture-specific DMA memory barriers (mirrors cairn-nvme / cairn-virtio)
// ============================================================================

/// Orders prior TRB / DMA buffer stores before subsequent cycle-bit toggle or doorbell MMIO writes.
#[inline(always)]
pub fn dma_wmb() {
    compiler_fence(Ordering::Release);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb oshst", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("fence ow, ow", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("sfence", options(nostack, preserves_flags));
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )))]
    core::sync::atomic::fence(Ordering::Release);
}

/// Orders Event Ring cycle-bit observation before reading TRB fields or DMA bounce buffers.
#[inline(always)]
pub fn dma_rmb() {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb oshld", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("fence ir, ir", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("lfence", options(nostack, preserves_flags));
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )))]
    core::sync::atomic::fence(Ordering::Acquire);
    compiler_fence(Ordering::Acquire);
}

/// Full memory and MMIO ordering barrier for xHCI register state transitions.
#[inline(always)]
pub fn dma_mb() {
    compiler_fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("fence iorw, iorw", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mfence", options(nostack, preserves_flags));
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )))]
    core::sync::atomic::fence(Ordering::SeqCst);
    compiler_fence(Ordering::SeqCst);
}

// ============================================================================
// xHCI 1.2 Register Offsets & Bitfields
// ============================================================================

/// Capability register offsets from BAR0 (xHCI 1.2 §5.3).
pub mod cap_reg {
    /// Capability Register Length (`u8`) + Reserved (`u8`) + Interface Version (`u16`).
    pub const CAPLENGTH: usize = 0x00;
    /// Host Controller Interface Version Number (`u16`, e.g., `0x0100` / `0x0120`).
    pub const HCIVERSION: usize = 0x02;
    /// Structural Parameters 1 (`MaxSlots`, `MaxIntrs`, `MaxPorts`).
    pub const HCSPARAMS1: usize = 0x04;
    /// Structural Parameters 2 (`IST`, `ERSTMax`, `MaxScratchpadBufs`).
    pub const HCSPARAMS2: usize = 0x08;
    /// Structural Parameters 3 (`U1/U2 Device Exit Latency`).
    pub const HCSPARAMS3: usize = 0x0C;
    /// Capability Parameters 1 (`AC64`, `CSZ`, `xECP`).
    pub const HCCPARAMS1: usize = 0x10;
    /// Doorbell Offset (bits 31:2, 4-byte aligned).
    pub const DBOFF: usize = 0x14;
    /// Runtime Register Space Offset (bits 31:5, 32-byte aligned).
    pub const RTSOFF: usize = 0x18;
    /// Capability Parameters 2.
    pub const HCCPARAMS2: usize = 0x1C;
}

/// Operational register offsets from `BAR0 + CAPLENGTH` (xHCI 1.2 §5.4).
pub mod op_reg {
    /// USB Command (`u32`).
    pub const USBCMD: usize = 0x00;
    /// USB Status (`u32`).
    pub const USBSTS: usize = 0x04;
    /// Page Size (`u32`, bit 0 = 4 KiB).
    pub const PAGESIZE: usize = 0x08;
    /// Device Notification Control (`u32`).
    pub const DNCTRL: usize = 0x14;
    /// Command Ring Control Register (`u64`).
    pub const CRCR: usize = 0x18;
    /// Device Context Base Address Array Pointer (`u64`).
    pub const DCBAAP: usize = 0x30;
    /// Configure Register (`u32`, `MaxSlotsEn` in bits 7:0).
    pub const CONFIG: usize = 0x38;
    /// Port Register Set base (`PORTSC` for 1-based port 1).
    pub const PORTSC_BASE: usize = 0x400;
    /// Stride in bytes between consecutive Port Register Sets.
    pub const PORT_STRIDE: usize = 0x10;

    /// Returns the operational offset of `PORTSC` for 1-based root hub port `port_id`.
    #[inline]
    pub const fn portsc(port_id: u8) -> usize {
        PORTSC_BASE + ((port_id.saturating_sub(1) as usize) * PORT_STRIDE)
    }

    /// Returns the operational offset of `PORTPMSC` for 1-based root hub port `port_id`.
    #[inline]
    pub const fn portpmsc(port_id: u8) -> usize {
        portsc(port_id) + 0x04
    }

    /// Returns the operational offset of `PORTLI` for 1-based root hub port `port_id`.
    #[inline]
    pub const fn portli(port_id: u8) -> usize {
        portsc(port_id) + 0x08
    }
}

/// `USBCMD` register bitfields (xHCI 1.2 §5.4.1).
pub mod usbcmd {
    /// Run/Stop (`1` = Run, `0` = Stop).
    pub const RS: u32 = 1 << 0;
    /// Host Controller Reset (self-clearing).
    pub const HCRST: u32 = 1 << 1;
    /// Interrupter Enable.
    pub const INTE: u32 = 1 << 2;
    /// Host System Error Enable.
    pub const HSEE: u32 = 1 << 3;
}

/// `USBSTS` register bitfields (xHCI 1.2 §5.4.2).
pub mod usbsts {
    /// Host Controller Halted (`1` when halted).
    pub const HCH: u32 = 1 << 0;
    /// Host System Error (RW1C).
    pub const HSE: u32 = 1 << 2;
    /// Event Interrupt (RW1C).
    pub const EINT: u32 = 1 << 3;
    /// Port Change Detect (RW1C).
    pub const PCD: u32 = 1 << 4;
    /// Controller Not Ready (`1` during reset/init; wait until `0`).
    pub const CNR: u32 = 1 << 11;
}

/// `CRCR` register bitfields (xHCI 1.2 §5.4.5).
pub mod crcr {
    /// Ring Cycle State (initial PCS for Command Ring).
    pub const RCS: u64 = 1 << 0;
    /// Command Stop.
    pub const CS: u64 = 1 << 1;
    /// Command Abort.
    pub const CA: u64 = 1 << 2;
    /// Command Ring Running (RO).
    pub const CRR: u64 = 1 << 3;
    /// Command Ring Pointer mask (64-byte aligned).
    pub const PTR_MASK: u64 = !0x3F;
}

/// `PORTSC` register bitfields (xHCI 1.2 §5.4.8).
pub mod portsc {
    /// Current Connect Status (RO).
    pub const CCS: u32 = 1 << 0;
    /// Port Enabled/Disabled (RW1CS — writing 1 disables port!).
    pub const PED: u32 = 1 << 1;
    /// Over-current Active (RO).
    pub const OCA: u32 = 1 << 3;
    /// Port Reset (RW1S — write 1 to initiate USB2 reset).
    pub const PR: u32 = 1 << 4;
    /// Port Link State mask (bits 8:5).
    pub const PLS_MASK: u32 = 0xF << 5;
    /// Port Power (RWS).
    pub const PP: u32 = 1 << 9;
    /// Port Speed bit shift (bits 13:10).
    pub const SPEED_SHIFT: u32 = 10;
    /// Port Speed mask (bits 13:10).
    pub const SPEED_MASK: u32 = 0xF << 10;
    /// Port Link State Write Strobe.
    pub const LWS: u32 = 1 << 16;
    /// Connect Status Change (RW1C).
    pub const CSC: u32 = 1 << 17;
    /// Port Enabled/Disabled Change (RW1C).
    pub const PEC: u32 = 1 << 18;
    /// Warm Port Reset Change (RW1C).
    pub const WRC: u32 = 1 << 19;
    /// Over-current Change (RW1C).
    pub const OCC: u32 = 1 << 20;
    /// Port Reset Change (RW1C).
    pub const PRC: u32 = 1 << 21;
    /// Port Link State Change (RW1C).
    pub const PLC: u32 = 1 << 22;
    /// Port Config Error Change (RW1C).
    pub const CEC: u32 = 1 << 23;
    /// Cold Attach Status (RO).
    pub const CAS: u32 = 1 << 24;
    /// Wake on Connect Enable (RWS).
    pub const WCE: u32 = 1 << 25;
    /// Wake on Disconnect Enable (RWS).
    pub const WDE: u32 = 1 << 26;
    /// Wake on Over-current Enable (RWS).
    pub const WOE: u32 = 1 << 27;
    /// Device Removable (RO).
    pub const DR: u32 = 1 << 30;
    /// Warm Port Reset (RW1S).
    pub const WPR: u32 = 1 << 31;

    /// All RW1C status-change bits in `PORTSC`.
    pub const CHANGE_BITS: u32 = CSC | PEC | WRC | OCC | PRC | PLC | CEC;

    /// Safe RWS bits to preserve when writing `PORTSC` (excludes RW1CS `PED` and RW1C change bits).
    pub const PRESERVE_MASK: u32 = PP | WCE | WDE | WOE;

    /// Extracts the 4-bit Port Speed ID from a `PORTSC` value.
    #[inline]
    pub const fn speed(val: u32) -> u8 {
        ((val & SPEED_MASK) >> SPEED_SHIFT) as u8
    }

    /// Builds a `PORTSC` write value that preserves `PP`/wake enables while clearing `clear_bits`
    /// and never setting `PED` (RW1CS) or unintended change bits.
    #[inline]
    pub const fn write_clear(current: u32, clear_bits: u32) -> u32 {
        (current & PRESERVE_MASK) | (clear_bits & CHANGE_BITS)
    }

    /// Builds a `PORTSC` write value that preserves `PP`/wake enables and asserts `PR` (Port Reset).
    #[inline]
    pub const fn write_reset(current: u32) -> u32 {
        (current & PRESERVE_MASK) | PR
    }
}

/// Standard xHCI Port Speed IDs (`PORTSC.SPEED`, xHCI 1.2 Table 7-13).
pub mod port_speed {
    pub const FULL: u8 = 1;
    pub const LOW: u8 = 2;
    pub const HIGH: u8 = 3;
    pub const SUPER: u8 = 4;
    pub const SUPER_PLUS: u8 = 5;

    /// Default initial Control EP0 Max Packet Size before reading the Device Descriptor.
    #[inline]
    pub const fn default_ep0_mps(speed: u8) -> u16 {
        match speed {
            LOW | FULL => 8,
            HIGH => 64,
            SUPER | SUPER_PLUS => 512,
            _ => 8,
        }
    }

    /// Returns `true` for USB 3.x SuperSpeed / SuperSpeedPlus ports.
    #[inline]
    pub const fn is_superspeed(speed: u8) -> bool {
        speed == SUPER || speed == SUPER_PLUS
    }
}

/// Runtime register offsets from `BAR0 + (RTSOFF & !0x1F)` (xHCI 1.2 §5.5).
pub mod rt_reg {
    /// Microframe Index (`u32`).
    pub const MFINDEX: usize = 0x00;
    /// Base offset of Interrupter Register Set 0.
    pub const IR_BASE: usize = 0x20;
    /// Stride in bytes between Interrupter Register Sets.
    pub const IR_STRIDE: usize = 0x20;

    /// Interrupter Management Register (`u32`).
    pub const IR_IMAN: usize = 0x00;
    /// Interrupter Moderation Register (`u32`).
    pub const IR_IMOD: usize = 0x04;
    /// Event Ring Segment Table Size Register (`u32`, bits 15:0).
    pub const IR_ERSTSZ: usize = 0x08;
    /// Event Ring Segment Table Base Address Register (`u64`).
    pub const IR_ERSTBA: usize = 0x10;
    /// Event Ring Dequeue Pointer Register (`u64`).
    pub const IR_ERDP: usize = 0x18;

    /// `IMAN` Interrupt Pending (RW1C).
    pub const IMAN_IP: u32 = 1 << 0;
    /// `IMAN` Interrupt Enable.
    pub const IMAN_IE: u32 = 1 << 1;

    /// `ERDP` Event Handler Busy (RW1C).
    pub const ERDP_EHB: u64 = 1 << 3;
    /// `ERDP` Dequeue Pointer mask (16-byte aligned).
    pub const ERDP_PTR_MASK: u64 = !0xF;

    /// Returns the runtime register offset for interrupter `intr` and register `reg`.
    #[inline]
    pub const fn interrupter_reg(intr: usize, reg: usize) -> usize {
        IR_BASE + intr * IR_STRIDE + reg
    }
}

/// Doorbell register offset helper (xHCI 1.2 §5.6).
///
/// `slot_id == 0` targets the Host Controller Command Ring (`target = 0`);
/// `slot_id >= 1` targets Device Context Index `dci` (`1..=31`).
#[inline]
pub const fn doorbell_offset(dboff: u32, slot_id: u8) -> usize {
    ((dboff & !0x3) as usize) + (slot_id as usize) * 4
}

/// Computes the xHCI Device Context Index (`DCI`, `1..=31`) from a USB endpoint address.
///
/// - EP0 (`0x00` / `0x80`) -> `1`
/// - EP `n` OUT (`n` in `1..=15`) -> `2 * n`
/// - EP `n` IN (`0x80 | n`, `n` in `1..=15`) -> `2 * n + 1`
#[inline]
pub const fn dci_from_ep_addr(ep_addr: u8) -> u8 {
    let ep_num = ep_addr & 0x0F;
    if ep_num == 0 {
        1
    } else if (ep_addr & 0x80) != 0 {
        ep_num * 2 + 1
    } else {
        ep_num * 2
    }
}

/// Decoded xHCI Capability Registers snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapRegs {
    pub cap_length: u8,
    pub hci_version: u16,
    pub hcsparams1: u32,
    pub hcsparams2: u32,
    pub hcsparams3: u32,
    pub hccparams1: u32,
    pub dboff: u32,
    pub rtsoff: u32,
}

impl CapRegs {
    /// Reads all xHCI Capability Registers from a mapped BAR0 base address.
    ///
    /// # Safety
    /// `bar0` must point to a valid mapped xHCI BAR0 MMIO region of at least `0x20` bytes.
    pub unsafe fn read_from_mmio(bar0: *const u8) -> Self {
        let cap_ver = unsafe { ptr::read_volatile(bar0.add(cap_reg::CAPLENGTH) as *const u32) };
        let cap_length = (cap_ver & 0xFF) as u8;
        let hci_version = ((cap_ver >> 16) & 0xFFFF) as u16;
        let hcsparams1 =
            unsafe { ptr::read_volatile(bar0.add(cap_reg::HCSPARAMS1) as *const u32) };
        let hcsparams2 =
            unsafe { ptr::read_volatile(bar0.add(cap_reg::HCSPARAMS2) as *const u32) };
        let hcsparams3 =
            unsafe { ptr::read_volatile(bar0.add(cap_reg::HCSPARAMS3) as *const u32) };
        let hccparams1 =
            unsafe { ptr::read_volatile(bar0.add(cap_reg::HCCPARAMS1) as *const u32) };
        let dboff = unsafe { ptr::read_volatile(bar0.add(cap_reg::DBOFF) as *const u32) };
        let rtsoff = unsafe { ptr::read_volatile(bar0.add(cap_reg::RTSOFF) as *const u32) };
        Self {
            cap_length,
            hci_version,
            hcsparams1,
            hcsparams2,
            hcsparams3,
            hccparams1,
            dboff,
            rtsoff,
        }
    }

    /// Maximum Device Slots supported (`HCSPARAMS1[7:0]`).
    #[inline]
    pub const fn max_slots(&self) -> u8 {
        (self.hcsparams1 & 0xFF) as u8
    }

    /// Maximum Interrupters supported (`HCSPARAMS1[18:8]`).
    #[inline]
    pub const fn max_intrs(&self) -> u16 {
        ((self.hcsparams1 >> 8) & 0x7FF) as u16
    }

    /// Maximum Root Hub Ports (`HCSPARAMS1[31:24]`).
    #[inline]
    pub const fn max_ports(&self) -> u8 {
        ((self.hcsparams1 >> 24) & 0xFF) as u8
    }

    /// Event Ring Segment Table Max (`2^(ERSTMax)` segments).
    #[inline]
    pub const fn erst_max_entries(&self) -> usize {
        1usize << (((self.hcsparams2 >> 4) & 0xF) as usize)
    }

    /// Maximum Scratchpad Buffers required by the controller (`HCSPARAMS2[25:21] << 5 | [31:27]`).
    #[inline]
    pub const fn max_scratchpad_bufs(&self) -> u16 {
        let hi = (self.hcsparams2 >> 21) & 0x1F;
        let lo = (self.hcsparams2 >> 27) & 0x1F;
        ((hi << 5) | lo) as u16
    }

    /// `true` if 64-bit addressing is supported (`HCCPARAMS1.AC64`).
    #[inline]
    pub const fn ac64(&self) -> bool {
        (self.hccparams1 & (1 << 0)) != 0
    }

    /// `true` if the controller uses 64-byte context structures (`HCCPARAMS1.CSZ == 1`),
    /// `false` for 32-byte context structures.
    #[inline]
    pub const fn context_size_64(&self) -> bool {
        (self.hccparams1 & (1 << 2)) != 0
    }

    /// Context entry stride in bytes (`64` when `CSZ == 1`, `32` when `CSZ == 0`).
    #[inline]
    pub const fn context_size_bytes(&self) -> usize {
        if self.context_size_64() { 64 } else { 32 }
    }

    /// Byte offset of the xHCI Extended Capabilities list from BAR0 (`0` if absent).
    #[inline]
    pub const fn xecp_offset_bytes(&self) -> usize {
        (((self.hccparams1 >> 16) & 0xFFFF) as usize) << 2
    }

    /// Byte offset of Operational Registers from BAR0.
    #[inline]
    pub const fn op_offset(&self) -> usize {
        self.cap_length as usize
    }

    /// Byte offset of Runtime Registers from BAR0 (32-byte aligned).
    #[inline]
    pub const fn rt_offset(&self) -> usize {
        (self.rtsoff & !0x1F) as usize
    }

    /// Byte offset of Doorbell Array from BAR0 (4-byte aligned).
    #[inline]
    pub const fn db_offset(&self) -> usize {
        (self.dboff & !0x3) as usize
    }
}

/// Extended Capability ID for USB Legacy Support (`USBLEGSUP`, xHCI 1.2 §7.1).
pub const XECP_ID_LEGACY_SUPPORT: u8 = 1;
/// `USBLEGSUP` HC BIOS Owned Semaphore bit (bit 16).
pub const USBLEGSUP_BIOS_OWNED: u32 = 1 << 16;
/// `USBLEGSUP` HC OS Owned Semaphore bit (bit 24).
pub const USBLEGSUP_OS_OWNED: u32 = 1 << 24;

// ============================================================================
// Transfer Request Blocks (TRBs) & Event Parsing (xHCI 1.2 §6.4)
// ============================================================================

/// xHCI TRB Type codes (`control[15:10]`, xHCI 1.2 Table 6-91).
pub mod trb_type {
    pub const NORMAL: u8 = 1;
    pub const SETUP_STAGE: u8 = 2;
    pub const DATA_STAGE: u8 = 3;
    pub const STATUS_STAGE: u8 = 4;
    pub const ISOCH: u8 = 5;
    pub const LINK: u8 = 6;
    pub const EVENT_DATA: u8 = 7;
    pub const NOOP_TRANSFER: u8 = 8;

    pub const ENABLE_SLOT: u8 = 9;
    pub const DISABLE_SLOT: u8 = 10;
    pub const ADDRESS_DEVICE: u8 = 11;
    pub const CONFIGURE_ENDPOINT: u8 = 12;
    pub const EVALUATE_CONTEXT: u8 = 13;
    pub const RESET_ENDPOINT: u8 = 14;
    pub const STOP_ENDPOINT: u8 = 15;
    pub const SET_TR_DEQUEUE: u8 = 16;
    pub const RESET_DEVICE: u8 = 17;
    pub const NOOP_CMD: u8 = 23;

    pub const TRANSFER_EVENT: u8 = 32;
    pub const COMMAND_COMPLETION: u8 = 33;
    pub const PORT_STATUS_CHANGE: u8 = 34;
    pub const BANDWIDTH_REQUEST: u8 = 35;
    pub const DOORBELL_EVENT: u8 = 36;
    pub const HOST_CONTROLLER_EVENT: u8 = 37;
    pub const DEVICE_NOTIFICATION: u8 = 38;
    pub const MFINDEX_WRAP: u8 = 39;
}

/// xHCI TRB Completion Codes (`status[31:24]`, xHCI 1.2 Table 6-90).
pub mod cc {
    pub const INVALID: u8 = 0;
    pub const SUCCESS: u8 = 1;
    pub const DATA_BUFFER_ERROR: u8 = 2;
    pub const BABBLE_DETECTED: u8 = 3;
    pub const USB_TRANSACTION_ERROR: u8 = 4;
    pub const TRB_ERROR: u8 = 5;
    pub const STALL_ERROR: u8 = 6;
    pub const RESOURCE_ERROR: u8 = 7;
    pub const BANDWIDTH_ERROR: u8 = 8;
    pub const NO_SLOTS_AVAILABLE: u8 = 9;
    pub const INVALID_STREAM_TYPE: u8 = 10;
    pub const SLOT_NOT_ENABLED: u8 = 11;
    pub const ENDPOINT_NOT_ENABLED: u8 = 12;
    pub const SHORT_PACKET: u8 = 13;
    pub const RING_UNDERRUN: u8 = 14;
    pub const RING_OVERRUN: u8 = 15;
    pub const PARAMETER_ERROR: u8 = 17;
    pub const CONTEXT_STATE_ERROR: u8 = 19;
    pub const EVENT_RING_FULL: u8 = 21;
    pub const COMMAND_RING_STOPPED: u8 = 24;
    pub const COMMAND_ABORTED: u8 = 25;
    pub const STOPPED: u8 = 26;
    pub const STOPPED_LENGTH_INVALID: u8 = 27;
    pub const STOPPED_SHORT_PACKET: u8 = 28;
}

/// Setup Stage Transfer Type (`TRT`, bits 17:16 of Setup Stage TRB control).
pub mod setup_trt {
    pub const NO_DATA: u8 = 0;
    pub const OUT_DATA: u8 = 2;
    pub const IN_DATA: u8 = 3;
}

const TRB_CYCLE_BIT: u32 = 1 << 0;
const TRB_LINK_TC: u32 = 1 << 1;
const TRB_ISP: u32 = 1 << 2;
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;
const TRB_BSR_OR_DC: u32 = 1 << 9;
const TRB_DIR_IN: u32 = 1 << 16;

/// Standard 16-byte xHCI Transfer Request Block (xHCI 1.2 §6.4).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trb {
    /// Parameter field (data buffer / ring / context IOVA or 8-byte immediate setup packet).
    pub param: u64,
    /// Status field (transfer length, interrupter target, or event completion code).
    pub status: u32,
    /// Control field (cycle bit, flags, TRB type, slot/endpoint IDs).
    pub control: u32,
}

const _: () = {
    assert!(size_of::<Trb>() == 16);
    assert!(align_of::<Trb>() == 16);
    assert!(offset_of!(Trb, param) == 0);
    assert!(offset_of!(Trb, status) == 8);
    assert!(offset_of!(Trb, control) == 12);
};

impl Trb {
    /// Constructs a raw [`Trb`] with explicit fields.
    #[inline]
    pub const fn raw(param: u64, status: u32, control: u32) -> Self {
        Self {
            param,
            status,
            control,
        }
    }

    /// Returns the TRB Cycle bit (`control & 1 != 0`).
    #[inline]
    pub const fn cycle(&self) -> bool {
        (self.control & TRB_CYCLE_BIT) != 0
    }

    /// Returns a copy of this TRB with its Cycle bit set to `cycle`.
    #[inline]
    pub const fn with_cycle(mut self, cycle: bool) -> Self {
        if cycle {
            self.control |= TRB_CYCLE_BIT;
        } else {
            self.control &= !TRB_CYCLE_BIT;
        }
        self
    }

    /// Extracts the 6-bit TRB Type (`control[15:10]`).
    #[inline]
    pub const fn trb_type(&self) -> u8 {
        ((self.control >> 10) & 0x3F) as u8
    }

    /// Builds a Normal Transfer TRB (type `1`) for Bulk or Interrupt endpoints.
    #[inline]
    pub const fn normal(buf_iova: u64, transfer_len: u32, ioc: bool, isp: bool) -> Self {
        let mut control = (trb_type::NORMAL as u32) << 10;
        if ioc {
            control |= TRB_IOC;
        }
        if isp {
            control |= TRB_ISP;
        }
        Self {
            param: buf_iova,
            status: transfer_len & 0x1_FFFF,
            control,
        }
    }

    /// Builds a Control Setup Stage TRB (type `2`, `IDT = 1`, length = 8).
    #[inline]
    pub const fn setup_stage(setup_packet_le: u64, trt: u8) -> Self {
        let control = ((trb_type::SETUP_STAGE as u32) << 10)
            | TRB_IDT
            | (((trt as u32) & 0x3) << 16);
        Self {
            param: setup_packet_le,
            status: 8,
            control,
        }
    }

    /// Builds a Control Data Stage TRB (type `3`).
    #[inline]
    pub const fn data_stage(buf_iova: u64, transfer_len: u32, dir_in: bool, ioc: bool) -> Self {
        Self::data_stage_with_isp(buf_iova, transfer_len, dir_in, ioc, false)
    }

    /// Builds a Control Data Stage TRB (type `3`) with optional Interrupt on Short Packet (`ISP`).
    #[inline]
    pub const fn data_stage_with_isp(
        buf_iova: u64,
        transfer_len: u32,
        dir_in: bool,
        ioc: bool,
        isp: bool,
    ) -> Self {
        let mut control = (trb_type::DATA_STAGE as u32) << 10;
        if dir_in {
            control |= TRB_DIR_IN;
        }
        if ioc {
            control |= TRB_IOC;
        }
        if isp {
            control |= TRB_ISP;
        }
        Self {
            param: buf_iova,
            status: transfer_len & 0x1_FFFF,
            control,
        }
    }

    /// Builds a Control Status Stage TRB (type `4`).
    #[inline]
    pub const fn status_stage(dir_in: bool, ioc: bool) -> Self {
        let mut control = (trb_type::STATUS_STAGE as u32) << 10;
        if dir_in {
            control |= TRB_DIR_IN;
        }
        if ioc {
            control |= TRB_IOC;
        }
        Self {
            param: 0,
            status: 0,
            control,
        }
    }

    /// Builds a Link TRB (type `6`) pointing to `next_ring_iova` with optional Toggle Cycle (`TC`).
    #[inline]
    pub const fn link(next_ring_iova: u64, toggle_cycle: bool) -> Self {
        let mut control = (trb_type::LINK as u32) << 10;
        if toggle_cycle {
            control |= TRB_LINK_TC;
        }
        Self {
            param: next_ring_iova & !0xF,
            status: 0,
            control,
        }
    }

    /// Builds an Enable Slot Command TRB (type `9`).
    #[inline]
    pub const fn enable_slot(slot_type: u8) -> Self {
        let control =
            ((trb_type::ENABLE_SLOT as u32) << 10) | (((slot_type as u32) & 0x1F) << 16);
        Self {
            param: 0,
            status: 0,
            control,
        }
    }

    /// Builds a Disable Slot Command TRB (type `10`).
    #[inline]
    pub const fn disable_slot(slot_id: u8) -> Self {
        let control = ((trb_type::DISABLE_SLOT as u32) << 10) | ((slot_id as u32) << 24);
        Self {
            param: 0,
            status: 0,
            control,
        }
    }

    /// Builds an Address Device Command TRB (type `11`).
    #[inline]
    pub const fn address_device(input_ctx_iova: u64, slot_id: u8, block_set_address: bool) -> Self {
        let mut control = ((trb_type::ADDRESS_DEVICE as u32) << 10) | ((slot_id as u32) << 24);
        if block_set_address {
            control |= TRB_BSR_OR_DC;
        }
        Self {
            param: input_ctx_iova & !0xF,
            status: 0,
            control,
        }
    }

    /// Builds a Configure Endpoint Command TRB (type `12`).
    #[inline]
    pub const fn configure_endpoint(input_ctx_iova: u64, slot_id: u8, deconfigure: bool) -> Self {
        let mut control =
            ((trb_type::CONFIGURE_ENDPOINT as u32) << 10) | ((slot_id as u32) << 24);
        if deconfigure {
            control |= TRB_BSR_OR_DC;
        }
        Self {
            param: input_ctx_iova & !0xF,
            status: 0,
            control,
        }
    }

    /// Builds an Evaluate Context Command TRB (type `13`).
    #[inline]
    pub const fn evaluate_context(input_ctx_iova: u64, slot_id: u8) -> Self {
        let control = ((trb_type::EVALUATE_CONTEXT as u32) << 10) | ((slot_id as u32) << 24);
        Self {
            param: input_ctx_iova & !0xF,
            status: 0,
            control,
        }
    }

    /// Builds a Reset Endpoint Command TRB (type `14`).
    #[inline]
    pub const fn reset_endpoint(slot_id: u8, ep_dci: u8) -> Self {
        let control = ((trb_type::RESET_ENDPOINT as u32) << 10)
            | (((ep_dci as u32) & 0x1F) << 16)
            | ((slot_id as u32) << 24);
        Self {
            param: 0,
            status: 0,
            control,
        }
    }

    /// Builds a Stop Endpoint Command TRB (type `15`).
    #[inline]
    pub const fn stop_endpoint(slot_id: u8, ep_dci: u8, suspend: bool) -> Self {
        let mut control = ((trb_type::STOP_ENDPOINT as u32) << 10)
            | (((ep_dci as u32) & 0x1F) << 16)
            | ((slot_id as u32) << 24);
        if suspend {
            control |= 1 << 23;
        }
        Self {
            param: 0,
            status: 0,
            control,
        }
    }

    /// Builds a Set TR Dequeue Pointer Command TRB (type `16`).
    #[inline]
    pub const fn set_tr_dequeue(slot_id: u8, ep_dci: u8, dequeue_iova: u64, dcs: bool) -> Self {
        let control = ((trb_type::SET_TR_DEQUEUE as u32) << 10)
            | (((ep_dci as u32) & 0x1F) << 16)
            | ((slot_id as u32) << 24);
        Self {
            param: (dequeue_iova & !0xF) | (dcs as u64),
            status: 0,
            control,
        }
    }

    /// Builds a No-Op Command TRB (type `23`).
    #[inline]
    pub const fn noop_cmd() -> Self {
        Self {
            param: 0,
            status: 0,
            control: (trb_type::NOOP_CMD as u32) << 10,
        }
    }

    /// Decodes an Event Ring TRB into a typed [`XhciEvent`].
    #[inline]
    pub const fn parse_event(&self) -> XhciEvent {
        let ty = self.trb_type();
        let completion_code = ((self.status >> 24) & 0xFF) as u8;
        match ty {
            trb_type::TRANSFER_EVENT => XhciEvent::TransferEvent(TransferEvent {
                trb_ptr: self.param,
                residual_len: self.status & 0x00FF_FFFF,
                completion_code,
                event_data: (self.control & (1 << 2)) != 0,
                ep_id: ((self.control >> 16) & 0x1F) as u8,
                slot_id: ((self.control >> 24) & 0xFF) as u8,
            }),
            trb_type::COMMAND_COMPLETION => XhciEvent::CommandCompletion(CommandCompletion {
                trb_ptr: self.param,
                param: self.status & 0x00FF_FFFF,
                completion_code,
                slot_id: ((self.control >> 24) & 0xFF) as u8,
            }),
            trb_type::PORT_STATUS_CHANGE => XhciEvent::PortStatusChange(PortStatusChange {
                port_id: ((self.param >> 24) & 0xFF) as u8,
                completion_code,
            }),
            _ => XhciEvent::Other {
                trb_type: ty,
                completion_code,
                trb: *self,
            },
        }
    }
}

/// Decoded Transfer Event TRB (type `32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferEvent {
    pub trb_ptr: u64,
    pub residual_len: u32,
    pub completion_code: u8,
    pub event_data: bool,
    pub ep_id: u8,
    pub slot_id: u8,
}

impl TransferEvent {
    /// Returns `true` if the transfer succeeded (`SUCCESS` or `SHORT_PACKET`).
    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.completion_code == cc::SUCCESS || self.completion_code == cc::SHORT_PACKET
    }
}

/// Decoded Command Completion Event TRB (type `33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandCompletion {
    pub trb_ptr: u64,
    pub param: u32,
    pub completion_code: u8,
    pub slot_id: u8,
}

impl CommandCompletion {
    /// Returns `true` if the command completed with `cc::SUCCESS`.
    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.completion_code == cc::SUCCESS
    }
}

/// Decoded Port Status Change Event TRB (type `34`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortStatusChange {
    /// 1-based Root Hub Port Number.
    pub port_id: u8,
    pub completion_code: u8,
}

/// Typed Event Ring event produced by [`Trb::parse_event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XhciEvent {
    TransferEvent(TransferEvent),
    CommandCompletion(CommandCompletion),
    PortStatusChange(PortStatusChange),
    Other {
        trb_type: u8,
        completion_code: u8,
        trb: Trb,
    },
}

// ============================================================================
// ERST, Input Control Context, Slot Context, Endpoint Context (xHCI 1.2 §6.2/6.5)
// ============================================================================

/// Event Ring Segment Table Entry (16 bytes, xHCI 1.2 §6.5).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ErstEntry {
    /// 64-byte aligned IOVA of the Event Ring segment.
    pub base_addr: u64,
    /// Number of TRBs in this segment (`16..=4096`).
    pub ring_segment_size: u32,
    /// Reserved (must be zero).
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<ErstEntry>() == 16);
    assert!(offset_of!(ErstEntry, base_addr) == 0);
    assert!(offset_of!(ErstEntry, ring_segment_size) == 8);
    assert!(offset_of!(ErstEntry, reserved) == 12);
};

impl ErstEntry {
    /// Constructs a new [`ErstEntry`].
    #[inline]
    pub const fn new(base_addr: u64, trb_count: u16) -> Self {
        Self {
            base_addr: base_addr & !0x3F,
            ring_segment_size: trb_count as u32,
            reserved: 0,
        }
    }
}

/// Input Control Context (32-byte base structure, xHCI 1.2 §6.2.5.1).
///
/// When `HCCPARAMS1.CSZ == 1`, the controller advances each context slot by 64 bytes
/// (32-byte structure followed by 32 zero-padded bytes); use [`input_ctx_slot_offset`]
/// and [`input_ctx_ep_offset`] to compute exact byte offsets for both `CSZ = 0` and `CSZ = 1`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputControlContext {
    /// Drop Context flags (`D2..D31`; bits 0 and 1 are reserved/0).
    pub drop_flags: u32,
    /// Add Context flags (`A0..A31`: bit 0 = Slot Context, bit `dci` = Endpoint `dci`).
    pub add_flags: u32,
    pub reserved: [u32; 5],
    /// Configuration Value [7:0], Interface Number [15:8], Alternate Setting [23:16].
    pub config_iface_alt: u32,
}

const _: () = {
    assert!(size_of::<InputControlContext>() == 32);
    assert!(offset_of!(InputControlContext, drop_flags) == 0);
    assert!(offset_of!(InputControlContext, add_flags) == 4);
    assert!(offset_of!(InputControlContext, config_iface_alt) == 28);
};

impl InputControlContext {
    /// Constructs an [`InputControlContext`] adding Slot (`A0`) and EP0 (`A1`).
    #[inline]
    pub const fn for_address_device() -> Self {
        Self {
            drop_flags: 0,
            add_flags: (1 << 0) | (1 << 1),
            reserved: [0; 5],
            config_iface_alt: 0,
        }
    }

    /// Constructs an [`InputControlContext`] with explicit `drop_flags` and `add_flags`.
    #[inline]
    pub const fn new(drop_flags: u32, add_flags: u32) -> Self {
        Self {
            drop_flags: drop_flags & !0x3,
            add_flags,
            reserved: [0; 5],
            config_iface_alt: 0,
        }
    }
}

/// Slot Context (32-byte base structure, xHCI 1.2 §6.2.2).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotContext {
    pub dw: [u32; 8],
}

const _: () = {
    assert!(size_of::<SlotContext>() == 32);
};

impl SlotContext {
    /// Builds a root-hub Slot Context for `Address Device` / `Configure Endpoint`.
    #[inline]
    pub const fn new_root_device(
        route_string: u32,
        speed: u8,
        context_entries: u8,
        root_hub_port: u8,
        interrupter_target: u16,
    ) -> Self {
        let dw0 = (route_string & 0x000F_FFFF)
            | (((speed as u32) & 0xF) << 20)
            | (((context_entries as u32) & 0x1F) << 27);
        let dw1 = ((root_hub_port as u32) & 0xFF) << 16;
        let dw2 = ((interrupter_target as u32) & 0x3FF) << 22;
        Self {
            dw: [dw0, dw1, dw2, 0, 0, 0, 0, 0],
        }
    }

    /// Updates `Context Entries` (`dw[0][31:27]`) to `entries`.
    #[inline]
    pub fn set_context_entries(&mut self, entries: u8) {
        self.dw[0] = (self.dw[0] & !(0x1F << 27)) | (((entries as u32) & 0x1F) << 27);
    }

    /// Returns `Context Entries` (`dw[0][31:27]`).
    #[inline]
    pub const fn context_entries(&self) -> u8 {
        ((self.dw[0] >> 27) & 0x1F) as u8
    }

    /// Returns the encoded Port Speed ID (`dw[0][23:20]`).
    #[inline]
    pub const fn speed(&self) -> u8 {
        ((self.dw[0] >> 20) & 0xF) as u8
    }

    /// Returns the Root Hub Port Number (`dw[1][23:16]`).
    #[inline]
    pub const fn root_hub_port(&self) -> u8 {
        ((self.dw[1] >> 16) & 0xFF) as u8
    }

    /// Returns the assigned USB Device Address (`dw[3][7:0]`).
    #[inline]
    pub const fn usb_device_address(&self) -> u8 {
        (self.dw[3] & 0xFF) as u8
    }

    /// Returns the Slot State (`dw[3][31:27]`: 0=Disabled/Enabled, 1=Default, 2=Addressed, 3=Configured).
    #[inline]
    pub const fn slot_state(&self) -> u8 {
        ((self.dw[3] >> 27) & 0x1F) as u8
    }
}

/// Endpoint Context `EP Type` values (`dw[1][5:3]`, xHCI 1.2 Table 6-9).
pub mod ep_type {
    pub const NOT_VALID: u8 = 0;
    pub const ISOCH_OUT: u8 = 1;
    pub const BULK_OUT: u8 = 2;
    pub const INTR_OUT: u8 = 3;
    pub const CONTROL: u8 = 4;
    pub const ISOCH_IN: u8 = 5;
    pub const BULK_IN: u8 = 6;
    pub const INTR_IN: u8 = 7;

    /// Converts USB endpoint transfer type (`bmAttributes & 0x3`) and direction (`ep_addr & 0x80 != 0`)
    /// into an xHCI Endpoint Context `EP Type`.
    #[inline]
    pub const fn from_usb(transfer_type: u8, dir_in: bool) -> u8 {
        match (transfer_type & 0x3, dir_in) {
            (0, _) => CONTROL,
            (1, false) => ISOCH_OUT,
            (1, true) => ISOCH_IN,
            (2, false) => BULK_OUT,
            (2, true) => BULK_IN,
            (3, false) => INTR_OUT,
            (3, true) => INTR_IN,
            _ => NOT_VALID,
        }
    }
}

/// Endpoint Context (32-byte base structure, xHCI 1.2 §6.2.3).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EndpointContext {
    pub dw: [u32; 8],
}

const _: () = {
    assert!(size_of::<EndpointContext>() == 32);
};

impl EndpointContext {
    /// Builds a Control EP0 Endpoint Context (`CErr = 3`, `EP Type = Control (4)`, `Avg TRB Len = 8`).
    #[inline]
    pub const fn new_ep0(max_packet_size: u16, tr_dequeue_iova: u64, dcs: bool) -> Self {
        let dw1 = (3u32 << 1) // CErr = 3
            | ((ep_type::CONTROL as u32) << 3)
            | ((max_packet_size as u32) << 16);
        let deq = (tr_dequeue_iova & !0xF) | (dcs as u64);
        let dw2 = deq as u32;
        let dw3 = (deq >> 32) as u32;
        let dw4 = 8u32; // Average TRB Length = 8 for Control endpoints
        Self {
            dw: [0, dw1, dw2, dw3, dw4, 0, 0, 0],
        }
    }

    /// Builds a generic Interrupt or Bulk Endpoint Context.
    #[inline]
    pub const fn new_endpoint(
        ep_ty: u8,
        max_packet_size: u16,
        interval: u8,
        max_burst: u8,
        max_esit_payload: u32,
        avg_trb_len: u16,
        tr_dequeue_iova: u64,
        dcs: bool,
    ) -> Self {
        let esit_hi = (max_esit_payload >> 16) & 0xFF;
        let esit_lo = max_esit_payload & 0xFFFF;
        let dw0 = ((interval as u32) << 16) | (esit_hi << 24);
        let dw1 = (3u32 << 1) // CErr = 3
            | (((ep_ty as u32) & 0x7) << 3)
            | ((max_burst as u32) << 8)
            | ((max_packet_size as u32) << 16);
        let deq = (tr_dequeue_iova & !0xF) | (dcs as u64);
        let dw2 = deq as u32;
        let dw3 = (deq >> 32) as u32;
        let dw4 = (avg_trb_len as u32) | (esit_lo << 16);
        Self {
            dw: [dw0, dw1, dw2, dw3, dw4, 0, 0, 0],
        }
    }

    /// Returns Endpoint State (`dw[0][2:0]`: 0=Disabled, 1=Running, 2=Halted, 3=Stopped, 4=Error).
    #[inline]
    pub const fn ep_state(&self) -> u8 {
        (self.dw[0] & 0x7) as u8
    }

    /// Returns Max Packet Size (`dw[1][31:16]`).
    #[inline]
    pub const fn max_packet_size(&self) -> u16 {
        ((self.dw[1] >> 16) & 0xFFFF) as u16
    }

    /// Returns the encoded `EP Type` (`dw[1][5:3]`).
    #[inline]
    pub const fn ep_type(&self) -> u8 {
        ((self.dw[1] >> 3) & 0x7) as u8
    }

    /// Returns the 64-bit TR Dequeue Pointer (without DCS bit).
    #[inline]
    pub const fn tr_dequeue_ptr(&self) -> u64 {
        (((self.dw[3] as u64) << 32) | (self.dw[2] as u64)) & !0xF
    }
}

/// Context stride helper (`64` bytes when `csz_64 == true`, `32` bytes otherwise).
#[inline]
pub const fn context_stride(csz_64: bool) -> usize {
    if csz_64 { 64 } else { 32 }
}

/// Byte offset of `InputControlContext` inside an Input Context (`0`).
#[inline]
pub const fn input_ctx_control_offset() -> usize {
    0
}

/// Byte offset of `SlotContext` inside an Input Context (`1 * stride`).
#[inline]
pub const fn input_ctx_slot_offset(csz_64: bool) -> usize {
    context_stride(csz_64)
}

/// Byte offset of `EndpointContext` for Device Context Index `dci` (`1..=31`) inside an Input Context
/// (`(1 + dci) * stride`).
#[inline]
pub const fn input_ctx_ep_offset(csz_64: bool, dci: u8) -> usize {
    (1 + dci as usize) * context_stride(csz_64)
}

/// Byte offset of `SlotContext` inside an Output Device Context (`0`).
#[inline]
pub const fn dev_ctx_slot_offset() -> usize {
    0
}

/// Byte offset of `EndpointContext` for Device Context Index `dci` (`1..=31`) inside an Output Device Context
/// (`dci * stride`).
#[inline]
pub const fn dev_ctx_ep_offset(csz_64: bool, dci: u8) -> usize {
    (dci as usize) * context_stride(csz_64)
}

/// Total byte size of an Input Context (33 context slots: 1056 B for 32B, 2112 B for 64B).
#[inline]
pub const fn input_ctx_size(csz_64: bool) -> usize {
    33 * context_stride(csz_64)
}

/// Total byte size of an Output Device Context (32 context slots: 1024 B for 32B, 2048 B for 64B).
#[inline]
pub const fn dev_ctx_size(csz_64: bool) -> usize {
    32 * context_stride(csz_64)
}

// ============================================================================
// Producer TrbRing & Consumer EventRing (PCS / CCS + Automatic Link Wrap)
// ============================================================================

/// xHCI Producer TRB Ring (Command Ring or Endpoint Transfer Ring).
///
/// Manages `capacity` 16-byte TRB slots (`capacity >= 2`), where slot `capacity - 1`
/// is reserved as a Link TRB (`TC = 1`) looping back to `base_iova`. Pushing into
/// slot `capacity - 2` automatically arms the Link TRB with the current Producer Cycle
/// State (`PCS`), wraps `enqueue_idx` to `0`, and flips `PCS`.
pub struct TrbRing {
    base_va: *mut Trb,
    base_iova: u64,
    capacity: usize,
    enqueue_idx: usize,
    in_flight: usize,
    pcs: bool,
}

impl TrbRing {
    /// Initializes a producer [`TrbRing`] over zeroed DMA memory at `base_va` / `base_iova`.
    ///
    /// Returns `None` if `base_va` is null, `capacity < 2`, or `base_iova` is not 16-byte aligned.
    ///
    /// # Safety
    /// `base_va` must point to at least `capacity * size_of::<Trb>()` bytes of writable,
    /// 16-byte-aligned DMA memory mapped at `base_iova`.
    pub unsafe fn init(base_va: *mut Trb, base_iova: u64, capacity: usize) -> Option<Self> {
        if base_va.is_null() || capacity < 2 || (base_iova & 0xF) != 0 {
            return None;
        }
        for i in 0..capacity {
            unsafe {
                ptr::write_volatile(base_va.add(i), Trb::default());
            }
        }
        // Pre-populate the Link TRB at the tail with cycle = 0 (inactive until wrap).
        let link = Trb::link(base_iova, true).with_cycle(false);
        unsafe {
            ptr::write_volatile(base_va.add(capacity - 1), link);
        }
        dma_wmb();
        Some(Self {
            base_va,
            base_iova,
            capacity,
            enqueue_idx: 0,
            in_flight: 0,
            pcs: true,
        })
    }

    /// Base IOVA of this ring.
    #[inline]
    pub const fn base_iova(&self) -> u64 {
        self.base_iova
    }

    /// Total TRB slots (including the trailing Link TRB).
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of usable non-Link TRB slots per cycle (`capacity - 1`).
    #[inline]
    pub const fn usable_slots(&self) -> usize {
        self.capacity - 1
    }

    /// Current Producer Cycle State (`PCS`).
    #[inline]
    pub const fn pcs(&self) -> bool {
        self.pcs
    }

    /// Current enqueue slot index (`0..capacity - 1`).
    #[inline]
    pub const fn enqueue_idx(&self) -> usize {
        self.enqueue_idx
    }

    /// DMA IOVA of the next TRB slot to be written (suitable for `Set TR Dequeue Pointer`).
    #[inline]
    pub const fn enqueue_iova(&self) -> u64 {
        self.base_iova + (self.enqueue_idx as u64) * (size_of::<Trb>() as u64)
    }

    /// Number of TRBs currently tracked as in-flight awaiting completion.
    #[inline]
    pub const fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Number of free usable TRB slots available without overwriting in-flight TRBs.
    #[inline]
    pub const fn free_slots(&self) -> usize {
        self.usable_slots().saturating_sub(self.in_flight)
    }

    /// Marks `count` in-flight TRBs as completed (reclaiming their ring slots).
    #[inline]
    pub fn complete(&mut self, count: usize) {
        self.in_flight = self.in_flight.saturating_sub(count);
    }

    /// Clears in-flight tracking after advancing the hardware TR Dequeue Pointer to `enqueue_iova()`.
    #[inline]
    pub fn reset_in_flight(&mut self) {
        self.in_flight = 0;
    }

    /// Enqueues `trb` only if at least one free slot is available (preventing overwrite of
    /// uncompleted in-flight TRBs).
    pub fn try_push(&mut self, trb: Trb) -> Option<u64> {
        if self.in_flight >= self.usable_slots() {
            return None;
        }
        Some(self.push(trb))
    }

    /// Enqueues a single TRB with the active Producer Cycle State (`PCS`) and returns
    /// the DMA IOVA of the written TRB slot (for correlating completion events).
    ///
    /// Automatically updates the trailing Link TRB, wraps to index 0, and toggles `PCS`
    /// when the ring reaches the Link slot.
    pub fn push(&mut self, trb: Trb) -> u64 {
        let idx = self.enqueue_idx;
        let trb_iova = self.base_iova + (idx as u64) * (size_of::<Trb>() as u64);
        let written = trb.with_cycle(self.pcs);

        unsafe {
            let slot = self.base_va.add(idx);
            // Write param & status first, barrier, then publish control (containing Cycle bit).
            ptr::write_volatile(ptr::addr_of_mut!((*slot).param), written.param);
            ptr::write_volatile(ptr::addr_of_mut!((*slot).status), written.status);
            dma_wmb();
            ptr::write_volatile(ptr::addr_of_mut!((*slot).control), written.control);
        }

        self.enqueue_idx += 1;
        if self.enqueue_idx >= self.capacity - 1 {
            // Arm the Link TRB with the *current* PCS so the HC follows it and toggles its cycle.
            let link = Trb::link(self.base_iova, true).with_cycle(self.pcs);
            unsafe {
                let link_slot = self.base_va.add(self.capacity - 1);
                ptr::write_volatile(ptr::addr_of_mut!((*link_slot).param), link.param);
                ptr::write_volatile(ptr::addr_of_mut!((*link_slot).status), link.status);
                dma_wmb();
                ptr::write_volatile(ptr::addr_of_mut!((*link_slot).control), link.control);
            }
            self.enqueue_idx = 0;
            self.pcs = !self.pcs;
        }
        if self.in_flight < self.usable_slots() {
            self.in_flight += 1;
        }
        dma_wmb();
        trb_iova
    }
}

/// xHCI Consumer Event Ring (single-segment ring backed by an ERST entry).
///
/// Tracks `dequeue_idx` and Consumer Cycle State (`CCS`, initially `true`).
pub struct EventRing {
    base_va: *const Trb,
    base_iova: u64,
    capacity: usize,
    dequeue_idx: usize,
    ccs: bool,
}

impl EventRing {
    /// Initializes a consumer [`EventRing`] over zeroed DMA memory at `base_va` / `base_iova`.
    ///
    /// Returns `None` if `base_va` is null, `capacity < 16`, or `base_iova` is not 64-byte aligned.
    ///
    /// # Safety
    /// `base_va` must point to at least `capacity * size_of::<Trb>()` bytes of writable,
    /// 64-byte-aligned DMA memory mapped at `base_iova`.
    pub unsafe fn init(base_va: *mut Trb, base_iova: u64, capacity: usize) -> Option<Self> {
        if base_va.is_null() || capacity < 16 || (base_iova & 0x3F) != 0 {
            return None;
        }
        for i in 0..capacity {
            unsafe {
                ptr::write_volatile(base_va.add(i), Trb::default());
            }
        }
        dma_wmb();
        Some(Self {
            base_va: base_va as *const Trb,
            base_iova,
            capacity,
            dequeue_idx: 0,
            ccs: true,
        })
    }

    /// Current Event Ring Dequeue Pointer IOVA (ready to write to `ERDP | ERDP_EHB`).
    #[inline]
    pub const fn erdp_iova(&self) -> u64 {
        self.base_iova + (self.dequeue_idx as u64) * (size_of::<Trb>() as u64)
    }

    /// Current Consumer Cycle State (`CCS`).
    #[inline]
    pub const fn ccs(&self) -> bool {
        self.ccs
    }

    /// Current dequeue slot index (`0..capacity`).
    #[inline]
    pub const fn dequeue_idx(&self) -> usize {
        self.dequeue_idx
    }

    /// Returns `true` if the next Event TRB's Cycle bit matches `CCS`.
    #[inline]
    pub fn has_pending(&self) -> bool {
        let ctrl = unsafe {
            ptr::read_volatile(ptr::addr_of!((*self.base_va.add(self.dequeue_idx)).control))
        };
        ((ctrl & TRB_CYCLE_BIT) != 0) == self.ccs
    }

    /// Pops the next completed Event TRB if its Cycle bit matches `CCS`.
    pub fn pop(&mut self) -> Option<Trb> {
        let slot = unsafe { self.base_va.add(self.dequeue_idx) };
        let ctrl = unsafe { ptr::read_volatile(ptr::addr_of!((*slot).control)) };
        if ((ctrl & TRB_CYCLE_BIT) != 0) != self.ccs {
            return None;
        }
        dma_rmb();
        let param = unsafe { ptr::read_volatile(ptr::addr_of!((*slot).param)) };
        let status = unsafe { ptr::read_volatile(ptr::addr_of!((*slot).status)) };

        self.dequeue_idx += 1;
        if self.dequeue_idx >= self.capacity {
            self.dequeue_idx = 0;
            self.ccs = !self.ccs;
        }

        Some(Trb {
            param,
            status,
            control: ctrl,
        })
    }
}
