#![allow(dead_code)]

//! PCIe Enhanced Configuration Access Mechanism (ECAM) enumerator, BAR sizer,
//! VirtIO-PCI modern capability scanner, and PCIe Function Level Reset (FLR).

use alloc::vec::Vec;
use core::hint::spin_loop;
use core::ptr;

/// VirtIO PCI vendor ID (Red Hat / Qumranet).
pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
/// QEMU / Red Hat RISC-V IOMMU PCI vendor ID.
pub const RISCV_IOMMU_VENDOR_ID: u16 = 0x1EFD;
/// QEMU / Red Hat RISC-V IOMMU PCI device ID.
pub const RISCV_IOMMU_DEVICE_ID: u16 = 0xEDF1;

const PCI_CLASS_MASS_STORAGE: u8 = 0x01;
const PCI_SUBCLASS_NVME: u8 = 0x08;
const PCI_PROG_IF_NVME: u8 = 0x02;
const PCI_CLASS_MULTIMEDIA: u8 = 0x04;
const PCI_SUBCLASS_HDA: u8 = 0x03;
const PCI_CLASS_SYSTEM_PERIPHERAL: u8 = 0x08;
const PCI_SUBCLASS_IOMMU: u8 = 0x06;
const PCI_CLASS_SERIAL_BUS: u8 = 0x0C;
const PCI_SUBCLASS_USB: u8 = 0x03;
const PCI_PROG_IF_XHCI: u8 = 0x30;

const PCI_CMD_IO_SPACE: u16 = 1 << 0;
const PCI_CMD_MEM_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;
const PCI_STATUS_CAP_LIST: u16 = 1 << 4;

const PCI_CAP_ID_VENDOR_SPECIFIC: u8 = 0x09;
const PCI_CAP_ID_PCIE: u8 = 0x10;
const PCIE_DEV_CAP_FLR: u32 = 1 << 28;
const PCIE_DEV_CTL_INITIATE_FLR: u16 = 1 << 15;
const PCIE_DEV_STS_TRANS_PENDING: u16 = 1 << 5;

/// PCIe Base Spec §6.6.2 minimum FLR completion wait (100 ms).
const FLR_WAIT_NS: u64 = 100_000_000;
/// Bounded settle window after clearing Bus Master Enable on devices without FLR (1 ms).
const FLR_BME_SETTLE_NS: u64 = 1_000_000;
const FLR_FALLBACK_SPINS: usize = 1_000_000;

/// Decoded PCI Base Address Register (BAR).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciBar {
    pub base: u64,
    pub size: u64,
    pub is_io: bool,
    pub is_64bit: bool,
}

impl PciBar {
    /// Returns encoded BAR flags for `OP_PCI_ENUM_INFO` (`BAR_INFO`).
    #[inline]
    pub const fn flags(&self) -> u32 {
        let mut f = 0u32;
        if self.is_io {
            f |= 1 << 0;
        }
        if self.is_64bit {
            f |= 1 << 1;
        }
        f
    }
}

/// Decoded VirtIO-PCI modern capability (`cap_id == 0x09`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioPciCap {
    pub cfg_type: u8,
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
    pub notify_off_multiplier: u32,
}

/// Metadata collected for a discovered PCIe function.
#[derive(Clone, Copy, Debug)]
pub struct PciDeviceInfo {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub ecam_start_bus: u8,
    pub ecam_mapped_buses: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub irq_line: u8,
    pub has_flr: bool,
    pub flr_cap_offset: u8,
    pub bars: [PciBar; 6],
    /// Indexed by VirtIO `cfg_type` (`1=common`, `2=notify`, `3=isr`, `4=device`).
    pub virtio_caps: [Option<VirtioPciCap>; 5],
}

impl PciDeviceInfo {
    /// 16-bit PCIe Requester ID (`BDF`) used by hardware IOMMUs (VT-d, SMMUv3, RISC-V IOMMU).
    #[inline]
    pub const fn requester_id(&self) -> u16 {
        ((self.bus as u16) << 8) | ((self.dev as u16) << 3) | (self.func as u16)
    }

    /// Packed `(bus << 16) | (dev << 11) | (func << 8) | irq_line` returned in
    /// `OP_PCI_ENUM_INFO` (`IDENTITY`) `Cqe.aux32`.
    #[inline]
    pub const fn packed_bdf_irq(&self) -> u32 {
        ((self.bus as u32) << 16)
            | ((self.dev as u32) << 11)
            | ((self.func as u32) << 8)
            | (self.irq_line as u32)
    }

    /// Packed `(vendor_id << 16) | device_id` returned in `OP_PCI_ENUM_INFO` (`IDENTITY`).
    #[inline]
    pub const fn packed_vendor_device(&self) -> u64 {
        ((self.vendor_id as u64) << 16) | (self.device_id as u64)
    }

    /// Packed `(class << 16) | (subclass << 8) | prog_if` returned in `OP_PCI_ENUM_INFO` (`IDENTITY`).
    #[inline]
    pub const fn packed_class(&self) -> u64 {
        ((self.class as u64) << 16) | ((self.subclass as u64) << 8) | (self.prog_if as u64)
    }

    /// Returns `true` if this device is a VirtIO PCI function.
    #[inline]
    pub const fn is_virtio(&self) -> bool {
        self.vendor_id == VIRTIO_VENDOR_ID
    }

    /// Returns `true` if this device is a RISC-V IOMMU PCI function (`0x1EFD:0xEDF1`
    /// or PCI class `0x08`/`0x06`).
    #[inline]
    pub const fn is_riscv_iommu(&self) -> bool {
        (self.vendor_id == RISCV_IOMMU_VENDOR_ID && self.device_id == RISCV_IOMMU_DEVICE_ID)
            || (self.class == PCI_CLASS_SYSTEM_PERIPHERAL && self.subclass == PCI_SUBCLASS_IOMMU)
    }

    /// Returns `true` if this device is an xHCI USB 3.x host controller
    /// (`class = 0x0C`, `subclass = 0x03`, `prog_if = 0x30`).
    #[inline]
    pub const fn is_xhci(&self) -> bool {
        self.class == PCI_CLASS_SERIAL_BUS
            && self.subclass == PCI_SUBCLASS_USB
            && self.prog_if == PCI_PROG_IF_XHCI
    }

    /// Returns `true` if this device is an NVMe storage controller
    /// (`class = 0x01`, `subclass = 0x08`, `prog_if = 0x02`).
    #[inline]
    pub const fn is_nvme(&self) -> bool {
        self.class == PCI_CLASS_MASS_STORAGE
            && self.subclass == PCI_SUBCLASS_NVME
            && self.prog_if == PCI_PROG_IF_NVME
    }
}

/// Validates `bus` against `[start_bus, start_bus + mapped_buses)` and returns the
/// 0-based bus offset within the mapped ECAM window.
#[inline]
const fn ecam_rel_bus(bus: u8, start_bus: u8, mapped_buses: u8) -> Option<u8> {
    if bus < start_bus {
        return None;
    }
    let rel = bus - start_bus;
    if rel >= mapped_buses {
        return None;
    }
    Some(rel)
}

#[inline]
const fn ecam_offset(rel_bus: u8, dev: u8, func: u8, offset: u16) -> usize {
    ((rel_bus as usize) << 20)
        | (((dev & 0x1F) as usize) << 15)
        | (((func & 0x07) as usize) << 12)
        | ((offset & 0x0FFC) as usize)
}

/// Performs a 32-bit aligned volatile MMIO read from PCIe ECAM configuration space,
/// where `rel_bus` is relative to the start bus of the mapped `ecam_virt` window.
#[inline]
pub unsafe fn ecam_read32(
    ecam_virt: *mut u8,
    rel_bus: u8,
    dev: u8,
    func: u8,
    offset: u16,
) -> u32 {
    let off = ecam_offset(rel_bus, dev, func, offset);
    unsafe { ptr::read_volatile(ecam_virt.add(off) as *const u32) }
}

/// Performs a 32-bit aligned volatile MMIO write to PCIe ECAM configuration space,
/// where `rel_bus` is relative to the start bus of the mapped `ecam_virt` window.
#[inline]
pub unsafe fn ecam_write32(
    ecam_virt: *mut u8,
    rel_bus: u8,
    dev: u8,
    func: u8,
    offset: u16,
    val: u32,
) {
    let off = ecam_offset(rel_bus, dev, func, offset);
    unsafe { ptr::write_volatile(ecam_virt.add(off) as *mut u32, val) }
}

#[inline]
unsafe fn ecam_write16(
    ecam_virt: *mut u8,
    rel_bus: u8,
    dev: u8,
    func: u8,
    offset: u16,
    val: u16,
) {
    let aligned = offset & !3;
    let shift = ((offset & 2) as u32) * 8;
    let old = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, aligned) };
    let new = (old & !(0xFFFFu32 << shift)) | ((val as u32) << shift);
    unsafe { ecam_write32(ecam_virt, rel_bus, dev, func, aligned, new) };
}

#[inline]
unsafe fn ecam_read16(
    ecam_virt: *mut u8,
    rel_bus: u8,
    dev: u8,
    func: u8,
    offset: u16,
) -> u16 {
    let dword = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, offset) };
    let shift = ((offset & 2) as u32) * 8;
    ((dword >> shift) & 0xFFFF) as u16
}

#[inline]
unsafe fn ecam_read8(
    ecam_virt: *mut u8,
    rel_bus: u8,
    dev: u8,
    func: u8,
    offset: u16,
) -> u8 {
    let dword = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, offset) };
    let shift = ((offset & 3) as u32) * 8;
    ((dword >> shift) & 0xFF) as u8
}

/// Writes the 16-bit PCI Command register at offset `0x04` using a 32-bit ECAM
/// write with zero in the upper 16-bit Status field so RW1C status bits are preserved.
#[inline]
unsafe fn write_command_reg(ecam_virt: *mut u8, rel_bus: u8, dev: u8, func: u8, cmd: u16) {
    unsafe { ecam_write32(ecam_virt, rel_bus, dev, func, 0x04, cmd as u32) };
}

/// Enumerates PCIe devices via ECAM across `start_bus..=end_bus.min(start_bus + 3)`.
///
/// `ecam_virt` must point to the mapped ECAM window starting at `start_bus`
/// (`ecam_phys + (start_bus << 20)`) with length `((end_bus - start_bus + 1).min(4)) << 20`.
///
/// Sizes all BARs, scans VirtIO-PCI modern capabilities and PCIe FLR capability,
/// and enables Memory Space + Bus Master (`0x0006`) on discovered VirtIO,
/// RISC-V IOMMU, xHCI, HDA, and NVMe functions.
pub fn enumerate_ecam(ecam_virt: *mut u8, start_bus: u8, end_bus: u8) -> Vec<PciDeviceInfo> {
    let mut devices = Vec::new();
    if ecam_virt.is_null() || start_bus > end_bus {
        return devices;
    }

    let mapped_buses = (end_bus.saturating_sub(start_bus) as usize + 1).min(4) as u8;
    let max_bus = start_bus.saturating_add(mapped_buses - 1);

    for bus in start_bus..=max_bus {
        let Some(rel_bus) = ecam_rel_bus(bus, start_bus, mapped_buses) else {
            break;
        };
        for dev in 0u8..32 {
            let id0 = unsafe { ecam_read32(ecam_virt, rel_bus, dev, 0, 0x00) };
            let vendor0 = (id0 & 0xFFFF) as u16;
            if vendor0 == 0xFFFF || vendor0 == 0x0000 {
                continue;
            }

            let hdr_type0 = unsafe { ecam_read8(ecam_virt, rel_bus, dev, 0, 0x0E) };
            let max_func = if (hdr_type0 & 0x80) != 0 { 8u8 } else { 1u8 };

            for func in 0..max_func {
                if let Some(info) =
                    probe_function(ecam_virt, bus, start_bus, mapped_buses, dev, func)
                {
                    devices.push(info);
                }
            }
        }
    }

    devices
}

fn probe_function(
    ecam_virt: *mut u8,
    bus: u8,
    start_bus: u8,
    mapped_buses: u8,
    dev: u8,
    func: u8,
) -> Option<PciDeviceInfo> {
    let rel_bus = ecam_rel_bus(bus, start_bus, mapped_buses)?;
    let id = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, 0x00) };
    let vendor_id = (id & 0xFFFF) as u16;
    let device_id = ((id >> 16) & 0xFFFF) as u16;
    if vendor_id == 0xFFFF || vendor_id == 0x0000 {
        return None;
    }

    let class_reg = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, 0x08) };
    let class = ((class_reg >> 24) & 0xFF) as u8;
    let subclass = ((class_reg >> 16) & 0xFF) as u8;
    let prog_if = ((class_reg >> 8) & 0xFF) as u8;

    let header_type = unsafe { ecam_read8(ecam_virt, rel_bus, dev, func, 0x0E) } & 0x7F;
    let raw_irq_line = unsafe { ecam_read8(ecam_virt, rel_bus, dev, func, 0x3C) };
    let irq_pin = unsafe { ecam_read8(ecam_virt, rel_bus, dev, func, 0x3D) };
    #[cfg(target_arch = "aarch64")]
    let irq_line = if (1..=4).contains(&irq_pin) {
        // QEMU virt PCIe INTx A..D map to GICv3 SPIs 35..38 via standard slot swizzle.
        (35 + ((dev as u16 + irq_pin as u16 - 1) % 4)) as u8
    } else if raw_irq_line == 0xFF {
        0
    } else {
        raw_irq_line
    };
    #[cfg(target_arch = "riscv64")]
    let irq_line = if (1..=4).contains(&irq_pin) {
        // QEMU virt PCIe INTx A..D map to PLIC sources 32..35 via standard slot swizzle.
        (32 + ((dev as u16 + irq_pin as u16 - 1) % 4)) as u8
    } else if raw_irq_line == 0xFF {
        0
    } else {
        raw_irq_line
    };
    #[cfg(target_arch = "x86_64")]
    let irq_line = if raw_irq_line != 0 && raw_irq_line != 0xFF && raw_irq_line < 24 {
        // EDK2/OVMF programs PCI config 0x3C with the routed IOAPIC/PIC GSI (typically 10/11 on QEMU q35/pc).
        raw_irq_line
    } else if (1..=4).contains(&irq_pin) {
        // Fallback for QEMU q35 ICH9 direct APIC PIRQA..PIRQD routing (IOAPIC GSIs 16..19).
        (16 + ((dev as u16 + irq_pin as u16 - 1) % 4)) as u8
    } else {
        0
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "x86_64")))]
    let irq_line = {
        let _ = irq_pin;
        if raw_irq_line == 0xFF { 0 } else { raw_irq_line }
    };

    let cmd_status = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, 0x04) };
    let orig_cmd = (cmd_status & 0xFFFF) as u16;
    let status = ((cmd_status >> 16) & 0xFFFF) as u16;

    let bar_count = match header_type {
        0 => 6,
        1 => 2,
        _ => 0,
    };

    let is_virtio = vendor_id == VIRTIO_VENDOR_ID;
    let is_riscv_iommu = (vendor_id == RISCV_IOMMU_VENDOR_ID
        && device_id == RISCV_IOMMU_DEVICE_ID)
        || (class == PCI_CLASS_SYSTEM_PERIPHERAL && subclass == PCI_SUBCLASS_IOMMU);
    let is_xhci = class == PCI_CLASS_SERIAL_BUS
        && subclass == PCI_SUBCLASS_USB
        && prog_if == PCI_PROG_IF_XHCI;
    let is_hda = class == PCI_CLASS_MULTIMEDIA && subclass == PCI_SUBCLASS_HDA;
    let is_nvme = class == PCI_CLASS_MASS_STORAGE
        && subclass == PCI_SUBCLASS_NVME
        && prog_if == PCI_PROG_IF_NVME;

    let mut bars = [PciBar::default(); 6];
    if bar_count > 0 {
        // Temporarily disable I/O & Memory decode while probing BAR masks.
        let decode_off_cmd = orig_cmd & !(PCI_CMD_IO_SPACE | PCI_CMD_MEM_SPACE);
        unsafe { write_command_reg(ecam_virt, rel_bus, dev, func, decode_off_cmd) };

        let mut i = 0usize;
        while i < bar_count {
            let bar_off = 0x10u16 + (i as u16) * 4;
            let orig_lo = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, bar_off) };

            if (orig_lo & 1) != 0 {
                // I/O BAR
                unsafe { ecam_write32(ecam_virt, rel_bus, dev, func, bar_off, 0xFFFF_FFFF) };
                let mask_lo = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, bar_off) };
                unsafe { ecam_write32(ecam_virt, rel_bus, dev, func, bar_off, orig_lo) };

                let masked = mask_lo & !0x3u32;
                if masked != 0 {
                    let size = if (masked & 0xFFFF_0000) == 0 {
                        (!(masked | 0xFFFF_0000)).wrapping_add(1) as u64
                    } else {
                        (!masked).wrapping_add(1) as u64
                    };
                    bars[i] = PciBar {
                        base: (orig_lo & !0x3u32) as u64,
                        size,
                        is_io: true,
                        is_64bit: false,
                    };
                }
                i += 1;
            } else {
                // Memory BAR
                let mem_type = (orig_lo >> 1) & 0x3;
                let is_64bit = mem_type == 0x2 && (i + 1) < bar_count;

                if is_64bit {
                    let orig_hi =
                        unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, bar_off + 4) };
                    unsafe {
                        ecam_write32(ecam_virt, rel_bus, dev, func, bar_off, 0xFFFF_FFFF);
                        ecam_write32(ecam_virt, rel_bus, dev, func, bar_off + 4, 0xFFFF_FFFF);
                    }
                    let mask_lo = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, bar_off) };
                    let mask_hi =
                        unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, bar_off + 4) };
                    unsafe {
                        ecam_write32(ecam_virt, rel_bus, dev, func, bar_off, orig_lo);
                        ecam_write32(ecam_virt, rel_bus, dev, func, bar_off + 4, orig_hi);
                    }

                    let mask64 = ((mask_hi as u64) << 32) | ((mask_lo & !0xFu32) as u64);
                    if mask64 != 0 {
                        let base = ((orig_hi as u64) << 32) | ((orig_lo & !0xFu32) as u64);
                        bars[i] = PciBar {
                            base,
                            size: (!mask64).wrapping_add(1),
                            is_io: false,
                            is_64bit: true,
                        };
                    }
                    i += 2;
                } else {
                    unsafe { ecam_write32(ecam_virt, rel_bus, dev, func, bar_off, 0xFFFF_FFFF) };
                    let mask_lo = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, bar_off) };
                    unsafe { ecam_write32(ecam_virt, rel_bus, dev, func, bar_off, orig_lo) };

                    let masked = mask_lo & !0xFu32;
                    if masked != 0 {
                        bars[i] = PciBar {
                            base: (orig_lo & !0xFu32) as u64,
                            size: (!masked).wrapping_add(1) as u64,
                            is_io: false,
                            is_64bit: false,
                        };
                    }
                    i += 1;
                }
            }
        }

        const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;
        let final_cmd = if is_virtio || is_riscv_iommu || is_xhci || is_hda || is_nvme {
            // Keep legacy level-triggered INTx masked by default so polling-mode devices
            // sharing a PCI INTx wire cannot assert and hold an uncleared interrupt line.
            // `OP_WATCH_ADD` clears `PCI_CMD_INTX_DISABLE` only for devices with an active
            // IRQ watcher.
            orig_cmd | PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER | PCI_CMD_INTX_DISABLE
        } else {
            orig_cmd
        };
        unsafe { write_command_reg(ecam_virt, rel_bus, dev, func, final_cmd) };
    }

    let mut has_flr = false;
    let mut flr_cap_offset = 0u8;
    let mut virtio_caps: [Option<VirtioPciCap>; 5] = [None; 5];

    if (status & PCI_STATUS_CAP_LIST) != 0 && header_type <= 1 {
        let mut cap_ptr = unsafe { ecam_read8(ecam_virt, rel_bus, dev, func, 0x34) } & 0xFC;
        let mut steps = 0usize;

        while cap_ptr >= 0x40 && steps < 48 {
            let hdr = unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, cap_ptr as u16) };
            let cap_id = (hdr & 0xFF) as u8;
            let next_ptr = ((hdr >> 8) & 0xFC) as u8;

            if cap_id == PCI_CAP_ID_VENDOR_SPECIFIC && vendor_id == VIRTIO_VENDOR_ID {
                let cap_len = ((hdr >> 16) & 0xFF) as u8;
                let cfg_type = ((hdr >> 24) & 0xFF) as u8;
                if cap_len >= 16
                    && (1..=4).contains(&cfg_type)
                    && (cap_ptr as u16) + 16 <= 0x100
                {
                    let dw1 =
                        unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, cap_ptr as u16 + 4) };
                    let bar = (dw1 & 0xFF) as u8;
                    let offset =
                        unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, cap_ptr as u16 + 8) };
                    let length =
                        unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, cap_ptr as u16 + 12) };
                    let notify_off_multiplier = if cfg_type == 2
                        && cap_len >= 20
                        && (cap_ptr as u16) + 20 <= 0x100
                    {
                        unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, cap_ptr as u16 + 16) }
                    } else {
                        0
                    };

                    let slot = &mut virtio_caps[cfg_type as usize];
                    if slot.is_none() {
                        *slot = Some(VirtioPciCap {
                            cfg_type,
                            bar,
                            offset,
                            length,
                            notify_off_multiplier,
                        });
                    }
                }
            } else if cap_id == PCI_CAP_ID_PCIE && (cap_ptr as u16) + 12 <= 0x100 {
                let dev_cap =
                    unsafe { ecam_read32(ecam_virt, rel_bus, dev, func, cap_ptr as u16 + 4) };
                if (dev_cap & PCIE_DEV_CAP_FLR) != 0 {
                    has_flr = true;
                    flr_cap_offset = cap_ptr;
                }
            } else if (is_virtio || is_xhci || is_hda || is_nvme)
                && (cap_id == 0x05 || cap_id == 0x11)
            {
                // Ensure UEFI firmware did not leave MSI or MSI-X enabled on INTx-driven devices
                // (PCIe spec prohibits INTx assertion while MSI/MSI-X is enabled).
                let ctrl_off = cap_ptr as u16 + 2;
                let ctrl = unsafe { ecam_read16(ecam_virt, rel_bus, dev, func, ctrl_off) };
                let disable_bit: u16 = if cap_id == 0x11 { 1 << 15 } else { 1 << 0 };
                if (ctrl & disable_bit) != 0 {
                    unsafe {
                        ecam_write16(ecam_virt, rel_bus, dev, func, ctrl_off, ctrl & !disable_bit)
                    };
                }
            }

            if next_ptr == cap_ptr {
                break;
            }
            cap_ptr = next_ptr;
            steps += 1;
        }
    }

    Some(PciDeviceInfo {
        bus,
        dev,
        func,
        ecam_start_bus: start_bus,
        ecam_mapped_buses: mapped_buses,
        vendor_id,
        device_id,
        class,
        subclass,
        prog_if,
        irq_line,
        has_flr,
        flr_cap_offset,
        bars,
        virtio_caps,
    })
}

#[inline]
fn monotonic_ns_now() -> u64 {
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    ))]
    {
        crate::arch::monotonic_ns()
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    {
        0
    }
}

/// Busy-waits until `done()` returns `true` or `timeout_ns` elapses (with spin-count fallback).
fn busy_wait_until(timeout_ns: u64, fallback_spins: usize, mut done: impl FnMut() -> bool) -> bool {
    if done() {
        return true;
    }
    let start_ns = monotonic_ns_now();
    let mut spins = 0usize;
    loop {
        if done() {
            return true;
        }
        spin_loop();
        spins += 1;
        let now_ns = monotonic_ns_now();
        if start_ns != 0 && now_ns > start_ns {
            if now_ns.saturating_sub(start_ns) >= timeout_ns {
                return done();
            }
        } else if spins >= fallback_spins {
            return done();
        }
    }
}

/// Busy-waits for at least `duration_ns` (with spin-count fallback if monotonic clock is unavailable).
fn busy_wait_ns(duration_ns: u64, fallback_spins: usize) {
    let start_ns = monotonic_ns_now();
    let mut spins = 0usize;
    loop {
        spin_loop();
        spins += 1;
        let now_ns = monotonic_ns_now();
        if start_ns != 0 && now_ns > start_ns {
            if now_ns.saturating_sub(start_ns) >= duration_ns {
                break;
            }
        } else if spins >= fallback_spins {
            break;
        }
    }
}

/// Performs a PCIe Base Spec §6.6.2 Function Level Reset (FLR) on `dev` if supported,
/// unconditionally halting DMA via `Command.Bus Master Enable = 0` first.
///
/// Sequence:
/// 1. Saves PCI Command (`0x04`), all 6 BARs (`0x10..=0x24`), and Interrupt Line (`0x3C`).
/// 2. Unconditionally clears `Command.Bus Master Enable` (bit 2) — even when `!dev.has_flr`.
/// 3. Polls `Device Status.Transactions Pending` (`flr_cap_offset + 10`, bit 5) until clear.
/// 4. Sets `Initiate Function Level Reset` (`1 << 15` at `flr_cap_offset + 8`), waits >= 100 ms,
///    and polls until config space recovers from CRS (`!= 0xFFFF_FFFF`) and `Transactions Pending` clears.
/// 5. Restores BARs, Interrupt Line, and Command register before returning.
pub fn trigger_flr(ecam_virt: *mut u8, dev: &PciDeviceInfo) -> bool {
    if ecam_virt.is_null() {
        return false;
    }
    let Some(rel_bus) = ecam_rel_bus(dev.bus, dev.ecam_start_bus, dev.ecam_mapped_buses) else {
        return false;
    };

    // Save non-sticky PCI configuration registers cleared by FLR.
    let saved_cmd = unsafe { ecam_read16(ecam_virt, rel_bus, dev.dev, dev.func, 0x04) };
    let mut saved_bars = [0u32; 6];
    for (i, slot) in saved_bars.iter_mut().enumerate() {
        let bar_off = 0x10u16 + (i as u16) * 4;
        *slot = unsafe { ecam_read32(ecam_virt, rel_bus, dev.dev, dev.func, bar_off) };
    }
    let saved_int_reg = unsafe { ecam_read32(ecam_virt, rel_bus, dev.dev, dev.func, 0x3C) };

    // Unconditionally clear Bus Master Enable to halt new DMA even when FLR is unsupported.
    let bme_off_cmd = saved_cmd & !PCI_CMD_BUS_MASTER;
    unsafe { write_command_reg(ecam_virt, rel_bus, dev.dev, dev.func, bme_off_cmd) };
    let _ = unsafe { ecam_read16(ecam_virt, rel_bus, dev.dev, dev.func, 0x04) };

    if !dev.has_flr
        || dev.flr_cap_offset < 0x40
        || (dev.flr_cap_offset as u16) + 12 > 0x100
    {
        busy_wait_ns(FLR_BME_SETTLE_NS, FLR_FALLBACK_SPINS / 10);
        return false;
    }

    let ctl_off = (dev.flr_cap_offset as u16) + 8;
    let sts_off = (dev.flr_cap_offset as u16) + 10;

    // Wait for in-flight transactions to drain (Device Status.Transactions Pending == 0).
    let _ = busy_wait_until(FLR_WAIT_NS, FLR_FALLBACK_SPINS, || {
        let sts = unsafe { ecam_read16(ecam_virt, rel_bus, dev.dev, dev.func, sts_off) };
        sts == 0xFFFF || (sts & PCIE_DEV_STS_TRANS_PENDING) == 0
    });

    // Initiate FLR (preserving lower 16-bit Device Control and zeroing RW1C Device Status)
    // and wait >= 100 ms plus config-space CRS recovery per PCIe Base Spec §6.6.2.
    let dev_ctl = unsafe { ecam_read16(ecam_virt, rel_bus, dev.dev, dev.func, ctl_off) };
    let new_ctl = dev_ctl | PCIE_DEV_CTL_INITIATE_FLR;
    unsafe { ecam_write32(ecam_virt, rel_bus, dev.dev, dev.func, ctl_off, new_ctl as u32) };

    busy_wait_ns(FLR_WAIT_NS, FLR_FALLBACK_SPINS);
    let recovered = busy_wait_until(FLR_WAIT_NS, FLR_FALLBACK_SPINS, || {
        let id = unsafe { ecam_read32(ecam_virt, rel_bus, dev.dev, dev.func, 0x00) };
        if id == 0xFFFF_FFFF {
            return false;
        }
        let sts = unsafe { ecam_read16(ecam_virt, rel_bus, dev.dev, dev.func, sts_off) };
        (sts & PCIE_DEV_STS_TRANS_PENDING) == 0
    });

    // Restore BARs while Memory/IO decode is still disabled, then Interrupt Line and Command.
    for (i, &val) in saved_bars.iter().enumerate() {
        let bar_off = 0x10u16 + (i as u16) * 4;
        unsafe { ecam_write32(ecam_virt, rel_bus, dev.dev, dev.func, bar_off, val) };
    }
    let cur_int_reg = unsafe { ecam_read32(ecam_virt, rel_bus, dev.dev, dev.func, 0x3C) };
    let restored_int_reg = (cur_int_reg & !0xFF) | (saved_int_reg & 0xFF);
    unsafe { ecam_write32(ecam_virt, rel_bus, dev.dev, dev.func, 0x3C, restored_int_reg) };
    const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;
    unsafe {
        write_command_reg(
            ecam_virt,
            rel_bus,
            dev.dev,
            dev.func,
            saved_cmd | PCI_CMD_INTX_DISABLE,
        )
    };
    let _ = unsafe { ecam_read16(ecam_virt, rel_bus, dev.dev, dev.func, 0x04) };

    recovered
}

/// Enables (`enabled = true`) or masks (`enabled = false`) legacy PCI INTx delivery for
/// `dev` by clearing or setting `PCI_COMMAND.INTX_DISABLE` (bit 10).
///
/// # Safety
/// `ecam_virt` must point to a valid Device-nGnRnE / UC mapped ECAM window covering `dev.bus`.
pub unsafe fn set_device_intx(
    ecam_virt: *mut u8,
    start_bus: u8,
    dev: &PciDeviceInfo,
    enabled: bool,
) {
    if ecam_virt.is_null() || dev.bus < start_bus {
        return;
    }
    const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;
    let rel_bus = dev.bus - start_bus;
    let cur = unsafe { ecam_read16(ecam_virt, rel_bus, dev.dev, dev.func, 0x04) };
    if cur == 0xFFFF {
        return;
    }
    let next = if enabled {
        cur & !PCI_CMD_INTX_DISABLE
    } else {
        cur | PCI_CMD_INTX_DISABLE
    };
    if next != cur {
        unsafe { write_command_reg(ecam_virt, rel_bus, dev.dev, dev.func, next) };
        let _ = unsafe { ecam_read16(ecam_virt, rel_bus, dev.dev, dev.func, 0x04) };
    }
}
