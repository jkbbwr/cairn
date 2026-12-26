#![allow(dead_code)]

//! Zero-dependency ACPI table parser for PCIe ECAM (MCFG), Intel VT-d (DMAR),
//! and ARM SMMUv3 (IORT) discovery.

use core::slice;

use super::map_firmware_region;

const RSDP_SIGNATURE: &[u8; 8] = b"RSD PTR ";
const RSDP_V1_LEN: usize = 20;
const RSDP_V2_MIN_LEN: usize = 36;
const SDT_HEADER_LEN: usize = 36;
/// Upper bound on any single ACPI table length to defend against corrupt firmware tables.
const MAX_ACPI_TABLE_LEN: usize = 16 * 1024 * 1024;

const MCFG_ENTRIES_OFFSET: usize = 44;
const MCFG_ENTRY_LEN: usize = 16;

const DMAR_STRUCTS_OFFSET: usize = 48;
const DMAR_TYPE_DRHD: u16 = 0;
const DMAR_DRHD_FLAG_INCLUDE_PCI_ALL: u8 = 1 << 0;

const IORT_MIN_HEADER_LEN: usize = 48;
const IORT_NODE_TYPE_SMMUV3: u8 = 4;

/// Hardware base addresses extracted from ACPI firmware tables.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcpiHardwareInfo {
    pub ecam_base: Option<u64>,
    pub ecam_start_bus: u8,
    pub ecam_end_bus: u8,
    pub vtd_drhd_base: Option<u64>,
    pub smmuv3_base: Option<u64>,
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let arr: [u8; 2] = bytes.get(off..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let arr: [u8; 4] = bytes.get(off..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let arr: [u8; 8] = bytes.get(off..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

/// Safely maps and slices an ACPI SDT table given its physical address.
///
/// Limine Base Revision 3 omits `ACPI_RECLAIMABLE` and `ACPI_NVS` regions from the
/// HHDM, so we explicitly map each table through the kernel MMIO window before reading.
unsafe fn read_sdt_table_phys<'a>(table_phys: u64) -> Option<(&'a [u8; 4], &'a [u8])> {
    if table_phys == 0 {
        return None;
    }
    let hdr_ptr = crate::arch::map_kernel_mmio_region(table_phys, SDT_HEADER_LEN).ok()? as *const u8;
    let hdr = unsafe { slice::from_raw_parts(hdr_ptr, SDT_HEADER_LEN) };
    let length = read_u32_le(hdr, 4)? as usize;
    if !(SDT_HEADER_LEN..=MAX_ACPI_TABLE_LEN).contains(&length) {
        return None;
    }
    let full_ptr = if ((table_phys & 0xFFF) as usize).saturating_add(length) <= 4096 {
        hdr_ptr
    } else {
        crate::arch::map_kernel_mmio_region(table_phys, length).ok()? as *const u8
    };
    let table = unsafe { slice::from_raw_parts(full_ptr, length) };
    let sig: &[u8; 4] = table.get(0..4)?.try_into().ok()?;
    Some((sig, table))
}

/// Parses an ACPI RSDP (v1 RSDT or v2 XSDT) and extracts MCFG, DMAR, and IORT
/// hardware discovery information.
///
/// `rsdp_addr` may be either a physical address or an HHDM-mapped virtual address.
pub fn parse_rsdp(rsdp_addr: u64) -> AcpiHardwareInfo {
    let mut info = AcpiHardwareInfo::default();
    let rsdp_ptr = map_firmware_region(rsdp_addr, RSDP_V2_MIN_LEN);
    if rsdp_ptr.is_null() {
        return info;
    }

    let v1 = unsafe { slice::from_raw_parts(rsdp_ptr, RSDP_V1_LEN) };
    if v1.get(0..8) != Some(RSDP_SIGNATURE.as_slice()) {
        return info;
    }

    let revision = v1[15];
    let rsdt_phys = read_u32_le(v1, 16).unwrap_or(0) as u64;

    if revision >= 2 {
        let v2 = unsafe { slice::from_raw_parts(rsdp_ptr, RSDP_V2_MIN_LEN) };
        let rsdp_len = read_u32_le(v2, 20).unwrap_or(0) as usize;
        let xsdt_phys = read_u64_le(v2, 24).unwrap_or(0);
        if rsdp_len >= RSDP_V2_MIN_LEN && rsdp_len <= MAX_ACPI_TABLE_LEN && xsdt_phys != 0 {
            walk_xsdt(xsdt_phys, &mut info);
            return info;
        }
    }

    if rsdt_phys != 0 {
        walk_rsdt(rsdt_phys, &mut info);
    }

    info
}

fn walk_xsdt(xsdt_phys: u64, info: &mut AcpiHardwareInfo) {
    let Some((sig, table)) = (unsafe { read_sdt_table_phys(xsdt_phys) }) else {
        return;
    };
    if sig != b"XSDT" {
        return;
    }

    let entries = &table[SDT_HEADER_LEN..];
    for chunk in entries.chunks_exact(8) {
        let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
            continue;
        };
        let table_phys = u64::from_le_bytes(arr);
        if table_phys == 0 {
            continue;
        }
        inspect_table_phys(table_phys, info);
    }
}

fn walk_rsdt(rsdt_phys: u64, info: &mut AcpiHardwareInfo) {
    let Some((sig, table)) = (unsafe { read_sdt_table_phys(rsdt_phys) }) else {
        return;
    };
    if sig != b"RSDT" {
        return;
    }

    let entries = &table[SDT_HEADER_LEN..];
    for chunk in entries.chunks_exact(4) {
        let Ok(arr) = <[u8; 4]>::try_from(chunk) else {
            continue;
        };
        let table_phys = u32::from_le_bytes(arr) as u64;
        if table_phys == 0 {
            continue;
        }
        inspect_table_phys(table_phys, info);
    }
}

fn inspect_table_phys(table_phys: u64, info: &mut AcpiHardwareInfo) {
    let Some((sig, table)) = (unsafe { read_sdt_table_phys(table_phys) }) else {
        return;
    };

    match sig {
        b"MCFG" => parse_mcfg(table, info),
        b"DMAR" => parse_dmar(table, info),
        b"IORT" => parse_iort(table, info),
        _ => {}
    }
}

fn parse_mcfg(table: &[u8], info: &mut AcpiHardwareInfo) {
    let Some(entries) = table.get(MCFG_ENTRIES_OFFSET..) else {
        return;
    };

    let mut found_segment0 = false;
    for entry in entries.chunks_exact(MCFG_ENTRY_LEN) {
        let Some(base_addr) = read_u64_le(entry, 0) else {
            continue;
        };
        let Some(segment) = read_u16_le(entry, 8) else {
            continue;
        };
        let start_bus = entry[10];
        let end_bus = entry[11];

        if base_addr == 0 || start_bus > end_bus {
            continue;
        }

        if info.ecam_base.is_none() || (segment == 0 && !found_segment0) {
            info.ecam_base = Some(base_addr);
            info.ecam_start_bus = start_bus;
            info.ecam_end_bus = end_bus;
            if segment == 0 {
                found_segment0 = true;
            }
        }
    }
}

fn parse_dmar(table: &[u8], info: &mut AcpiHardwareInfo) {
    if table.len() < DMAR_STRUCTS_OFFSET {
        return;
    }

    let mut offset = DMAR_STRUCTS_OFFSET;
    let mut found_pci_all = false;

    while let Some(next_end) = offset.checked_add(4) {
        if next_end > table.len() {
            break;
        }
        let Some(struct_type) = read_u16_le(table, offset) else {
            break;
        };
        let Some(struct_len) = read_u16_le(table, offset + 2).map(|v| v as usize) else {
            break;
        };
        if struct_len < 4 {
            break;
        }
        let Some(record_end) = offset.checked_add(struct_len) else {
            break;
        };
        if record_end > table.len() {
            break;
        }

        if struct_type == DMAR_TYPE_DRHD && struct_len >= 16 {
            let flags = table[offset + 4];
            if let Some(reg_base) = read_u64_le(table, offset + 8)
                && reg_base != 0
            {
                let include_pci_all = (flags & DMAR_DRHD_FLAG_INCLUDE_PCI_ALL) != 0;
                if info.vtd_drhd_base.is_none() || (include_pci_all && !found_pci_all) {
                    info.vtd_drhd_base = Some(reg_base);
                    if include_pci_all {
                        found_pci_all = true;
                    }
                }
            }
        }

        offset = record_end;
    }
}

fn parse_iort(table: &[u8], info: &mut AcpiHardwareInfo) {
    if table.len() < IORT_MIN_HEADER_LEN {
        return;
    }

    let Some(node_count) = read_u32_le(table, 36) else {
        return;
    };
    let Some(node_offset) = read_u32_le(table, 40).map(|v| v as usize) else {
        return;
    };
    if node_offset < SDT_HEADER_LEN || node_offset > table.len() {
        return;
    }

    let mut offset = node_offset;
    for _ in 0..node_count {
        let Some(hdr_end) = offset.checked_add(4) else {
            break;
        };
        if hdr_end > table.len() {
            break;
        }
        let node_type = table[offset];
        let Some(node_len) = read_u16_le(table, offset + 1).map(|v| v as usize) else {
            break;
        };
        if node_len < 4 {
            break;
        }
        let Some(node_end) = offset.checked_add(node_len) else {
            break;
        };
        if node_end > table.len() {
            break;
        }

        if node_type == IORT_NODE_TYPE_SMMUV3 && node_len >= 24 {
            if let Some(base_addr) = read_u64_le(table, offset + 16)
                && base_addr != 0
                && info.smmuv3_base.is_none()
            {
                info.smmuv3_base = Some(base_addr);
            }
        }

        offset = node_end;
    }
}
