#![allow(dead_code)]

//! Zero-dependency Flattened Device Tree (FDT / DTB) parser for PCIe ECAM,
//! ARM SMMUv3, and RISC-V IOMMU hardware discovery.

use core::slice;
use core::sync::atomic::{AtomicU64, Ordering};

use cairn_abi::hwcap;

use super::map_firmware_region;

/// Cached RISC-V ISA `hwcap` flags extracted from FDT `riscv,isa` / `riscv,isa-extensions`.
static RISCV_ISA_HWCAP: AtomicU64 = AtomicU64::new(0);

/// Returns RISC-V ISA `hwcap` flags parsed from the FDT (`RISCV_RVV` / `RISCV_ZKN`), or `0`.
#[inline]
pub fn riscv_isa_hwcap() -> u64 {
    RISCV_ISA_HWCAP.load(Ordering::Acquire)
}

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_HEADER_LEN: usize = 40;
/// Upper bound on DTB size to guard against corrupt firmware headers.
const MAX_DTB_SIZE: usize = 16 * 1024 * 1024;

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

const MAX_NODE_DEPTH: usize = 32;

/// Hardware base addresses extracted from a Flattened Device Tree blob.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DtbHardwareInfo {
    pub ecam_base: Option<u64>,
    pub ecam_size: u64,
    pub smmuv3_base: Option<u64>,
    pub riscv_iommu_base: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MatchedDevice {
    Ecam,
    SmmuV3,
    RiscvIommu,
}

#[derive(Clone, Copy)]
struct NodeFrame<'a> {
    /// `#address-cells` for direct children of this node.
    child_addr_cells: u32,
    /// `#size-cells` for direct children of this node.
    child_size_cells: u32,
    /// `compatible` match recorded for this node.
    matched: Option<MatchedDevice>,
    /// Raw `reg` property slice recorded for this node.
    reg: Option<&'a [u8]>,
}

impl<'a> NodeFrame<'a> {
    const fn new() -> Self {
        Self {
            child_addr_cells: 2,
            child_size_cells: 2,
            matched: None,
            reg: None,
        }
    }
}

#[inline]
fn read_u32_be(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let arr: [u8; 4] = bytes.get(off..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

#[inline]
fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

#[inline]
fn read_cstr_bytes(bytes: &[u8], off: usize) -> Option<&[u8]> {
    let tail = bytes.get(off..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    Some(&tail[..nul])
}

/// Decodes a big-endian cell integer (`1`, `2`, or `3` 32-bit cells) into `u64`.
fn read_cells_be(data: &[u8], off: usize, cells: u32) -> Option<u64> {
    match cells {
        0 => Some(0),
        1 => read_u32_be(data, off).map(|v| v as u64),
        2 => {
            let hi = read_u32_be(data, off)? as u64;
            let lo = read_u32_be(data, off.checked_add(4)?)? as u64;
            Some((hi << 32) | lo)
        }
        3 => {
            // 3-cell PCI-style address: skip high attributes cell, take 64-bit address.
            let hi = read_u32_be(data, off.checked_add(4)?)? as u64;
            let lo = read_u32_be(data, off.checked_add(8)?)? as u64;
            Some((hi << 32) | lo)
        }
        _ => None,
    }
}

fn match_compatible(prop_val: &[u8]) -> Option<MatchedDevice> {
    for entry in prop_val.split(|&b| b == 0) {
        match entry {
            b"pci-host-ecam-generic" => return Some(MatchedDevice::Ecam),
            b"arm,smmu-v3" => return Some(MatchedDevice::SmmuV3),
            b"riscv,iommu" => return Some(MatchedDevice::RiscvIommu),
            _ => {}
        }
    }
    None
}

fn parse_riscv_isa_string(prop_val: &[u8]) -> u64 {
    let raw = match prop_val.iter().position(|&b| b == 0) {
        Some(nul) => &prop_val[..nul],
        None => prop_val,
    };
    let tail = if raw.len() >= 4
        && raw[0].eq_ignore_ascii_case(&b'r')
        && raw[1].eq_ignore_ascii_case(&b'v')
        && (raw[2..4] == *b"64" || raw[2..4] == *b"32")
    {
        &raw[4..]
    } else {
        raw
    };

    let mut caps = 0u64;
    for (idx, part) in tail.split(|&b| b == b'_').enumerate() {
        if idx == 0 {
            if part.iter().any(|&b| b == b'v' || b == b'V') {
                caps |= hwcap::RISCV_RVV;
            }
        } else if part.eq_ignore_ascii_case(b"v") {
            caps |= hwcap::RISCV_RVV;
        } else if part.eq_ignore_ascii_case(b"zkn") {
            caps |= hwcap::RISCV_ZKN;
        }
    }
    caps
}

fn parse_riscv_isa_extensions(prop_val: &[u8]) -> u64 {
    let mut caps = 0u64;
    for entry in prop_val.split(|&b| b == 0) {
        if entry.eq_ignore_ascii_case(b"v") {
            caps |= hwcap::RISCV_RVV;
        } else if entry.eq_ignore_ascii_case(b"zkn") {
            caps |= hwcap::RISCV_ZKN;
        }
    }
    caps
}

/// Parses a Flattened Device Tree (DTB) blob and extracts PCIe ECAM, ARM SMMUv3,
/// and RISC-V IOMMU base addresses.
///
/// `dtb_addr` may be either a physical address or an HHDM-mapped virtual address.
pub fn parse_dtb(dtb_addr: u64) -> DtbHardwareInfo {
    let mut info = DtbHardwareInfo::default();
    let hdr_ptr = map_firmware_region(dtb_addr, FDT_HEADER_LEN);
    if hdr_ptr.is_null() {
        return info;
    }

    let hdr = unsafe { slice::from_raw_parts(hdr_ptr, FDT_HEADER_LEN) };
    if read_u32_be(hdr, 0) != Some(FDT_MAGIC) {
        return info;
    }

    let Some(totalsize) = read_u32_be(hdr, 4).map(|v| v as usize) else {
        return info;
    };
    if !(FDT_HEADER_LEN..=MAX_DTB_SIZE).contains(&totalsize) {
        return info;
    }

    let ptr = map_firmware_region(dtb_addr, totalsize);
    if ptr.is_null() {
        return info;
    }

    let Some(off_dt_struct) = read_u32_be(hdr, 8).map(|v| v as usize) else {
        return info;
    };
    let Some(off_dt_strings) = read_u32_be(hdr, 12).map(|v| v as usize) else {
        return info;
    };
    let Some(size_dt_strings) = read_u32_be(hdr, 32).map(|v| v as usize) else {
        return info;
    };
    let Some(size_dt_struct) = read_u32_be(hdr, 36).map(|v| v as usize) else {
        return info;
    };

    let Some(struct_end) = off_dt_struct.checked_add(size_dt_struct) else {
        return info;
    };
    let Some(strings_end) = off_dt_strings.checked_add(size_dt_strings) else {
        return info;
    };
    if struct_end > totalsize || strings_end > totalsize {
        return info;
    }

    let blob = unsafe { slice::from_raw_parts(ptr, totalsize) };
    let struct_block = &blob[off_dt_struct..struct_end];
    let strings_block = &blob[off_dt_strings..strings_end];

    let mut stack = [NodeFrame::new(); MAX_NODE_DEPTH];
    let mut depth: usize = 0;
    let mut off: usize = 0;

    while let Some(token) = read_u32_be(struct_block, off) {
        let Some(after_tok) = off.checked_add(4) else {
            break;
        };
        off = after_tok;

        match token {
            FDT_BEGIN_NODE => {
                let Some(name_bytes) = read_cstr_bytes(struct_block, off) else {
                    break;
                };
                let Some(name_total) = name_bytes.len().checked_add(1).and_then(align4) else {
                    break;
                };
                let Some(next_off) = off.checked_add(name_total) else {
                    break;
                };
                if next_off > struct_block.len() {
                    break;
                }
                off = next_off;

                if depth < MAX_NODE_DEPTH {
                    stack[depth] = NodeFrame::new();
                }
                depth += 1;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    break;
                }
                depth -= 1;

                if depth < MAX_NODE_DEPTH {
                    let frame = stack[depth];
                    if let (Some(kind), Some(reg)) = (frame.matched, frame.reg) {
                        let (addr_cells, size_cells) = if depth > 0 {
                            (
                                stack[depth - 1].child_addr_cells,
                                stack[depth - 1].child_size_cells,
                            )
                        } else {
                            (2, 2)
                        };

                        if let Some(addr) = read_cells_be(reg, 0, addr_cells) {
                            let size_off = (addr_cells as usize).saturating_mul(4);
                            let size = read_cells_be(reg, size_off, size_cells).unwrap_or(0);
                            if addr != 0 {
                                match kind {
                                    MatchedDevice::Ecam => {
                                        if info.ecam_base.is_none() {
                                            info.ecam_base = Some(addr);
                                            info.ecam_size = size;
                                        }
                                    }
                                    MatchedDevice::SmmuV3 => {
                                        if info.smmuv3_base.is_none() {
                                            info.smmuv3_base = Some(addr);
                                        }
                                    }
                                    MatchedDevice::RiscvIommu => {
                                        if info.riscv_iommu_base.is_none() {
                                            info.riscv_iommu_base = Some(addr);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            FDT_PROP => {
                let Some(prop_len) = read_u32_be(struct_block, off).map(|v| v as usize) else {
                    break;
                };
                let Some(name_off) = read_u32_be(struct_block, off + 4).map(|v| v as usize) else {
                    break;
                };
                let Some(val_start) = off.checked_add(8) else {
                    break;
                };
                let Some(val_end) = val_start.checked_add(prop_len) else {
                    break;
                };
                let Some(padded_len) = align4(prop_len) else {
                    break;
                };
                let Some(next_off) = val_start.checked_add(padded_len) else {
                    break;
                };
                if val_end > struct_block.len() || next_off > struct_block.len() {
                    break;
                }

                let prop_val = &struct_block[val_start..val_end];
                if depth > 0 && depth <= MAX_NODE_DEPTH {
                    if let Some(prop_name) = read_cstr_bytes(strings_block, name_off) {
                        let cur = &mut stack[depth - 1];
                        match prop_name {
                            b"#address-cells" => {
                                if let Some(v) = read_u32_be(prop_val, 0) {
                                    cur.child_addr_cells = v;
                                }
                            }
                            b"#size-cells" => {
                                if let Some(v) = read_u32_be(prop_val, 0) {
                                    cur.child_size_cells = v;
                                }
                            }
                            b"compatible" => {
                                if cur.matched.is_none() {
                                    cur.matched = match_compatible(prop_val);
                                }
                            }
                            b"reg" => {
                                cur.reg = Some(prop_val);
                            }
                            b"riscv,isa" => {
                                let caps = parse_riscv_isa_string(prop_val);
                                if caps != 0 {
                                    RISCV_ISA_HWCAP.fetch_or(caps, Ordering::Release);
                                }
                            }
                            b"riscv,isa-extensions" => {
                                let caps = parse_riscv_isa_extensions(prop_val);
                                if caps != 0 {
                                    RISCV_ISA_HWCAP.fetch_or(caps, Ordering::Release);
                                }
                            }
                            _ => {}
                        }
                    }
                }

                off = next_off;
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => break,
        }
    }

    info
}
