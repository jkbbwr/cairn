//! NVMe 1.4 Admin & NVM I/O command constructors, PRP1/PRP2 address encoding,
//! and Identify Controller / Identify Namespace parsers.

use cairn_abi::PAGE_SIZE;

use crate::regs::NvmeSqe;

/// Size in bytes of NVMe Identify data structures (Controller & Namespace).
pub const IDENTIFY_DATA_LEN: usize = 4096;

/// NVMe 1.4 Admin Command Set opcodes (NVMe 1.4 §5).
pub mod admin_opcode {
    /// Delete I/O Submission Queue (`0x00`).
    pub const DELETE_IO_SQ: u8 = 0x00;
    /// Create I/O Submission Queue (`0x01`).
    pub const CREATE_IO_SQ: u8 = 0x01;
    /// Delete I/O Completion Queue (`0x04`).
    pub const DELETE_IO_CQ: u8 = 0x04;
    /// Create I/O Completion Queue (`0x05`).
    pub const CREATE_IO_CQ: u8 = 0x05;
    /// Identify (`0x06`).
    pub const IDENTIFY: u8 = 0x06;
}

/// NVMe 1.4 NVM I/O Command Set opcodes (NVMe 1.4 §6).
pub mod nvm_opcode {
    /// Flush volatile write cache (`0x00`).
    pub const FLUSH: u8 = 0x00;
    /// Write logical blocks (`0x01`).
    pub const WRITE: u8 = 0x01;
    /// Read logical blocks (`0x02`).
    pub const READ: u8 = 0x02;
    /// Dataset Management (`0x09`, e.g., Deallocate / TRIM).
    pub const DATASET_MANAGEMENT: u8 = 0x09;
}

/// Maximum number of 64-bit page pointers fitting in a single 4 KiB NVMe PRP List page.
pub const PRP_LIST_MAX_ENTRIES: usize = PAGE_SIZE / core::mem::size_of::<u64>();

/// Dataset Management `CDW11` Attribute – Deallocate (`AD`, bit 2 = TRIM, NVMe 1.4 §6.7).
pub const DSM_ATTR_DEALLOCATE: u32 = 1 << 2;

/// Single 16-byte Dataset Management Range Definition (NVMe 1.4 §6.7, Figure 211).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvmeDsmRange {
    /// Context Attributes (`cattr`).
    pub context_attrs: u32,
    /// Length in native logical blocks (`nlb`, 1-based).
    pub block_count: u32,
    /// Starting Logical Block Address (`slba`).
    pub slba: u64,
}

const _: () = {
    assert!(core::mem::size_of::<NvmeDsmRange>() == 16);
    assert!(core::mem::offset_of!(NvmeDsmRange, context_attrs) == 0);
    assert!(core::mem::offset_of!(NvmeDsmRange, block_count) == 4);
    assert!(core::mem::offset_of!(NvmeDsmRange, slba) == 8);
};

/// Identify Controller or Namespace Structure (`CNS`) selectors (NVMe 1.4 §5.15).
pub mod identify_cns {
    /// Identify Namespace data structure for the specified `NSID`.
    pub const NAMESPACE: u8 = 0x00;
    /// Identify Controller data structure.
    pub const CONTROLLER: u8 = 0x01;
    /// Active Namespace ID list.
    pub const ACTIVE_NS_LIST: u8 = 0x02;
}

/// Encodes `(PRP1, PRP2)` for a contiguous IOVA transfer of `byte_len` bytes starting at `buf_iova`
/// using 4 KiB host memory pages (`MPS = 0`, NVMe 1.4 §4.3).
///
/// - Single-page transfers (entire buffer fits within the starting 4 KiB page):
///   returns `Some((buf_iova, 0))`.
/// - Two-page transfers (crosses a single 4 KiB page boundary, up to 2 pages total):
///   returns `Some((buf_iova, next_page_iova))` where `next_page_iova` is 4 KiB-aligned.
/// - Returns `None` if `byte_len == 0`, `buf_iova == 0`, `buf_iova` is not 4-byte aligned
///   (NVMe 1.4 §4.3 requires DWORD-aligned PRP1), overflow occurs, or the transfer spans more
///   than 2 pages (which would require a PRP list).
#[inline]
pub const fn encode_prp_pair(buf_iova: u64, byte_len: usize) -> Option<(u64, u64)> {
    if buf_iova == 0 || (buf_iova & 0x3) != 0 || byte_len == 0 {
        return None;
    }
    let page = PAGE_SIZE as u64;
    let page_mask = page - 1;
    let page_off = buf_iova & page_mask;
    let first_page_bytes = page - page_off;
    let len = byte_len as u64;

    if len <= first_page_bytes {
        Some((buf_iova, 0))
    } else if len <= first_page_bytes + page {
        let Some(second_page) = (buf_iova & !page_mask).checked_add(page) else {
            return None;
        };
        Some((buf_iova, second_page))
    } else {
        None
    }
}

/// Encodes `(PRP1, PRP2, list_entries_written)` for a contiguous IOVA transfer of `byte_len`
/// bytes starting at `buf_iova`, using a single 4 KiB PRP List page at `prp_list_iova`
/// whenever the transfer spans more than 2 host pages (NVMe 1.4 §4.3).
///
/// - 1 page: returns `Some((buf_iova, 0, 0))`.
/// - 2 pages: returns `Some((buf_iova, second_page_iova, 0))` (`prp_list_out` untouched).
/// - `3..=(1 + prp_list_out.len().min(PRP_LIST_MAX_ENTRIES))` pages: populates
///   `prp_list_out[0..n]` with the 4 KiB-aligned IOVAs of pages `2..=N` and returns
///   `Some((buf_iova, prp_list_iova, n))`.
/// - Returns `None` if `buf_iova == 0`, `buf_iova` is not DWORD-aligned, `byte_len == 0`,
///   `prp_list_iova` is not 4 KiB-aligned (when needed), arithmetic overflows, or the transfer
///   exceeds the capacity of `prp_list_out` / a single 4 KiB PRP List page.
pub fn encode_prp_with_list(
    buf_iova: u64,
    byte_len: usize,
    prp_list_iova: u64,
    prp_list_out: &mut [u64],
) -> Option<(u64, u64, usize)> {
    if let Some((prp1, prp2)) = encode_prp_pair(buf_iova, byte_len) {
        return Some((prp1, prp2, 0));
    }
    if buf_iova == 0 || (buf_iova & 0x3) != 0 || byte_len == 0 {
        return None;
    }
    let page = PAGE_SIZE as u64;
    let page_mask = page - 1;
    if prp_list_iova == 0 || (prp_list_iova & page_mask) != 0 {
        return None;
    }

    let page_off = buf_iova & page_mask;
    let first_page_bytes = page - page_off;
    let remaining = (byte_len as u64).checked_sub(first_page_bytes)?;
    let extra_pages = remaining.div_ceil(page) as usize;
    if extra_pages < 2 || extra_pages > prp_list_out.len() || extra_pages > PRP_LIST_MAX_ENTRIES {
        return None;
    }

    let base_page = buf_iova & !page_mask;
    for (idx, slot) in prp_list_out[..extra_pages].iter_mut().enumerate() {
        let page_offset = ((idx as u64) + 1).checked_mul(page)?;
        *slot = base_page.checked_add(page_offset)?;
    }

    Some((buf_iova, prp_list_iova, extra_pages))
}

/// Builds a generic Admin `Identify` (`0x06`) command.
#[inline]
pub const fn identify(cid: u16, nsid: u32, cns: u8, prp1: u64, prp2: u64) -> NvmeSqe {
    let mut sqe = NvmeSqe::new(admin_opcode::IDENTIFY, cid);
    sqe.nsid = nsid;
    sqe.prp1 = prp1;
    sqe.prp2 = prp2;
    sqe.cdw10 = cns as u32;
    sqe
}

/// Builds an Admin `Identify Controller` (`0x06`, `CNS = 1`) command.
///
/// `prp1` must be a 4 KiB-aligned IOVA pointing to a 4096-byte writable DMA buffer.
#[inline]
pub const fn identify_controller(cid: u16, prp1: u64) -> NvmeSqe {
    identify(cid, 0, identify_cns::CONTROLLER, prp1, 0)
}

/// Builds an Admin `Identify Namespace` (`0x06`, `CNS = 0`) command for namespace `nsid`.
///
/// `prp1` must be a 4 KiB-aligned IOVA pointing to a 4096-byte writable DMA buffer.
#[inline]
pub const fn identify_namespace(cid: u16, nsid: u32, prp1: u64) -> NvmeSqe {
    identify(cid, nsid, identify_cns::NAMESPACE, prp1, 0)
}

/// Builds an Admin `Create I/O Completion Queue` (`0x05`) command (physically contiguous `PC=1`).
///
/// - `qid`: Completion Queue identifier (`1..=65535`).
/// - `queue_size`: 1-based queue entry count (encoded 0's-based into `CDW10[31:16]`).
/// - `prp1`: 4 KiB-aligned IOVA of the CQ ring memory.
/// - `iv`: Interrupt Vector (`CDW11[31:16]`).
/// - `ien`: Interrupts Enabled (`CDW11[1]`, `false` for polled operation).
#[inline]
pub const fn create_io_cq(
    cid: u16,
    qid: u16,
    queue_size: u16,
    prp1: u64,
    iv: u16,
    ien: bool,
) -> NvmeSqe {
    let qsize_zero_based = queue_size.saturating_sub(1) as u32;
    let mut sqe = NvmeSqe::new(admin_opcode::CREATE_IO_CQ, cid);
    sqe.prp1 = prp1;
    sqe.cdw10 = (qid as u32) | (qsize_zero_based << 16);
    // Bit 0: PC = 1 (Physically Contiguous).
    sqe.cdw11 = 1u32 | ((ien as u32) << 1) | ((iv as u32) << 16);
    sqe
}

/// Builds an Admin `Create I/O Submission Queue` (`0x01`) command (physically contiguous `PC=1`).
///
/// - `qid`: Submission Queue identifier (`1..=65535`).
/// - `cqid`: Associated Completion Queue identifier (`CDW11[31:16]`).
/// - `queue_size`: 1-based queue entry count (encoded 0's-based into `CDW10[31:16]`).
/// - `prp1`: 4 KiB-aligned IOVA of the SQ ring memory.
#[inline]
pub const fn create_io_sq(
    cid: u16,
    qid: u16,
    cqid: u16,
    queue_size: u16,
    prp1: u64,
) -> NvmeSqe {
    let qsize_zero_based = queue_size.saturating_sub(1) as u32;
    let mut sqe = NvmeSqe::new(admin_opcode::CREATE_IO_SQ, cid);
    sqe.prp1 = prp1;
    sqe.cdw10 = (qid as u32) | (qsize_zero_based << 16);
    // Bit 0: PC = 1 (Physically Contiguous), QPRIO = 0 (Urgent).
    sqe.cdw11 = 1u32 | ((cqid as u32) << 16);
    sqe
}

/// Builds an Admin `Delete I/O Submission Queue` (`0x00`) command for `qid`.
#[inline]
pub const fn delete_io_sq(cid: u16, qid: u16) -> NvmeSqe {
    let mut sqe = NvmeSqe::new(admin_opcode::DELETE_IO_SQ, cid);
    sqe.cdw10 = qid as u32;
    sqe
}

/// Builds an Admin `Delete I/O Completion Queue` (`0x04`) command for `qid`.
#[inline]
pub const fn delete_io_cq(cid: u16, qid: u16) -> NvmeSqe {
    let mut sqe = NvmeSqe::new(admin_opcode::DELETE_IO_CQ, cid);
    sqe.cdw10 = qid as u32;
    sqe
}

/// Builds an NVM `Flush` (`0x00`) command for namespace `nsid`.
#[inline]
pub const fn nvm_flush(cid: u16, nsid: u32) -> NvmeSqe {
    let mut sqe = NvmeSqe::new(nvm_opcode::FLUSH, cid);
    sqe.nsid = nsid;
    sqe
}

/// Builds an NVM `Dataset Management` (`0x09`) Deallocate (`TRIM`) command (NVMe 1.4 §6.7).
///
/// - `range_count`: 1-based number of 16-byte [`NvmeDsmRange`] entries at `prp1` (`1..=256`,
///   encoded 0's-based into `CDW10[7:0]`).
/// - `prp1`: DWORD-aligned IOVA pointing to the contiguous [`NvmeDsmRange`] list buffer
///   (up to 256 ranges = 4 KiB, fitting within a single host page).
#[inline]
pub const fn nvm_dataset_management_dealloc(
    cid: u16,
    nsid: u32,
    range_count: u16,
    prp1: u64,
) -> NvmeSqe {
    let nr = range_count.saturating_sub(1);
    let nr_clamped = if nr > 255 { 255 } else { nr } as u32;
    let mut sqe = NvmeSqe::new(nvm_opcode::DATASET_MANAGEMENT, cid);
    sqe.nsid = nsid;
    sqe.prp1 = prp1;
    sqe.prp2 = 0;
    sqe.cdw10 = nr_clamped;
    sqe.cdw11 = DSM_ATTR_DEALLOCATE;
    sqe
}

/// Builds an NVM `Read` (`0x02`) command with explicit `prp1` and `prp2`.
///
/// - `slba`: 64-bit starting logical block address (in namespace native blocks).
/// - `block_count`: 1-based number of logical blocks to read (encoded 0's-based into `CDW12[15:0]`).
#[inline]
pub const fn nvm_read(
    cid: u16,
    nsid: u32,
    slba: u64,
    block_count: u16,
    prp1: u64,
    prp2: u64,
) -> NvmeSqe {
    let nlb = block_count.saturating_sub(1) as u32;
    let mut sqe = NvmeSqe::new(nvm_opcode::READ, cid);
    sqe.nsid = nsid;
    sqe.prp1 = prp1;
    sqe.prp2 = prp2;
    sqe.cdw10 = slba as u32;
    sqe.cdw11 = (slba >> 32) as u32;
    sqe.cdw12 = nlb;
    sqe
}

/// Builds an NVM `Write` (`0x01`) command with explicit `prp1` and `prp2`.
///
/// - `slba`: 64-bit starting logical block address (in namespace native blocks).
/// - `block_count`: 1-based number of logical blocks to write (encoded 0's-based into `CDW12[15:0]`).
#[inline]
pub const fn nvm_write(
    cid: u16,
    nsid: u32,
    slba: u64,
    block_count: u16,
    prp1: u64,
    prp2: u64,
) -> NvmeSqe {
    let nlb = block_count.saturating_sub(1) as u32;
    let mut sqe = NvmeSqe::new(nvm_opcode::WRITE, cid);
    sqe.nsid = nsid;
    sqe.prp1 = prp1;
    sqe.prp2 = prp2;
    sqe.cdw10 = slba as u32;
    sqe.cdw11 = (slba >> 32) as u32;
    sqe.cdw12 = nlb;
    sqe
}

/// Builds an NVM `Read` (`0x02`) command automatically encoding `(PRP1, PRP2)` for a
/// 1-page or 2-page contiguous IOVA transfer (including 4 KiB page-boundary crossings).
#[inline]
pub const fn nvm_read_iova(
    cid: u16,
    nsid: u32,
    slba: u64,
    block_count: u16,
    block_size: usize,
    buf_iova: u64,
) -> Option<NvmeSqe> {
    if block_count == 0 || block_size == 0 {
        return None;
    }
    let Some(byte_len) = (block_count as usize).checked_mul(block_size) else {
        return None;
    };
    let Some((prp1, prp2)) = encode_prp_pair(buf_iova, byte_len) else {
        return None;
    };
    Some(nvm_read(cid, nsid, slba, block_count, prp1, prp2))
}

/// Builds an NVM `Write` (`0x01`) command automatically encoding `(PRP1, PRP2)` for a
/// 1-page or 2-page contiguous IOVA transfer (including 4 KiB page-boundary crossings).
#[inline]
pub const fn nvm_write_iova(
    cid: u16,
    nsid: u32,
    slba: u64,
    block_count: u16,
    block_size: usize,
    buf_iova: u64,
) -> Option<NvmeSqe> {
    if block_count == 0 || block_size == 0 {
        return None;
    }
    let Some(byte_len) = (block_count as usize).checked_mul(block_size) else {
        return None;
    };
    let Some((prp1, prp2)) = encode_prp_pair(buf_iova, byte_len) else {
        return None;
    };
    Some(nvm_write(cid, nsid, slba, block_count, prp1, prp2))
}

#[inline]
fn read_le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Trims leading/trailing ASCII spaces and NUL bytes and sanitizes non-ASCII bytes
/// into a fixed-size UTF-8-safe byte buffer.
fn parse_nvme_ascii<const N: usize>(raw: &[u8]) -> ([u8; N], usize) {
    let mut start = 0usize;
    let mut end = raw.len().min(N);
    while start < end && (raw[start] == b' ' || raw[start] == 0) {
        start += 1;
    }
    while end > start && (raw[end - 1] == b' ' || raw[end - 1] == 0) {
        end -= 1;
    }
    let mut out = [0u8; N];
    let len = end - start;
    for (i, &b) in raw[start..end].iter().enumerate() {
        out[i] = if (0x20..=0x7E).contains(&b) { b } else { b'?' };
    }
    (out, len)
}

/// Parsed fields from the 4096-byte NVMe Identify Controller structure (NVMe 1.4 Figure 249).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentifyController {
    /// PCI Vendor ID (`VID`, bytes `0..2`).
    pub vid: u16,
    /// PCI Subsystem Vendor ID (`SSVID`, bytes `2..4`).
    pub ssvid: u16,
    serial_buf: [u8; 20],
    serial_len: usize,
    model_buf: [u8; 40],
    model_len: usize,
    firmware_buf: [u8; 8],
    firmware_len: usize,
    /// Maximum Data Transfer Size (`MDTS`, byte `77`, `0` = no limit).
    pub mdts: u8,
    /// Controller ID (`CNTLID`, bytes `78..80`).
    pub cntlid: u16,
    /// NVMe Specification Version (`VER`, bytes `80..84`).
    pub ver: u32,
    /// Number of Namespaces (`NN`, bytes `516..520`).
    pub nn: u32,
}

impl IdentifyController {
    /// Parses a 4096-byte Identify Controller buffer.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < IDENTIFY_DATA_LEN {
            return None;
        }
        let vid = read_le_u16(buf, 0);
        let ssvid = read_le_u16(buf, 2);
        let (serial_buf, serial_len) = parse_nvme_ascii::<20>(&buf[4..24]);
        let (model_buf, model_len) = parse_nvme_ascii::<40>(&buf[24..64]);
        let (firmware_buf, firmware_len) = parse_nvme_ascii::<8>(&buf[64..72]);
        let mdts = buf[77];
        let cntlid = read_le_u16(buf, 78);
        let ver = read_le_u32(buf, 80);
        let nn = read_le_u32(buf, 516);

        Some(Self {
            vid,
            ssvid,
            serial_buf,
            serial_len,
            model_buf,
            model_len,
            firmware_buf,
            firmware_len,
            mdts,
            cntlid,
            ver,
            nn,
        })
    }

    /// Trimmed ASCII Serial Number (`SN`, bytes `4..24`).
    #[inline]
    pub fn serial(&self) -> &str {
        core::str::from_utf8(&self.serial_buf[..self.serial_len]).unwrap_or("")
    }

    /// Trimmed ASCII Model Number (`MN`, bytes `24..64`).
    #[inline]
    pub fn model(&self) -> &str {
        core::str::from_utf8(&self.model_buf[..self.model_len]).unwrap_or("")
    }

    /// Trimmed ASCII Firmware Revision (`FR`, bytes `64..72`).
    #[inline]
    pub fn firmware(&self) -> &str {
        core::str::from_utf8(&self.firmware_buf[..self.firmware_len]).unwrap_or("")
    }

    /// Maximum single-command data transfer size in bytes, or `None` if unlimited (`MDTS == 0`).
    #[inline]
    pub const fn max_transfer_bytes(&self, min_page_size: usize) -> Option<usize> {
        if self.mdts == 0 || self.mdts >= 32 {
            return None;
        }
        min_page_size.checked_shl(self.mdts as u32)
    }
}

/// Parsed fields from the 4096-byte NVMe Identify Namespace structure (NVMe 1.4 Figure 247).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentifyNamespace {
    /// Namespace Size (`NSZE`, bytes `0..8`) in native logical blocks.
    pub nsze: u64,
    /// Namespace Capacity (`NCAP`, bytes `8..16`) in native logical blocks.
    pub ncap: u64,
    /// Namespace Utilization (`NUSE`, bytes `16..24`) in native logical blocks.
    pub nuse: u64,
    /// Active LBA Format index (`FLBAS[3:0]`, `0..=15`).
    pub active_lbaf: u8,
    /// LBA Data Size exponent (`LBADS`, `9` => 512B, `12` => 4096B).
    pub lbads: u8,
    /// Metadata Size per LBA in bytes (`MS`).
    pub metadata_size: u16,
    /// Active native LBA sector size in bytes (`1 << lbads`).
    pub lba_size: u32,
}

impl IdentifyNamespace {
    /// Parses a 4096-byte Identify Namespace buffer.
    ///
    /// Validates that `active_lbaf <= nlbaf` (max 15) and `9 <= lbads <= 16`
    /// (512 bytes to 64 KiB native logical blocks).
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < IDENTIFY_DATA_LEN {
            return None;
        }
        let nsze = read_le_u64(buf, 0);
        let ncap = read_le_u64(buf, 8);
        let nuse = read_le_u64(buf, 16);
        let nlbaf = buf[25];
        let flbas = buf[26];
        let active_lbaf = flbas & 0x0F;
        if active_lbaf > nlbaf || active_lbaf >= 16 {
            return None;
        }

        let lbaf_off = 128 + (active_lbaf as usize) * 4;
        let lbaf_entry = read_le_u32(buf, lbaf_off);
        let metadata_size = (lbaf_entry & 0xFFFF) as u16;
        let lbads = ((lbaf_entry >> 16) & 0xFF) as u8;
        if !(9..=16).contains(&lbads) {
            return None;
        }
        let lba_size = 1u32 << lbads;

        Some(Self {
            nsze,
            ncap,
            nuse,
            active_lbaf,
            lbads,
            metadata_size,
            lba_size,
        })
    }

    /// Total namespace capacity in bytes (`nsze * lba_size`).
    #[inline]
    pub const fn capacity_bytes(&self) -> Option<u64> {
        self.nsze.checked_mul(self.lba_size as u64)
    }

    /// Total namespace capacity expressed in 512-byte sectors.
    #[inline]
    pub const fn capacity_512b_sectors(&self) -> Option<u64> {
        let ratio = (self.lba_size as u64) / 512;
        self.nsze.checked_mul(ratio)
    }
}
