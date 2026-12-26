//! NVMe 1.4 BAR0 Controller Registers, bitfield helpers, doorbell calculations,
//! and Submission/Completion Queue entry layouts (NVMe Base Specification 1.4 §3–§4).

use core::mem::{offset_of, size_of};

/// Controller Capabilities (64-bit, RO, NVMe 1.4 §3.1.1).
pub const REG_CAP: usize = 0x0000;
/// Version (32-bit, RO, NVMe 1.4 §3.1.2).
pub const REG_VS: usize = 0x0008;
/// Interrupt Mask Set (32-bit, RW, NVMe 1.4 §3.1.3).
pub const REG_INTMS: usize = 0x000C;
/// Interrupt Mask Clear (32-bit, RW, NVMe 1.4 §3.1.4).
pub const REG_INTMC: usize = 0x0010;
/// Controller Configuration (32-bit, RW, NVMe 1.4 §3.1.5).
pub const REG_CC: usize = 0x0014;
/// Controller Status (32-bit, RO, NVMe 1.4 §3.1.6).
pub const REG_CSTS: usize = 0x001C;
/// NVM Subsystem Reset (32-bit, RW, optional, NVMe 1.4 §3.1.7).
pub const REG_NSSR: usize = 0x0020;
/// Admin Queue Attributes (32-bit, RW, NVMe 1.4 §3.1.8).
pub const REG_AQA: usize = 0x0024;
/// Admin Submission Queue Base Address (64-bit, RW, NVMe 1.4 §3.1.9).
pub const REG_ASQ: usize = 0x0028;
/// Admin Completion Queue Base Address (64-bit, RW, NVMe 1.4 §3.1.10).
pub const REG_ACQ: usize = 0x0030;
/// Base BAR0 offset of Queue Submission/Completion Doorbells (NVMe 1.4 §3.1.24).
pub const REG_DOORBELL_BASE: usize = 0x1000;

/// Computes the NVMe doorbell stride in bytes from raw `CAP`: `4 << ((cap >> 32) & 0xF)`.
#[inline]
pub const fn doorbell_stride(cap: u64) -> usize {
    4usize << ((cap >> 32) & 0xF)
}

/// Computes the BAR0 byte offset of Submission Queue `qid`'s Tail Doorbell.
#[inline]
pub const fn sq_tail_doorbell_offset(qid: u16, stride_bytes: usize) -> usize {
    REG_DOORBELL_BASE + (2 * (qid as usize)) * stride_bytes
}

/// Computes the BAR0 byte offset of Completion Queue `qid`'s Head Doorbell.
#[inline]
pub const fn cq_head_doorbell_offset(qid: u16, stride_bytes: usize) -> usize {
    REG_DOORBELL_BASE + (2 * (qid as usize) + 1) * stride_bytes
}

/// Encodes the Admin Queue Attributes (`AQA`) register from 1-based SQ and CQ entry counts.
///
/// Both `asqs_entries` and `acqs_entries` are clamped to `1..=4096` and encoded 0's-based
/// into `ASQS` (bits `[11:0]`) and `ACQS` (bits `[27:16]`).
#[inline]
pub const fn encode_aqa(asqs_entries: u16, acqs_entries: u16) -> u32 {
    let asqs = asqs_entries.saturating_sub(1) & 0x0FFF;
    let acqs = acqs_entries.saturating_sub(1) & 0x0FFF;
    (asqs as u32) | ((acqs as u32) << 16)
}

/// NVMe Controller Capabilities (`CAP`, 64-bit) register bitfield helper.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapReg(pub u64);

impl CapReg {
    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Maximum Queue Entries Supported (0's based, bits `[15:0]`).
    #[inline]
    pub const fn mqes(self) -> u16 {
        (self.0 & 0xFFFF) as u16
    }

    /// Maximum Queue Entries Supported (1-based count).
    #[inline]
    pub const fn max_queue_entries(self) -> usize {
        (self.mqes() as usize) + 1
    }

    /// Contiguous Queues Required (`CQR`, bit 16).
    #[inline]
    pub const fn cqr(self) -> bool {
        ((self.0 >> 16) & 1) != 0
    }

    /// Arbitration Mechanism Supported (`AMS`, bits `[18:17]`).
    #[inline]
    pub const fn ams(self) -> u8 {
        ((self.0 >> 17) & 0x03) as u8
    }

    /// Worst-case controller ready timeout (`TO`, bits `[31:24]`, in 500 ms units).
    #[inline]
    pub const fn timeout_units(self) -> u8 {
        ((self.0 >> 24) & 0xFF) as u8
    }

    /// Worst-case controller ready timeout in milliseconds (`TO * 500`).
    #[inline]
    pub const fn timeout_ms(self) -> u64 {
        (self.timeout_units() as u64) * 500
    }

    /// Doorbell Stride exponent (`DSTRD`, bits `[35:32]`).
    #[inline]
    pub const fn dstrd(self) -> u8 {
        ((self.0 >> 32) & 0x0F) as u8
    }

    /// Doorbell stride in bytes: `4 << DSTRD`.
    #[inline]
    pub const fn doorbell_stride(self) -> usize {
        doorbell_stride(self.0)
    }

    /// NVM Subsystem Reset Supported (`NSSRS`, bit 36).
    #[inline]
    pub const fn nssrs(self) -> bool {
        ((self.0 >> 36) & 1) != 0
    }

    /// Command Sets Supported (`CSS`, bits `[44:37]`).
    #[inline]
    pub const fn css(self) -> u8 {
        ((self.0 >> 37) & 0xFF) as u8
    }

    /// Returns `true` if the NVM Command Set (`CSS` bit 0) is supported.
    #[inline]
    pub const fn supports_nvm_cmd_set(self) -> bool {
        (self.css() & 1) != 0
    }

    /// Memory Page Size Minimum (`MPSMIN`, bits `[51:48]`).
    #[inline]
    pub const fn mpsmin(self) -> u8 {
        ((self.0 >> 48) & 0x0F) as u8
    }

    /// Memory Page Size Maximum (`MPSMAX`, bits `[55:52]`).
    #[inline]
    pub const fn mpsmax(self) -> u8 {
        ((self.0 >> 52) & 0x0F) as u8
    }

    /// Minimum supported host memory page size in bytes (`2^(12 + MPSMIN)`).
    #[inline]
    pub const fn min_page_size(self) -> usize {
        1usize << (12 + self.mpsmin() as usize)
    }

    /// Maximum supported host memory page size in bytes (`2^(12 + MPSMAX)`).
    #[inline]
    pub const fn max_page_size(self) -> usize {
        1usize << (12 + self.mpsmax() as usize)
    }
}

/// NVMe Controller Version (`VS`, 32-bit) register helper.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VsReg(pub u32);

impl VsReg {
    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn major(self) -> u16 {
        ((self.0 >> 16) & 0xFFFF) as u16
    }

    #[inline]
    pub const fn minor(self) -> u8 {
        ((self.0 >> 8) & 0xFF) as u8
    }

    #[inline]
    pub const fn tertiary(self) -> u8 {
        (self.0 & 0xFF) as u8
    }
}

/// NVMe Controller Configuration (`CC`, 32-bit) register bitfield helper.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CcReg(pub u32);

impl CcReg {
    /// Controller Enable (`CC.EN`, bit 0).
    pub const EN: u32 = 1 << 0;
    /// No shutdown notification (`CC.SHN = 0b00`).
    pub const SHN_NONE: u8 = 0;
    /// Normal shutdown notification (`CC.SHN = 0b01`).
    pub const SHN_NORMAL: u8 = 1;
    /// Abrupt shutdown notification (`CC.SHN = 0b10`).
    pub const SHN_ABRUPT: u8 = 2;
    /// Standard I/O Submission Queue Entry Size (`2^6 = 64` bytes).
    pub const DEFAULT_IOSQES: u8 = 6;
    /// Standard I/O Completion Queue Entry Size (`2^4 = 16` bytes).
    pub const DEFAULT_IOCQES: u8 = 4;

    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Returns `true` if `CC.EN` is set.
    #[inline]
    pub const fn enabled(self) -> bool {
        (self.0 & Self::EN) != 0
    }

    /// I/O Command Set Selected (`CSS`, bits `[6:4]`).
    #[inline]
    pub const fn css(self) -> u8 {
        ((self.0 >> 4) & 0x07) as u8
    }

    /// Memory Page Size (`MPS`, bits `[10:7]`, page size = `2^(12 + MPS)`).
    #[inline]
    pub const fn mps(self) -> u8 {
        ((self.0 >> 7) & 0x0F) as u8
    }

    /// Arbitration Mechanism Selected (`AMS`, bits `[13:11]`).
    #[inline]
    pub const fn ams(self) -> u8 {
        ((self.0 >> 11) & 0x07) as u8
    }

    /// Shutdown Notification (`SHN`, bits `[15:14]`).
    #[inline]
    pub const fn shn(self) -> u8 {
        ((self.0 >> 14) & 0x03) as u8
    }

    /// I/O Submission Queue Entry Size exponent (`IOSQES`, bits `[19:16]`).
    #[inline]
    pub const fn iosqes(self) -> u8 {
        ((self.0 >> 16) & 0x0F) as u8
    }

    /// I/O Completion Queue Entry Size exponent (`IOCQES`, bits `[23:20]`).
    #[inline]
    pub const fn iocqes(self) -> u8 {
        ((self.0 >> 20) & 0x0F) as u8
    }

    #[inline]
    pub const fn with_en(self, en: bool) -> Self {
        if en {
            Self(self.0 | Self::EN)
        } else {
            Self(self.0 & !Self::EN)
        }
    }

    #[inline]
    pub const fn with_css(self, css: u8) -> Self {
        Self((self.0 & !(0x07 << 4)) | (((css as u32) & 0x07) << 4))
    }

    #[inline]
    pub const fn with_mps(self, mps: u8) -> Self {
        Self((self.0 & !(0x0F << 7)) | (((mps as u32) & 0x0F) << 7))
    }

    #[inline]
    pub const fn with_ams(self, ams: u8) -> Self {
        Self((self.0 & !(0x07 << 11)) | (((ams as u32) & 0x07) << 11))
    }

    #[inline]
    pub const fn with_shn(self, shn: u8) -> Self {
        Self((self.0 & !(0x03 << 14)) | (((shn as u32) & 0x03) << 14))
    }

    #[inline]
    pub const fn with_iosqes(self, iosqes: u8) -> Self {
        Self((self.0 & !(0x0F << 16)) | (((iosqes as u32) & 0x0F) << 16))
    }

    #[inline]
    pub const fn with_iocqes(self, iocqes: u8) -> Self {
        Self((self.0 & !(0x0F << 20)) | (((iocqes as u32) & 0x0F) << 20))
    }

    /// Standard NVMe 1.4 enable configuration: NVM command set (`CSS=0`), 4 KiB pages (`MPS=0`),
    /// Round-Robin arbitration (`AMS=0`), 64B SQEs (`IOSQES=6`), 16B CQEs (`IOCQES=4`), `EN=1`.
    #[inline]
    pub const fn enable_nvm_4k() -> Self {
        Self(0)
            .with_css(0)
            .with_mps(0)
            .with_ams(0)
            .with_iosqes(Self::DEFAULT_IOSQES)
            .with_iocqes(Self::DEFAULT_IOCQES)
            .with_en(true)
    }
}

/// NVMe Controller Status (`CSTS`, 32-bit) register bitfield helper.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CstsReg(pub u32);

impl CstsReg {
    /// Normal operation (`SHST = 0b00`).
    pub const SHST_NORMAL: u8 = 0;
    /// Shutdown processing occurring (`SHST = 0b01`).
    pub const SHST_OCCURRING: u8 = 1;
    /// Shutdown processing complete (`SHST = 0b10`).
    pub const SHST_COMPLETE: u8 = 2;

    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Controller Ready (`CSTS.RDY`, bit 0).
    #[inline]
    pub const fn rdy(self) -> bool {
        (self.0 & 1) != 0
    }

    /// Controller Fatal Status (`CSTS.CFS`, bit 1).
    #[inline]
    pub const fn cfs(self) -> bool {
        ((self.0 >> 1) & 1) != 0
    }

    /// Shutdown Status (`CSTS.SHST`, bits `[3:2]`).
    #[inline]
    pub const fn shst(self) -> u8 {
        ((self.0 >> 2) & 0x03) as u8
    }

    /// NVM Subsystem Reset Occurred (`CSTS.NSSRO`, bit 4).
    #[inline]
    pub const fn nssro(self) -> bool {
        ((self.0 >> 4) & 1) != 0
    }

    /// Processing Paused (`CSTS.PP`, bit 5).
    #[inline]
    pub const fn pp(self) -> bool {
        ((self.0 >> 5) & 1) != 0
    }
}

/// NVMe Submission Queue Entry (64 bytes, NVMe 1.4 §4.2, Figure 86).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvmeSqe {
    /// Command Dword 0: Opcode `[7:0]`, Fused `[9:8]`, PSDT `[15:14]`, CID `[31:16]`.
    pub cdw0: u32,
    /// Namespace Identifier (`NSID`).
    pub nsid: u32,
    /// Command Dword 2.
    pub cdw2: u32,
    /// Command Dword 3.
    pub cdw3: u32,
    /// Metadata Pointer (`MPTR`).
    pub mptr: u64,
    /// Data Pointer: PRP Entry 1 (64-bit IOVA).
    pub prp1: u64,
    /// Data Pointer: PRP Entry 2 or PRP List pointer (64-bit IOVA).
    pub prp2: u64,
    /// Command-specific Dword 10.
    pub cdw10: u32,
    /// Command-specific Dword 11.
    pub cdw11: u32,
    /// Command-specific Dword 12.
    pub cdw12: u32,
    /// Command-specific Dword 13.
    pub cdw13: u32,
    /// Command-specific Dword 14.
    pub cdw14: u32,
    /// Command-specific Dword 15.
    pub cdw15: u32,
}

impl NvmeSqe {
    /// Encodes `CDW0` with `opcode`, `cid`, normal operation (`FUSE=0`), and PRP (`PSDT=0`).
    #[inline]
    pub const fn make_cdw0(opcode: u8, cid: u16) -> u32 {
        (opcode as u32) | ((cid as u32) << 16)
    }

    /// Creates a zeroed SQE with `opcode` and `cid` encoded into `cdw0`.
    #[inline]
    pub const fn new(opcode: u8, cid: u16) -> Self {
        Self {
            cdw0: Self::make_cdw0(opcode, cid),
            nsid: 0,
            cdw2: 0,
            cdw3: 0,
            mptr: 0,
            prp1: 0,
            prp2: 0,
            cdw10: 0,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        }
    }

    /// Extracts the 8-bit command opcode from `cdw0`.
    #[inline]
    pub const fn opcode(&self) -> u8 {
        (self.cdw0 & 0xFF) as u8
    }

    /// Extracts the 16-bit Command Identifier (`CID`) from `cdw0`.
    #[inline]
    pub const fn cid(&self) -> u16 {
        (self.cdw0 >> 16) as u16
    }

    /// Returns a copy of this SQE with its `CID` replaced by `cid`.
    #[inline]
    pub const fn with_cid(mut self, cid: u16) -> Self {
        self.cdw0 = (self.cdw0 & 0x0000_FFFF) | ((cid as u32) << 16);
        self
    }
}

/// NVMe Completion Queue Entry (16 bytes, NVMe 1.4 §4.6, Figure 93).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvmeCqe {
    /// Command-specific result (`DW0`).
    pub dw0: u32,
    /// Reserved (`DW1`).
    pub dw1: u32,
    /// Submission Queue Head Pointer (`DW2[15:0]`).
    pub sq_head: u16,
    /// Submission Queue Identifier (`DW2[31:16]`).
    pub sq_id: u16,
    /// Command Identifier (`DW3[15:0]`).
    pub cid: u16,
    /// Phase Tag (`bit 0`) and Status Field (`bits [15:1]`) (`DW3[31:16]`).
    pub status: u16,
}

impl NvmeCqe {
    /// Encodes `status` word from phase bit, Status Code Type (`sct`), and Status Code (`sc`).
    #[inline]
    pub const fn encode_status(phase: bool, sct: u8, sc: u8) -> u16 {
        (phase as u16) | ((sc as u16) << 1) | (((sct as u16) & 0x07) << 9)
    }

    /// Phase Tag bit (`status` bit 0).
    #[inline]
    pub const fn phase(&self) -> bool {
        (self.status & 1) != 0
    }

    /// Full 15-bit Status Field (`status >> 1`).
    #[inline]
    pub const fn status_field(&self) -> u16 {
        self.status >> 1
    }

    /// 8-bit Status Code (`SC`, `status` bits `[8:1]`).
    #[inline]
    pub const fn status_code(&self) -> u8 {
        ((self.status >> 1) & 0xFF) as u8
    }

    /// 3-bit Status Code Type (`SCT`, `status` bits `[11:9]`).
    #[inline]
    pub const fn status_code_type(&self) -> u8 {
        ((self.status >> 9) & 0x07) as u8
    }

    /// Returns `true` when both `SCT == 0` and `SC == 0` (Successful Completion).
    #[inline]
    pub const fn is_success(&self) -> bool {
        (self.status & 0x0FFE) == 0
    }
}

const _: () = {
    assert!(size_of::<NvmeSqe>() == 64);
    assert!(offset_of!(NvmeSqe, cdw0) == 0);
    assert!(offset_of!(NvmeSqe, nsid) == 4);
    assert!(offset_of!(NvmeSqe, cdw2) == 8);
    assert!(offset_of!(NvmeSqe, cdw3) == 12);
    assert!(offset_of!(NvmeSqe, mptr) == 16);
    assert!(offset_of!(NvmeSqe, prp1) == 24);
    assert!(offset_of!(NvmeSqe, prp2) == 32);
    assert!(offset_of!(NvmeSqe, cdw10) == 40);
    assert!(offset_of!(NvmeSqe, cdw11) == 44);
    assert!(offset_of!(NvmeSqe, cdw12) == 48);
    assert!(offset_of!(NvmeSqe, cdw13) == 52);
    assert!(offset_of!(NvmeSqe, cdw14) == 56);
    assert!(offset_of!(NvmeSqe, cdw15) == 60);

    assert!(size_of::<NvmeCqe>() == 16);
    assert!(offset_of!(NvmeCqe, dw0) == 0);
    assert!(offset_of!(NvmeCqe, dw1) == 4);
    assert!(offset_of!(NvmeCqe, sq_head) == 8);
    assert!(offset_of!(NvmeCqe, sq_id) == 10);
    assert!(offset_of!(NvmeCqe, cid) == 12);
    assert!(offset_of!(NvmeCqe, status) == 14);
};
