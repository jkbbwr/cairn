//! Native ARM SMMUv3 hardware IOMMU driver (`QEMU -M virt,gic-version=3,iommu=smmuv3`).
//!
//! Implements Stage-1 AArch64 4-level (48-bit, 4 KiB granule) DMA translation using a
//! 2-level Stream Table (`STRTAB_BASE_CFG.FMT = 0b01`, up to 65,536 Stream IDs when
//! `IDR0.ST_LEVEL >= 1`, with an expanded linear fallback up to 4096 STEs), defaulting
//! every unattached stream to **Abort / Block** (`Config = 0b000`, `V = 1`) rather than
//! Bypass, per-domain Context Descriptors, and hardware Command/Event Queues with
//! `CMD_CFGI_STE`, `CMD_TLBI_NH_ASID`, and `CMD_SYNC` synchronization.

#![allow(dead_code)]

use core::arch::asm;
use core::hint::spin_loop;

use cairn_abi::{errno, iommu_kind};

use crate::mm::frame::{self, PAGE_SIZE, PhysAddr};

const SMMU_MMIO_SIZE: usize = 0x20000;

// SMMUv3 register offsets (ARM IHI 0070).
const REG_IDR0: usize = 0x000;
const REG_IDR1: usize = 0x004;
const REG_IDR5: usize = 0x014;
const REG_CR0: usize = 0x020;
const REG_CR0ACK: usize = 0x024;
const REG_CR1: usize = 0x028;
const REG_CR2: usize = 0x02C;
const REG_STRTAB_BASE: usize = 0x080;
const REG_STRTAB_BASE_CFG: usize = 0x088;
const REG_CMDQ_BASE: usize = 0x090;
const REG_CMDQ_PROD: usize = 0x098;
const REG_CMDQ_CONS: usize = 0x09C;
const REG_EVTQ_BASE: usize = 0x0A0;
// Page 1 aliases for EVTQ producer/consumer indices (64 KiB page offset).
const REG_EVTQ_PROD: usize = 0x100A8;
const REG_EVTQ_CONS: usize = 0x100AC;

const CR0_SMMUEN: u32 = 1 << 0;
const CR0_EVTQEN: u32 = 1 << 2;
const CR0_CMDQEN: u32 = 1 << 3;
const CR0_ENABLE_ALL: u32 = CR0_SMMUEN | CR0_EVTQEN | CR0_CMDQEN;

// Queue & table sizing.
/// 2-level Stream Table split (`2^6 = 64` STEs * 64B = 4 KiB per L2 leaf table).
const STRTAB_2LVL_SPLIT: u32 = 6;
/// Maximum StreamID bit-width supported in 2-level mode (`2^16 = 65536` full 16-bit PCIe BDF space).
const STRTAB_2LVL_MAX_LOG2: u32 = 16;
/// Maximum StreamID bit-width for linear fallback (`2^12 = 4096` STEs = 256 KiB).
const STRTAB_LINEAR_MAX_LOG2: u32 = 12;
const CMDQ_LOG2SIZE: u32 = 8; // 256 entries * 16B = 4 KiB
const EVTQ_LOG2SIZE: u32 = 7; // 128 entries * 32B = 4 KiB

/// STE DW0 encoding for Abort / Block (`V = 1`, `Config = 0b000`).
const STE_ABORT_DW0: u64 = 1u64;
/// `STRTAB_BASE_CFG.FMT` value for 2-level Stream Table (`0b01 << 16`).
const STRTAB_FMT_2LVL: u32 = 0b01 << 16;

const POLL_MAX_SPINS: usize = 1_000_000;
const MAX_DOMAINS: usize = 64;

// Stage-1 AArch64 4-level page table constants (48-bit IOVA, 4 KiB granule).
const IOVA_LIMIT: u64 = 1u64 << 48;
const PAGE_OFFSET_MASK: u64 = (PAGE_SIZE as u64) - 1;
const PHYS_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE: u64 = 0b11;
const DESC_PAGE: u64 = 0b11;
const AP_RW: u64 = 0b00 << 6;
const AP_RO: u64 = 0b10 << 6;
const SH_IS: u64 = 0b11 << 8;
const AF: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

// SMMUv3 Command Queue opcodes.
const CMD_CFGI_STE: u64 = 0x03;
const CMD_CFGI_ALL: u64 = 0x04;
const CMD_TLBI_NH_ALL: u64 = 0x10;
const CMD_TLBI_NH_ASID: u64 = 0x11;
const CMD_TLBI_NSNH_ALL: u64 = 0x30;
const CMD_SYNC: u64 = 0x46;

#[derive(Clone, Copy)]
struct SmmuDomain {
    id: u32,
    cd_phys: PhysAddr,
    l0_phys: PhysAddr,
    attached_sid: Option<u16>,
}

/// ARM SMMUv3 hardware IOMMU controller.
pub struct ArmSmmuV3 {
    mmio: *mut u8,
    strtab_phys: PhysAddr,
    strtab_entries: usize,
    two_level_strtab: bool,
    strtab_split: u32,
    cmdq_phys: PhysAddr,
    cmdq_log2size: u32,
    cmdq_prod: u32,
    evtq_phys: PhysAddr,
    evtq_log2size: u32,
    oas_code: u64,
    next_domain_id: u32,
    domains: [Option<SmmuDomain>; MAX_DOMAINS],
}

unsafe impl Send for ArmSmmuV3 {}

#[inline]
fn dsb_ishst() {
    unsafe {
        asm!("dsb ishst", options(nomem, nostack));
    }
}

#[inline]
fn dsb_sy() {
    unsafe {
        asm!("dsb sy", options(nomem, nostack));
    }
}

#[inline]
fn table_slice(pa: PhysAddr) -> &'static [u64; 512] {
    unsafe { &*(frame::phys_to_virt(pa) as *const [u64; 512]) }
}

#[inline]
fn table_slice_mut(pa: PhysAddr) -> &'static mut [u64; 512] {
    unsafe { &mut *(frame::phys_to_virt(pa) as *mut [u64; 512]) }
}

#[inline]
fn iova_indices(iova: u64) -> [usize; 4] {
    [
        ((iova >> 39) & 0x1FF) as usize,
        ((iova >> 30) & 0x1FF) as usize,
        ((iova >> 21) & 0x1FF) as usize,
        ((iova >> 12) & 0x1FF) as usize,
    ]
}

/// Allocates `pages` contiguous zeroed frames aligned to `align_bytes` (a power of two >= 4 KiB).
fn alloc_aligned_contiguous(pages: usize, align_bytes: usize) -> Option<PhysAddr> {
    if align_bytes <= PAGE_SIZE {
        return frame::alloc_contiguous(pages);
    }
    let align_pages = align_bytes / PAGE_SIZE;
    let total_pages = pages + align_pages - 1;
    let base = frame::alloc_contiguous(total_pages)?;
    let align_mask = (align_bytes as u64) - 1;
    let aligned = PhysAddr((base.0 + align_mask) & !align_mask);

    // Return unused leading and trailing frames to the allocator.
    let lead_pages = ((aligned.0 - base.0) as usize) / PAGE_SIZE;
    if lead_pages > 0 {
        frame::free_contiguous(base, lead_pages);
    }
    let used_end = aligned.0 + (pages * PAGE_SIZE) as u64;
    let alloc_end = base.0 + (total_pages * PAGE_SIZE) as u64;
    let trail_pages = ((alloc_end - used_end) as usize) / PAGE_SIZE;
    if trail_pages > 0 {
        frame::free_contiguous(PhysAddr(used_end), trail_pages);
    }
    Some(aligned)
}

/// Frees all 4-level Stage-1 SMMUv3 page-table frames (L3..L0) without freeing leaf DMA data frames.
fn free_stage1_tables(l0_pa: PhysAddr) {
    let l0 = table_slice(l0_pa);
    for &l0e in l0.iter() {
        if (l0e & DESC_TABLE) != DESC_TABLE {
            continue;
        }
        let l1_pa = PhysAddr(l0e & PHYS_ADDR_MASK);
        let l1 = table_slice(l1_pa);
        for &l1e in l1.iter() {
            if (l1e & DESC_TABLE) != DESC_TABLE {
                continue;
            }
            let l2_pa = PhysAddr(l1e & PHYS_ADDR_MASK);
            let l2 = table_slice(l2_pa);
            for &l2e in l2.iter() {
                if (l2e & DESC_TABLE) != DESC_TABLE {
                    continue;
                }
                let l3_pa = PhysAddr(l2e & PHYS_ADDR_MASK);
                frame::free_frame(l3_pa);
            }
            frame::free_frame(l2_pa);
        }
        frame::free_frame(l1_pa);
    }
    frame::free_frame(l0_pa);
}

impl ArmSmmuV3 {
    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        unsafe { (self.mmio.add(offset) as *const u32).read_volatile() }
    }

    #[inline]
    fn write32(&self, offset: usize, val: u32) {
        unsafe {
            (self.mmio.add(offset) as *mut u32).write_volatile(val);
        }
    }

    #[inline]
    fn read64(&self, offset: usize) -> u64 {
        unsafe { (self.mmio.add(offset) as *const u64).read_volatile() }
    }

    #[inline]
    fn write64(&self, offset: usize, val: u64) {
        unsafe {
            (self.mmio.add(offset) as *mut u64).write_volatile(val);
        }
    }

    fn poll_cr0ack(&self, mask: u32, expected: u32) -> bool {
        for _ in 0..POLL_MAX_SPINS {
            if (self.read32(REG_CR0ACK) & mask) == expected {
                return true;
            }
            spin_loop();
        }
        false
    }

    fn push_cmd(&mut self, dw0: u64, dw1: u64) {
        let q_size = 1u32 << self.cmdq_log2size;
        let idx_mask = q_size - 1;
        let wrap_mask = (1u32 << (self.cmdq_log2size + 1)) - 1;

        // Wait if queue is full: same index, opposite wrap bit.
        for _ in 0..POLL_MAX_SPINS {
            let cons = self.read32(REG_CMDQ_CONS);
            if (cons >> 24) != 0 {
                // Hardware reported a command error; bail out safely.
                return;
            }
            let cons_ptr = cons & wrap_mask;
            if (self.cmdq_prod ^ cons_ptr) != q_size {
                break;
            }
            spin_loop();
        }

        let slot = (self.cmdq_prod & idx_mask) as usize;
        let base = frame::phys_to_virt(self.cmdq_phys) as *mut u64;
        unsafe {
            base.add(slot * 2).write_volatile(dw0);
            base.add(slot * 2 + 1).write_volatile(dw1);
        }
        dsb_ishst();

        self.cmdq_prod = (self.cmdq_prod + 1) & wrap_mask;
        self.write32(REG_CMDQ_PROD, self.cmdq_prod);
    }

    fn cmd_sync(&mut self) {
        // CMD_SYNC (opcode 0x46), CS = 0 (SIG_NONE), MSH = Inner Shareable.
        self.push_cmd(CMD_SYNC | (0b11u64 << 22), 0);
        let wrap_mask = (1u32 << (self.cmdq_log2size + 1)) - 1;
        for _ in 0..POLL_MAX_SPINS {
            let cons = self.read32(REG_CMDQ_CONS);
            if (cons >> 24) != 0 {
                break;
            }
            if (cons & wrap_mask) == self.cmdq_prod {
                break;
            }
            spin_loop();
        }
    }

    fn find_domain(&self, domain_id: u32) -> Option<SmmuDomain> {
        self.domains
            .iter()
            .flatten()
            .copied()
            .find(|d| d.id == domain_id)
    }

    /// Resolves the virtual pointer to the 64-byte STE for `sid`.
    ///
    /// In 2-level mode, lazily allocates a 4 KiB L2 table (64 STEs initialized to
    /// `STE_ABORT_DW0`, i.e., Abort/Block) when `allocate_l2` is `true` and returns
    /// `(ste_ptr, true)` so the caller issues a non-leaf `CMD_CFGI_STE` (`Leaf = 0`).
    fn resolve_ste(&mut self, sid: usize, allocate_l2: bool) -> Result<(*mut u64, bool), i64> {
        if sid >= self.strtab_entries {
            return Err(errno::ERR_INVAL);
        }
        if !self.two_level_strtab {
            let ste = unsafe { (frame::phys_to_virt(self.strtab_phys) as *mut u64).add(sid * 8) };
            return Ok((ste, false));
        }

        let l1_idx = sid >> self.strtab_split;
        let l2_idx = sid & ((1usize << self.strtab_split) - 1);
        let l1_ptr = frame::phys_to_virt(self.strtab_phys) as *mut u64;
        let l1_desc = unsafe { l1_ptr.add(l1_idx).read_volatile() };
        let span = l1_desc & 0x1F;

        if span != 0 {
            let l2_phys = PhysAddr(l1_desc & 0x000F_FFFF_FFFF_FFC0);
            let ste = unsafe { (frame::phys_to_virt(l2_phys) as *mut u64).add(l2_idx * 8) };
            return Ok((ste, false));
        }

        if !allocate_l2 {
            return Err(errno::ERR_INVAL);
        }

        // Allocate 1 page (4 KiB = 64 * 64B STEs) and initialize every STE to Abort/Block.
        let l2_phys = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let l2_base = frame::phys_to_virt(l2_phys) as *mut u64;
        let l2_entries = 1usize << self.strtab_split;
        for i in 0..l2_entries {
            unsafe {
                l2_base.add(i * 8).write_volatile(STE_ABORT_DW0);
            }
        }
        dsb_ishst();

        // Publish L1STD: L2Ptr[51:6] | Span = SPLIT + 1 (64 valid STEs in L2 table).
        let new_l1 = (l2_phys.0 & 0x000F_FFFF_FFFF_FFC0) | ((self.strtab_split + 1) as u64);
        unsafe {
            l1_ptr.add(l1_idx).write_volatile(new_l1);
        }
        dsb_sy();

        let ste = unsafe { l2_base.add(l2_idx * 8) };
        Ok((ste, true))
    }

    /// Probes an ARM SMMUv3 controller at `mmio_phys`, allocates its 2-level (or linear)
    /// Stream Table, Command Queue, and Event Queue, initializes all unattached STEs to
    /// Abort/Block (`Config = 0b000, V = 1`), and enables hardware DMA isolation.
    pub fn probe_and_init(mmio_phys: u64) -> Option<Self> {
        if mmio_phys == 0 {
            return None;
        }
        let mmio = super::mm::map_kernel_mmio_region(mmio_phys, SMMU_MMIO_SIZE).ok()?;

        let mut smmu = Self {
            mmio,
            strtab_phys: PhysAddr::ZERO,
            strtab_entries: 0,
            two_level_strtab: false,
            strtab_split: STRTAB_2LVL_SPLIT,
            cmdq_phys: PhysAddr::ZERO,
            cmdq_log2size: CMDQ_LOG2SIZE,
            cmdq_prod: 0,
            evtq_phys: PhysAddr::ZERO,
            evtq_log2size: EVTQ_LOG2SIZE,
            oas_code: 0b101,
            next_domain_id: 1,
            domains: [None; MAX_DOMAINS],
        };

        let idr0 = smmu.read32(REG_IDR0);
        let idr1 = smmu.read32(REG_IDR1);
        let idr5 = smmu.read32(REG_IDR5);
        if idr0 == 0 || idr0 == u32::MAX {
            return None;
        }
        // Require Stage-1 translation (S1P, bit 1) and AArch64 table format (TTF bit 3).
        if (idr0 & (1 << 1)) == 0 || (idr0 & (1 << 3)) == 0 {
            return None;
        }

        // Clamp OAS/IPS to hardware-advertised IDR5.OAS (max 48-bit = 0b101).
        let hw_oas = (idr5 & 0x7) as u64;
        smmu.oas_code = hw_oas.min(0b101);

        let hw_sidsize = (idr1 & 0x3F).max(1);
        let supports_2lvl = ((idr0 >> 27) & 0x3) >= 1 && hw_sidsize > STRTAB_2LVL_SPLIT;

        let hw_cmdqs = (idr1 >> 21) & 0x1F;
        let cmdq_log2 = CMDQ_LOG2SIZE.min(hw_cmdqs.max(1));
        let hw_evtqs = (idr1 >> 16) & 0x1F;
        let evtq_log2 = EVTQ_LOG2SIZE.min(hw_evtqs.max(1));

        // 1. Disable SMMU before reconfiguring tables and queues.
        smmu.write32(REG_CR0, 0);
        if !smmu.poll_cr0ack(CR0_ENABLE_ALL, 0) {
            return None;
        }

        // 2. Allocate Stream Table (prefer 2-level supporting up to 65,536 SIDs with only
        //    8 KiB L1 footprint; fall back to linear up to 4096 STEs if ST_LEVEL == 0),
        //    plus Command Queue and Event Queue.
        let (strtab_phys, strtab_entries, strtab_base_cfg, two_level_strtab) = if supports_2lvl {
            let log2size = hw_sidsize.min(STRTAB_2LVL_MAX_LOG2);
            let l1_entries = 1usize << (log2size - STRTAB_2LVL_SPLIT);
            let l1_bytes = (l1_entries * 8).max(64);
            let l1_pages = l1_bytes.div_ceil(PAGE_SIZE);
            // Zeroed L1STDs have Span = 0 -> hardware aborts all unattached streams!
            let phys = alloc_aligned_contiguous(l1_pages, l1_bytes.next_power_of_two())?;
            let cfg = STRTAB_FMT_2LVL | (STRTAB_2LVL_SPLIT << 6) | (log2size & 0x3F);
            (phys, 1usize << log2size, cfg, true)
        } else {
            let (_, free_frames) = frame::stats();
            let ram_bounded_log2 = if free_frames >= 2048 {
                STRTAB_LINEAR_MAX_LOG2
            } else {
                10 // 1024 STEs (64 KiB) on constrained RAM
            };
            let log2size = hw_sidsize.min(ram_bounded_log2);
            let entries = 1usize << log2size;
            let bytes = entries * 64;
            let pages = bytes.div_ceil(PAGE_SIZE);
            let phys = alloc_aligned_contiguous(pages, bytes.max(64))?;
            // Initialize every linear STE to Abort/Block (Config = 0b000, V = 1).
            let ste_base = frame::phys_to_virt(phys) as *mut u64;
            for sid in 0..entries {
                unsafe {
                    ste_base.add(sid * 8).write_volatile(STE_ABORT_DW0);
                }
            }
            (phys, entries, log2size & 0x3F, false)
        };

        let cmdq_phys = frame::alloc_frame()?;
        let evtq_phys = frame::alloc_frame()?;

        smmu.strtab_phys = strtab_phys;
        smmu.strtab_entries = strtab_entries;
        smmu.two_level_strtab = two_level_strtab;
        smmu.strtab_split = STRTAB_2LVL_SPLIT;
        smmu.cmdq_phys = cmdq_phys;
        smmu.cmdq_log2size = cmdq_log2;
        smmu.evtq_phys = evtq_phys;
        smmu.evtq_log2size = evtq_log2;
        dsb_sy();

        // 3. Program CR1 (WB cacheable, inner-shareable) and CR2 (PTM | RECINVSID).
        let cr1: u32 = (0b11 << 10) | (0b01 << 8) | (0b01 << 6) | (0b11 << 4) | (0b01 << 2) | 0b01;
        smmu.write32(REG_CR1, cr1);
        smmu.write32(REG_CR2, (1 << 2) | (1 << 1));

        // 4. Program Stream Table, Command Queue, and Event Queue registers.
        smmu.write64(REG_STRTAB_BASE, (1u64 << 62) | (strtab_phys.0 & !0x3F));
        smmu.write32(REG_STRTAB_BASE_CFG, strtab_base_cfg);

        smmu.write64(
            REG_CMDQ_BASE,
            (1u64 << 62) | (cmdq_phys.0 & !0x1F) | (cmdq_log2 as u64),
        );
        smmu.write32(REG_CMDQ_PROD, 0);
        smmu.write32(REG_CMDQ_CONS, 0);

        smmu.write64(
            REG_EVTQ_BASE,
            (1u64 << 62) | (evtq_phys.0 & !0x1F) | (evtq_log2 as u64),
        );
        smmu.write32(REG_EVTQ_PROD, 0);
        smmu.write32(REG_EVTQ_CONS, 0);
        dsb_sy();

        // 5. Enable SMMU, Command Queue, and Event Queue.
        smmu.write32(REG_CR0, CR0_ENABLE_ALL);
        if !smmu.poll_cr0ack(CR0_ENABLE_ALL, CR0_ENABLE_ALL) {
            return None;
        }

        // 6. Invalidate all cached stream configs and TLB entries.
        smmu.push_cmd(CMD_CFGI_ALL, 31);
        smmu.push_cmd(CMD_TLBI_NSNH_ALL, 0);
        smmu.push_cmd(CMD_TLBI_NH_ALL, 0);
        smmu.cmd_sync();

        Some(smmu)
    }

    #[inline]
    pub const fn kind(&self) -> u32 {
        iommu_kind::ARM_SMMUV3
    }

    /// Drains any pending hardware fault/event records from the SMMUv3 Event Queue (`EVTQ`)
    /// and acknowledges overflow (`EVTQ_PROD.OVFLG` -> `EVTQ_CONS.OVACKFLG`) so `EVTQ` never stalls.
    pub fn drain_fault_queue(&mut self) -> u32 {
        if self.evtq_phys.is_null() {
            return 0;
        }
        let q_size = 1u32 << self.evtq_log2size;
        let idx_mask = q_size - 1;
        let wrap_mask = (1u32 << (self.evtq_log2size + 1)) - 1;

        let prod = self.read32(REG_EVTQ_PROD);
        let cons = self.read32(REG_EVTQ_CONS);
        let prod_ptr = prod & wrap_mask;
        let mut cons_ptr = cons & wrap_mask;
        let ovflg = prod & (1u32 << 31);
        let mut drained = 0u32;

        let evt_base = frame::phys_to_virt(self.evtq_phys) as *const u64;
        while cons_ptr != prod_ptr && drained < q_size {
            let slot = (cons_ptr & idx_mask) as usize;
            unsafe {
                // Consume the 32-byte event record header before advancing EVTQ_CONS.
                let _ = evt_base.add(slot * 4).read_volatile();
            }
            cons_ptr = (cons_ptr + 1) & wrap_mask;
            drained += 1;
        }

        let new_cons = ovflg | cons_ptr;
        if new_cons != cons {
            dsb_sy();
            self.write32(REG_EVTQ_CONS, new_cons);
        }
        drained
    }

    /// Creates a new isolated Stage-1 DMA domain with its own Context Descriptor and L0 page table.
    pub fn create_domain(&mut self) -> Result<u32, i64> {
        let slot = self
            .domains
            .iter()
            .position(|d| d.is_none())
            .ok_or(errno::ERR_NOMEM)?;

        let mut candidate = if self.next_domain_id == 0 || self.next_domain_id > 0xFFFF {
            1
        } else {
            self.next_domain_id
        };
        let mut domain_id = None;
        for _ in 0..=(MAX_DOMAINS + 1) {
            if self.find_domain(candidate).is_none() {
                domain_id = Some(candidate);
                break;
            }
            candidate = if candidate >= 0xFFFF { 1 } else { candidate + 1 };
        }
        let domain_id = domain_id.ok_or(errno::ERR_NOMEM)?;

        let cd_phys = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let l0_phys = match frame::alloc_frame() {
            Some(pa) => pa,
            None => {
                frame::free_frame(cd_phys);
                return Err(errno::ERR_NOMEM);
            }
        };

        self.next_domain_id = if domain_id >= 0xFFFF {
            1
        } else {
            domain_id + 1
        };

        // Populate 64-byte Stage-1 Context Descriptor (ARM IHI 0070 §5.4).
        let cd_dw0: u64 = 16u64 // T0SZ = 16 (48-bit VA)
            | (0b00u64 << 6) // TG0 = 4 KiB
            | (0b01u64 << 8) // IR0 = WBWA
            | (0b01u64 << 10) // OR0 = WBWA
            | (0b11u64 << 12) // SH0 = Inner Shareable
            | (0u64 << 14) // EPD0 = 0 (enable TT0)
            | (0u64 << 15) // ENDI = 0 (little-endian)
            | (16u64 << 16) // T1SZ = 16
            | (0b10u64 << 22) // TG1 = 4 KiB
            | (0b01u64 << 24) // IR1 = WBWA
            | (0b01u64 << 26) // OR1 = WBWA
            | (0b11u64 << 28) // SH1 = Inner Shareable
            | (1u64 << 30) // EPD1 = 1 (disable TT1)
            | (1u64 << 31) // V = 1 (valid)
            | ((self.oas_code & 0x7) << 32) // IPS
            | (1u64 << 41) // AA64 = 1 (AArch64 page table format)
            | (1u64 << 45) // R = 1 (record faults)
            | (1u64 << 46) // A = 1 (abort faulting transactions)
            | (((domain_id as u64) & 0xFFFF) << 48); // ASID = domain_id

        let cd_dw1: u64 = l0_phys.0 & 0x000F_FFFF_FFFF_FFF0; // TTB0
        let cd_dw3: u64 = 0x0000_00FF; // MAIR0: AttrIdx 0 = 0xFF Normal WBWA

        let cd_ptr = frame::phys_to_virt(cd_phys) as *mut u64;
        unsafe {
            cd_ptr.add(1).write_volatile(cd_dw1);
            cd_ptr.add(2).write_volatile(0);
            cd_ptr.add(3).write_volatile(cd_dw3);
            dsb_ishst();
            cd_ptr.add(0).write_volatile(cd_dw0);
        }
        dsb_ishst();

        self.domains[slot] = Some(SmmuDomain {
            id: domain_id,
            cd_phys,
            l0_phys,
            attached_sid: None,
        });
        Ok(domain_id)
    }

    /// Reclaims `domain_id`, reverting its attached STE to Abort/Block (`Config = 0b000, V = 1`),
    /// flushing STE/IOTLB caches, draining `EVTQ`, and freeing all Stage-1 page-table frames
    /// and its Context Descriptor.
    pub fn free_domain(&mut self, domain_id: u32) {
        let Some(slot) = self
            .domains
            .iter()
            .position(|d| d.is_some_and(|dom| dom.id == domain_id))
        else {
            return;
        };
        let Some(dom) = self.domains[slot].take() else {
            return;
        };

        if let Some(sid) = dom.attached_sid {
            if let Ok((ste, _)) = self.resolve_ste(sid as usize, false) {
                // Break-before-make STE revert back to Abort/Block (Config = 0b000, V = 1).
                unsafe {
                    ste.add(0).write_volatile(0);
                }
                dsb_ishst();
                self.push_cmd(CMD_CFGI_STE | ((sid as u64) << 32), 1);
                self.cmd_sync();

                unsafe {
                    for i in 1..8 {
                        ste.add(i).write_volatile(0);
                    }
                    dsb_ishst();
                    ste.add(0).write_volatile(STE_ABORT_DW0);
                }
                dsb_ishst();
                self.push_cmd(CMD_CFGI_STE | ((sid as u64) << 32), 1);
            }
        }

        self.push_cmd(
            CMD_TLBI_NH_ASID | (((domain_id as u64) & 0xFFFF) << 48),
            0,
        );
        self.cmd_sync();
        let _ = self.drain_fault_queue();

        if !dom.l0_phys.is_null() {
            free_stage1_tables(dom.l0_phys);
        }
        if !dom.cd_phys.is_null() {
            frame::free_frame(dom.cd_phys);
        }
    }

    /// Attaches PCIe stream `requester_id` (BDF) to `domain_id` by programming its STE for Stage-1 translation.
    pub fn attach_device(&mut self, domain_id: u32, requester_id: u16) -> Result<(), i64> {
        let sid = requester_id as usize;
        if sid >= self.strtab_entries {
            return Err(errno::ERR_INVAL);
        }
        let slot = self
            .domains
            .iter()
            .position(|d| d.is_some_and(|dom| dom.id == domain_id))
            .ok_or(errno::ERR_INVAL)?;
        let dom = self.domains[slot].unwrap();

        let (ste, new_l2) = self.resolve_ste(sid, true)?;
        let cfgi_leaf = if new_l2 { 0u64 } else { 1u64 };

        // STE dw0: V=1, Config=0b101 (Stage 1 translate), S1Fmt=0b00 (linear), S1ContextPtr=cd_phys, S1CDMax=0.
        let ste_dw0: u64 = 1u64 | (0b101u64 << 1) | (dom.cd_phys.0 & 0x000F_FFFF_FFFF_FFC0);
        // STE dw1: S1DSS=0b10 (use CD0), S1CIR=1 (WB), S1COR=1 (WB), S1CSH=3 (Inner Shareable), STRW=0 (NS-EL1).
        let ste_dw1: u64 = 0b10u64 | (0b01u64 << 2) | (0b01u64 << 4) | (0b11u64 << 6);

        // Break-before-make STE update (ARM IHI 0070 §3.21.3.1): invalidate old valid STE first.
        unsafe {
            ste.add(0).write_volatile(0);
        }
        dsb_ishst();
        self.push_cmd(CMD_CFGI_STE | ((requester_id as u64) << 32), cfgi_leaf);
        self.cmd_sync();

        unsafe {
            // Write inactive words first, barrier, then publish valid dw0.
            ste.add(1).write_volatile(ste_dw1);
            for i in 2..8 {
                ste.add(i).write_volatile(0);
            }
            dsb_ishst();
            ste.add(0).write_volatile(ste_dw0);
        }
        dsb_ishst();

        if let Some(d) = self.domains[slot].as_mut() {
            d.attached_sid = Some(requester_id);
        }

        // Invalidate STE cache (L1+L2 if newly populated) for this stream and sync.
        self.push_cmd(CMD_CFGI_STE | ((requester_id as u64) << 32), cfgi_leaf);
        self.push_cmd(
            CMD_TLBI_NH_ASID | (((domain_id as u64) & 0xFFFF) << 48),
            0,
        );
        self.cmd_sync();
        Ok(())
    }

    /// Maps a 4 KiB DMA page `iova -> phys` inside `domain_id`'s Stage-1 page table.
    pub fn map_page(
        &mut self,
        domain_id: u32,
        iova: u64,
        phys: u64,
        writable: bool,
    ) -> Result<(), i64> {
        if iova >= IOVA_LIMIT || (iova & PAGE_OFFSET_MASK) != 0 || (phys & PAGE_OFFSET_MASK) != 0 {
            return Err(errno::ERR_INVAL);
        }
        let dom = self.find_domain(domain_id).ok_or(errno::ERR_INVAL)?;
        let idxs = iova_indices(iova);
        let mut table_pa = dom.l0_phys;

        for &idx in &idxs[..3] {
            let table = table_slice_mut(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & DESC_VALID) == 0 {
                let next_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
                let desc = (next_pa.0 & PHYS_ADDR_MASK) | DESC_TABLE;
                unsafe {
                    (&raw mut table[idx]).write_volatile(desc);
                }
                table_pa = next_pa;
            } else if (entry & DESC_TABLE) == DESC_TABLE {
                table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
            } else {
                return Err(errno::ERR_BUSY);
            }
        }

        let ap = if writable { AP_RW } else { AP_RO };
        let pte = (phys & PHYS_ADDR_MASK) | DESC_PAGE | AF | SH_IS | ap | PXN | UXN;
        let l3 = table_slice_mut(table_pa);
        unsafe {
            (&raw mut l3[idxs[3]]).write_volatile(pte);
        }
        dsb_ishst();
        Ok(())
    }

    /// Unmaps a 4 KiB DMA page at `iova` from `domain_id`, syncs the IOTLB, and returns the old PA.
    pub fn unmap_page(&mut self, domain_id: u32, iova: u64) -> Result<u64, i64> {
        if iova >= IOVA_LIMIT || (iova & PAGE_OFFSET_MASK) != 0 {
            return Err(errno::ERR_INVAL);
        }
        let dom = self.find_domain(domain_id).ok_or(errno::ERR_INVAL)?;
        let idxs = iova_indices(iova);
        let mut table_pa = dom.l0_phys;

        for &idx in &idxs[..3] {
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & DESC_TABLE) != DESC_TABLE {
                return Err(errno::ERR_INVAL);
            }
            table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
        }

        let l3 = table_slice_mut(table_pa);
        let slot = &raw mut l3[idxs[3]];
        let entry = unsafe { slot.read_volatile() };
        if (entry & DESC_PAGE) != DESC_PAGE {
            return Err(errno::ERR_INVAL);
        }
        let old_phys = entry & PHYS_ADDR_MASK;
        unsafe {
            slot.write_volatile(0);
        }
        dsb_ishst();
        self.sync_iotlb(domain_id);
        Ok(old_phys)
    }

    /// Invalidates SMMUv3 Stage-1 IOTLB entries for `domain_id`, waits for `CMD_SYNC`,
    /// and drains any pending `EVTQ` records so the Event Queue never stalls.
    pub fn sync_iotlb(&mut self, domain_id: u32) {
        self.push_cmd(
            CMD_TLBI_NH_ASID | (((domain_id as u64) & 0xFFFF) << 48),
            0,
        );
        self.cmd_sync();
        let _ = self.drain_fault_queue();
    }

    /// Walks `domain_id`'s Stage-1 page table in software to translate `iova` for diagnostics.
    pub fn translate_debug(&self, domain_id: u32, iova: u64) -> Option<u64> {
        if iova >= IOVA_LIMIT {
            return None;
        }
        let dom = self.find_domain(domain_id)?;
        let idxs = iova_indices(iova);
        let mut table_pa = dom.l0_phys;

        for &idx in &idxs[..3] {
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & DESC_TABLE) != DESC_TABLE {
                return None;
            }
            table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
        }

        let l3 = table_slice(table_pa);
        let entry = unsafe { (&raw const l3[idxs[3]]).read_volatile() };
        if (entry & DESC_PAGE) != DESC_PAGE {
            return None;
        }
        Some((entry & PHYS_ADDR_MASK) | (iova & PAGE_OFFSET_MASK))
    }
}
