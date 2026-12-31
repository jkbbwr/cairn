//! Native RISC-V IOMMU v1.0 hardware driver (`QEMU -M virt -device riscv-iommu-pci`).
//!
//! Uses a 2-level Device Directory Table (`DDTP.MODE = 3`, supporting both 32-byte Base and
//! 64-byte Extended Device Contexts based on `CAP.MSI_FLAT`) with First-Stage `Sv39` (or `Sv48`
//! fallback) DMA translation, defaulting all unattached Device Directory / Device Context
//! entries to invalid (`V = 0`, blocking unattached DMA) rather than Bare pass-through, and
//! hardware Command/Fault Queues (`IODIR.INVAL_DDT`, `IOTINVAL.VMA`, `IOFENCE.C`).

#![allow(dead_code)]

use core::arch::asm;
use core::hint::spin_loop;

use cairn_abi::{errno, iommu_kind};

use crate::arch::pt_walk::{self, KernelPtMem, PtConfig, PtMem, Unmap4kOutcome};
use crate::mm::frame::{self, PAGE_SIZE, PhysAddr};

const RISCV_IOMMU_MMIO_SIZE: usize = 0x1000;

// RISC-V IOMMU v1.0 register offsets.
const REG_CAPABILITIES: usize = 0x000;
const REG_FCTL: usize = 0x008;
const REG_DDTP: usize = 0x010;
const REG_CQB: usize = 0x018;
const REG_CQH: usize = 0x020;
const REG_CQT: usize = 0x024;
const REG_FQB: usize = 0x028;
const REG_FQH: usize = 0x030;
const REG_FQT: usize = 0x034;
const REG_CQCSR: usize = 0x048;
const REG_FQCSR: usize = 0x04C;

// CAPABILITIES bits.
const CAP_SV39: u64 = 1 << 9;
const CAP_SV48: u64 = 1 << 10;
const CAP_MSI_FLAT: u64 = 1 << 22;

// DDTP bits.
const DDTP_MODE_OFF: u64 = 0;
const DDTP_MODE_2LVL: u64 = 3;
const DDTP_BUSY: u64 = 1 << 4;

// CQCSR / FQCSR bits.
const QCSR_EN: u32 = 1 << 0;
const QCSR_ON: u32 = 1 << 16;
const CQCSR_ERR_MASK: u32 = (1 << 8) | (1 << 9) | (1 << 10);
const FQCSR_ERR_MASK: u32 = (1 << 8) | (1 << 9);

// Queue sizing: 1 frame (4 KiB) each.
const CQ_ENTRIES: u32 = 256; // 256 * 16B = 4 KiB -> LOG2SZ - 1 = 7
const CQ_LOG2SZ_MINUS_1: u64 = 7;
const FQ_ENTRIES: u32 = 128; // 128 * 32B = 4 KiB -> LOG2SZ - 1 = 6
const FQ_LOG2SZ_MINUS_1: u64 = 6;

// First-stage Sv39 / Sv48 page table constants.
const IOSATP_MODE_SV39: u64 = 8;
const IOSATP_MODE_SV48: u64 = 9;
const PAGE_OFFSET_MASK: u64 = (PAGE_SIZE as u64) - 1;
const PTE_PPN_MASK: u64 = 0x0000_0FFF_FFFF_FFFF;
const PTE_V: u64 = 1 << 0;
const PTE_R: u64 = 1 << 1;
const PTE_W: u64 = 1 << 2;
const PTE_X: u64 = 1 << 3;
const PTE_A: u64 = 1 << 6;
const PTE_D: u64 = 1 << 7;
const PTE_RWX: u64 = PTE_R | PTE_W | PTE_X;

// Device Context (DC) Translation Control (`tc`) bits.
const DC_TC_V: u64 = 1 << 0;

// Command opcodes (RISC-V IOMMU v1.0 §3.1).
const CMD_IOTINVAL_VMA: u64 = 1; // opcode=1, func3=0
const CMD_IODIR_INVAL_DDT: u64 = 2; // opcode=2, func3=0
const CMD_IOFENCE_C: u64 = 3; // opcode=3, func3=0

const POLL_MAX_SPINS: usize = 1_000_000;
const MAX_DOMAINS: usize = 64;

#[derive(Clone, Copy)]
struct RiscvIommuDomain {
    id: u32,
    root_pt: PhysAddr,
    attached_rid: Option<u16>,
}

/// RISC-V IOMMU v1.0 hardware controller driver.
pub struct RiscvIommu {
    mmio: *mut u8,
    ddt_root: PhysAddr,
    cq_phys: PhysAddr,
    fq_phys: PhysAddr,
    cqt: u32,
    cq_faulted: bool,
    extended_dc: bool,
    pt_mode: u64,
    pt_levels: usize,
    next_domain_id: u32,
    domains: [Option<RiscvIommuDomain>; MAX_DOMAINS],
}

unsafe impl Send for RiscvIommu {}

#[inline]
fn fence_rw() {
    unsafe {
        asm!("fence rw, rw", options(nomem, nostack));
    }
}

#[inline]
fn pa_to_pte_ppn(pa: PhysAddr) -> u64 {
    ((pa.0 >> 12) & PTE_PPN_MASK) << 10
}

#[inline]
fn pte_to_pa(pte: u64) -> PhysAddr {
    PhysAddr(((pte >> 10) & PTE_PPN_MASK) << 12)
}

struct RiscvIommuPtConfig;

impl PtConfig for RiscvIommuPtConfig {
    #[inline]
    fn is_valid(entry: u64) -> bool {
        (entry & PTE_V) != 0
    }
    #[inline]
    fn is_branch(entry: u64, level: usize) -> bool {
        level > 0 && (entry & PTE_V) != 0 && (entry & PTE_RWX) == 0
    }
    #[inline]
    fn is_leaf(entry: u64, level: usize) -> bool {
        level == 0 && (entry & PTE_V) != 0 && (entry & PTE_RWX) != 0
    }
    #[inline]
    fn entry_addr(entry: u64, _level: usize) -> u64 {
        pte_to_pa(entry).0
    }
    #[inline]
    fn make_branch(next_pa: u64) -> u64 {
        pa_to_pte_ppn(PhysAddr(next_pa)) | PTE_V
    }
}

impl RiscvIommu {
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

    #[inline]
    fn iova_limit(&self) -> u64 {
        // Lower canonical Sv39 (< 1<<38) or Sv48 (< 1<<47) IOVA space.
        1u64 << (12 + self.pt_levels * 9 - 1)
    }

    fn wait_ddtp_ready(&self) -> bool {
        for _ in 0..POLL_MAX_SPINS {
            if (self.read64(REG_DDTP) & DDTP_BUSY) == 0 {
                return true;
            }
            spin_loop();
        }
        false
    }

    /// Attempts spec-compliant RISC-V IOMMU Command Queue error recovery by disabling the CQ,
    /// clearing latched RW1C error bits in `CQCSR`, resetting `CQH`/`CQT` to 0, and re-enabling.
    fn recover_cq_error(&mut self) -> bool {
        let cqcsr = self.read32(REG_CQCSR);
        if (cqcsr & CQCSR_ERR_MASK) == 0 {
            return true;
        }

        // Disable CQ and wait for hardware `cqon == 0`.
        self.write32(REG_CQCSR, cqcsr & !QCSR_EN);
        let mut stopped = false;
        for _ in 0..POLL_MAX_SPINS {
            if (self.read32(REG_CQCSR) & QCSR_ON) == 0 {
                stopped = true;
                break;
            }
            spin_loop();
        }
        if !stopped {
            self.cq_faulted = true;
            return false;
        }

        // Clear RW1C error bits and reset queue indices.
        self.write32(REG_CQCSR, cqcsr & CQCSR_ERR_MASK);
        self.write32(REG_CQH, 0);
        self.write32(REG_CQT, 0);
        self.cqt = 0;
        fence_rw();

        // Re-enable CQ and wait for hardware `cqon == 1`.
        self.write32(REG_CQCSR, QCSR_EN);
        for _ in 0..POLL_MAX_SPINS {
            let st = self.read32(REG_CQCSR);
            if (st & CQCSR_ERR_MASK) != 0 {
                self.cq_faulted = true;
                return false;
            }
            if (st & QCSR_ON) != 0 {
                return true;
            }
            spin_loop();
        }
        self.cq_faulted = true;
        false
    }

    fn push_cmd(&mut self, dw0: u64, dw1: u64) -> Result<(), i64> {
        if self.cq_faulted {
            return Err(errno::ERR_BUSY);
        }

        if (self.read32(REG_CQCSR) & CQCSR_ERR_MASK) != 0 && !self.recover_cq_error() {
            return Err(errno::ERR_BUSY);
        }

        let mask = CQ_ENTRIES - 1;
        let next_tail = (self.cqt + 1) & mask;

        let mut has_space = false;
        for _ in 0..POLL_MAX_SPINS {
            if (self.read32(REG_CQCSR) & CQCSR_ERR_MASK) != 0 {
                let _ = self.recover_cq_error();
                return Err(errno::ERR_BUSY);
            }
            if (self.read32(REG_CQH) & mask) != next_tail {
                has_space = true;
                break;
            }
            spin_loop();
        }

        if !has_space {
            // Queue remained full after bounded wait: do not write the slot or advance CQT
            // (writing REG_CQT == REG_CQH would collapse a full queue into an empty one).
            self.cq_faulted = true;
            return Err(errno::ERR_TIMEOUT);
        }

        let cq_ptr = frame::phys_to_virt(self.cq_phys) as *mut u64;
        let idx = (self.cqt & mask) as usize;
        unsafe {
            cq_ptr.add(idx * 2).write_volatile(dw0);
            cq_ptr.add(idx * 2 + 1).write_volatile(dw1);
        }
        fence_rw();

        self.cqt = next_tail;
        self.write32(REG_CQT, self.cqt);
        Ok(())
    }

    fn iofence_sync(&mut self) -> Result<(), i64> {
        // IOFENCE.C with PR=1 (bit 12), PW=1 (bit 13).
        self.push_cmd(CMD_IOFENCE_C | (1u64 << 12) | (1u64 << 13), 0)?;
        let mask = CQ_ENTRIES - 1;
        for _ in 0..POLL_MAX_SPINS {
            if (self.read32(REG_CQCSR) & CQCSR_ERR_MASK) != 0 {
                let _ = self.recover_cq_error();
                return Err(errno::ERR_BUSY);
            }
            if (self.read32(REG_CQH) & mask) == self.cqt {
                return Ok(());
            }
            spin_loop();
        }
        self.cq_faulted = true;
        Err(errno::ERR_TIMEOUT)
    }

    /// Splits a 16-bit PCIe requester_id into `(ddi1, ddi0)` for 2LVL DDT.
    #[inline]
    fn ddt_indices(&self, requester_id: u16) -> Option<(usize, usize)> {
        if self.extended_dc {
            // 64-byte Extended DC: 64 entries/leaf -> DDI[0]=bits[5:0], DDI[1]=bits[14:6].
            let id = requester_id as usize;
            if id >= (1 << 15) {
                return None;
            }
            Some(((id >> 6) & 0x1FF, id & 0x3F))
        } else {
            // 32-byte Base DC: 128 entries/leaf -> DDI[0]=bits[6:0], DDI[1]=bits[15:7].
            let id = requester_id as usize;
            Some(((id >> 7) & 0x1FF, id & 0x7F))
        }
    }

    /// Ensures the zeroed leaf DDT page at root index `ddi1` is allocated and linked.
    ///
    /// Every Device Context in the leaf starts invalid (`tc.V = 0`), blocking DMA from any
    /// unattached device until explicitly attached via [`Self::attach_device`].
    fn ensure_ddt_leaf(&self, ddi1: usize) -> Result<PhysAddr, i64> {
        let mut mem = KernelPtMem;
        let ddte = mem.read_entry(self.ddt_root.0, ddi1);
        if (ddte & 1) != 0 {
            return Ok(PhysAddr(((ddte >> 10) & PTE_PPN_MASK) << 12));
        }

        // Freshly allocated frame is zeroed: all DCs have tc.V = 0 (block DMA).
        let leaf_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        fence_rw();

        let new_ddte = (((leaf_pa.0 >> 12) & PTE_PPN_MASK) << 10) | 1u64;
        mem.write_entry(self.ddt_root.0, ddi1, new_ddte);
        fence_rw();
        Ok(leaf_pa)
    }

    fn find_domain(&self, domain_id: u32) -> Option<RiscvIommuDomain> {
        self.domains
            .iter()
            .flatten()
            .copied()
            .find(|d| d.id == domain_id)
    }

    /// Probes a RISC-V IOMMU v1.0 controller at `mmio_phys`, sets up the 2LVL DDT and
    /// Command/Fault Queues with all unattached devices blocked (`DDTE.V = 0`), and activates
    /// hardware translation.
    pub fn probe_and_init(mmio_phys: u64) -> Option<Self> {
        if mmio_phys == 0 {
            return None;
        }
        let mmio = super::vspace::map_kernel_mmio_region(mmio_phys, RISCV_IOMMU_MMIO_SIZE).ok()?;

        let cap = unsafe { (mmio.add(REG_CAPABILITIES) as *const u64).read_volatile() };
        if cap == 0 || cap == u64::MAX {
            return None;
        }

        // Prefer First-Stage Sv39 (3 levels), falling back to Sv48 (4 levels).
        let (pt_mode, pt_levels) = if (cap & CAP_SV39) != 0 {
            (IOSATP_MODE_SV39, 3usize)
        } else if (cap & CAP_SV48) != 0 {
            (IOSATP_MODE_SV48, 4usize)
        } else {
            return None;
        };
        let extended_dc = (cap & CAP_MSI_FLAT) != 0;

        let ddt_root = frame::alloc_frame()?;
        let cq_phys = frame::alloc_frame()?;
        let fq_phys = frame::alloc_frame()?;

        let mut iommu = Self {
            mmio,
            ddt_root,
            cq_phys,
            fq_phys,
            cqt: 0,
            cq_faulted: false,
            extended_dc,
            pt_mode,
            pt_levels,
            next_domain_id: 1,
            domains: [None; MAX_DOMAINS],
        };

        // Place IOMMU into Off mode before configuring FCTL and queues.
        if !iommu.wait_ddtp_ready() {
            return None;
        }
        iommu.write64(REG_DDTP, DDTP_MODE_OFF);
        if !iommu.wait_ddtp_ready() {
            return None;
        }

        // Ensure little-endian, 64-bit GXL=0 in FCTL.
        let fctl = iommu.read32(REG_FCTL);
        if (fctl & 0x5) != 0 {
            iommu.write32(REG_FCTL, fctl & !0x5);
        }

        // Configure and enable Command Queue.
        let cqb = (((cq_phys.0 >> 12) & PTE_PPN_MASK) << 10) | CQ_LOG2SZ_MINUS_1;
        iommu.write64(REG_CQB, cqb);
        iommu.write32(REG_CQH, 0);
        iommu.write32(REG_CQT, 0);
        iommu.write32(REG_CQCSR, QCSR_EN);
        let mut cq_on = false;
        for _ in 0..POLL_MAX_SPINS {
            if (iommu.read32(REG_CQCSR) & QCSR_ON) != 0 {
                cq_on = true;
                break;
            }
            spin_loop();
        }
        if !cq_on {
            return None;
        }

        // Configure and enable Fault Queue.
        let fqb = (((fq_phys.0 >> 12) & PTE_PPN_MASK) << 10) | FQ_LOG2SZ_MINUS_1;
        iommu.write64(REG_FQB, fqb);
        iommu.write32(REG_FQH, 0);
        iommu.write32(REG_FQT, 0);
        iommu.write32(REG_FQCSR, QCSR_EN);
        for _ in 0..POLL_MAX_SPINS {
            if (iommu.read32(REG_FQCSR) & QCSR_ON) != 0 {
                break;
            }
            spin_loop();
        }

        // Leave the zeroed DDT root empty (`DDTE.V = 0` for all devices) so unattached
        // PCIe devices are blocked from DMA until explicitly attached via `attach_device`.
        fence_rw();

        // Activate 2LVL DDT (DDTP.MODE = 3).
        let ddtp = (((ddt_root.0 >> 12) & PTE_PPN_MASK) << 10) | DDTP_MODE_2LVL;
        iommu.write64(REG_DDTP, ddtp);
        if !iommu.wait_ddtp_ready() {
            return None;
        }

        // Flush any cached DDT / IOATC entries.
        iommu.push_cmd(CMD_IODIR_INVAL_DDT, 0).ok()?;
        iommu.push_cmd(CMD_IOTINVAL_VMA, 0).ok()?;
        iommu.iofence_sync().ok()?;

        Some(iommu)
    }

    #[inline]
    pub const fn kind(&self) -> u32 {
        iommu_kind::RISCV_IOMMU
    }

    /// Drains pending fault records from the RISC-V IOMMU Fault Queue (`FQ`) and clears
    /// latched `fqmf`/`fqof` RW1C flags in `FQCSR` so fault reporting never stalls.
    pub fn drain_fault_queue(&mut self) -> u32 {
        if self.fq_phys.is_null() {
            return 0;
        }
        let mask = FQ_ENTRIES - 1;
        let tail = self.read32(REG_FQT) & mask;
        let mut head = self.read32(REG_FQH) & mask;
        let mut drained = 0u32;

        let fq_ptr = frame::phys_to_virt(self.fq_phys) as *const u64;
        while head != tail && drained < FQ_ENTRIES {
            let idx = (head & mask) as usize;
            unsafe {
                // Consume fault record header before advancing FQH.
                let _ = fq_ptr.add(idx * 4).read_volatile();
            }
            head = (head + 1) & mask;
            drained += 1;
        }

        if drained > 0 {
            fence_rw();
            self.write32(REG_FQH, head);
        }

        let fqcsr = self.read32(REG_FQCSR);
        if (fqcsr & FQCSR_ERR_MASK) != 0 {
            self.write32(REG_FQCSR, (fqcsr & 0x3) | (fqcsr & FQCSR_ERR_MASK));
        }
        drained
    }

    /// Creates a new isolated RISC-V IOMMU DMA domain backed by a fresh Sv39/Sv48 root table.
    pub fn create_domain(&mut self) -> Result<u32, i64> {
        let slot = self
            .domains
            .iter()
            .position(|d| d.is_none())
            .ok_or(errno::ERR_NOMEM)?;

        const MAX_PSCID: u32 = 0xF_FFFF;
        let mut candidate = if self.next_domain_id == 0 || self.next_domain_id > MAX_PSCID {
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
            candidate = if candidate >= MAX_PSCID {
                1
            } else {
                candidate + 1
            };
        }
        let domain_id = domain_id.ok_or(errno::ERR_NOMEM)?;

        let root_pt = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        self.next_domain_id = if domain_id >= MAX_PSCID {
            1
        } else {
            domain_id + 1
        };

        self.domains[slot] = Some(RiscvIommuDomain {
            id: domain_id,
            root_pt,
            attached_rid: None,
        });
        Ok(domain_id)
    }

    /// Reclaims `domain_id`, clearing its attached Device Context back to invalid (`tc.V = 0`,
    /// blocking DMA), invalidating DDT/IOATC caches, draining `FQ`, and freeing its Sv39/Sv48 page tables.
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

        let mut synced = true;
        if let Some(rid) = dom.attached_rid {
            if let Some((ddi1, ddi0)) = self.ddt_indices(rid) {
                let ddte = KernelPtMem.read_entry(self.ddt_root.0, ddi1);
                if (ddte & 1) != 0 {
                    let leaf_pa = PhysAddr(((ddte >> 10) & PTE_PPN_MASK) << 12);
                    let dc_words = if self.extended_dc { 8usize } else { 4usize };
                    let dc =
                        unsafe { (frame::phys_to_virt(leaf_pa) as *mut u64).add(ddi0 * dc_words) };
                    let inval_ddt = CMD_IODIR_INVAL_DDT | (1u64 << 33) | ((rid as u64) << 40);

                    // Clear tc.V = 0 first, flush DDT cache, then zero remaining DC words -> blocks DMA.
                    unsafe {
                        dc.add(0).write_volatile(0);
                    }
                    fence_rw();
                    if self.push_cmd(inval_ddt, 0).is_err() || self.iofence_sync().is_err() {
                        synced = false;
                    }

                    unsafe {
                        for w in 1..dc_words {
                            dc.add(w).write_volatile(0);
                        }
                    }
                    fence_rw();
                    if self.push_cmd(inval_ddt, 0).is_err() {
                        synced = false;
                    }
                }
            }
        }

        let inval_vma =
            CMD_IOTINVAL_VMA | (1u64 << 32) | (((domain_id as u64) & 0xF_FFFF) << 12);
        if self.push_cmd(inval_vma, 0).is_err() || self.iofence_sync().is_err() {
            synced = false;
        }
        let _ = self.drain_fault_queue();

        // Only reclaim Sv39/Sv48 page-table frames if hardware DDT/IOATC invalidation completed.
        if synced {
            if !dom.root_pt.is_null() {
                pt_walk::free_tables_range::<RiscvIommuPtConfig, _>(
                    &mut KernelPtMem,
                    dom.root_pt.0,
                    self.pt_levels,
                    0,
                    512,
                );
            }
        } else {
            self.domains[slot] = Some(dom);
            crate::kbootln!(
                "[riom] cq fault during free_domain(dom={}); quarantining domain & tables",
                domain_id
            );
        }
    }

    /// Attaches PCIe device `requester_id` to `domain_id` by programming its 2LVL DDT Device Context.
    pub fn attach_device(&mut self, domain_id: u32, requester_id: u16) -> Result<(), i64> {
        if self.cq_faulted {
            return Err(errno::ERR_BUSY);
        }
        // Enforce strict 1:1 device-to-domain ownership: reject if `requester_id` is already
        // attached to any active domain or if `domain_id` already owns a device.
        if self
            .domains
            .iter()
            .flatten()
            .any(|d| d.attached_rid == Some(requester_id))
        {
            return Err(errno::ERR_BUSY);
        }
        let slot = self
            .domains
            .iter()
            .position(|d| d.is_some_and(|dom| dom.id == domain_id))
            .ok_or(errno::ERR_INVAL)?;
        let dom = self.domains[slot].unwrap();
        if dom.attached_rid.is_some() {
            return Err(errno::ERR_BUSY);
        }
        let (ddi1, ddi0) = self.ddt_indices(requester_id).ok_or(errno::ERR_INVAL)?;
        let leaf_pa = self.ensure_ddt_leaf(ddi1)?;

        let dc_words = if self.extended_dc { 8usize } else { 4usize };
        let dc = unsafe { (frame::phys_to_virt(leaf_pa) as *mut u64).add(ddi0 * dc_words) };

        let ta = ((domain_id as u64) & 0xF_FFFF) << 12; // PSCID = domain_id
        let fsc = (self.pt_mode << 60) | ((dom.root_pt.0 >> 12) & PTE_PPN_MASK); // IOSATP
        let inval_ddt = CMD_IODIR_INVAL_DDT | (1u64 << 33) | ((requester_id as u64) << 40);

        // Break-before-make DC update: clear tc.V and flush DDT cache before rewriting fields.
        unsafe {
            dc.add(0).write_volatile(0);
        }
        fence_rw();
        self.push_cmd(inval_ddt, 0)?;
        self.iofence_sync()?;

        unsafe {
            // Write iohgatp=0 (Bare), ta (PSCID), fsc (IOSATP), then publish tc=V.
            dc.add(1).write_volatile(0);
            dc.add(2).write_volatile(ta);
            dc.add(3).write_volatile(fsc);
            if self.extended_dc {
                dc.add(4).write_volatile(0);
                dc.add(5).write_volatile(0);
                dc.add(6).write_volatile(0);
                dc.add(7).write_volatile(0);
            }
            fence_rw();
            dc.add(0).write_volatile(DC_TC_V);
        }
        fence_rw();

        if let Some(d) = self.domains[slot].as_mut() {
            d.attached_rid = Some(requester_id);
        }

        // Invalidate DDT cache for this device_id + IOATC for domain PSCID, then fence.
        let inval_vma =
            CMD_IOTINVAL_VMA | (1u64 << 32) | (((domain_id as u64) & 0xF_FFFF) << 12);
        self.push_cmd(inval_ddt, 0)?;
        self.push_cmd(inval_vma, 0)?;
        self.iofence_sync()?;
        Ok(())
    }

    /// Maps a 4 KiB DMA page `iova -> phys` inside `domain_id`'s First-Stage Sv39/Sv48 table.
    pub fn map_page(
        &mut self,
        domain_id: u32,
        iova: u64,
        phys: u64,
        writable: bool,
    ) -> Result<(), i64> {
        if self.cq_faulted {
            return Err(errno::ERR_BUSY);
        }
        if iova >= self.iova_limit()
            || (iova & PAGE_OFFSET_MASK) != 0
            || (phys & PAGE_OFFSET_MASK) != 0
        {
            return Err(errno::ERR_INVAL);
        }
        let dom = self.find_domain(domain_id).ok_or(errno::ERR_INVAL)?;
        let mut mem = KernelPtMem;
        let l0_pa = pt_walk::walk_to_level_alloc::<RiscvIommuPtConfig, _>(
            &mut mem,
            dom.root_pt.0,
            self.pt_levels,
            0,
            iova,
        )?;

        // Non-PASID First-Stage DMA runs at Supervisor privilege (U=0); set A|D in software.
        let mut flags = PTE_V | PTE_R | PTE_A | PTE_D;
        if writable {
            flags |= PTE_W;
        }
        let pte = pa_to_pte_ppn(PhysAddr(phys)) | flags;
        mem.write_entry(l0_pa, pt_walk::va_level_index(iova, 0), pte);
        fence_rw();
        Ok(())
    }

    /// Unmaps a 4 KiB DMA page at `iova` from `domain_id`, syncs the IOATC, and returns the old PA.
    pub fn unmap_page(&mut self, domain_id: u32, iova: u64) -> Result<u64, i64> {
        if iova >= self.iova_limit() || (iova & PAGE_OFFSET_MASK) != 0 {
            return Err(errno::ERR_INVAL);
        }
        let dom = self.find_domain(domain_id).ok_or(errno::ERR_INVAL)?;
        match pt_walk::unmap_4k_walk::<RiscvIommuPtConfig, _>(
            &mut KernelPtMem,
            dom.root_pt.0,
            self.pt_levels,
            iova,
            false,
            || {},
        ) {
            Some(Unmap4kOutcome::Cleared4k(old_phys)) => {
                fence_rw();
                Ok(old_phys)
            }
            _ => Err(errno::ERR_INVAL),
        }
    }

    /// Invalidates First-Stage IOATC entries for `domain_id` (`PSCID`), waits for `IOFENCE.C`,
    /// and drains any pending Fault Queue (`FQ`) records so fault reporting never stalls.
    pub fn sync_iotlb(&mut self, domain_id: u32) {
        let inval_vma =
            CMD_IOTINVAL_VMA | (1u64 << 32) | (((domain_id as u64) & 0xF_FFFF) << 12);
        if self.push_cmd(inval_vma, 0).is_err() || self.iofence_sync().is_err() {
            self.cq_faulted = true;
            crate::kbootln!(
                "[riom] cq fault/timeout during sync_iotlb(dom={})",
                domain_id
            );
        }
        let _ = self.drain_fault_queue();
    }

    /// Walks `domain_id`'s First-Stage Sv39/Sv48 page table in software to translate `iova`.
    pub fn translate_debug(&self, domain_id: u32, iova: u64) -> Option<u64> {
        if iova >= self.iova_limit() {
            return None;
        }
        let dom = self.find_domain(domain_id)?;
        pt_walk::translate::<RiscvIommuPtConfig, _>(&KernelPtMem, dom.root_pt.0, self.pt_levels, iova)
    }
}
