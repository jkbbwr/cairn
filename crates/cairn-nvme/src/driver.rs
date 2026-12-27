//! Userspace PCIe NVMe 1.4 block driver (`NvmeDriver`) and queue pair engine (`NvmeQueuePair`)
//! backed by Cairn's userspace PCIe and hardware IOMMU syscalls.

use core::hint::spin_loop;
use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};

use cairn_abi::{PAGE_SIZE, cap_rights, errno, iommu_kind, opcode, pci_query};
use cairn_fs::{BlockDevice, BlockReader, SECTOR_SIZE};
use cairn_rt::{CapId, Sqe, SystemRing, enter_flags, ring_enter};

use crate::cmd::{
    IDENTIFY_DATA_LEN, IdentifyController, IdentifyNamespace, NvmeDsmRange, create_io_cq,
    create_io_sq, delete_io_cq, delete_io_sq, encode_prp_with_list, identify_controller,
    identify_namespace, nvm_dataset_management_dealloc, nvm_flush, nvm_read, nvm_write,
};
use crate::regs::{
    CapReg, CcReg, CstsReg, NvmeCqe, NvmeSqe, REG_ACQ, REG_AQA, REG_ASQ, REG_CAP, REG_CC, REG_CSTS,
    REG_INTMS, REG_VS, VsReg, cq_head_doorbell_offset, encode_aqa, sq_tail_doorbell_offset,
};

/// Maximum PCIe device slots scanned via `OP_PCI_ENUM_INFO`.
pub const MAX_PCI_DEVICES: u64 = 32;

/// PCI Class Code for Mass Storage Controller (`0x01`).
pub const NVME_PCI_CLASS: u8 = 0x01;
/// PCI Subclass Code for Non-Volatile Memory Controller (`0x08`).
pub const NVME_PCI_SUBCLASS: u8 = 0x08;
/// PCI Programming Interface for NVM Express (`0x02`).
pub const NVME_PCI_PROG_IF: u8 = 0x02;
/// Packed `(class << 16) | (subclass << 8) | prog_if` for PCIe NVMe controllers (`0x010802`).
pub const NVME_PCI_PACKED_CLASS: u64 = ((NVME_PCI_CLASS as u64) << 16)
    | ((NVME_PCI_SUBCLASS as u64) << 8)
    | (NVME_PCI_PROG_IF as u64);

/// Default non-identity IOVA used for NVMe DMA mappings.
pub const DEFAULT_DMA_IOVA: u64 = 0x0000_0000_3000_0000;

/// Maximum single `OP_IOMMU_MAP` / `OP_IOMMU_UNMAP` chunk size supported by the Cairn kernel.
pub const IOMMU_MAP_CHUNK: u64 = 64 * 1024;

/// Number of contiguous 4 KiB DMA pages allocated for the data bounce buffer (16 pages = 64 KiB).
pub const DATA_BUF_PAGES: usize = 16;

/// Number of 4 KiB DMA pages allocated for queues + PRP list page + 16-page data bounce buffer
/// (4 queue pages + 1 PRP list page + 16 data pages = 21 pages = 84 KiB).
pub const DMA_PAGES: u64 = 5 + DATA_BUF_PAGES as u64;
/// Total DMA region length in bytes (84 KiB).
pub const DMA_LEN: u64 = DMA_PAGES * (PAGE_SIZE as u64);

/// Requested Admin Submission/Completion Queue depth (entries).
pub const ADMIN_QUEUE_DEPTH: u16 = 16;
/// Requested I/O Submission/Completion Queue depth (entries).
pub const IO_QUEUE_DEPTH: u16 = 64;

/// Default NVMe namespace ID probed during bringup.
pub const DEFAULT_NSID: u32 = 1;

// Page-aligned byte offsets within the 21-page (84 KiB) DMA region.
const ASQ_OFF: usize = 0x0000;
const ACQ_OFF: usize = 0x1000;
const IOSQ_OFF: usize = 0x2000;
const IOCQ_OFF: usize = 0x3000;
const PRP_LIST_OFF: usize = 0x4000;
const DATA_BUF0_OFF: usize = 0x5000;
/// Total size of the contiguous 16-page DMA data bounce buffer (64 KiB).
pub const DATA_BUF_LEN: usize = DATA_BUF_PAGES * PAGE_SIZE;

/// Maximum poll iterations waiting for `CSTS.RDY` or `CSTS.SHST` transitions.
pub const MAX_READY_SPINS: usize = 10_000_000;
/// Maximum poll iterations waiting for an NVMe CQE completion.
pub const MAX_IO_SPINS: usize = 10_000_000;
/// Number of poll spins between cooperative scheduler yields.
pub const YIELD_EVERY_SPINS: usize = 100_000;

/// Orders prior DMA buffer/SQE stores before subsequent MMIO doorbell writes.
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

/// Orders prior CQE phase reads before subsequent DMA data buffer reads.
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

/// Full system memory and MMIO barrier for NVMe register transitions and doorbells.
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

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

#[inline]
unsafe fn mmio_read32(base: *const u8, off: usize) -> u32 {
    unsafe { ptr::read_volatile(base.add(off) as *const u32) }
}

#[inline]
unsafe fn mmio_write32(base: *mut u8, off: usize, val: u32) {
    unsafe { ptr::write_volatile(base.add(off) as *mut u32, val) }
}

#[inline]
unsafe fn mmio_read64_split(base: *const u8, off: usize) -> u64 {
    unsafe {
        let lo = mmio_read32(base, off) as u64;
        let hi = mmio_read32(base, off + 4) as u64;
        lo | (hi << 32)
    }
}

#[inline]
unsafe fn mmio_write64_split(base: *mut u8, off: usize, val: u64) {
    unsafe {
        mmio_write32(base, off, val as u32);
        mmio_write32(base, off + 4, (val >> 32) as u32);
    }
}

/// Returns `true` if a packed PCI class word (`(class << 16) | (subclass << 8) | prog_if`)
/// identifies an NVMe PCIe controller (`0x01:0x08:0x02`).
#[inline]
pub const fn is_nvme_pci_class(packed_class: u64) -> bool {
    (packed_class & 0x00FF_FFFF) == NVME_PCI_PACKED_CLASS
}

/// Counts NVMe PCIe controllers (`class=0x01, subclass=0x08, prog_if=0x02`) discovered across
/// PCIe device indices `0..MAX_PCI_DEVICES`.
pub fn count_nvme_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
    let mut count = 0usize;
    for dev_idx in 0..MAX_PCI_DEVICES {
        let Ok(cqe) = sys.submit_sync(Sqe {
            opcode: opcode::OP_PCI_ENUM_INFO,
            user_data: bump_ud(next_ud),
            args: [dev_idx, pci_query::IDENTITY, 0, 0],
            ..Sqe::default()
        }) else {
            break;
        };
        if cqe.result < 0 {
            break;
        }
        if is_nvme_pci_class(cqe.aux64) {
            count += 1;
        }
    }
    count
}

/// Finds the `ordinal`-th NVMe PCIe controller (`class=0x01, subclass=0x08, prog_if=0x02`)
/// and returns its PCIe device index.
pub fn find_nvme_device(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    ordinal: usize,
) -> Result<u64, i64> {
    let mut seen = 0usize;
    for dev_idx in 0..MAX_PCI_DEVICES {
        let cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_PCI_ENUM_INFO,
            user_data: bump_ud(next_ud),
            args: [dev_idx, pci_query::IDENTITY, 0, 0],
            ..Sqe::default()
        })?;
        if cqe.result == errno::ERR_INVAL {
            break;
        }
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if is_nvme_pci_class(cqe.aux64) {
            if seen == ordinal {
                return Ok(dev_idx);
            }
            seen += 1;
        }
    }
    Err(errno::ERR_INVAL)
}

/// Configuration passed to [`NvmeDriver::probe_with_config`].
#[derive(Clone, Copy, Debug)]
pub struct NvmeProbeConfig {
    /// Zero-based ordinal among discovered NVMe PCIe controllers (`0` = first).
    pub ordinal: usize,
    /// Page-aligned user virtual address where BAR0 MMIO will be mapped via `OP_PCI_BAR_MAP`.
    pub bar0_map_va: u64,
    /// Optional page-aligned user virtual address for DMA pages mapped via `OP_MEM_MAP`.
    /// Passing `0` requests kernel auto-VA allocation.
    pub dma_user_va: u64,
    /// Page-aligned IOVA programmed into the hardware IOMMU for the 24 KiB DMA region.
    pub dma_iova: u64,
    /// When `true`, requires a native hardware IOMMU backend (`ARM_SMMUV3..=RISCV_IOMMU`).
    /// When `false`, also permits `IDENTITY_FALLBACK` (`0`).
    pub require_hw_iommu: bool,
}

/// Single NVMe Submission Queue + Completion Queue pair with phase-bit-inverted completion polling.
pub struct NvmeQueuePair {
    qid: u16,
    depth: u16,
    sq_va: *mut NvmeSqe,
    cq_va: *const NvmeCqe,
    sq_iova: u64,
    cq_iova: u64,
    sq_tail_db: *mut u32,
    cq_head_db: *mut u32,
    sq_tail: u16,
    cq_head: u16,
    cq_phase: bool,
    next_cid: u16,
}

impl NvmeQueuePair {
    /// Constructs a new [`NvmeQueuePair`] with zeroed ring state (`sq_tail = 0`, `cq_head = 0`,
    /// initial expected `cq_phase = true`).
    ///
    /// # Safety
    /// - `sq_va` must point to at least `depth` writable zero-initialized [`NvmeSqe`] slots.
    /// - `cq_va` must point to at least `depth` readable zero-initialized [`NvmeCqe`] slots.
    /// - `sq_tail_db` and `cq_head_db` must point to valid 32-bit MMIO doorbell registers.
    /// - `depth` must be `>= 2`.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const unsafe fn from_raw(
        qid: u16,
        depth: u16,
        sq_va: *mut NvmeSqe,
        cq_va: *const NvmeCqe,
        sq_iova: u64,
        cq_iova: u64,
        sq_tail_db: *mut u32,
        cq_head_db: *mut u32,
    ) -> Self {
        Self {
            qid,
            depth,
            sq_va,
            cq_va,
            sq_iova,
            cq_iova,
            sq_tail_db,
            cq_head_db,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: true,
            next_cid: 1,
        }
    }

    #[inline]
    pub const fn qid(&self) -> u16 {
        self.qid
    }

    #[inline]
    pub const fn depth(&self) -> u16 {
        self.depth
    }

    #[inline]
    pub const fn sq_iova(&self) -> u64 {
        self.sq_iova
    }

    #[inline]
    pub const fn cq_iova(&self) -> u64 {
        self.cq_iova
    }

    #[inline]
    pub const fn sq_tail(&self) -> u16 {
        self.sq_tail
    }

    #[inline]
    pub const fn cq_head(&self) -> u16 {
        self.cq_head
    }

    /// Current expected CQ Phase Tag (`true` on initial pass, inverted on every wraparound).
    #[inline]
    pub const fn cq_phase(&self) -> bool {
        self.cq_phase
    }

    #[inline]
    fn alloc_cid(&mut self) -> u16 {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1);
        if self.next_cid == 0 {
            self.next_cid = 1;
        }
        cid
    }

    /// Writes `sqe` (assigning a fresh Command Identifier) into the submission ring,
    /// issues a DMA write barrier, and rings the SQ Tail Doorbell. Returns the assigned `CID`.
    ///
    /// # Safety
    /// The queue must have space for at least one entry and its pointers must remain valid.
    pub unsafe fn submit(&mut self, sqe: NvmeSqe) -> u16 {
        let cid = self.alloc_cid();
        let entry = sqe.with_cid(cid);
        let slot = self.sq_tail as usize;

        unsafe {
            ptr::write_volatile(self.sq_va.add(slot), entry);
        }

        self.sq_tail += 1;
        if self.sq_tail == self.depth {
            self.sq_tail = 0;
        }

        dma_wmb();
        unsafe {
            ptr::write_volatile(self.sq_tail_db, self.sq_tail as u32);
        }
        dma_mb();
        cid
    }

    /// Non-blocking poll for a single completion entry matching the current expected phase bit.
    ///
    /// When a completion is ready, advances `cq_head`, inverts `cq_phase` on wraparound,
    /// and writes the CQ Head Doorbell.
    ///
    /// # Safety
    /// Queue pointers must remain valid for the lifetime of the queue.
    pub unsafe fn poll_cqe(&mut self) -> Option<NvmeCqe> {
        let slot = self.cq_head as usize;
        let cqe = unsafe { ptr::read_volatile(self.cq_va.add(slot)) };
        if cqe.phase() != self.cq_phase {
            return None;
        }
        dma_rmb();

        self.cq_head += 1;
        if self.cq_head == self.depth {
            self.cq_head = 0;
            self.cq_phase = !self.cq_phase;
        }

        unsafe {
            ptr::write_volatile(self.cq_head_db, self.cq_head as u32);
        }
        dma_mb();
        Some(cqe)
    }

    /// Submits `sqe` and polls synchronously until the matching completion arrives.
    ///
    /// Returns the raw [`NvmeCqe`] (even if its NVMe status code indicates an error),
    /// or `Err(errno::ERR_TIMEOUT)` / `Err(errno::ERR_INVAL)` on timeout or CID mismatch.
    ///
    /// # Safety
    /// Queue pointers must remain valid and no other conflicting synchronous submission
    /// may race on this queue.
    pub unsafe fn submit_and_wait_raw(&mut self, sqe: NvmeSqe) -> Result<NvmeCqe, i64> {
        let expected_cid = unsafe { self.submit(sqe) };
        for spin in 0..MAX_IO_SPINS {
            if let Some(cqe) = unsafe { self.poll_cqe() } {
                if cqe.cid != expected_cid {
                    return Err(errno::ERR_INVAL);
                }
                return Ok(cqe);
            }
            if (spin + 1) % YIELD_EVERY_SPINS == 0 {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            } else {
                spin_loop();
            }
        }
        Err(errno::ERR_TIMEOUT)
    }

    /// Submits `sqe`, waits for its completion, and validates `cqe.is_success()`.
    ///
    /// # Safety
    /// Same safety requirements as [`Self::submit_and_wait_raw`].
    pub unsafe fn submit_and_wait(&mut self, sqe: NvmeSqe) -> Result<NvmeCqe, i64> {
        let cqe = unsafe { self.submit_and_wait_raw(sqe)? };
        if !cqe.is_success() {
            return Err(errno::ERR_INVAL);
        }
        Ok(cqe)
    }
}

/// Pure `#![no_std]` PCIe NVMe 1.4 userspace block driver backed by Cairn's hardware IOMMU.
pub struct NvmeDriver {
    pci_dev_idx: u32,
    iommu_cap: CapId,
    iommu_kind: u32,
    mem_cap: Option<CapId>,
    bar0: *mut u8,
    dma_va: *mut u8,
    dma_iova: u64,
    dma_len: u64,
    cap: CapReg,
    version: VsReg,
    doorbell_stride_bytes: usize,
    admin_q: NvmeQueuePair,
    io_q: NvmeQueuePair,
    controller: IdentifyController,
    namespace: IdentifyNamespace,
    nsid: u32,
    capacity_512b_sectors: u64,
}

impl NvmeDriver {
    /// Discovers the first PCIe NVMe controller (ordinal `0`), maps BAR0, attaches a hardware
    /// `IommuDomain`, allocates and maps 24 KiB of DMA memory via `OP_MEM_ALLOC` + `OP_MEM_MAP`
    /// + `OP_IOMMU_MAP`, brings up Admin + I/O queue 1, and identifies Controller + Namespace 1.
    pub fn probe_and_init(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar0_map_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        Self::probe_nth(sys, next_ud, 0, bar0_map_va, dma_user_va, dma_iova)
    }

    /// Discovers and initializes the `ordinal`-th PCIe NVMe controller (`0` = first, `1` = second).
    pub fn probe_nth(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        ordinal: usize,
        bar0_map_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        Self::probe_with_config(
            sys,
            next_ud,
            NvmeProbeConfig {
                ordinal,
                bar0_map_va,
                dma_user_va,
                dma_iova,
                require_hw_iommu: true,
            },
        )
    }

    /// Probes, attaches IOMMU, allocates DMA memory, and initializes an NVMe 1.4 controller
    /// according to `cfg`.
    pub fn probe_with_config(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        cfg: NvmeProbeConfig,
    ) -> Result<Self, i64> {
        if cfg.bar0_map_va == 0
            || (cfg.bar0_map_va & 0xFFF) != 0
            || (cfg.dma_user_va & 0xFFF) != 0
            || cfg.dma_iova == 0
            || (cfg.dma_iova & 0xFFF) != 0
        {
            return Err(errno::ERR_INVAL);
        }

        // Step 1: Discover NVMe PCIe controller (class 0x01, subclass 0x08, prog_if 0x02).
        let dev_idx = find_nvme_device(sys, next_ud, cfg.ordinal)?;

        // Step 2: Map BAR0 MMIO register space via OP_PCI_BAR_MAP.
        let bar_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_PCI_BAR_MAP,
            user_data: bump_ud(next_ud),
            args: [dev_idx, 0, cfg.bar0_map_va, 0],
            ..Sqe::default()
        })?;
        if bar_cqe.result < 0 {
            return Err(bar_cqe.result);
        }
        let bar_size = bar_cqe.result as usize;
        if bar_size < 0x1010 {
            return Err(errno::ERR_INVAL);
        }

        // Step 3: Create & attach hardware IOMMU domain via OP_IOMMU_DOMAIN_CREATE.
        let iommu_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_IOMMU_DOMAIN_CREATE,
            user_data: bump_ud(next_ud),
            args: [dev_idx, 0, 0, 0],
            ..Sqe::default()
        })?;
        if iommu_cqe.result < 0 {
            return Err(iommu_cqe.result);
        }
        let iommu_cap = CapId(iommu_cqe.result as u32);
        let kind = iommu_cqe.aux32;
        if cfg.require_hw_iommu {
            if kind < iommu_kind::ARM_SMMUV3 || kind > iommu_kind::RISCV_IOMMU {
                Self::close_cap_best_effort(sys, next_ud, iommu_cap);
                return Err(errno::ERR_INVAL);
            }
        } else if kind > iommu_kind::RISCV_IOMMU {
            Self::close_cap_best_effort(sys, next_ud, iommu_cap);
            return Err(errno::ERR_INVAL);
        }

        // Step 4: Allocate 6 zeroed 4 KiB DMA pages via OP_MEM_ALLOC.
        let alloc_cqe = match sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_ALLOC,
            cap_or_grant: CapId::SELF_QUOTA.raw(),
            user_data: bump_ud(next_ud),
            args: [DMA_PAGES, 0, 0, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => cqe,
            Ok(cqe) => {
                Self::close_cap_best_effort(sys, next_ud, iommu_cap);
                return Err(cqe.result);
            }
            Err(e) => {
                Self::close_cap_best_effort(sys, next_ud, iommu_cap);
                return Err(e);
            }
        };
        let mem_cap = CapId(alloc_cqe.result as u32);

        // Step 5: Map DMA pages into our own address space via OP_MEM_MAP (RW).
        let map_mem_cqe = match sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_MAP,
            cap_or_grant: mem_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [
                CapId::SELF_DOMAIN.raw() as u64,
                cfg.dma_user_va,
                (cap_rights::READ | cap_rights::WRITE) as u64,
                0,
            ],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => cqe,
            Ok(cqe) => {
                Self::close_cap_best_effort(sys, next_ud, mem_cap);
                Self::close_cap_best_effort(sys, next_ud, iommu_cap);
                return Err(cqe.result);
            }
            Err(e) => {
                Self::close_cap_best_effort(sys, next_ud, mem_cap);
                Self::close_cap_best_effort(sys, next_ud, iommu_cap);
                return Err(e);
            }
        };
        let mapped_dma_va = if map_mem_cqe.aux64 != 0 {
            map_mem_cqe.aux64
        } else {
            cfg.dma_user_va
        };
        if mapped_dma_va == 0 {
            Self::close_cap_best_effort(sys, next_ud, mem_cap);
            Self::close_cap_best_effort(sys, next_ud, iommu_cap);
            return Err(errno::ERR_INVAL);
        }

        // Step 6: Map DMA pages into the hardware IOMMU domain (`mapped_dma_va` -> `dma_iova`)
        // in kernel-sized `IOMMU_MAP_CHUNK` (64 KiB) batches.
        if let Err(err) =
            Self::iommu_map_range(sys, next_ud, iommu_cap, mapped_dma_va, cfg.dma_iova, DMA_LEN)
        {
            Self::unmap_mem_best_effort(sys, next_ud, mapped_dma_va, DMA_LEN);
            Self::close_cap_best_effort(sys, next_ud, mem_cap);
            Self::close_cap_best_effort(sys, next_ud, iommu_cap);
            return Err(err);
        }

        // Step 7: Bring up NVMe 1.4 controller over mapped BAR0 & DMA pages.
        let bar0 = cfg.bar0_map_va as *mut u8;
        let dma_va = mapped_dma_va as *mut u8;
        match unsafe {
            Self::init_from_raw(
                dev_idx as u32,
                iommu_cap,
                kind,
                Some(mem_cap),
                bar0,
                bar_size,
                dma_va,
                cfg.dma_iova,
                DMA_LEN,
            )
        } {
            Ok(drv) => Ok(drv),
            Err(err) => {
                unsafe {
                    let _ = Self::disable_bar0(bar0);
                }
                let _ = Self::unmap_iommu_best_effort(sys, next_ud, iommu_cap, cfg.dma_iova, DMA_LEN);
                Self::unmap_mem_best_effort(sys, next_ud, mapped_dma_va, DMA_LEN);
                Self::close_cap_best_effort(sys, next_ud, mem_cap);
                Self::close_cap_best_effort(sys, next_ud, iommu_cap);
                Err(err)
            }
        }
    }

    /// Initializes an NVMe 1.4 controller from pre-mapped BAR0 MMIO and DMA buffers.
    ///
    /// Executes the full NVMe 1.4 bringup sequence:
    /// 1. Mask interrupts and disable controller (`CC.EN = 0`, poll `CSTS.RDY == 0`).
    /// 2. Configure `AQA`, `ASQ`, `ACQ`.
    /// 3. Enable controller (`CC.EN = 1`, `IOSQES = 6`, `IOCQES = 4`, poll `CSTS.RDY == 1`).
    /// 4. Run Admin `Identify Controller` (`CNS = 1`) and `Identify Namespace 1` (`CNS = 0`).
    /// 5. Create I/O Completion Queue (`qid = 1`) and I/O Submission Queue (`qid = 1`).
    ///
    /// # Safety
    /// - `bar0` must point to a valid mapped NVMe BAR0 region of at least `bar_size` bytes.
    /// - `dma_va` must point to at least `DMA_LEN` (24 KiB) page-aligned writable DMA memory
    ///   mapped at `dma_iova` in the controller's DMA address space.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn init_from_raw(
        pci_dev_idx: u32,
        iommu_cap: CapId,
        iommu_kind: u32,
        mem_cap: Option<CapId>,
        bar0: *mut u8,
        bar_size: usize,
        dma_va: *mut u8,
        dma_iova: u64,
        dma_len: u64,
    ) -> Result<Self, i64> {
        if bar0.is_null()
            || bar_size < 0x1008
            || dma_va.is_null()
            || dma_iova == 0
            || (dma_iova & 0xFFF) != 0
            || dma_len < DMA_LEN
        {
            return Err(errno::ERR_INVAL);
        }

        // Zero DMA region before programming queues so all CQ phase bits start at 0.
        for off in 0..(DMA_LEN as usize) {
            unsafe { ptr::write_volatile(dma_va.add(off), 0u8) };
        }
        dma_wmb();

        // Read CAP and VS registers.
        let cap = CapReg::new(unsafe { mmio_read64_split(bar0, REG_CAP) });
        let version = VsReg::new(unsafe { mmio_read32(bar0, REG_VS) });

        if !cap.supports_nvm_cmd_set() {
            return Err(errno::ERR_INVAL);
        }
        if cap.min_page_size() > PAGE_SIZE || cap.max_page_size() < PAGE_SIZE {
            return Err(errno::ERR_INVAL);
        }

        let max_entries = cap.max_queue_entries();
        if max_entries < 2 {
            return Err(errno::ERR_INVAL);
        }

        let stride = cap.doorbell_stride();
        let io_cq_db_off = cq_head_doorbell_offset(1, stride);
        if io_cq_db_off.checked_add(4).is_none_or(|end| end > bar_size) {
            return Err(errno::ERR_INVAL);
        }

        let admin_depth = (ADMIN_QUEUE_DEPTH as usize).min(max_entries) as u16;
        let io_depth = (IO_QUEUE_DEPTH as usize).min(max_entries) as u16;

        // Mask all controller interrupts (driver uses polled CQ mode).
        unsafe {
            mmio_write32(bar0, REG_INTMS, 0xFFFF_FFFF);
            dma_mb();
        }

        // Disable controller (CC.EN = 0) and wait for CSTS.RDY == 0.
        unsafe {
            Self::disable_bar0(bar0)?;
        }

        // Program AQA, ASQ, and ACQ while controller is disabled.
        let asq_iova = dma_iova + ASQ_OFF as u64;
        let acq_iova = dma_iova + ACQ_OFF as u64;
        unsafe {
            mmio_write32(bar0, REG_AQA, encode_aqa(admin_depth, admin_depth));
            mmio_write64_split(bar0, REG_ASQ, asq_iova);
            mmio_write64_split(bar0, REG_ACQ, acq_iova);
            dma_mb();
        }

        // Enable controller (EN=1, CSS=0, MPS=0 [4 KiB], AMS=0, IOSQES=6, IOCQES=4).
        unsafe {
            mmio_write32(bar0, REG_CC, CcReg::enable_nvm_4k().raw());
            dma_mb();
            Self::wait_ready(bar0, true)?;
        }

        // Construct Admin queue pair (qid = 0).
        let mut admin_q = unsafe {
            NvmeQueuePair::from_raw(
                0,
                admin_depth,
                dma_va.add(ASQ_OFF) as *mut NvmeSqe,
                dma_va.add(ACQ_OFF) as *const NvmeCqe,
                asq_iova,
                acq_iova,
                bar0.add(sq_tail_doorbell_offset(0, stride)) as *mut u32,
                bar0.add(cq_head_doorbell_offset(0, stride)) as *mut u32,
            )
        };

        // Admin Identify Controller (CNS = 1).
        let data0_iova = dma_iova + DATA_BUF0_OFF as u64;
        let data0_va = unsafe { dma_va.add(DATA_BUF0_OFF) };
        let mut id_buf = [0u8; IDENTIFY_DATA_LEN];

        unsafe {
            for off in 0..IDENTIFY_DATA_LEN {
                ptr::write_volatile(data0_va.add(off), 0u8);
            }
            admin_q.submit_and_wait(identify_controller(0, data0_iova))?;
            dma_rmb();
            for (i, b) in id_buf.iter_mut().enumerate() {
                *b = ptr::read_volatile(data0_va.add(i));
            }
        }
        let controller = IdentifyController::parse(&id_buf).ok_or(errno::ERR_INVAL)?;

        // Admin Identify Namespace 1 (CNS = 0, NSID = 1).
        let nsid = DEFAULT_NSID;
        unsafe {
            for off in 0..IDENTIFY_DATA_LEN {
                ptr::write_volatile(data0_va.add(off), 0u8);
            }
            admin_q.submit_and_wait(identify_namespace(0, nsid, data0_iova))?;
            dma_rmb();
            for (i, b) in id_buf.iter_mut().enumerate() {
                *b = ptr::read_volatile(data0_va.add(i));
            }
        }
        let namespace = IdentifyNamespace::parse(&id_buf).ok_or(errno::ERR_INVAL)?;
        if namespace.nsze == 0
            || (namespace.lba_size as usize) < SECTOR_SIZE
            || (namespace.lba_size as usize) > PAGE_SIZE
            || !namespace.lba_size.is_power_of_two()
        {
            return Err(errno::ERR_INVAL);
        }
        let capacity_512b_sectors = namespace.capacity_512b_sectors().ok_or(errno::ERR_OVERFLOW)?;

        // Create I/O Completion Queue (qid = 1) and I/O Submission Queue (qid = 1).
        let iosq_iova = dma_iova + IOSQ_OFF as u64;
        let iocq_iova = dma_iova + IOCQ_OFF as u64;
        unsafe {
            admin_q.submit_and_wait(create_io_cq(0, 1, io_depth, iocq_iova, 0, false))?;
            admin_q.submit_and_wait(create_io_sq(0, 1, 1, io_depth, iosq_iova))?;
        }

        let io_q = unsafe {
            NvmeQueuePair::from_raw(
                1,
                io_depth,
                dma_va.add(IOSQ_OFF) as *mut NvmeSqe,
                dma_va.add(IOCQ_OFF) as *const NvmeCqe,
                iosq_iova,
                iocq_iova,
                bar0.add(sq_tail_doorbell_offset(1, stride)) as *mut u32,
                bar0.add(cq_head_doorbell_offset(1, stride)) as *mut u32,
            )
        };

        Ok(Self {
            pci_dev_idx,
            iommu_cap,
            iommu_kind,
            mem_cap,
            bar0,
            dma_va,
            dma_iova,
            dma_len,
            cap,
            version,
            doorbell_stride_bytes: stride,
            admin_q,
            io_q,
            controller,
            namespace,
            nsid,
            capacity_512b_sectors,
        })
    }

    unsafe fn wait_ready(bar0: *const u8, expect_ready: bool) -> Result<(), i64> {
        for spin in 0..MAX_READY_SPINS {
            let csts = CstsReg::new(unsafe { mmio_read32(bar0, REG_CSTS) });
            if csts.cfs() {
                return Err(errno::ERR_INVAL);
            }
            if csts.rdy() == expect_ready {
                return Ok(());
            }
            if (spin + 1) % YIELD_EVERY_SPINS == 0 {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            } else {
                spin_loop();
            }
        }
        Err(errno::ERR_TIMEOUT)
    }

    unsafe fn disable_bar0(bar0: *mut u8) -> Result<(), i64> {
        let cc = CcReg::new(unsafe { mmio_read32(bar0, REG_CC) });
        if cc.enabled() {
            unsafe {
                mmio_write32(bar0, REG_CC, cc.with_en(false).raw());
                dma_mb();
            }
        }
        unsafe { Self::wait_ready(bar0, false) }
    }

    fn close_cap_best_effort(sys: &mut SystemRing, next_ud: &mut u64, cap: CapId) {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: cap.raw(),
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        });
    }

    fn unmap_mem_best_effort(sys: &mut SystemRing, next_ud: &mut u64, va: u64, len: u64) {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_UNMAP,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: bump_ud(next_ud),
            args: [va, len, 0, 0],
            ..Sqe::default()
        });
    }

    fn iommu_map_range(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        iommu_cap: CapId,
        user_va: u64,
        iova: u64,
        total_len: u64,
    ) -> Result<(), i64> {
        // Touch every page so demand-zero mappings are backed before OP_IOMMU_MAP.
        let mut page_off = 0u64;
        while page_off < total_len {
            unsafe {
                ptr::write_volatile((user_va + page_off) as *mut u64, 0);
            }
            page_off += PAGE_SIZE as u64;
        }

        let mut mapped = 0u64;
        while mapped < total_len {
            let chunk = (total_len - mapped).min(IOMMU_MAP_CHUNK);
            match sys.submit_sync(Sqe {
                opcode: opcode::OP_IOMMU_MAP,
                cap_or_grant: iommu_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [iova + mapped, user_va + mapped, chunk, 1],
                ..Sqe::default()
            }) {
                Ok(cqe) if cqe.result >= 0 => mapped += chunk,
                Ok(cqe) => {
                    let _ = Self::unmap_iommu_best_effort(sys, next_ud, iommu_cap, iova, mapped);
                    return Err(cqe.result);
                }
                Err(e) => {
                    let _ = Self::unmap_iommu_best_effort(sys, next_ud, iommu_cap, iova, mapped);
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    fn unmap_iommu_best_effort(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        iommu_cap: CapId,
        iova: u64,
        len: u64,
    ) -> Result<(), i64> {
        let mut first_err = Ok(());
        let mut off = 0u64;
        while off < len {
            let chunk = (len - off).min(IOMMU_MAP_CHUNK);
            match sys.submit_sync(Sqe {
                opcode: opcode::OP_IOMMU_UNMAP,
                cap_or_grant: iommu_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [iova + off, chunk, 0, 0],
                ..Sqe::default()
            }) {
                Ok(cqe) if cqe.result >= 0 => {}
                Ok(cqe) => {
                    if first_err.is_ok() {
                        first_err = Err(cqe.result);
                    }
                }
                Err(e) => {
                    if first_err.is_ok() {
                        first_err = Err(e);
                    }
                }
            }
            off += chunk;
        }
        first_err
    }

    /// Encodes `(PRP1, PRP2)` for a DMA data transfer of `byte_len` bytes starting at `buf_off`
    /// inside the data bounce buffer, writing the dedicated PRP List page when `> 2` pages.
    unsafe fn prepare_prp(&mut self, buf_off: usize, byte_len: usize) -> Result<(u64, u64), i64> {
        let buf_iova = self.dma_iova + (DATA_BUF0_OFF + buf_off) as u64;
        let prp_list_iova = self.dma_iova + PRP_LIST_OFF as u64;
        let mut list_entries = [0u64; DATA_BUF_PAGES];
        let (prp1, prp2, list_len) =
            encode_prp_with_list(buf_iova, byte_len, prp_list_iova, &mut list_entries)
                .ok_or(errno::ERR_INVAL)?;

        if list_len > 0 {
            let list_va = unsafe { self.dma_va.add(PRP_LIST_OFF) as *mut u64 };
            for (i, &entry) in list_entries[..list_len].iter().enumerate() {
                unsafe {
                    ptr::write_volatile(list_va.add(i), entry.to_le());
                }
            }
        }
        Ok((prp1, prp2))
    }

    /// Reads `block_count` native logical blocks starting at `native_lba` into the DMA bounce
    /// buffer at byte offset `buf_off` (relative to `DATA_BUF0_OFF`), using PRP1 + PRP2 or a
    /// multi-page PRP list (up to 64 KiB / 16 pages in a single NVMe command).
    unsafe fn raw_read_blocks_to_dma(
        &mut self,
        native_lba: u64,
        block_count: u16,
        buf_off: usize,
    ) -> Result<(), i64> {
        let lba_size = self.namespace.lba_size as usize;
        let byte_len = (block_count as usize)
            .checked_mul(lba_size)
            .ok_or(errno::ERR_OVERFLOW)?;
        if block_count == 0
            || buf_off
                .checked_add(byte_len)
                .is_none_or(|end| end > DATA_BUF_LEN)
        {
            return Err(errno::ERR_INVAL);
        }
        let end_lba = native_lba
            .checked_add(block_count as u64)
            .ok_or(errno::ERR_OVERFLOW)?;
        if end_lba > self.namespace.nsze {
            return Err(errno::ERR_INVAL);
        }

        let (prp1, prp2) = unsafe { self.prepare_prp(buf_off, byte_len)? };
        let sqe = nvm_read(0, self.nsid, native_lba, block_count, prp1, prp2);
        unsafe {
            self.io_q.submit_and_wait(sqe)?;
        }
        dma_rmb();
        Ok(())
    }

    /// Writes `block_count` native logical blocks starting at `native_lba` from the DMA bounce
    /// buffer at byte offset `buf_off` (relative to `DATA_BUF0_OFF`), using PRP1 + PRP2 or a
    /// multi-page PRP list (up to 64 KiB / 16 pages in a single NVMe command).
    unsafe fn raw_write_blocks_from_dma(
        &mut self,
        native_lba: u64,
        block_count: u16,
        buf_off: usize,
    ) -> Result<(), i64> {
        let lba_size = self.namespace.lba_size as usize;
        let byte_len = (block_count as usize)
            .checked_mul(lba_size)
            .ok_or(errno::ERR_OVERFLOW)?;
        if block_count == 0
            || buf_off
                .checked_add(byte_len)
                .is_none_or(|end| end > DATA_BUF_LEN)
        {
            return Err(errno::ERR_INVAL);
        }
        let end_lba = native_lba
            .checked_add(block_count as u64)
            .ok_or(errno::ERR_OVERFLOW)?;
        if end_lba > self.namespace.nsze {
            return Err(errno::ERR_INVAL);
        }

        let (prp1, prp2) = unsafe { self.prepare_prp(buf_off, byte_len)? };
        let sqe = nvm_write(0, self.nsid, native_lba, block_count, prp1, prp2);
        unsafe {
            self.io_q.submit_and_wait(sqe)?;
        }
        Ok(())
    }

    /// Reads one or more native logical blocks starting at `native_lba` into `buf`.
    ///
    /// `buf.len()` must be a non-zero multiple of [`Self::native_lba_size`]. Automatically chunks
    /// transfers up to `DATA_BUF_LEN` (8 KiB, utilizing PRP1 + PRP2 for 2-page transfers).
    pub fn read_blocks(&mut self, native_lba: u64, buf: &mut [u8]) -> Result<(), i64> {
        let lba_size = self.namespace.lba_size as usize;
        if buf.is_empty() || (buf.len() % lba_size) != 0 {
            return Err(errno::ERR_INVAL);
        }
        let total_blocks = (buf.len() / lba_size) as u64;
        if native_lba
            .checked_add(total_blocks)
            .is_none_or(|end| end > self.namespace.nsze)
        {
            return Err(errno::ERR_INVAL);
        }

        let max_bytes = DATA_BUF_LEN.min(
            self.controller
                .max_transfer_bytes(self.cap.min_page_size())
                .unwrap_or(DATA_BUF_LEN),
        );
        let max_chunk_blocks = (max_bytes / lba_size).max(1);
        let mut lba = native_lba;
        let mut offset = 0usize;

        while offset < buf.len() {
            let remaining_blocks = (buf.len() - offset) / lba_size;
            let chunk_blocks = remaining_blocks.min(max_chunk_blocks);
            let chunk_bytes = chunk_blocks * lba_size;

            unsafe {
                self.raw_read_blocks_to_dma(lba, chunk_blocks as u16, 0)?;
                ptr::copy_nonoverlapping(
                    self.dma_va.add(DATA_BUF0_OFF),
                    buf.as_mut_ptr().add(offset),
                    chunk_bytes,
                );
            }

            lba += chunk_blocks as u64;
            offset += chunk_bytes;
        }
        Ok(())
    }

    /// Writes one or more native logical blocks starting at `native_lba` from `buf`.
    ///
    /// `buf.len()` must be a non-zero multiple of [`Self::native_lba_size`]. Automatically chunks
    /// transfers up to `DATA_BUF_LEN` (8 KiB, utilizing PRP1 + PRP2 for 2-page transfers).
    pub fn write_blocks(&mut self, native_lba: u64, buf: &[u8]) -> Result<(), i64> {
        let lba_size = self.namespace.lba_size as usize;
        if buf.is_empty() || (buf.len() % lba_size) != 0 {
            return Err(errno::ERR_INVAL);
        }
        let total_blocks = (buf.len() / lba_size) as u64;
        if native_lba
            .checked_add(total_blocks)
            .is_none_or(|end| end > self.namespace.nsze)
        {
            return Err(errno::ERR_INVAL);
        }

        let max_bytes = DATA_BUF_LEN.min(
            self.controller
                .max_transfer_bytes(self.cap.min_page_size())
                .unwrap_or(DATA_BUF_LEN),
        );
        let max_chunk_blocks = (max_bytes / lba_size).max(1);
        let mut lba = native_lba;
        let mut offset = 0usize;

        while offset < buf.len() {
            let remaining_blocks = (buf.len() - offset) / lba_size;
            let chunk_blocks = remaining_blocks.min(max_chunk_blocks);
            let chunk_bytes = chunk_blocks * lba_size;

            unsafe {
                ptr::copy_nonoverlapping(
                    buf.as_ptr().add(offset),
                    self.dma_va.add(DATA_BUF0_OFF),
                    chunk_bytes,
                );
                self.raw_write_blocks_from_dma(lba, chunk_blocks as u16, 0)?;
            }

            lba += chunk_blocks as u64;
            offset += chunk_bytes;
        }
        Ok(())
    }

    /// Reads a single 512-byte sector at logical block address `lba` into `buf`.
    ///
    /// Supports both 512-byte and 4096-byte (or any power-of-two `512..=4096`) native LBA sizes:
    /// when the namespace uses 4096-byte native blocks, reads the enclosing native block and
    /// extracts the requested 512-byte slice.
    pub fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        if lba >= self.capacity_512b_sectors {
            return Err(errno::ERR_INVAL);
        }

        let lba_size = self.namespace.lba_size as usize;
        let sub_sectors = (lba_size / SECTOR_SIZE) as u64;
        let native_lba = lba / sub_sectors;
        let sub_off = ((lba % sub_sectors) as usize) * SECTOR_SIZE;

        unsafe {
            self.raw_read_blocks_to_dma(native_lba, 1, 0)?;
            ptr::copy_nonoverlapping(
                self.dma_va.add(DATA_BUF0_OFF + sub_off),
                buf.as_mut_ptr(),
                SECTOR_SIZE,
            );
        }
        Ok(())
    }

    /// Writes a single 512-byte sector at logical block address `lba` from `buf`.
    ///
    /// Supports both 512-byte and 4096-byte native LBA sizes: when the namespace uses 4096-byte
    /// native blocks, performs a read-modify-write on the enclosing native logical block.
    pub fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        if lba >= self.capacity_512b_sectors {
            return Err(errno::ERR_INVAL);
        }

        let lba_size = self.namespace.lba_size as usize;
        let sub_sectors = (lba_size / SECTOR_SIZE) as u64;
        let native_lba = lba / sub_sectors;
        let sub_off = ((lba % sub_sectors) as usize) * SECTOR_SIZE;

        unsafe {
            if sub_sectors > 1 {
                // Read-modify-write for native LBA sizes larger than 512 bytes (e.g. 4096B).
                self.raw_read_blocks_to_dma(native_lba, 1, 0)?;
            }
            ptr::copy_nonoverlapping(
                buf.as_ptr(),
                self.dma_va.add(DATA_BUF0_OFF + sub_off),
                SECTOR_SIZE,
            );
            self.raw_write_blocks_from_dma(native_lba, 1, 0)?;
        }
        Ok(())
    }

    /// Flushes volatile write caches on the active namespace via NVM `Flush` (`0x00`).
    pub fn flush(&mut self) -> Result<(), i64> {
        let sqe = nvm_flush(0, self.nsid);
        unsafe {
            self.io_q.submit_and_wait(sqe)?;
        }
        Ok(())
    }

    /// Deallocates (`TRIM`) `count` native logical blocks starting at `lba` via NVM
    /// `Dataset Management` (`0x09`, `AD = 1`).
    pub fn trim(&mut self, lba: u64, count: u32) -> Result<(), i64> {
        if count == 0 {
            return Err(errno::ERR_INVAL);
        }
        let end_lba = lba.checked_add(count as u64).ok_or(errno::ERR_OVERFLOW)?;
        if end_lba > self.namespace.nsze {
            return Err(errno::ERR_INVAL);
        }

        let range = NvmeDsmRange {
            context_attrs: 0,
            block_count: count,
            slba: lba,
        };
        let range_iova = self.dma_iova + DATA_BUF0_OFF as u64;
        unsafe {
            let dst = self.dma_va.add(DATA_BUF0_OFF) as *mut NvmeDsmRange;
            ptr::write_volatile(dst, range);
            let sqe = nvm_dataset_management_dealloc(0, self.nsid, 1, range_iova);
            self.io_q.submit_and_wait(sqe)?;
        }
        Ok(())
    }

    /// Deletes I/O queues (SQ1 then CQ1), signals Normal Shutdown (`CC.SHN = 0b01`),
    /// and disables the NVMe controller (`CC.EN = 0`).
    pub fn shutdown_controller(&mut self) {
        unsafe {
            let _ = self.admin_q.submit_and_wait(delete_io_sq(0, 1));
            let _ = self.admin_q.submit_and_wait(delete_io_cq(0, 1));

            let cc = CcReg::new(mmio_read32(self.bar0, REG_CC));
            mmio_write32(self.bar0, REG_CC, cc.with_shn(CcReg::SHN_NORMAL).raw());
            dma_mb();

            for spin in 0..MAX_READY_SPINS {
                let csts = CstsReg::new(mmio_read32(self.bar0, REG_CSTS));
                if csts.cfs() || csts.shst() == CstsReg::SHST_COMPLETE {
                    break;
                }
                if (spin + 1) % YIELD_EVERY_SPINS == 0 {
                    let _ = ring_enter(enter_flags::YIELD, 0, 0);
                } else {
                    spin_loop();
                }
            }

            let _ = Self::disable_bar0(self.bar0);
        }
    }

    /// Flushes volatile write caches, cleanly shuts down the NVMe controller, deletes I/O queues,
    /// unmaps the DMA region from the hardware IOMMU (`OP_IOMMU_UNMAP`), unmaps DMA memory
    /// (`OP_MEM_UNMAP`), and closes owned capabilities.
    pub fn shutdown_and_unmap(
        mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        let _ = self.flush();
        self.shutdown_controller();

        let unmap_res = Self::unmap_iommu_best_effort(
            sys,
            next_ud,
            self.iommu_cap,
            self.dma_iova,
            self.dma_len,
        );

        if let Some(mem_cap) = self.mem_cap {
            Self::unmap_mem_best_effort(sys, next_ud, self.dma_va as u64, self.dma_len);
            Self::close_cap_best_effort(sys, next_ud, mem_cap);
        }
        Self::close_cap_best_effort(sys, next_ud, self.iommu_cap);

        unmap_res
    }

    /// Returns the discovered PCIe device index.
    #[inline]
    pub const fn pci_dev_idx(&self) -> u32 {
        self.pci_dev_idx
    }

    /// Returns the hardware IOMMU backend kind (`cairn_abi::iommu_kind::*`).
    #[inline]
    pub const fn iommu_kind(&self) -> u32 {
        self.iommu_kind
    }

    /// Returns the attached IOMMU domain capability ID.
    #[inline]
    pub const fn iommu_cap(&self) -> CapId {
        self.iommu_cap
    }

    /// Returns the raw Controller Capabilities register (`CAP`).
    #[inline]
    pub const fn cap(&self) -> CapReg {
        self.cap
    }

    /// Returns the NVMe Controller Version register (`VS`).
    #[inline]
    pub const fn version(&self) -> VsReg {
        self.version
    }

    /// Returns the computed doorbell stride in bytes (`4 << DSTRD`).
    #[inline]
    pub const fn doorbell_stride_bytes(&self) -> usize {
        self.doorbell_stride_bytes
    }

    /// Returns parsed Identify Controller metadata (model, serial, firmware, etc.).
    #[inline]
    pub const fn controller_info(&self) -> &IdentifyController {
        &self.controller
    }

    /// Returns parsed Identify Namespace metadata (NSZE, active LBA size, etc.).
    #[inline]
    pub const fn namespace_info(&self) -> &IdentifyNamespace {
        &self.namespace
    }

    /// Returns the active Namespace ID (`1`).
    #[inline]
    pub const fn nsid(&self) -> u32 {
        self.nsid
    }

    /// Returns the namespace's native LBA size in bytes (`512` or `4096`).
    #[inline]
    pub const fn native_lba_size(&self) -> u32 {
        self.namespace.lba_size
    }

    /// Returns total device capacity expressed in 512-byte sectors.
    #[inline]
    pub const fn capacity_sectors(&self) -> u64 {
        self.capacity_512b_sectors
    }
}

impl BlockReader for NvmeDriver {
    #[inline]
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        NvmeDriver::read_sector(self, lba, buf)
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), i64> {
        if (buf.len() % SECTOR_SIZE) != 0 {
            return Err(errno::ERR_INVAL);
        }
        if buf.is_empty() {
            return Ok(());
        }
        let lba_size = self.namespace.lba_size as usize;
        let sub_sectors = (lba_size / SECTOR_SIZE) as u64;
        if (lba % sub_sectors) == 0 && (buf.len() % lba_size) == 0 {
            return self.read_blocks(lba / sub_sectors, buf);
        }
        let mut sec = [0u8; SECTOR_SIZE];
        for (i, chunk) in buf.chunks_exact_mut(SECTOR_SIZE).enumerate() {
            self.read_sector(lba + i as u64, &mut sec)?;
            chunk.copy_from_slice(&sec);
        }
        Ok(())
    }
}

impl BlockDevice for NvmeDriver {
    #[inline]
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        NvmeDriver::write_sector(self, lba, buf)
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), i64> {
        if (buf.len() % SECTOR_SIZE) != 0 {
            return Err(errno::ERR_INVAL);
        }
        if buf.is_empty() {
            return Ok(());
        }
        let lba_size = self.namespace.lba_size as usize;
        let sub_sectors = (lba_size / SECTOR_SIZE) as u64;
        if (lba % sub_sectors) == 0 && (buf.len() % lba_size) == 0 {
            return self.write_blocks(lba / sub_sectors, buf);
        }
        let mut sec = [0u8; SECTOR_SIZE];
        for (i, chunk) in buf.chunks_exact(SECTOR_SIZE).enumerate() {
            sec.copy_from_slice(chunk);
            self.write_sector(lba + i as u64, &sec)?;
        }
        Ok(())
    }

    #[inline]
    fn flush(&mut self) -> Result<(), i64> {
        NvmeDriver::flush(self)
    }

    #[inline]
    fn sector_count(&self) -> u64 {
        self.capacity_512b_sectors
    }
}
