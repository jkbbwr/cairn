//! Shared userspace PCIe enumeration, BAR MMIO, hardware IOMMU, and DMA buffer helpers.
//!
//! Zero-allocation `#![no_std]` building blocks shared across Cairn userspace PCIe drivers
//! (`cairn-gpu`, `cairn-nvme`, `cairn-audio`, `virtio-blk`, etc.).

use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};

use cairn_abi::{PAGE_SIZE, cap_rights, errno, iommu_kind, opcode, pci_query};

use crate::{CapId, Sqe, SystemRing};

/// Maximum PCIe device indices scanned via `OP_PCI_ENUM_INFO`.
pub const MAX_PCI_DEVICES: u64 = 32;

/// Maximum single `OP_IOMMU_MAP` / `OP_IOMMU_UNMAP` chunk size supported by the Cairn kernel.
pub const IOMMU_MAP_CHUNK: u64 = 64 * 1024;

/// Virtual address stride per PCI BAR slot when mapping multiple BARs consecutively.
pub const BAR_MAP_STRIDE: u64 = 0x0000_0000_0010_0000;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

/// Orders prior DMA buffer/descriptor stores before subsequent MMIO doorbell writes.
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

/// Orders prior completion/status reads before subsequent DMA data buffer reads.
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

/// Full system memory and MMIO barrier for register transitions and doorbells.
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

/// Decoded PCIe device identity returned by `OP_PCI_ENUM_INFO(dev_idx, pci_query::IDENTITY)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciDeviceInfo {
    /// Kernel PCIe device enumeration index (`0..MAX_PCI_DEVICES`).
    pub dev_idx: u64,
    /// PCI Vendor ID (`0x0000..=0xFFFF`).
    pub vendor_id: u16,
    /// PCI Device ID (`0x0000..=0xFFFF`).
    pub device_id: u16,
    /// PCI Base Class code (`class_code[23:16]`).
    pub base_class: u8,
    /// PCI Subclass code (`class_code[15:8]`).
    pub sub_class: u8,
    /// PCI Programming Interface byte (`class_code[7:0]`).
    pub prog_if: u8,
    /// Platform hardware IRQ line reported in `aux32[7:0]`.
    pub irq_line: u8,
}

impl PciDeviceInfo {
    /// Parses a `PciDeviceInfo` from an `OP_PCI_ENUM_INFO(IDENTITY)` completion CQE's fields.
    #[inline]
    pub const fn from_identity_cqe(
        dev_idx: u64,
        result: i64,
        aux32: u32,
        aux64: u64,
    ) -> Option<Self> {
        if result < 0 {
            return None;
        }
        let packed = result as u64;
        Some(Self {
            dev_idx,
            vendor_id: ((packed >> 16) & 0xFFFF) as u16,
            device_id: (packed & 0xFFFF) as u16,
            base_class: ((aux64 >> 16) & 0xFF) as u8,
            sub_class: ((aux64 >> 8) & 0xFF) as u8,
            prog_if: (aux64 & 0xFF) as u8,
            irq_line: (aux32 & 0xFF) as u8,
        })
    }

    /// Returns `(vendor_id << 16) | device_id`.
    #[inline]
    pub const fn packed_vendor_device(self) -> u32 {
        ((self.vendor_id as u32) << 16) | (self.device_id as u32)
    }

    /// Returns `(base_class << 16) | (sub_class << 8) | prog_if`.
    #[inline]
    pub const fn packed_class(self) -> u32 {
        ((self.base_class as u32) << 16)
            | ((self.sub_class as u32) << 8)
            | (self.prog_if as u32)
    }
}

/// Typed volatile accessor wrapper over a mapped PCIe MMIO BAR (or subregion).
#[derive(Clone, Copy, Debug)]
pub struct MmioRegion {
    base: *mut u8,
    len: usize,
}

impl MmioRegion {
    /// Wraps a mapped MMIO region `[base, base + len)`.
    ///
    /// # Safety
    /// `base` must point to a valid mapped MMIO region of at least `len` bytes for the
    /// lifetime of this handle.
    #[inline]
    pub const unsafe fn from_raw(base: *mut u8, len: usize) -> Self {
        Self { base, len }
    }

    /// Wraps a mapped MMIO base pointer whose exact BAR length is not tracked (`usize::MAX`).
    ///
    /// # Safety
    /// All offsets accessed through this handle must lie within the mapped MMIO region.
    #[inline]
    pub const unsafe fn from_raw_unbounded(base: *mut u8) -> Self {
        Self {
            base,
            len: usize::MAX,
        }
    }

    /// Returns the raw base pointer.
    #[inline]
    pub const fn base(&self) -> *mut u8 {
        self.base
    }

    /// Returns the mapped length in bytes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if `len == 0`.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the base pointer is null.
    #[inline]
    pub const fn is_null(&self) -> bool {
        self.base.is_null()
    }

    /// Returns a bounds-checked sub-region starting at `offset` with length `len`.
    #[inline]
    pub fn subregion(&self, offset: usize, len: usize) -> Option<Self> {
        let end = offset.checked_add(len)?;
        if self.base.is_null() || end > self.len {
            return None;
        }
        Some(Self {
            base: unsafe { self.base.add(offset) },
            len,
        })
    }

    /// Returns a raw pointer to `offset` if `offset < self.len`.
    #[inline]
    pub fn ptr_at(&self, offset: usize) -> Option<*mut u8> {
        if self.base.is_null() || offset >= self.len {
            return None;
        }
        Some(unsafe { self.base.add(offset) })
    }

    #[inline]
    fn check_access(&self, offset: usize, width: usize) {
        debug_assert!(!self.base.is_null());
        debug_assert!(offset.checked_add(width).is_some_and(|end| end <= self.len));
    }

    /// Volatile 8-bit MMIO read at byte `offset`.
    ///
    /// # Safety
    /// `offset` must lie within the mapped MMIO register block.
    #[inline]
    pub unsafe fn read8(&self, offset: usize) -> u8 {
        self.check_access(offset, 1);
        unsafe { ptr::read_volatile(self.base.add(offset)) }
    }

    /// Volatile 8-bit MMIO write at byte `offset`.
    ///
    /// # Safety
    /// `offset` must lie within the mapped MMIO register block.
    #[inline]
    pub unsafe fn write8(&self, offset: usize, val: u8) {
        self.check_access(offset, 1);
        unsafe { ptr::write_volatile(self.base.add(offset), val) }
    }

    /// Volatile 16-bit MMIO read at byte `offset`.
    ///
    /// # Safety
    /// `offset` must be 2-byte aligned and lie within the mapped MMIO register block.
    #[inline]
    pub unsafe fn read16(&self, offset: usize) -> u16 {
        self.check_access(offset, 2);
        unsafe { ptr::read_volatile(self.base.add(offset) as *const u16) }
    }

    /// Volatile 16-bit MMIO write at byte `offset`.
    ///
    /// # Safety
    /// `offset` must be 2-byte aligned and lie within the mapped MMIO register block.
    #[inline]
    pub unsafe fn write16(&self, offset: usize, val: u16) {
        self.check_access(offset, 2);
        unsafe { ptr::write_volatile(self.base.add(offset) as *mut u16, val) }
    }

    /// Volatile 32-bit MMIO read at byte `offset`.
    ///
    /// # Safety
    /// `offset` must be 4-byte aligned and lie within the mapped MMIO register block.
    #[inline]
    pub unsafe fn read32(&self, offset: usize) -> u32 {
        self.check_access(offset, 4);
        unsafe { ptr::read_volatile(self.base.add(offset) as *const u32) }
    }

    /// Volatile 32-bit MMIO write at byte `offset`.
    ///
    /// # Safety
    /// `offset` must be 4-byte aligned and lie within the mapped MMIO register block.
    #[inline]
    pub unsafe fn write32(&self, offset: usize, val: u32) {
        self.check_access(offset, 4);
        unsafe { ptr::write_volatile(self.base.add(offset) as *mut u32, val) }
    }

    /// Volatile native 64-bit MMIO read at byte `offset`.
    ///
    /// # Safety
    /// `offset` must be 8-byte aligned and lie within the mapped MMIO register block.
    #[inline]
    pub unsafe fn read64(&self, offset: usize) -> u64 {
        self.check_access(offset, 8);
        unsafe { ptr::read_volatile(self.base.add(offset) as *const u64) }
    }

    /// Volatile native 64-bit MMIO write at byte `offset`.
    ///
    /// # Safety
    /// `offset` must be 8-byte aligned and lie within the mapped MMIO register block.
    #[inline]
    pub unsafe fn write64(&self, offset: usize, val: u64) {
        self.check_access(offset, 8);
        unsafe { ptr::write_volatile(self.base.add(offset) as *mut u64, val) }
    }

    /// Reads a 64-bit little-endian MMIO register as two 32-bit reads (`offset`, `offset + 4`).
    ///
    /// # Safety
    /// `offset` must be 4-byte aligned and `offset + 8` within the mapped MMIO block.
    #[inline]
    pub unsafe fn read64_split(&self, offset: usize) -> u64 {
        unsafe {
            let lo = self.read32(offset) as u64;
            let hi = self.read32(offset + 4) as u64;
            lo | (hi << 32)
        }
    }

    /// Writes a 64-bit little-endian MMIO register as two 32-bit writes (`offset`, `offset + 4`).
    ///
    /// # Safety
    /// `offset` must be 4-byte aligned and `offset + 8` within the mapped MMIO block.
    #[inline]
    pub unsafe fn write64_split(&self, offset: usize, val: u64) {
        unsafe {
            self.write32(offset, val as u32);
            self.write32(offset + 4, (val >> 32) as u32);
        }
    }

    /// Writes a 64-bit value across explicit `(off_lo, off_hi)` 32-bit register offsets.
    ///
    /// # Safety
    /// Both `off_lo` and `off_hi` must be 4-byte aligned and within the mapped MMIO block.
    #[inline]
    pub unsafe fn write64_split_at(&self, off_lo: usize, off_hi: usize, val: u64) {
        unsafe {
            self.write32(off_lo, val as u32);
            self.write32(off_hi, (val >> 32) as u32);
        }
    }
}

/// Queries `OP_PCI_ENUM_INFO(dev_idx, pci_query::IDENTITY)`.
///
/// Returns `Ok(None)` when `dev_idx` is past the end of the enumerated PCIe bus (`ERR_INVAL`).
pub fn probe_pci_device(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dev_idx: u64,
) -> Result<Option<PciDeviceInfo>, i64> {
    let cqe = sys.submit_sync(Sqe {
        opcode: opcode::OP_PCI_ENUM_INFO,
        user_data: bump_ud(next_ud),
        args: [dev_idx, pci_query::IDENTITY, 0, 0],
        ..Sqe::default()
    })?;
    if cqe.result == errno::ERR_INVAL {
        return Ok(None);
    }
    if cqe.result < 0 {
        return Err(cqe.result);
    }
    Ok(PciDeviceInfo::from_identity_cqe(
        dev_idx, cqe.result, cqe.aux32, cqe.aux64,
    ))
}

/// Counts PCIe devices across indices `0..MAX_PCI_DEVICES` matching `predicate`.
pub fn count_pci_devices(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    mut predicate: impl FnMut(&PciDeviceInfo) -> bool,
) -> usize {
    let mut count = 0usize;
    for dev_idx in 0..MAX_PCI_DEVICES {
        let Ok(Some(info)) = probe_pci_device(sys, next_ud, dev_idx) else {
            break;
        };
        if predicate(&info) {
            count += 1;
        }
    }
    count
}

/// Finds the `ordinal`-th (`0`-based) PCIe device matching `predicate` across `0..MAX_PCI_DEVICES`.
pub fn find_pci_device(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    ordinal: usize,
    mut predicate: impl FnMut(&PciDeviceInfo) -> bool,
) -> Result<PciDeviceInfo, i64> {
    let mut seen = 0usize;
    for dev_idx in 0..MAX_PCI_DEVICES {
        let Some(info) = probe_pci_device(sys, next_ud, dev_idx)? else {
            break;
        };
        if predicate(&info) {
            if seen == ordinal {
                return Ok(info);
            }
            seen += 1;
        }
    }
    Err(errno::ERR_INVAL)
}

/// Maps PCI `bar` (`0..6`) of `dev_idx` at page-aligned user virtual address `map_va` via
/// `OP_PCI_BAR_MAP`, returning a bounds-tracked [`MmioRegion`].
pub fn map_pci_bar(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dev_idx: u64,
    bar: u8,
    map_va: u64,
) -> Result<MmioRegion, i64> {
    if bar >= 6 || map_va == 0 || (map_va & 0xFFF) != 0 {
        return Err(errno::ERR_INVAL);
    }
    let cqe = sys.submit_sync(Sqe {
        opcode: opcode::OP_PCI_BAR_MAP,
        user_data: bump_ud(next_ud),
        args: [dev_idx, bar as u64, map_va, 0],
        ..Sqe::default()
    })?;
    if cqe.result < 0 {
        return Err(cqe.result);
    }
    Ok(unsafe { MmioRegion::from_raw(map_va as *mut u8, cqe.result as usize) })
}

/// Best-effort `OP_CAP_CLOSE` for teardown and error-rollback paths.
#[inline]
pub fn close_cap_best_effort(sys: &mut SystemRing, next_ud: &mut u64, cap: CapId) {
    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_CLOSE,
        cap_or_grant: cap.raw(),
        user_data: bump_ud(next_ud),
        ..Sqe::default()
    });
}

/// Best-effort `OP_MEM_UNMAP` from `CapId::SELF_DOMAIN` for teardown and error-rollback paths.
#[inline]
pub fn unmap_mem_best_effort(sys: &mut SystemRing, next_ud: &mut u64, va: u64, len: u64) {
    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_MEM_UNMAP,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: bump_ud(next_ud),
        args: [va, len, 0, 0],
        ..Sqe::default()
    });
}

/// Creates and attaches an `IommuDomain` for PCIe device `dev_idx` via `OP_IOMMU_DOMAIN_CREATE`.
///
/// When `require_hw_iommu` is `true`, rejects `IDENTITY_FALLBACK` (`0`) and requires a native
/// hardware IOMMU (`ARM_SMMUV3..=RISCV_IOMMU`), closing the capability on failure.
pub fn create_iommu_domain(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dev_idx: u64,
    require_hw_iommu: bool,
) -> Result<(CapId, u32), i64> {
    let cqe = sys.submit_sync(Sqe {
        opcode: opcode::OP_IOMMU_DOMAIN_CREATE,
        user_data: bump_ud(next_ud),
        args: [dev_idx, 0, 0, 0],
        ..Sqe::default()
    })?;
    if cqe.result < 0 {
        return Err(cqe.result);
    }
    let iommu_cap = CapId(cqe.result as u32);
    let kind = cqe.aux32;
    let valid = if require_hw_iommu {
        (iommu_kind::ARM_SMMUV3..=iommu_kind::RISCV_IOMMU).contains(&kind)
    } else {
        kind <= iommu_kind::RISCV_IOMMU
    };
    if !valid {
        close_cap_best_effort(sys, next_ud, iommu_cap);
        return Err(errno::ERR_INVAL);
    }
    Ok((iommu_cap, kind))
}

/// Maps `[user_va, user_va + total_len)` -> `[iova, iova + total_len)` into `iommu_cap`
/// in kernel-sized [`IOMMU_MAP_CHUNK`] (64 KiB) batches.
///
/// Touches each 4 KiB page first so demand-zero mappings are physically backed before
/// `OP_IOMMU_MAP`, and automatically unmaps any previously mapped chunks on error.
pub fn iommu_map_range(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    iommu_cap: CapId,
    user_va: u64,
    iova: u64,
    total_len: u64,
) -> Result<(), i64> {
    if user_va == 0
        || iova == 0
        || (user_va & 0xFFF) != 0
        || (iova & 0xFFF) != 0
        || (total_len & 0xFFF) != 0
        || total_len == 0
    {
        return Err(errno::ERR_INVAL);
    }

    // Touch every page so demand-zero mappings are backed by physical frames before IOMMU map.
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
        let res = sys.submit_sync(Sqe {
            opcode: opcode::OP_IOMMU_MAP,
            cap_or_grant: iommu_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [iova + mapped, user_va + mapped, chunk, 1],
            ..Sqe::default()
        });
        match res {
            Ok(cqe) if cqe.result >= 0 => mapped += chunk,
            Ok(cqe) => {
                if mapped > 0 {
                    let _ = iommu_unmap_range(sys, next_ud, iommu_cap, iova, mapped);
                }
                return Err(cqe.result);
            }
            Err(e) => {
                if mapped > 0 {
                    let _ = iommu_unmap_range(sys, next_ud, iommu_cap, iova, mapped);
                }
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Unmaps `[iova, iova + total_len)` from `iommu_cap` in [`IOMMU_MAP_CHUNK`] (64 KiB) batches,
/// continuing across chunks and returning the first error encountered (if any).
pub fn iommu_unmap_range(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    iommu_cap: CapId,
    iova: u64,
    total_len: u64,
) -> Result<(), i64> {
    let mut first_err = Ok(());
    let mut off = 0u64;
    while off < total_len {
        let chunk = (total_len - off).min(IOMMU_MAP_CHUNK);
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

/// Owned userspace DMA buffer allocated via `OP_MEM_ALLOC`, mapped RW into `SELF_DOMAIN`
/// via `OP_MEM_MAP`, and mapped into an `IommuDomain` via [`iommu_map_range`].
pub struct DmaBuffer {
    mem_cap: CapId,
    va: *mut u8,
    iova: u64,
    len: u64,
}

impl DmaBuffer {
    /// Allocates `pages` zeroed 4 KiB pages, maps them RW at `req_user_va` (`0` for kernel
    /// auto-VA), and maps them into `iommu_cap` at `iova` in 64 KiB chunks.
    ///
    /// Rolls back all partial allocations/mappings on error.
    pub fn alloc_and_map(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        iommu_cap: CapId,
        pages: u64,
        req_user_va: u64,
        iova: u64,
    ) -> Result<Self, i64> {
        if pages == 0 || (req_user_va & 0xFFF) != 0 || iova == 0 || (iova & 0xFFF) != 0 {
            return Err(errno::ERR_INVAL);
        }
        let len = pages
            .checked_mul(PAGE_SIZE as u64)
            .ok_or(errno::ERR_OVERFLOW)?;

        let alloc_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_ALLOC,
            cap_or_grant: CapId::SELF_QUOTA.raw(),
            user_data: bump_ud(next_ud),
            args: [pages, 0, 0, 0],
            ..Sqe::default()
        })?;
        if alloc_cqe.result < 0 {
            return Err(alloc_cqe.result);
        }
        let mem_cap = CapId(alloc_cqe.result as u32);

        let map_mem_cqe = match sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_MAP,
            cap_or_grant: mem_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [
                CapId::SELF_DOMAIN.raw() as u64,
                req_user_va,
                (cap_rights::READ | cap_rights::WRITE) as u64,
                0,
            ],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => cqe,
            Ok(cqe) => {
                close_cap_best_effort(sys, next_ud, mem_cap);
                return Err(cqe.result);
            }
            Err(e) => {
                close_cap_best_effort(sys, next_ud, mem_cap);
                return Err(e);
            }
        };

        let mapped_va = if map_mem_cqe.aux64 != 0 {
            map_mem_cqe.aux64
        } else {
            req_user_va
        };
        if mapped_va == 0 {
            close_cap_best_effort(sys, next_ud, mem_cap);
            return Err(errno::ERR_INVAL);
        }

        if let Err(err) = iommu_map_range(sys, next_ud, iommu_cap, mapped_va, iova, len) {
            unmap_mem_best_effort(sys, next_ud, mapped_va, len);
            close_cap_best_effort(sys, next_ud, mem_cap);
            return Err(err);
        }

        Ok(Self {
            mem_cap,
            va: mapped_va as *mut u8,
            iova,
            len,
        })
    }

    #[inline]
    pub const fn mem_cap(&self) -> CapId {
        self.mem_cap
    }

    #[inline]
    pub const fn va(&self) -> *mut u8 {
        self.va
    }

    #[inline]
    pub const fn iova(&self) -> u64 {
        self.iova
    }

    #[inline]
    pub const fn len(&self) -> u64 {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Unmaps the buffer from `iommu_cap`, unmaps its user VA, and closes its `mem_cap`.
    pub fn teardown(
        self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        iommu_cap: CapId,
    ) -> Result<(), i64> {
        let iommu_res = iommu_unmap_range(sys, next_ud, iommu_cap, self.iova, self.len);
        unmap_mem_best_effort(sys, next_ud, self.va as u64, self.len);
        close_cap_best_effort(sys, next_ud, self.mem_cap);
        iommu_res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_device_info_decoding() {
        assert_eq!(PciDeviceInfo::from_identity_cqe(0, -1, 0, 0), None);
        let info = PciDeviceInfo::from_identity_cqe(3, 0x8086_293E, 0x0000_000B, 0x0004_0300)
            .expect("valid identity");
        assert_eq!(info.dev_idx, 3);
        assert_eq!(info.vendor_id, 0x8086);
        assert_eq!(info.device_id, 0x293E);
        assert_eq!(info.base_class, 0x04);
        assert_eq!(info.sub_class, 0x03);
        assert_eq!(info.prog_if, 0x00);
        assert_eq!(info.irq_line, 11);
        assert_eq!(info.packed_vendor_device(), 0x8086_293E);
        assert_eq!(info.packed_class(), 0x0004_0300);
    }

    #[test]
    fn mmio_region_volatile_widths_and_subregion() {
        #[repr(align(8))]
        struct Buf([u8; 64]);
        let mut buf = Buf([0u8; 64]);
        let mmio = unsafe { MmioRegion::from_raw(buf.0.as_mut_ptr(), buf.0.len()) };

        assert!(!mmio.is_null());
        assert!(!mmio.is_empty());
        assert_eq!(mmio.len(), 64);
        assert!(mmio.ptr_at(64).is_none());
        assert!(mmio.subregion(60, 8).is_none());

        unsafe {
            mmio.write8(0, 0x5A);
            assert_eq!(mmio.read8(0), 0x5A);

            mmio.write16(2, 0xBEEF);
            assert_eq!(mmio.read16(2), 0xBEEF);

            mmio.write32(4, 0xDEAD_C0DE);
            assert_eq!(mmio.read32(4), 0xDEAD_C0DE);

            mmio.write64(8, 0x0123_4567_89AB_CDEF);
            assert_eq!(mmio.read64(8), 0x0123_4567_89AB_CDEF);

            mmio.write64_split(16, 0xFEDC_BA98_7654_3210);
            assert_eq!(mmio.read64_split(16), 0xFEDC_BA98_7654_3210);

            mmio.write64_split_at(24, 32, 0x1122_3344_5566_7788);
            assert_eq!(mmio.read32(24), 0x5566_7788);
            assert_eq!(mmio.read32(32), 0x1122_3344);
        }

        let sub = mmio.subregion(16, 16).expect("valid subregion");
        assert_eq!(unsafe { sub.read64_split(0) }, 0xFEDC_BA98_7654_3210);

        dma_wmb();
        dma_rmb();
        dma_mb();
    }
}
