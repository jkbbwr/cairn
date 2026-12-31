#![allow(dead_code)]

//! Architecture-independent IOMMU Hardware Abstraction Layer (`IommuBackend`),
//! explicit `IdentityIommu` software fallback, and global hardware/IOMMU registry.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering, fence};

use cairn_abi::{errno, iommu_kind};

use super::pci::PciDeviceInfo;

const PAGE_MASK: u64 = 0xFFF;

/// Architecture-independent hardware IOMMU translation backend.
///
/// Implemented by arch drivers (`IntelVtd`, `ArmSmmuV3`, `RiscvIommu`) as well
/// as the explicit `IdentityIommu` fallback when no hardware IOMMU is present.
pub trait IommuBackend: Send {
    /// Returns one of `cairn_abi::iommu_kind::*`.
    fn kind(&self) -> u32;

    /// Allocates a new isolated DMA translation domain and returns its domain ID.
    fn create_domain(&mut self) -> Result<u32, i64>;

    /// Reclaims a previously allocated DMA domain, freeing its page tables and marking
    /// its slot reusable. Default no-op for software/identity fallback backends.
    fn free_domain(&mut self, _domain_id: u32) {}

    /// Attaches a PCIe device (identified by 16-bit Requester ID / BDF) to `domain_id`.
    fn attach_device(&mut self, domain_id: u32, requester_id: u16) -> Result<(), i64>;

    /// Maps a single 4 KiB page `iova -> phys` inside `domain_id`.
    fn map_page(
        &mut self,
        domain_id: u32,
        iova: u64,
        phys: u64,
        writable: bool,
    ) -> Result<(), i64>;

    /// Unmaps a single 4 KiB page at `iova` from `domain_id`, returning its
    /// previously mapped physical address.
    fn unmap_page(&mut self, domain_id: u32, iova: u64) -> Result<u64, i64>;

    /// Synchronizes/invalidates the hardware IOTLB for `domain_id`.
    fn sync_iotlb(&mut self, domain_id: u32);

    /// Software/page-table lookup helper used for kernel diagnostics and tests.
    fn translate_debug(&self, domain_id: u32, iova: u64) -> Option<u64>;
}

/// Explicit software fallback IOMMU used when no hardware IOMMU is discovered.
///
/// Records active mappings in a `BTreeMap` and strictly enforces identity
/// mappings (`iova == phys`) so DMA callers cannot assume hardware address
/// translation that is not present.
pub struct IdentityIommu {
    next_domain_id: u32,
    domains: BTreeSet<u32>,
    attached: BTreeMap<u16, u32>,
    mappings: BTreeMap<(u32, u64), u64>,
}

impl IdentityIommu {
    pub const fn new() -> Self {
        Self {
            next_domain_id: 1,
            domains: BTreeSet::new(),
            attached: BTreeMap::new(),
            mappings: BTreeMap::new(),
        }
    }
}

impl Default for IdentityIommu {
    fn default() -> Self {
        Self::new()
    }
}

impl IommuBackend for IdentityIommu {
    fn kind(&self) -> u32 {
        iommu_kind::IDENTITY_FALLBACK
    }

    fn create_domain(&mut self) -> Result<u32, i64> {
        let id = self.next_domain_id;
        self.next_domain_id = self.next_domain_id.checked_add(1).ok_or(errno::ERR_NOMEM)?;
        self.domains.insert(id);
        Ok(id)
    }

    fn free_domain(&mut self, domain_id: u32) {
        self.domains.remove(&domain_id);
        self.attached.retain(|_, dom| *dom != domain_id);
        self.mappings.retain(|&(dom, _), _| dom != domain_id);
    }

    fn attach_device(&mut self, domain_id: u32, requester_id: u16) -> Result<(), i64> {
        if !self.domains.contains(&domain_id) {
            return Err(errno::ERR_INVAL);
        }
        if self.attached.contains_key(&requester_id)
            || self.attached.values().any(|&dom| dom == domain_id)
        {
            return Err(errno::ERR_BUSY);
        }
        self.attached.insert(requester_id, domain_id);
        Ok(())
    }

    fn map_page(
        &mut self,
        domain_id: u32,
        iova: u64,
        phys: u64,
        _writable: bool,
    ) -> Result<(), i64> {
        if !self.domains.contains(&domain_id) {
            return Err(errno::ERR_INVAL);
        }
        if (iova & PAGE_MASK) != 0 || (phys & PAGE_MASK) != 0 {
            return Err(errno::ERR_INVAL);
        }
        if iova != phys {
            return Err(errno::ERR_INVAL);
        }
        self.mappings.insert((domain_id, iova), phys);
        Ok(())
    }

    fn unmap_page(&mut self, domain_id: u32, iova: u64) -> Result<u64, i64> {
        if !self.domains.contains(&domain_id) || (iova & PAGE_MASK) != 0 {
            return Err(errno::ERR_INVAL);
        }
        self.mappings
            .remove(&(domain_id, iova))
            .ok_or(errno::ERR_INVAL)
    }

    fn sync_iotlb(&mut self, _domain_id: u32) {
        fence(Ordering::SeqCst);
    }

    fn translate_debug(&self, domain_id: u32, iova: u64) -> Option<u64> {
        let page_off = iova & PAGE_MASK;
        let page_base = iova & !PAGE_MASK;
        self.mappings
            .get(&(domain_id, page_base))
            .map(|&phys| phys | page_off)
    }
}

/// Global discovered hardware state (PCIe ECAM, enumerated devices, and IOMMU bases).
pub struct HardwareState {
    pub ecam_phys: Option<u64>,
    pub ecam_virt: *mut u8,
    pub ecam_start_bus: u8,
    pub ecam_mapped_buses: u8,
    pub devices: Vec<PciDeviceInfo>,
    pub iommu_kind: u32,
    pub smmuv3_base: Option<u64>,
    pub vtd_drhd_base: Option<u64>,
    pub riscv_iommu_base: Option<u64>,
}

// `ecam_virt` points to globally mapped kernel MMIO space synchronized by the
// surrounding `SpinLock`.
unsafe impl Send for HardwareState {}

impl HardwareState {
    pub const fn empty() -> Self {
        Self {
            ecam_phys: None,
            ecam_virt: ptr::null_mut(),
            ecam_start_bus: 0,
            ecam_mapped_buses: 0,
            devices: Vec::new(),
            iommu_kind: iommu_kind::IDENTITY_FALLBACK,
            smmuv3_base: None,
            vtd_drhd_base: None,
            riscv_iommu_base: None,
        }
    }

    /// Returns the enumerated PCI device at index `idx`, if present.
    #[inline]
    pub fn device(&self, idx: usize) -> Option<&PciDeviceInfo> {
        self.devices.get(idx)
    }

    /// Returns the first discovered RISC-V IOMMU PCI function, if present.
    pub fn find_riscv_iommu_pci(&self) -> Option<&PciDeviceInfo> {
        self.devices.iter().find(|d| d.is_riscv_iommu())
    }
}

/// Enables or disables legacy PCI INTx delivery (`PCI_COMMAND.INTX_DISABLE`) for the
/// enumerated PCI device at `dev_idx`.
pub fn set_pci_device_intx(dev_idx: usize, enabled: bool) -> bool {
    with_hardware_state(|st| {
        if st.ecam_virt.is_null() {
            return false;
        }
        let Some(dev) = st.devices.get(dev_idx) else {
            return false;
        };
        if dev.bus < st.ecam_start_bus
            || (dev.bus - st.ecam_start_bus) >= st.ecam_mapped_buses
        {
            return false;
        }
        // SAFETY: `st.ecam_virt` covers `st.ecam_mapped_buses` starting at `st.ecam_start_bus`.
        unsafe {
            crate::hw::pci::set_device_intx(st.ecam_virt, st.ecam_start_bus, dev, enabled);
        }
        true
    })
}

impl Default for HardwareState {
    fn default() -> Self {
        Self::empty()
    }
}

/// Minimal dependency-free spinlock protecting the global hardware & IOMMU registry.
struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    fn lock(&self) -> SpinLockGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                spin_loop();
            }
        }
        SpinLockGuard { lock: self }
    }
}

struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

static HARDWARE_STATE: SpinLock<HardwareState> = SpinLock::new(HardwareState::empty());
static IOMMU_BACKEND: SpinLock<Option<Box<dyn IommuBackend>>> = SpinLock::new(None);

/// Registers the active hardware (or fallback) `IommuBackend` and updates
/// `HardwareState.iommu_kind`.
pub fn register_backend(backend: Box<dyn IommuBackend>) {
    let kind = backend.kind();
    *IOMMU_BACKEND.lock() = Some(backend);
    HARDWARE_STATE.lock().iommu_kind = kind;
}

/// Executes a closure with mutable access to the active `IommuBackend`,
/// lazily installing `IdentityIommu` if no hardware backend was registered yet.
pub fn with_backend<R>(f: impl FnOnce(&mut dyn IommuBackend) -> R) -> R {
    let mut guard = IOMMU_BACKEND.lock();
    let backend = guard.get_or_insert_with(|| Box::new(IdentityIommu::new()));
    f(backend.as_mut())
}

/// Returns the active `cairn_abi::iommu_kind::*` identifier.
pub fn active_kind() -> u32 {
    HARDWARE_STATE.lock().iommu_kind
}

/// Replaces the global `HardwareState`.
pub fn set_hardware_state(state: HardwareState) {
    *HARDWARE_STATE.lock() = state;
}

/// Runs a closure with shared access to the global `HardwareState`.
pub fn with_hardware_state<R>(f: impl FnOnce(&HardwareState) -> R) -> R {
    let guard = HARDWARE_STATE.lock();
    f(&guard)
}

/// Runs a closure with mutable access to the global `HardwareState`.
pub fn with_hardware_state_mut<R>(f: impl FnOnce(&mut HardwareState) -> R) -> R {
    let mut guard = HARDWARE_STATE.lock();
    f(&mut guard)
}
