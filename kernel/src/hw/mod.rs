#![allow(dead_code)]

//! Architecture-independent hardware discovery, ACPI/DTB parsing, PCIe ECAM
//! enumeration, and IOMMU HAL registry.

pub mod acpi;
pub mod dtb;
pub mod iommu;
pub mod pci;
pub mod rtc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::mm::frame;

/// Lower bound of higher-half canonical virtual addresses used by Limine HHDM
/// across `x86_64`, `aarch64`, and `riscv64`.
const HIGHER_HALF_MIN: u64 = 0xffff_0000_0000_0000;

/// Default QEMU machine PCIe ECAM physical base addresses used only when
/// neither ACPI MCFG nor Flattened Device Tree provides an ECAM region.
#[cfg(target_arch = "aarch64")]
pub const DEFAULT_QEMU_ECAM_PHYS: Option<u64> = Some(0x40_1000_0000);
#[cfg(target_arch = "x86_64")]
pub const DEFAULT_QEMU_ECAM_PHYS: Option<u64> = Some(0xB000_0000);
#[cfg(target_arch = "riscv64")]
pub const DEFAULT_QEMU_ECAM_PHYS: Option<u64> = Some(0x3000_0000);
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "x86_64",
    target_arch = "riscv64"
)))]
pub const DEFAULT_QEMU_ECAM_PHYS: Option<u64> = None;

/// Default ECAM window size (4 buses = 4 MiB) when falling back to QEMU defaults.
pub const DEFAULT_ECAM_BUS_COUNT: u8 = 4;

/// Combined firmware-discovered hardware topology ready for arch MMIO mapping
/// and PCIe ECAM enumeration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirmwareHwDesc {
    pub ecam_phys: Option<u64>,
    pub ecam_size: u64,
    pub ecam_start_bus: u8,
    pub ecam_end_bus: u8,
    pub vtd_drhd_base: Option<u64>,
    pub smmuv3_base: Option<u64>,
    pub riscv_iommu_base: Option<u64>,
}

/// Converts a Limine firmware pointer (which may be either a raw physical
/// address or `hhdm_offset + phys`) into its physical address.
#[inline]
pub(crate) fn firmware_addr_to_phys(addr: u64) -> u64 {
    if addr == 0 {
        return 0;
    }
    let hhdm = frame::hhdm_offset();
    if hhdm != 0 && addr >= hhdm {
        let delta = addr - hhdm;
        // Limine HHDM maps physical RAM below 1 TiB; higher kernel/MMIO VAs stay raw.
        if delta < (1u64 << 40) {
            return delta;
        }
    }
    addr
}

/// Maps a firmware table (`RSDP`, `XSDT`, `DTB`, etc.) into kernel virtual space via
/// `arch::map_kernel_mmio_region` so tables in `ACPI_RECLAIMABLE` / `RESERVED` memory
/// (which Limine rev 3 omits from HHDM) are always safely readable.
#[inline]
pub(crate) fn map_firmware_region(addr: u64, size: usize) -> *const u8 {
    let phys = firmware_addr_to_phys(addr);
    if phys == 0 || size == 0 {
        return core::ptr::null();
    }
    crate::arch::map_kernel_mmio_region(phys, size)
        .map(|p| p as *const u8)
        .unwrap_or(core::ptr::null())
}

/// Discovers PCIe ECAM and hardware IOMMU bases from ACPI (RSDP) and/or DTB,
/// falling back to known QEMU virtual machine ECAM bases if firmware tables
/// omit ECAM.
pub fn discover_firmware_hw(dtb_addr: Option<u64>, rsdp_addr: Option<u64>) -> FirmwareHwDesc {
    let acpi_info = rsdp_addr.map(acpi::parse_rsdp).unwrap_or_default();
    let dtb_info = dtb_addr.map(dtb::parse_dtb).unwrap_or_default();

    let (ecam_phys, ecam_start_bus, ecam_end_bus, ecam_size) =
        if let Some(base) = acpi_info.ecam_base {
            let start = acpi_info.ecam_start_bus;
            let end = acpi_info.ecam_end_bus.max(start);
            let buses = (end as u64).saturating_sub(start as u64).saturating_add(1);
            (Some(base), start, end, buses << 20)
        } else if let Some(base) = dtb_info.ecam_base {
            let buses = (dtb_info.ecam_size >> 20).clamp(1, 256);
            let end = (buses - 1) as u8;
            let size = if dtb_info.ecam_size >= (1 << 20) {
                dtb_info.ecam_size
            } else {
                (DEFAULT_ECAM_BUS_COUNT as u64) << 20
            };
            (Some(base), 0, end, size)
        } else if let Some(base) = DEFAULT_QEMU_ECAM_PHYS {
            (
                Some(base),
                0,
                DEFAULT_ECAM_BUS_COUNT - 1,
                (DEFAULT_ECAM_BUS_COUNT as u64) << 20,
            )
        } else {
            (None, 0, 0, 0)
        };

    FirmwareHwDesc {
        ecam_phys,
        ecam_size,
        ecam_start_bus,
        ecam_end_bus,
        vtd_drhd_base: acpi_info.vtd_drhd_base,
        smmuv3_base: acpi_info.smmuv3_base.or(dtb_info.smmuv3_base),
        riscv_iommu_base: dtb_info.riscv_iommu_base,
    }
}

#[cfg(target_arch = "aarch64")]
struct ArchIommuAdapter(crate::arch::iommu::ArmSmmuV3);
#[cfg(target_arch = "x86_64")]
struct ArchIommuAdapter(crate::arch::iommu::IntelVtd);
#[cfg(target_arch = "riscv64")]
struct ArchIommuAdapter(crate::arch::iommu::RiscvIommu);

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "x86_64",
    target_arch = "riscv64"
))]
impl iommu::IommuBackend for ArchIommuAdapter {
    fn kind(&self) -> u32 {
        self.0.kind()
    }

    fn create_domain(&mut self) -> Result<u32, i64> {
        self.0.create_domain()
    }

    fn free_domain(&mut self, domain_id: u32) {
        self.0.free_domain(domain_id);
    }

    fn attach_device(&mut self, domain_id: u32, requester_id: u16) -> Result<(), i64> {
        self.0.attach_device(domain_id, requester_id)
    }

    fn map_page(
        &mut self,
        domain_id: u32,
        iova: u64,
        phys: u64,
        writable: bool,
    ) -> Result<(), i64> {
        self.0.map_page(domain_id, iova, phys, writable)
    }

    fn unmap_page(&mut self, domain_id: u32, iova: u64) -> Result<u64, i64> {
        self.0.unmap_page(domain_id, iova)
    }

    fn sync_iotlb(&mut self, domain_id: u32) {
        self.0.sync_iotlb(domain_id);
    }

    fn translate_debug(&self, domain_id: u32, iova: u64) -> Option<u64> {
        self.0.translate_debug(domain_id, iova)
    }
}

/// Discovers firmware hardware topology, maps PCIe ECAM, enumerates PCIe devices,
/// probes/initializes the native per-architecture hardware IOMMU (falling back
/// explicitly to `IdentityIommu`), and publishes global `HardwareState`.
pub fn init(dtb_addr: Option<u64>, rsdp_addr: Option<u64>) {
    let desc = discover_firmware_hw(dtb_addr, rsdp_addr);

    // Per PCI Firmware Spec §4.1.2, ACPI MCFG Base Address corresponds to Bus 0 while
    // `start_bus..=end_bus` begins at `ecam_phys + (start_bus << 20)`.
    let ecam_mapped_buses =
        if desc.ecam_phys.is_some() && desc.ecam_start_bus <= desc.ecam_end_bus {
            (desc.ecam_end_bus.saturating_sub(desc.ecam_start_bus) as usize + 1).min(4) as u8
        } else {
            0
        };
    let ecam_virt = if let Some(ecam_phys) = desc.ecam_phys {
        if ecam_mapped_buses > 0 {
            let window_phys = ecam_phys.saturating_add((desc.ecam_start_bus as u64) << 20);
            let map_bytes = (ecam_mapped_buses as usize) * (1024 * 1024);
            crate::arch::map_kernel_mmio_region(window_phys, map_bytes)
                .unwrap_or(core::ptr::null_mut())
        } else {
            core::ptr::null_mut()
        }
    } else {
        core::ptr::null_mut()
    };

    let devices = if !ecam_virt.is_null() {
        pci::enumerate_ecam(ecam_virt, desc.ecam_start_bus, desc.ecam_end_bus)
    } else {
        Vec::new()
    };

    #[cfg(target_arch = "aarch64")]
    let (native_backend, smmuv3_base, vtd_drhd_base, riscv_iommu_base) = {
        let base = desc.smmuv3_base.unwrap_or(0x0905_0000);
        let be = crate::arch::iommu::ArmSmmuV3::probe_and_init(base)
            .map(|hw| Box::new(ArchIommuAdapter(hw)) as Box<dyn iommu::IommuBackend>);
        (be, Some(base), desc.vtd_drhd_base, desc.riscv_iommu_base)
    };

    #[cfg(target_arch = "x86_64")]
    let (native_backend, smmuv3_base, vtd_drhd_base, riscv_iommu_base) = {
        let base = desc.vtd_drhd_base.unwrap_or(0xFED9_0000);
        let be = crate::arch::iommu::IntelVtd::probe_and_init(base)
            .map(|hw| Box::new(ArchIommuAdapter(hw)) as Box<dyn iommu::IommuBackend>);
        (be, desc.smmuv3_base, Some(base), desc.riscv_iommu_base)
    };

    #[cfg(target_arch = "riscv64")]
    let (native_backend, smmuv3_base, vtd_drhd_base, riscv_iommu_base) = {
        let pci_bar0 = devices
            .iter()
            .find(|d| d.is_riscv_iommu())
            .and_then(|d| (d.bars[0].base != 0).then_some(d.bars[0].base));
        let base = pci_bar0.or(desc.riscv_iommu_base);
        let be = base
            .and_then(crate::arch::iommu::RiscvIommu::probe_and_init)
            .map(|hw| Box::new(ArchIommuAdapter(hw)) as Box<dyn iommu::IommuBackend>);
        (be, desc.smmuv3_base, desc.vtd_drhd_base, base)
    };

    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    let (native_backend, smmuv3_base, vtd_drhd_base, riscv_iommu_base): (
        Option<Box<dyn iommu::IommuBackend>>,
        Option<u64>,
        Option<u64>,
        Option<u64>,
    ) = (None, desc.smmuv3_base, desc.vtd_drhd_base, desc.riscv_iommu_base);

    let dev_count = devices.len();
    let (backend, iommu_kind, iommu_name) = match native_backend {
        Some(be) => {
            let kind = be.kind();
            let name = match kind {
                cairn_abi::iommu_kind::ARM_SMMUV3 => "smmuv3",
                cairn_abi::iommu_kind::INTEL_VTD => "intel-vtd",
                cairn_abi::iommu_kind::RISCV_IOMMU => "riscv-iommu",
                _ => "identity",
            };
            (be, kind, name)
        }
        None => {
            crate::kbootln!("[hw  ] iommu=identity-fallback");
            (
                Box::new(iommu::IdentityIommu::new()) as Box<dyn iommu::IommuBackend>,
                cairn_abi::iommu_kind::IDENTITY_FALLBACK,
                "identity",
            )
        }
    };

    iommu::set_hardware_state(iommu::HardwareState {
        ecam_phys: desc.ecam_phys,
        ecam_virt,
        ecam_start_bus: desc.ecam_start_bus,
        ecam_mapped_buses: if ecam_virt.is_null() {
            0
        } else {
            ecam_mapped_buses
        },
        devices,
        iommu_kind,
        smmuv3_base,
        vtd_drhd_base,
        riscv_iommu_base,
    });
    iommu::register_backend(backend);

    crate::kbootln!(
        "[hw  ] ecam={:#x} pci_devs={} iommu={}",
        desc.ecam_phys.unwrap_or(0),
        dev_count,
        iommu_name
    );
}
