//! Bootloader-neutral boot contract with pluggable backends:
//! - Default (`not(feature = "direct-boot")`): Limine v9 protocol (`limine.rs`)
//! - Direct (`feature = "direct-boot"`): ARM64 Linux `Image` / RISC-V OpenSBI FDT (`direct.rs`)

#![allow(dead_code)]

#[cfg(not(feature = "direct-boot"))]
pub mod limine;

#[cfg(feature = "direct-boot")]
pub mod direct;

#[cfg(not(feature = "direct-boot"))]
pub use limine::*;

#[cfg(feature = "direct-boot")]
#[allow(unused_imports)]
pub use direct::{LimineFile, MODULES_REQUEST, ModulesResponse};

/// Classification of a physical memory region reported by firmware or bootloader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemRegionKind {
    Usable,
    Reserved,
}

/// Bootloader-neutral physical memory region descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemRegion {
    pub base: u64,
    pub length: u64,
    pub kind: MemRegionKind,
}

impl MemRegion {
    pub const EMPTY: Self = Self {
        base: 0,
        length: 0,
        kind: MemRegionKind::Reserved,
    };

    #[inline]
    pub const fn usable(base: u64, length: u64) -> Self {
        Self {
            base,
            length,
            kind: MemRegionKind::Usable,
        }
    }
}

/// Bootloader-neutral view of a loaded boot module (e.g. `init.elf`, `initrd.tar`).
#[derive(Clone, Copy)]
pub struct BootModule {
    pub path: &'static str,
    pub data: &'static [u8],
    pub cmdline: &'static str,
}

/// Architecture- and bootloader-independent boot summary.
#[allow(dead_code)]
pub struct BootInfo {
    pub bootloader: &'static str,
    pub hhdm_offset: u64,
    pub kernel_phys_base: u64,
    pub kernel_virt_base: u64,
    pub usable_bytes: u64,
    pub usable_regions: usize,
    pub dtb_addr: Option<u64>,
    pub rsdp_addr: Option<u64>,
    pub module_count: usize,
}

/// Locates a boot module whose path ends with `path_suffix`.
pub fn find_module(path_suffix: &str) -> Option<&'static [u8]> {
    #[cfg(not(feature = "direct-boot"))]
    {
        limine::find_module(path_suffix)
    }
    #[cfg(feature = "direct-boot")]
    {
        direct::find_module(path_suffix)
    }
}

/// Returns the kernel/init boot command line (Limine `init.elf` module cmdline or FDT `bootargs`).
pub fn init_cmdline() -> &'static str {
    #[cfg(not(feature = "direct-boot"))]
    {
        limine::init_cmdline()
    }
    #[cfg(feature = "direct-boot")]
    {
        direct::init_cmdline()
    }
}

/// Collects the unified [`BootInfo`] summary from the active boot backend.
pub fn collect() -> BootInfo {
    #[cfg(not(feature = "direct-boot"))]
    {
        limine::collect()
    }
    #[cfg(feature = "direct-boot")]
    {
        direct::collect()
    }
}
