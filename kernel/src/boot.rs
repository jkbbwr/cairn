//! Zero-dependency, stable-Rust Limine boot protocol (Base Revision 3).

use core::cell::UnsafeCell;
use core::ffi::{CStr, c_char};
use core::ptr::null_mut;

const COMMON_MAGIC: [u64; 2] = [0xc7b1dd30df4c8b88, 0x0a82e883a194f07b];

#[repr(C)]
pub struct BaseRevision(UnsafeCell<[u64; 3]>);
unsafe impl Sync for BaseRevision {}

impl BaseRevision {
    pub const fn new(rev: u64) -> Self {
        Self(UnsafeCell::new([
            0xf9562b2d5c95a6c8,
            0x6a7b384944536bdc,
            rev,
        ]))
    }

    pub fn is_supported(&self) -> bool {
        unsafe { (self.0.get() as *const u64).add(2).read_volatile() == 0 }
    }
}

#[repr(C)]
pub struct RequestsStartMarker([u64; 4]);
#[repr(C)]
pub struct RequestsEndMarker([u64; 2]);

#[repr(C)]
pub struct Request<Resp> {
    magic: [u64; 2],
    id: [u64; 2],
    revision: u64,
    response: UnsafeCell<*const Resp>,
}
unsafe impl<Resp> Sync for Request<Resp> {}

impl<Resp> Request<Resp> {
    const fn new(id: [u64; 2], revision: u64) -> Self {
        Self {
            magic: COMMON_MAGIC,
            id,
            revision,
            response: UnsafeCell::new(null_mut()),
        }
    }

    pub fn response(&self) -> Option<&'static Resp> {
        let ptr = unsafe { self.response.get().read_volatile() };
        if ptr.is_null() {
            None
        } else {
            Some(unsafe { &*ptr })
        }
    }
}

#[repr(C)]
pub struct HhdmResponse {
    pub revision: u64,
    pub offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemmapEntry {
    pub base: u64,
    pub length: u64,
    pub kind: u64,
}

#[allow(dead_code)]
pub mod memmap_kind {
    pub const USABLE: u64 = 0;
    pub const RESERVED: u64 = 1;
    pub const ACPI_RECLAIMABLE: u64 = 2;
    pub const ACPI_NVS: u64 = 3;
    pub const BAD_MEMORY: u64 = 4;
    pub const BOOTLOADER_RECLAIMABLE: u64 = 5;
    pub const EXECUTABLE_AND_MODULES: u64 = 6;
    pub const FRAMEBUFFER: u64 = 7;
}

#[repr(C)]
pub struct MemmapResponse {
    pub revision: u64,
    pub entry_count: u64,
    pub entries: *const *const MemmapEntry,
}

impl MemmapResponse {
    pub fn entries(&self) -> impl Iterator<Item = &'static MemmapEntry> {
        let count = self.entry_count as usize;
        let ptrs = self.entries;
        (0..count).map(move |i| unsafe { &**ptrs.add(i) })
    }
}

#[repr(C)]
pub struct ExecutableAddressResponse {
    pub revision: u64,
    pub physical_base: u64,
    pub virtual_base: u64,
}

#[repr(C)]
pub struct DtbResponse {
    pub revision: u64,
    pub dtb_ptr: *const u8,
}

#[repr(C)]
pub struct RsdpResponse {
    pub revision: u64,
    pub address: *const u8,
}

#[repr(C)]
pub struct BootloaderInfoResponse {
    pub revision: u64,
    pub name: *const u8,
    pub version: *const u8,
}

#[repr(C)]
pub struct LimineFile {
    pub revision: u64,
    pub address: *const u8,
    pub size: u64,
    pub path: *const c_char,
    pub cmdline: *const c_char,
}

impl LimineFile {
    pub fn data(&self) -> &'static [u8] {
        unsafe { core::slice::from_raw_parts(self.address, self.size as usize) }
    }

    pub fn path(&self) -> &'static str {
        if self.path.is_null() {
            return "";
        }
        unsafe { CStr::from_ptr(self.path).to_str().unwrap_or("") }
    }

    pub fn cmdline(&self) -> &'static str {
        if self.cmdline.is_null() {
            return "";
        }
        unsafe { CStr::from_ptr(self.cmdline).to_str().unwrap_or("") }
    }
}

#[repr(C)]
pub struct ModulesResponse {
    pub revision: u64,
    pub module_count: u64,
    pub modules: *const *const LimineFile,
}

impl ModulesResponse {
    pub fn modules(&self) -> impl Iterator<Item = &'static LimineFile> {
        let count = self.module_count as usize;
        let ptrs = self.modules;
        (0..count).map(move |i| unsafe { &**ptrs.add(i) })
    }
}

#[used]
#[unsafe(link_section = ".limine_requests_start")]
static REQUESTS_START: RequestsStartMarker = RequestsStartMarker([
    0xf6b8f4b39de7d1ae,
    0xfab91a6940fcb9cf,
    0x785c6ed015d3e316,
    0x181e920a7852b9d9,
]);

#[used]
#[unsafe(link_section = ".limine_requests")]
pub static BASE_REVISION: BaseRevision = BaseRevision::new(3);

#[used]
#[unsafe(link_section = ".limine_requests")]
pub static BOOTLOADER_INFO: Request<BootloaderInfoResponse> =
    Request::new([0xf55038d8e2a1202f, 0x279426fcf5f59740], 0);

#[used]
#[unsafe(link_section = ".limine_requests")]
pub static HHDM_REQUEST: Request<HhdmResponse> =
    Request::new([0x48dcf1cb8ad2b852, 0x63984e959a98244b], 0);

#[used]
#[unsafe(link_section = ".limine_requests")]
pub static MEMMAP_REQUEST: Request<MemmapResponse> =
    Request::new([0x67cf3d9d378a806f, 0xe304acdfc50c3c62], 0);

#[used]
#[unsafe(link_section = ".limine_requests")]
pub static EXEC_ADDR_REQUEST: Request<ExecutableAddressResponse> =
    Request::new([0x71ba76863cc55f63, 0xb2644a48c516a487], 0);

#[used]
#[unsafe(link_section = ".limine_requests")]
pub static DTB_REQUEST: Request<DtbResponse> =
    Request::new([0xb40ddb48fb54bac7, 0x545081493f81ffb7], 0);

#[used]
#[unsafe(link_section = ".limine_requests")]
pub static RSDP_REQUEST: Request<RsdpResponse> =
    Request::new([0xc5e77b6b397e7b43, 0x27637845accdcf3c], 0);

#[repr(C)]
pub struct MpInfo {
    #[cfg(target_arch = "riscv64")]
    pub processor_id: u64,
    #[cfg(not(target_arch = "riscv64"))]
    pub processor_id: u32,
    #[cfg(target_arch = "x86_64")]
    pub lapic_id: u32,
    #[cfg(target_arch = "aarch64")]
    pub _resvd0: u32,
    #[cfg(target_arch = "aarch64")]
    pub mpidr: u64,
    #[cfg(target_arch = "riscv64")]
    pub hartid: u64,
    pub _resvd1: u64,
    pub goto_addr: core::sync::atomic::AtomicPtr<()>,
    pub extra_argument: core::sync::atomic::AtomicU64,
}

#[repr(C)]
pub struct MpResponse {
    pub revision: u64,
    #[cfg(target_arch = "x86_64")]
    pub flags: u32,
    #[cfg(target_arch = "x86_64")]
    pub bsp_id: u32,
    #[cfg(not(target_arch = "x86_64"))]
    pub flags: u64,
    #[cfg(not(target_arch = "x86_64"))]
    pub bsp_id: u64,
    pub cpu_count: u64,
    pub cpus: *const *const MpInfo,
}

impl MpResponse {
    pub fn cpus(&self) -> impl Iterator<Item = &'static MpInfo> {
        let count = self.cpu_count as usize;
        let ptrs = self.cpus;
        (0..count).map(move |i| unsafe { &**ptrs.add(i) })
    }
}

#[repr(C)]
pub struct MpRequest {
    magic: [u64; 2],
    id: [u64; 2],
    revision: u64,
    response: UnsafeCell<*const MpResponse>,
    flags: u64,
}
unsafe impl Sync for MpRequest {}

impl MpRequest {
    const fn new(flags: u64) -> Self {
        Self {
            magic: COMMON_MAGIC,
            id: [0x95a67b819a1b857e, 0xa0b61b723b6a73e0],
            revision: 0,
            response: UnsafeCell::new(null_mut()),
            flags,
        }
    }

    pub fn response(&self) -> Option<&'static MpResponse> {
        let ptr = unsafe { self.response.get().read_volatile() };
        if ptr.is_null() {
            None
        } else {
            Some(unsafe { &*ptr })
        }
    }
}

#[used]
#[unsafe(link_section = ".limine_requests")]
pub static MODULES_REQUEST: Request<ModulesResponse> =
    Request::new([0x3e7e279702be32af, 0xca1c4f3bd1280cee], 0);

#[used]
#[unsafe(link_section = ".limine_requests")]
pub static MP_REQUEST: MpRequest = MpRequest::new(0);

#[used]
#[unsafe(link_section = ".limine_requests_end")]
static REQUESTS_END: RequestsEndMarker =
    RequestsEndMarker([0xadc0e0531bb10d03, 0x9572709f31764c62]);

/// Architecture-independent boot summary extracted from Limine responses.
#[allow(dead_code)]
pub struct BootInfo {
    pub hhdm_offset: u64,
    pub kernel_phys_base: u64,
    pub kernel_virt_base: u64,
    pub usable_bytes: u64,
    pub usable_regions: usize,
    pub dtb_addr: Option<u64>,
    pub rsdp_addr: Option<u64>,
    pub module_count: usize,
}

pub fn find_module(path_suffix: &str) -> Option<&'static [u8]> {
    let resp = MODULES_REQUEST.response()?;
    for file in resp.modules() {
        if file.path().ends_with(path_suffix) {
            return Some(file.data());
        }
    }
    None
}

pub fn init_cmdline() -> &'static str {
    let Some(resp) = MODULES_REQUEST.response() else {
        return "";
    };
    for file in resp.modules() {
        if file.path().ends_with("init.elf") {
            return file.cmdline();
        }
    }
    ""
}

pub fn collect() -> BootInfo {
    let hhdm_offset = HHDM_REQUEST
        .response()
        .map(|r| r.offset)
        .expect("Limine HHDM response missing");

    let (kernel_phys_base, kernel_virt_base) = EXEC_ADDR_REQUEST
        .response()
        .map(|r| (r.physical_base, r.virtual_base))
        .unwrap_or((0, 0));

    let mut usable_bytes = 0u64;
    let mut usable_regions = 0usize;
    if let Some(mm) = MEMMAP_REQUEST.response() {
        for entry in mm.entries() {
            if entry.kind == memmap_kind::USABLE {
                usable_bytes = usable_bytes.saturating_add(entry.length);
                usable_regions += 1;
            }
        }
    }

    let dtb_addr = DTB_REQUEST
        .response()
        .map(|r| r.dtb_ptr as u64)
        .filter(|&p| p != 0);
    let rsdp_addr = RSDP_REQUEST
        .response()
        .map(|r| r.address as u64)
        .filter(|&p| p != 0);
    let module_count = MODULES_REQUEST
        .response()
        .map(|r| r.module_count as usize)
        .unwrap_or(0);

    BootInfo {
        hhdm_offset,
        kernel_phys_base,
        kernel_virt_base,
        usable_bytes,
        usable_regions,
        dtb_addr,
        rsdp_addr,
        module_count,
    }
}
