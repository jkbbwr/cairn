//! Direct FDT/DTB boot backend for ARM64 Linux `Image` (`booti` / `qemu-system-aarch64 -kernel`)
//! and RISC-V OpenSBI (`qemu-system-riscv64 -kernel`).
//!
//! Runs entirely in `#![no_std]` before the frame or heap allocators are initialized:
//! - Parses `/memory` ranges, `/reserved-memory`, FDT `mem_rsvmap`, `/chosen` (`bootargs`,
//!   `linux,initrd-start`, `linux,initrd-end`), `/cpus` hardware IDs (`MPIDR` / `hartid`),
//!   and `/psci` conduit (`hvc` vs `smc`).
//! - Carves out kernel image, DTB, initrd, and firmware reservations from usable RAM.
//! - Unpacks `init.elf` and `initrd.tar` from the `-initrd` blob (raw ELF or ustar bundle)
//!   into zero-copy HHDM-backed boot module descriptors compatible with `domain/`.

use core::ffi::{CStr, c_char};
use core::ptr::null;
use core::slice;

use super::{BootInfo, MemRegion, MemRegionKind};

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_HEADER_LEN: usize = 40;
const MAX_DTB_SIZE: usize = 16 * 1024 * 1024;

const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

const MAX_NODE_DEPTH: usize = 16;
const MAX_MEM_REGIONS: usize = 64;
const MAX_RESERVED_RANGES: usize = 64;
const MAX_BOOT_CPUS: usize = 32;
const MAX_BOOT_MODULES: usize = 8;
const MAX_MODULE_PATH_LEN: usize = 64;
const MAX_BOOTARGS_LEN: usize = 256;

const PAGE_MASK: u64 = 0xFFF;

/// Boot module descriptor matching the Limine file interface consumed by `domain/`.
#[repr(C)]
pub struct LimineFile {
    pub revision: u64,
    pub address: *const u8,
    pub size: u64,
    pub path: *const c_char,
    pub cmdline: *const c_char,
}

unsafe impl Sync for LimineFile {}

impl LimineFile {
    const EMPTY: Self = Self {
        revision: 0,
        address: null(),
        size: 0,
        path: null(),
        cmdline: null(),
    };

    pub fn data(&self) -> &'static [u8] {
        if self.address.is_null() || self.size == 0 {
            return &[];
        }
        unsafe { slice::from_raw_parts(self.address, self.size as usize) }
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

unsafe impl Sync for ModulesResponse {}

impl ModulesResponse {
    pub fn modules(&self) -> impl Iterator<Item = &'static LimineFile> {
        let count = self.module_count as usize;
        let ptrs = self.modules;
        (0..count).map(move |i| unsafe { &**ptrs.add(i) })
    }
}

pub struct DirectModulesRequest;

impl DirectModulesRequest {
    pub fn response(&self) -> Option<&'static ModulesResponse> {
        unsafe {
            let resp = &*(&raw const DIRECT_STATE.modules_resp);
            if resp.module_count == 0 {
                None
            } else {
                Some(resp)
            }
        }
    }
}

pub static MODULES_REQUEST: DirectModulesRequest = DirectModulesRequest;

static EMPTY_CSTR: [u8; 1] = [0];

struct DirectBootState {
    hhdm_offset: u64,
    kernel_phys_base: u64,
    kernel_virt_base: u64,
    dtb_phys: u64,
    bsp_hw_id: u64,
    psci_use_smc: bool,

    regions: [MemRegion; MAX_MEM_REGIONS],
    region_count: usize,
    usable_bytes: u64,

    cpu_hw_ids: [u64; MAX_BOOT_CPUS],
    cpu_count: usize,

    bootargs: [u8; MAX_BOOTARGS_LEN],
    bootargs_len: usize,

    modules: [LimineFile; MAX_BOOT_MODULES],
    module_ptrs: [*const LimineFile; MAX_BOOT_MODULES],
    module_paths: [[u8; MAX_MODULE_PATH_LEN]; MAX_BOOT_MODULES],
    module_count: usize,
    modules_resp: ModulesResponse,
}

unsafe impl Sync for DirectBootState {}

static mut DIRECT_STATE: DirectBootState = DirectBootState {
    hhdm_offset: 0,
    kernel_phys_base: 0,
    kernel_virt_base: 0,
    dtb_phys: 0,
    bsp_hw_id: 0,
    psci_use_smc: false,
    regions: [MemRegion::EMPTY; MAX_MEM_REGIONS],
    region_count: 0,
    usable_bytes: 0,
    cpu_hw_ids: [0; MAX_BOOT_CPUS],
    cpu_count: 0,
    bootargs: [0; MAX_BOOTARGS_LEN],
    bootargs_len: 0,
    modules: [LimineFile::EMPTY; MAX_BOOT_MODULES],
    module_ptrs: [null(); MAX_BOOT_MODULES],
    module_paths: [[0; MAX_MODULE_PATH_LEN]; MAX_BOOT_MODULES],
    module_count: 0,
    modules_resp: ModulesResponse {
        revision: 0,
        module_count: 0,
        modules: null(),
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Root,
    Memory,
    ReservedMemoryContainer,
    ReservedMemoryChild,
    Chosen,
    CpusContainer,
    Cpu,
    Psci,
    Other,
}

#[derive(Clone, Copy)]
struct ParseFrame<'a> {
    kind: NodeKind,
    child_addr_cells: u32,
    child_size_cells: u32,
    reg: Option<&'a [u8]>,
    disabled: bool,
}

impl<'a> ParseFrame<'a> {
    const fn new(kind: NodeKind) -> Self {
        Self {
            kind,
            child_addr_cells: 2,
            child_size_cells: 2,
            reg: None,
            disabled: false,
        }
    }
}

#[inline]
fn read_u32_be(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let arr: [u8; 4] = bytes.get(off..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

#[inline]
fn read_u64_be(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let arr: [u8; 8] = bytes.get(off..end)?.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

#[inline]
fn read_u32_or_u64_be(bytes: &[u8]) -> Option<u64> {
    match bytes.len() {
        8 => read_u64_be(bytes, 0),
        4 => read_u32_be(bytes, 0).map(|v| v as u64),
        _ => None,
    }
}

#[inline]
fn read_cells_be(bytes: &[u8], off: usize, cells: u32) -> Option<u64> {
    match cells {
        0 => Some(0),
        1 => read_u32_be(bytes, off).map(|v| v as u64),
        2 => read_u64_be(bytes, off),
        _ => None,
    }
}

#[inline]
fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

#[inline]
fn read_cstr_bytes(bytes: &[u8], off: usize) -> Option<&[u8]> {
    let tail = bytes.get(off..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    Some(&tail[..nul])
}

#[inline]
fn starts_with_node(name: &[u8], prefix: &[u8]) -> bool {
    name == prefix || (name.starts_with(prefix) && name.get(prefix.len()) == Some(&b'@'))
}

#[inline]
fn page_align_down(addr: u64) -> u64 {
    addr & !PAGE_MASK
}

#[inline]
fn page_align_up(addr: u64) -> u64 {
    addr.saturating_add(PAGE_MASK) & !PAGE_MASK
}

/// Subtracts `[res_start, res_end)` from all usable regions in `regions[..*count]`,
/// splitting partially overlapping regions cleanly.
fn subtract_reserved(
    regions: &mut [MemRegion; MAX_MEM_REGIONS],
    count: &mut usize,
    res_start: u64,
    res_end: u64,
) {
    if res_end <= res_start {
        return;
    }
    let mut i = 0usize;
    while i < *count {
        let r = regions[i];
        let r_start = r.base;
        let r_end = r.base.saturating_add(r.length);

        if res_end <= r_start || res_start >= r_end {
            i += 1;
            continue;
        }

        if res_start <= r_start && res_end >= r_end {
            // Fully covered: remove region by shifting left.
            for j in i..(*count - 1) {
                regions[j] = regions[j + 1];
            }
            *count -= 1;
            regions[*count] = MemRegion::EMPTY;
            continue;
        }

        if res_start <= r_start {
            // Trim head.
            regions[i] = MemRegion::usable(res_end, r_end - res_end);
            i += 1;
        } else if res_end >= r_end {
            // Trim tail.
            regions[i] = MemRegion::usable(r_start, res_start - r_start);
            i += 1;
        } else {
            // Split in the middle into [r_start, res_start) and [res_end, r_end).
            regions[i] = MemRegion::usable(r_start, res_start - r_start);
            if *count < MAX_MEM_REGIONS {
                for j in (i + 1..*count).rev() {
                    regions[j + 1] = regions[j];
                }
                regions[i + 1] = MemRegion::usable(res_end, r_end - res_end);
                *count += 1;
                i += 2;
            } else {
                i += 1;
            }
        }
    }
}

fn push_module(state: &mut DirectBootState, path: &str, data_ptr: *const u8, size: u64, use_bootargs: bool) {
    if state.module_count >= MAX_BOOT_MODULES {
        return;
    }
    let idx = state.module_count;
    let dst = &mut state.module_paths[idx];
    let bytes = path.as_bytes();
    let copy_len = bytes.len().min(MAX_MODULE_PATH_LEN - 1);
    dst[..copy_len].copy_from_slice(&bytes[..copy_len]);
    dst[copy_len] = 0;

    let cmdline_ptr = if use_bootargs {
        state.bootargs.as_ptr() as *const c_char
    } else {
        EMPTY_CSTR.as_ptr() as *const c_char
    };

    state.modules[idx] = LimineFile {
        revision: 0,
        address: data_ptr,
        size,
        path: dst.as_ptr() as *const c_char,
        cmdline: cmdline_ptr,
    };
    state.module_count += 1;
}

fn parse_octal_size(field: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < field.len() && field[i] == b' ' {
        i += 1;
    }
    let mut val = 0usize;
    let mut any = false;
    while i < field.len() {
        let b = field[i];
        if b == 0 || b == b' ' {
            break;
        }
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        val = val.checked_mul(8)?.checked_add((b - b'0') as usize)?;
        any = true;
        i += 1;
    }
    if any { Some(val) } else { Some(0) }
}

fn unpack_initrd(state: &mut DirectBootState, initrd_va: *const u8, initrd_len: usize) {
    if initrd_va.is_null() || initrd_len < 4 {
        return;
    }
    let blob = unsafe { slice::from_raw_parts(initrd_va, initrd_len) };

    // Case 1: raw ELF binary passed directly as `-initrd`.
    if blob.starts_with(b"\x7fELF") {
        push_module(state, "/boot/init.elf", initrd_va, initrd_len as u64, true);
        return;
    }

    // Case 2: ustar tar archive containing `init.elf` and/or `initrd.tar` (or flat initrd).
    if blob.len() >= 512 && &blob[257..262] == b"ustar" {
        let mut found_init = false;
        let mut found_initrd_tar = false;
        let mut off = 0usize;

        while off.checked_add(512).is_some_and(|end| end <= blob.len()) {
            let hdr = &blob[off..off + 512];
            if hdr.iter().all(|&b| b == 0) {
                break;
            }
            let Some(size) = parse_octal_size(&hdr[124..136]) else {
                break;
            };
            let payload_start = off + 512;
            let Some(payload_end) = payload_start.checked_add(size) else {
                break;
            };
            if payload_end > blob.len() {
                break;
            }

            let typeflag = hdr[156];
            if typeflag == b'0' || typeflag == 0 {
                let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
                if let Ok(raw_name) = core::str::from_utf8(&hdr[..name_end]) {
                    let clean = raw_name
                        .trim_start_matches("./")
                        .trim_start_matches('/');
                    if !clean.starts_with("._") {
                        let ptr = unsafe { initrd_va.add(payload_start) };
                        if clean == "init.elf" || clean == "init" {
                            push_module(state, "/boot/init.elf", ptr, size as u64, true);
                            found_init = true;
                        } else if clean == "initrd.tar" {
                            push_module(state, "/boot/initrd.tar", ptr, size as u64, false);
                            found_initrd_tar = true;
                        }
                    }
                }
            }

            let padded = (size + 511) & !511;
            let Some(next) = payload_start.checked_add(padded) else {
                break;
            };
            off = next;
        }

        // If a flat tar bundle contained `init.elf` directly alongside services, also expose
        // the archive itself as `initrd.tar`.
        if found_init && !found_initrd_tar {
            push_module(state, "/boot/initrd.tar", initrd_va, initrd_len as u64, false);
        }
    }
}

/// Parses the Flattened Device Tree (DTB) passed by firmware/QEMU and initializes
/// static direct-boot memory regions, CPU topology, bootargs, and initrd modules.
///
/// Must be called once on the BSP after the early HHDM is active and before `boot::collect()`.
pub fn init_early(
    dtb_phys: u64,
    kernel_phys_base: u64,
    kernel_virt_base: u64,
    hhdm_offset: u64,
    boot_hw_id: u64,
) {
    let state = unsafe { &mut *(&raw mut DIRECT_STATE) };
    state.hhdm_offset = hhdm_offset;
    state.kernel_phys_base = kernel_phys_base;
    state.kernel_virt_base = kernel_virt_base;
    state.dtb_phys = dtb_phys;
    state.bsp_hw_id = boot_hw_id;
    state.psci_use_smc = false;
    state.region_count = 0;
    state.usable_bytes = 0;
    state.cpu_count = 0;
    state.bootargs_len = 0;
    state.bootargs[0] = 0;
    state.module_count = 0;

    let mut reserved = [(0u64, 0u64); MAX_RESERVED_RANGES];
    let mut reserved_count = 0usize;
    let mut push_reserved = |start: u64, end: u64| {
        if end > start && reserved_count < MAX_RESERVED_RANGES {
            reserved[reserved_count] = (page_align_down(start), page_align_up(end));
            reserved_count += 1;
        }
    };

    // Always reserve the kernel image (and OpenSBI / boot trampoline on riscv64).
    #[cfg(target_arch = "aarch64")]
    let (img_start, img_end) =
        crate::arch::aarch64::direct_reserved_range(kernel_phys_base, kernel_virt_base);
    #[cfg(target_arch = "riscv64")]
    let (img_start, img_end) =
        crate::arch::riscv64::direct_reserved_range(kernel_phys_base, kernel_virt_base);
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    let (img_start, img_end) = (kernel_phys_base, kernel_phys_base);
    push_reserved(img_start, img_end);

    let mut initrd_start = 0u64;
    let mut initrd_end = 0u64;

    if dtb_phys != 0 {
        let dtb_va = (hhdm_offset + dtb_phys) as *const u8;
        let hdr = unsafe { slice::from_raw_parts(dtb_va, FDT_HEADER_LEN) };

        if read_u32_be(hdr, 0) == Some(FDT_MAGIC) {
            if let (
                Some(totalsize),
                Some(off_dt_struct),
                Some(off_dt_strings),
                Some(off_mem_rsvmap),
                Some(size_dt_strings),
                Some(size_dt_struct),
            ) = (
                read_u32_be(hdr, 4).map(|v| v as usize),
                read_u32_be(hdr, 8).map(|v| v as usize),
                read_u32_be(hdr, 12).map(|v| v as usize),
                read_u32_be(hdr, 16).map(|v| v as usize),
                read_u32_be(hdr, 32).map(|v| v as usize),
                read_u32_be(hdr, 36).map(|v| v as usize),
            ) {
                if (FDT_HEADER_LEN..=MAX_DTB_SIZE).contains(&totalsize)
                    && off_dt_struct.saturating_add(size_dt_struct) <= totalsize
                    && off_dt_strings.saturating_add(size_dt_strings) <= totalsize
                {
                    push_reserved(dtb_phys, dtb_phys.saturating_add(totalsize as u64));

                    let blob = unsafe { slice::from_raw_parts(dtb_va, totalsize) };

                    // 1. Parse FDT memory reservation block.
                    let mut rsv_off = off_mem_rsvmap;
                    while rsv_off.saturating_add(16) <= totalsize {
                        let Some(addr) = read_u64_be(blob, rsv_off) else {
                            break;
                        };
                        let Some(size) = read_u64_be(blob, rsv_off + 8) else {
                            break;
                        };
                        if addr == 0 && size == 0 {
                            break;
                        }
                        push_reserved(addr, addr.saturating_add(size));
                        rsv_off += 16;
                    }

                    // 2. Walk FDT structure block.
                    let struct_block = &blob[off_dt_struct..off_dt_struct + size_dt_struct];
                    let strings_block = &blob[off_dt_strings..off_dt_strings + size_dt_strings];

                    let mut stack = [ParseFrame::new(NodeKind::Other); MAX_NODE_DEPTH];
                    let mut depth = 0usize;
                    let mut off = 0usize;

                    while let Some(token) = read_u32_be(struct_block, off) {
                        let Some(after_tok) = off.checked_add(4) else {
                            break;
                        };
                        off = after_tok;

                        match token {
                            FDT_BEGIN_NODE => {
                                let Some(name) = read_cstr_bytes(struct_block, off) else {
                                    break;
                                };
                                let Some(name_total) = name.len().checked_add(1).and_then(align4)
                                else {
                                    break;
                                };
                                let Some(next_off) = off.checked_add(name_total) else {
                                    break;
                                };
                                if next_off > struct_block.len() {
                                    break;
                                }
                                off = next_off;

                                let parent_kind = if depth > 0 && depth <= MAX_NODE_DEPTH {
                                    stack[depth - 1].kind
                                } else {
                                    NodeKind::Other
                                };

                                let kind = if depth == 0 {
                                    NodeKind::Root
                                } else if depth == 1 {
                                    if starts_with_node(name, b"memory") {
                                        NodeKind::Memory
                                    } else if name == b"reserved-memory" {
                                        NodeKind::ReservedMemoryContainer
                                    } else if name == b"chosen" {
                                        NodeKind::Chosen
                                    } else if name == b"cpus" {
                                        NodeKind::CpusContainer
                                    } else if starts_with_node(name, b"psci") {
                                        NodeKind::Psci
                                    } else {
                                        NodeKind::Other
                                    }
                                } else if parent_kind == NodeKind::ReservedMemoryContainer {
                                    NodeKind::ReservedMemoryChild
                                } else if parent_kind == NodeKind::CpusContainer
                                    && starts_with_node(name, b"cpu")
                                {
                                    NodeKind::Cpu
                                } else {
                                    NodeKind::Other
                                };

                                if depth < MAX_NODE_DEPTH {
                                    let mut frame = ParseFrame::new(kind);
                                    if kind == NodeKind::CpusContainer {
                                        frame.child_addr_cells = 1;
                                        frame.child_size_cells = 0;
                                    }
                                    stack[depth] = frame;
                                }
                                depth += 1;
                            }
                            FDT_END_NODE => {
                                if depth == 0 {
                                    break;
                                }
                                depth -= 1;
                                if depth < MAX_NODE_DEPTH {
                                    let frame = stack[depth];
                                    let (addr_cells, size_cells) = if depth > 0 {
                                        (
                                            stack[depth - 1].child_addr_cells,
                                            stack[depth - 1].child_size_cells,
                                        )
                                    } else {
                                        (2, 2)
                                    };

                                    match frame.kind {
                                        NodeKind::Memory => {
                                            if let Some(reg) = frame.reg {
                                                let stride = ((addr_cells + size_cells) as usize)
                                                    .saturating_mul(4);
                                                let mut roff = 0usize;
                                                while stride > 0
                                                    && roff.saturating_add(stride) <= reg.len()
                                                {
                                                    if let (Some(base), Some(len)) = (
                                                        read_cells_be(reg, roff, addr_cells),
                                                        read_cells_be(
                                                            reg,
                                                            roff + (addr_cells as usize) * 4,
                                                            size_cells,
                                                        ),
                                                    ) {
                                                        if len > 0
                                                            && state.region_count < MAX_MEM_REGIONS
                                                        {
                                                            state.regions[state.region_count] =
                                                                MemRegion::usable(base, len);
                                                            state.region_count += 1;
                                                        }
                                                    }
                                                    roff += stride;
                                                }
                                            }
                                        }
                                        NodeKind::ReservedMemoryChild => {
                                            if let Some(reg) = frame.reg {
                                                let stride = ((addr_cells + size_cells) as usize)
                                                    .saturating_mul(4);
                                                let mut roff = 0usize;
                                                while stride > 0
                                                    && roff.saturating_add(stride) <= reg.len()
                                                {
                                                    if let (Some(base), Some(len)) = (
                                                        read_cells_be(reg, roff, addr_cells),
                                                        read_cells_be(
                                                            reg,
                                                            roff + (addr_cells as usize) * 4,
                                                            size_cells,
                                                        ),
                                                    ) {
                                                        if len > 0 {
                                                            push_reserved(
                                                                base,
                                                                base.saturating_add(len),
                                                            );
                                                        }
                                                    }
                                                    roff += stride;
                                                }
                                            }
                                        }
                                        NodeKind::Cpu => {
                                            if !frame.disabled {
                                                if let Some(reg) = frame.reg {
                                                    if let Some(hw_id) =
                                                        read_cells_be(reg, 0, addr_cells)
                                                    {
                                                        if state.cpu_count < MAX_BOOT_CPUS {
                                                            state.cpu_hw_ids[state.cpu_count] =
                                                                hw_id;
                                                            state.cpu_count += 1;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            FDT_PROP => {
                                let Some(prop_len) =
                                    read_u32_be(struct_block, off).map(|v| v as usize)
                                else {
                                    break;
                                };
                                let Some(name_off) =
                                    read_u32_be(struct_block, off + 4).map(|v| v as usize)
                                else {
                                    break;
                                };
                                let Some(val_start) = off.checked_add(8) else {
                                    break;
                                };
                                let Some(val_end) = val_start.checked_add(prop_len) else {
                                    break;
                                };
                                let Some(padded_len) = align4(prop_len) else {
                                    break;
                                };
                                let Some(next_off) = val_start.checked_add(padded_len) else {
                                    break;
                                };
                                if val_end > struct_block.len() || next_off > struct_block.len() {
                                    break;
                                }

                                let val = &struct_block[val_start..val_end];
                                if depth > 0 && depth <= MAX_NODE_DEPTH {
                                    if let Some(prop_name) = read_cstr_bytes(strings_block, name_off)
                                    {
                                        let cur = &mut stack[depth - 1];
                                        match prop_name {
                                            b"#address-cells" => {
                                                if let Some(v) = read_u32_be(val, 0) {
                                                    cur.child_addr_cells = v;
                                                }
                                            }
                                            b"#size-cells" => {
                                                if let Some(v) = read_u32_be(val, 0) {
                                                    cur.child_size_cells = v;
                                                }
                                            }
                                            b"device_type" => {
                                                let s = val.split(|&b| b == 0).next().unwrap_or(val);
                                                if s == b"memory" && depth == 2 {
                                                    cur.kind = NodeKind::Memory;
                                                } else if s == b"cpu" && depth >= 2 {
                                                    cur.kind = NodeKind::Cpu;
                                                }
                                            }
                                            b"status" => {
                                                let s = val.split(|&b| b == 0).next().unwrap_or(val);
                                                if s == b"disabled" {
                                                    cur.disabled = true;
                                                }
                                            }
                                            b"reg" => {
                                                cur.reg = Some(val);
                                            }
                                            b"linux,initrd-start"
                                                if cur.kind == NodeKind::Chosen =>
                                            {
                                                if let Some(v) = read_u32_or_u64_be(val) {
                                                    initrd_start = v;
                                                }
                                            }
                                            b"linux,initrd-end" if cur.kind == NodeKind::Chosen => {
                                                if let Some(v) = read_u32_or_u64_be(val) {
                                                    initrd_end = v;
                                                }
                                            }
                                            b"bootargs" if cur.kind == NodeKind::Chosen => {
                                                let trimmed =
                                                    val.split(|&b| b == 0).next().unwrap_or(val);
                                                let copy_len =
                                                    trimmed.len().min(MAX_BOOTARGS_LEN - 1);
                                                state.bootargs[..copy_len]
                                                    .copy_from_slice(&trimmed[..copy_len]);
                                                state.bootargs[copy_len] = 0;
                                                state.bootargs_len = copy_len;
                                            }
                                            b"method" if cur.kind == NodeKind::Psci => {
                                                let s = val.split(|&b| b == 0).next().unwrap_or(val);
                                                if s == b"smc" {
                                                    state.psci_use_smc = true;
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                off = next_off;
                            }
                            FDT_NOP => {}
                            FDT_END => break,
                            _ => break,
                        }
                    }
                }
            }
        }
    }

    // Reserve and unpack `-initrd` if provided by firmware/QEMU.
    if initrd_end > initrd_start {
        push_reserved(initrd_start, initrd_end);
        let initrd_va = (hhdm_offset + initrd_start) as *const u8;
        let initrd_len = (initrd_end - initrd_start) as usize;
        unpack_initrd(state, initrd_va, initrd_len);
    }

    // Publish module pointer table.
    for i in 0..state.module_count {
        state.module_ptrs[i] = &state.modules[i] as *const LimineFile;
    }
    state.modules_resp = ModulesResponse {
        revision: 0,
        module_count: state.module_count as u64,
        modules: state.module_ptrs.as_ptr(),
    };

    // Subtract all reserved physical ranges from discovered RAM regions.
    for &(r_start, r_end) in &reserved[..reserved_count] {
        subtract_reserved(&mut state.regions, &mut state.region_count, r_start, r_end);
    }

    let mut usable_bytes = 0u64;
    for r in &state.regions[..state.region_count] {
        if r.kind == MemRegionKind::Usable {
            usable_bytes = usable_bytes.saturating_add(r.length);
        }
    }
    state.usable_bytes = usable_bytes;

    // Fallback to single BSP CPU if DTB had no `/cpus` nodes.
    if state.cpu_count == 0 {
        state.cpu_hw_ids[0] = boot_hw_id;
        state.cpu_count = 1;
    }
}

pub fn usable_regions() -> &'static [MemRegion] {
    unsafe {
        let state = &*(&raw const DIRECT_STATE);
        &state.regions[..state.region_count]
    }
}

pub fn cpu_hw_ids() -> &'static [u64] {
    unsafe {
        let state = &*(&raw const DIRECT_STATE);
        &state.cpu_hw_ids[..state.cpu_count]
    }
}

pub fn bsp_hw_id() -> u64 {
    unsafe { (*(&raw const DIRECT_STATE)).bsp_hw_id }
}

pub fn psci_use_smc() -> bool {
    unsafe { (*(&raw const DIRECT_STATE)).psci_use_smc }
}

pub fn kernel_phys_virt_base() -> (u64, u64) {
    unsafe {
        let state = &*(&raw const DIRECT_STATE);
        (state.kernel_phys_base, state.kernel_virt_base)
    }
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
    unsafe {
        let state = &*(&raw const DIRECT_STATE);
        core::str::from_utf8(&state.bootargs[..state.bootargs_len]).unwrap_or("")
    }
}

pub fn collect() -> BootInfo {
    let state = unsafe { &*(&raw const DIRECT_STATE) };
    BootInfo {
        bootloader: "Direct-FDT",
        hhdm_offset: state.hhdm_offset,
        kernel_phys_base: state.kernel_phys_base,
        kernel_virt_base: state.kernel_virt_base,
        usable_bytes: state.usable_bytes,
        usable_regions: state.region_count,
        dtb_addr: (state.dtb_phys != 0).then_some(state.dtb_phys),
        rsdp_addr: None,
        module_count: state.module_count,
    }
}
