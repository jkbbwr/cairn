//! Linux ELF64 (`ET_EXEC` / `ET_DYN`, static & dynamically linked `PT_INTERP`) loader
//! and System V initial stack / `auxv` builder.
//!
//! Supports:
//! - Unmodified static Linux `musl` / `glibc` ELF64 (`ET_EXEC` & static-PIE `ET_DYN`), and
//! - Dynamically linked Linux ELF64 binaries with `PT_INTERP` (`ld-linux-aarch64.so.1`,
//!   `ld-linux-x86-64.so.2`, `ld-linux-riscv64-lp64d.so.1`, `ld-musl-*.so.1`), loading
//!   both the main binary and the dynamic linker at distinct non-overlapping guest VAs,
//!   populating the full dynamic-linker auxiliary vector (`AT_PHDR`, `AT_BASE`, `AT_ENTRY`,
//!   `AT_PLATFORM`, `AT_EXECFN`, `AT_RANDOM`, `AT_HWCAP`, `AT_HWCAP2`, ...), and
//!   transferring initial guest execution to the interpreter's entry point.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_abi::{Cqe, PAGE_SIZE, cap_rights};

use crate::guest_mem::{
    GUEST_STACK_TOP, GuestMem, INTERP_LOAD_BIAS, MAIN_PIE_LOAD_BIAS, align_down, align_up,
};

pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

#[allow(dead_code)]
pub const EM_X86_64: u16 = 62;
#[allow(dead_code)]
pub const EM_AARCH64: u16 = 183;
#[allow(dead_code)]
pub const EM_RISCV: u16 = 243;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_PHDR: u32 = 6;

pub const PF_X: u32 = 1 << 0;
pub const PF_W: u32 = 1 << 1;
pub const PF_R: u32 = 1 << 2;

const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;

const R_NONE: u32 = 0;
#[allow(dead_code)]
const R_RISCV_RELATIVE: u32 = 3;
#[allow(dead_code)]
const R_X86_64_RELATIVE: u32 = 8;
#[allow(dead_code)]
const R_AARCH64_RELATIVE: u32 = 1027;

// Linux System V ELF auxiliary vector (`auxv`) keys.
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_PLATFORM: u64 = 15;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_HWCAP2: u64 = 26;
pub const AT_EXECFN: u64 = 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedLinuxElf {
    /// Initial PC transferred to the child primary VCore (`interp_entry` when dynamic,
    /// or `main_entry` when static).
    pub entry_va: u64,
    /// Runtime entry point of the main executable (`AT_ENTRY`).
    #[allow(dead_code)]
    pub main_entry_va: u64,
    /// Runtime load base of the dynamic linker (`AT_BASE`, `0` if static).
    #[allow(dead_code)]
    pub interp_base: u64,
    /// 16-byte-aligned initial System V stack pointer (`argc`, `argv`, `envp`, `auxv`).
    pub initial_sp: u64,
    #[allow(dead_code)]
    pub brk_start: u64,
    #[allow(dead_code)]
    pub phdr_va: u64,
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, &'static str> {
    let slice = bytes
        .get(off..off + 2)
        .ok_or("truncated ELF header (u16)")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, &'static str> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or("truncated ELF header (u32)")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, &'static str> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or("truncated ELF header (u64)")?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[inline]
pub const fn host_elf_machine() -> u16 {
    #[cfg(target_arch = "aarch64")]
    {
        EM_AARCH64
    }
    #[cfg(target_arch = "x86_64")]
    {
        EM_X86_64
    }
    #[cfg(target_arch = "riscv64")]
    {
        EM_RISCV
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    {
        0
    }
}

#[inline]
pub const fn platform_name_for_machine(e_machine: u16) -> &'static str {
    match e_machine {
        EM_AARCH64 => "aarch64",
        EM_X86_64 => "x86_64",
        EM_RISCV => "riscv64",
        _ => "unknown",
    }
}

#[inline]
const fn host_relative_reloc() -> u32 {
    #[cfg(target_arch = "aarch64")]
    {
        R_AARCH64_RELATIVE
    }
    #[cfg(target_arch = "x86_64")]
    {
        R_X86_64_RELATIVE
    }
    #[cfg(target_arch = "riscv64")]
    {
        R_RISCV_RELATIVE
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    {
        R_NONE
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
}

#[derive(Clone, Copy)]
struct RelaEntry {
    r_offset: u64,
    r_type: u32,
    r_addend: i64,
}

/// Parsed ELF64 header and program headers (pure, host-testable representation).
#[derive(Clone, Debug)]
pub struct ParsedElf {
    pub e_type: u16,
    pub e_machine: u16,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub phdrs: Vec<Phdr>,
    pub interp: Option<String>,
}

impl ParsedElf {
    /// Parse and validate an ELF64 little-endian executable or shared object (`ET_EXEC`/`ET_DYN`).
    /// Pass `expected_machine = 0` to skip host-arch validation (used in cross-arch unit tests).
    pub fn parse(elf_bytes: &[u8], expected_machine: u16) -> Result<Self, &'static str> {
        if elf_bytes.len() < 64 || elf_bytes[0..4] != ELF_MAGIC {
            return Err("invalid ELF64 magic");
        }
        if elf_bytes[4] != ELFCLASS64 || elf_bytes[5] != ELFDATA2LSB {
            return Err("unsupported ELF class or endianness (expected ELF64 little-endian)");
        }

        let e_type = read_u16_le(elf_bytes, 16)?;
        if e_type != ET_EXEC && e_type != ET_DYN {
            return Err("unsupported ELF type (expected ET_EXEC or ET_DYN)");
        }

        let e_machine = read_u16_le(elf_bytes, 18)?;
        if expected_machine != 0 && e_machine != expected_machine {
            return Err("ELF architecture mismatch for this CPU");
        }

        let e_entry = read_u64_le(elf_bytes, 24)?;
        let e_phoff = read_u64_le(elf_bytes, 32)?;
        let e_phentsize = read_u16_le(elf_bytes, 54)?;
        let e_phnum = read_u16_le(elf_bytes, 56)?;

        if e_phnum == 0 || e_phentsize < 56 {
            return Err("missing ELF program headers");
        }

        let mut phdrs = Vec::with_capacity(e_phnum as usize);
        let mut interp: Option<String> = None;

        for i in 0..(e_phnum as usize) {
            let off = (e_phoff as usize)
                .checked_add(
                    i.checked_mul(e_phentsize as usize)
                        .ok_or("phdr offset overflow")?,
                )
                .ok_or("phdr offset overflow")?;
            if off.checked_add(56).is_none_or(|e| e > elf_bytes.len()) {
                return Err("program header table out of bounds");
            }
            let ph = Phdr {
                p_type: read_u32_le(elf_bytes, off)?,
                p_flags: read_u32_le(elf_bytes, off + 4)?,
                p_offset: read_u64_le(elf_bytes, off + 8)?,
                p_vaddr: read_u64_le(elf_bytes, off + 16)?,
                p_filesz: read_u64_le(elf_bytes, off + 32)?,
                p_memsz: read_u64_le(elf_bytes, off + 40)?,
            };

            if ph.p_type == PT_INTERP {
                let start = ph.p_offset as usize;
                let end = start
                    .checked_add(ph.p_filesz as usize)
                    .ok_or("PT_INTERP range overflow")?;
                let raw = elf_bytes
                    .get(start..end)
                    .ok_or("PT_INTERP out of bounds")?;
                // Trim trailing NUL terminators (and any bytes past the first embedded NUL).
                let trimmed = match raw.iter().position(|&b| b == 0) {
                    Some(nul) => &raw[..nul],
                    None => raw,
                };
                if trimmed.is_empty() {
                    return Err("empty PT_INTERP path");
                }
                let path = core::str::from_utf8(trimmed)
                    .map_err(|_| "invalid UTF-8 in PT_INTERP path")?;
                interp = Some(String::from(path));
            }
            phdrs.push(ph);
        }

        Ok(Self {
            e_type,
            e_machine,
            e_entry,
            e_phoff,
            e_phentsize,
            e_phnum,
            phdrs,
            interp,
        })
    }

    /// Compute the load bias for this ELF (`MAIN_PIE_LOAD_BIAS` for main `ET_DYN`,
    /// `INTERP_LOAD_BIAS` for interpreter `ET_DYN`, `0` for `ET_EXEC`).
    pub fn load_bias(&self, is_interp: bool) -> u64 {
        if self.e_type != ET_DYN {
            return 0;
        }
        let target_base = if is_interp {
            INTERP_LOAD_BIAS
        } else {
            MAIN_PIE_LOAD_BIAS
        };
        let min_vaddr = self
            .phdrs
            .iter()
            .filter(|p| p.p_type == PT_LOAD && p.p_memsz > 0)
            .map(|p| align_down(p.p_vaddr, PAGE_SIZE as u64))
            .min()
            .unwrap_or(0);
        target_base.wrapping_sub(min_vaddr)
    }

    /// Compute the runtime VA of this ELF's program headers (`AT_PHDR`).
    pub fn runtime_phdr_va(&self, load_bias: u64) -> u64 {
        for ph in &self.phdrs {
            if ph.p_type == PT_PHDR {
                return ph.p_vaddr.wrapping_add(load_bias);
            }
        }
        for ph in &self.phdrs {
            if ph.p_type == PT_LOAD
                && ph.p_memsz > 0
                && self.e_phoff >= ph.p_offset
                && self.e_phoff < ph.p_offset.saturating_add(ph.p_filesz)
            {
                let seg_va = ph.p_vaddr.wrapping_add(load_bias);
                return seg_va.wrapping_add(self.e_phoff - ph.p_offset);
            }
        }
        0
    }
}

/// Complete auxiliary vector descriptor (pure, host-testable).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuxvInput {
    pub phdr_va: u64,
    pub phent: u64,
    pub phnum: u64,
    pub interp_base: u64,
    pub main_entry: u64,
    pub hwcap: u64,
    pub platform_va: u64,
    pub random_va: u64,
    pub execfn_va: u64,
}

/// Build the Linux System V auxiliary vector (`auxv`) array for both static and dynamic ELFs.
pub fn build_auxv_entries(info: &AuxvInput) -> [(u64, u64); 19] {
    [
        (AT_PHDR, info.phdr_va),
        (AT_PHENT, info.phent),
        (AT_PHNUM, info.phnum),
        (AT_PAGESZ, PAGE_SIZE as u64),
        (AT_BASE, info.interp_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, info.main_entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_PLATFORM, info.platform_va),
        (AT_HWCAP, info.hwcap),
        (AT_HWCAP2, 0),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_RANDOM, info.random_va),
        (AT_EXECFN, info.execfn_va),
        (AT_NULL, 0),
    ]
}

/// Collect static-PIE `R_*_RELATIVE` relocations from `PT_DYNAMIC` (only for static PIE
/// binaries without `PT_INTERP`; dynamically linked binaries are relocated by `ld-linux.so`).
fn collect_static_pie_relas(
    parsed: &ParsedElf,
    elf_bytes: &[u8],
) -> Result<Vec<RelaEntry>, &'static str> {
    let mut relas = Vec::new();
    let Some(dyn_ph) = parsed.phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) else {
        return Ok(relas);
    };
    let dyn_off = dyn_ph.p_offset as usize;
    let dyn_len = dyn_ph.p_filesz as usize;
    let dyn_end = dyn_off
        .checked_add(dyn_len)
        .ok_or("PT_DYNAMIC overflow")?;
    if dyn_end > elf_bytes.len() {
        return Err("PT_DYNAMIC out of bounds");
    }
    let mut rela_vaddr = 0u64;
    let mut rela_sz = 0u64;
    let mut rela_ent = 24u64;
    let mut cur = dyn_off;
    while cur + 16 <= dyn_end {
        let tag = read_u64_le(elf_bytes, cur)?;
        let val = read_u64_le(elf_bytes, cur + 8)?;
        cur += 16;
        match tag {
            DT_NULL => break,
            DT_RELA => rela_vaddr = val,
            DT_RELASZ => rela_sz = val,
            DT_RELAENT => rela_ent = val,
            _ => {}
        }
    }
    if rela_sz > 0 && rela_ent >= 24 {
        if let Some(file_off) = parsed.phdrs.iter().find_map(|p| {
            if p.p_type == PT_LOAD
                && rela_vaddr >= p.p_vaddr
                && rela_vaddr < p.p_vaddr.saturating_add(p.p_filesz)
            {
                Some(p.p_offset + (rela_vaddr - p.p_vaddr))
            } else {
                None
            }
        }) {
            let count = (rela_sz / rela_ent) as usize;
            for r in 0..count {
                let roff = (file_off as usize) + r * (rela_ent as usize);
                if roff + 24 > elf_bytes.len() {
                    return Err("DT_RELA table out of bounds");
                }
                let r_offset = read_u64_le(elf_bytes, roff)?;
                let r_info = read_u64_le(elf_bytes, roff + 8)?;
                let r_addend = read_u64_le(elf_bytes, roff + 16)? as i64;
                let r_type = (r_info & 0xFFFF_FFFF) as u32;
                if r_type == R_NONE {
                    continue;
                }
                if r_type != host_relative_reloc() {
                    return Err("unsupported static PIE relocation type");
                }
                relas.push(RelaEntry {
                    r_offset,
                    r_type,
                    r_addend,
                });
            }
        }
    }
    Ok(relas)
}

/// Map all `PT_LOAD` segments of one ELF image into `mem` at `load_bias`, enforcing strict W^X
/// and cleanly handling shared boundary pages between adjacent segments.
/// Returns `max_vaddr_end` (page-aligned upper bound of the mapped image).
fn map_elf_segments(
    mem: &mut GuestMem,
    parsed: &ParsedElf,
    elf_bytes: &[u8],
    load_bias: u64,
    relas: &[RelaEntry],
    pending: &mut VecDeque<Cqe>,
) -> Result<u64, &'static str> {
    let mut loaded_any = false;
    let mut max_vaddr_end = 0u64;

    for ph in &parsed.phdrs {
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        if ph.p_filesz > ph.p_memsz {
            return Err("invalid PT_LOAD: p_filesz > p_memsz");
        }
        let file_start = ph.p_offset as usize;
        let file_end = file_start
            .checked_add(ph.p_filesz as usize)
            .ok_or("PT_LOAD file range overflow")?;
        if file_end > elf_bytes.len() {
            return Err("PT_LOAD file data out of bounds");
        }

        let is_w = (ph.p_flags & PF_W) != 0;
        let is_x = (ph.p_flags & PF_X) != 0;
        if is_w && is_x {
            return Err("W^X violation in guest ELF PT_LOAD segment");
        }
        let mut rights = cap_rights::READ;
        if (ph.p_flags & PF_R) != 0 {
            rights |= cap_rights::READ;
        }
        if is_w {
            rights |= cap_rights::WRITE;
        }
        if is_x {
            rights |= cap_rights::EXEC;
        }

        let seg_vaddr = ph
            .p_vaddr
            .checked_add(load_bias)
            .ok_or("PT_LOAD vaddr overflow")?;
        let seg_end = seg_vaddr
            .checked_add(ph.p_memsz)
            .ok_or("PT_LOAD memsz overflow")?;
        let page_start = align_down(seg_vaddr, PAGE_SIZE as u64);
        let page_end = align_up(seg_end, PAGE_SIZE as u64).ok_or("PT_LOAD align overflow")?;
        let map_len = page_end - page_start;
        let file_slice = &elf_bytes[file_start..file_end];

        let init_range = |range_va: u64, chunk_off: usize, host_buf: &mut [u8]| {
            let chunk_va_start = range_va + chunk_off as u64;
            let chunk_va_end = chunk_va_start + host_buf.len() as u64;
            let data_va_start = seg_vaddr;
            let data_va_end = seg_vaddr + file_slice.len() as u64;
            if data_va_start < chunk_va_end && data_va_end > chunk_va_start {
                let copy_start = data_va_start.max(chunk_va_start);
                let copy_end = data_va_end.min(chunk_va_end);
                let dst_off = (copy_start - chunk_va_start) as usize;
                let src_off = (copy_start - data_va_start) as usize;
                let len = (copy_end - copy_start) as usize;
                host_buf[dst_off..dst_off + len]
                    .copy_from_slice(&file_slice[src_off..src_off + len]);
            }
            if load_bias != 0 && !relas.is_empty() {
                for rel in relas {
                    if rel.r_type == R_NONE {
                        continue;
                    }
                    let target_va = load_bias.wrapping_add(rel.r_offset);
                    if target_va >= chunk_va_start && target_va + 8 <= chunk_va_end {
                        let dst_off = (target_va - chunk_va_start) as usize;
                        let patched = (load_bias as i64).wrapping_add(rel.r_addend) as u64;
                        host_buf[dst_off..dst_off + 8].copy_from_slice(&patched.to_le_bytes());
                    }
                }
            }
        };

        if !mem.overlaps(page_start, map_len) {
            mem.alloc_and_map_with_init(
                page_start,
                map_len,
                rights,
                pending,
                |chunk_off, host_buf| init_range(page_start, chunk_off, host_buf),
            )
            .map_err(|_| "failed to allocate/map guest PT_LOAD segment")?;
        } else {
            // Segment shares one or more boundary pages with an earlier PT_LOAD in the same
            // ELF. Copy overlapping bytes into already-mapped pages and allocate+map any
            // unmapped runs cleanly.
            let mut cur = page_start;
            while cur < page_end {
                if mem.is_page_mapped(cur) {
                    let next = cur + PAGE_SIZE as u64;
                    let data_start = seg_vaddr.max(cur);
                    let data_end = (seg_vaddr + file_slice.len() as u64).min(next);
                    if data_start < data_end {
                        let src_off = (data_start - seg_vaddr) as usize;
                        let len = (data_end - data_start) as usize;
                        mem.write_guest_loader(data_start, &file_slice[src_off..src_off + len])
                            .map_err(|_| "failed to write overlapping PT_LOAD page")?;
                    }
                    if load_bias != 0 && !relas.is_empty() {
                        for rel in relas {
                            if rel.r_type == R_NONE {
                                continue;
                            }
                            let target_va = load_bias.wrapping_add(rel.r_offset);
                            if target_va >= cur && target_va + 8 <= next {
                                let patched = (load_bias as i64).wrapping_add(rel.r_addend) as u64;
                                mem.write_guest_u64_loader(target_va, patched)
                                    .map_err(|_| "failed to patch overlapping PT_LOAD reloc")?;
                            }
                        }
                    }
                    cur = next;
                } else {
                    let run_start = cur;
                    while cur < page_end && !mem.is_page_mapped(cur) {
                        cur += PAGE_SIZE as u64;
                    }
                    let run_len = cur - run_start;
                    mem.alloc_and_map_with_init(
                        run_start,
                        run_len,
                        rights,
                        pending,
                        |chunk_off, host_buf| init_range(run_start, chunk_off, host_buf),
                    )
                    .map_err(|_| "failed to allocate/map PT_LOAD tail")?;
                }
            }
        }

        if page_end > max_vaddr_end {
            max_vaddr_end = page_end;
        }
        loaded_any = true;
    }

    if !loaded_any {
        return Err("ELF contains no PT_LOAD segments");
    }
    Ok(max_vaddr_end)
}

/// Load a static or dynamically-linked (`PT_INTERP`) Linux ELF64 binary into `mem`,
/// resolving any `PT_INTERP` dynamic linker via `resolve_interp`, and construct the
/// System V initial stack (`argc`, `argv`, `envp`, `auxv`).
pub fn load_linux_elf_with_interp<F>(
    mem: &mut GuestMem,
    elf_bytes: &[u8],
    argv: &[&str],
    envp: &[&str],
    pending: &mut VecDeque<Cqe>,
    mut resolve_interp: F,
) -> Result<LoadedLinuxElf, &'static str>
where
    F: FnMut(&str) -> Result<Vec<u8>, &'static str>,
{
    let expected_machine = host_elf_machine();
    let main_elf = ParsedElf::parse(elf_bytes, expected_machine)?;
    let main_load_bias = main_elf.load_bias(false);
    let is_dynamic = main_elf.interp.is_some();

    // Static PIE binaries need `R_*_RELATIVE` applied upfront; dynamic binaries are
    // relocated at runtime by `ld-linux.so` / `ld-musl.so`.
    let main_relas = if !is_dynamic && main_elf.e_type == ET_DYN {
        collect_static_pie_relas(&main_elf, elf_bytes)?
    } else {
        Vec::new()
    };

    let main_max_end = map_elf_segments(
        mem,
        &main_elf,
        elf_bytes,
        main_load_bias,
        &main_relas,
        pending,
    )?;

    // `brk` always begins immediately after the main executable's highest `PT_LOAD` segment.
    let brk_start = align_up(main_max_end, PAGE_SIZE as u64).ok_or("brk overflow")?;
    mem.init_brk(brk_start);

    let main_entry = main_elf.e_entry.wrapping_add(main_load_bias);
    let main_phdr_va = main_elf.runtime_phdr_va(main_load_bias);

    // If `PT_INTERP` is present, resolve and load the dynamic linker at `INTERP_LOAD_BIAS`.
    let (start_entry_va, interp_base) = if let Some(interp_path) = main_elf.interp.as_deref() {
        let interp_bytes = resolve_interp(interp_path)?;
        let interp_elf = ParsedElf::parse(&interp_bytes, expected_machine)?;
        if interp_elf.interp.is_some() {
            return Err("nested PT_INTERP inside dynamic linker is unsupported");
        }
        let interp_bias = interp_elf.load_bias(true);
        let _ = map_elf_segments(mem, &interp_elf, &interp_bytes, interp_bias, &[], pending)?;
        let interp_entry = interp_elf.e_entry.wrapping_add(interp_bias);
        // `AT_BASE` is the load address of the interpreter ELF (where its ELF header lives).
        let base = if interp_elf.e_type == ET_DYN {
            INTERP_LOAD_BIAS
        } else {
            interp_bias
        };
        (interp_entry, base)
    } else {
        (main_entry, 0)
    };

    // Allocate initial Linux stack and populate System V `argc`/`argv`/`envp`/`auxv`.
    mem.alloc_initial_stack(pending)
        .map_err(|_| "failed to allocate guest Linux stack")?;

    let platform = platform_name_for_machine(main_elf.e_machine);
    let initial_sp = build_linux_initial_stack(
        mem,
        GUEST_STACK_TOP,
        argv,
        envp,
        platform,
        main_phdr_va,
        main_elf.e_phentsize as u64,
        main_elf.e_phnum as u64,
        interp_base,
        main_entry,
    )?;

    Ok(LoadedLinuxElf {
        entry_va: start_entry_va,
        main_entry_va: main_entry,
        interp_base,
        initial_sp,
        brk_start,
        phdr_va: main_phdr_va,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_linux_initial_stack(
    mem: &mut GuestMem,
    stack_top: u64,
    argv: &[&str],
    envp: &[&str],
    platform: &str,
    phdr_va: u64,
    phent: u64,
    phnum: u64,
    interp_base: u64,
    main_entry: u64,
) -> Result<u64, &'static str> {
    let mut sp = stack_top;

    // 1. Place 16 bytes of hardware CSPRNG entropy (`OP_RANDOM`) at top of stack for `AT_RANDOM`.
    sp -= 16;
    let mut random_bytes = [0u8; 16];
    cairn::std::random::fill_bytes(&mut random_bytes);
    mem.write_guest(sp, &random_bytes)
        .map_err(|_| "failed to write AT_RANDOM bytes")?;
    let random_va = sp;

    // 2. Push NUL-terminated `AT_PLATFORM` string (e.g. `"aarch64\0"`, `"x86_64\0"`, `"riscv64\0"`).
    let plat_bytes = platform.as_bytes();
    sp -= (plat_bytes.len() + 1) as u64;
    mem.write_guest(sp, plat_bytes)
        .map_err(|_| "failed to write AT_PLATFORM string")?;
    mem.write_guest(sp + plat_bytes.len() as u64, &[0])
        .map_err(|_| "failed to write AT_PLATFORM NUL")?;
    let platform_va = sp;

    // 3. Push NUL-terminated `envp` strings, then `argv` strings.
    let mut env_vas = Vec::with_capacity(envp.len());
    for &s in envp.iter().rev() {
        let bytes = s.as_bytes();
        sp -= (bytes.len() + 1) as u64;
        mem.write_guest(sp, bytes)
            .map_err(|_| "failed to write envp string")?;
        mem.write_guest(sp + bytes.len() as u64, &[0])
            .map_err(|_| "failed to write envp NUL")?;
        env_vas.push(sp);
    }
    env_vas.reverse();

    let mut arg_vas = Vec::with_capacity(argv.len());
    for &s in argv.iter().rev() {
        let bytes = s.as_bytes();
        sp -= (bytes.len() + 1) as u64;
        mem.write_guest(sp, bytes)
            .map_err(|_| "failed to write argv string")?;
        mem.write_guest(sp + bytes.len() as u64, &[0])
            .map_err(|_| "failed to write argv NUL")?;
        arg_vas.push(sp);
    }
    arg_vas.reverse();

    // `AT_EXECFN` points to `argv[0]` on the stack (or fallback `"/guest\0"`).
    let execfn_va = if let Some(&va0) = arg_vas.first() {
        va0
    } else {
        let fallback = b"/guest\0";
        sp -= fallback.len() as u64;
        mem.write_guest(sp, fallback)
            .map_err(|_| "failed to write AT_EXECFN fallback")?;
        sp
    };

    // 4. Build auxiliary vector entries.
    let auxv = build_auxv_entries(&AuxvInput {
        phdr_va,
        phent,
        phnum,
        interp_base,
        main_entry,
        hwcap: cairn::std::sys::hwcap(),
        platform_va,
        random_va,
        execfn_va,
    });

    // Total u64 words placed below the string area:
    //   1 (argc) + argv.len() + 1 (NULL) + envp.len() + 1 (NULL) + auxv.len() * 2
    let total_words = 1 + arg_vas.len() + 1 + env_vas.len() + 1 + auxv.len() * 2;
    let total_bytes = (total_words as u64) * 8;

    // Ensure final `initial_sp` is strictly 16-byte aligned (required by aarch64, x86_64, riscv64).
    sp = align_down(sp, 16);
    sp = align_down(sp.saturating_sub(total_bytes), 16);
    let initial_sp = sp;

    let mut cursor = initial_sp;
    mem.write_guest_u64(cursor, arg_vas.len() as u64)
        .map_err(|_| "failed to write argc")?;
    cursor += 8;

    for va in &arg_vas {
        mem.write_guest_u64(cursor, *va)
            .map_err(|_| "failed to write argv ptr")?;
        cursor += 8;
    }
    mem.write_guest_u64(cursor, 0)
        .map_err(|_| "failed to write argv NULL")?;
    cursor += 8;

    for va in &env_vas {
        mem.write_guest_u64(cursor, *va)
            .map_err(|_| "failed to write envp ptr")?;
        cursor += 8;
    }
    mem.write_guest_u64(cursor, 0)
        .map_err(|_| "failed to write envp NULL")?;
    cursor += 8;

    for (k, v) in auxv {
        mem.write_guest_u64(cursor, k)
            .map_err(|_| "failed to write auxv key")?;
        cursor += 8;
        mem.write_guest_u64(cursor, v)
            .map_err(|_| "failed to write auxv val")?;
        cursor += 8;
    }

    Ok(initial_sp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_elf(
        e_type: u16,
        e_machine: u16,
        e_entry: u64,
        interp_path: Option<&[u8]>,
        pt_load_vaddr: u64,
        pt_load_flags: u32,
    ) -> Vec<u8> {
        let phnum: u16 = if interp_path.is_some() { 3 } else { 2 };
        let phoff: u64 = 64;
        let phentsize: u16 = 56;
        let interp_off: u64 = phoff + (phnum as u64) * (phentsize as u64);
        let interp_len = interp_path.map_or(0, |b| b.len());

        let total_len = (interp_off as usize + interp_len).max(0x200);
        let mut buf = alloc::vec![0u8; total_len];

        // ELF64 header
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf[24..32].copy_from_slice(&e_entry.to_le_bytes());
        buf[32..40].copy_from_slice(&phoff.to_le_bytes());
        buf[54..56].copy_from_slice(&phentsize.to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());

        let write_phdr = |buf: &mut [u8],
                          idx: usize,
                          p_type: u32,
                          p_flags: u32,
                          p_offset: u64,
                          p_vaddr: u64,
                          p_filesz: u64,
                          p_memsz: u64| {
            let o = phoff as usize + idx * (phentsize as usize);
            buf[o..o + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[o + 4..o + 8].copy_from_slice(&p_flags.to_le_bytes());
            buf[o + 8..o + 16].copy_from_slice(&p_offset.to_le_bytes());
            buf[o + 16..o + 24].copy_from_slice(&p_vaddr.to_le_bytes());
            buf[o + 32..o + 40].copy_from_slice(&p_filesz.to_le_bytes());
            buf[o + 40..o + 48].copy_from_slice(&p_memsz.to_le_bytes());
        };

        // 0: PT_PHDR
        write_phdr(
            &mut buf,
            0,
            PT_PHDR,
            PF_R,
            phoff,
            pt_load_vaddr + phoff,
            (phnum as u64) * (phentsize as u64),
            (phnum as u64) * (phentsize as u64),
        );
        // 1: PT_LOAD covering headers & code
        write_phdr(
            &mut buf,
            1,
            PT_LOAD,
            pt_load_flags,
            0,
            pt_load_vaddr,
            total_len as u64,
            total_len as u64,
        );
        // 2: Optional PT_INTERP
        if let Some(ip) = interp_path {
            buf[interp_off as usize..interp_off as usize + ip.len()].copy_from_slice(ip);
            write_phdr(
                &mut buf,
                2,
                PT_INTERP,
                PF_R,
                interp_off,
                pt_load_vaddr + interp_off,
                ip.len() as u64,
                ip.len() as u64,
            );
        }
        buf
    }

    #[test]
    fn parses_pt_interp_for_glibc_and_musl_arches() {
        for &(mach, interp, expected) in &[
            (
                EM_AARCH64,
                &b"/lib/ld-linux-aarch64.so.1\0"[..],
                "/lib/ld-linux-aarch64.so.1",
            ),
            (
                EM_X86_64,
                &b"/lib64/ld-linux-x86-64.so.2\0\0"[..],
                "/lib64/ld-linux-x86-64.so.2",
            ),
            (
                EM_RISCV,
                &b"/lib/ld-linux-riscv64-lp64d.so.1\0"[..],
                "/lib/ld-linux-riscv64-lp64d.so.1",
            ),
            (
                EM_AARCH64,
                &b"/lib/ld-musl-aarch64.so.1\0"[..],
                "/lib/ld-musl-aarch64.so.1",
            ),
        ] {
            let elf = build_synthetic_elf(ET_DYN, mach, 0x1050, Some(interp), 0, PF_R | PF_X);
            let parsed = ParsedElf::parse(&elf, mach).expect("parse dynamic PIE ELF");
            assert_eq!(parsed.interp.as_deref(), Some(expected));
            assert_eq!(parsed.load_bias(false), MAIN_PIE_LOAD_BIAS);
            assert_eq!(parsed.load_bias(true), INTERP_LOAD_BIAS);
            assert_eq!(parsed.runtime_phdr_va(MAIN_PIE_LOAD_BIAS), MAIN_PIE_LOAD_BIAS + 64);
        }
    }

    #[test]
    fn static_exec_has_zero_bias_and_no_interp() {
        let elf = build_synthetic_elf(ET_EXEC, EM_X86_64, 0x401000, None, 0x400000, PF_R | PF_X);
        let parsed = ParsedElf::parse(&elf, EM_X86_64).expect("parse static ET_EXEC");
        assert!(parsed.interp.is_none());
        assert_eq!(parsed.load_bias(false), 0);
        assert_eq!(parsed.runtime_phdr_va(0), 0x400040);
    }

    #[test]
    fn dynamic_elf_auxv_contains_all_required_entries() {
        let aux = build_auxv_entries(&AuxvInput {
            phdr_va: MAIN_PIE_LOAD_BIAS + 64,
            phent: 56,
            phnum: 9,
            interp_base: INTERP_LOAD_BIAS,
            main_entry: MAIN_PIE_LOAD_BIAS + 0x1080,
            hwcap: 0xDEAD,
            platform_va: 0x7EFF_FFE0,
            random_va: 0x7EFF_FFF0,
            execfn_va: 0x7EFF_FFC0,
        });
        let find = |k: u64| aux.iter().find(|&&(ak, _)| ak == k).map(|&(_, v)| v);
        assert_eq!(find(AT_PHDR), Some(MAIN_PIE_LOAD_BIAS + 64));
        assert_eq!(find(AT_PHENT), Some(56));
        assert_eq!(find(AT_PHNUM), Some(9));
        assert_eq!(find(AT_PAGESZ), Some(PAGE_SIZE as u64));
        assert_eq!(find(AT_BASE), Some(INTERP_LOAD_BIAS));
        assert_eq!(find(AT_ENTRY), Some(MAIN_PIE_LOAD_BIAS + 0x1080));
        assert_eq!(find(AT_FLAGS), Some(0));
        assert_eq!(find(AT_UID), Some(0));
        assert_eq!(find(AT_EUID), Some(0));
        assert_eq!(find(AT_GID), Some(0));
        assert_eq!(find(AT_EGID), Some(0));
        assert_eq!(find(AT_SECURE), Some(0));
        assert_eq!(find(AT_HWCAP), Some(0xDEAD));
        assert_eq!(find(AT_HWCAP2), Some(0));
        assert_eq!(find(AT_PLATFORM), Some(0x7EFF_FFE0));
        assert_eq!(find(AT_RANDOM), Some(0x7EFF_FFF0));
        assert_eq!(find(AT_EXECFN), Some(0x7EFF_FFC0));
        assert_eq!(aux.last(), Some(&(AT_NULL, 0)));
    }

    #[test]
    fn platform_names_match_linux_abi() {
        assert_eq!(platform_name_for_machine(EM_AARCH64), "aarch64");
        assert_eq!(platform_name_for_machine(EM_X86_64), "x86_64");
        assert_eq!(platform_name_for_machine(EM_RISCV), "riscv64");
    }

    #[test]
    fn rejects_empty_pt_interp_and_arch_mismatch() {
        let bad_interp = build_synthetic_elf(ET_DYN, EM_AARCH64, 0x1000, Some(b"\0"), 0, PF_R | PF_X);
        assert!(ParsedElf::parse(&bad_interp, EM_AARCH64).is_err());

        let wrong_arch = build_synthetic_elf(ET_EXEC, EM_X86_64, 0x401000, None, 0x400000, PF_R | PF_X);
        assert!(ParsedElf::parse(&wrong_arch, EM_AARCH64).is_err());
    }
}
