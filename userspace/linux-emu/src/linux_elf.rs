//! Unmodified static Linux ELF64 (`ET_EXEC` / `ET_DYN`) loader and System V initial stack builder.
//!
//! Parses standard static Linux ELF64 binaries (e.g. `zig cc -target <arch>-linux-musl -static`),
//! enforces strict W^X across all `PT_LOAD` segments, applies `R_*_RELATIVE` relocations for PIE
//! (`ET_DYN`) images, and constructs a compliant Linux System V initial stack (`argc`, `argv[]`,
//! `NULL`, `envp[]`, `NULL`, `auxv[]` including `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`,
//! `AT_ENTRY`, `AT_UID`/`AT_EUID`/`AT_GID`/`AT_EGID`, `AT_RANDOM`, and `AT_NULL`).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use cairn_abi::{Cqe, PAGE_SIZE, cap_rights};

use crate::guest_mem::{GUEST_STACK_TOP, GuestMem, align_down, align_up};

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

#[allow(dead_code)]
const EM_X86_64: u16 = 62;
#[allow(dead_code)]
const EM_AARCH64: u16 = 183;
#[allow(dead_code)]
const EM_RISCV: u16 = 243;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;

const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;
const PF_R: u32 = 1 << 2;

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

const PIE_LOAD_BIAS: u64 = 0x0000_0000_2000_0000;

// Linux System V ELF auxiliary vector (`auxv`) keys.
const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;

#[derive(Clone, Copy, Debug)]
pub struct LoadedLinuxElf {
    pub entry_va: u64,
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
const fn host_elf_machine() -> u16 {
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

#[derive(Clone, Copy)]
struct Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
}

#[derive(Clone, Copy)]
struct RelaEntry {
    r_offset: u64,
    r_type: u32,
    r_addend: i64,
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Load a static Linux ELF64 binary into `mem` and build its System V initial stack.
pub fn load_linux_elf(
    mem: &mut GuestMem,
    elf_bytes: &[u8],
    argv: &[&str],
    envp: &[&str],
    pending: &mut VecDeque<Cqe>,
) -> Result<LoadedLinuxElf, &'static str> {
    if elf_bytes.len() < 64 || elf_bytes[0..4] != ELF_MAGIC {
        return Err("invalid ELF64 magic");
    }
    if elf_bytes[4] != ELFCLASS64 || elf_bytes[5] != ELFDATA2LSB {
        return Err("unsupported ELF class or endianness (expected ELF64 little-endian)");
    }

    let e_type = read_u16_le(elf_bytes, 16)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err("unsupported ELF type (expected static ET_EXEC or PIE ET_DYN)");
    }

    let e_machine = read_u16_le(elf_bytes, 18)?;
    let expected_machine = host_elf_machine();
    if expected_machine != 0 && e_machine != expected_machine {
        return Err("ELF architecture mismatch for this CPU");
    }

    let e_entry = read_u64_le(elf_bytes, 24)?;
    let e_phoff = read_u64_le(elf_bytes, 32)?;
    let e_phentsize = read_u16_le(elf_bytes, 54)? as usize;
    let e_phnum = read_u16_le(elf_bytes, 56)? as usize;

    if e_phnum == 0 || e_phentsize < 56 {
        return Err("missing ELF program headers");
    }

    let load_bias: u64 = if e_type == ET_DYN { PIE_LOAD_BIAS } else { 0 };

    let mut phdrs = Vec::with_capacity(e_phnum);
    let mut pt_phdr_va: Option<u64> = None;
    let mut dynamic_phdr: Option<Phdr> = None;

    for i in 0..e_phnum {
        let off = (e_phoff as usize)
            .checked_add(i.checked_mul(e_phentsize).ok_or("phdr offset overflow")?)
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
            return Err("dynamically linked ELF (PT_INTERP) is unsupported; build with -static");
        }
        if ph.p_type == PT_PHDR {
            pt_phdr_va = Some(ph.p_vaddr.wrapping_add(load_bias));
        }
        if ph.p_type == PT_DYNAMIC {
            dynamic_phdr = Some(ph);
        }
        phdrs.push(ph);
    }

    // Collect `R_*_RELATIVE` relocations if loading a static PIE (`ET_DYN`).
    let mut relas: Vec<RelaEntry> = Vec::new();
    if e_type == ET_DYN {
        if let Some(dyn_ph) = dynamic_phdr {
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
                // Translate `rela_vaddr` back to file offset using covering `PT_LOAD`.
                if let Some(file_off) = phdrs.iter().find_map(|p| {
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
                            return Err("unsupported PIE relocation type");
                        }
                        relas.push(RelaEntry {
                            r_offset,
                            r_type,
                            r_addend,
                        });
                    }
                }
            }
        }
    }

    // Load all `PT_LOAD` segments with strict W^X enforcement.
    let mut loaded_any = false;
    let mut max_vaddr_end = 0u64;
    let mut computed_phdr_va: Option<u64> = None;

    for ph in &phdrs {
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
        let seg_off_in_map = (seg_vaddr - page_start) as usize;

        if computed_phdr_va.is_none()
            && e_phoff >= ph.p_offset
            && e_phoff < ph.p_offset.saturating_add(ph.p_filesz)
        {
            computed_phdr_va = Some(seg_vaddr + (e_phoff - ph.p_offset));
        }

        let file_slice = &elf_bytes[file_start..file_end];
        let relas_ref = &relas;

        if mem.overlaps(page_start, map_len) {
            // Segment shares a boundary page with an earlier PT_LOAD; copy bytes directly
            // into already-mapped mirror memory (zero-padded region already allocated).
            mem.write_guest(seg_vaddr, file_slice)
                .map_err(|_| "failed to copy overlapping PT_LOAD data")?;
        } else {
            mem.alloc_and_map_with_init(
                page_start,
                map_len,
                rights,
                pending,
                |chunk_off, host_buf| {
                    let chunk_end = chunk_off + host_buf.len();
                    let data_start = seg_off_in_map;
                    let data_end = seg_off_in_map + file_slice.len();
                    if data_start < chunk_end && data_end > chunk_off {
                        let copy_start = data_start.max(chunk_off);
                        let copy_end = data_end.min(chunk_end);
                        let dst_off = copy_start - chunk_off;
                        let src_off = copy_start - data_start;
                        let len = copy_end - copy_start;
                        host_buf[dst_off..dst_off + len]
                            .copy_from_slice(&file_slice[src_off..src_off + len]);
                    }
                    // Apply PIE `R_*_RELATIVE` relocations targeting this chunk before RX map.
                    if load_bias != 0 {
                        let chunk_va_start = page_start + chunk_off as u64;
                        let chunk_va_end = chunk_va_start + host_buf.len() as u64;
                        for rel in relas_ref {
                            if rel.r_type == R_NONE {
                                continue;
                            }
                            let target_va = load_bias.wrapping_add(rel.r_offset);
                            if target_va >= chunk_va_start && target_va + 8 <= chunk_va_end {
                                let dst_off = (target_va - chunk_va_start) as usize;
                                let patched = (load_bias as i64).wrapping_add(rel.r_addend) as u64;
                                host_buf[dst_off..dst_off + 8]
                                    .copy_from_slice(&patched.to_le_bytes());
                            }
                        }
                    }
                },
            )
            .map_err(|_| "failed to allocate/map guest PT_LOAD segment")?;
        }

        if page_end > max_vaddr_end {
            max_vaddr_end = page_end;
        }
        loaded_any = true;
    }

    if !loaded_any {
        return Err("ELF contains no PT_LOAD segments");
    }

    let brk_start = align_up(max_vaddr_end, PAGE_SIZE as u64).ok_or("brk overflow")?;
    mem.init_brk(brk_start);

    // Allocate initial Linux stack and populate System V `argc`/`argv`/`envp`/`auxv`.
    mem.alloc_initial_stack(pending)
        .map_err(|_| "failed to allocate guest Linux stack")?;

    let entry_va = e_entry.wrapping_add(load_bias);
    let phdr_va = pt_phdr_va.or(computed_phdr_va).unwrap_or(0);

    let initial_sp = build_linux_initial_stack(
        mem,
        GUEST_STACK_TOP,
        argv,
        envp,
        phdr_va,
        e_phentsize as u64,
        e_phnum as u64,
        entry_va,
    )?;

    Ok(LoadedLinuxElf {
        entry_va,
        initial_sp,
        brk_start,
        phdr_va,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_linux_initial_stack(
    mem: &GuestMem,
    stack_top: u64,
    argv: &[&str],
    envp: &[&str],
    phdr_va: u64,
    phent: u64,
    phnum: u64,
    entry_va: u64,
) -> Result<u64, &'static str> {
    let mut sp = stack_top;

    // 1. Place 16 bytes of entropy at top of stack for `AT_RANDOM`.
    sp -= 16;
    let seed = cairn::std::time::now_ns() ^ entry_va ^ stack_top;
    let r0 = splitmix64(seed);
    let r1 = splitmix64(r0);
    let mut random_bytes = [0u8; 16];
    random_bytes[0..8].copy_from_slice(&r0.to_le_bytes());
    random_bytes[8..16].copy_from_slice(&r1.to_le_bytes());
    mem.write_guest(sp, &random_bytes)
        .map_err(|_| "failed to write AT_RANDOM bytes")?;
    let random_va = sp;

    // 2. Push NUL-terminated `envp` strings, then `argv` strings.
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

    // 3. Build auxiliary vector entries.
    let auxv: [(u64, u64); 15] = [
        (AT_PHDR, phdr_va),
        (AT_PHENT, phent),
        (AT_PHNUM, phnum),
        (AT_PAGESZ, PAGE_SIZE as u64),
        (AT_BASE, 0),
        (AT_FLAGS, 0),
        (AT_ENTRY, entry_va),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_RANDOM, random_va),
        (AT_NULL, 0),
    ];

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
