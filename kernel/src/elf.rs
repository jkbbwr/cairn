//! Minimal ELF64 `PT_LOAD` + `ET_DYN` PIE loader for isolated userspace Domains
//! (strict W^X mapping with direct HHDM `R_*_RELATIVE` relocation patching).

use alloc::vec::Vec;
use cairn_abi::errno;

use crate::arch::MapFlags;
use crate::arch::vspace::VSpace;
use crate::mm::frame::{self, PAGE_SIZE, PhysAddr};

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;

const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;
const PF_R: u32 = 1 << 2;

const DT_NULL: i64 = 0;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;

const R_NONE: u32 = 0;
const R_RISCV_RELATIVE: u32 = 3;
const R_X86_64_RELATIVE: u32 = 8;
const R_AARCH64_RELATIVE: u32 = 1027;

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Dyn {
    d_tag: i64,
    d_val: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

/// Maps an unrelocated ELF virtual address range `[va, va + len)` back to its file offset
/// inside `elf_bytes` by searching all `PT_LOAD` program headers.
fn vaddr_to_file_offset(
    elf_bytes: &[u8],
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    va: u64,
    len: u64,
) -> Result<usize, i64> {
    let va_end = va.checked_add(len).ok_or(errno::ERR_INVAL)?;
    for i in 0..phnum {
        let off = phoff
            .checked_add(i.checked_mul(phentsize).ok_or(errno::ERR_INVAL)?)
            .ok_or(errno::ERR_INVAL)?;
        let phdr =
            unsafe { core::ptr::read_unaligned(elf_bytes.as_ptr().add(off) as *const Elf64Phdr) };
        if phdr.p_type != PT_LOAD || phdr.p_filesz == 0 {
            continue;
        }
        let seg_file_end = phdr
            .p_vaddr
            .checked_add(phdr.p_filesz)
            .ok_or(errno::ERR_INVAL)?;
        if va >= phdr.p_vaddr && va_end <= seg_file_end {
            let delta = va - phdr.p_vaddr;
            let file_off = phdr
                .p_offset
                .checked_add(delta)
                .ok_or(errno::ERR_INVAL)? as usize;
            let file_end = file_off
                .checked_add(len as usize)
                .ok_or(errno::ERR_INVAL)?;
            if file_end > elf_bytes.len() {
                return Err(errno::ERR_INVAL);
            }
            return Ok(file_off);
        }
    }
    Err(errno::ERR_INVAL)
}

/// Validates that an 8-byte relocation target `[r_offset, r_offset + 8)` lies within at least
/// one non-executable `PT_LOAD` segment and does NOT overlap ANY executable (`PF_X`) segment,
/// so executable text pages are never patched even across overlapping `PT_LOAD` headers.
fn validate_rela_target(
    elf_bytes: &[u8],
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    r_offset: u64,
) -> Result<(), i64> {
    let r_end = r_offset.checked_add(8).ok_or(errno::ERR_INVAL)?;
    let mut covered = false;
    for i in 0..phnum {
        let off = phoff
            .checked_add(i.checked_mul(phentsize).ok_or(errno::ERR_INVAL)?)
            .ok_or(errno::ERR_INVAL)?;
        let phdr =
            unsafe { core::ptr::read_unaligned(elf_bytes.as_ptr().add(off) as *const Elf64Phdr) };
        if phdr.p_type != PT_LOAD || phdr.p_memsz == 0 {
            continue;
        }
        let seg_end = phdr
            .p_vaddr
            .checked_add(phdr.p_memsz)
            .ok_or(errno::ERR_INVAL)?;
        let overlaps = r_offset < seg_end && r_end > phdr.p_vaddr;
        if overlaps && (phdr.p_flags & PF_X) != 0 {
            return Err(errno::ERR_PERM);
        }
        if r_offset >= phdr.p_vaddr && r_end <= seg_end {
            covered = true;
        }
    }
    if covered { Ok(()) } else { Err(errno::ERR_INVAL) }
}

/// Writes `src` bytes directly into the physical page(s) mapped at `va` inside `vspace`
/// via the HHDM, handling arbitrary alignment and page-boundary crossings without relaxing
/// user page-table W^X permissions.
fn write_mapped_bytes(vspace: &VSpace, mut va: u64, mut src: &[u8]) -> Result<(), i64> {
    while !src.is_empty() {
        let pa = vspace.translate(va).ok_or(errno::ERR_INVAL)?;
        let page_off = (va as usize) & (PAGE_SIZE - 1);
        let chunk = src.len().min(PAGE_SIZE - page_off);
        let dst = frame::phys_to_virt(pa);
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst, chunk);
        }
        va = va.checked_add(chunk as u64).ok_or(errno::ERR_INVAL)?;
        src = &src[chunk..];
    }
    Ok(())
}

/// Loads all `PT_LOAD` segments from `elf_bytes` into `vspace` with strict W^X permissions,
/// applies `DT_RELA` `R_*_RELATIVE` relocations for `ET_DYN` PIE images at `pie_load_bias`,
/// and returns the relocated user entry point virtual address.
pub fn load_elf64(
    vspace: &mut VSpace,
    elf_bytes: &[u8],
    pie_load_bias: u64,
    owned_frames: &mut Vec<PhysAddr>,
) -> Result<u64, i64> {
    if elf_bytes.len() < core::mem::size_of::<Elf64Ehdr>() {
        return Err(errno::ERR_INVAL);
    }
    let ehdr = unsafe { core::ptr::read_unaligned(elf_bytes.as_ptr() as *const Elf64Ehdr) };
    if ehdr.e_ident[0..4] != ELF_MAGIC || ehdr.e_ident[4] != ELFCLASS64 {
        return Err(errno::ERR_INVAL);
    }
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_EM: u16 = 183; // EM_AARCH64
    #[cfg(target_arch = "x86_64")]
    const EXPECTED_EM: u16 = 62; // EM_X86_64
    #[cfg(target_arch = "riscv64")]
    const EXPECTED_EM: u16 = 243; // EM_RISCV
    if ehdr.e_machine != EXPECTED_EM {
        return Err(errno::ERR_INVAL);
    }

    let page_mask = (PAGE_SIZE as u64) - 1;
    let bias = match ehdr.e_type {
        ET_EXEC => 0,
        ET_DYN => {
            if pie_load_bias == 0 || (pie_load_bias & page_mask) != 0 {
                return Err(errno::ERR_INVAL);
            }
            pie_load_bias
        }
        _ => return Err(errno::ERR_INVAL),
    };

    let phoff = ehdr.e_phoff as usize;
    let phentsize = ehdr.e_phentsize as usize;
    let phnum = ehdr.e_phnum as usize;
    if phentsize < core::mem::size_of::<Elf64Phdr>() {
        return Err(errno::ERR_INVAL);
    }

    let mut dynamic_phdr: Option<Elf64Phdr> = None;

    for i in 0..phnum {
        let off = phoff
            .checked_add(i.checked_mul(phentsize).ok_or(errno::ERR_INVAL)?)
            .ok_or(errno::ERR_INVAL)?;
        let phdr_end = off
            .checked_add(core::mem::size_of::<Elf64Phdr>())
            .ok_or(errno::ERR_INVAL)?;
        if phdr_end > elf_bytes.len() {
            return Err(errno::ERR_INVAL);
        }
        let phdr =
            unsafe { core::ptr::read_unaligned(elf_bytes.as_ptr().add(off) as *const Elf64Phdr) };
        if phdr.p_type == PT_DYNAMIC {
            dynamic_phdr = Some(phdr);
            continue;
        }
        if phdr.p_type != PT_LOAD || phdr.p_memsz == 0 {
            continue;
        }
        if phdr.p_filesz > phdr.p_memsz {
            return Err(errno::ERR_INVAL);
        }
        let file_end = (phdr.p_offset as usize)
            .checked_add(phdr.p_filesz as usize)
            .ok_or(errno::ERR_INVAL)?;
        if file_end > elf_bytes.len() {
            return Err(errno::ERR_INVAL);
        }

        // Enforce strict W^X for user segments.
        let mut flags = MapFlags::USER;
        if (phdr.p_flags & PF_R) != 0 {
            flags |= MapFlags::READ;
        }
        if (phdr.p_flags & PF_W) != 0 {
            flags |= MapFlags::WRITE;
        }
        if (phdr.p_flags & PF_X) != 0 {
            flags |= MapFlags::EXEC;
        }
        if flags.contains(MapFlags::WRITE) && flags.contains(MapFlags::EXEC) {
            return Err(errno::ERR_PERM);
        }

        let biased_vaddr = phdr.p_vaddr.checked_add(bias).ok_or(errno::ERR_INVAL)?;
        let seg_vaddr_end = biased_vaddr
            .checked_add(phdr.p_memsz)
            .ok_or(errno::ERR_INVAL)?;
        let seg_start = biased_vaddr & !page_mask;
        let seg_end = seg_vaddr_end
            .checked_add(page_mask)
            .ok_or(errno::ERR_INVAL)?
            & !page_mask;

        let file_va_start = biased_vaddr;
        let file_va_end = biased_vaddr
            .checked_add(phdr.p_filesz)
            .ok_or(errno::ERR_INVAL)?;

        let mut va = seg_start;
        while va < seg_end {
            // Never allow a PT_LOAD segment to silently clobber an already-mapped page
            // (overlapping PT_LOAD segments, user stack, bootstrap page, or SystemRing).
            if vspace.translate(va).is_some() {
                return Err(errno::ERR_BUSY);
            }
            let page_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
            let page_ptr = frame::phys_to_virt(page_pa);

            // Copy overlapping initialized file bytes (allocated frames are already zeroed for .bss).
            let page_va_end = va + PAGE_SIZE as u64;
            let copy_start = va.max(file_va_start);
            let copy_end = page_va_end.min(file_va_end);
            if copy_start < copy_end {
                let dst_off = (copy_start - va) as usize;
                let src_off = (phdr.p_offset + (copy_start - file_va_start)) as usize;
                let count = (copy_end - copy_start) as usize;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        elf_bytes.as_ptr().add(src_off),
                        page_ptr.add(dst_off),
                        count,
                    );
                }
            }

            if let Err(e) = vspace.map_page(va, page_pa, flags) {
                frame::free_frame(page_pa);
                return Err(e);
            }
            owned_frames.push(page_pa);
            va += PAGE_SIZE as u64;
        }
    }

    // Apply DT_RELA relative relocations if PT_DYNAMIC is present.
    if let Some(dyn_phdr) = dynamic_phdr {
        let dyn_off = dyn_phdr.p_offset as usize;
        let dyn_sz = dyn_phdr.p_filesz as usize;
        let dyn_end = dyn_off.checked_add(dyn_sz).ok_or(errno::ERR_INVAL)?;
        if dyn_end > elf_bytes.len() {
            return Err(errno::ERR_INVAL);
        }

        let mut rela_vaddr: Option<u64> = None;
        let mut rela_sz: u64 = 0;
        let mut rela_ent: u64 = core::mem::size_of::<Elf64Rela>() as u64;

        let dyn_step = core::mem::size_of::<Elf64Dyn>();
        let mut pos = dyn_off;
        while pos + dyn_step <= dyn_end {
            let entry =
                unsafe { core::ptr::read_unaligned(elf_bytes.as_ptr().add(pos) as *const Elf64Dyn) };
            match entry.d_tag {
                DT_NULL => break,
                DT_RELA => rela_vaddr = Some(entry.d_val),
                DT_RELASZ => rela_sz = entry.d_val,
                DT_RELAENT => rela_ent = entry.d_val,
                _ => {}
            }
            pos += dyn_step;
        }

        if rela_sz > 0 {
            let min_ent = core::mem::size_of::<Elf64Rela>() as u64;
            if rela_ent < min_ent || (rela_sz % rela_ent) != 0 {
                return Err(errno::ERR_INVAL);
            }
            let rela_va = rela_vaddr.ok_or(errno::ERR_INVAL)?;
            let rela_file_off =
                vaddr_to_file_offset(elf_bytes, phoff, phentsize, phnum, rela_va, rela_sz)?;

            let count = (rela_sz / rela_ent) as usize;
            let stride = rela_ent as usize;
            for i in 0..count {
                let entry_off = rela_file_off
                    .checked_add(i.checked_mul(stride).ok_or(errno::ERR_INVAL)?)
                    .ok_or(errno::ERR_INVAL)?;
                let rela = unsafe {
                    core::ptr::read_unaligned(elf_bytes.as_ptr().add(entry_off) as *const Elf64Rela)
                };
                let r_type = (rela.r_info & 0xFFFF_FFFF) as u32;
                match r_type {
                    R_NONE => continue,
                    R_AARCH64_RELATIVE | R_X86_64_RELATIVE | R_RISCV_RELATIVE => {
                        validate_rela_target(elf_bytes, phoff, phentsize, phnum, rela.r_offset)?;
                        let target_va = rela.r_offset.checked_add(bias).ok_or(errno::ERR_INVAL)?;
                        let relocated = bias.wrapping_add(rela.r_addend as u64);
                        write_mapped_bytes(vspace, target_va, &relocated.to_le_bytes())?;
                    }
                    _ => return Err(errno::ERR_INVAL),
                }
            }
        }
    }

    let entry = ehdr.e_entry.checked_add(bias).ok_or(errno::ERR_INVAL)?;
    if entry < PAGE_SIZE as u64 || entry >= 0x0000_003F_FFFF_F000 {
        return Err(errno::ERR_INVAL);
    }
    Ok(entry)
}
