//! Minimal ELF64 `PT_LOAD` loader for isolated userspace Domains (strict W^X mapping).

use cairn_abi::errno;

use crate::arch::MapFlags;
use crate::arch::vspace::VSpace;
use crate::mm::frame::{self, PAGE_SIZE};

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;
const PF_R: u32 = 1 << 2;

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

/// Loads all `PT_LOAD` segments from `elf_bytes` into `vspace` with strict W^X permissions
/// and returns the user entry point virtual address (`e_entry`).
pub fn load_elf64(vspace: &mut VSpace, elf_bytes: &[u8]) -> Result<u64, i64> {
    if elf_bytes.len() < core::mem::size_of::<Elf64Ehdr>() {
        return Err(errno::ERR_INVAL);
    }
    let ehdr = unsafe { core::ptr::read_unaligned(elf_bytes.as_ptr() as *const Elf64Ehdr) };
    if ehdr.e_ident[0..4] != ELF_MAGIC || ehdr.e_ident[4] != ELFCLASS64 {
        return Err(errno::ERR_INVAL);
    }

    let phoff = ehdr.e_phoff as usize;
    let phentsize = ehdr.e_phentsize as usize;
    let phnum = ehdr.e_phnum as usize;
    if phentsize < core::mem::size_of::<Elf64Phdr>() {
        return Err(errno::ERR_INVAL);
    }

    for i in 0..phnum {
        let off = phoff
            .checked_add(i.checked_mul(phentsize).ok_or(errno::ERR_INVAL)?)
            .ok_or(errno::ERR_INVAL)?;
        if off + core::mem::size_of::<Elf64Phdr>() > elf_bytes.len() {
            return Err(errno::ERR_INVAL);
        }
        let phdr =
            unsafe { core::ptr::read_unaligned(elf_bytes.as_ptr().add(off) as *const Elf64Phdr) };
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

        let seg_start = phdr.p_vaddr & !((PAGE_SIZE as u64) - 1);
        let seg_end = (phdr.p_vaddr + phdr.p_memsz + (PAGE_SIZE as u64) - 1)
            & !((PAGE_SIZE as u64) - 1);

        let mut va = seg_start;
        while va < seg_end {
            let page_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
            let page_ptr = frame::phys_to_virt(page_pa);

            // Copy overlapping initialized file bytes (allocated frames are already zeroed for .bss).
            let page_va_end = va + PAGE_SIZE as u64;
            let file_va_start = phdr.p_vaddr;
            let file_va_end = phdr.p_vaddr + phdr.p_filesz;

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

            vspace.map_page(va, page_pa, flags)?;
            va += PAGE_SIZE as u64;
        }
    }

    Ok(ehdr.e_entry)
}
