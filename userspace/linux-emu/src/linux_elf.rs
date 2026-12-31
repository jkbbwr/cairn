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

use cairn_abi::{Cqe, PAGE_SIZE, cap_rights, hwcap as cairn_hwcap};

use crate::guest_mem::{
    GUEST_STACK_TOP, GUEST_VDSO_VA, GuestMem, INTERP_LOAD_BIAS, MAIN_PIE_LOAD_BIAS, PROT_EXEC,
    PROT_READ, PROT_WRITE, align_down, align_up,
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
pub const AT_SYSINFO_EHDR: u64 = 33;

/// Builds a minimal, spec-compliant 1-page (4 KiB) AArch64 ELF64 `ET_DYN` Linux vDSO exporting
/// `__kernel_clock_gettime` (`LINUX_2.6.39`) so static/dynamic Linux musl/glibc guests execute
/// `clock_gettime(CLOCK_MONOTONIC{,_RAW,_COARSE}|CLOCK_BOOTTIME)` directly in EL0 with zero
/// `linux-emu` trap overhead (falling back to `svc #0` for `CLOCK_REALTIME` and unknown clocks).
#[allow(dead_code)]
pub fn build_aarch64_vdso_page(cnt_mult_shift32: u64) -> [u8; PAGE_SIZE] {
    // Layout inside the single 4 KiB RX page (all p_vaddr == p_offset so load bias == vdso_va):
    //   0x000..0x040: Elf64_Ehdr (64 B)
    //   0x040..0x0B0: 2 x Elf64_Phdr (PT_LOAD + PT_DYNAMIC, 112 B)
    //   0x100..0x190: Elf64_Dyn table (9 entries x 16 B = 144 B)
    //   0x200..0x218: SysV DT_HASH (nbucket=1, nchain=2, bucket[0]=1, chain[0]=0, chain[1]=0)
    //   0x240..0x270: Elf64_Sym[2] (STN_UNDEF + __kernel_clock_gettime, 48 B)
    //   0x280..0x284: DT_VERSYM u16[2] ([0, 2])
    //   0x290..0x2AC: DT_VERDEF (Verdef 20 B + Verdaux 8 B)
    //   0x300..0x330: DT_STRTAB ("\0__kernel_clock_gettime\0LINUX_2.6.39\0")
    //   0x400..0x470: __kernel_clock_gettime machine code + literal pool (112 B)
    const OFF_PHDR: usize = 0x040;
    const OFF_DYN: usize = 0x100;
    const OFF_HASH: usize = 0x200;
    const OFF_SYMTAB: usize = 0x240;
    const OFF_VERSYM: usize = 0x280;
    const OFF_VERDEF: usize = 0x290;
    const OFF_STRTAB: usize = 0x300;
    const OFF_CODE: usize = 0x400;

    let mut page = [0u8; PAGE_SIZE];
    let put_u16 = |buf: &mut [u8], off: usize, v: u16| {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };
    let put_u32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let put_u64 = |buf: &mut [u8], off: usize, v: u64| {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    };

    // 1. Elf64_Ehdr
    page[0..4].copy_from_slice(&ELF_MAGIC);
    page[4] = ELFCLASS64;
    page[5] = ELFDATA2LSB;
    page[6] = 1; // EV_CURRENT
    put_u16(&mut page, 16, ET_DYN);
    put_u16(&mut page, 18, EM_AARCH64);
    put_u32(&mut page, 20, 1); // EV_CURRENT
    put_u64(&mut page, 24, OFF_CODE as u64); // e_entry
    put_u64(&mut page, 32, OFF_PHDR as u64); // e_phoff
    put_u16(&mut page, 52, 64); // e_ehsize
    put_u16(&mut page, 54, 56); // e_phentsize
    put_u16(&mut page, 56, 2); // e_phnum

    // 2. Phdr[0]: PT_LOAD covering full 4 KiB page (PF_R | PF_X)
    put_u32(&mut page, OFF_PHDR, PT_LOAD);
    put_u32(&mut page, OFF_PHDR + 4, PF_R | PF_X);
    put_u64(&mut page, OFF_PHDR + 8, 0); // p_offset
    put_u64(&mut page, OFF_PHDR + 16, 0); // p_vaddr
    put_u64(&mut page, OFF_PHDR + 24, 0); // p_paddr
    put_u64(&mut page, OFF_PHDR + 32, PAGE_SIZE as u64); // p_filesz
    put_u64(&mut page, OFF_PHDR + 40, PAGE_SIZE as u64); // p_memsz
    put_u64(&mut page, OFF_PHDR + 48, PAGE_SIZE as u64); // p_align

    // Phdr[1]: PT_DYNAMIC
    let ph1 = OFF_PHDR + 56;
    let dyn_entries: [(u64, u64); 9] = [
        (4, OFF_HASH as u64),           // DT_HASH
        (5, OFF_STRTAB as u64),         // DT_STRTAB
        (6, OFF_SYMTAB as u64),         // DT_SYMTAB
        (10, 0x30),                     // DT_STRSZ
        (11, 24),                       // DT_SYMENT
        (0x6fff_fff0, OFF_VERSYM as u64), // DT_VERSYM
        (0x6fff_fffc, OFF_VERDEF as u64), // DT_VERDEF
        (0x6fff_fffd, 1),               // DT_VERDEFNUM
        (DT_NULL, 0),
    ];
    let dyn_size = (dyn_entries.len() * 16) as u64;
    put_u32(&mut page, ph1, PT_DYNAMIC);
    put_u32(&mut page, ph1 + 4, PF_R);
    put_u64(&mut page, ph1 + 8, OFF_DYN as u64);
    put_u64(&mut page, ph1 + 16, OFF_DYN as u64);
    put_u64(&mut page, ph1 + 24, OFF_DYN as u64);
    put_u64(&mut page, ph1 + 32, dyn_size);
    put_u64(&mut page, ph1 + 40, dyn_size);
    put_u64(&mut page, ph1 + 48, 8);

    for (idx, &(tag, val)) in dyn_entries.iter().enumerate() {
        let off = OFF_DYN + idx * 16;
        put_u64(&mut page, off, tag);
        put_u64(&mut page, off + 8, val);
    }

    // 3. DT_HASH: nbucket = 1, nchain = 2, bucket[0] = 1, chain[0] = 0, chain[1] = 0
    put_u32(&mut page, OFF_HASH, 1);
    put_u32(&mut page, OFF_HASH + 4, 2);
    put_u32(&mut page, OFF_HASH + 8, 1);

    // 4. DT_STRTAB: "\0__kernel_clock_gettime\0LINUX_2.6.39\0"
    const SYM_NAME: &[u8] = b"__kernel_clock_gettime\0";
    const VER_NAME: &[u8] = b"LINUX_2.6.39\0";
    let sym_name_off = 1usize;
    let ver_name_off = sym_name_off + SYM_NAME.len();
    page[OFF_STRTAB + sym_name_off..OFF_STRTAB + sym_name_off + SYM_NAME.len()]
        .copy_from_slice(SYM_NAME);
    page[OFF_STRTAB + ver_name_off..OFF_STRTAB + ver_name_off + VER_NAME.len()]
        .copy_from_slice(VER_NAME);

    // 5. DT_SYMTAB: sym[0] = STN_UNDEF (zeros), sym[1] = __kernel_clock_gettime
    let sym1 = OFF_SYMTAB + 24;
    put_u32(&mut page, sym1, sym_name_off as u32); // st_name
    page[sym1 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    page[sym1 + 5] = 0; // STV_DEFAULT
    put_u16(&mut page, sym1 + 6, 1); // st_shndx (non-zero = defined)
    put_u64(&mut page, sym1 + 8, OFF_CODE as u64); // st_value
    put_u64(&mut page, sym1 + 16, 112); // st_size

    // 6. DT_VERSYM: [0, 2]
    put_u16(&mut page, OFF_VERSYM, 0);
    put_u16(&mut page, OFF_VERSYM + 2, 2);

    // 7. DT_VERDEF: Verdef (20 B) + Verdaux (8 B)
    put_u16(&mut page, OFF_VERDEF, 1); // vd_version = VER_DEF_CURRENT
    put_u16(&mut page, OFF_VERDEF + 2, 0); // vd_flags
    put_u16(&mut page, OFF_VERDEF + 4, 2); // vd_ndx = 2 (matches versym[1])
    put_u16(&mut page, OFF_VERDEF + 6, 1); // vd_cnt = 1
    // ELF SysV hash of "LINUX_2.6.39" (`_dl_elf_hash`)
    const VER_HASH_LINUX_2_6_39: u32 = {
        let s = b"LINUX_2.6.39";
        let mut h: u32 = 0;
        let mut i = 0;
        while i < s.len() {
            h = (h << 4).wrapping_add(s[i] as u32);
            let g = h & 0xF000_0000;
            if g != 0 {
                h ^= g >> 24;
            }
            h &= !g;
            i += 1;
        }
        h
    };
    put_u32(&mut page, OFF_VERDEF + 8, VER_HASH_LINUX_2_6_39); // vd_hash
    put_u32(&mut page, OFF_VERDEF + 12, 20); // vd_aux
    put_u32(&mut page, OFF_VERDEF + 16, 0); // vd_next
    // Verdaux at OFF_VERDEF + 20:
    put_u32(&mut page, OFF_VERDEF + 20, ver_name_off as u32); // vda_name
    put_u32(&mut page, OFF_VERDEF + 24, 0); // vda_next

    // 8. AArch64 `__kernel_clock_gettime(int clk_id, struct timespec *tp)` machine code:
    //    Verified by `zig cc -target aarch64-freestanding-none` + `llvm-objdump`.
    const STUB_WORDS: [u32; 24] = [
        0xb400_0121, // cbz x1, .Lfallback (+0x24)
        0x7100_041f, // cmp w0, #1  (CLOCK_MONOTONIC)
        0x5400_0140, // b.eq .Lmono (+0x30)
        0x7100_101f, // cmp w0, #4  (CLOCK_MONOTONIC_RAW)
        0x5400_0100, // b.eq .Lmono
        0x7100_181f, // cmp w0, #6  (CLOCK_MONOTONIC_COARSE)
        0x5400_00c0, // b.eq .Lmono
        0x7100_1c1f, // cmp w0, #7  (CLOCK_BOOTTIME)
        0x5400_0080, // b.eq .Lmono
        0xd280_0e28, // .Lfallback: mov x8, #113 (__NR_clock_gettime)
        0xd400_0001, // svc #0
        0xd65f_03c0, // ret
        0xd53b_e042, // .Lmono: mrs x2, CNTVCT_EL0
        0x5800_0163, // ldr x3, .Lmult (+0x60)
        0x9b03_7c44, // mul x4, x2, x3
        0x9bc3_7c45, // umulh x5, x2, x3
        0x93c4_80a2, // extr x2, x5, x4, #32
        0x5800_0123, // ldr x3, .Lbill (+0x68)
        0x9ac3_0844, // udiv x4, x2, x3
        0x9b03_8885, // msub x5, x4, x3, x2
        0xa900_1424, // stp x4, x5, [x1]
        0xd280_0000, // mov x0, #0
        0xd65f_03c0, // ret
        0xd503_201f, // nop
    ];
    for (i, &w) in STUB_WORDS.iter().enumerate() {
        put_u32(&mut page, OFF_CODE + i * 4, w);
    }
    put_u64(&mut page, OFF_CODE + 0x60, cnt_mult_shift32);
    put_u64(&mut page, OFF_CODE + 0x68, 1_000_000_000);
    page
}

/// Maps the architecture vDSO into `mem` at `GUEST_VDSO_VA` when supported, returning
/// `GUEST_VDSO_VA` on success or `0` if unavailable.
fn map_guest_vdso(mem: &mut GuestMem, pending: &mut VecDeque<Cqe>) -> u64 {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        let freq: u64;
        unsafe {
            core::arch::asm!("mrs {0}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
        }
        if freq >= 1_000_000 {
            let mult = (((1_000_000_000u128 << 32) + ((freq as u128) >> 1)) / (freq as u128)) as u64;
            let page = build_aarch64_vdso_page(mult);
            if mem
                .alloc_and_map_with_init(
                    GUEST_VDSO_VA,
                    PAGE_SIZE as u64,
                    cap_rights::READ | cap_rights::EXEC,
                    pending,
                    |chunk_off, host_buf| {
                        if chunk_off == 0 {
                            let n = page.len().min(host_buf.len());
                            host_buf[..n].copy_from_slice(&page[..n]);
                        }
                    },
                )
                .is_ok()
            {
                return GUEST_VDSO_VA;
            }
        }
    }
    let _ = (mem, pending, GUEST_VDSO_VA);
    0
}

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

/// Translate Cairn's kernel-detected `cairn_abi::hwcap::*` bitmask into Linux ABI
/// `(AT_HWCAP, AT_HWCAP2)` bitmasks for the guest ELF architecture.
///
/// Passing Cairn's raw bit positions directly as Linux `AT_HWCAP` would mis-map bits
/// (e.g. `AARCH64_RNDR = 1 << 22` collides with Linux's `HWCAP_SVE = 1 << 22`, causing
/// glibc IFUNCs to execute SVE instructions on non-SVE CPUs like Apple Silicon).
pub const fn linux_hwcap_from_cairn(e_machine: u16, raw: u64) -> (u64, u64) {
    match e_machine {
        EM_AARCH64 => {
            // Linux arch/arm64/include/uapi/asm/hwcap.h:
            //   HWCAP_FP = 1<<0, HWCAP_ASIMD = 1<<1, HWCAP_AES = 1<<3, HWCAP_PMULL = 1<<4,
            //   HWCAP_SHA2 = 1<<6, HWCAP_SHA3 = 1<<17, HWCAP_SVE = 1<<22
            //   HWCAP2_RNG = 1<<16
            let mut hc = (1u64 << 0) | (1u64 << 1); // ARMv8-A baseline FP + ASIMD
            if (raw & cairn_hwcap::AARCH64_AES) != 0 {
                hc |= 1u64 << 3;
            }
            if (raw & cairn_hwcap::AARCH64_PMULL) != 0 {
                hc |= 1u64 << 4;
            }
            if (raw & cairn_hwcap::AARCH64_SHA2) != 0 {
                hc |= 1u64 << 6;
            }
            if (raw & cairn_hwcap::AARCH64_SHA3) != 0 {
                hc |= 1u64 << 17;
            }
            if (raw & cairn_hwcap::AARCH64_SVE) != 0 {
                hc |= 1u64 << 22;
            }
            let mut hc2 = 0u64;
            if (raw & cairn_hwcap::AARCH64_RNDR) != 0 {
                hc2 |= 1u64 << 16; // HWCAP2_RNG
            }
            (hc, hc2)
        }
        EM_X86_64 => {
            // Linux arch/x86/include/asm/elf.h: AT_HWCAP carries CPUID(1).EDX feature bits.
            // Expose guaranteed architectural x86_64 baseline (FPU|TSC|CX8|CMOV|MMX|FXSR|SSE|SSE2);
            // glibc inspects CPUID directly for SSE4.2/AVX/AVX2 IFUNCs.
            const X86_64_BASELINE_EDX: u64 = (1u64 << 0)
                | (1u64 << 4)
                | (1u64 << 8)
                | (1u64 << 15)
                | (1u64 << 23)
                | (1u64 << 24)
                | (1u64 << 25)
                | (1u64 << 26);
            (X86_64_BASELINE_EDX, 0)
        }
        EM_RISCV => {
            // Linux arch/riscv/include/uapi/asm/hwcap.h: single-letter ISA bits `1 << (ch - 'A')`.
            // Cairn RISC-V targets RV64GC (IMAFDC).
            const RV64GC_BASE: u64 = (1u64 << (b'I' - b'A'))
                | (1u64 << (b'M' - b'A'))
                | (1u64 << (b'A' - b'A'))
                | (1u64 << (b'F' - b'A'))
                | (1u64 << (b'D' - b'A'))
                | (1u64 << (b'C' - b'A'));
            let mut hc = RV64GC_BASE;
            if (raw & cairn_hwcap::RISCV_RVV) != 0 {
                hc |= 1u64 << (b'V' - b'A');
            }
            (hc, 0)
        }
        _ => (0, 0),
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
    pub hwcap2: u64,
    pub platform_va: u64,
    pub random_va: u64,
    pub execfn_va: u64,
    pub vdso_va: u64,
}

/// Build the Linux System V auxiliary vector (`auxv`) array for both static and dynamic ELFs.
pub fn build_auxv_entries(info: &AuxvInput) -> Vec<(u64, u64)> {
    let mut entries = Vec::with_capacity(20);
    entries.push((AT_PHDR, info.phdr_va));
    entries.push((AT_PHENT, info.phent));
    entries.push((AT_PHNUM, info.phnum));
    entries.push((AT_PAGESZ, PAGE_SIZE as u64));
    entries.push((AT_BASE, info.interp_base));
    entries.push((AT_FLAGS, 0));
    entries.push((AT_ENTRY, info.main_entry));
    entries.push((AT_UID, 0));
    entries.push((AT_EUID, 0));
    entries.push((AT_GID, 0));
    entries.push((AT_EGID, 0));
    entries.push((AT_PLATFORM, info.platform_va));
    entries.push((AT_HWCAP, info.hwcap));
    entries.push((AT_HWCAP2, info.hwcap2));
    entries.push((AT_CLKTCK, 100));
    entries.push((AT_SECURE, 0));
    entries.push((AT_RANDOM, info.random_va));
    entries.push((AT_EXECFN, info.execfn_va));
    if info.vdso_va != 0 {
        entries.push((AT_SYSINFO_EHDR, info.vdso_va));
    }
    entries.push((AT_NULL, 0));
    entries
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
            // ELF. Copy overlapping bytes into already-mapped pages, upgrade weaker page rights
            // (e.g. RO -> RW or RO -> RX) while strictly rejecting W^X conflicts, and allocate+map
            // any unmapped runs cleanly.
            let mut cur = page_start;
            while cur < page_end {
                if mem.is_page_mapped(cur) {
                    let existing_rights = mem.page_child_rights(cur).unwrap_or(0);
                    let merged_rights = existing_rights | rights;
                    if (merged_rights & cap_rights::WRITE) != 0
                        && (merged_rights & cap_rights::EXEC) != 0
                    {
                        return Err("W^X conflict on shared PT_LOAD boundary page");
                    }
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
                    if merged_rights != existing_rights {
                        let mut new_prot = PROT_READ;
                        if (merged_rights & cap_rights::WRITE) != 0 {
                            new_prot |= PROT_WRITE;
                        }
                        if (merged_rights & cap_rights::EXEC) != 0 {
                            new_prot |= PROT_EXEC;
                        }
                        if mem.mprotect(cur, PAGE_SIZE as u64, new_prot, pending) < 0 {
                            return Err("failed to upgrade shared PT_LOAD page rights");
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
    resolve_interp: F,
) -> Result<LoadedLinuxElf, &'static str>
where
    F: FnMut(&str) -> Result<Vec<u8>, &'static str>,
{
    load_linux_elf_with_interp_for_machine(
        mem,
        elf_bytes,
        argv,
        envp,
        pending,
        host_elf_machine(),
        resolve_interp,
    )
}

/// Architecture-parameterized ELF64 loader used by [`load_linux_elf_with_interp`] and
/// cross-architecture host unit tests.
pub(crate) fn load_linux_elf_with_interp_for_machine<F>(
    mem: &mut GuestMem,
    elf_bytes: &[u8],
    argv: &[&str],
    envp: &[&str],
    pending: &mut VecDeque<Cqe>,
    expected_machine: u16,
    mut resolve_interp: F,
) -> Result<LoadedLinuxElf, &'static str>
where
    F: FnMut(&str) -> Result<Vec<u8>, &'static str>,
{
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

    // If `PT_INTERP` is present, resolve and load the dynamic linker into a strictly disjoint
    // region at `INTERP_LOAD_BIAS`, passing `AT_BASE = interp_bias` and `AT_ENTRY = main_entry`.
    let (start_entry_va, interp_base) = if let Some(interp_path) = main_elf.interp.as_deref() {
        let interp_bytes = resolve_interp(interp_path)?;
        let interp_elf = ParsedElf::parse(&interp_bytes, expected_machine)?;
        if interp_elf.interp.is_some() {
            return Err("nested PT_INTERP inside dynamic linker is unsupported");
        }
        let interp_bias = interp_elf.load_bias(true);
        // Ensure interpreter `PT_LOAD` segments never collide with the already-mapped main ELF.
        for ph in &interp_elf.phdrs {
            if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
                continue;
            }
            let seg_start = ph
                .p_vaddr
                .checked_add(interp_bias)
                .ok_or("interp PT_LOAD vaddr overflow")?;
            let seg_end = seg_start
                .checked_add(ph.p_memsz)
                .ok_or("interp PT_LOAD memsz overflow")?;
            let page_start = align_down(seg_start, PAGE_SIZE as u64);
            let page_end =
                align_up(seg_end, PAGE_SIZE as u64).ok_or("interp PT_LOAD align overflow")?;
            if mem.overlaps(page_start, page_end - page_start) {
                return Err("dynamic linker segments overlap main executable");
            }
        }
        let _ = map_elf_segments(mem, &interp_elf, &interp_bytes, interp_bias, &[], pending)?;
        let interp_entry = interp_elf.e_entry.wrapping_add(interp_bias);
        // `AT_BASE` is the interpreter's load bias (equals `INTERP_LOAD_BIAS` when `min_vaddr == 0`).
        (interp_entry, interp_bias)
    } else {
        (main_entry, 0)
    };

    // Map the 1-page RX Linux vDSO (`AT_SYSINFO_EHDR`) when supported on this architecture.
    let vdso_va = map_guest_vdso(mem, pending);

    // Allocate initial Linux stack and populate System V `argc`/`argv`/`envp`/`auxv`.
    mem.alloc_initial_stack(pending)
        .map_err(|_| "failed to allocate guest Linux stack")?;

    let platform = platform_name_for_machine(main_elf.e_machine);
    let (hwcap, hwcap2) = linux_hwcap_from_cairn(main_elf.e_machine, cairn::std::sys::hwcap());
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
        hwcap,
        hwcap2,
        vdso_va,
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
    hwcap: u64,
    hwcap2: u64,
    vdso_va: u64,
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
        hwcap,
        hwcap2,
        platform_va,
        random_va,
        execfn_va,
        vdso_va,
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
            hwcap2: 1 << 16,
            platform_va: 0x7EFF_FFE0,
            random_va: 0x7EFF_FFF0,
            execfn_va: 0x7EFF_FFC0,
            vdso_va: GUEST_VDSO_VA,
        });
        let find = |k: u64| aux.iter().find(|&&(ak, _)| ak == k).map(|&(_, v)| v);
        assert_eq!(find(AT_SYSINFO_EHDR), Some(GUEST_VDSO_VA));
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
        assert_eq!(find(AT_HWCAP2), Some(1 << 16));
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

    #[test]
    fn aarch64_vdso_page_exposes_versioned_clock_gettime_symbol() {
        let page = build_aarch64_vdso_page(0x0000_0029_AAB0_0000);
        let parsed = ParsedElf::parse(&page, EM_AARCH64).expect("valid vDSO ELF64");
        assert_eq!(parsed.e_type, ET_DYN);
        let dyn_ph = parsed
            .phdrs
            .iter()
            .find(|p| p.p_type == PT_DYNAMIC)
            .expect("PT_DYNAMIC");
        let mut strtab = 0usize;
        let mut symtab = 0usize;
        let mut hashtab = 0usize;
        let mut versym = 0usize;
        let mut verdef = 0usize;
        let mut cur = dyn_ph.p_offset as usize;
        while cur + 16 <= (dyn_ph.p_offset + dyn_ph.p_filesz) as usize {
            let tag = read_u64_le(&page, cur).unwrap();
            let val = read_u64_le(&page, cur + 8).unwrap() as usize;
            cur += 16;
            match tag {
                0 => break,
                4 => hashtab = val,
                5 => strtab = val,
                6 => symtab = val,
                0x6fff_fff0 => versym = val,
                0x6fff_fffc => verdef = val,
                _ => {}
            }
        }
        assert!(strtab > 0 && symtab > 0 && hashtab > 0 && versym > 0 && verdef > 0);
        let nsyms = u32::from_le_bytes(page[hashtab + 4..hashtab + 8].try_into().unwrap()) as usize;
        assert_eq!(nsyms, 2);
        let sym1 = symtab + 24;
        let name_off = u32::from_le_bytes(page[sym1..sym1 + 4].try_into().unwrap()) as usize;
        let name_end = page[strtab + name_off..].iter().position(|&b| b == 0).unwrap();
        assert_eq!(
            &page[strtab + name_off..strtab + name_off + name_end],
            b"__kernel_clock_gettime"
        );
        let ver_idx = u16::from_le_bytes(page[versym + 2..versym + 4].try_into().unwrap());
        let vd_ndx = u16::from_le_bytes(page[verdef + 4..verdef + 6].try_into().unwrap());
        assert_eq!(ver_idx, vd_ndx);
        let vd_aux = u32::from_le_bytes(page[verdef + 12..verdef + 16].try_into().unwrap()) as usize;
        let vda_name =
            u32::from_le_bytes(page[verdef + vd_aux..verdef + vd_aux + 4].try_into().unwrap())
                as usize;
        let v_end = page[strtab + vda_name..].iter().position(|&b| b == 0).unwrap();
        assert_eq!(
            &page[strtab + vda_name..strtab + vda_name + v_end],
            b"LINUX_2.6.39"
        );
    }

    #[test]
    fn linux_hwcap_translation_matches_linux_abi_across_arches() {
        // AArch64: RNDR must map to AT_HWCAP2 (bit 16), NEVER Linux HWCAP_SVE (bit 22)!
        let (hc, hc2) = linux_hwcap_from_cairn(
            EM_AARCH64,
            cairn_hwcap::AARCH64_NEON | cairn_hwcap::AARCH64_AES | cairn_hwcap::AARCH64_RNDR,
        );
        assert_ne!(hc & (1 << 0), 0, "HWCAP_FP");
        assert_ne!(hc & (1 << 1), 0, "HWCAP_ASIMD");
        assert_ne!(hc & (1 << 3), 0, "HWCAP_AES");
        assert_eq!(hc & (1 << 22), 0, "HWCAP_SVE must NOT be set by RNDR");
        assert_eq!(hc2, 1 << 16, "HWCAP2_RNG");

        let (hc_sve, _) = linux_hwcap_from_cairn(EM_AARCH64, cairn_hwcap::AARCH64_SVE);
        assert_ne!(hc_sve & (1 << 22), 0, "HWCAP_SVE");

        // RISC-V 64: RV64GC IMAFDC + optional V
        let (rv_base, rv2) = linux_hwcap_from_cairn(EM_RISCV, 0);
        assert_eq!(rv2, 0);
        for ch in [b'I', b'M', b'A', b'F', b'D', b'C'] {
            assert_ne!(rv_base & (1 << (ch - b'A')), 0);
        }
        assert_eq!(rv_base & (1 << (b'V' - b'A')), 0);
        let (rv_v, _) = linux_hwcap_from_cairn(EM_RISCV, cairn_hwcap::RISCV_RVV);
        assert_ne!(rv_v & (1 << (b'V' - b'A')), 0);

        // x86_64: baseline CPUID(1).EDX (SSE | SSE2 | FXSR | CMOV | FPU)
        let (x86_hc, x86_hc2) = linux_hwcap_from_cairn(EM_X86_64, cairn_hwcap::X86_AVX2);
        assert_eq!(x86_hc2, 0);
        assert_ne!(x86_hc & (1 << 25), 0, "SSE");
        assert_ne!(x86_hc & (1 << 26), 0, "SSE2");
    }

    #[test]
    fn dual_image_pt_interp_load_populates_guest_mem_and_auxv_stack() {
        use crate::guest_mem::test_mock_kernel::with_mock_guest_kernel;
        use cairn_abi::CapId;

        for &(mach, interp_path, expected_plat) in &[
            (EM_AARCH64, "/lib/ld-linux-aarch64.so.1", "aarch64"),
            (EM_X86_64, "/lib64/ld-linux-x86-64.so.2", "x86_64"),
            (EM_RISCV, "/lib/ld-linux-riscv64-lp64d.so.1", "riscv64"),
        ] {
            with_mock_guest_kernel(|| {
                let mut interp_nul = Vec::from(interp_path.as_bytes());
                interp_nul.push(0);

                // Main PIE ELF (`ET_DYN`, entry 0x180) with `PT_INTERP` and sentinel bytes at 0x180.
                let mut main_elf =
                    build_synthetic_elf(ET_DYN, mach, 0x180, Some(&interp_nul), 0, PF_R | PF_X);
                main_elf[0x180..0x184].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

                // Dynamic linker (`ET_DYN`, entry 0x140) with no `PT_INTERP` and distinct sentinel.
                let mut ld_so =
                    build_synthetic_elf(ET_DYN, mach, 0x140, None, 0, PF_R | PF_X);
                ld_so[0x140..0x144].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);

                let mut gm = GuestMem::new(CapId(1), CapId(2));
                let mut pending = VecDeque::new();
                let mut resolved_path = String::new();

                let loaded = load_linux_elf_with_interp_for_machine(
                    &mut gm,
                    &main_elf,
                    &["/bin/dyn-hello", "--flag"],
                    &["PATH=/bin", "LANG=C.UTF-8"],
                    &mut pending,
                    mach,
                    |p| {
                        resolved_path = String::from(p);
                        Ok(ld_so.clone())
                    },
                )
                .expect("dual-image load must succeed");

                assert_eq!(resolved_path, interp_path);
                // Control transfers to `ld-linux.so`'s entry point; `AT_ENTRY` is main ELF entry.
                assert_eq!(loaded.entry_va, INTERP_LOAD_BIAS + 0x140);
                assert_eq!(loaded.main_entry_va, MAIN_PIE_LOAD_BIAS + 0x180);
                assert_eq!(loaded.interp_base, INTERP_LOAD_BIAS);
                assert_eq!(loaded.phdr_va, MAIN_PIE_LOAD_BIAS + 64);
                assert_eq!(loaded.initial_sp % 16, 0, "SP must be 16-byte aligned");

                // Both ELF images live in disjoint regions of `GuestMem` with intact bytes.
                let mut main_code = [0u8; 4];
                gm.read_guest(MAIN_PIE_LOAD_BIAS + 0x180, &mut main_code)
                    .expect("read main ELF code");
                assert_eq!(main_code, [0xDE, 0xAD, 0xBE, 0xEF]);

                let mut ld_code = [0u8; 4];
                gm.read_guest(INTERP_LOAD_BIAS + 0x140, &mut ld_code)
                    .expect("read ld-linux.so code");
                assert_eq!(ld_code, [0xCA, 0xFE, 0xBA, 0xBE]);

                // Walk the live System V initial stack straight out of `GuestMem`.
                let mut sp = loaded.initial_sp;
                let argc = gm.read_guest_u64(sp).unwrap();
                assert_eq!(argc, 2);
                sp += 8;
                let argv0_va = gm.read_guest_u64(sp).unwrap();
                let argv1_va = gm.read_guest_u64(sp + 8).unwrap();
                assert_eq!(gm.read_guest_u64(sp + 16).unwrap(), 0);
                assert_eq!(gm.read_guest_cstr(argv0_va, 64).unwrap(), "/bin/dyn-hello");
                assert_eq!(gm.read_guest_cstr(argv1_va, 64).unwrap(), "--flag");
                sp += 24;

                let env0_va = gm.read_guest_u64(sp).unwrap();
                let env1_va = gm.read_guest_u64(sp + 8).unwrap();
                assert_eq!(gm.read_guest_u64(sp + 16).unwrap(), 0);
                assert_eq!(gm.read_guest_cstr(env0_va, 64).unwrap(), "PATH=/bin");
                assert_eq!(gm.read_guest_cstr(env1_va, 64).unwrap(), "LANG=C.UTF-8");
                sp += 24;

                // Collect auxiliary vector pairs until `AT_NULL`.
                let mut auxv = Vec::new();
                loop {
                    let k = gm.read_guest_u64(sp).unwrap();
                    let v = gm.read_guest_u64(sp + 8).unwrap();
                    sp += 16;
                    auxv.push((k, v));
                    if k == AT_NULL {
                        break;
                    }
                }
                let find = |key: u64| auxv.iter().find(|&&(k, _)| k == key).map(|&(_, v)| v);
                assert_eq!(find(AT_BASE), Some(INTERP_LOAD_BIAS));
                assert_eq!(find(AT_ENTRY), Some(MAIN_PIE_LOAD_BIAS + 0x180));
                assert_eq!(find(AT_PHDR), Some(MAIN_PIE_LOAD_BIAS + 64));
                assert_eq!(find(AT_PHENT), Some(56));
                assert_eq!(find(AT_PHNUM), Some(3));
                assert_eq!(find(AT_PAGESZ), Some(PAGE_SIZE as u64));
                assert_eq!(find(AT_UID), Some(0));
                assert_eq!(find(AT_EUID), Some(0));
                assert_eq!(find(AT_GID), Some(0));
                assert_eq!(find(AT_EGID), Some(0));
                assert_eq!(find(AT_SECURE), Some(0));
                let (exp_hc, exp_hc2) = linux_hwcap_from_cairn(mach, 0);
                assert_eq!(find(AT_HWCAP), Some(exp_hc));
                assert_eq!(find(AT_HWCAP2), Some(exp_hc2));

                let plat_va = find(AT_PLATFORM).expect("AT_PLATFORM");
                assert_eq!(gm.read_guest_cstr(plat_va, 32).unwrap(), expected_plat);
                let execfn_va = find(AT_EXECFN).expect("AT_EXECFN");
                assert_eq!(gm.read_guest_cstr(execfn_va, 64).unwrap(), "/bin/dyn-hello");
                let rand_va = find(AT_RANDOM).expect("AT_RANDOM");
                let mut rand_bytes = [0u8; 16];
                gm.read_guest(rand_va, &mut rand_bytes).unwrap();
                assert_ne!(rand_bytes, [0u8; 16], "AT_RANDOM must contain entropy");

                gm.cleanup(&mut pending);
            });
        }
    }

    #[test]
    fn rejects_overlapping_interpreter_and_upgrades_shared_boundary_page() {
        use crate::guest_mem::test_mock_kernel::with_mock_guest_kernel;
        use cairn_abi::CapId;

        with_mock_guest_kernel(|| {
            // 1. Overlapping ET_EXEC interpreter at the exact same VA as main ET_EXEC is rejected.
            let main_elf = build_synthetic_elf(
                ET_EXEC,
                EM_AARCH64,
                0x400180,
                Some(b"/lib/ld.so\0"),
                0x400000,
                PF_R | PF_X,
            );
            let bad_interp = build_synthetic_elf(
                ET_EXEC,
                EM_AARCH64,
                0x400140,
                None,
                0x400000,
                PF_R | PF_X,
            );
            let mut gm = GuestMem::new(CapId(1), CapId(2));
            let mut pending = VecDeque::new();
            let err = load_linux_elf_with_interp_for_machine(
                &mut gm,
                &main_elf,
                &["/app"],
                &[],
                &mut pending,
                EM_AARCH64,
                |_| Ok(bad_interp.clone()),
            )
            .expect_err("overlapping interpreter must fail");
            assert!(err.contains("overlap"));
            gm.cleanup(&mut pending);

            // 2. Shared boundary page between PF_R segment and PF_R|PF_W segment upgrades to RW.
            let mut buf = alloc::vec![0u8; 0x1000];
            buf[0..4].copy_from_slice(&ELF_MAGIC);
            buf[4] = ELFCLASS64;
            buf[5] = ELFDATA2LSB;
            buf[6] = 1;
            buf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
            buf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
            buf[24..32].copy_from_slice(&0x100u64.to_le_bytes());
            buf[32..40].copy_from_slice(&64u64.to_le_bytes());
            buf[54..56].copy_from_slice(&56u16.to_le_bytes());
            buf[56..58].copy_from_slice(&2u16.to_le_bytes());
            // Phdr[0]: RO [0x000..0x800)
            let p0 = 64;
            buf[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            buf[p0 + 4..p0 + 8].copy_from_slice(&PF_R.to_le_bytes());
            buf[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes());
            buf[p0 + 16..p0 + 24].copy_from_slice(&0u64.to_le_bytes());
            buf[p0 + 32..p0 + 40].copy_from_slice(&0x800u64.to_le_bytes());
            buf[p0 + 40..p0 + 48].copy_from_slice(&0x800u64.to_le_bytes());
            // Phdr[1]: RW [0x800..0x1000) sharing page 0 with Phdr[0]
            let p1 = 64 + 56;
            buf[p1..p1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            buf[p1 + 4..p1 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
            buf[p1 + 8..p1 + 16].copy_from_slice(&0x800u64.to_le_bytes());
            buf[p1 + 16..p1 + 24].copy_from_slice(&0x800u64.to_le_bytes());
            buf[p1 + 32..p1 + 40].copy_from_slice(&0x800u64.to_le_bytes());
            buf[p1 + 40..p1 + 48].copy_from_slice(&0x800u64.to_le_bytes());
            buf[0x800..0x804].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);

            let mut gm2 = GuestMem::new(CapId(1), CapId(2));
            load_linux_elf_with_interp_for_machine(
                &mut gm2,
                &buf,
                &["/app"],
                &[],
                &mut pending,
                EM_AARCH64,
                |_| unreachable!(),
            )
            .expect("RO+RW shared boundary page must upgrade to RW");
            assert_eq!(
                gm2.page_child_rights(MAIN_PIE_LOAD_BIAS),
                Some(cap_rights::READ | cap_rights::WRITE)
            );
            // Guest write to the RW half of the shared boundary page must succeed.
            gm2.write_guest_u32(MAIN_PIE_LOAD_BIAS + 0x800, 0x5566_7788)
                .expect("shared boundary page must be writable");
            gm2.cleanup(&mut pending);
        });
    }
}
