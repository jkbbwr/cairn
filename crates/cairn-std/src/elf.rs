//! Pure userspace ELF64 `PT_LOAD` / `PT_DYNAMIC` PIE parser and strict-W^X domain spawner.
//!
//! Mirrors the microkernel's ELF64 validation and W^X policy (`kernel/src/elf.rs`)
//! completely in userspace so a root supervisor (`init`) or shell (`cairn-sh`) can
//! parse `ET_EXEC` and position-independent `ET_DYN` ELF64 binaries from a tar `initrd`,
//! apply `R_*_RELATIVE` relocations inside a temporary RW scratch window with per-domain
//! load-base ASLR, and spawn isolated child domains using only explicit capability
//! syscalls (`OP_DOMAIN_CREATE`, `OP_MEM_ALLOC`, `OP_MEM_MAP`, `OP_MEM_UNMAP`,
//! `OP_CAP_CLOSE`, `OP_VCORE_START`, and `OP_CAP_REVOKE` on rollback).

use core::sync::atomic::{AtomicU64, Ordering};

use cairn_abi::{CapId, PAGE_SIZE, Sqe, TrustTier, cap_rights, errno, opcode, sqe_flags};
use cairn_rt::SystemRing;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;

#[cfg(all(
    target_os = "none",
    any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )
))]
const EXPECTED_ELF_MACHINE: u16 = {
    #[cfg(target_arch = "aarch64")]
    {
        183 // EM_AARCH64
    }
    #[cfg(target_arch = "x86_64")]
    {
        62 // EM_X86_64
    }
    #[cfg(target_arch = "riscv64")]
    {
        243 // EM_RISCV
    }
};

/// Static non-relocatable ELF64 executable (`e_type`).
pub const ET_EXEC: u16 = 2;
/// Position-independent ELF64 executable / shared object (`e_type`).
pub const ET_DYN: u16 = 3;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;
const PF_R: u32 = 1 << 2;

const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_RELSZ: u64 = 18;

/// No-op ELF64 relocation (`R_NONE`).
pub const R_NONE: u32 = 0;
/// RISC-V 64-bit base-relative relocation (`R_RISCV_RELATIVE`).
pub const R_RISCV_RELATIVE: u32 = 3;
/// x86_64 64-bit base-relative relocation (`R_X86_64_RELATIVE`).
pub const R_X86_64_RELATIVE: u32 = 8;
/// AArch64 64-bit base-relative relocation (`R_AARCH64_RELATIVE`).
pub const R_AARCH64_RELATIVE: u32 = 1027;

const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;
const ELF64_SHDR_SIZE: usize = 64;
const ELF64_SYM_SIZE: usize = 24;
const ELF64_DYN_SIZE: usize = 16;
const ELF64_RELA_SIZE: usize = 24;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;

/// Lower bound of the randomized per-domain PIE load-base ASLR window (inclusive).
/// Placed well above bootstrap rings (`0x0100_0000..0x0300_0000`), heaps (`0x1000_0000`),
/// and `INITRD_VA` (`0x4000_0000`) to prevent any overlap.
pub const PIE_LOAD_BASE_MIN: u64 = 0x0000_0000_5000_0000;
/// Number of 4 KiB ASLR slots (`65536 = 2^16`, 16 bits of code/data ASLR = 256 MiB window).
pub const PIE_LOAD_BASE_SLOTS: u64 = 65_536;
/// Upper bound of the randomized per-domain PIE load-base ASLR window (exclusive).
pub const PIE_LOAD_BASE_MAX: u64 = PIE_LOAD_BASE_MIN + PIE_LOAD_BASE_SLOTS * (PAGE_SIZE as u64);

static PIE_ASLR_COUNTER: AtomicU64 = AtomicU64::new(1);
static LAST_PIE_ASLR_SLOT: AtomicU64 = AtomicU64::new(u64::MAX);

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Computes a page-aligned randomized PIE load bias in `[0x5000_0000 .. 0x6000_0000)`
/// (65,536 4 KiB slots = 16 bits of code/data ASLR), mixing an atomic spawn counter
/// and caller-provided entropy (such as `OP_SYS_INFO`'s monotonic clock) through
/// SplitMix64.
///
/// Consecutive invocations are guaranteed to yield distinct load biases even when
/// `entropy_seed` is identical across calls.
pub fn choose_pie_load_bias(entropy_seed: u64) -> u64 {
    let seq = PIE_ASLR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mixed = splitmix64(entropy_seed ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut slot = mixed & (PIE_LOAD_BASE_SLOTS - 1);
    let prev = LAST_PIE_ASLR_SLOT.swap(slot, Ordering::Relaxed);
    if slot == prev {
        let step = 1 + ((mixed >> 16) % (PIE_LOAD_BASE_SLOTS - 1));
        slot = (slot + step) & (PIE_LOAD_BASE_SLOTS - 1);
        LAST_PIE_ASLR_SLOT.store(slot, Ordering::Relaxed);
    }
    PIE_LOAD_BASE_MIN + slot * (PAGE_SIZE as u64)
}

/// Self-describing Cairn ABI compatibility layer embedded in `.rodata.cairn.abi`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CairnAbiLayer {
    /// Pure Cairn capability/ring native binary (zero POSIX shim).
    Native,
    /// Layer-1 source-level C/POSIX compatibility port compiled against Cairn's userspace shim.
    CompatL1,
    /// Layer-2 unmodified foreign ABI container/translator.
    CompatL2,
}

impl CairnAbiLayer {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::CompatL1 => "compat-l1",
            Self::CompatL2 => "compat-l2",
        }
    }
}

const CAIRN_ABI_TAG_PREFIX: &[u8; 10] = b"CAIRN_ABI\0";

/// Inspect an ELF64 image's read-only `PT_LOAD` segments for an embedded `.rodata.cairn.abi`
/// tag (`CAIRN_ABI\0N0` / `CAIRN_ABI\0L1` / `CAIRN_ABI\0L2`). Defaults to [`CairnAbiLayer::Native`].
pub fn cairn_abi_layer(elf_bytes: &[u8]) -> CairnAbiLayer {
    let Ok(parsed) = parse_elf64(elf_bytes) else {
        return CairnAbiLayer::Native;
    };
    for seg in parsed.segments() {
        let Ok(seg) = seg else {
            continue;
        };
        if (seg.rights & cap_rights::WRITE) != 0 || (seg.rights & cap_rights::EXEC) != 0 {
            continue;
        }
        let data = seg.data;
        if data.len() < 12 {
            continue;
        }
        for i in 0..=(data.len() - 12) {
            if &data[i..i + 10] == CAIRN_ABI_TAG_PREFIX {
                return match &data[i + 10..i + 12] {
                    b"L1" => CairnAbiLayer::CompatL1,
                    b"L2" => CairnAbiLayer::CompatL2,
                    _ => CairnAbiLayer::Native,
                };
            }
        }
    }
    CairnAbiLayer::Native
}

/// Returns `true` if `elf_bytes` is a foreign Linux ELF64 executable (either a static/non-PIE
/// `ET_EXEC` binary or a dynamically-linked `ET_DYN` PIE binary carrying a `PT_INTERP`
/// program header) rather than a native Cairn PIE binary.
pub fn is_foreign_linux_elf(elf_bytes: &[u8]) -> bool {
    if elf_bytes.len() < 64
        || &elf_bytes[0..4] != b"\x7fELF"
        || elf_bytes[4] != 2
        || elf_bytes[5] != 1
    {
        return false;
    }
    let e_type = u16::from_le_bytes([elf_bytes[16], elf_bytes[17]]);
    if e_type == 2 {
        return true;
    }
    if e_type != 3 {
        return false;
    }
    let e_phoff = u64::from_le_bytes(elf_bytes[32..40].try_into().unwrap_or([0; 8])) as usize;
    let e_phentsize = u16::from_le_bytes([elf_bytes[54], elf_bytes[55]]) as usize;
    let e_phnum = u16::from_le_bytes([elf_bytes[56], elf_bytes[57]]) as usize;
    if e_phentsize < 56 || e_phnum == 0 {
        return false;
    }
    for i in 0..e_phnum.min(64) {
        let Some(off) = e_phoff.checked_add(i.saturating_mul(e_phentsize)) else {
            break;
        };
        let Some(end) = off.checked_add(4) else {
            break;
        };
        if end > elf_bytes.len() {
            break;
        }
        let p_type = u32::from_le_bytes(elf_bytes[off..end].try_into().unwrap_or([0; 4]));
        if p_type == 3 {
            // `PT_INTERP` (dynamic linker path, e.g. `/lib/ld-linux-aarch64.so.1`)
            return true;
        }
    }
    false
}

/// Resolve a virtual instruction pointer `pc` against an ELF64 image's `.symtab`/`.strtab`
/// sections, returning `(symbol_name, offset_within_symbol)` for crash diagnostics.
///
/// Equivalent to [`resolve_elf_symbol_with_bias`] with `load_bias = 0`.
pub fn resolve_elf_symbol<'a>(elf_bytes: &'a [u8], pc: u64) -> Option<(&'a str, u64)> {
    resolve_elf_symbol_with_bias(elf_bytes, pc, 0)
}

/// Resolve a runtime virtual instruction pointer `pc` in a relocated PIE (or static)
/// ELF64 image by subtracting `load_bias` before searching `.symtab`/`.strtab`.
///
/// Pure safe bounds-checked parsing — returns `None` cleanly for stripped, out-of-range,
/// or invalid images.
pub fn resolve_elf_symbol_with_bias<'a>(
    elf_bytes: &'a [u8],
    pc: u64,
    load_bias: u64,
) -> Option<(&'a str, u64)> {
    let link_pc = pc.checked_sub(load_bias)?;
    if elf_bytes.len() < ELF64_EHDR_SIZE
        || elf_bytes[0..4] != ELF_MAGIC
        || elf_bytes[4] != ELFCLASS64
    {
        return None;
    }
    let shoff = usize::try_from(read_u64_le(elf_bytes, 40).ok()?).ok()?;
    let shentsize = usize::from(read_u16_le(elf_bytes, 58).ok()?);
    let shnum = usize::from(read_u16_le(elf_bytes, 60).ok()?);
    if shoff == 0 || shentsize < ELF64_SHDR_SIZE || shnum == 0 {
        return None;
    }

    let mut best: Option<(&'a str, u64, bool)> = None;
    for i in 0..shnum {
        let sh_base = shoff.checked_add(i.checked_mul(shentsize)?)?;
        if sh_base.checked_add(ELF64_SHDR_SIZE)? > elf_bytes.len() {
            return None;
        }
        let sh_type = read_u32_le(elf_bytes, sh_base + 4).ok()?;
        if sh_type != SHT_SYMTAB {
            continue;
        }
        let sym_off = usize::try_from(read_u64_le(elf_bytes, sh_base + 24).ok()?).ok()?;
        let sym_size = usize::try_from(read_u64_le(elf_bytes, sh_base + 32).ok()?).ok()?;
        let str_idx = usize::try_from(read_u32_le(elf_bytes, sh_base + 40).ok()?).ok()?;
        let sym_entsize = usize::try_from(read_u64_le(elf_bytes, sh_base + 56).ok()?).ok()?;
        if sym_entsize < ELF64_SYM_SIZE || str_idx >= shnum {
            continue;
        }
        let str_sh = shoff.checked_add(str_idx.checked_mul(shentsize)?)?;
        if str_sh.checked_add(ELF64_SHDR_SIZE)? > elf_bytes.len() {
            continue;
        }
        if read_u32_le(elf_bytes, str_sh + 4).ok()? != SHT_STRTAB {
            continue;
        }
        let str_off = usize::try_from(read_u64_le(elf_bytes, str_sh + 24).ok()?).ok()?;
        let str_size = usize::try_from(read_u64_le(elf_bytes, str_sh + 32).ok()?).ok()?;
        let strtab = elf_bytes.get(str_off..str_off.checked_add(str_size)?)?;
        let sym_end = sym_off.checked_add(sym_size)?;
        if sym_end > elf_bytes.len() {
            continue;
        }

        let mut cur = sym_off;
        while cur.checked_add(ELF64_SYM_SIZE).is_some_and(|end| end <= sym_end) {
            let st_name = usize::try_from(read_u32_le(elf_bytes, cur).ok()?).ok()?;
            let st_info = elf_bytes[cur + 4];
            let st_value = read_u64_le(elf_bytes, cur + 8).ok()?;
            let st_size = read_u64_le(elf_bytes, cur + 16).ok()?;
            cur = match cur.checked_add(sym_entsize) {
                Some(next) => next,
                None => break,
            };

            let sym_type = st_info & 0x0F;
            // Match FUNC (2) or NOTYPE (0) code labels with non-zero address.
            if st_name == 0 || st_value == 0 || link_pc < st_value || (sym_type != 2 && sym_type != 0)
            {
                continue;
            }
            let delta = link_pc - st_value;
            if st_size > 0 && delta >= st_size {
                continue;
            }
            if st_size == 0 && delta >= 0x1_0000 {
                continue;
            }
            let is_func = sym_type == 2;
            if let Some(tail) = strtab.get(st_name..)
                && let Some(nul) = tail.iter().position(|&b| b == 0)
                && let Ok(name) = core::str::from_utf8(&tail[..nul])
                && !name.is_empty()
                && !name.starts_with('$')
                && !name.starts_with(".L")
                && best.is_none_or(|(_, best_delta, best_is_func)| {
                    delta < best_delta || (delta == best_delta && is_func && !best_is_func)
                })
            {
                best = Some((name, delta, is_func));
            }
        }
    }
    best.map(|(name, delta, _)| (name, delta))
}

/// Default page-aligned virtual address window in the loader domain used as temporary
/// RW scratch space when copying segment payloads into freshly allocated frames.
pub const DEFAULT_LOADER_SCRATCH_VA: u64 = 0x0000_0000_0800_0000;

/// Validated `PT_LOAD` segment extracted from a 64-bit ELF binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfSegment<'a> {
    /// Virtual address (`p_vaddr`) where the segment starts.
    pub vaddr: u64,
    /// Total in-memory size (`p_memsz`), including zero-initialized `.bss` tail.
    pub memsz: u64,
    /// Initialized file payload (`p_filesz <= p_memsz`) borrowed from the ELF image.
    pub data: &'a [u8],
    /// Strict-W^X capability mapping rights (`cap_rights::READ | WRITE | EXEC`).
    pub rights: u32,
}

/// Decoded ELF64 `Elf64_Rela` entry from `PT_DYNAMIC`'s `DT_RELA` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Elf64Rela {
    /// Link-time virtual offset within the image to patch (8-byte word).
    pub r_offset: u64,
    /// Architecture-specific relocation type (`ELF64_R_TYPE(r_info)`).
    pub r_type: u32,
    /// Signed addend (`r_addend`).
    pub r_addend: i64,
}

/// Validated ELF64 image header ready for segment iteration or userspace loading.
#[derive(Clone, Copy, Debug)]
pub struct ParsedElf<'a> {
    /// ELF object file type (`ET_EXEC = 2` or `ET_DYN = 3`).
    pub e_type: u16,
    /// User entry point virtual address (`e_entry`; link-time offset for `ET_DYN`).
    pub entry: u64,
    bytes: &'a [u8],
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    rela_file_off: usize,
    rela_count: usize,
    rela_entsize: usize,
}

/// Configuration for spawning a child domain via [`spawn_elf_from_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnConfig {
    /// `MemoryQuota` capability billed for the child domain and its segment frames.
    pub quota_cap: CapId,
    /// Immutable minimum [`TrustTier`] assigned to the child (one-way narrowing).
    pub trust_tier: TrustTier,
    /// Optional `CapEndpoint` capability binding the child to a peer SPSC ring
    /// (`CapId::INVALID` for standalone domains).
    pub endpoint_cap: CapId,
    /// Role flags passed to `OP_DOMAIN_CREATE` (`0` = standalone).
    pub role: u64,
    /// Page-aligned scratch virtual address in the calling domain for staging segment copies.
    pub loader_scratch_va: u64,
}

impl SpawnConfig {
    /// Convenience constructor for a standalone child domain using [`DEFAULT_LOADER_SCRATCH_VA`].
    #[inline]
    pub const fn standalone(quota_cap: CapId, trust_tier: TrustTier) -> Self {
        Self {
            quota_cap,
            trust_tier,
            endpoint_cap: CapId::INVALID,
            role: 0,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        }
    }
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, i64> {
    let slice = bytes.get(off..off + 2).ok_or(errno::ERR_INVAL)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, i64> {
    let slice = bytes.get(off..off + 4).ok_or(errno::ERR_INVAL)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, i64> {
    let slice = bytes.get(off..off + 8).ok_or(errno::ERR_INVAL)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn decode_phdr<'a>(bytes: &'a [u8], off: usize) -> Result<Option<ElfSegment<'a>>, i64> {
    let end = off.checked_add(ELF64_PHDR_SIZE).ok_or(errno::ERR_INVAL)?;
    if end > bytes.len() {
        return Err(errno::ERR_INVAL);
    }

    let p_type = read_u32_le(bytes, off)?;
    let p_flags = read_u32_le(bytes, off + 4)?;
    let p_offset = read_u64_le(bytes, off + 8)?;
    let p_vaddr = read_u64_le(bytes, off + 16)?;
    let p_filesz = read_u64_le(bytes, off + 32)?;
    let p_memsz = read_u64_le(bytes, off + 40)?;

    if p_type != PT_LOAD || p_memsz == 0 {
        return Ok(None);
    }

    if p_filesz > p_memsz {
        return Err(errno::ERR_INVAL);
    }

    let file_start = usize::try_from(p_offset).map_err(|_| errno::ERR_INVAL)?;
    let file_len = usize::try_from(p_filesz).map_err(|_| errno::ERR_INVAL)?;
    let file_end = file_start.checked_add(file_len).ok_or(errno::ERR_INVAL)?;
    if file_end > bytes.len() {
        return Err(errno::ERR_INVAL);
    }

    // Validate virtual range and page-rounding arithmetic won't overflow.
    let page_mask = (PAGE_SIZE as u64) - 1;
    let va_end = p_vaddr.checked_add(p_memsz).ok_or(errno::ERR_INVAL)?;
    let _aligned_end = va_end.checked_add(page_mask).ok_or(errno::ERR_INVAL)?;

    // Enforce strict W^X permissions (mirrors `kernel/src/elf.rs`).
    let mut rights = 0u32;
    if (p_flags & PF_R) != 0 {
        rights |= cap_rights::READ;
    }
    if (p_flags & PF_W) != 0 {
        rights |= cap_rights::WRITE;
    }
    if (p_flags & PF_X) != 0 {
        rights |= cap_rights::EXEC;
    }
    if (rights & cap_rights::WRITE) != 0 && (rights & cap_rights::EXEC) != 0 {
        return Err(errno::ERR_PERM);
    }

    Ok(Some(ElfSegment {
        vaddr: p_vaddr,
        memsz: p_memsz,
        data: &bytes[file_start..file_end],
        rights,
    }))
}

fn vaddr_range_to_file_offset(
    bytes: &[u8],
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    vaddr: u64,
    size: u64,
) -> Result<usize, i64> {
    let range_end = vaddr.checked_add(size).ok_or(errno::ERR_INVAL)?;
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let p_type = read_u32_le(bytes, off)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_offset = read_u64_le(bytes, off + 8)?;
        let p_vaddr = read_u64_le(bytes, off + 16)?;
        let p_filesz = read_u64_le(bytes, off + 32)?;
        if p_filesz == 0 {
            continue;
        }
        let seg_file_va_end = p_vaddr.checked_add(p_filesz).ok_or(errno::ERR_INVAL)?;
        if vaddr >= p_vaddr && range_end <= seg_file_va_end {
            let file_off_u64 = p_offset
                .checked_add(vaddr - p_vaddr)
                .ok_or(errno::ERR_INVAL)?;
            let file_off = usize::try_from(file_off_u64).map_err(|_| errno::ERR_INVAL)?;
            let size_usize = usize::try_from(size).map_err(|_| errno::ERR_INVAL)?;
            let file_end = file_off.checked_add(size_usize).ok_or(errno::ERR_INVAL)?;
            if file_end > bytes.len() {
                return Err(errno::ERR_INVAL);
            }
            return Ok(file_off);
        }
    }
    Err(errno::ERR_INVAL)
}

fn validate_rela_target(
    bytes: &[u8],
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    r_offset: u64,
) -> Result<(), i64> {
    let r_end = r_offset.checked_add(8).ok_or(errno::ERR_INVAL)?;
    let mut covered = false;
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let p_type = read_u32_le(bytes, off)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = read_u32_le(bytes, off + 4)?;
        let p_vaddr = read_u64_le(bytes, off + 16)?;
        let p_memsz = read_u64_le(bytes, off + 40)?;
        if p_memsz == 0 {
            continue;
        }
        let seg_va_end = p_vaddr.checked_add(p_memsz).ok_or(errno::ERR_INVAL)?;
        if r_offset >= p_vaddr && r_end <= seg_va_end {
            if (p_flags & PF_X) != 0 {
                return Err(errno::ERR_PERM);
            }
            covered = true;
        }
    }
    if covered {
        Ok(())
    } else {
        Err(errno::ERR_INVAL)
    }
}

fn is_supported_rela_type(r_type: u32) -> bool {
    matches!(
        r_type,
        R_NONE | R_AARCH64_RELATIVE | R_X86_64_RELATIVE | R_RISCV_RELATIVE
    )
}

fn parse_dynamic_relocations(
    bytes: &[u8],
    phoff: usize,
    phentsize: usize,
    phnum: usize,
) -> Result<(usize, usize, usize), i64> {
    let mut dyn_slice: Option<(usize, usize)> = None;
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let p_type = read_u32_le(bytes, off)?;
        if p_type != PT_DYNAMIC {
            continue;
        }
        let p_offset = read_u64_le(bytes, off + 8)?;
        let p_filesz = read_u64_le(bytes, off + 32)?;
        let start = usize::try_from(p_offset).map_err(|_| errno::ERR_INVAL)?;
        let len = usize::try_from(p_filesz).map_err(|_| errno::ERR_INVAL)?;
        let end = start.checked_add(len).ok_or(errno::ERR_INVAL)?;
        if end > bytes.len() {
            return Err(errno::ERR_INVAL);
        }
        dyn_slice = Some((start, end));
        break;
    }

    let Some((dyn_start, dyn_end)) = dyn_slice else {
        return Ok((0, 0, ELF64_RELA_SIZE));
    };

    let mut rela_vaddr: Option<u64> = None;
    let mut rela_sz: u64 = 0;
    let mut rela_ent: Option<u64> = None;

    let mut cur = dyn_start;
    while cur + ELF64_DYN_SIZE <= dyn_end {
        let d_tag = read_u64_le(bytes, cur)?;
        let d_val = read_u64_le(bytes, cur + 8)?;
        cur += ELF64_DYN_SIZE;

        match d_tag {
            DT_NULL => break,
            DT_RELA => rela_vaddr = Some(d_val),
            DT_RELASZ => rela_sz = d_val,
            DT_RELAENT => rela_ent = Some(d_val),
            DT_RELSZ if d_val != 0 => return Err(errno::ERR_INVAL),
            _ => {}
        }
    }

    if rela_sz == 0 {
        return Ok((0, 0, ELF64_RELA_SIZE));
    }

    let vaddr = rela_vaddr.ok_or(errno::ERR_INVAL)?;
    let entsize_u64 = rela_ent.unwrap_or(ELF64_RELA_SIZE as u64);
    if entsize_u64 < ELF64_RELA_SIZE as u64 || (rela_sz % entsize_u64) != 0 {
        return Err(errno::ERR_INVAL);
    }

    let rela_file_off =
        vaddr_range_to_file_offset(bytes, phoff, phentsize, phnum, vaddr, rela_sz)?;
    let rela_entsize = usize::try_from(entsize_u64).map_err(|_| errno::ERR_INVAL)?;
    let rela_count = usize::try_from(rela_sz / entsize_u64).map_err(|_| errno::ERR_INVAL)?;

    // Pre-validate every relocation entry before any domain creation occurs.
    for i in 0..rela_count {
        let entry_off = rela_file_off
            .checked_add(i.checked_mul(rela_entsize).ok_or(errno::ERR_INVAL)?)
            .ok_or(errno::ERR_INVAL)?;
        let r_offset = read_u64_le(bytes, entry_off)?;
        let r_info = read_u64_le(bytes, entry_off + 8)?;
        let _r_addend = read_u64_le(bytes, entry_off + 16)?;
        let r_type = (r_info & 0xFFFF_FFFF) as u32;

        if !is_supported_rela_type(r_type) {
            return Err(errno::ERR_INVAL);
        }
        if r_type != R_NONE {
            validate_rela_target(bytes, phoff, phentsize, phnum, r_offset)?;
        }
    }

    Ok((rela_file_off, rela_count, rela_entsize))
}

/// Parses and pre-validates an ELF64 image (`ET_EXEC` or `ET_DYN`), all of its `PT_LOAD`
/// program headers, and any `PT_DYNAMIC` `DT_RELA` relocations.
///
/// Validates:
/// - ELF magic (`\x7fELF`), `ELFCLASS64`, and `e_type` (`ET_EXEC` or `ET_DYN`)
/// - `e_phoff`, `e_phentsize >= 56`, `e_phnum` table bounds
/// - Every `PT_LOAD` segment's `p_filesz <= p_memsz`, file bounds, and VA overflow
/// - Strict W^X: rejects any `PT_LOAD` segment with both `PF_W` and `PF_X` (`ERR_PERM`)
///   or any relocation targeting an executable (`PF_X`) segment
/// - Every `DT_RELA` entry's relocation type (`R_NONE`, `R_AARCH64_RELATIVE`,
///   `R_X86_64_RELATIVE`, `R_RISCV_RELATIVE`) and `r_offset + 8` bounds against `PT_LOAD`
pub fn parse_elf64<'a>(bytes: &'a [u8]) -> Result<ParsedElf<'a>, i64> {
    if bytes.len() < ELF64_EHDR_SIZE {
        return Err(errno::ERR_INVAL);
    }
    if bytes[0..4] != ELF_MAGIC || bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(errno::ERR_INVAL);
    }

    let e_type = read_u16_le(bytes, 16)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(errno::ERR_INVAL);
    }

    #[cfg(all(
        target_os = "none",
        any(
            target_arch = "aarch64",
            target_arch = "x86_64",
            target_arch = "riscv64"
        )
    ))]
    {
        let e_machine = read_u16_le(bytes, 18)?;
        if e_machine != EXPECTED_ELF_MACHINE {
            return Err(errno::ERR_INVAL);
        }
    }

    let entry = read_u64_le(bytes, 24)?;
    let phoff_u64 = read_u64_le(bytes, 32)?;
    let phentsize = read_u16_le(bytes, 54)? as usize;
    let phnum = read_u16_le(bytes, 56)? as usize;

    if phentsize < ELF64_PHDR_SIZE {
        return Err(errno::ERR_INVAL);
    }
    let phoff = usize::try_from(phoff_u64).map_err(|_| errno::ERR_INVAL)?;
    let table_len = phnum.checked_mul(phentsize).ok_or(errno::ERR_INVAL)?;
    let table_end = phoff.checked_add(table_len).ok_or(errno::ERR_INVAL)?;
    if table_end > bytes.len() {
        return Err(errno::ERR_INVAL);
    }

    // Pre-validate all PT_LOAD segments so corrupt, W+X, or page-overlapping ELFs fail
    // before creating a domain.
    let page_mask = (PAGE_SIZE as u64) - 1;
    for i in 0..phnum {
        let off_i = phoff + i * phentsize;
        let Some(seg_i) = decode_phdr(bytes, off_i)? else {
            continue;
        };
        let start_i = seg_i.vaddr & !page_mask;
        let end_i = (seg_i.vaddr + seg_i.memsz + page_mask) & !page_mask;
        for j in (i + 1)..phnum {
            let off_j = phoff + j * phentsize;
            let Some(seg_j) = decode_phdr(bytes, off_j)? else {
                continue;
            };
            let start_j = seg_j.vaddr & !page_mask;
            let end_j = (seg_j.vaddr + seg_j.memsz + page_mask) & !page_mask;
            if start_i < end_j && start_j < end_i {
                return Err(errno::ERR_INVAL);
            }
        }
    }

    // Pre-validate PT_DYNAMIC -> DT_RELA relocations before creating a domain.
    let (rela_file_off, rela_count, rela_entsize) =
        parse_dynamic_relocations(bytes, phoff, phentsize, phnum)?;

    Ok(ParsedElf {
        e_type,
        entry,
        bytes,
        phoff,
        phentsize,
        phnum,
        rela_file_off,
        rela_count,
        rela_entsize,
    })
}

impl<'a> ParsedElf<'a> {
    /// Returns `true` if this image is a position-independent `ET_DYN` executable.
    #[inline]
    pub const fn is_pie(&self) -> bool {
        self.e_type == ET_DYN
    }

    /// Returns the number of pre-validated `DT_RELA` entries in this image.
    #[inline]
    pub const fn relocation_count(&self) -> usize {
        self.rela_count
    }

    /// Iterates over all non-empty `PT_LOAD` segments in program-header order.
    pub fn segments(&self) -> impl Iterator<Item = Result<ElfSegment<'a>, i64>> + '_ {
        let mut idx = 0usize;
        let bytes = self.bytes;
        let phoff = self.phoff;
        let phentsize = self.phentsize;
        let phnum = self.phnum;

        core::iter::from_fn(move || {
            while idx < phnum {
                let off = phoff + idx * phentsize;
                idx += 1;
                match decode_phdr(bytes, off) {
                    Ok(Some(seg)) => return Some(Ok(seg)),
                    Ok(None) => continue,
                    Err(e) => return Some(Err(e)),
                }
            }
            None
        })
    }

    /// Iterates over all pre-validated `DT_RELA` relocation entries.
    pub fn relocations(&self) -> impl Iterator<Item = Elf64Rela> + '_ {
        let mut idx = 0usize;
        let bytes = self.bytes;
        let base = self.rela_file_off;
        let count = self.rela_count;
        let entsize = self.rela_entsize;

        core::iter::from_fn(move || {
            if idx >= count {
                return None;
            }
            let off = base + idx * entsize;
            idx += 1;
            let r_offset = read_u64_le(bytes, off).ok()?;
            let r_info = read_u64_le(bytes, off + 8).ok()?;
            let r_addend = read_u64_le(bytes, off + 16).ok()? as i64;
            Some(Elf64Rela {
                r_offset,
                r_type: (r_info & 0xFFFF_FFFF) as u32,
                r_addend,
            })
        })
    }
}

/// Applies all `R_*_RELATIVE` relocations falling within segment `[seg_vaddr, seg_vaddr + seg_memsz)`
/// that overlap the staged scratch window covering link-time virtual range
/// `[chunk_va, chunk_va + window.len())`.
fn apply_relocations_to_window(
    parsed: &ParsedElf<'_>,
    load_bias: u64,
    seg_vaddr: u64,
    seg_memsz: u64,
    chunk_va: u64,
    window: &mut [u8],
) {
    if parsed.rela_count == 0 {
        return;
    }
    let seg_va_end = seg_vaddr.saturating_add(seg_memsz);
    let chunk_va_end = chunk_va.saturating_add(window.len() as u64);

    for rela in parsed.relocations() {
        if rela.r_type == R_NONE {
            continue;
        }
        let rel_start = rela.r_offset;
        let rel_end = rel_start.saturating_add(8);
        if rel_start < seg_vaddr || rel_end > seg_va_end {
            continue;
        }
        let ov_start = rel_start.max(chunk_va);
        let ov_end = rel_end.min(chunk_va_end);
        if ov_start < ov_end {
            let val = load_bias.wrapping_add(rela.r_addend as u64).to_le_bytes();
            let src_off = (ov_start - rel_start) as usize;
            let dst_off = (ov_start - chunk_va) as usize;
            let count = (ov_end - ov_start) as usize;
            window[dst_off..dst_off + count].copy_from_slice(&val[src_off..src_off + count]);
        }
    }
}

/// Builds an `OP_DOMAIN_CREATE` SQE.
///
/// Encoding:
/// - `cap_or_grant = cfg.endpoint_cap.raw()`
/// - `args = [cfg.quota_cap.raw(), cfg.trust_tier as u8, cfg.role, 0]`
#[inline]
pub const fn sqe_domain_create(cfg: SpawnConfig, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_DOMAIN_CREATE,
        flags: 0,
        cap_or_grant: cfg.endpoint_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [
            cfg.quota_cap.raw() as u64,
            cfg.trust_tier as u8 as u64,
            cfg.role,
            0,
        ],
    }
}

/// Builds an `OP_MEM_ALLOC` SQE allocating `num_pages` zeroed frames billed to `quota_cap`.
///
/// Encoding:
/// - `cap_or_grant = quota_cap.raw()`
/// - `args = [num_pages, 0, 0, 0]`
#[inline]
pub const fn sqe_mem_alloc(quota_cap: CapId, num_pages: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_MEM_ALLOC,
        flags: 0,
        cap_or_grant: quota_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [num_pages, 0, 0, 0],
    }
}

/// Maximum pages per `OP_MEM_ALLOC` / `OP_MEM_UNMAP` batch (2 MiB, matches kernel limit).
const MAX_CHUNK_PAGES: u64 = 512;

/// Builds an `OP_MEM_MAP` SQE mapping `mem_cap` into `target_dom_cap` at `dst_va` with `rights`.
///
/// Encoding (matches `kernel/src/domain.rs::op_mem_map`):
/// - `cap_or_grant = mem_cap.raw()`
/// - `args = [target_dom_cap.raw(), dst_va, rights, 0]`
#[inline]
pub const fn sqe_mem_map(
    mem_cap: CapId,
    target_dom_cap: CapId,
    dst_va: u64,
    rights: u32,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_MEM_MAP,
        flags: 0,
        cap_or_grant: mem_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [target_dom_cap.raw() as u64, dst_va, rights as u64, 0],
    }
}

/// Builds an `OP_MEM_UNMAP` SQE unmapping `[va, va + len)` from `target_dom_cap`.
///
/// Encoding:
/// - `cap_or_grant = target_dom_cap.raw()`
/// - `args = [va, len, 0, 0]`
#[inline]
pub const fn sqe_mem_unmap(target_dom_cap: CapId, va: u64, len: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_MEM_UNMAP,
        flags: 0,
        cap_or_grant: target_dom_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [va, len, 0, 0],
    }
}

/// Builds an `OP_VCORE_START` SQE starting a created domain's initial VCore at `entry_va`.
///
/// Encoding:
/// - `cap_or_grant = child_dom_cap.raw()`
/// - `args = [entry_va, 0, 0, 0]`
#[inline]
pub const fn sqe_vcore_start(child_dom_cap: CapId, entry_va: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_VCORE_START,
        flags: 0,
        cap_or_grant: child_dom_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [entry_va, 0, 0, 0],
    }
}

#[inline]
fn next_user_data(next_ud: &mut u64) -> u64 {
    let ud = *next_ud;
    *next_ud = next_ud.wrapping_add(1);
    ud
}

fn submit_checked(sys: &mut SystemRing, sqe: Sqe) -> Result<cairn_abi::Cqe, i64> {
    let cqe = sys.submit_sync(sqe)?;
    if cqe.result < 0 {
        Err(cqe.result)
    } else {
        Ok(cqe)
    }
}

fn close_cap_best_effort(sys: &mut SystemRing, cap: CapId, next_ud: &mut u64) {
    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_CLOSE,
        cap_or_grant: cap.raw(),
        user_data: next_user_data(next_ud),
        ..Sqe::default()
    });
}

fn load_segments_and_start(
    sys: &mut SystemRing,
    parsed: &ParsedElf<'_>,
    cfg: SpawnConfig,
    child_dom_cap: CapId,
    load_bias: u64,
    next_ud: &mut u64,
) -> Result<(), i64> {
    let page_size = PAGE_SIZE as u64;
    let page_mask = page_size - 1;
    let entry_va = parsed.entry.checked_add(load_bias).ok_or(errno::ERR_INVAL)?;

    for seg_res in parsed.segments() {
        let seg = seg_res?;
        let seg_start = seg.vaddr & !page_mask;
        let seg_end = seg
            .vaddr
            .checked_add(seg.memsz)
            .and_then(|v| v.checked_add(page_mask))
            .ok_or(errno::ERR_INVAL)?
            & !page_mask;
        let _biased_end = seg_end.checked_add(load_bias).ok_or(errno::ERR_INVAL)?;
        let seg_len = seg_end - seg_start;
        let num_pages = seg_len / page_size;
        if num_pages == 0 {
            continue;
        }
        let file_va_start = seg.vaddr;
        let file_va_end = seg
            .vaddr
            .checked_add(seg.data.len() as u64)
            .ok_or(errno::ERR_INVAL)?;

        let mut chunk_va = seg_start;
        let mut remaining_pages = num_pages;
        while remaining_pages > 0 {
            let chunk_pages = remaining_pages.min(MAX_CHUNK_PAGES);
            let chunk_len = chunk_pages * page_size;
            let chunk_va_end = chunk_va + chunk_len;
            let dst_va = chunk_va.checked_add(load_bias).ok_or(errno::ERR_INVAL)?;
            let scratch_base =
                usize::try_from(cfg.loader_scratch_va).map_err(|_| errno::ERR_INVAL)?;
            let chunk_len_usize = usize::try_from(chunk_len).map_err(|_| errno::ERR_INVAL)?;
            let _scratch_end = scratch_base
                .checked_add(chunk_len_usize)
                .ok_or(errno::ERR_INVAL)?;

            let alloc_cqe = submit_checked(
                sys,
                sqe_mem_alloc(cfg.quota_cap, chunk_pages, next_user_data(next_ud)),
            )?;
            let mem_cap = CapId(alloc_cqe.result as u32);

            let map_self_res = submit_checked(
                sys,
                sqe_mem_map(
                    mem_cap,
                    CapId::SELF_DOMAIN,
                    cfg.loader_scratch_va,
                    cap_rights::READ | cap_rights::WRITE,
                    next_user_data(next_ud),
                ),
            );
            if let Err(e) = map_self_res {
                close_cap_best_effort(sys, mem_cap, next_ud);
                return Err(e);
            }

            // Copy overlapping initialized file bytes into the scratch mapping
            // (fresh frames are already zeroed by the kernel for `.bss`), then apply
            // any PIE `R_*_RELATIVE` relocations directly in the RW scratch window
            // so the child mapping preserves strict W^X.
            {
                // SAFETY: `OP_MEM_MAP` succeeded for
                // `[loader_scratch_va, loader_scratch_va + chunk_len)` with RW rights.
                let scratch_window = unsafe {
                    core::slice::from_raw_parts_mut(scratch_base as *mut u8, chunk_len_usize)
                };
                let copy_start = chunk_va.max(file_va_start);
                let copy_end = chunk_va_end.min(file_va_end);
                if copy_start < copy_end {
                    let dst_off = (copy_start - chunk_va) as usize;
                    let src_off = (copy_start - file_va_start) as usize;
                    let count = (copy_end - copy_start) as usize;
                    scratch_window[dst_off..dst_off + count]
                        .copy_from_slice(&seg.data[src_off..src_off + count]);
                }
                if (seg.rights & cap_rights::EXEC) == 0 {
                    apply_relocations_to_window(
                        parsed,
                        load_bias,
                        seg.vaddr,
                        seg.memsz,
                        chunk_va,
                        scratch_window,
                    );
                }
            }

            let unmap_res = submit_checked(
                sys,
                sqe_mem_unmap(
                    CapId::SELF_DOMAIN,
                    cfg.loader_scratch_va,
                    chunk_len,
                    next_user_data(next_ud),
                ),
            );
            if let Err(e) = unmap_res {
                close_cap_best_effort(sys, mem_cap, next_ud);
                return Err(e);
            }

            let map_child_res = submit_checked(
                sys,
                sqe_mem_map(
                    mem_cap,
                    child_dom_cap,
                    dst_va,
                    seg.rights,
                    next_user_data(next_ud),
                ),
            );
            // Close our local `mem_cap` handle so loader CSpace slots never leak
            // (OP_CAP_CLOSE only drops our slot; child page tables keep the frames live).
            close_cap_best_effort(sys, mem_cap, next_ud);
            map_child_res?;

            chunk_va = chunk_va_end;
            remaining_pages -= chunk_pages;
        }
    }

    let _ = submit_checked(
        sys,
        sqe_vcore_start(child_dom_cap, entry_va, next_user_data(next_ud)),
    )?;
    Ok(())
}

/// Spawns a new isolated child domain completely from userspace ELF64 bytes (`ET_EXEC` or
/// position-independent `ET_DYN` with per-domain load-base ASLR).
///
/// Performs upfront ELF64, strict-W^X, and `DT_RELA` relocation validation before creating
/// the domain. If any subsequent step fails, revokes `child_dom_cap` with
/// [`sqe_flags::FORCE_CASCADE`] before returning the error.
///
/// Returns `(child_domain_cap, child_domain_id)` on success.
pub fn spawn_elf_from_bytes(
    sys: &mut SystemRing,
    elf_bytes: &[u8],
    cfg: SpawnConfig,
    next_ud: &mut u64,
) -> Result<(CapId, u32), i64> {
    spawn_elf_from_bytes_with_hook(sys, elf_bytes, cfg, next_ud, |_, _, _| Ok(()))
}

/// Variant of [`spawn_elf_from_bytes`] invoking `pre_start(sys, next_ud, child_dom_cap)`
/// after `OP_DOMAIN_CREATE` and BEFORE starting the child VCore (e.g. to map direct
/// service SPSC rings into the child domain's `VSpace`/`CSpace`).
pub fn spawn_elf_from_bytes_with_hook(
    sys: &mut SystemRing,
    elf_bytes: &[u8],
    cfg: SpawnConfig,
    next_ud: &mut u64,
    mut pre_start: impl FnMut(&mut SystemRing, &mut u64, CapId) -> Result<(), i64>,
) -> Result<(CapId, u32), i64> {
    if cfg.loader_scratch_va == 0 || (cfg.loader_scratch_va & ((PAGE_SIZE as u64) - 1)) != 0 {
        return Err(errno::ERR_INVAL);
    }

    // Parse and pre-validate all PT_LOAD segments and DT_RELA entries before
    // creating any kernel objects.
    let parsed = parse_elf64(elf_bytes)?;

    let load_bias = if parsed.is_pie() {
        let clock_entropy = sys
            .submit_sync(crate::app::sqe_sys_info(
                crate::app::SYS_INFO_BOOT_MODE_AND_CLOCK,
                next_user_data(next_ud),
            ))
            .map(|cqe| cqe.aux64 ^ ((cqe.aux32 as u64) << 32) ^ (cqe.result as u64))
            .unwrap_or(0);
        let seed = clock_entropy
            ^ parsed.entry.rotate_left(17)
            ^ (elf_bytes.len() as u64).rotate_left(33);
        choose_pie_load_bias(seed)
    } else {
        0
    };

    let create_cqe = submit_checked(sys, sqe_domain_create(cfg, next_user_data(next_ud)))?;
    let child_dom_cap = CapId(create_cqe.result as u32);
    let child_dom_id = create_cqe.aux32;

    if let Err(e) = pre_start(sys, next_ud, child_dom_cap) {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_REVOKE,
            flags: sqe_flags::FORCE_CASCADE,
            cap_or_grant: child_dom_cap.raw(),
            user_data: next_user_data(next_ud),
            ..Sqe::default()
        });
        return Err(e);
    }

    if let Err(e) = load_segments_and_start(sys, &parsed, cfg, child_dom_cap, load_bias, next_ud) {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_REVOKE,
            flags: sqe_flags::FORCE_CASCADE,
            cap_or_grant: child_dom_cap.raw(),
            user_data: next_user_data(next_ud),
            ..Sqe::default()
        });
        return Err(e);
    }

    Ok((child_dom_cap, child_dom_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    struct TestPhdr {
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
    }

    fn build_elf64(entry: u64, phdrs: &[TestPhdr], payload: &[u8]) -> Vec<u8> {
        let phoff = ELF64_EHDR_SIZE as u64;
        let ph_table_len = phdrs.len() * ELF64_PHDR_SIZE;
        let data_base = ELF64_EHDR_SIZE + ph_table_len;
        let mut out = vec![0u8; data_base + payload.len()];

        // ELF64 header
        out[0..4].copy_from_slice(&ELF_MAGIC);
        out[4] = ELFCLASS64;
        out[5] = 1; // ELFDATA2LSB
        out[6] = 1; // EV_CURRENT
        out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        out[24..32].copy_from_slice(&entry.to_le_bytes());
        out[32..40].copy_from_slice(&phoff.to_le_bytes());
        out[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
        out[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
        out[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());

        // Program headers
        for (i, p) in phdrs.iter().enumerate() {
            let off = ELF64_EHDR_SIZE + i * ELF64_PHDR_SIZE;
            out[off..off + 4].copy_from_slice(&p.p_type.to_le_bytes());
            out[off + 4..off + 8].copy_from_slice(&p.p_flags.to_le_bytes());
            out[off + 8..off + 16].copy_from_slice(&p.p_offset.to_le_bytes());
            out[off + 16..off + 24].copy_from_slice(&p.p_vaddr.to_le_bytes());
            out[off + 32..off + 40].copy_from_slice(&p.p_filesz.to_le_bytes());
            out[off + 40..off + 48].copy_from_slice(&p.p_memsz.to_le_bytes());
        }

        out[data_base..].copy_from_slice(payload);
        out
    }

    #[test]
    fn parse_valid_multi_segment_elf64() {
        let data_base = (ELF64_EHDR_SIZE + 3 * ELF64_PHDR_SIZE) as u64;
        let payload = b"CODE_BYTES_12345DATA_INIT";
        let phdrs = [
            // .text (RX)
            TestPhdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: data_base,
                p_vaddr: 0x0040_0000,
                p_filesz: 16,
                p_memsz: 16,
            },
            // PT_NOTE (ignored)
            TestPhdr {
                p_type: 4,
                p_flags: PF_R,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
            },
            // .data + .bss (RW)
            TestPhdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: data_base + 16,
                p_vaddr: 0x0040_2000,
                p_filesz: 9,
                p_memsz: 4096,
            },
        ];

        let elf = build_elf64(0x0040_0004, &phdrs, payload);
        let parsed = parse_elf64(&elf).expect("valid ELF64 must parse");
        assert_eq!(parsed.entry, 0x0040_0004);

        let segs: Vec<ElfSegment<'_>> = parsed
            .segments()
            .collect::<Result<Vec<_>, _>>()
            .expect("segments must succeed");
        assert_eq!(segs.len(), 2);

        assert_eq!(segs[0].vaddr, 0x0040_0000);
        assert_eq!(segs[0].memsz, 16);
        assert_eq!(segs[0].data, b"CODE_BYTES_12345");
        assert_eq!(segs[0].rights, cap_rights::READ | cap_rights::EXEC);

        assert_eq!(segs[1].vaddr, 0x0040_2000);
        assert_eq!(segs[1].memsz, 4096);
        assert_eq!(segs[1].data, b"DATA_INIT");
        assert_eq!(segs[1].rights, cap_rights::READ | cap_rights::WRITE);
    }

    #[test]
    fn parse_rejects_wx_segment_with_err_perm() {
        let data_base = (ELF64_EHDR_SIZE + ELF64_PHDR_SIZE) as u64;
        let phdrs = [TestPhdr {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_W | PF_X,
            p_offset: data_base,
            p_vaddr: 0x0040_0000,
            p_filesz: 4,
            p_memsz: 4,
        }];
        let elf = build_elf64(0x0040_0000, &phdrs, b"\x00\x00\x00\x00");
        assert_eq!(parse_elf64(&elf).unwrap_err(), errno::ERR_PERM);
    }

    #[test]
    fn parse_rejects_bad_magic_class_and_truncation() {
        // Too short
        assert_eq!(parse_elf64(&[0x7F, b'E', b'L', b'F']).unwrap_err(), errno::ERR_INVAL);

        // Bad magic
        let mut bad_magic = build_elf64(0x1000, &[], &[]);
        bad_magic[0] = 0x00;
        assert_eq!(parse_elf64(&bad_magic).unwrap_err(), errno::ERR_INVAL);

        // Wrong class (ELF32 = 1)
        let mut elf32 = build_elf64(0x1000, &[], &[]);
        elf32[4] = 1;
        assert_eq!(parse_elf64(&elf32).unwrap_err(), errno::ERR_INVAL);

        // p_filesz > p_memsz
        let data_base = (ELF64_EHDR_SIZE + ELF64_PHDR_SIZE) as u64;
        let bad_sz = build_elf64(
            0x40_0000,
            &[TestPhdr {
                p_type: PT_LOAD,
                p_flags: PF_R,
                p_offset: data_base,
                p_vaddr: 0x40_0000,
                p_filesz: 16,
                p_memsz: 8,
            }],
            &[0u8; 16],
        );
        assert_eq!(parse_elf64(&bad_sz).unwrap_err(), errno::ERR_INVAL);

        // Segment payload truncated past EOF
        let trunc = build_elf64(
            0x40_0000,
            &[TestPhdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: data_base,
                p_vaddr: 0x40_0000,
                p_filesz: 64,
                p_memsz: 64,
            }],
            &[0u8; 16],
        );
        assert_eq!(parse_elf64(&trunc).unwrap_err(), errno::ERR_INVAL);
    }

    #[test]
    fn loader_sqe_encodings() {
        let cfg = SpawnConfig {
            quota_cap: CapId(48),
            trust_tier: TrustTier::User,
            endpoint_cap: CapId(3),
            role: 1,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let create = sqe_domain_create(cfg, 10);
        assert_eq!(create.opcode, opcode::OP_DOMAIN_CREATE);
        assert_eq!(create.cap_or_grant, 3);
        assert_eq!(create.args, [48, TrustTier::User as u8 as u64, 1, 0]);

        let alloc = sqe_mem_alloc(CapId(48), 4, 11);
        assert_eq!(alloc.opcode, opcode::OP_MEM_ALLOC);
        assert_eq!(alloc.cap_or_grant, 48);
        assert_eq!(alloc.args, [4, 0, 0, 0]);

        let map = sqe_mem_map(
            CapId(55),
            CapId(9),
            0x0040_0000,
            cap_rights::READ | cap_rights::EXEC,
            12,
        );
        assert_eq!(map.opcode, opcode::OP_MEM_MAP);
        assert_eq!(map.cap_or_grant, 55);
        assert_eq!(
            map.args,
            [
                9,
                0x0040_0000,
                (cap_rights::READ | cap_rights::EXEC) as u64,
                0
            ]
        );

        let unmap = sqe_mem_unmap(CapId::SELF_DOMAIN, DEFAULT_LOADER_SCRATCH_VA, 16384, 13);
        assert_eq!(unmap.opcode, opcode::OP_MEM_UNMAP);
        assert_eq!(unmap.cap_or_grant, CapId::SELF_DOMAIN.raw());
        assert_eq!(unmap.args, [DEFAULT_LOADER_SCRATCH_VA, 16384, 0, 0]);

        let start = sqe_vcore_start(CapId(9), 0x0040_0000, 14);
        assert_eq!(start.opcode, opcode::OP_VCORE_START);
        assert_eq!(start.cap_or_grant, 9);
        assert_eq!(start.args, [0x0040_0000, 0, 0, 0]);
    }

    #[test]
    fn resolve_elf_symbol_decodes_symtab_and_offsets() {
        let strtab = b"\0_start\0crash_fn\0";
        let mut img = std::vec![0u8; 512];
        img[0..4].copy_from_slice(&ELF_MAGIC);
        img[4] = ELFCLASS64;
        // 3 section headers (NULL, .symtab, .strtab) starting at offset 256.
        let shoff: u64 = 256;
        img[40..48].copy_from_slice(&shoff.to_le_bytes());
        img[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
        img[60..62].copy_from_slice(&3u16.to_le_bytes());

        // .strtab at offset 64.
        let str_off = 64usize;
        img[str_off..str_off + strtab.len()].copy_from_slice(strtab);

        // .symtab at offset 128 (2 entries: `_start` @ 0x400000 size 0x40, `crash_fn` @ 0x400100 size 0x80).
        let sym_off = 128usize;
        // Entry 0: `_start` (st_name = 1, FUNC = 2)
        img[sym_off..sym_off + 4].copy_from_slice(&1u32.to_le_bytes());
        img[sym_off + 4] = 0x12; // STB_GLOBAL | STT_FUNC
        img[sym_off + 8..sym_off + 16].copy_from_slice(&0x40_0000u64.to_le_bytes());
        img[sym_off + 16..sym_off + 24].copy_from_slice(&0x40u64.to_le_bytes());
        // Entry 1: `crash_fn` (st_name = 8, FUNC = 2)
        let sym1 = sym_off + ELF64_SYM_SIZE;
        img[sym1..sym1 + 4].copy_from_slice(&8u32.to_le_bytes());
        img[sym1 + 4] = 0x12;
        img[sym1 + 8..sym1 + 16].copy_from_slice(&0x40_0100u64.to_le_bytes());
        img[sym1 + 16..sym1 + 24].copy_from_slice(&0x80u64.to_le_bytes());

        // Section 1: SHT_SYMTAB (linked to section 2)
        let sh1 = 256 + ELF64_SHDR_SIZE;
        img[sh1 + 4..sh1 + 8].copy_from_slice(&SHT_SYMTAB.to_le_bytes());
        img[sh1 + 24..sh1 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes());
        img[sh1 + 32..sh1 + 40].copy_from_slice(&((2 * ELF64_SYM_SIZE) as u64).to_le_bytes());
        img[sh1 + 40..sh1 + 44].copy_from_slice(&2u32.to_le_bytes());
        img[sh1 + 56..sh1 + 64].copy_from_slice(&(ELF64_SYM_SIZE as u64).to_le_bytes());

        // Section 2: SHT_STRTAB
        let sh2 = 256 + 2 * ELF64_SHDR_SIZE;
        img[sh2 + 4..sh2 + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        img[sh2 + 24..sh2 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
        img[sh2 + 32..sh2 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());

        assert_eq!(resolve_elf_symbol(&img, 0x40_0010), Some(("_start", 0x10)));
        assert_eq!(resolve_elf_symbol(&img, 0x40_0134), Some(("crash_fn", 0x34)));
        assert_eq!(resolve_elf_symbol(&img, 0x40_0999), None);
    }

    #[test]
    fn cairn_abi_layer_detects_l1_l2_and_defaults_to_native() {
        let data_base = (ELF64_EHDR_SIZE + ELF64_PHDR_SIZE) as u64;
        let l1_elf = build_elf64(
            0x40_0000,
            &[TestPhdr {
                p_type: PT_LOAD,
                p_flags: PF_R,
                p_offset: data_base,
                p_vaddr: 0x40_1000,
                p_filesz: 16,
                p_memsz: 16,
            }],
            b"CAIRN_ABI\0L1\0\0\0\0",
        );
        assert_eq!(cairn_abi_layer(&l1_elf), CairnAbiLayer::CompatL1);
        assert_eq!(cairn_abi_layer(&l1_elf).as_str(), "compat-l1");

        let native_elf = build_elf64(
            0x40_0000,
            &[TestPhdr {
                p_type: PT_LOAD,
                p_flags: PF_R,
                p_offset: data_base,
                p_vaddr: 0x40_1000,
                p_filesz: 16,
                p_memsz: 16,
            }],
            b"plain rodata....",
        );
        assert_eq!(cairn_abi_layer(&native_elf), CairnAbiLayer::Native);
    }

    #[test]
    fn is_foreign_linux_elf_detects_et_exec_and_pt_interp_pie() {
        let mut et_exec = vec![0u8; 64];
        et_exec[0..4].copy_from_slice(b"\x7fELF");
        et_exec[4] = 2;
        et_exec[5] = 1;
        et_exec[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        assert!(is_foreign_linux_elf(&et_exec));

        let mut dyn_pie = vec![0u8; 64 + 56];
        dyn_pie[0..4].copy_from_slice(b"\x7fELF");
        dyn_pie[4] = 2;
        dyn_pie[5] = 1;
        dyn_pie[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        dyn_pie[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        dyn_pie[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        dyn_pie[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        dyn_pie[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD only -> Cairn native PIE
        assert!(!is_foreign_linux_elf(&dyn_pie));
        dyn_pie[64..68].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP -> foreign Linux PIE
        assert!(is_foreign_linux_elf(&dyn_pie));
    }

    fn build_elf64_typed(e_type: u16, entry: u64, phdrs: &[TestPhdr], payload: &[u8]) -> Vec<u8> {
        let mut out = build_elf64(entry, phdrs, payload);
        out[16..18].copy_from_slice(&e_type.to_le_bytes());
        out
    }

    fn push_dyn(buf: &mut Vec<u8>, tag: u64, val: u64) {
        buf.extend_from_slice(&tag.to_le_bytes());
        buf.extend_from_slice(&val.to_le_bytes());
    }

    fn push_rela(buf: &mut Vec<u8>, offset: u64, r_type: u32, addend: i64) {
        buf.extend_from_slice(&offset.to_le_bytes());
        buf.extend_from_slice(&(r_type as u64).to_le_bytes());
        buf.extend_from_slice(&(addend as u64).to_le_bytes());
    }

    fn build_pie_with_relas(relas: &[(u64, u32, i64)], extra_dyn: &[(u64, u64)]) -> Vec<u8> {
        // Layout:
        //   PT_LOAD[0] (RX): .text @ VA 0x1000 (16 bytes)
        //   PT_LOAD[1] (R):  .rela.dyn @ VA 0x2000 (relas)
        //   PT_LOAD[2] (RW): .data + .got + .dynamic @ VA 0x3000 (256 bytes + dynamic table)
        //   PT_DYNAMIC:      pointing to .dynamic inside PT_LOAD[2]
        let phdr_count = 4usize;
        let data_base = (ELF64_EHDR_SIZE + phdr_count * ELF64_PHDR_SIZE) as u64;

        let text_bytes = [0x90u8; 16];
        let mut rela_bytes = Vec::new();
        for &(off, ty, add) in relas {
            push_rela(&mut rela_bytes, off, ty, add);
        }

        let mut dyn_bytes = Vec::new();
        if !rela_bytes.is_empty() {
            push_dyn(&mut dyn_bytes, DT_RELA, 0x2000);
            push_dyn(&mut dyn_bytes, DT_RELASZ, rela_bytes.len() as u64);
            push_dyn(&mut dyn_bytes, DT_RELAENT, ELF64_RELA_SIZE as u64);
        }
        for &(tag, val) in extra_dyn {
            push_dyn(&mut dyn_bytes, tag, val);
        }
        push_dyn(&mut dyn_bytes, DT_NULL, 0);

        let mut data_seg = vec![0u8; 256];
        let dyn_in_data_off = data_seg.len() as u64;
        data_seg.extend_from_slice(&dyn_bytes);

        let text_off = data_base;
        let rela_off = text_off + text_bytes.len() as u64;
        let data_off = rela_off + rela_bytes.len() as u64;
        let dyn_off = data_off + dyn_in_data_off;

        let mut payload = Vec::new();
        payload.extend_from_slice(&text_bytes);
        payload.extend_from_slice(&rela_bytes);
        payload.extend_from_slice(&data_seg);

        let phdrs = [
            TestPhdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: text_off,
                p_vaddr: 0x1000,
                p_filesz: text_bytes.len() as u64,
                p_memsz: text_bytes.len() as u64,
            },
            TestPhdr {
                p_type: PT_LOAD,
                p_flags: PF_R,
                p_offset: rela_off,
                p_vaddr: 0x2000,
                p_filesz: rela_bytes.len() as u64,
                p_memsz: (rela_bytes.len().max(16)) as u64,
            },
            TestPhdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: data_off,
                p_vaddr: 0x3000,
                p_filesz: data_seg.len() as u64,
                p_memsz: 4096,
            },
            TestPhdr {
                p_type: PT_DYNAMIC,
                p_flags: PF_R | PF_W,
                p_offset: dyn_off,
                p_vaddr: 0x3000 + dyn_in_data_off,
                p_filesz: dyn_bytes.len() as u64,
                p_memsz: dyn_bytes.len() as u64,
            },
        ];

        build_elf64_typed(ET_DYN, 0x1000, &phdrs, &payload)
    }

    #[test]
    fn parse_et_dyn_and_apply_all_arch_relative_relocations() {
        let relas = [
            (0x3000, R_AARCH64_RELATIVE, 0x1000),
            (0x3008, R_X86_64_RELATIVE, 0x3040),
            (0x3010, R_RISCV_RELATIVE, 0x2008),
            (0x0000, R_NONE, 0),
        ];
        let elf = build_pie_with_relas(&relas, &[]);
        let parsed = parse_elf64(&elf).expect("valid ET_DYN PIE must parse");
        assert_eq!(parsed.e_type, ET_DYN);
        assert!(parsed.is_pie());
        assert_eq!(parsed.entry, 0x1000);
        assert_eq!(parsed.relocation_count(), 4);

        let decoded: Vec<Elf64Rela> = parsed.relocations().collect();
        assert_eq!(
            decoded,
            vec![
                Elf64Rela {
                    r_offset: 0x3000,
                    r_type: R_AARCH64_RELATIVE,
                    r_addend: 0x1000,
                },
                Elf64Rela {
                    r_offset: 0x3008,
                    r_type: R_X86_64_RELATIVE,
                    r_addend: 0x3040,
                },
                Elf64Rela {
                    r_offset: 0x3010,
                    r_type: R_RISCV_RELATIVE,
                    r_addend: 0x2008,
                },
                Elf64Rela {
                    r_offset: 0x0000,
                    r_type: R_NONE,
                    r_addend: 0,
                },
            ]
        );

        let load_bias = 0x0123_4000u64;
        let mut window = vec![0u8; PAGE_SIZE];
        apply_relocations_to_window(&parsed, load_bias, 0x3000, 4096, 0x3000, &mut window);
        assert_eq!(
            u64::from_le_bytes(window[0..8].try_into().unwrap()),
            load_bias + 0x1000
        );
        assert_eq!(
            u64::from_le_bytes(window[8..16].try_into().unwrap()),
            load_bias + 0x3040
        );
        assert_eq!(
            u64::from_le_bytes(window[16..24].try_into().unwrap()),
            load_bias + 0x2008
        );
    }

    #[test]
    fn parse_rejects_unsupported_rela_type_oob_offset_and_wx_pie() {
        // Unsupported relocation type (e.g., R_X86_64_GLOB_DAT = 6)
        let bad_type = build_pie_with_relas(&[(0x3000, 6, 0x1000)], &[]);
        assert_eq!(parse_elf64(&bad_type).unwrap_err(), errno::ERR_INVAL);

        // OOB r_offset (outside any PT_LOAD segment)
        let oob = build_pie_with_relas(&[(0x9000, R_AARCH64_RELATIVE, 0x1000)], &[]);
        assert_eq!(parse_elf64(&oob).unwrap_err(), errno::ERR_INVAL);

        // Partially OOB r_offset (r_offset + 8 crosses segment end 0x4000)
        let partial_oob = build_pie_with_relas(&[(0x3FFC, R_X86_64_RELATIVE, 0x1000)], &[]);
        assert_eq!(parse_elf64(&partial_oob).unwrap_err(), errno::ERR_INVAL);

        // Relocation targeting RX .text segment violates W^X -> ERR_PERM
        let text_reloc = build_pie_with_relas(&[(0x1000, R_RISCV_RELATIVE, 0x1000)], &[]);
        assert_eq!(parse_elf64(&text_reloc).unwrap_err(), errno::ERR_PERM);

        // Non-zero DT_RELSZ (unsupported DT_REL) rejected with ERR_INVAL
        let bad_rel = build_pie_with_relas(&[(0x3000, R_AARCH64_RELATIVE, 0x1000)], &[(DT_RELSZ, 16)]);
        assert_eq!(parse_elf64(&bad_rel).unwrap_err(), errno::ERR_INVAL);

        // W+X PT_LOAD on ET_DYN rejected with ERR_PERM
        let data_base = (ELF64_EHDR_SIZE + ELF64_PHDR_SIZE) as u64;
        let wx_pie = build_elf64_typed(
            ET_DYN,
            0x1000,
            &[TestPhdr {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W | PF_X,
                p_offset: data_base,
                p_vaddr: 0x1000,
                p_filesz: 8,
                p_memsz: 8,
            }],
            &[0u8; 8],
        );
        assert_eq!(parse_elf64(&wx_pie).unwrap_err(), errno::ERR_PERM);

        // Big-endian (EI_DATA = 2) rejected with ERR_INVAL
        let mut be_elf = build_elf64(0x1000, &[], &[]);
        be_elf[5] = 2;
        assert_eq!(parse_elf64(&be_elf).unwrap_err(), errno::ERR_INVAL);

        // Overlapping PT_LOAD segments (same page or shared 4 KiB boundary) rejected
        let ov_base = (ELF64_EHDR_SIZE + 2 * ELF64_PHDR_SIZE) as u64;
        let overlapping = build_elf64_typed(
            ET_DYN,
            0x1000,
            &[
                TestPhdr {
                    p_type: PT_LOAD,
                    p_flags: PF_R,
                    p_offset: ov_base,
                    p_vaddr: 0x1000,
                    p_filesz: 16,
                    p_memsz: 16,
                },
                TestPhdr {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_X,
                    p_offset: ov_base,
                    p_vaddr: 0x1000,
                    p_filesz: 16,
                    p_memsz: 16,
                },
            ],
            &[0u8; 16],
        );
        assert_eq!(parse_elf64(&overlapping).unwrap_err(), errno::ERR_INVAL);

        let shared_page = build_elf64(
            0x1000,
            &[
                TestPhdr {
                    p_type: PT_LOAD,
                    p_flags: PF_R | PF_X,
                    p_offset: ov_base,
                    p_vaddr: 0x1000,
                    p_filesz: 16,
                    p_memsz: 0x800,
                },
                TestPhdr {
                    p_type: PT_LOAD,
                    p_flags: PF_R,
                    p_offset: ov_base + 16,
                    p_vaddr: 0x1800,
                    p_filesz: 16,
                    p_memsz: 0x800,
                },
            ],
            &[0u8; 32],
        );
        assert_eq!(parse_elf64(&shared_page).unwrap_err(), errno::ERR_INVAL);
    }

    #[test]
    fn resolve_elf_symbol_handles_overflowing_sym_entsize() {
        let mut img = std::vec![0u8; 512];
        img[0..4].copy_from_slice(&ELF_MAGIC);
        img[4] = ELFCLASS64;
        img[40..48].copy_from_slice(&256u64.to_le_bytes());
        img[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
        img[60..62].copy_from_slice(&3u16.to_le_bytes());

        // Section 1: SHT_SYMTAB with crafted sh_entsize = u64::MAX (would wrap cur += sym_entsize)
        let sh1 = 256 + ELF64_SHDR_SIZE;
        img[sh1 + 4..sh1 + 8].copy_from_slice(&SHT_SYMTAB.to_le_bytes());
        img[sh1 + 24..sh1 + 32].copy_from_slice(&128u64.to_le_bytes());
        img[sh1 + 32..sh1 + 40].copy_from_slice(&48u64.to_le_bytes());
        img[sh1 + 40..sh1 + 44].copy_from_slice(&2u32.to_le_bytes());
        img[sh1 + 56..sh1 + 64].copy_from_slice(&u64::MAX.to_le_bytes());

        // Section 2: SHT_STRTAB
        let sh2 = 256 + 2 * ELF64_SHDR_SIZE;
        img[sh2 + 4..sh2 + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        img[sh2 + 24..sh2 + 32].copy_from_slice(&64u64.to_le_bytes());
        img[sh2 + 32..sh2 + 40].copy_from_slice(&16u64.to_le_bytes());

        assert_eq!(resolve_elf_symbol(&img, 0x40_0000), None);
    }

    #[test]
    fn choose_pie_load_bias_is_page_aligned_in_range_and_distinct() {
        let mut prev = choose_pie_load_bias(0xDEAD_BEEF);
        let mut seen = std::collections::BTreeSet::new();
        seen.insert(prev);

        // Even with identical clock entropy, consecutive spawns MUST always differ.
        for _ in 0..64 {
            let cur = choose_pie_load_bias(0xDEAD_BEEF);
            assert!(cur >= PIE_LOAD_BASE_MIN && cur < PIE_LOAD_BASE_MAX);
            assert_eq!(cur & ((PAGE_SIZE as u64) - 1), 0);
            assert_ne!(cur, prev);
            seen.insert(cur);
            prev = cur;
        }
        // Should spread widely across the ASLR slot window.
        assert!(seen.len() > 50);
    }

    #[test]
    fn resolve_elf_symbol_with_bias_handles_relocated_pie() {
        let strtab = b"\0_start\0pie_fn\0";
        let mut img = vec![0u8; 512];
        img[0..4].copy_from_slice(&ELF_MAGIC);
        img[4] = ELFCLASS64;
        img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        let shoff: u64 = 256;
        img[40..48].copy_from_slice(&shoff.to_le_bytes());
        img[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
        img[60..62].copy_from_slice(&3u16.to_le_bytes());

        let str_off = 64usize;
        img[str_off..str_off + strtab.len()].copy_from_slice(strtab);

        let sym_off = 128usize;
        img[sym_off..sym_off + 4].copy_from_slice(&1u32.to_le_bytes());
        img[sym_off + 4] = 0x12;
        img[sym_off + 8..sym_off + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        img[sym_off + 16..sym_off + 24].copy_from_slice(&0x40u64.to_le_bytes());

        let sym1 = sym_off + ELF64_SYM_SIZE;
        img[sym1..sym1 + 4].copy_from_slice(&8u32.to_le_bytes());
        img[sym1 + 4] = 0x12;
        img[sym1 + 8..sym1 + 16].copy_from_slice(&0x1200u64.to_le_bytes());
        img[sym1 + 16..sym1 + 24].copy_from_slice(&0x80u64.to_le_bytes());

        let sh1 = 256 + ELF64_SHDR_SIZE;
        img[sh1 + 4..sh1 + 8].copy_from_slice(&SHT_SYMTAB.to_le_bytes());
        img[sh1 + 24..sh1 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes());
        img[sh1 + 32..sh1 + 40].copy_from_slice(&((2 * ELF64_SYM_SIZE) as u64).to_le_bytes());
        img[sh1 + 40..sh1 + 44].copy_from_slice(&2u32.to_le_bytes());
        img[sh1 + 56..sh1 + 64].copy_from_slice(&(ELF64_SYM_SIZE as u64).to_le_bytes());

        let sh2 = 256 + 2 * ELF64_SHDR_SIZE;
        img[sh2 + 4..sh2 + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        img[sh2 + 24..sh2 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
        img[sh2 + 32..sh2 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());

        let bias = 0x0150_0000u64;
        assert_eq!(
            resolve_elf_symbol_with_bias(&img, bias + 0x1018, bias),
            Some(("_start", 0x18))
        );
        assert_eq!(
            resolve_elf_symbol_with_bias(&img, bias + 0x1230, bias),
            Some(("pie_fn", 0x30))
        );
        assert_eq!(resolve_elf_symbol_with_bias(&img, 0x1018, bias), None);
    }
}
