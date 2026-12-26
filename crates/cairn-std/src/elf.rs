//! Pure userspace ELF64 `PT_LOAD` parser and strict-W^X domain spawner.
//!
//! Mirrors the microkernel's ELF64 validation and W^X policy (`kernel/src/elf.rs`)
//! completely in userspace so a root supervisor (`init`) or shell (`cairn-sh`) can
//! parse ELF64 binaries from a tar `initrd` and spawn isolated child domains using
//! only explicit capability syscalls (`OP_DOMAIN_CREATE`, `OP_MEM_ALLOC`, `OP_MEM_MAP`,
//! `OP_MEM_UNMAP`, `OP_CAP_CLOSE`, `OP_VCORE_START`, and `OP_CAP_REVOKE` on rollback).

use cairn_abi::{CapId, PAGE_SIZE, Sqe, TrustTier, cap_rights, errno, opcode, sqe_flags};
use cairn_rt::SystemRing;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;
const PF_R: u32 = 1 << 2;

const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;
const ELF64_SHDR_SIZE: usize = 64;
const ELF64_SYM_SIZE: usize = 24;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;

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

/// Resolve a virtual instruction pointer `pc` against an ELF64 image's `.symtab`/`.strtab`
/// sections, returning `(symbol_name, offset_within_symbol)` for crash diagnostics.
///
/// Pure safe bounds-checked parsing — returns `None` cleanly for stripped or invalid images.
pub fn resolve_elf_symbol<'a>(elf_bytes: &'a [u8], pc: u64) -> Option<(&'a str, u64)> {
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

    let mut best: Option<(&'a str, u64)> = None;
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
        while cur + ELF64_SYM_SIZE <= sym_end {
            let st_name = usize::try_from(read_u32_le(elf_bytes, cur).ok()?).ok()?;
            let st_info = elf_bytes[cur + 4];
            let st_value = read_u64_le(elf_bytes, cur + 8).ok()?;
            let st_size = read_u64_le(elf_bytes, cur + 16).ok()?;
            cur += sym_entsize;

            let sym_type = st_info & 0x0F;
            // Match FUNC (2) or NOTYPE (0) code labels with non-zero address.
            if st_name == 0 || st_value == 0 || pc < st_value || (sym_type != 2 && sym_type != 0) {
                continue;
            }
            let delta = pc - st_value;
            if st_size > 0 && delta >= st_size {
                continue;
            }
            if st_size == 0 && delta >= 0x1_0000 {
                continue;
            }
            if let Some(tail) = strtab.get(st_name..)
                && let Some(nul) = tail.iter().position(|&b| b == 0)
                && let Ok(name) = core::str::from_utf8(&tail[..nul])
                && !name.is_empty()
                && best.is_none_or(|(_, best_delta)| delta < best_delta)
            {
                best = Some((name, delta));
            }
        }
    }
    best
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

/// Validated ELF64 image header ready for segment iteration or userspace loading.
#[derive(Clone, Copy, Debug)]
pub struct ParsedElf<'a> {
    /// User entry point virtual address (`e_entry`).
    pub entry: u64,
    bytes: &'a [u8],
    phoff: usize,
    phentsize: usize,
    phnum: usize,
}

/// Configuration for spawning a child domain via [`spawn_elf_from_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnConfig {
    /// `MemoryQuota` capability billed for the child domain and its segment frames.
    pub quota_cap: CapId,
    /// Immutable minimum [`TrustTier`] assigned to the child (one-way narrowing).
    pub trust_tier: TrustTier,
    /// Optional IPC peer group identifier (`0` for standalone domains).
    pub ipc_group: u32,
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
            ipc_group: 0,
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

/// Parses and pre-validates an ELF64 image and all of its `PT_LOAD` program headers.
///
/// Validates:
/// - ELF magic (`\x7fELF`) and `ELFCLASS64`
/// - `e_phoff`, `e_phentsize >= 56`, `e_phnum` table bounds
/// - Every `PT_LOAD` segment's `p_filesz <= p_memsz`, file bounds, and VA overflow
/// - Strict W^X: rejects any `PT_LOAD` segment with both `PF_W` and `PF_X` (`ERR_PERM`)
pub fn parse_elf64<'a>(bytes: &'a [u8]) -> Result<ParsedElf<'a>, i64> {
    if bytes.len() < ELF64_EHDR_SIZE {
        return Err(errno::ERR_INVAL);
    }
    if bytes[0..4] != ELF_MAGIC || bytes[4] != ELFCLASS64 {
        return Err(errno::ERR_INVAL);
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

    // Pre-validate all PT_LOAD segments so corrupt or W+X ELFs fail before creating a domain.
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let _ = decode_phdr(bytes, off)?;
    }

    Ok(ParsedElf {
        entry,
        bytes,
        phoff,
        phentsize,
        phnum,
    })
}

impl<'a> ParsedElf<'a> {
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
}

/// Builds an `OP_DOMAIN_CREATE` SQE.
///
/// Encoding:
/// - `cap_or_grant = cfg.ipc_group`
/// - `args = [cfg.quota_cap.raw(), cfg.trust_tier as u8, cfg.role, 0]`
#[inline]
pub const fn sqe_domain_create(cfg: SpawnConfig, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_DOMAIN_CREATE,
        flags: 0,
        cap_or_grant: cfg.ipc_group,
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
    next_ud: &mut u64,
) -> Result<(), i64> {
    let page_size = PAGE_SIZE as u64;
    let page_mask = page_size - 1;

    for seg_res in parsed.segments() {
        let seg = seg_res?;
        let seg_start = seg.vaddr & !page_mask;
        let seg_end = seg
            .vaddr
            .checked_add(seg.memsz)
            .and_then(|v| v.checked_add(page_mask))
            .ok_or(errno::ERR_INVAL)?
            & !page_mask;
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
            let scratch_base = usize::try_from(cfg.loader_scratch_va).map_err(|_| errno::ERR_INVAL)?;
            let chunk_len_usize = usize::try_from(chunk_len).map_err(|_| errno::ERR_INVAL)?;
            let _scratch_end = scratch_base
                .checked_add(chunk_len_usize)
                .ok_or(errno::ERR_INVAL)?;

            // 1. Allocate zeroed physical frames billed to the child's quota.
            let alloc_cqe = submit_checked(
                sys,
                sqe_mem_alloc(cfg.quota_cap, chunk_pages, next_user_data(next_ud)),
            )?;
            let mem_cap = CapId(alloc_cqe.result as u32);

            // 2. Temporarily map RW into our own loader scratch VA window.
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

            // 3. Copy overlapping initialized file bytes into the scratch mapping
            //    (fresh frames are already zeroed by the kernel for `.bss`).
            let copy_start = chunk_va.max(file_va_start);
            let copy_end = chunk_va_end.min(file_va_end);
            if copy_start < copy_end {
                let dst_off = (copy_start - chunk_va) as usize;
                let src_off = (copy_start - file_va_start) as usize;
                let count = (copy_end - copy_start) as usize;
                let dst_addr = scratch_base + dst_off;
                // SAFETY: `OP_MEM_MAP` succeeded for `[loader_scratch_va, loader_scratch_va + chunk_len)`
                // RW and `dst_off + count <= chunk_len`, `src_off + count <= seg.data.len()`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        seg.data.as_ptr().add(src_off),
                        dst_addr as *mut u8,
                        count,
                    );
                }
            }

            // 4. Unmap the temporary scratch mapping from our own address space.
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

            // 5. Map the populated frames into the child domain with strict W^X rights.
            let map_child_res = submit_checked(
                sys,
                sqe_mem_map(
                    mem_cap,
                    child_dom_cap,
                    chunk_va,
                    seg.rights,
                    next_user_data(next_ud),
                ),
            );
            // 6. Close our local `mem_cap` handle so loader CSpace slots never leak
            //    (OP_CAP_CLOSE only drops our slot; child page tables keep the frames live).
            close_cap_best_effort(sys, mem_cap, next_ud);
            map_child_res?;

            chunk_va = chunk_va_end;
            remaining_pages -= chunk_pages;
        }
    }

    // 7. Start the child domain's initial VCore at `e_entry`.
    let _ = submit_checked(
        sys,
        sqe_vcore_start(child_dom_cap, parsed.entry, next_user_data(next_ud)),
    )?;
    Ok(())
}

/// Spawns a new isolated child domain completely from userspace ELF64 bytes.
///
/// Performs upfront ELF64 & strict-W^X validation before creating the domain. If any
/// subsequent step fails, revokes `child_dom_cap` with [`sqe_flags::FORCE_CASCADE`]
/// before returning the error.
///
/// Returns `(child_domain_cap, child_domain_id)` on success.
pub fn spawn_elf_from_bytes(
    sys: &mut SystemRing,
    elf_bytes: &[u8],
    cfg: SpawnConfig,
    next_ud: &mut u64,
) -> Result<(CapId, u32), i64> {
    if cfg.loader_scratch_va == 0 || (cfg.loader_scratch_va & ((PAGE_SIZE as u64) - 1)) != 0 {
        return Err(errno::ERR_INVAL);
    }

    // Step 1: Parse & pre-validate all PT_LOAD segments before creating any kernel objects.
    let parsed = parse_elf64(elf_bytes)?;

    // Step 2: Create the suspended child domain.
    let create_cqe = submit_checked(sys, sqe_domain_create(cfg, next_user_data(next_ud)))?;
    let child_dom_cap = CapId(create_cqe.result as u32);
    let child_dom_id = create_cqe.aux32;

    // Steps 3-4: Load all PT_LOAD segments and start the child VCore; revoke on any failure.
    if let Err(e) = load_segments_and_start(sys, &parsed, cfg, child_dom_cap, next_ud) {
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
            ipc_group: 3,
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
}
