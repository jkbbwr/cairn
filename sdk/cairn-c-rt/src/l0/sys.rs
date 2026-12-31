//! System, hardware CSPRNG (`OP_RANDOM`), CPU `hwcap`, `LifecycleMailbox`,
//! `PROC_SPAWN`, and W^X-safe executable memory (`OP_MEM_ALLOC`/`OP_MEM_MAP`/
//! `OP_MEM_UNMAP`/`OP_CAP_REVOKE`) Layer-0 C ABI bridge.

use core::ffi::{CStr, c_char, c_void};
use core::ptr;
use core::slice;

use cairn_abi::{CapId, PAGE_SIZE, Sqe, cap_rights, errno, opcode};
use cairn_rt::sqe_random_inline;
use cairn_svc::{LAUNCH_MAX_ARGS, LifecycleEvent, LifecycleState};

use crate::RUNTIME;

use super::env::cairn_wall_clock_unix_secs;

/// Dedicated W^X JIT virtual address window (`[40 GiB .. 44 GiB)`).
///
/// Strictly disjoint from:
/// - `USER_BOOTSTRAP_VA` (`0x0020_0000`)
/// - `USER_STACK_BASE_VA` (`0x00A0_0000`)
/// - System/Peer rings & BufferSlab (`0x0100_0000 .. 0x0300_FFFF`)
/// - `DEFAULT_HEAP_BASE_VA` (`0x1000_0000`)
/// - PIE ASLR window (`0x5000_0000 .. 0x6000_0000`)
/// - Kernel `VmaAllocator` auto-VA window (`0x0000_0001_0000_0000 .. 0x0000_0008_0000_0000`)
/// - Strictly below `MAX_USER_VA_END` (`0x0000_003F_FFFF_F000`, valid on Sv39/Sv48/x86_64/AArch64)
pub(crate) const WX_JIT_VA_BASE: u64 = 0x0000_000A_0000_0000;
pub(crate) const WX_JIT_VA_LIMIT: u64 = 0x0000_000B_0000_0000;
/// Maximum pages accepted by kernel `OP_MEM_ALLOC`.
pub(crate) const WX_MAX_PAGES: usize = 2048;
/// Maximum concurrent W^X regions tracked per domain.
pub(crate) const WX_MAX_REGIONS: usize = 32;
/// Maximum split RX sub-region capabilities per tracked W^X region.
const WX_MAX_SPLIT_CAPS: usize = 4;

#[derive(Clone, Copy)]
struct WxRegion {
    in_use: bool,
    va: u64,
    pages: usize,
    mem_cap: u32,
    rx_caps: [u32; WX_MAX_SPLIT_CAPS],
    rx_cap_count: usize,
}

impl WxRegion {
    const fn empty() -> Self {
        Self {
            in_use: false,
            va: 0,
            pages: 0,
            mem_cap: CapId::INVALID.raw(),
            rx_caps: [CapId::INVALID.raw(); WX_MAX_SPLIT_CAPS],
            rx_cap_count: 0,
        }
    }
}

/// Per-domain W^X JIT VA window and split-`MemoryObject` tracker.
pub(crate) struct WxState {
    next_va: u64,
    regions: [WxRegion; WX_MAX_REGIONS],
}

impl WxState {
    pub(crate) const fn new() -> Self {
        Self {
            next_va: WX_JIT_VA_BASE,
            regions: [WxRegion::empty(); WX_MAX_REGIONS],
        }
    }

    /// Reserves a free region slot and page-aligned VA spanning `pages` pages
    /// (with one trailing unmapped guard page).
    pub(crate) fn reserve_va(&mut self, pages: usize) -> Option<(usize, u64)> {
        let slot_idx = self.regions.iter().position(|r| !r.in_use)?;
        let span_bytes = (pages as u64).checked_mul(PAGE_SIZE as u64)?;
        let stride = span_bytes.checked_add(PAGE_SIZE as u64)?;

        let mut cand = self.next_va;
        if cand.checked_add(stride).is_none_or(|e| e > WX_JIT_VA_LIMIT) {
            cand = WX_JIT_VA_BASE;
        }
        // Advance past any active overlapping region if we wrapped around.
        for _ in 0..=WX_MAX_REGIONS {
            let cand_end = cand.checked_add(span_bytes)?;
            if cand_end > WX_JIT_VA_LIMIT {
                return None;
            }
            let mut conflict_end = None;
            for r in &self.regions {
                if !r.in_use {
                    continue;
                }
                let r_end = r.va.saturating_add((r.pages as u64 + 1) * PAGE_SIZE as u64);
                if cand < r_end && cand_end > r.va {
                    conflict_end = Some(conflict_end.map_or(r_end, |cur: u64| cur.max(r_end)));
                }
            }
            match conflict_end {
                Some(next) => cand = next,
                None => {
                    let after = cand.saturating_add(stride);
                    self.next_va = if after >= WX_JIT_VA_LIMIT {
                        WX_JIT_VA_BASE
                    } else {
                        after
                    };
                    return Some((slot_idx, cand));
                }
            }
        }
        None
    }

    pub(crate) fn insert(&mut self, slot_idx: usize, va: u64, pages: usize, mem_cap: u32) {
        self.regions[slot_idx] = WxRegion {
            in_use: true,
            va,
            pages,
            mem_cap,
            rx_caps: [CapId::INVALID.raw(); WX_MAX_SPLIT_CAPS],
            rx_cap_count: 0,
        };
    }

    fn find_by_cap_mut(&mut self, mem_cap: u32) -> Option<&mut WxRegion> {
        self.regions
            .iter_mut()
            .find(|r| r.in_use && r.mem_cap == mem_cap)
    }

    pub(crate) fn remove_by_cap(&mut self, mem_cap: u32) -> Option<([u32; WX_MAX_SPLIT_CAPS], usize)> {
        let pos = self
            .regions
            .iter()
            .position(|r| r.in_use && r.mem_cap == mem_cap)?;
        let caps = self.regions[pos].rx_caps;
        let count = self.regions[pos].rx_cap_count;
        self.regions[pos] = WxRegion::empty();
        if !self.regions.iter().any(|r| r.in_use) {
            self.next_va = WX_JIT_VA_BASE;
        }
        Some((caps, count))
    }
}

#[inline]
pub(super) const fn sqe_mem_alloc(pages: usize, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_MEM_ALLOC,
        flags: 0,
        cap_or_grant: CapId::SELF_QUOTA.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [pages as u64, 0, 0, 0],
    }
}

#[inline]
pub(super) const fn sqe_mem_map(mem_cap: u32, va: u64, rights: u32, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_MEM_MAP,
        flags: 0,
        cap_or_grant: mem_cap,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [CapId::SELF_DOMAIN.raw() as u64, va, rights as u64, 0],
    }
}

#[inline]
pub(super) const fn sqe_mem_unmap(va: u64, byte_len: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_MEM_UNMAP,
        flags: 0,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [va, byte_len, 0, 0],
    }
}

#[inline]
pub(super) const fn sqe_cap_revoke(cap: u32, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_CAP_REVOKE,
        flags: 0,
        cap_or_grant: cap,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [0; 4],
    }
}

/// Allocates a W^X-safe `MemoryObject` of `pages` 4 KiB pages billed to `SELF_QUOTA`,
/// maps it `READ | WRITE` at a free page-aligned VA in the dedicated W^X JIT VA window,
/// writes the allocated capability ID to `*out_cap`, and returns the mapped VA (or `NULL`
/// on failure).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_mem_alloc_wx(pages: usize, out_cap: *mut u32) -> *mut c_void {
    if pages == 0 || pages > WX_MAX_PAGES || out_cap.is_null() {
        return ptr::null_mut();
    }
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return ptr::null_mut();
        };
        let Some((slot_idx, va)) = state.wx.reserve_va(pages) else {
            return ptr::null_mut();
        };

        let ud_alloc = state.rt.next_user_data();
        let mem_cap = match state.rt.sys().submit_sync(sqe_mem_alloc(pages, ud_alloc)) {
            Ok(cqe) if cqe.result >= 0 => cqe.result as u32,
            _ => return ptr::null_mut(),
        };

        let ud_map = state.rt.next_user_data();
        let rw_rights = cap_rights::READ | cap_rights::WRITE;
        let map_ok = matches!(
            state
                .rt
                .sys()
                .submit_sync(sqe_mem_map(mem_cap, va, rw_rights, ud_map)),
            Ok(cqe) if cqe.result >= 0
        );
        if !map_ok {
            let ud_rev = state.rt.next_user_data();
            let _ = state.rt.sys().submit_sync(sqe_cap_revoke(mem_cap, ud_rev));
            return ptr::null_mut();
        }

        state.wx.insert(slot_idx, va, pages, mem_cap);
        unsafe {
            out_cap.write(mem_cap);
        }
        va as usize as *mut c_void
    })
}

/// Transitions `[va, va + pages * 4096)` from writable (`READ | WRITE`) to executable
/// (`READ | EXEC`) in strict compliance with Cairn's per-`MemoryObject` W^X invariant.
///
/// - When `[va, va + pages * 4096)` covers the entire `mem_cap` mapping, strictly unmaps
///   the RW mapping (`OP_MEM_UNMAP`) and remaps `mem_cap` at `va` with `READ | EXEC`.
/// - When `[va, va + pages * 4096)` is a proper sub-range of a larger RW allocation (such as
///   a JIT `.text` segment adjacent to `.rodata`/`.data`/`.bss`), allocates a dedicated RX
///   `MemoryObject` for the code pages so no `MemoryObject` ever holds concurrent `WRITE` and
///   `EXEC` mappings, copies the relocated code into it, unmaps the scratch and target RW
///   pages, and maps the new `MemoryObject` `READ | EXEC` at `va`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_mem_protect_rx(
    mem_cap: u32,
    va: *mut c_void,
    pages: usize,
) -> i64 {
    if mem_cap == CapId::INVALID.raw() || va.is_null() || pages == 0 || pages > WX_MAX_PAGES {
        return errno::ERR_INVAL;
    }
    let va_u64 = va as usize as u64;
    if (va_u64 & 0xFFF) != 0 {
        return errno::ERR_INVAL;
    }
    let Some(byte_len) = (pages as u64).checked_mul(PAGE_SIZE as u64) else {
        return errno::ERR_INVAL;
    };
    let Some(va_end) = va_u64.checked_add(byte_len) else {
        return errno::ERR_INVAL;
    };

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };

        let is_subrange = state.wx.find_by_cap_mut(mem_cap).is_some_and(|r| {
            let r_end = r.va.saturating_add((r.pages as u64) * (PAGE_SIZE as u64));
            va_u64 >= r.va && va_end <= r_end && pages < r.pages
        });

        let rx_rights = cap_rights::READ | cap_rights::EXEC;

        if !is_subrange {
            // Whole-object W^X transition: strictly OP_MEM_UNMAP before OP_MEM_MAP(READ | EXEC).
            let ud_unmap = state.rt.next_user_data();
            match state.rt.sys().submit_sync(sqe_mem_unmap(va_u64, byte_len, ud_unmap)) {
                Ok(cqe) if cqe.result >= 0 => {}
                Ok(cqe) => return cqe.result,
                Err(e) => return e,
            }

            let ud_map = state.rt.next_user_data();
            match state
                .rt
                .sys()
                .submit_sync(sqe_mem_map(mem_cap, va_u64, rx_rights, ud_map))
            {
                Ok(cqe) if cqe.result >= 0 => return errno::OK,
                Ok(cqe) => return cqe.result,
                Err(e) => return e,
            }
        }

        // Sub-range W^X transition: split code pages into a dedicated RX MemoryObject so
        // the sibling RW data pages remain mapped without violating per-MemoryObject W^X.
        if state
            .wx
            .find_by_cap_mut(mem_cap)
            .is_none_or(|r| r.rx_cap_count >= WX_MAX_SPLIT_CAPS)
        {
            return errno::ERR_NOMEM;
        }

        let ud_alloc = state.rt.next_user_data();
        let rx_cap = match state.rt.sys().submit_sync(sqe_mem_alloc(pages, ud_alloc)) {
            Ok(cqe) if cqe.result >= 0 => cqe.result as u32,
            Ok(cqe) => return cqe.result,
            Err(e) => return e,
        };

        let rw_rights = cap_rights::READ | cap_rights::WRITE;
        let ud_tmp_map = state.rt.next_user_data();
        let tmp_va = match state
            .rt
            .sys()
            .submit_sync(sqe_mem_map(rx_cap, 0, rw_rights, ud_tmp_map))
        {
            Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => cqe.aux64,
            Ok(cqe) => {
                let ud_rev = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(sqe_cap_revoke(rx_cap, ud_rev));
                return if cqe.result < 0 { cqe.result } else { errno::ERR_INVAL };
            }
            Err(e) => {
                let ud_rev = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(sqe_cap_revoke(rx_cap, ud_rev));
                return e;
            }
        };

        // Copy relocated machine code into the dedicated RX MemoryObject while writable.
        unsafe {
            ptr::copy_nonoverlapping(
                va_u64 as usize as *const u8,
                tmp_va as usize as *mut u8,
                byte_len as usize,
            );
        }

        // Strictly unmap the temporary RW alias before creating any RX mapping on `rx_cap`.
        let ud_tmp_unmap = state.rt.next_user_data();
        match state
            .rt
            .sys()
            .submit_sync(sqe_mem_unmap(tmp_va, byte_len, ud_tmp_unmap))
        {
            Ok(cqe) if cqe.result >= 0 => {}
            Ok(cqe) => {
                let ud_rev = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(sqe_cap_revoke(rx_cap, ud_rev));
                return cqe.result;
            }
            Err(e) => {
                let ud_rev = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(sqe_cap_revoke(rx_cap, ud_rev));
                return e;
            }
        }

        // Unmap the code sub-range from the original RW MemoryObject.
        let ud_unmap = state.rt.next_user_data();
        match state.rt.sys().submit_sync(sqe_mem_unmap(va_u64, byte_len, ud_unmap)) {
            Ok(cqe) if cqe.result >= 0 => {}
            Ok(cqe) => {
                let ud_rev = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(sqe_cap_revoke(rx_cap, ud_rev));
                return cqe.result;
            }
            Err(e) => {
                let ud_rev = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(sqe_cap_revoke(rx_cap, ud_rev));
                return e;
            }
        }

        // Map `rx_cap` at `va_u64` with strictly READ | EXEC.
        let ud_rx_map = state.rt.next_user_data();
        match state
            .rt
            .sys()
            .submit_sync(sqe_mem_map(rx_cap, va_u64, rx_rights, ud_rx_map))
        {
            Ok(cqe) if cqe.result >= 0 => {
                if let Some(region) = state.wx.find_by_cap_mut(mem_cap) {
                    let idx = region.rx_cap_count;
                    region.rx_caps[idx] = rx_cap;
                    region.rx_cap_count = idx + 1;
                }
                errno::OK
            }
            Ok(cqe) => {
                let ud_rev = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(sqe_cap_revoke(rx_cap, ud_rev));
                cqe.result
            }
            Err(e) => {
                let ud_rev = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(sqe_cap_revoke(rx_cap, ud_rev));
                e
            }
        }
    })
}

/// Unmaps `[va, va + pages * 4096)` and revokes `mem_cap` (along with any split RX
/// sub-region capabilities), returning physical frames and memory quota cleanly.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_mem_free_wx(mem_cap: u32, va: *mut c_void, pages: usize) -> i64 {
    if mem_cap == CapId::INVALID.raw() || va.is_null() || pages == 0 || pages > WX_MAX_PAGES {
        return errno::ERR_INVAL;
    }
    let va_u64 = va as usize as u64;
    if (va_u64 & 0xFFF) != 0 {
        return errno::ERR_INVAL;
    }
    let Some(byte_len) = (pages as u64).checked_mul(PAGE_SIZE as u64) else {
        return errno::ERR_INVAL;
    };

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };

        let mut first_err = errno::OK;

        let ud_unmap = state.rt.next_user_data();
        match state.rt.sys().submit_sync(sqe_mem_unmap(va_u64, byte_len, ud_unmap)) {
            Ok(cqe) if cqe.result >= 0 => {}
            Ok(cqe) => first_err = cqe.result,
            Err(e) => first_err = e,
        }

        if let Some((rx_caps, count)) = state.wx.remove_by_cap(mem_cap) {
            for &rx_cap in &rx_caps[..count] {
                if rx_cap == CapId::INVALID.raw() {
                    continue;
                }
                let ud_rx_rev = state.rt.next_user_data();
                match state.rt.sys().submit_sync(sqe_cap_revoke(rx_cap, ud_rx_rev)) {
                    Ok(cqe) if cqe.result >= 0 => {}
                    Ok(cqe) if first_err == errno::OK => first_err = cqe.result,
                    Err(e) if first_err == errno::OK => first_err = e,
                    _ => {}
                }
            }
        }

        let ud_rev = state.rt.next_user_data();
        match state.rt.sys().submit_sync(sqe_cap_revoke(mem_cap, ud_rev)) {
            Ok(cqe) if cqe.result >= 0 => {}
            Ok(cqe) if first_err == errno::OK => first_err = cqe.result,
            Err(e) if first_err == errno::OK => first_err = e,
            _ => {}
        }

        first_err
    })
}

/// Lifecycle poll return codes matching `CAIRN_LIFECYCLE_*` in `include/cairn_app.h`.
pub const LIFECYCLE_NONE: i32 = 0;
pub const LIFECYCLE_INTERRUPT: i32 = 1;
pub const LIFECYCLE_STOP: i32 = 2;
pub const LIFECYCLE_RELOAD: i32 = 3;
pub const LIFECYCLE_UPGRADE: i32 = 4;
pub const LIFECYCLE_MEMORY_PRESSURE: i32 = 5;
pub const LIFECYCLE_SHUTDOWN: i32 = 6;

/// Fills `buf[0..len]` with cryptographically strong random bytes from Ring-0's
/// hardware-backed CSPRNG (`OP_RANDOM` with `RANDOM_INLINE`).
///
/// Returns `len as i64` on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_random_fill(buf: *mut u8, len: usize) -> i64 {
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return errno::ERR_INVAL;
    }
    let out = unsafe { slice::from_raw_parts_mut(buf, len) };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let mut offset = 0usize;
        while offset < out.len() {
            let ud = state.rt.next_user_data();
            match state.rt.sys().submit_sync(sqe_random_inline(ud)) {
                Ok(cqe) if cqe.result >= 0 => {
                    let word = cqe.aux64.to_le_bytes();
                    let take = (out.len() - offset).min(8);
                    out[offset..offset + take].copy_from_slice(&word[..take]);
                    offset += take;
                }
                Ok(cqe) => return cqe.result,
                Err(e) => return e,
            }
        }
        len as i64
    })
}

/// Returns the monotonic kernel timestamp in nanoseconds (`ClockVdsoPage` fast path
/// with `OP_SYS_INFO(3)` fallback).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_sys_mono_ns() -> u64 {
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => state.rt.monotonic_ns(),
        None => 0,
    })
}

/// Returns wall-clock UTC Unix timestamp in seconds from the hardware RTC (`OP_SYS_INFO(4)`).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_sys_wall_secs() -> u64 {
    cairn_wall_clock_unix_secs()
}

/// Returns the kernel-populated CPU hardware capability bitmask (`ClockVdsoPage::hwcap`),
/// or `0` if unavailable.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_sys_hwcap() -> u64 {
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => state.rt.hwcap(),
        None => 0,
    })
}

/// Polls this domain's shared `LifecycleMailbox` (zero syscalls) and atomically claims
/// the highest-priority pending lifecycle event if any.
///
/// Returns `0` (`CAIRN_LIFECYCLE_NONE`) when idle, or one of:
/// - `1`: `interrupt`
/// - `2`: `stop`
/// - `3`: `reload`
/// - `4`: `upgrade`
/// - `5`: `memory_pressure`
/// - `6`: `shutdown`
#[unsafe(no_mangle)]
pub extern "C" fn cairn_lifecycle_poll() -> i32 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_ref() else {
            return LIFECYCLE_NONE;
        };
        let handle_mb = |mb: &cairn_svc::LifecycleMailbox| -> i32 {
            let Some((seq, ev)) = mb.take_next() else {
                return LIFECYCLE_NONE;
            };
            let ack_state = if ev.is_cancel() {
                LifecycleState::Draining
            } else {
                LifecycleState::Running
            };
            mb.ack(seq, ack_state);
            match ev {
                LifecycleEvent::Interrupt => LIFECYCLE_INTERRUPT,
                LifecycleEvent::Stop { .. } => LIFECYCLE_STOP,
                LifecycleEvent::Reload { .. } => LIFECYCLE_RELOAD,
                LifecycleEvent::Upgrade { .. } => LIFECYCLE_UPGRADE,
                LifecycleEvent::MemoryPressure { .. } => LIFECYCLE_MEMORY_PRESSURE,
                LifecycleEvent::Shutdown { .. } => LIFECYCLE_SHUTDOWN,
            }
        };
        if let Some(mb) = state.proc.as_ref().and_then(|pc| pc.lifecycle_mailbox()) {
            return handle_mb(mb);
        }
        let boot = state.rt.bootstrap();
        if boot.slab_va == 0 || boot.slab_slot_count <= cairn_svc::LAUNCH_SLAB_SLOT_IDX {
            return LIFECYCLE_NONE;
        }
        let slab = unsafe { boot.slab_view() };
        match cairn_svc::lifecycle_mailbox_from_slab(&slab) {
            Some(mb) => handle_mb(mb),
            None => LIFECYCLE_NONE,
        }
    })
}

/// Splits a NUL-separated byte buffer into up to `LAUNCH_MAX_ARGS` UTF-8 argument slices.
pub(super) fn split_nul_args<'a>(
    raw: &'a [u8],
    out: &mut [&'a str; LAUNCH_MAX_ARGS],
) -> Result<usize, i64> {
    if raw.is_empty() {
        return Ok(0);
    }
    let trimmed = if raw.last() == Some(&0) {
        &raw[..raw.len() - 1]
    } else {
        raw
    };
    let mut argc = 0usize;
    for chunk in trimmed.split(|&b| b == 0) {
        if argc >= LAUNCH_MAX_ARGS {
            return Err(errno::ERR_OVERFLOW);
        }
        let s = core::str::from_utf8(chunk).map_err(|_| errno::ERR_INVAL)?;
        out[argc] = s;
        argc += 1;
    }
    Ok(argc)
}

/// Spawns a child Cairn program `prog` via `cairn.proc.v1` (`PROC_SPAWN`), passing optional
/// NUL-separated arguments `args_nul_sep[0..args_len]` and capturing stdout into
/// `out_buf[0..out_cap]`.
///
/// Writes the child's exit code to `*exit_code_out` (when non-null) and returns the number
/// of stdout bytes captured (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_proc_run(
    prog: *const c_char,
    args_nul_sep: *const c_char,
    args_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    exit_code_out: *mut i32,
) -> i64 {
    if prog.is_null() || (args_len > 0 && args_nul_sep.is_null()) || (out_cap > 0 && out_buf.is_null())
    {
        return errno::ERR_INVAL;
    }
    let Ok(prog_str) = (unsafe { CStr::from_ptr(prog).to_str() }) else {
        return errno::ERR_INVAL;
    };
    if prog_str.is_empty() {
        return errno::ERR_INVAL;
    }

    let raw_args = if args_len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(args_nul_sep.cast::<u8>(), args_len) }
    };
    let mut arg_slots = [""; LAUNCH_MAX_ARGS];
    let argc = match split_nul_args(raw_args, &mut arg_slots) {
        Ok(n) => n,
        Err(e) => return e,
    };

    let out = if out_cap == 0 {
        &mut [][..]
    } else {
        unsafe { slice::from_raw_parts_mut(out_buf, out_cap) }
    };

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.proc_spawn(state.rt.sys(), prog_str, &arg_slots[..argc], &[], out) {
            Ok((exit_code, n)) => {
                if !exit_code_out.is_null() {
                    unsafe {
                        exit_code_out.write(exit_code);
                    }
                }
                n as i64
            }
            Err(e) => e,
        }
    })
}

/// Submits a non-blocking permission or binary-attestation request to `init`'s SAK Inbox
/// (`proc_op::PERM_REQUEST`). Returns `req_id` (`> 0`) or a negative Cairn errno.
/// If `binary_sha256_or_null` is non-null, it must point to 32 SHA-256 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_perm_request(
    cap_kind: u16,
    scope: u8,
    target: *const c_char,
    reason: *const c_char,
    binary_sha256_or_null: *const u8,
) -> i64 {
    if target.is_null() {
        return errno::ERR_INVAL;
    }
    let Ok(target_str) = (unsafe { CStr::from_ptr(target).to_str() }) else {
        return errno::ERR_INVAL;
    };
    let reason_str = if reason.is_null() {
        ""
    } else {
        match unsafe { CStr::from_ptr(reason).to_str() } {
            Ok(s) => s,
            Err(_) => return errno::ERR_INVAL,
        }
    };
    let mut hash = [0u8; 32];
    if !binary_sha256_or_null.is_null() {
        let src = unsafe { slice::from_raw_parts(binary_sha256_or_null, 32) };
        hash.copy_from_slice(src);
    }

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.perm_request(state.rt.sys(), cap_kind, scope, target_str, reason_str, &hash) {
            Ok((req_id, _)) => req_id as i64,
            Err(e) => e,
        }
    })
}

/// Polls decision status for a SAK Inbox request (`proc_op::PERM_POLL`).
/// Returns `CAIRN_PERM_PENDING (0)`, `APPROVED (1)`, `DENIED (2)`, `EXPIRED (3)`, or negative errno.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_perm_poll(req_id: u64) -> i64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.perm_poll(state.rt.sys(), req_id) {
            Ok((st, _)) => st as i64,
            Err(e) => e,
        }
    })
}
