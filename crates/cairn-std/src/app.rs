//! High-level pure-Cairn Rust application runtime (`Runtime`, `ConsoleOut`, `Clock`, `App`).
//!
//! Replaces `std`'s everyday startup, console I/O, monotonic clock, sleep, and heap
//! boilerplate for `#![no_std]` Cairn OS userspace domains without touching raw
//! [`UserBootstrap`] or [`Sqe`] fields.

use core::fmt::{self, Write};

use cairn_abi::{
    ActiveBitmap, CLOCK_VDSO_MAGIC, ClockVdsoPage, PAGE_SIZE, Sqe, enter_flags, errno, opcode,
};
use cairn_rt::{SlabView, SystemRing, UserBootstrap, ring_enter, sqe_clock_vdso_map};

use crate::alloc_heap::DemandZeroHeap;
use crate::slab::SlabPool;

/// Dedicated `BufferSlab` slot reserved for zero-copy `OP_CONSOLE_WRITE`.
pub const CONSOLE_SLAB_SLOT_IDX: u32 = 0;

/// Maximum single slab-backed `OP_CONSOLE_WRITE` payload length (4 KiB).
pub const MAX_CONSOLE_WRITE_LEN: usize = PAGE_SIZE;

/// Maximum inline `OP_CONSOLE_WRITE` payload length (`flags = 1`, packed LE in `args[0..3]`).
pub const MAX_CONSOLE_INLINE_LEN: usize = 24;

/// `Sqe.flags` bit selecting inline mode for `OP_CONSOLE_WRITE` / `OP_CONSOLE_READ`.
pub const CONSOLE_FLAG_INLINE: u16 = 1;

/// `Sqe.flags` bit selecting relative nanosecond delay for `OP_TIMER_ARM`.
pub const TIMER_FLAG_RELATIVE: u16 = 1;

/// `OP_SYS_INFO` query selector returning `(boot_mode, iommu_kind, monotonic_ns)`.
pub const SYS_INFO_BOOT_MODE_AND_CLOCK: u64 = 3;

const CONSOLE_FMT_STACK_BUF: usize = 256;

/// Builds a zero-copy slab-backed `OP_CONSOLE_WRITE` SQE.
#[inline]
pub const fn sqe_console_write_slab(
    slab_slot: u16,
    slab_gen: u16,
    slot_idx: u32,
    slab_offset: u32,
    len: u32,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_CONSOLE_WRITE,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot,
        slab_gen,
        slot_idx,
        slab_offset,
        len,
        args: [0; 4],
    }
}

/// Builds an inline `OP_CONSOLE_WRITE` SQE (`flags = 1`, up to 24 bytes packed LE in `args[0..3]`).
#[inline]
pub fn sqe_console_write_inline(bytes: &[u8], user_data: u64) -> Sqe {
    let clamped = bytes.len().min(MAX_CONSOLE_INLINE_LEN);
    let mut raw = [0u8; MAX_CONSOLE_INLINE_LEN];
    raw[..clamped].copy_from_slice(&bytes[..clamped]);
    let a0 = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let a1 = u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let a2 = u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    Sqe {
        opcode: opcode::OP_CONSOLE_WRITE,
        flags: CONSOLE_FLAG_INLINE,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: clamped as u32,
        args: [a0, a1, a2, 0],
    }
}

/// Builds an inline non-blocking `OP_CONSOLE_READ` SQE (`flags = 1`, up to 8 bytes in `Cqe.aux64`).
#[inline]
pub const fn sqe_console_read_inline(user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_CONSOLE_READ,
        flags: CONSOLE_FLAG_INLINE,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [0; 4],
    }
}

/// Builds an `OP_SYS_INFO` SQE with `args[0] = query_id`.
#[inline]
pub const fn sqe_sys_info(query_id: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_SYS_INFO,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [query_id, 0, 0, 0],
    }
}

/// Builds an `OP_TIMER_ARM` SQE arming a relative (`relative = true`, `flags = 1`) or
/// absolute (`relative = false`, `flags = 0`) timer in nanoseconds.
#[inline]
pub const fn sqe_timer_arm(delay_ns: u64, relative: bool, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_TIMER_ARM,
        flags: if relative { TIMER_FLAG_RELATIVE } else { 0 },
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [delay_ns, 0, 0, 0],
    }
}

/// Builds an `OP_SYSTEM_SHUTDOWN` SQE (`args[0] = exit_code`).
#[inline]
pub const fn sqe_system_shutdown(exit_code: u32, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_SYSTEM_SHUTDOWN,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [exit_code as u64, 0, 0, 0],
    }
}

/// Pure-Cairn single-VCore application runtime.
///
/// Owns the VCore's [`SystemRing`], an affine [`SlabPool`] (with slot `0` reserved for
/// zero-copy console output), an optional [`ActiveBitmap`] reference, and a monotonic
/// `user_data` allocator. Requires zero heap allocation.
pub struct Runtime {
    boot: UserBootstrap,
    sys: SystemRing,
    slab_pool: SlabPool,
    console_slab: SlabView,
    active_bitmap: Option<&'static ActiveBitmap>,
    next_user_data: u64,
    vdso_va: usize,
    rx_buf: [u8; 8],
    rx_pos: u8,
    rx_len: u8,
}

impl Runtime {
    /// Initializes a [`Runtime`] from the `_start(boot_ptr)` argument passed by the kernel.
    ///
    /// Reads [`UserBootstrap`], initializes [`SystemRing`], constructs a [`SlabPool`]
    /// reserving slot `0` for zero-copy console output, attaches [`ActiveBitmap`] (if mapped),
    /// and starts the monotonic `user_data` counter at `1`.
    ///
    /// # Safety
    /// - `boot_ptr` (or `USER_BOOTSTRAP_VA` when `0`) must point to a valid, mapped
    ///   [`UserBootstrap`] descriptor.
    /// - Must be called at most once per VCore so the System SQ/CQ ring is uniquely owned.
    pub unsafe fn from_bootstrap_ptr(boot_ptr: usize) -> Self {
        let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
        unsafe { Self::from_bootstrap(boot) }
    }

    /// Initializes a [`Runtime`] directly from an already-read [`UserBootstrap`] value.
    ///
    /// # Safety
    /// All non-zero ring, slab, and bitmap virtual addresses inside `boot` must be valid
    /// mappings owned by this VCore, and `from_bootstrap` must be called at most once.
    pub unsafe fn from_bootstrap(boot: UserBootstrap) -> Self {
        let sys = unsafe { boot.system_ring() };
        let console_slab = unsafe { boot.slab_view() };
        let slab_pool = SlabPool::with_reserved_slots(console_slab, 1u64 << CONSOLE_SLAB_SLOT_IDX);
        let active_bitmap = if boot.active_bitmap_va != 0 {
            Some(unsafe { boot.active_bitmap() })
        } else {
            None
        };
        Self {
            boot,
            sys,
            slab_pool,
            console_slab,
            active_bitmap,
            next_user_data: 1,
            vdso_va: 0,
            rx_buf: [0; 8],
            rx_pos: 0,
            rx_len: 0,
        }
    }

    /// Allocates the next non-zero monotonic `user_data` tag for System SQ operations.
    #[inline]
    pub fn next_user_data(&mut self) -> u64 {
        let id = self.next_user_data;
        let next = id.wrapping_add(1);
        self.next_user_data = if next == 0 { 1 } else { next };
        id
    }

    /// Returns the raw [`UserBootstrap`] snapshot read at startup.
    #[inline]
    pub const fn bootstrap(&self) -> &UserBootstrap {
        &self.boot
    }

    /// Returns this domain's numeric ID.
    #[inline]
    pub const fn domain_id(&self) -> u32 {
        self.boot.domain_id
    }

    /// Returns `true` if this domain was spawned in the IPC producer role.
    #[inline]
    pub const fn is_producer(&self) -> bool {
        self.boot.is_producer != 0
    }

    /// Returns mutable access to the underlying [`SystemRing`].
    #[inline]
    pub fn sys(&mut self) -> &mut SystemRing {
        &mut self.sys
    }

    /// Returns shared access to the domain's [`SlabPool`] (slot `0` is reserved for console).
    #[inline]
    pub const fn slab_pool(&self) -> &SlabPool {
        &self.slab_pool
    }

    /// Returns the mapped [`ActiveBitmap`] reference if one was provided at bootstrap.
    #[inline]
    pub const fn active_bitmap(&self) -> Option<&'static ActiveBitmap> {
        self.active_bitmap
    }

    /// Returns `true` when slab slot `0` is mapped and usable for zero-copy console writes.
    #[inline]
    pub fn has_console_slab(&self) -> bool {
        self.console_slab
            .validate_range(CONSOLE_SLAB_SLOT_IDX, 0, 1)
            .is_some()
    }

    /// Returns a borrowed [`ConsoleOut`] handle over this runtime.
    #[inline]
    pub fn console(&mut self) -> ConsoleOut<'_> {
        ConsoleOut { rt: self }
    }

    /// Returns a borrowed [`Clock`] handle over this runtime.
    #[inline]
    pub fn clock(&mut self) -> Clock<'_> {
        Clock { rt: self }
    }

    /// Writes `bytes` to the Cairn console via `OP_CONSOLE_WRITE`.
    ///
    /// Uses zero-copy slab slot `0` when mapped, automatically falling back to 24-byte
    /// inline `OP_CONSOLE_WRITE` chunks when no console slab is available.
    pub fn write_console(&mut self, bytes: &[u8]) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }

        if self.has_console_slab() {
            let max_chunk = (self.console_slab.slot_size() as usize).min(MAX_CONSOLE_WRITE_LEN);
            let mut written = 0usize;
            while written < bytes.len() {
                let chunk_len = (bytes.len() - written).min(max_chunk);
                let chunk = &bytes[written..written + chunk_len];
                if !self
                    .console_slab
                    .write_from(CONSOLE_SLAB_SLOT_IDX, 0, chunk)
                {
                    return Err(errno::ERR_INVAL);
                }
                let ud = self.next_user_data();
                let sqe = sqe_console_write_slab(
                    self.console_slab.slab_slot(),
                    self.console_slab.slab_gen(),
                    CONSOLE_SLAB_SLOT_IDX,
                    0,
                    chunk_len as u32,
                    ud,
                );
                let cqe = self.sys.submit_sync(sqe)?;
                if cqe.result < 0 {
                    return Err(cqe.result);
                }
                written += chunk_len;
            }
            return Ok(written);
        }

        // Inline 24-byte fallback when BufferSlab slot 0 is unavailable.
        let mut written = 0usize;
        while written < bytes.len() {
            let chunk_len = (bytes.len() - written).min(MAX_CONSOLE_INLINE_LEN);
            let chunk = &bytes[written..written + chunk_len];
            let ud = self.next_user_data();
            let sqe = sqe_console_write_inline(chunk, ud);
            let cqe = self.sys.submit_sync(sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            written += chunk_len;
        }
        Ok(written)
    }

    /// Convenience helper writing a UTF-8 string slice to the console (ignoring I/O errors).
    #[inline]
    pub fn write_str(&mut self, s: &str) {
        let _ = self.write_console(s.as_bytes());
    }

    /// Non-blocking console read into `out` using inline `OP_CONSOLE_READ`.
    ///
    /// Drains any leftover bytes buffered from a previous 8-byte inline read before
    /// issuing a fresh `OP_CONSOLE_READ` so no input bytes are ever dropped.
    pub fn read_console(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }

        let mut written = self.drain_rx_buf(out);
        if written == out.len() {
            return Ok(written);
        }

        let ud = self.next_user_data();
        let cqe = match self.sys.submit_sync(sqe_console_read_inline(ud)) {
            Ok(cqe) => cqe,
            Err(e) => {
                return if written > 0 { Ok(written) } else { Err(e) };
            }
        };
        if cqe.result < 0 {
            return if written > 0 {
                Ok(written)
            } else {
                Err(cqe.result)
            };
        }

        let count = (cqe.result as usize).min(8);
        let raw = cqe.aux64.to_le_bytes();
        let take = count.min(out.len() - written);
        out[written..written + take].copy_from_slice(&raw[..take]);
        written += take;

        let rem = count - take;
        if rem > 0 {
            self.rx_buf[..rem].copy_from_slice(&raw[take..count]);
            self.rx_pos = 0;
            self.rx_len = rem as u8;
        }

        Ok(written)
    }

    /// Reads one available byte from the console (non-blocking) via inline `OP_CONSOLE_READ`.
    #[inline]
    pub fn read_console_byte(&mut self) -> Option<u8> {
        let mut byte = [0u8; 1];
        match self.read_console(&mut byte) {
            Ok(1) => Some(byte[0]),
            _ => None,
        }
    }

    #[inline]
    fn drain_rx_buf(&mut self, out: &mut [u8]) -> usize {
        let avail = (self.rx_len as usize).saturating_sub(self.rx_pos as usize);
        if avail == 0 {
            return 0;
        }
        let take = avail.min(out.len());
        let start = self.rx_pos as usize;
        out[..take].copy_from_slice(&self.rx_buf[start..start + take]);
        self.rx_pos = (start + take) as u8;
        if self.rx_pos >= self.rx_len {
            self.rx_pos = 0;
            self.rx_len = 0;
        }
        take
    }

    /// Ensures the read-only [`ClockVdsoPage`] is mapped on bare-metal targets and returns
    /// its virtual address (`> 1`) if valid.
    #[cfg(target_os = "none")]
    fn ensure_clock_vdso(&mut self) -> Option<&'static ClockVdsoPage> {
        if self.vdso_va == 0 {
            let ud = self.next_user_data();
            match self.sys.submit_sync(sqe_clock_vdso_map(0, ud)) {
                Ok(cqe) if cqe.result >= 0 && cqe.aux64 > 1 => {
                    let va = cqe.aux64 as usize;
                    let page = unsafe { &*(va as *const ClockVdsoPage) };
                    self.vdso_va = if page.magic == CLOCK_VDSO_MAGIC { va } else { 1 };
                }
                _ => self.vdso_va = 1,
            }
        }
        if self.vdso_va > 1 {
            Some(unsafe { &*(self.vdso_va as *const ClockVdsoPage) })
        } else {
            None
        }
    }

    /// Queries the monotonic clock in nanoseconds using the zero-syscall read-only
    /// [`ClockVdsoPage`] when available, falling back to `OP_SYS_INFO(3)` otherwise.
    pub fn monotonic_ns(&mut self) -> u64 {
        #[cfg(target_os = "none")]
        if let Some(page) = self.ensure_clock_vdso()
            && let Some(ns) = page.read_mono_ns()
        {
            return ns;
        }
        #[cfg(not(target_os = "none"))]
        let _ = (
            self.vdso_va,
            CLOCK_VDSO_MAGIC,
            core::mem::size_of::<ClockVdsoPage>(),
            sqe_clock_vdso_map,
        );
        let ud = self.next_user_data();
        match self
            .sys
            .submit_sync(sqe_sys_info(SYS_INFO_BOOT_MODE_AND_CLOCK, ud))
        {
            Ok(cqe) if cqe.result >= 0 => cqe.aux64,
            _ => 0,
        }
    }

    /// Returns the kernel-populated CPU hardware capability bitmask (`ClockVdsoPage::hwcap`),
    /// or `0` when the Clock vDSO page is unavailable.
    pub fn hwcap(&mut self) -> u64 {
        #[cfg(target_os = "none")]
        if let Some(page) = self.ensure_clock_vdso() {
            return page.hwcap;
        }
        0
    }

    /// Parks the calling VCore for at least `ns` nanoseconds using relative `OP_TIMER_ARM`
    /// combined with `ring_enter(WAIT, 1, deadline)`.
    pub fn sleep_ns(&mut self, ns: u64) {
        if ns == 0 {
            self.yield_now();
            return;
        }
        let start = self.monotonic_ns();
        let deadline = start.saturating_add(ns);
        let ud = self.next_user_data();
        if self.sys.submit_sync(sqe_timer_arm(ns, true, ud)).is_err() {
            return;
        }
        loop {
            let rc = ring_enter(enter_flags::WAIT, 1, deadline);
            self.sys.drain_cq(|_| {});
            if rc == errno::ERR_NOSYS || rc == errno::ERR_TIMEOUT || rc < 0 {
                break;
            }
            if deadline == 0 || self.monotonic_ns() >= deadline {
                break;
            }
        }
    }

    /// Parks the calling VCore for at least `ms` milliseconds.
    #[inline]
    pub fn sleep_ms(&mut self, ms: u64) {
        self.sleep_ns(ms.saturating_mul(1_000_000));
    }

    /// Voluntarily yields the remaining VCore time slice.
    #[inline]
    pub fn yield_now(&mut self) {
        let _ = self.sys.yield_now();
    }

    /// Registers `[base_va, base_va + size_bytes)` via `OP_ANON_RANGE_ADD` on
    /// `CapId::SELF_DOMAIN` and activates `heap` over that demand-zero region.
    #[inline]
    pub fn enable_heap(
        &mut self,
        heap: &DemandZeroHeap,
        base_va: usize,
        size_bytes: usize,
    ) -> Result<(), i64> {
        let ud = self.next_user_data();
        heap.init_via_system_ring(&mut self.sys, base_va, size_bytes, ud)
    }

    /// Requests system shutdown with `exit_code` (`OP_SYSTEM_SHUTDOWN`, System-tier gated).
    pub fn shutdown(&mut self, exit_code: u32) -> Result<(), i64> {
        let ud = self.next_user_data();
        let cqe = self.sys.submit_sync(sqe_system_shutdown(exit_code, ud))?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Formats `args` into the console using a 256-byte stack buffer to minimize ring trips.
    #[inline]
    pub fn write_fmt_console(&mut self, args: fmt::Arguments<'_>) {
        write_fmt_console(self, args);
    }

    /// Cleanly parks this VCore indefinitely without busy-spinning.
    pub fn park_forever(&mut self) -> ! {
        loop {
            let _ = self.sys.wait(1, 0);
            self.sys.drain_cq(|_| {});
            core::hint::spin_loop();
        }
    }
}

impl Write for Runtime {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        Runtime::write_str(self, s);
        Ok(())
    }
}

/// Borrowed console handle obtained from [`Runtime::console`].
pub struct ConsoleOut<'a> {
    rt: &'a mut Runtime,
}

impl ConsoleOut<'_> {
    /// Writes raw bytes to the console via `OP_CONSOLE_WRITE`.
    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<usize, i64> {
        self.rt.write_console(bytes)
    }

    /// Writes a UTF-8 string to the console.
    #[inline]
    pub fn write_str(&mut self, s: &str) {
        self.rt.write_str(s);
    }

    /// Reads up to `out.len()` available console bytes (non-blocking).
    #[inline]
    pub fn read_bytes(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        self.rt.read_console(out)
    }

    /// Reads one available byte from the console (non-blocking).
    #[inline]
    pub fn read_byte(&mut self) -> Option<u8> {
        self.rt.read_console_byte()
    }
}

impl Write for ConsoleOut<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.rt.write_str(s);
        Ok(())
    }
}

/// Borrowed monotonic clock & sleep handle obtained from [`Runtime::clock`].
pub struct Clock<'a> {
    rt: &'a mut Runtime,
}

impl Clock<'_> {
    /// Returns the monotonic timestamp in nanoseconds (`OP_SYS_INFO(3)`).
    #[inline]
    pub fn now_ns(&mut self) -> u64 {
        self.rt.monotonic_ns()
    }

    /// Sleeps for at least `ms` milliseconds.
    #[inline]
    pub fn sleep_ms(&mut self, ms: u64) {
        self.rt.sleep_ms(ms);
    }

    /// Sleeps for at least `ns` nanoseconds.
    #[inline]
    pub fn sleep_ns(&mut self, ns: u64) {
        self.rt.sleep_ns(ns);
    }

    /// Voluntarily yields the VCore's remaining time slice.
    #[inline]
    pub fn yield_now(&mut self) {
        self.rt.yield_now();
    }
}

/// Clean startup & exit helpers for pure-Cairn Rust applications.
pub struct App;

impl App {
    /// Initializes [`Runtime`] from `_start(boot_ptr)`, invokes `main(&mut rt)`, and
    /// cleanly parks the VCore forever once `main` returns.
    ///
    /// # Safety
    /// Same requirements as [`Runtime::from_bootstrap_ptr`].
    pub unsafe fn run(boot_ptr: usize, main: impl FnOnce(&mut Runtime)) -> ! {
        let mut rt = unsafe { Runtime::from_bootstrap_ptr(boot_ptr) };
        main(&mut rt);
        rt.park_forever()
    }

    /// Initializes [`Runtime`], activates `heap` over `[base_va, base_va + size_bytes)`
    /// via `OP_ANON_RANGE_ADD`, runs `main(&mut rt)`, and parks forever on return.
    ///
    /// # Safety
    /// Same requirements as [`Runtime::from_bootstrap_ptr`].
    pub unsafe fn run_with_heap(
        boot_ptr: usize,
        heap: &DemandZeroHeap,
        base_va: usize,
        size_bytes: usize,
        main: impl FnOnce(&mut Runtime),
    ) -> ! {
        let mut rt = unsafe { Runtime::from_bootstrap_ptr(boot_ptr) };
        let _ = rt.enable_heap(heap, base_va, size_bytes);
        main(&mut rt);
        rt.park_forever()
    }

    /// Exits an application cleanly by parking its VCore indefinitely.
    #[inline]
    pub fn exit_park(rt: &mut Runtime) -> ! {
        rt.park_forever()
    }

    /// Requests system shutdown with `exit_code` (for System-tier supervisor domains)
    /// and parks indefinitely if the platform returns.
    #[inline]
    pub fn exit_shutdown(rt: &mut Runtime, exit_code: u32) -> ! {
        let _ = rt.shutdown(exit_code);
        rt.park_forever()
    }
}

/// Small stack-buffered formatter that batches `core::fmt` pieces into fewer
/// `OP_CONSOLE_WRITE` ring submissions with zero heap allocation.
struct StackConsoleBuf<'a> {
    rt: &'a mut Runtime,
    buf: [u8; CONSOLE_FMT_STACK_BUF],
    len: usize,
}

impl<'a> StackConsoleBuf<'a> {
    #[inline]
    fn new(rt: &'a mut Runtime) -> Self {
        Self {
            rt,
            buf: [0u8; CONSOLE_FMT_STACK_BUF],
            len: 0,
        }
    }

    #[inline]
    fn flush(&mut self) {
        if self.len > 0 {
            let _ = self.rt.write_console(&self.buf[..self.len]);
            self.len = 0;
        }
    }
}

impl Write for StackConsoleBuf<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() <= self.buf.len() {
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            return Ok(());
        }
        self.flush();
        if bytes.len() >= self.buf.len() {
            let _ = self.rt.write_console(bytes);
        } else {
            self.buf[..bytes.len()].copy_from_slice(bytes);
            self.len = bytes.len();
        }
        Ok(())
    }
}

/// Formats `args` into `rt`'s console using a 256-byte stack buffer to minimize ring trips.
#[inline]
pub fn write_fmt_console(rt: &mut Runtime, args: fmt::Arguments<'_>) {
    let mut buffered = StackConsoleBuf::new(rt);
    let _ = buffered.write_fmt(args);
    buffered.flush();
}

/// Formats and prints to the Cairn console via [`Runtime`] without a trailing newline.
#[macro_export]
macro_rules! cairn_print {
    ($rt:expr, $($arg:tt)+) => {
        ($rt).write_fmt_console(::core::format_args!($($arg)+))
    };
}

/// Formats and prints a line to the Cairn console via [`Runtime`].
#[macro_export]
macro_rules! cairn_println {
    ($rt:expr $(,)?) => {
        ($rt).write_fmt_console(::core::format_args!("\n"))
    };
    ($rt:expr, $fmt:expr $(,)?) => {
        ($rt).write_fmt_console(::core::format_args!(::core::concat!($fmt, "\n")))
    };
    ($rt:expr, $fmt:expr, $($arg:tt)+) => {
        ($rt).write_fmt_console(::core::format_args!(::core::concat!($fmt, "\n"), $($arg)+))
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{CapId, ConsumerControl, Cqe, ProducerControl, RingConsumer};
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::vec;

    struct TestRingFixture {
        _prod: Box<ProducerControl>,
        _cons: Box<ConsumerControl>,
        _sq: Box<[Sqe]>,
        _cq: Box<[Cqe]>,
        _bitmap: Box<ActiveBitmap>,
        slab: Box<[u8]>,
        boot: UserBootstrap,
        consumer: RingConsumer,
    }

    impl TestRingFixture {
        fn new(with_slab: bool) -> Self {
            const LEN: u32 = 16;
            let mut prod = Box::new(ProducerControl::new());
            let mut cons = Box::new(ConsumerControl::new());
            let mut sq = vec![Sqe::default(); LEN as usize].into_boxed_slice();
            let mut cq = vec![Cqe::default(); LEN as usize].into_boxed_slice();
            let bitmap = Box::new(ActiveBitmap::new());
            let mut slab = vec![0u8; 4 * 256].into_boxed_slice();

            let prod_ptr = NonNull::new(prod.as_mut() as *mut ProducerControl).unwrap();
            let cons_ptr = NonNull::new(cons.as_mut() as *mut ConsumerControl).unwrap();
            let sq_ptr = NonNull::new(sq.as_mut_ptr()).unwrap();
            let cq_ptr = NonNull::new(cq.as_mut_ptr()).unwrap();

            let consumer =
                unsafe { RingConsumer::new(prod_ptr, cons_ptr, sq_ptr, LEN, cq_ptr, LEN) };

            let boot = UserBootstrap {
                sys_prod_va: prod_ptr.as_ptr() as usize,
                sys_cons_va: cons_ptr.as_ptr() as usize,
                sys_sq_va: sq_ptr.as_ptr() as usize,
                sys_cq_va: cq_ptr.as_ptr() as usize,
                sys_sq_len: LEN,
                sys_cq_len: LEN,
                active_bitmap_va: (&*bitmap as *const ActiveBitmap) as usize,
                peer_prod_va: 0,
                peer_cons_va: 0,
                peer_sq_va: 0,
                peer_cq_va: 0,
                peer_ring_len: 0,
                slab_va: if with_slab {
                    slab.as_mut_ptr() as usize
                } else {
                    0
                },
                slab_slot: 3,
                slab_gen: 7,
                slab_slot_size: if with_slab { 256 } else { 0 },
                slab_slot_count: if with_slab { 4 } else { 0 },
                peer_doorbell_cap: 0,
                cap_endpoint_cap: 0,
                peer_watch_idx: 0,
                domain_id: 42,
                is_producer: 1,
            };

            Self {
                _prod: prod,
                _cons: cons,
                _sq: sq,
                _cq: cq,
                _bitmap: bitmap,
                slab,
                boot,
                consumer,
            }
        }

        fn runtime(&self) -> Runtime {
            unsafe { Runtime::from_bootstrap_ptr(&self.boot as *const UserBootstrap as usize) }
        }
    }

    #[test]
    fn runtime_bootstrap_reserves_slot_zero_and_exposes_metadata() {
        let fx = TestRingFixture::new(true);
        let mut rt = fx.runtime();

        assert_eq!(rt.domain_id(), 42);
        assert!(rt.is_producer());
        assert!(rt.has_console_slab());
        assert!(rt.active_bitmap().is_some());

        // Slot 0 must be reserved for zero-copy console writes; pool starts at slot 1.
        assert_eq!(rt.slab_pool().capacity(), 3);
        assert!(!rt.slab_pool().is_available(0));
        assert!(rt.slab_pool().is_available(1));
        let lease = rt.slab_pool().try_acquire().unwrap();
        assert_eq!(lease.slot_idx(), 1);
        drop(lease);

        assert_eq!(rt.next_user_data(), 1);
        assert_eq!(rt.next_user_data(), 2);
    }

    #[test]
    fn runtime_console_write_uses_slab_slot_zero_when_available() {
        let mut fx = TestRingFixture::new(true);
        let mut rt = fx.runtime();

        // On host, ring_enter returns ERR_NOSYS, but the staged SQE and slab bytes are observable.
        let res = rt.write_console(b"hello cairn");
        assert_eq!(res, Err(errno::ERR_NOSYS));

        let sqe = fx.consumer.pop_sqe().expect("expected OP_CONSOLE_WRITE SQE");
        assert_eq!(sqe.opcode, opcode::OP_CONSOLE_WRITE);
        assert_eq!(sqe.flags, 0);
        assert_eq!(sqe.slab_slot, 3);
        assert_eq!(sqe.slab_gen, 7);
        assert_eq!(sqe.slot_idx, CONSOLE_SLAB_SLOT_IDX);
        assert_eq!(sqe.slab_offset, 0);
        assert_eq!(sqe.len, 11);
        assert_eq!(&fx.slab[..11], b"hello cairn");
    }

    #[test]
    fn runtime_console_write_falls_back_to_inline_without_slab() {
        let mut fx = TestRingFixture::new(false);
        let mut rt = fx.runtime();

        assert!(!rt.has_console_slab());
        assert_eq!(rt.slab_pool().capacity(), 0);

        let res = rt.write_console(b"inline!");
        assert_eq!(res, Err(errno::ERR_NOSYS));

        let sqe = fx.consumer.pop_sqe().expect("expected inline SQE");
        assert_eq!(sqe.opcode, opcode::OP_CONSOLE_WRITE);
        assert_eq!(sqe.flags, CONSOLE_FLAG_INLINE);
        assert_eq!(sqe.len, 7);
        assert_eq!(&sqe.args[0].to_le_bytes()[..7], b"inline!");
    }

    #[test]
    fn cairn_println_and_fmt_write_batch_into_console_slab() {
        let mut fx = TestRingFixture::new(true);
        let mut rt = fx.runtime();

        // Macro works with owned binding `rt` and batches formatted arguments into one write.
        cairn_println!(rt, "dom={} ok={}", rt.domain_id(), true);
        let sqe = fx.consumer.pop_sqe().expect("expected batched console SQE");
        assert_eq!(sqe.opcode, opcode::OP_CONSOLE_WRITE);
        let expected = b"dom=42 ok=true\n";
        assert_eq!(sqe.len as usize, expected.len());
        assert_eq!(&fx.slab[..expected.len()], expected);

        // Also works through `&mut Runtime` and `core::fmt::Write` directly.
        fn print_via_ref(r: &mut Runtime) {
            cairn_print!(r, "val={}", 7);
        }
        print_via_ref(&mut rt);
        let sqe2 = fx.consumer.pop_sqe().expect("expected second console SQE");
        assert_eq!(sqe2.len, 5);
        assert_eq!(&fx.slab[..5], b"val=7");

        // `ConsoleOut` and `writeln!(rt, ...)` both implement `core::fmt::Write`.
        let _ = write!(rt.console(), "abc");
        let sqe3 = fx.consumer.pop_sqe().expect("expected ConsoleOut SQE");
        assert_eq!(sqe3.len, 3);
        assert_eq!(&fx.slab[..3], b"abc");

        let _ = write!(rt, "xyz");
        let sqe4 = fx.consumer.pop_sqe().expect("expected Runtime Write SQE");
        assert_eq!(sqe4.len, 3);
        assert_eq!(&fx.slab[..3], b"xyz");
    }

    #[test]
    fn runtime_clock_sleep_read_and_heap_sqes() {
        let mut fx = TestRingFixture::new(true);
        let mut rt = fx.runtime();

        // monotonic_ns -> OP_SYS_INFO(3)
        assert_eq!(rt.clock().now_ns(), 0);
        let sqe_time = fx.consumer.pop_sqe().expect("OP_SYS_INFO SQE");
        assert_eq!(sqe_time.opcode, opcode::OP_SYS_INFO);
        assert_eq!(sqe_time.args[0], SYS_INFO_BOOT_MODE_AND_CLOCK);

        // sleep_ms -> OP_SYS_INFO(3) + OP_TIMER_ARM(relative)
        rt.sleep_ms(25);
        let sqe_t0 = fx.consumer.pop_sqe().expect("sleep start clock SQE");
        assert_eq!(sqe_t0.opcode, opcode::OP_SYS_INFO);
        let sqe_timer = fx.consumer.pop_sqe().expect("OP_TIMER_ARM SQE");
        assert_eq!(sqe_timer.opcode, opcode::OP_TIMER_ARM);
        assert_eq!(sqe_timer.flags, TIMER_FLAG_RELATIVE);
        assert_eq!(sqe_timer.args[0], 25_000_000);

        // read_console_byte -> OP_CONSOLE_READ inline
        assert_eq!(rt.read_console_byte(), None);
        let sqe_rx = fx.consumer.pop_sqe().expect("OP_CONSOLE_READ SQE");
        assert_eq!(sqe_rx.opcode, opcode::OP_CONSOLE_READ);
        assert_eq!(sqe_rx.flags, CONSOLE_FLAG_INLINE);

        // RX buffer drains without syscall when bytes are already queued.
        rt.rx_buf[0] = b'A';
        rt.rx_buf[1] = b'B';
        rt.rx_pos = 0;
        rt.rx_len = 2;
        assert_eq!(rt.read_console_byte(), Some(b'A'));
        assert_eq!(rt.read_console_byte(), Some(b'B'));
        assert!(fx.consumer.pop_sqe().is_none());

        // enable_heap -> OP_ANON_RANGE_ADD
        let heap = DemandZeroHeap::new();
        assert_eq!(
            rt.enable_heap(&heap, 0x1000_0000, 0x0040_0000),
            Err(errno::ERR_NOSYS)
        );
        let sqe_heap = fx.consumer.pop_sqe().expect("OP_ANON_RANGE_ADD SQE");
        assert_eq!(sqe_heap.opcode, opcode::OP_ANON_RANGE_ADD);
        assert_eq!(sqe_heap.cap_or_grant, CapId::SELF_DOMAIN.raw());
        assert_eq!(sqe_heap.args, [0x1000_0000, 0x0040_0000, 0, 0]);
    }

    #[test]
    fn sqe_builders_match_wire_contract() {
        let inline = sqe_console_write_inline(b"0123456789abcdefghijklmnop", 99);
        assert_eq!(inline.opcode, opcode::OP_CONSOLE_WRITE);
        assert_eq!(inline.flags, CONSOLE_FLAG_INLINE);
        assert_eq!(inline.len, 24);
        assert_eq!(inline.user_data, 99);
        assert_eq!(&inline.args[0].to_le_bytes(), b"01234567");
        assert_eq!(&inline.args[1].to_le_bytes(), b"89abcdef");
        assert_eq!(&inline.args[2].to_le_bytes(), b"ghijklmn");

        let abs_timer = sqe_timer_arm(12345, false, 7);
        assert_eq!(abs_timer.opcode, opcode::OP_TIMER_ARM);
        assert_eq!(abs_timer.flags, 0);
        assert_eq!(abs_timer.args[0], 12345);
    }
}
