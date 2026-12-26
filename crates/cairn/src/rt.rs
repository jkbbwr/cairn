//! Single-VCore runtime bootstrap and global I/O + Ring-0 state behind `#[cairn::main]`
//! and `cairn::std::*`.

use core::cell::UnsafeCell;
use core::fmt::{self, Write as _};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

use cairn_abi::{ActiveBitmap, Sqe, enter_flags, opcode};
use cairn_rt::{SystemRing, UserBootstrap, ring_enter};
use cairn_std::DemandZeroHeap;
use cairn_std::app::{SYS_INFO_BOOT_MODE_AND_CLOCK, sqe_console_read_inline, sqe_console_write_inline};
use cairn_svc::ProcClient;

use crate::error::{Error, Result, Termination};

/// Base virtual address for `DemandZeroHeap` installed by `#[cairn::main]` (ASLR slide applied per domain).
pub const DEFAULT_HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;

/// Base read-only virtual address where `cairn::std::sys::kmsg()` maps `KernelLogPage` (ASLR slide applied).
pub const KMSG_MAP_VA: u64 = 0x0000_0000_0420_0000;

/// Base read-only virtual address where `cairn::std::sys::telemetry()` maps `SystemTelemetryPage` (ASLR slide applied).
pub const TELEMETRY_MAP_VA: u64 = 0x0000_0000_0428_0000;

#[inline]
fn aslr_mix(domain_id: u32, clock_ns: u64) -> u64 {
    let mut z = clock_ns ^ (domain_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Size of the built-in stdout chunk buffer used to batch formatted output into fewer IPCs.
const STDOUT_BUF_CAP: usize = 512;

/// Global per-domain runtime state initialized once by `#[cairn::main]`.
pub struct RuntimeState {
    pub sys: SystemRing,
    pub proc: Option<ProcClient>,
    active_bitmap: &'static ActiveBitmap,
    next_ud: u64,
    stdout_buf: [u8; STDOUT_BUF_CAP],
    stdout_pos: usize,
    pub kmsg_mapped: bool,
    pub kmsg_map_va: u64,
    pub telem_mapped: bool,
    pub telem_map_va: u64,
    pub env_loaded: bool,
    pub env_entries: alloc::vec::Vec<(alloc::string::String, crate::std::env::EnvValue)>,
}

impl RuntimeState {
    fn new(
        sys: SystemRing,
        proc: Option<ProcClient>,
        active_bitmap: &'static ActiveBitmap,
        kmsg_map_va: u64,
        telem_map_va: u64,
    ) -> Self {
        Self {
            sys,
            proc,
            active_bitmap,
            next_ud: 2,
            stdout_buf: [0u8; STDOUT_BUF_CAP],
            stdout_pos: 0,
            kmsg_mapped: false,
            kmsg_map_va,
            telem_mapped: false,
            telem_map_va,
            env_loaded: false,
            env_entries: alloc::vec::Vec::new(),
        }
    }

    /// Lazily hydrate the mutable process env table from `LaunchBlock` slot 15 on first access.
    pub fn ensure_env_loaded(&mut self) {
        if self.env_loaded {
            return;
        }
        self.env_loaded = true;
        if let Some(proc) = self.proc.as_ref() {
            let n = proc.prop_count();
            self.env_entries.reserve(n);
            for i in 0..n {
                if let Some(p) = proc.prop(i) {
                    self.env_entries.push((
                        alloc::string::String::from(p.key),
                        crate::std::env::EnvValue::from(p.value),
                    ));
                }
            }
        }
    }

    #[inline]
    pub fn alloc_ud(&mut self) -> u64 {
        let ud = self.next_ud;
        self.next_ud = ud.wrapping_add(1);
        if self.next_ud == 0 {
            self.next_ud = 1;
        }
        ud
    }

    /// Flush buffered stdout bytes through `ProcClient::write_stdout` (or inline console fallback).
    pub fn flush_stdout(&mut self) {
        if self.stdout_pos == 0 {
            return;
        }
        let len = self.stdout_pos;
        let mut copy = [0u8; STDOUT_BUF_CAP];
        copy[..len].copy_from_slice(&self.stdout_buf[..len]);
        self.stdout_pos = 0;
        let _ = self.write_direct(&copy[..len]);
    }

    /// Write raw bytes directly to the active output transport without buffering.
    pub fn write_direct(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if let Some(proc) = self.proc.as_mut() {
            proc.write_stdout(&mut self.sys, bytes)?;
            Ok(())
        } else {
            for chunk in bytes.chunks(24) {
                let ud = self.alloc_ud();
                let _ = self.sys.submit_sync(sqe_console_write_inline(chunk, ud));
            }
            Ok(())
        }
    }

    /// Append bytes into the line/chunk stdout buffer, flushing automatically when full.
    pub fn write_buffered(&mut self, bytes: &[u8]) {
        if bytes.len() >= STDOUT_BUF_CAP {
            self.flush_stdout();
            let _ = self.write_direct(bytes);
            return;
        }
        if self.stdout_pos + bytes.len() > STDOUT_BUF_CAP {
            self.flush_stdout();
        }
        self.stdout_buf[self.stdout_pos..self.stdout_pos + bytes.len()].copy_from_slice(bytes);
        self.stdout_pos += bytes.len();
    }

    /// Non-blocking read of up to `dst.len()` bytes from stdin (or inline console fallback).
    pub fn read_stdin(&mut self, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if let Some(proc) = self.proc.as_mut() {
            Ok(proc.read_stdin(&mut self.sys, dst)?)
        } else {
            let ud = self.alloc_ud();
            let cqe = self
                .sys
                .submit_sync(sqe_console_read_inline(ud))
                .map_err(Error::Errno)?;
            if cqe.result <= 0 {
                return Ok(0);
            }
            let n = (cqe.result as usize).min(8).min(dst.len());
            let raw = cqe.aux64.to_le_bytes();
            dst[..n].copy_from_slice(&raw[..n]);
            Ok(n)
        }
    }

    /// Query monotonic nanoseconds since boot via `OP_SYS_INFO(3)`.
    pub fn monotonic_ns(&mut self) -> u64 {
        let ud = self.alloc_ud();
        match self.sys.submit_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: ud,
            args: [SYS_INFO_BOOT_MODE_AND_CLOCK, 0, 0, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => cqe.aux64,
            _ => 0,
        }
    }

    /// Query `(boot_mode, iommu_kind, monotonic_ns)` via `OP_SYS_INFO(3)`.
    pub fn sys_info_clock(&mut self) -> Result<(u32, u32, u64)> {
        let ud = self.alloc_ud();
        let cqe = self
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_SYS_INFO,
                user_data: ud,
                args: [SYS_INFO_BOOT_MODE_AND_CLOCK, 0, 0, 0],
                ..Sqe::default()
            })
            .map_err(Error::Errno)?;
        if cqe.result < 0 {
            return Err(Error::Errno(cqe.result));
        }
        let boot_mode = (cqe.result as u64 & 0xFFFF_FFFF) as u32;
        let iommu = cqe.aux32;
        Ok((boot_mode, iommu, cqe.aux64))
    }

    /// Sleep for `duration_ns` nanoseconds using Ring-0's tickless `ring_enter` timer deadline.
    pub fn sleep_ns(&mut self, duration_ns: u64) {
        if duration_ns == 0 {
            return;
        }
        let now = self.monotonic_ns();
        let deadline = now.saturating_add(duration_ns).max(1);
        let _ = self.active_bitmap.drain_range(1, |_| {});
        let _ = self.sys.drain_cq(|_| {});
        let _ = ring_enter(enter_flags::WAIT, 1, deadline);
        let _ = self.sys.drain_cq(|_| {});
    }

    /// Flush stdout, send `PROC_OP_EXIT` (if attached to a supervisor), and park forever.
    pub fn exit(&mut self, code: i64) -> ! {
        self.flush_stdout();
        if let Some(proc) = self.proc.as_mut() {
            let _ = proc.exit(&mut self.sys, code);
        }
        park_forever();
    }
}

struct GlobalRuntime {
    locked: AtomicBool,
    cell: UnsafeCell<Option<RuntimeState>>,
}

// SAFETY: Access to `cell` is strictly serialized by the `locked` atomic spinlock.
unsafe impl Sync for GlobalRuntime {}

static GLOBAL_RT: GlobalRuntime = GlobalRuntime {
    locked: AtomicBool::new(false),
    cell: UnsafeCell::new(None),
};

#[inline]
fn park_forever() -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

struct LockGuard;

impl Drop for LockGuard {
    #[inline]
    fn drop(&mut self) {
        GLOBAL_RT.locked.store(false, Ordering::Release);
    }
}

/// Execute a closure with exclusive access to the initialized [`RuntimeState`].
pub fn with_runtime<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> Option<R> {
    if GLOBAL_RT
        .locked
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return None;
    }
    let _guard = LockGuard;
    // SAFETY: `GLOBAL_RT.locked` guarantees exclusive mutable access for the duration of `_guard`.
    let slot = unsafe { &mut *GLOBAL_RT.cell.get() };
    slot.as_mut().map(f)
}

/// Execute a fallible closure with exclusive access to [`RuntimeState`].
pub fn try_with_runtime<R>(f: impl FnOnce(&mut RuntimeState) -> Result<R>) -> Result<R> {
    match with_runtime(f) {
        Some(res) => res,
        None => Err(Error::NotAvailable("cairn runtime")),
    }
}

/// Entry point glue invoked by `#[cairn::main]`.
pub fn run_entry<F, R>(
    boot_ptr: usize,
    heap: Option<(&'static DemandZeroHeap, usize)>,
    main_fn: F,
) -> !
where
    F: FnOnce() -> R,
    R: Termination,
{
    // SAFETY: Ring-0 passes a valid `UserBootstrap` pointer in `boot_ptr`.
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let proc = unsafe { ProcClient::from_bootstrap(&boot) };

    // Compute per-domain ASLR slides for heap, kmsg, and telemetry VAs from boot clock + domain ID.
    let clock_ns = match sys.submit_sync(Sqe {
        opcode: opcode::OP_SYS_INFO,
        user_data: 1,
        args: [SYS_INFO_BOOT_MODE_AND_CLOCK, 0, 0, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => cqe.aux64,
        _ => 0,
    };
    let entropy = aslr_mix(boot.domain_id, clock_ns);
    let heap_base_va = DEFAULT_HEAP_BASE_VA + (((entropy & 0x3FF) as usize) * 0x1_0000);
    let kmsg_map_va = KMSG_MAP_VA + (((entropy >> 10) & 0x3F) * (cairn_abi::PAGE_SIZE as u64));
    let telem_map_va = TELEMETRY_MAP_VA + (((entropy >> 16) & 0x3F) * (cairn_abi::PAGE_SIZE as u64));

    if let Some((allocator, heap_bytes)) = heap {
        if let Err(e) = allocator.init_via_system_ring(&mut sys, heap_base_va, heap_bytes, 2)
        {
            if let Some(mut p) = proc {
                let _ = p.write_str(&mut sys, "cairn: demand-zero heap init failed\r\n");
                let _ = p.exit(&mut sys, if e < 0 { 1 } else { e });
            }
            park_forever();
        }
    }

    // Install global runtime before entering user `main()`.
    {
        while GLOBAL_RT
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {}
        // SAFETY: Exclusive access held via `GLOBAL_RT.locked`.
        unsafe {
            *GLOBAL_RT.cell.get() = Some(RuntimeState::new(
                sys,
                proc,
                active_bitmap,
                kmsg_map_va,
                telem_map_va,
            ));
        }
        GLOBAL_RT.locked.store(false, Ordering::Release);
    }

    let exit_code = main_fn().report();

    if with_runtime(|rt| rt.exit(exit_code.0)).is_none() {
        park_forever();
    }
    park_forever();
}

/// Panic handler glue invoked by `#[cairn::main]`.
pub fn handle_panic(info: &PanicInfo<'_>) -> ! {
    let _ = with_runtime(|rt| {
        let mut msg_buf = StackFmt::<256>::new();
        let _ = write!(msg_buf, "\x1b[1;31mpanic:\x1b[0m {info}\r\n");
        rt.write_buffered(msg_buf.as_bytes());
        rt.exit(101);
    });
    park_forever();
}

struct StackFmt<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackFmt<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> fmt::Write for StackFmt<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}
