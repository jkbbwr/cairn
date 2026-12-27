//! Single-VCore runtime bootstrap and global I/O + Ring-0 state behind `#[cairn::main]`
//! and `cairn::std::*`.

use core::cell::UnsafeCell;
use core::fmt::{self, Write as _};
use core::panic::PanicInfo;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use cairn_abi::{
    ActiveBitmap, CLOCK_VDSO_MAGIC, CapId, ClockVdsoPage, ConsumerControl, Cqe, PAGE_SIZE,
    ProducerControl, RingProducer, Sqe, enter_flags, opcode,
};
use cairn_rt::{
    SlabView, SystemRing, UserBootstrap, ring_enter, sqe_clock_vdso_map, sqe_random_inline,
};
use cairn_std::DemandZeroHeap;
use cairn_std::app::{SYS_INFO_BOOT_MODE_AND_CLOCK, sqe_console_read_inline, sqe_console_write_inline};
use cairn_svc::{
    NET_CLIENT_CHILD_STRIDE, NET_CLIENT_CHILD_VA, NetReadinessPage, NetServiceClient, ProcClient,
    SysRingOps,
};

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

/// Maximum concurrent VCore slots tracked for lock-free per-VCore executors & direct net channels.
pub const MAX_VCORE_SLOTS: usize = 8;

/// Global per-domain runtime state initialized once by `#[cairn::main]`.
pub struct RuntimeState {
    pub sys: SystemRing,
    pub proc: Option<ProcClient>,
    /// True when the bootstrap peer ring belongs to an external service (e.g. `fb-svc`)
    /// rather than a `cairn.proc.v1` supervisor channel.
    pub proc_ring_is_external: bool,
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
        proc_ring_is_external: bool,
        active_bitmap: &'static ActiveBitmap,
        kmsg_map_va: u64,
        telem_map_va: u64,
    ) -> Self {
        Self {
            sys,
            proc,
            proc_ring_is_external,
            active_bitmap,
            next_ud: 5,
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

    /// Clears pending edge-triggered `ActiveBitmap` wakeup bits so subsequent peer doorbells
    /// (`OP_DOORBELL_RING`) transition `0 -> 1` and deliver fresh `watch_cqe` wakeups.
    #[inline]
    pub fn drain_active_bitmap(&self) {
        let _ = self.active_bitmap.drain_range(1, |_| {});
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
        if !self.proc_ring_is_external
            && let Some(proc) = self.proc.as_mut()
        {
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
        if !self.proc_ring_is_external
            && let Some(proc) = self.proc.as_mut()
        {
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

    /// Query monotonic nanoseconds since boot (vDSO fast path, `OP_SYS_INFO(2)` fallback).
    #[inline]
    pub fn monotonic_ns(&mut self) -> u64 {
        if let Some(ns) = read_vdso_mono_ns() {
            return ns;
        }
        self.monotonic_ns_syscall()
    }

    /// Query monotonic nanoseconds since boot via Ring-0 `OP_SYS_INFO(2)` syscall fallback.
    pub fn monotonic_ns_syscall(&mut self) -> u64 {
        let ud = self.alloc_ud();
        match self.sys.submit_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: ud,
            args: [2, 0, 0, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => cqe.result as u64,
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
        if !self.proc_ring_is_external
            && let Some(proc) = self.proc.as_mut()
        {
            let _ = proc.exit(&mut self.sys, code);
        } else {
            let marker = if code == 0 {
                0xCAFE_BABE_0000_0000u64
            } else {
                0xDEAD_BEEF_0000_0000u64 | ((code as u64) & 0xFFFF)
            };
            let _ = self.sys.submit_sync(Sqe::nop(marker));
        }
        park_forever();
    }
}

/// Cached read-only virtual address of the kernel-mapped [`ClockVdsoPage`]
/// (`0` when unmapped, e.g. `TrustTier::Untrusted` or host unit tests).
pub(crate) static CLOCK_VDSO_VA: AtomicUsize = AtomicUsize::new(0);

/// Cached virtual address of this domain's shared [`cairn_svc::LifecycleMailbox`]
/// at the tail of `BufferSlab` slot 15 (`0` when unavailable).
pub(crate) static LIFECYCLE_MAILBOX_VA: AtomicUsize = AtomicUsize::new(0);

/// Lock-free L1-cache lookup of this domain's shared [`cairn_svc::LifecycleMailbox`].
#[inline]
pub fn lifecycle_mailbox() -> Option<&'static cairn_svc::LifecycleMailbox> {
    let va = LIFECYCLE_MAILBOX_VA.load(Ordering::Acquire);
    if va == 0 {
        return None;
    }
    // SAFETY: `LIFECYCLE_MAILBOX_VA` is only populated with a validated 64-byte-aligned
    // `LifecycleMailbox` pointer in slot 15 (or a host test mailbox during unit tests).
    let mb = unsafe { &*(va as *const cairn_svc::LifecycleMailbox) };
    if mb.is_valid() { Some(mb) } else { None }
}

/// Host unit-test hook to install or clear a simulated [`cairn_svc::LifecycleMailbox`].
#[cfg(test)]
pub(crate) fn set_test_lifecycle_mailbox(ptr: Option<*const cairn_svc::LifecycleMailbox>) {
    LIFECYCLE_MAILBOX_VA.store(ptr.map(|p| p as usize).unwrap_or(0), Ordering::Release);
}

/// Fast lock-free, zero-syscall monotonic timestamp read via [`ClockVdsoPage`].
#[inline]
pub(crate) fn read_vdso_mono_ns() -> Option<u64> {
    let va = CLOCK_VDSO_VA.load(Ordering::Acquire);
    if va == 0 {
        return None;
    }
    // SAFETY: `CLOCK_VDSO_VA` is only populated with a kernel-mapped read-only
    // `ClockVdsoPage` whose magic was validated at startup.
    let page = unsafe { &*(va as *const ClockVdsoPage) };
    page.read_mono_ns()
}

/// Read the kernel-populated CPU hardware capability bitmask (`ClockVdsoPage::hwcap`),
/// or `0` when the Clock vDSO page is unmapped.
#[inline]
pub(crate) fn clock_vdso_hwcap() -> u64 {
    let va = CLOCK_VDSO_VA.load(Ordering::Acquire);
    if va == 0 {
        return 0;
    }
    // SAFETY: `CLOCK_VDSO_VA` is only populated with a kernel-mapped read-only
    // `ClockVdsoPage` whose magic was validated at startup.
    let page = unsafe { &*(va as *const ClockVdsoPage) };
    if page.magic == CLOCK_VDSO_MAGIC {
        page.hwcap
    } else {
        0
    }
}

struct GlobalRuntime {
    initialized: AtomicBool,
    locked: AtomicBool,
    cell: UnsafeCell<Option<RuntimeState>>,
}

// SAFETY: Access to `cell` is strictly serialized by the `locked` spin-with-yield lock.
unsafe impl Sync for GlobalRuntime {}

static GLOBAL_RT: GlobalRuntime = GlobalRuntime {
    initialized: AtomicBool::new(false),
    locked: AtomicBool::new(false),
    cell: UnsafeCell::new(None),
};

const RT_LOCK_SPIN_ITERS: u32 = 64;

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

#[inline]
fn acquire_runtime_lock() -> LockGuard {
    let mut spins = 0u32;
    loop {
        if GLOBAL_RT
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return LockGuard;
        }
        while GLOBAL_RT.locked.load(Ordering::Relaxed) {
            if spins < RT_LOCK_SPIN_ITERS {
                core::hint::spin_loop();
                spins += 1;
            } else {
                spins = 0;
                #[cfg(target_os = "none")]
                {
                    let _ = ring_enter(enter_flags::YIELD, 0, 0);
                }
                #[cfg(not(target_os = "none"))]
                {
                    core::hint::spin_loop();
                }
            }
        }
    }
}

/// Execute a closure with exclusive access to the initialized [`RuntimeState`].
///
/// Spins briefly and yields on multi-VCore contention instead of spuriously failing.
/// Returns `None` only when no Cairn runtime has been initialized (e.g. host unit tests).
pub fn with_runtime<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> Option<R> {
    if !GLOBAL_RT.initialized.load(Ordering::Acquire) {
        return None;
    }
    let _guard = acquire_runtime_lock();
    // SAFETY: `GLOBAL_RT.locked` guarantees exclusive mutable access for the duration of `_guard`.
    let slot = unsafe { &mut *GLOBAL_RT.cell.get() };
    slot.as_mut().map(f)
}

/// Best-effort bounded lock acquisition used by the panic handler so panicking while
/// holding `GLOBAL_RT` cannot self-deadlock.
fn try_with_runtime_bounded<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> Option<R> {
    if !GLOBAL_RT.initialized.load(Ordering::Acquire) {
        return None;
    }
    for _ in 0..256 {
        if GLOBAL_RT
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            let _guard = LockGuard;
            // SAFETY: `GLOBAL_RT.locked` guarantees exclusive mutable access.
            let slot = unsafe { &mut *GLOBAL_RT.cell.get() };
            return slot.as_mut().map(f);
        }
        core::hint::spin_loop();
    }
    None
}

struct VCoreStackRange {
    base: AtomicUsize,
    end: AtomicUsize,
}

impl VCoreStackRange {
    const fn empty() -> Self {
        Self {
            base: AtomicUsize::new(0),
            end: AtomicUsize::new(0),
        }
    }
}

/// Lock-free stack-range table identifying spawned worker VCores (`slots 1..MAX_VCORE_SLOTS`);
/// slot `0` is always the domain's primary VCore.
static VCORE_STACKS: [VCoreStackRange; MAX_VCORE_SLOTS] = [
    VCoreStackRange::empty(),
    VCoreStackRange::empty(),
    VCoreStackRange::empty(),
    VCoreStackRange::empty(),
    VCoreStackRange::empty(),
    VCoreStackRange::empty(),
    VCoreStackRange::empty(),
    VCoreStackRange::empty(),
];

/// Registers a spawned worker VCore's stack range `[stack_base, stack_base + stack_len)` so
/// [`current_vcore_slot`] identifies that worker in ~3 ns with zero syscalls.
pub(crate) fn register_vcore_stack(stack_base: usize, stack_len: usize) -> usize {
    let end = stack_base.saturating_add(stack_len);
    for (slot, entry) in VCORE_STACKS.iter().enumerate().skip(1) {
        if entry
            .base
            .compare_exchange(0, stack_base, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            entry.end.store(end, Ordering::Release);
            return slot;
        }
    }
    0
}

/// Unregisters a reclaimed worker VCore's stack range.
pub(crate) fn unregister_vcore_stack(stack_base: usize) {
    if stack_base == 0 {
        return;
    }
    for entry in VCORE_STACKS.iter().skip(1) {
        if entry.base.load(Ordering::Acquire) == stack_base {
            entry.end.store(0, Ordering::Release);
            entry.base.store(0, Ordering::Release);
            return;
        }
    }
}

/// Returns `true` if at least one spawned worker VCore is currently registered.
#[inline]
pub(crate) fn has_active_worker_vcores() -> bool {
    VCORE_STACKS
        .iter()
        .skip(1)
        .any(|e| e.base.load(Ordering::Acquire) != 0)
}

/// Returns the calling VCore's slot index (`0` for the primary VCore, `1..MAX_VCORE_SLOTS`
/// for spawned SMP worker VCores). Always returns `0` on host unit tests.
#[inline]
pub fn current_vcore_slot() -> usize {
    #[cfg(not(target_os = "none"))]
    {
        0
    }
    #[cfg(target_os = "none")]
    {
        let sp_probe = 0usize;
        let sp = (&sp_probe as *const usize) as usize;
        for (slot, entry) in VCORE_STACKS.iter().enumerate().skip(1) {
            let base = entry.base.load(Ordering::Acquire);
            if base != 0 && sp >= base && sp < entry.end.load(Ordering::Acquire) {
                return slot;
            }
        }
        0
    }
}

/// Lazy [`SysRingOps`] adapter used by decoupled per-VCore `NetServiceClient` channels so
/// hot-path zero-trap SPSC RPCs NEVER touch `GLOBAL_RT`'s lock.
pub struct OnDemandSysRing;

impl SysRingOps for OnDemandSysRing {
    #[inline]
    fn drain_cq_discard(&mut self) {
        // Hot-path no-op: slow-path doorbell/wait calls drain their own CQ entries.
    }

    #[inline]
    fn ring_doorbell(&mut self, doorbell: CapId, user_data: u64) {
        let _ = with_runtime(|rt| {
            if rt.sys.push_doorbell_ring(doorbell, user_data).is_ok() {
                let _ = rt.sys.submit();
                let _ = rt.sys.drain_cq(|_| {});
            }
        });
    }

    #[inline]
    fn yield_vcore(&mut self) {
        #[cfg(target_os = "none")]
        {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        }
    }

    #[inline]
    fn wait_any_self(&mut self, timeout_ns: u64, user_data: u64) {
        let _ = with_runtime(|rt| {
            let _ = rt.sys.drain_cq(|_| {});
            let _ = rt.sys.wait_any(
                [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                timeout_ns,
                user_data,
            );
        });
    }
}

struct NetChannelSlot {
    initialized: AtomicBool,
    locked: AtomicBool,
    readiness_va: AtomicUsize,
    client: UnsafeCell<Option<NetServiceClient>>,
}

// SAFETY: Access to `client` is serialized by per-slot `locked` spinlock; `readiness_va` points
// to a kernel-mapped shared `NetReadinessPage` valid for the lifetime of the domain.
unsafe impl Sync for NetChannelSlot {}

impl NetChannelSlot {
    const fn empty() -> Self {
        Self {
            initialized: AtomicBool::new(false),
            locked: AtomicBool::new(false),
            readiness_va: AtomicUsize::new(0),
            client: UnsafeCell::new(None),
        }
    }

    #[inline]
    fn install(&self, client: NetServiceClient) {
        let rva = client.readiness_ptr().map(|p| p as usize).unwrap_or(0);
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        unsafe {
            *self.client.get() = Some(client);
        }
        self.readiness_va.store(rva, Ordering::Release);
        self.initialized.store(true, Ordering::Release);
        self.locked.store(false, Ordering::Release);
    }

    #[inline]
    fn with_client<R>(&self, f: impl FnOnce(&mut NetServiceClient, &mut OnDemandSysRing) -> R) -> Option<R> {
        if !self.initialized.load(Ordering::Acquire) {
            return None;
        }
        let mut spins = 0u32;
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if spins < RT_LOCK_SPIN_ITERS {
                core::hint::spin_loop();
                spins += 1;
            } else {
                spins = 0;
                #[cfg(target_os = "none")]
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            }
        }
        struct SlotGuard<'a>(&'a AtomicBool);
        impl Drop for SlotGuard<'_> {
            #[inline]
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = SlotGuard(&self.locked);
        // SAFETY: `self.locked` guarantees exclusive mutable access to `self.client`.
        let slot = unsafe { &mut *self.client.get() };
        let mut sys = OnDemandSysRing;
        slot.as_mut().map(|cli| f(cli, &mut sys))
    }
}

static NET_CHANNELS: [NetChannelSlot; MAX_VCORE_SLOTS] = [
    NetChannelSlot::empty(),
    NetChannelSlot::empty(),
    NetChannelSlot::empty(),
    NetChannelSlot::empty(),
    NetChannelSlot::empty(),
    NetChannelSlot::empty(),
    NetChannelSlot::empty(),
    NetChannelSlot::empty(),
];

/// Runs `f` against this VCore's dedicated direct `net-svc` channel (falling back to slot 0),
/// completely decoupled from `GLOBAL_RT`'s lock so SMP workers run lock-free in parallel.
#[inline]
pub fn with_net_direct<R>(
    f: impl FnOnce(&mut NetServiceClient, &mut OnDemandSysRing) -> R,
) -> Option<R> {
    let slot = current_vcore_slot();
    if slot > 0 && NET_CHANNELS[slot].initialized.load(Ordering::Acquire) {
        return NET_CHANNELS[slot].with_client(f);
    }
    NET_CHANNELS[0].with_client(f)
}

/// Lock-free (~2 ns L1 cache) lookup of the shared [`NetReadinessPage`] for the calling VCore.
#[inline]
pub fn net_readiness() -> Option<&'static NetReadinessPage> {
    let slot = current_vcore_slot();
    let va = if slot > 0 {
        let v = NET_CHANNELS[slot].readiness_va.load(Ordering::Acquire);
        if v != 0 {
            v
        } else {
            NET_CHANNELS[0].readiness_va.load(Ordering::Acquire)
        }
    } else {
        NET_CHANNELS[0].readiness_va.load(Ordering::Acquire)
    };
    if va == 0 {
        return None;
    }
    // SAFETY: `readiness_va` points to a valid `NetReadinessPage` in the direct `net-svc` slab.
    let page = unsafe { &*(va as *const NetReadinessPage) };
    if page.is_valid() { Some(page) } else { None }
}

/// Opens a dedicated direct 32 KiB `net-svc` SPSC ring + shared [`NetReadinessPage`] for the
/// calling worker VCore so it performs network I/O with zero contention against VCore 0 or
/// `GLOBAL_RT`. Safe to call multiple times (idempotent per VCore slot).
pub fn open_vcore_net_channel() -> Result<()> {
    let slot = current_vcore_slot();
    if NET_CHANNELS[slot].initialized.load(Ordering::Acquire) {
        return Ok(());
    }
    let target_va = NET_CLIENT_CHILD_VA + (slot as u64) * NET_CLIENT_CHILD_STRIDE;
    let (db_cap, slab_slot, slab_gen, slot_size, ring_len) = try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        Ok(proc.net_open_channel(&mut rt.sys, target_va)?)
    })?;
    if slot_size == 0 || ring_len < 2 || !ring_len.is_power_of_two() {
        return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
    }
    let base_va = target_va as usize;
    let slot_count = if slot_size <= 4096 { 16 } else { 8 };
    let prod_ptr =
        NonNull::new(base_va as *mut ProducerControl).ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
    let cons_ptr = NonNull::new((base_va + PAGE_SIZE) as *mut ConsumerControl)
        .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
    let sq_ptr =
        NonNull::new((base_va + 64) as *mut Sqe).ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
    let cq_ptr = NonNull::new((base_va + PAGE_SIZE + 64) as *mut Cqe)
        .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
    let ring = unsafe { RingProducer::new(prod_ptr, cons_ptr, sq_ptr, ring_len, cq_ptr, ring_len) };
    let slab = unsafe {
        SlabView::new(
            (base_va + 2 * PAGE_SIZE) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            slot_count,
        )
    };
    NET_CHANNELS[slot].install(NetServiceClient::new(ring, slab, db_cap));
    Ok(())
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
    let net_direct = proc.as_ref().and_then(|p| {
        let prop_u64 = |k: &str| match p.prop_by_key(k) {
            Some(cairn_svc::proc::LaunchPropValue::Int(v)) if v > 0 => Some(v as u64),
            _ => None,
        };
        let base_va = prop_u64("NET_PROD_VA")? as usize;
        let slab_slot = prop_u64("NET_SLAB_SLOT")? as u16;
        let slab_gen = prop_u64("NET_SLAB_GEN")? as u16;
        let slot_size = prop_u64("NET_SLAB_SLOT_SIZE")? as u32;
        let ring_len = prop_u64("NET_RING_LEN")? as u32;
        let db_cap = prop_u64("NET_DB_CAP")? as u32;
        if slot_size == 0 || ring_len < 2 || !ring_len.is_power_of_two() {
            return None;
        }
        let slot_count = if slot_size <= 4096 { 16 } else { 8 };
        let prod_ptr = NonNull::new(base_va as *mut ProducerControl)?;
        let cons_ptr = NonNull::new((base_va + PAGE_SIZE) as *mut ConsumerControl)?;
        let sq_ptr = NonNull::new((base_va + 64) as *mut Sqe)?;
        let cq_ptr = NonNull::new((base_va + PAGE_SIZE + 64) as *mut Cqe)?;
        let ring = unsafe { RingProducer::new(prod_ptr, cons_ptr, sq_ptr, ring_len, cq_ptr, ring_len) };
        let slab = unsafe {
            SlabView::new(
                (base_va + 2 * PAGE_SIZE) as *mut u8,
                slab_slot,
                slab_gen,
                slot_size,
                slot_count,
            )
        };
        Some(NetServiceClient::new(ring, slab, CapId(db_cap)))
    });
    let proc_ring_is_external = proc.as_ref().is_some_and(|p| {
        boot.peer_prod_va != 0
            && matches!(
                p.prop_by_key("FB_PROD_VA"),
                Some(cairn_svc::proc::LaunchPropValue::Int(va))
                    if va as usize == boot.peer_prod_va
            )
    });
    if !proc_ring_is_external
        && let Some(p) = proc.as_ref()
        && let Some(mb_ptr) = p.lifecycle_mailbox_ptr()
    {
        LIFECYCLE_MAILBOX_VA.store(mb_ptr as usize, Ordering::Release);
    }

    // Map Ring-0's read-only Clock vDSO page once for ~15 ns zero-syscall `now_ns()`.
    // Untrusted domains receive `ERR_PERM` and cleanly keep `CLOCK_VDSO_VA == 0`.
    if let Ok(cqe) = sys.submit_sync(sqe_clock_vdso_map(0, 1))
        && cqe.result >= 0
    {
        let va = if cqe.aux64 != 0 {
            cqe.aux64 as usize
        } else {
            cqe.result as usize
        };
        if va != 0 {
            // SAFETY: Kernel mapped a readable `ClockVdsoPage` at `va`.
            let page = unsafe { &*(va as *const ClockVdsoPage) };
            if page.magic == CLOCK_VDSO_MAGIC {
                CLOCK_VDSO_VA.store(va, Ordering::Release);
                cairn_crypto::set_hwcap(page.hwcap);
            }
        }
    }

    // Compute per-domain ASLR slides for heap, kmsg, and telemetry VAs from hardware CSPRNG
    // (`OP_RANDOM`) mixed with boot clock + domain ID.
    let hw_rand = match sys.submit_sync(sqe_random_inline(2)) {
        Ok(cqe) if cqe.result >= 0 => cqe.aux64,
        _ => 0,
    };
    let clock_ns = read_vdso_mono_ns().unwrap_or_else(|| {
        match sys.submit_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: 3,
            args: [2, 0, 0, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => cqe.result as u64,
            _ => 0,
        }
    });
    let entropy = aslr_mix(boot.domain_id, clock_ns ^ hw_rand);
    let heap_base_va = DEFAULT_HEAP_BASE_VA + (((entropy & 0x3FF) as usize) * 0x1_0000);
    let kmsg_map_va = KMSG_MAP_VA + (((entropy >> 10) & 0x3F) * (cairn_abi::PAGE_SIZE as u64));
    let telem_map_va = TELEMETRY_MAP_VA + (((entropy >> 16) & 0x3F) * (cairn_abi::PAGE_SIZE as u64));

    if let Some((allocator, heap_bytes)) = heap {
        if let Err(e) = allocator.init_via_system_ring(&mut sys, heap_base_va, heap_bytes, 4)
        {
            if let Some(mut p) = proc {
                let _ = p.write_str(&mut sys, "cairn: demand-zero heap init failed\r\n");
                let _ = p.exit(&mut sys, if e < 0 { 1 } else { e });
            }
            park_forever();
        }
    }

    // Install primary direct `net-svc` channel into decoupled slot 0 before user `main()`.
    if let Some(net_cli) = net_direct {
        NET_CHANNELS[0].install(net_cli);
    }

    // Install global runtime before entering user `main()`.
    {
        let _guard = acquire_runtime_lock();
        // SAFETY: Exclusive access held via `GLOBAL_RT.locked`.
        unsafe {
            *GLOBAL_RT.cell.get() = Some(RuntimeState::new(
                sys,
                proc,
                proc_ring_is_external,
                active_bitmap,
                kmsg_map_va,
                telem_map_va,
            ));
        }
        GLOBAL_RT.initialized.store(true, Ordering::Release);
    }

    let exit_code = main_fn().report();

    if with_runtime(|rt| rt.exit(exit_code.0)).is_none() {
        park_forever();
    }
    park_forever();
}

/// Panic handler glue invoked by `#[cairn::main]`.
pub fn handle_panic(info: &PanicInfo<'_>) -> ! {
    let _ = try_with_runtime_bounded(|rt| {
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
