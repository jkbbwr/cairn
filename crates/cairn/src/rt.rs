//! Per-VCore hardware TLS runtime (`VCoreLocal`) and shared domain-wide state behind
//! `#[cairn::main]` and `cairn::std::*`.

use alloc::boxed::Box;
use core::cell::{Cell, UnsafeCell};
use core::fmt::{self, Write as _};
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::panic::PanicInfo;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use cairn_abi::{
    ActiveBitmap, CLOCK_VDSO_MAGIC, CapId, ClockVdsoPage, ConsumerControl, Cqe, PAGE_SIZE,
    ProducerControl, RingProducer, Sqe, enter_flags, opcode,
};
use cairn_rt::{
    ACTIVE_BITMAP_WORDS, SlabView, SystemRing, UserBootstrap, ring_enter, sqe_clock_vdso_map,
    sqe_doorbell_bind_vcore, sqe_random_inline, sqe_vcore_set_tls, sqe_vcore_wake,
};
use cairn_std::DemandZeroHeap;
use cairn_std::app::{SYS_INFO_BOOT_MODE_AND_CLOCK, sqe_console_read_inline, sqe_console_write_inline};
use cairn_svc::{
    NET_CLIENT_CHILD_STRIDE, NET_CLIENT_CHILD_VA, NetReadinessPage, NetServiceClient, ProcClient,
    SysRingOps,
};

use crate::error::{Error, Result, Termination};

/// Base virtual address for `DemandZeroHeap` installed by `#[cairn::main]` (ASLR slide applied per domain).
pub const DEFAULT_HEAP_BASE_VA: usize = cairn_std::alloc_heap::DEFAULT_HEAP_BASE_VA;

/// Base read-only virtual address where `cairn::std::sys::kmsg()` maps `KernelLogPage` (ASLR slide applied).
pub const KMSG_MAP_VA: u64 = 0x0000_0000_0420_0000;

/// Base read-only virtual address where `cairn::std::sys::telemetry()` maps `SystemTelemetryPage` (ASLR slide applied).
pub const TELEMETRY_MAP_VA: u64 = 0x0000_0000_0428_0000;

/// Default Ring-0 System SQ/CQ lengths for per-VCore `SystemRing` mappings.
const VCORE_SYS_SQ_LEN: u32 = 32;
const VCORE_SYS_CQ_LEN: u32 = 64;

#[inline]
fn aslr_mix(domain_id: u32, clock_ns: u64) -> u64 {
    let mut z = clock_ns ^ (domain_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Size of the built-in stdout chunk buffer used to batch formatted output into fewer IPCs.
const STDOUT_BUF_CAP: usize = 512;

/// Maximum concurrent VCore slots tracked for per-VCore async executors (matches kernel cap).
pub const MAX_VCORE_SLOTS: usize = 32;

// ============================================================================
// Per-VCore Hardware TLS (`VCoreLocal`)
// ============================================================================

/// Published once VCore 0 has installed its `VCoreLocal` pointer in hardware TLS so `x86_64`
/// never dereferences `fs:[0]` while `IA32_FS_BASE == 0`.
static TLS_ENABLED: AtomicBool = AtomicBool::new(false);

/// Safe zero-valued anchor installed into `IA32_FS_BASE` on `x86_64` when a secondary VCore
/// detaches its `VCoreLocal` before freeing it, ensuring `mov reg, qword ptr fs:[0]` reads `0`
/// without ever faulting on address `0` or dereferencing freed heap memory.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
static NULL_TLS_ANCHOR: usize = 0;

/// Reads the calling VCore's [`VCoreLocal`] pointer directly from the hardware TLS register:
/// - `aarch64`: `mrs reg, tpidr_el0`
/// - `x86_64`: `mov reg, qword ptr fs:[0]` (self-pointer at offset 0, zero `rdfsbase` dependency)
/// - `riscv64`: `mv reg, tp`
#[inline(always)]
fn read_tls_ptr() -> usize {
    if !TLS_ENABLED.load(Ordering::Acquire) {
        return 0;
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let ptr: usize;
        unsafe {
            core::arch::asm!(
                "mrs {0}, tpidr_el0",
                out(reg) ptr,
                options(nomem, nostack, preserves_flags),
            );
        }
        ptr
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let ptr: usize;
        unsafe {
            core::arch::asm!(
                "mov {0}, qword ptr fs:[0]",
                out(reg) ptr,
                options(readonly, nostack, preserves_flags),
            );
        }
        ptr
    }

    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        let ptr: usize;
        unsafe {
            core::arch::asm!(
                "mv {0}, tp",
                out(reg) ptr,
                options(nomem, nostack, preserves_flags),
            );
        }
        ptr
    }

    #[cfg(not(all(
        target_os = "none",
        any(
            target_arch = "aarch64",
            target_arch = "x86_64",
            target_arch = "riscv64"
        )
    )))]
    {
        0
    }
}

/// Per-VCore local runtime state pointed to directly by the hardware TLS register.
///
/// Each VCore owns its own `SystemRing`, `ActiveBitmap`, `next_ud` counter, and optional
/// direct `NetServiceClient` channel with **zero locking** and **zero contention** against
/// sibling VCores or `GLOBAL_RT`.
#[repr(C)]
pub struct VCoreLocal {
    /// Offset 0: self-pointer so `x86_64` loads `&VCoreLocal` via `mov reg, qword ptr fs:[0]`.
    self_ptr: usize,
    /// Kernel-assigned VCore index (`0` for primary VCore, `1..` for spawned worker VCores).
    pub vcore_idx: usize,
    /// Non-atomic re-entrancy guard for borrowing `sys` on this VCore.
    sys_borrowed: Cell<bool>,
    /// This VCore's dedicated Ring-0 System SQ/CQ ring.
    pub sys: UnsafeCell<Option<SystemRing>>,
    /// This VCore's dedicated Ring-0 `ActiveBitmap` page.
    active_bitmap: Cell<Option<&'static ActiveBitmap>>,
    /// Monotonic per-VCore `user_data` counter (zero contention).
    next_ud: Cell<u64>,
    /// Non-atomic re-entrancy guard for borrowing `net_channel` on this VCore.
    net_borrowed: Cell<bool>,
    /// Dedicated direct `net-svc` channel owned exclusively by this secondary VCore (`vcore_idx >= 1`).
    net_channel: UnsafeCell<Option<NetServiceClient>>,
    /// Incoming doorbell cap for `net_channel` so it can be rebound when `vcore_idx` is reused.
    net_db_cap: Cell<CapId>,
    /// Cached `NetReadinessPage` VA for this VCore's direct `net-svc` channel (`0` if unopened).
    net_readiness_va: AtomicUsize,
}

impl VCoreLocal {
    /// Allocates a heap-backed placeholder `VCoreLocal` whose `self_ptr` is stamped at offset 0,
    /// ready to pass as `args[3]` (`initial_tls`) to `OP_VCORE_CREATE`.
    pub(crate) fn alloc_placeholder() -> *mut Self {
        let boxed = Box::new(Self {
            self_ptr: 0,
            vcore_idx: 0,
            sys_borrowed: Cell::new(false),
            sys: UnsafeCell::new(None),
            active_bitmap: Cell::new(None),
            next_ud: Cell::new(16),
            net_borrowed: Cell::new(false),
            net_channel: UnsafeCell::new(None),
            net_db_cap: Cell::new(CapId::INVALID),
            net_readiness_va: AtomicUsize::new(0),
        });
        let ptr = Box::into_raw(boxed);
        // SAFETY: `ptr` is uniquely owned; stamp `self_ptr` at offset 0 for x86_64 `fs:[0]`.
        unsafe {
            (*ptr).self_ptr = ptr as usize;
        }
        ptr
    }

    /// Completes initialization of a newly spawned secondary VCore's `VCoreLocal` (already
    /// installed in hardware TLS by `OP_VCORE_CREATE`) from the kernel-provided `vcore_idx`
    /// and 3-page `sysring_base_va`.
    ///
    /// # Safety
    /// Must be called once at the start of a newly spawned secondary VCore with the valid
    /// kernel-mapped 3-page `sysring_base_va` passed by Ring-0.
    pub(crate) unsafe fn init_secondary(vcore_idx: usize, sysring_base_va: usize) {
        let ptr = read_tls_ptr() as *mut Self;
        if ptr.is_null() || sysring_base_va == 0 {
            return;
        }
        let prod = unsafe { NonNull::new_unchecked(sysring_base_va as *mut ProducerControl) };
        let cons = unsafe {
            NonNull::new_unchecked((sysring_base_va + PAGE_SIZE) as *mut ConsumerControl)
        };
        let sq = unsafe { NonNull::new_unchecked((sysring_base_va + 64) as *mut Sqe) };
        let cq = unsafe { NonNull::new_unchecked((sysring_base_va + PAGE_SIZE + 64) as *mut Cqe) };
        let ring =
            unsafe { RingProducer::new(prod, cons, sq, VCORE_SYS_SQ_LEN, cq, VCORE_SYS_CQ_LEN) };
        let sys = SystemRing::new(ring);
        let bm = unsafe { &*((sysring_base_va + 2 * PAGE_SIZE) as *const ActiveBitmap) };
        let vc = unsafe { &mut *ptr };
        vc.self_ptr = ptr as usize;
        vc.vcore_idx = vcore_idx;
        vc.sys = UnsafeCell::new(Some(sys));
        vc.active_bitmap.set(Some(bm));
        vc.next_ud.set(((vcore_idx as u64) << 48) | 16);
    }

    /// Detaches the `SystemRing` from a secondary VCore's `VCoreLocal`, parks any opened
    /// per-VCore `net-svc` channel for reuse when Ring-0 recycles `vcore_idx`, clears the
    /// hardware TLS register via `OP_VCORE_SET_TLS`, and frees `Box<VCoreLocal>` cleanly before
    /// the worker publishes completion and enters `OP_VCORE_EXIT`.
    ///
    /// # Safety
    /// Must only be called once at the end of a secondary VCore (`vcore_idx >= 1`) with no
    /// live references to `VCoreLocal`, immediately before exit publication and `OP_VCORE_EXIT`.
    pub(crate) unsafe fn take_sys_and_free_secondary() -> Option<SystemRing> {
        let ptr = read_tls_ptr() as *mut Self;
        if ptr.is_null() {
            return None;
        }
        // SAFETY: Secondary `VCoreLocal` was allocated via `Box::into_raw` in `alloc_placeholder`.
        let mut boxed = unsafe { Box::from_raw(ptr) };
        let vidx = boxed.vcore_idx;
        boxed.net_readiness_va.store(0, Ordering::Release);
        let net_db_cap = boxed.net_db_cap.replace(CapId::INVALID);
        if let Some(net_cli) = boxed.net_channel.get_mut().take()
            && vidx > 0
            && vidx < MAX_VCORE_SLOTS
        {
            PARKED_NET_CHANNELS[vidx].park(net_cli, net_db_cap);
        }
        let mut sys = boxed.sys.get_mut().take();
        // Clear hardware TLS BEFORE freeing `boxed` so hardware TLS never points to freed heap
        // memory while `DemandZeroHeap::dealloc` runs.
        if let Some(s) = sys.as_mut() {
            let null_tls: u64 = {
                #[cfg(all(target_arch = "x86_64", target_os = "none"))]
                {
                    (&NULL_TLS_ANCHOR as *const usize) as u64
                }
                #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
                {
                    0
                }
            };
            let _ = s.submit_sync(sqe_vcore_set_tls(null_tls, 0x7FFF_FFFF_0000));
        }
        drop(boxed);
        sys
    }

    /// Allocates a monotonic non-zero `user_data` cookie unique to this VCore.
    #[inline]
    pub fn alloc_ud(&self) -> u64 {
        let ud = self.next_ud.get();
        let next = ud.wrapping_add(1);
        self.next_ud.set(if next == 0 { 1 } else { next });
        ud
    }

    /// Returns this VCore's dedicated Ring-0 `ActiveBitmap` page.
    #[inline]
    pub fn active_bitmap(&self) -> Option<&'static ActiveBitmap> {
        self.active_bitmap.get()
    }

    /// Clears pending edge-triggered `ActiveBitmap` wakeup bits for this VCore so subsequent
    /// doorbells or `OP_VCORE_WAKE` calls transition `0 -> 1` and deliver fresh wakeups.
    #[inline]
    pub fn drain_active_bitmap(&self) {
        if let Some(bm) = self.active_bitmap.get() {
            let _ = bm.drain_range(ACTIVE_BITMAP_WORDS, |_| {});
        }
    }
}

struct VCore0Cell(UnsafeCell<MaybeUninit<VCoreLocal>>);

// SAFETY: VCore 0 initializes `VCORE0_LOCAL` once in `run_entry()` before installing hardware TLS
// and only VCore 0 ever accesses it via its hardware TLS pointer.
unsafe impl Sync for VCore0Cell {}

static VCORE0_LOCAL: VCore0Cell = VCore0Cell(UnsafeCell::new(MaybeUninit::uninit()));

/// Returns a reference to the calling VCore's [`VCoreLocal`] from hardware TLS, or `None`
/// on host unit tests or before runtime initialization.
#[inline(always)]
pub fn current_vcore_local() -> Option<&'static VCoreLocal> {
    let ptr = read_tls_ptr() as *const VCoreLocal;
    if ptr.is_null() {
        None
    } else {
        // SAFETY: Hardware TLS always points to the calling VCore's live `VCoreLocal`.
        Some(unsafe { &*ptr })
    }
}

/// Returns `true` when running inside an initialized Cairn VCore with hardware TLS active.
#[inline(always)]
pub fn has_vcore_local() -> bool {
    read_tls_ptr() != 0
}

/// Returns the calling VCore's kernel-assigned index (`0` for primary VCore, `1..` for spawned
/// SMP worker VCores, or `0` on host unit tests).
///
/// Safe to invoke from inside `GlobalAlloc`: performs zero heap allocations and zero locks
/// (single hardware TLS register read).
#[inline(always)]
pub fn current_vcore_slot() -> usize {
    current_vcore_local().map_or(0, |vc| vc.vcore_idx)
}

/// Contention-yield hook registered with `DemandZeroHeap` so central heap lock contention
/// yields the calling VCore cleanly via Ring-0 rather than spinning indefinitely.
fn vcore_contention_yield() {
    #[cfg(target_os = "none")]
    {
        let _ = ring_enter(enter_flags::YIELD, 0, 0);
    }
    #[cfg(not(target_os = "none"))]
    {
        core::hint::spin_loop();
    }
}

/// Executes `f` with exclusive access to the calling VCore's dedicated [`SystemRing`] and
/// [`VCoreLocal`] — **zero locks, zero contention** against sibling VCores or `GLOBAL_RT`.
#[inline]
pub fn with_vcore_sys<R>(f: impl FnOnce(&mut SystemRing, &VCoreLocal) -> R) -> Option<R> {
    let vc = current_vcore_local()?;
    if vc.sys_borrowed.replace(true) {
        return None;
    }
    struct BorrowGuard<'a>(&'a Cell<bool>);
    impl Drop for BorrowGuard<'_> {
        #[inline]
        fn drop(&mut self) {
            self.0.set(false);
        }
    }
    let _guard = BorrowGuard(&vc.sys_borrowed);
    // SAFETY: `vc` belongs exclusively to the calling VCore and `sys_borrowed` prevents aliasing.
    let sys_opt = unsafe { &mut *vc.sys.get() };
    sys_opt.as_mut().map(|sys| f(sys, vc))
}

/// Wakes a sibling VCore (`target_vcore_idx`) within `CapId::SELF_DOMAIN` out of
/// `ring_enter(WAIT)` or `OP_WAIT_ANY(SELF_SYSTEM_RING)` via `OP_VCORE_WAKE`.
#[inline]
pub fn wake_vcore(target_vcore_idx: usize) {
    let _ = with_vcore_sys(|sys, vc| {
        let ud = vc.alloc_ud();
        if sys
            .push_sqe(sqe_vcore_wake(target_vcore_idx as u32, ud))
            .is_ok()
        {
            let _ = sys.submit();
            let _ = sys.drain_cq(|_| {});
        }
    });
}

/// Sleeps the calling VCore for `duration_ns` nanoseconds using Ring-0's pure timer
/// `OP_WAIT_ANY([INVALID; 3], duration_ns)` on THIS VCore's `SystemRing` (zero `GLOBAL_RT`
/// lock, physically immune to stale doorbell watch CQEs).
pub fn vcore_sleep_ns(duration_ns: u64) {
    if duration_ns == 0 {
        return;
    }
    let _ = with_vcore_sys(|sys, vc| {
        let ud = vc.alloc_ud();
        sys.sleep_ns(duration_ns, ud);
    });
}

/// Queries monotonic nanoseconds since boot via Ring-0 `OP_SYS_INFO(2)` on THIS VCore's
/// dedicated `SystemRing` (zero `GLOBAL_RT` lock).
pub fn vcore_monotonic_ns_syscall() -> u64 {
    with_vcore_sys(|sys, vc| {
        let ud = vc.alloc_ud();
        match sys.submit_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: ud,
            args: [2, 0, 0, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => cqe.result as u64,
            _ => 0,
        }
    })
    .unwrap_or(0)
}

// ============================================================================
// Shared Domain-Wide Runtime State (`GLOBAL_RT`)
// ============================================================================

/// Domain-wide shared runtime state serialized by `GLOBAL_RT` (stdout buffer,
/// kmsg/telemetry mappings, and process env table). `proc` lives alongside it in
/// [`GlobalRuntimeInner`] so [`RuntimeState`] can expose disjoint `sys` and `proc` borrows.
pub struct SharedRuntimeState {
    /// True when the bootstrap peer ring belongs to an external service (e.g. `fb-svc`)
    /// rather than a `cairn.proc.v1` supervisor channel.
    pub proc_ring_is_external: bool,
    stdout_buf: [u8; STDOUT_BUF_CAP],
    stdout_pos: usize,
    pub kmsg_mapped: bool,
    pub kmsg_map_va: u64,
    pub telem_mapped: bool,
    pub telem_map_va: u64,
    pub env_loaded: bool,
    pub env_entries: alloc::vec::Vec<(alloc::string::String, crate::std::env::EnvValue)>,
}

struct GlobalRuntimeInner {
    proc: Option<ProcClient>,
    /// Read-only `LaunchBlock` metadata handle when the bootstrap peer ring belongs to an
    /// external service (e.g. `fb-svc`) rather than `cairn.proc.v1`. Keeping `proc = None`
    /// guarantees no `cairn.proc.v1` RPC can ever be submitted onto an external service ring.
    launch_meta: Option<ProcClient>,
    shared: SharedRuntimeState,
}

impl SharedRuntimeState {
    fn new(proc_ring_is_external: bool, kmsg_map_va: u64, telem_map_va: u64) -> Self {
        Self {
            proc_ring_is_external,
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
}

/// Borrowed view handed to [`with_runtime`], pairing exclusive access to [`SharedRuntimeState`]
/// and `proc` with the **calling VCore's own** [`SystemRing`] and [`ActiveBitmap`] from
/// hardware TLS.
///
/// Any VCore can safely invoke `with_runtime` (`println!`, `fs::*`, `proc` RPCs, etc.) without
/// ever submitting onto VCore 0's `SystemRing`.
pub struct RuntimeState<'a> {
    pub sys: &'a mut SystemRing,
    pub proc: &'a mut Option<ProcClient>,
    launch_meta: Option<&'a ProcClient>,
    active_bitmap: &'static ActiveBitmap,
    next_ud: &'a Cell<u64>,
    shared: &'a mut SharedRuntimeState,
}

impl Deref for RuntimeState<'_> {
    type Target = SharedRuntimeState;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.shared
    }
}

impl DerefMut for RuntimeState<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.shared
    }
}

impl RuntimeState<'_> {
    /// Read-only access to the `LaunchBlock` metadata (argv, env props, launch flags, grants),
    /// available even when the bootstrap peer ring belongs to an external service (`fb-svc`).
    #[inline]
    pub fn proc_meta(&self) -> Option<&ProcClient> {
        self.launch_meta.or(self.proc.as_ref())
    }

    /// Lazily hydrate the mutable process env table from `LaunchBlock` slot 15 on first access.
    pub fn ensure_env_loaded(&mut self) {
        if self.shared.env_loaded {
            return;
        }
        self.shared.env_loaded = true;
        if let Some(proc) = self.launch_meta.or(self.proc.as_ref()) {
            let n = proc.prop_count();
            self.shared.env_entries.reserve(n);
            for i in 0..n {
                if let Some(p) = proc.prop(i) {
                    self.shared.env_entries.push((
                        alloc::string::String::from(p.key),
                        crate::std::env::EnvValue::from(p.value),
                    ));
                }
            }
        }
    }

    #[inline]
    pub fn alloc_ud(&mut self) -> u64 {
        let ud = self.next_ud.get();
        let next = ud.wrapping_add(1);
        self.next_ud.set(if next == 0 { 1 } else { next });
        ud
    }

    /// Clears pending edge-triggered `ActiveBitmap` wakeup bits for the calling VCore.
    #[inline]
    pub fn drain_active_bitmap(&self) {
        let _ = self.active_bitmap.drain_range(ACTIVE_BITMAP_WORDS, |_| {});
    }

    /// Flush buffered stdout bytes through `ProcClient::write_stdout` (or inline console fallback).
    pub fn flush_stdout(&mut self) {
        if self.shared.stdout_pos == 0 {
            return;
        }
        let len = self.shared.stdout_pos;
        let mut copy = [0u8; STDOUT_BUF_CAP];
        copy[..len].copy_from_slice(&self.shared.stdout_buf[..len]);
        self.shared.stdout_pos = 0;
        let _ = self.write_direct(&copy[..len]);
    }

    /// Write raw bytes directly to the active output transport without buffering.
    pub fn write_direct(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if let Some(proc) = self.proc.as_mut() {
            proc.write_stdout(self.sys, bytes)?;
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
        if self.shared.stdout_pos + bytes.len() > STDOUT_BUF_CAP {
            self.flush_stdout();
        }
        let pos = self.shared.stdout_pos;
        self.shared.stdout_buf[pos..pos + bytes.len()].copy_from_slice(bytes);
        self.shared.stdout_pos += bytes.len();
    }

    /// Non-blocking read of up to `dst.len()` bytes from stdin (or inline console fallback).
    pub fn read_stdin(&mut self, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if let Some(proc) = self.proc.as_mut() {
            Ok(proc.read_stdin(self.sys, dst)?)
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

    /// Sleep for `duration_ns` nanoseconds using Ring-0's pure timer `OP_WAIT_ANY`.
    pub fn sleep_ns(&mut self, duration_ns: u64) {
        if duration_ns == 0 {
            return;
        }
        let ud = self.alloc_ud();
        self.sys.sleep_ns(duration_ns, ud);
    }

    /// Flush stdout, send `PROC_OP_EXIT` (if attached to a supervisor), and park forever.
    pub fn exit(&mut self, code: i64) -> ! {
        self.flush_stdout();
        if let Some(proc) = self.proc.as_mut() {
            let _ = proc.exit(self.sys, code);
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
    cell: UnsafeCell<Option<GlobalRuntimeInner>>,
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

/// Execute a closure with exclusive access to the shared domain runtime state paired with
/// the calling VCore's own [`SystemRing`] and [`ActiveBitmap`].
///
/// Spins briefly and yields on multi-VCore contention instead of spuriously failing.
/// Returns `None` only when no Cairn runtime has been initialized (e.g. host unit tests).
pub fn with_runtime<R>(f: impl FnOnce(&mut RuntimeState<'_>) -> R) -> Option<R> {
    if !GLOBAL_RT.initialized.load(Ordering::Acquire) {
        return None;
    }
    let vc = current_vcore_local()?;
    if vc.sys_borrowed.replace(true) {
        return None;
    }
    struct BorrowGuard<'a>(&'a Cell<bool>);
    impl Drop for BorrowGuard<'_> {
        #[inline]
        fn drop(&mut self) {
            self.0.set(false);
        }
    }
    let _borrow_guard = BorrowGuard(&vc.sys_borrowed);
    let _guard = acquire_runtime_lock();
    // SAFETY: `GLOBAL_RT.locked` guarantees exclusive mutable access to `inner`, and
    // `vc.sys_borrowed` guarantees exclusive mutable access to this VCore's `sys`.
    let inner = unsafe { (&mut *GLOBAL_RT.cell.get()).as_mut()? };
    let sys = unsafe { (&mut *vc.sys.get()).as_mut()? };
    let active_bitmap = vc.active_bitmap.get()?;
    let mut rt = RuntimeState {
        sys,
        proc: &mut inner.proc,
        launch_meta: inner.launch_meta.as_ref(),
        active_bitmap,
        next_ud: &vc.next_ud,
        shared: &mut inner.shared,
    };
    Some(f(&mut rt))
}

/// Best-effort bounded lock acquisition used by the panic handler so panicking while
/// holding `GLOBAL_RT` cannot self-deadlock.
fn try_with_runtime_bounded<R>(f: impl FnOnce(&mut RuntimeState<'_>) -> R) -> Option<R> {
    if !GLOBAL_RT.initialized.load(Ordering::Acquire) {
        return None;
    }
    let vc = current_vcore_local()?;
    if vc.sys_borrowed.get() {
        return None;
    }
    for _ in 0..256 {
        if GLOBAL_RT
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            let _guard = LockGuard;
            vc.sys_borrowed.set(true);
            struct BorrowGuard<'a>(&'a Cell<bool>);
            impl Drop for BorrowGuard<'_> {
                #[inline]
                fn drop(&mut self) {
                    self.0.set(false);
                }
            }
            let _borrow_guard = BorrowGuard(&vc.sys_borrowed);
            // SAFETY: `GLOBAL_RT.locked` and `vc.sys_borrowed` guarantee exclusive access.
            let inner = unsafe { (&mut *GLOBAL_RT.cell.get()).as_mut()? };
            let sys = unsafe { (&mut *vc.sys.get()).as_mut()? };
            let active_bitmap = vc.active_bitmap.get()?;
            let mut rt = RuntimeState {
                sys,
                proc: &mut inner.proc,
                launch_meta: inner.launch_meta.as_ref(),
                active_bitmap,
                next_ud: &vc.next_ud,
                shared: &mut inner.shared,
            };
            return Some(f(&mut rt));
        }
        core::hint::spin_loop();
    }
    None
}

// ============================================================================
// Decoupled Per-VCore Direct `net-svc` Channels (Zero `GLOBAL_RT` Contention)
// ============================================================================

/// Lock-free [`SysRingOps`] adapter operating directly on the calling VCore's [`VCoreLocal`]
/// `SystemRing` so direct `NetServiceClient` RPCs NEVER touch `GLOBAL_RT`.
pub struct OnDemandSysRing;

impl SysRingOps for OnDemandSysRing {
    #[inline]
    fn drain_cq_discard(&mut self) {
        let _ = with_vcore_sys(|sys, _| {
            let _ = sys.drain_cq(|_| {});
        });
    }

    #[inline]
    fn prepare_wait_any(&mut self) {
        let _ = with_vcore_sys(|sys, vc| {
            let _ = sys.drain_cq(|_| {});
            vc.drain_active_bitmap();
        });
    }

    #[inline]
    fn ring_doorbell(&mut self, doorbell: CapId, user_data: u64) {
        let _ = with_vcore_sys(|sys, _| {
            if sys.push_doorbell_ring(doorbell, user_data).is_ok() {
                let _ = sys.submit();
                let _ = sys.drain_cq(|_| {});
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
        let _ = with_vcore_sys(|sys, _| {
            let _ = sys.wait_any(
                [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                timeout_ns,
                user_data,
            );
        });
    }
}

struct ParkedNetChannelSlot {
    locked: AtomicBool,
    entry: UnsafeCell<Option<(NetServiceClient, CapId)>>,
}

// SAFETY: Access to `entry` is strictly serialized by `locked`.
unsafe impl Sync for ParkedNetChannelSlot {}

struct ParkedNetSlotGuard<'a>(&'a AtomicBool);

impl Drop for ParkedNetSlotGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl ParkedNetChannelSlot {
    const fn empty() -> Self {
        Self {
            locked: AtomicBool::new(false),
            entry: UnsafeCell::new(None),
        }
    }

    #[inline]
    fn lock(&self) -> ParkedNetSlotGuard<'_> {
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
        ParkedNetSlotGuard(&self.locked)
    }

    fn park(&self, cli: NetServiceClient, db_cap: CapId) {
        let _guard = self.lock();
        // SAFETY: `self.locked` guarantees exclusive access to `self.entry`.
        unsafe {
            *self.entry.get() = Some((cli, db_cap));
        }
    }

    fn take(&self) -> Option<(NetServiceClient, CapId)> {
        let _guard = self.lock();
        // SAFETY: `self.locked` guarantees exclusive access to `self.entry`.
        unsafe { (*self.entry.get()).take() }
    }
}

/// Reusable per-`vcore_idx` table preserving already-mapped secondary `net-svc` channels across
/// worker exit/respawn so Ring-0 recycling `vcore_idx` never leaks ring pairs, doorbell caps,
/// or `net-svc` client slots or collides on `NET_CLIENT_CHILD_VA + vidx * STRIDE`.
static PARKED_NET_CHANNELS: [ParkedNetChannelSlot; MAX_VCORE_SLOTS] =
    [const { ParkedNetChannelSlot::empty() }; MAX_VCORE_SLOTS];

struct NetChannelSlot {
    initialized: AtomicBool,
    locked: AtomicBool,
    readiness_va: AtomicUsize,
    client: UnsafeCell<Option<NetServiceClient>>,
}

// SAFETY: Access to `client` is serialized by `locked`; `readiness_va` points to a
// kernel-mapped shared `NetReadinessPage` valid for the lifetime of the domain.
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
    fn with_client<R>(
        &self,
        f: impl FnOnce(&mut NetServiceClient, &mut OnDemandSysRing) -> R,
    ) -> Option<R> {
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

/// Primary VCore 0 direct `net-svc` channel (also acts as a safe fallback for secondary VCores
/// that perform networking without calling [`open_vcore_net_channel`]).
static PRIMARY_NET_CHANNEL: NetChannelSlot = NetChannelSlot::empty();

/// Runs `f` against this VCore's dedicated lock-free `VCoreLocal.net_channel` (when opened),
/// falling back to VCore 0's `PRIMARY_NET_CHANNEL`.
#[inline]
pub fn with_net_direct<R>(
    f: impl FnOnce(&mut NetServiceClient, &mut OnDemandSysRing) -> R,
) -> Option<R> {
    if let Some(vc) = current_vcore_local()
        && vc.vcore_idx > 0
        && vc.net_readiness_va.load(Ordering::Relaxed) != 0
    {
        if vc.net_borrowed.replace(true) {
            return None;
        }
        struct Guard<'a>(&'a Cell<bool>);
        impl Drop for Guard<'_> {
            #[inline]
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _guard = Guard(&vc.net_borrowed);
        // SAFETY: `vc.net_channel` is accessed exclusively by this VCore and guarded by `net_borrowed`.
        let slot = unsafe { &mut *vc.net_channel.get() };
        if let Some(cli) = slot.as_mut() {
            let mut sys = OnDemandSysRing;
            return Some(f(cli, &mut sys));
        }
    }
    PRIMARY_NET_CHANNEL.with_client(f)
}

/// Lock-free (~2 ns L1 cache) lookup of the shared [`NetReadinessPage`] for the calling VCore.
#[inline]
pub fn net_readiness() -> Option<&'static NetReadinessPage> {
    let va = if let Some(vc) = current_vcore_local()
        && vc.vcore_idx > 0
    {
        let local_va = vc.net_readiness_va.load(Ordering::Acquire);
        if local_va != 0 {
            local_va
        } else {
            PRIMARY_NET_CHANNEL.readiness_va.load(Ordering::Acquire)
        }
    } else {
        PRIMARY_NET_CHANNEL.readiness_va.load(Ordering::Acquire)
    };
    if va == 0 {
        return None;
    }
    // SAFETY: `readiness_va` points to a valid `NetReadinessPage` in the direct `net-svc` slab.
    let page = unsafe { &*(va as *const NetReadinessPage) };
    if page.is_valid() { Some(page) } else { None }
}

/// Opens a dedicated direct 32 KiB `net-svc` SPSC ring + shared [`NetReadinessPage`] for the
/// calling worker VCore, binding its incoming doorbell directly to THIS VCore via
/// `OP_DOORBELL_BIND_VCORE` so network wakeups wake ONLY this VCore with zero contention.
/// Safe to call multiple times (idempotent per VCore).
pub fn open_vcore_net_channel() -> Result<()> {
    let vc = current_vcore_local().ok_or(Error::NotAvailable("cairn runtime"))?;
    let vidx = vc.vcore_idx;
    if vidx == 0 {
        if PRIMARY_NET_CHANNEL.initialized.load(Ordering::Acquire) {
            return Ok(());
        }
    } else if vc.net_readiness_va.load(Ordering::Acquire) != 0 {
        return Ok(());
    } else if vidx < MAX_VCORE_SLOTS
        && let Some((cli, db_cap)) = PARKED_NET_CHANNELS[vidx].take()
    {
        if let Some(page) = cli.readiness() {
            page.disarm_wait();
        }
        if db_cap != CapId::INVALID {
            let _ = with_vcore_sys(|sys, vcore| {
                let ud = vcore.alloc_ud();
                let _ = sys.submit_sync(sqe_doorbell_bind_vcore(
                    db_cap,
                    vcore.vcore_idx as u32,
                    ud,
                ));
            });
        }
        let rva = cli.readiness_ptr().map(|p| p as usize).unwrap_or(0);
        // SAFETY: `vc` belongs exclusively to the calling VCore and `net_channel` is not borrowed.
        unsafe {
            *vc.net_channel.get() = Some(cli);
        }
        vc.net_db_cap.set(db_cap);
        vc.net_readiness_va.store(rva, Ordering::Release);
        return Ok(());
    }

    let target_va = NET_CLIENT_CHILD_VA + (vidx as u64) * NET_CLIENT_CHILD_STRIDE;
    let (db_cap, slab_slot, slab_gen, slot_size, ring_len) = try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        Ok(proc.net_open_channel(rt.sys, target_va)?)
    })?;
    if slot_size == 0 || ring_len < 2 || !ring_len.is_power_of_two() {
        return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
    }

    // Bind the newly opened channel's incoming doorbell directly to THIS VCore so `net-svc`
    // wakes ONLY this VCore's `ActiveBitmap` & `SystemRing` without touching sibling VCores.
    let _ = with_vcore_sys(|sys, vcore| {
        let ud = vcore.alloc_ud();
        let _ = sys.submit_sync(sqe_doorbell_bind_vcore(
            db_cap,
            vcore.vcore_idx as u32,
            ud,
        ));
    });

    let base_va = target_va as usize;
    let slot_count = if slot_size <= 4096 { 16 } else { 8 };
    let prod_ptr = NonNull::new(base_va as *mut ProducerControl)
        .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
    let cons_ptr = NonNull::new((base_va + PAGE_SIZE) as *mut ConsumerControl)
        .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
    let sq_ptr = NonNull::new((base_va + 64) as *mut Sqe)
        .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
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
    let cli = NetServiceClient::new(ring, slab, db_cap);
    if vidx == 0 {
        PRIMARY_NET_CHANNEL.install(cli);
    } else {
        let rva = cli.readiness_ptr().map(|p| p as usize).unwrap_or(0);
        // SAFETY: `vc` belongs exclusively to the calling VCore and `net_channel` is not borrowed.
        unsafe {
            *vc.net_channel.get() = Some(cli);
        }
        vc.net_db_cap.set(db_cap);
        vc.net_readiness_va.store(rva, Ordering::Release);
    }
    Ok(())
}

/// Execute a fallible closure with exclusive access to [`RuntimeState`].
pub fn try_with_runtime<R>(f: impl FnOnce(&mut RuntimeState<'_>) -> Result<R>) -> Result<R> {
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
        let ring =
            unsafe { RingProducer::new(prod_ptr, cons_ptr, sq_ptr, ring_len, cq_ptr, ring_len) };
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
    // When the bootstrap peer ring belongs to an external service (e.g. `fb-svc`), never
    // send `cairn.proc.v1` RPCs over the bootstrap ring; instead, attach the optional
    // secondary `PROC_GRANT_ID` channel provisioned by `init` while keeping read-only
    // `launch_meta` for `env::args()` / `env::var()`.
    let aux_proc = if proc_ring_is_external {
        proc.as_ref().and_then(|p| {
            const AUX_PROC_RING_VA: u64 = 0x0000_0000_0C80_0000;
            let grant_id = match p.prop_by_key("PROC_GRANT_ID") {
                Some(cairn_svc::proc::LaunchPropValue::Int(v)) if v > 0 => v as u64,
                _ => return None,
            };
            let seq_tok = match p.prop_by_key("PROC_SEQ_TOKEN") {
                Some(cairn_svc::proc::LaunchPropValue::Int(v)) if v >= 0 => v as u64,
                _ => 0,
            };
            let fb_ep = match p.prop_by_key("FB_ENDPOINT_CAP") {
                Some(cairn_svc::proc::LaunchPropValue::Cap(c)) => c,
                _ => CapId(boot.cap_endpoint_cap),
            };
            if fb_ep == CapId::INVALID {
                return None;
            }
            let recv = sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_CAP_RECV,
                    cap_or_grant: fb_ep.raw(),
                    user_data: 6,
                    args: [grant_id, 0, seq_tok, 0],
                    ..Sqe::default()
                })
                .ok()?;
            if recv.result <= 0 {
                return None;
            }
            let aux_ep_cap = CapId(recv.result as u32);
            let ring_cqe = sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_RING_CREATE,
                    cap_or_grant: aux_ep_cap.raw(),
                    user_data: 7,
                    // role=1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
                    args: [AUX_PROC_RING_VA, 1, 0, 0],
                    ..Sqe::default()
                })
                .ok()?;
            if ring_cqe.result < 0 {
                return None;
            }
            let db_cap = CapId(ring_cqe.result as u32);
            let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
            let slab_gen = (ring_cqe.aux32 >> 16) as u16;
            let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
            let slot_size = (ring_cqe.aux64 >> 32) as u32;
            if ring_len < 2 || !ring_len.is_power_of_two() || slot_size < PAGE_SIZE as u32 {
                return None;
            }
            let prod_ptr = NonNull::new(AUX_PROC_RING_VA as usize as *mut ProducerControl)?;
            let cons_ptr = NonNull::new(
                (AUX_PROC_RING_VA + PAGE_SIZE as u64) as usize as *mut ConsumerControl,
            )?;
            let sq_ptr = NonNull::new((AUX_PROC_RING_VA + 64) as usize as *mut Sqe)?;
            let cq_ptr =
                NonNull::new((AUX_PROC_RING_VA + PAGE_SIZE as u64 + 64) as usize as *mut Cqe)?;
            let ring = unsafe {
                RingProducer::new(prod_ptr, cons_ptr, sq_ptr, ring_len, cq_ptr, ring_len)
            };
            let slab = unsafe {
                SlabView::new(
                    (AUX_PROC_RING_VA + 2 * PAGE_SIZE as u64) as usize as *mut u8,
                    slab_slot,
                    slab_gen,
                    slot_size,
                    16,
                )
            };
            Some(ProcClient::new(ring, slab, db_cap, aux_ep_cap))
        })
    } else {
        None
    };
    let mb_source = if proc_ring_is_external {
        aux_proc.as_ref()
    } else {
        proc.as_ref()
    };
    if let Some(mb_ptr) = mb_source.and_then(|p| p.lifecycle_mailbox_ptr()) {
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

    // Install VCore 0's static `VCoreLocal` and bind hardware TLS (`TPIDR_EL0`/`FS_BASE`/`tp`)
    // via `OP_VCORE_SET_TLS` BEFORE spawning any secondary VCores or entering user `main()`.
    let vcore0_ptr = VCORE0_LOCAL.0.get() as *mut VCoreLocal;
    let _ = sys.submit_sync(sqe_vcore_set_tls(vcore0_ptr as usize as u64, 5));
    // SAFETY: VCore 0 is the sole thread running during startup; `VCORE0_LOCAL` lives for `'static`.
    unsafe {
        (*VCORE0_LOCAL.0.get()).write(VCoreLocal {
            self_ptr: vcore0_ptr as usize,
            vcore_idx: 0,
            sys_borrowed: Cell::new(false),
            sys: UnsafeCell::new(Some(sys)),
            active_bitmap: Cell::new(Some(active_bitmap)),
            next_ud: Cell::new(16),
            net_borrowed: Cell::new(false),
            net_channel: UnsafeCell::new(None),
            net_db_cap: Cell::new(CapId::INVALID),
            net_readiness_va: AtomicUsize::new(0),
        });
    }
    TLS_ENABLED.store(true, Ordering::Release);
    cairn_std::set_vcore_slot_fn(current_vcore_slot);
    cairn_std::set_contention_yield_fn(vcore_contention_yield);

    // Install primary direct `net-svc` channel into `PRIMARY_NET_CHANNEL` before user `main()`.
    if let Some(net_cli) = net_direct {
        PRIMARY_NET_CHANNEL.install(net_cli);
    }

    // Install shared domain-wide runtime state before entering user `main()`.
    let (proc_rpc, launch_meta) = if proc_ring_is_external {
        (aux_proc, proc)
    } else {
        (proc, None)
    };
    {
        let _guard = acquire_runtime_lock();
        // SAFETY: Exclusive access held via `GLOBAL_RT.locked`.
        unsafe {
            *GLOBAL_RT.cell.get() = Some(GlobalRuntimeInner {
                proc: proc_rpc,
                launch_meta,
                shared: SharedRuntimeState::new(
                    proc_ring_is_external,
                    kmsg_map_va,
                    telem_map_va,
                ),
            });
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
