#![no_std]

//! Cairn OS userspace runtime (`cairn-rt`).
//!
//! Provides the single-trap `ring_enter` ABI, the initial `UserBootstrap` descriptor,
//! high-level `SystemRing` submission/completion helpers, safe `SlabView` slicing over
//! mapped `BufferSlab` memory, and a private `InflightSlotSet` bitset for consumer-side
//! anti-duplicate-slot enforcement.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::NonNull;

pub mod clock;
pub mod pci;
pub mod rng;

pub use clock::ClockVdso;
pub use rng::fill_random_csprng;

/// Increments a monotonic non-zero SQE `user_data` sequence counter.
#[inline]
pub fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

/// Minimal synchronous SQE submission interface for Ring-0 runtime helpers,
/// implemented for [`SystemRing`] and mockable in host unit tests.
pub trait SyncSqeRunner {
    fn submit_sqe_sync(&mut self, sqe: Sqe) -> Result<Cqe, i64>;
}

impl SyncSqeRunner for SystemRing {
    #[inline]
    fn submit_sqe_sync(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
        self.submit_sync(sqe)
    }
}

/// Zero-overhead fail-closed [`GlobalAlloc`] for minimal no-heap bare-metal probe domains
/// that link against workspace crates with unified `alloc` features.
pub struct NullAlloc;

unsafe impl GlobalAlloc for NullAlloc {
    #[inline]
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        core::ptr::null_mut()
    }

    #[inline]
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

pub use cairn_abi::{
    ActiveBitmap, CapId, ClockVdsoPage, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl,
    RingConsumer, RingFull, RingProducer, Sqe, SyscallTrapFrame, TrustTier,
    bitmap::ACTIVE_BITMAP_WORDS, cap_rights, cqe_flags, enter_flags, errno, futex_op, opcode,
    sqe_flags, syscall_reply, trap_arch,
};

/// Default well-known virtual address where the kernel may map `UserBootstrap`
/// if not passed dynamically in `_start`'s first argument register (`x0`/`rdi`/`a0`).
pub const USER_BOOTSTRAP_VA: usize = 0x0000_0000_0020_0000;

/// Single-trap syscall into the Cairn microkernel.
///
/// Kicks the calling VCore's System SQ (when `enter_flags::SUBMIT` is set) and/or
/// parks the VCore until `min_complete` CQEs arrive or `deadline_ns` expires
/// (when `enter_flags::WAIT` is set).
#[inline]
pub fn ring_enter(flags: u64, min_complete: u64, deadline_ns: u64) -> i64 {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let ret: u64;
        unsafe {
            core::arch::asm!(
                "svc #0",
                inout("x0") flags => ret,
                in("x1") min_complete,
                in("x2") deadline_ns,
                options(nostack),
            );
        }
        ret as i64
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let ret: u64;
        unsafe {
            core::arch::asm!(
                "syscall",
                in("rdi") flags,
                in("rsi") min_complete,
                in("rdx") deadline_ns,
                lateout("rax") ret,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
        }
        ret as i64
    }

    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        let ret: u64;
        unsafe {
            core::arch::asm!(
                "ecall",
                inout("a0") flags => ret,
                in("a1") min_complete,
                in("a2") deadline_ns,
                options(nostack),
            );
        }
        ret as i64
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
        let _ = (flags, min_complete, deadline_ns);
        errno::ERR_NOSYS
    }
}

/// Bootstrap descriptor mapped into a new userspace Domain and passed via `_start(boot_ptr)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UserBootstrap {
    pub sys_prod_va: usize,
    pub sys_cons_va: usize,
    pub sys_sq_va: usize,
    pub sys_cq_va: usize,
    pub sys_sq_len: u32,
    pub sys_cq_len: u32,
    pub active_bitmap_va: usize,
    pub peer_prod_va: usize,
    pub peer_cons_va: usize,
    pub peer_sq_va: usize,
    pub peer_cq_va: usize,
    pub peer_ring_len: u32,
    pub slab_va: usize,
    pub slab_slot: u16,
    pub slab_gen: u16,
    pub slab_slot_size: u32,
    pub slab_slot_count: u32,
    pub peer_doorbell_cap: u32,
    pub cap_endpoint_cap: u32,
    pub peer_watch_idx: u32,
    pub domain_id: u32,
    /// `1` for producer role (`ping`), `0` for consumer role (`pong`).
    pub is_producer: u32,
}

impl UserBootstrap {
    /// Reads the `UserBootstrap` header from `boot_ptr` (falling back to `USER_BOOTSTRAP_VA` if 0).
    ///
    /// # Safety
    /// The resolved virtual address must point to a valid, initialized `UserBootstrap` mapped readable.
    #[inline]
    pub unsafe fn from_entry_arg(boot_ptr: usize) -> Self {
        let addr = if boot_ptr != 0 {
            boot_ptr
        } else {
            USER_BOOTSTRAP_VA
        };
        unsafe { core::ptr::read_volatile(addr as *const Self) }
    }

    /// Constructs the VCore's `SystemRing` handle from bootstrap mappings, automatically
    /// attaching the VCore's `ActiveBitmap` page so safe idle-parking helpers (`sleep_ns`,
    /// `park_until_wakeup`) enforce wakeup-drain invariants by construction.
    ///
    /// # Safety
    /// Must be called at most once per VCore; the system ring mappings must be valid.
    pub unsafe fn system_ring(&self) -> SystemRing {
        let prod = unsafe { NonNull::new_unchecked(self.sys_prod_va as *mut ProducerControl) };
        let cons = unsafe { NonNull::new_unchecked(self.sys_cons_va as *mut ConsumerControl) };
        let sq = unsafe { NonNull::new_unchecked(self.sys_sq_va as *mut Sqe) };
        let cq = unsafe { NonNull::new_unchecked(self.sys_cq_va as *mut Cqe) };
        let inner =
            unsafe { RingProducer::new(prod, cons, sq, self.sys_sq_len, cq, self.sys_cq_len) };
        if self.active_bitmap_va != 0 {
            let bm = unsafe { self.active_bitmap() };
            SystemRing::with_active_bitmap(inner, bm)
        } else {
            SystemRing::new(inner)
        }
    }

    /// Returns a reference to the VCore's kernel-RW / consumer-RW `ActiveBitmap` page.
    ///
    /// # Safety
    /// `active_bitmap_va` must point to a mapped, page-aligned `ActiveBitmap`.
    #[inline]
    pub unsafe fn active_bitmap(&self) -> &'static ActiveBitmap {
        unsafe { &*(self.active_bitmap_va as *const ActiveBitmap) }
    }

    /// Constructs the producer side of the direct user-to-user peer SPSC ring pair.
    ///
    /// # Safety
    /// Must only be called by the producer domain and at most once.
    pub unsafe fn peer_producer(&self) -> RingProducer {
        let prod = unsafe { NonNull::new_unchecked(self.peer_prod_va as *mut ProducerControl) };
        let cons = unsafe { NonNull::new_unchecked(self.peer_cons_va as *mut ConsumerControl) };
        let sq = unsafe { NonNull::new_unchecked(self.peer_sq_va as *mut Sqe) };
        let cq = unsafe { NonNull::new_unchecked(self.peer_cq_va as *mut Cqe) };
        unsafe {
            RingProducer::new(
                prod,
                cons,
                sq,
                self.peer_ring_len,
                cq,
                self.peer_ring_len,
            )
        }
    }

    /// Constructs the consumer side of the direct user-to-user peer SPSC ring pair.
    ///
    /// # Safety
    /// Must only be called by the consumer domain and at most once.
    pub unsafe fn peer_consumer(&self) -> RingConsumer {
        let prod = unsafe { NonNull::new_unchecked(self.peer_prod_va as *mut ProducerControl) };
        let cons = unsafe { NonNull::new_unchecked(self.peer_cons_va as *mut ConsumerControl) };
        let sq = unsafe { NonNull::new_unchecked(self.peer_sq_va as *mut Sqe) };
        let cq = unsafe { NonNull::new_unchecked(self.peer_cq_va as *mut Cqe) };
        unsafe {
            RingConsumer::new(
                prod,
                cons,
                sq,
                self.peer_ring_len,
                cq,
                self.peer_ring_len,
            )
        }
    }

    /// Constructs a `SlabView` over the mapped shared `BufferSlab`.
    ///
    /// # Safety
    /// `slab_va` must point to at least `slab_slot_size * slab_slot_count` mapped bytes.
    #[inline]
    pub unsafe fn slab_view(&self) -> SlabView {
        unsafe {
            SlabView::new(
                self.slab_va as *mut u8,
                self.slab_slot,
                self.slab_gen,
                self.slab_slot_size,
                self.slab_slot_count,
            )
        }
    }
}

/// High-level wrapper around a VCore's kernel-mapped System SQ/CQ ring pair, optionally
/// paired with its `ActiveBitmap` so idle-parking primitives cannot leak stale watch CQEs.
pub struct SystemRing {
    ring: RingProducer,
    active_bitmap: Option<&'static ActiveBitmap>,
    trap_cqe_hook: Option<fn(Cqe)>,
}

impl SystemRing {
    #[inline]
    pub const fn new(ring: RingProducer) -> Self {
        Self {
            ring,
            active_bitmap: None,
            trap_cqe_hook: None,
        }
    }

    #[inline]
    pub const fn with_active_bitmap(
        ring: RingProducer,
        active_bitmap: &'static ActiveBitmap,
    ) -> Self {
        Self {
            ring,
            active_bitmap: Some(active_bitmap),
            trap_cqe_hook: None,
        }
    }

    /// Registers a callback invoked whenever [`drain_cq`] or [`submit_sync`] encounters
    /// an asynchronous `SYSCALL_TRAP` or `FAULT` CQE while performing unrelated ring I/O
    /// (such as IPC waits inside a supervisor/pager domain), preventing lost child traps.
    #[inline]
    pub fn set_trap_cqe_hook(&mut self, hook: Option<fn(Cqe)>) {
        self.trap_cqe_hook = hook;
    }

    /// Returns the attached VCore `ActiveBitmap`, if constructed from [`UserBootstrap`].
    #[inline]
    pub const fn active_bitmap(&self) -> Option<&'static ActiveBitmap> {
        self.active_bitmap
    }

    /// Drains any stale CQEs in the System CQ and any pending watch bits in the attached
    /// `ActiveBitmap` (CQ first, bitmap second) so subsequent `OP_WAIT_ANY(SELF_SYSTEM_RING)`
    /// parks neither spin on old wakeups nor leave an edge-triggered bitmap bit latched.
    #[inline]
    pub fn drain_wakeups(&mut self) {
        let _ = self.drain_cq(|_| {});
        if let Some(bm) = self.active_bitmap {
            let _ = bm.drain_range(ACTIVE_BITMAP_WORDS, |_| {});
        }
    }

    /// Direct mutable access to the underlying `RingProducer`.
    #[inline]
    pub fn inner_mut(&mut self) -> &mut RingProducer {
        &mut self.ring
    }

    /// Stages a raw `Sqe` onto the System SQ.
    #[inline]
    pub fn push_sqe(&mut self, sqe: Sqe) -> Result<(), RingFull> {
        self.ring.push_sqe(sqe)
    }

    /// Stages an `OP_NOP` SQE with the given `user_data`.
    #[inline]
    pub fn push_nop(&mut self, user_data: u64) -> Result<(), RingFull> {
        self.ring.push_sqe(Sqe::nop(user_data))
    }

    /// Stages an `OP_DOORBELL_RING` SQE targeting `doorbell_cap`.
    #[inline]
    pub fn push_doorbell_ring(
        &mut self,
        doorbell_cap: CapId,
        user_data: u64,
    ) -> Result<(), RingFull> {
        self.ring.push_sqe(Sqe {
            opcode: opcode::OP_DOORBELL_RING,
            cap_or_grant: doorbell_cap.raw(),
            user_data,
            ..Sqe::default()
        })
    }

    /// Stages an `OP_WAIT_ANY` SQE waiting on up to 3 capabilities.
    #[inline]
    pub fn push_wait_any(
        &mut self,
        caps: [CapId; 3],
        timeout_ns: u64,
        user_data: u64,
    ) -> Result<(), RingFull> {
        self.ring.push_sqe(sqe_wait_any(caps, timeout_ns, user_data))
    }

    /// Stages an `OP_CAP_SEND` SQE transferring `src_cap` with `attenuated_rights`
    /// through `endpoint_cap`.
    ///
    /// Encoding:
    /// - `cap_or_grant = endpoint_cap.raw()`
    /// - `args[0] = src_cap.raw() as u64`
    /// - `args[1] = attenuated_rights as u64`
    ///
    /// On success, the completion CQE carries the non-zero escrow `grant_id`
    /// (see [`extract_grant_id`]).
    #[inline]
    pub fn push_cap_send(
        &mut self,
        endpoint_cap: CapId,
        src_cap: CapId,
        attenuated_rights: u32,
        user_data: u64,
    ) -> Result<(), RingFull> {
        self.ring.push_sqe(Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: endpoint_cap.raw(),
            user_data,
            args: [src_cap.raw() as u64, attenuated_rights as u64, 0, 0],
            ..Sqe::default()
        })
    }

    /// Stages an `OP_CAP_RECV` SQE claiming escrow `grant_id` from `endpoint_cap`
    /// into receiver-chosen slot `dst_cap`.
    ///
    /// Encoding:
    /// - `cap_or_grant = endpoint_cap.raw()`
    /// - `args[0] = grant_id as u64`
    /// - `args[1] = dst_cap.raw() as u64`
    #[inline]
    pub fn push_cap_recv(
        &mut self,
        endpoint_cap: CapId,
        grant_id: u32,
        dst_cap: CapId,
        user_data: u64,
    ) -> Result<(), RingFull> {
        self.ring.push_sqe(Sqe {
            opcode: opcode::OP_CAP_RECV,
            cap_or_grant: endpoint_cap.raw(),
            user_data,
            args: [grant_id as u64, dst_cap.raw() as u64, 0, 0],
            ..Sqe::default()
        })
    }

    /// Stages an `OP_INSPECT` SQE writing kernel metadata into a mapped `BufferSlab` slot.
    #[inline]
    pub fn push_inspect(
        &mut self,
        target_cap: CapId,
        slab_slot: u16,
        slab_gen: u16,
        slot_idx: u32,
        slab_offset: u32,
        len: u32,
        user_data: u64,
    ) -> Result<(), RingFull> {
        self.ring.push_sqe(Sqe {
            opcode: opcode::OP_INSPECT,
            cap_or_grant: target_cap.raw(),
            user_data,
            slab_slot,
            slab_gen,
            slot_idx,
            slab_offset,
            len,
            ..Sqe::default()
        })
    }

    /// Flushes staged System SQEs and traps with `SUBMIT` so the kernel drains them.
    #[inline]
    pub fn submit(&mut self) -> i64 {
        let _ = self.ring.flush_sq();
        ring_enter(enter_flags::SUBMIT, 0, 0)
    }

    /// Flushes staged System SQEs and traps with `SUBMIT | WAIT`.
    #[inline]
    pub fn submit_and_wait(&mut self, min_complete: u64, deadline_ns: u64) -> i64 {
        let _ = self.ring.flush_sq();
        ring_enter(enter_flags::SUBMIT | enter_flags::WAIT, min_complete, deadline_ns)
    }

    /// Parks the calling VCore until at least `min_complete` CQEs arrive or `deadline_ns` expires.
    #[inline]
    pub fn wait(&mut self, min_complete: u64, deadline_ns: u64) -> i64 {
        ring_enter(enter_flags::WAIT, min_complete, deadline_ns)
    }

    /// Voluntarily yields the VCore's remaining time slice.
    #[inline]
    pub fn yield_now(&mut self) -> i64 {
        ring_enter(enter_flags::YIELD, 0, 0)
    }

    /// Pops one `Cqe` from the System CQ (remember to call [`commit_cq`] afterwards).
    #[inline]
    pub fn pop_cqe(&mut self) -> Option<Cqe> {
        self.ring.pop_cqe()
    }

    /// Publishes `cq_head` after consuming System CQEs.
    #[inline]
    pub fn commit_cq(&mut self) {
        self.ring.commit_cq();
    }

    /// Drains all currently queued System CQEs, passing each to `f`, and commits `cq_head`.
    #[inline]
    pub fn drain_cq(&mut self, mut f: impl FnMut(Cqe)) -> usize {
        let mut count = 0usize;
        while let Some(cqe) = self.ring.pop_cqe() {
            if (cqe.flags & (cqe_flags::SYSCALL_TRAP | cqe_flags::FAULT)) != 0 {
                if let Some(hook) = self.trap_cqe_hook {
                    hook(cqe);
                    count += 1;
                    continue;
                }
            }
            f(cqe);
            count += 1;
        }
        if count > 0 {
            self.ring.commit_cq();
        }
        count
    }

    /// Submits a single `Sqe` synchronously and waits for the matching non-watch `Cqe`.
    ///
    /// Any interleaved `cqe_flags::WATCH` wakeups are ignored because the corresponding
    /// bit remains set in `ActiveBitmap` until drained by userspace.
    pub fn submit_sync(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
        let target_ud = sqe.user_data;
        if self.ring.push_sqe(sqe).is_err() {
            return Err(errno::ERR_AGAIN);
        }
        let rc = self.submit_and_wait(1, 0);
        if rc < 0 {
            return Err(rc);
        }
        loop {
            let mut found = None;
            let mut popped = false;
            while let Some(cqe) = self.ring.pop_cqe() {
                popped = true;
                if (cqe.flags & (cqe_flags::SYSCALL_TRAP | cqe_flags::FAULT)) != 0 {
                    if let Some(hook) = self.trap_cqe_hook {
                        hook(cqe);
                        continue;
                    }
                }
                if (cqe.flags & cqe_flags::WATCH) == 0 && cqe.user_data == target_ud {
                    found = Some(cqe);
                    break;
                }
            }
            if popped {
                self.ring.commit_cq();
            }
            if let Some(cqe) = found {
                return Ok(cqe);
            }
            let rc = self.wait(1, 0);
            if rc < 0 {
                return Err(rc);
            }
        }
    }

    /// Convenience synchronous `OP_NOP`.
    #[inline]
    pub fn nop(&mut self, user_data: u64) -> Result<Cqe, i64> {
        self.submit_sync(Sqe::nop(user_data))
    }

    /// Convenience synchronous `OP_DOORBELL_RING`.
    #[inline]
    pub fn doorbell_ring(&mut self, doorbell_cap: CapId, user_data: u64) -> Result<Cqe, i64> {
        self.submit_sync(Sqe {
            opcode: opcode::OP_DOORBELL_RING,
            cap_or_grant: doorbell_cap.raw(),
            user_data,
            ..Sqe::default()
        })
    }

    /// Convenience synchronous `OP_WAIT_ANY`, returning the ready capability bitmask
    /// (`1 << i` for each ready `caps[i]`) or an error (`ERR_AGAIN`, `ERR_TIMEOUT`, `ERR_BADCAP`).
    #[inline]
    pub fn wait_any(
        &mut self,
        caps: [CapId; 3],
        timeout_ns: u64,
        user_data: u64,
    ) -> Result<u32, i64> {
        let cqe = self.submit_sync(sqe_wait_any(caps, timeout_ns, user_data))?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Pure kernel timer sleep for `timeout_ns` nanoseconds via async `OP_TIMER_ARM`.
    ///
    /// Immune to stale doorbell `watch_cqe`s or `ActiveBitmap` bits; the kernel
    /// defers the completion CQE until the tickless deadline expires.
    #[inline]
    pub fn sleep_ns(&mut self, timeout_ns: u64, user_data: u64) {
        if timeout_ns == 0 {
            let _ = self.yield_now();
            return;
        }
        let _ = self.drain_cq(|_| {});
        let _ = self.submit_sync(sqe_timer_arm(timeout_ns, true, user_data));
    }

    /// Safe idle park waiting for any doorbell/IRQ/lifecycle wakeup on `SELF_SYSTEM_RING` or
    /// `timeout_ns` expiration.
    ///
    /// Atomically drains stale `ActiveBitmap` bits and `SystemRing` watch CQEs before and after
    /// `OP_WAIT_ANY(SELF_SYSTEM_RING, timeout_ns)` so callers cannot accidentally busy-spin.
    #[inline]
    pub fn park_until_wakeup(&mut self, timeout_ns: u64, user_data: u64) -> Result<u32, i64> {
        self.park_until_wakeup_with_caps([CapId::INVALID, CapId::INVALID], timeout_ns, user_data)
    }

    /// Safe idle park waiting on `SELF_SYSTEM_RING` plus up to two extra capabilities.
    #[inline]
    pub fn park_until_wakeup_with_caps(
        &mut self,
        extra_caps: [CapId; 2],
        timeout_ns: u64,
        user_data: u64,
    ) -> Result<u32, i64> {
        self.drain_wakeups();
        let res = self.wait_any(
            [CapId::SELF_SYSTEM_RING, extra_caps[0], extra_caps[1]],
            timeout_ns,
            user_data,
        );
        self.drain_wakeups();
        res
    }

    /// Convenience synchronous `OP_CAP_SEND`, returning the assigned `grant_id`.
    pub fn cap_send(
        &mut self,
        endpoint_cap: CapId,
        src_cap: CapId,
        attenuated_rights: u32,
        user_data: u64,
    ) -> Result<u32, i64> {
        let cqe = self.submit_sync(Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: endpoint_cap.raw(),
            user_data,
            args: [src_cap.raw() as u64, attenuated_rights as u64, 0, 0],
            ..Sqe::default()
        })?;
        extract_grant_id(&cqe)
    }

    /// Convenience synchronous `OP_CAP_RECV`.
    pub fn cap_recv(
        &mut self,
        endpoint_cap: CapId,
        grant_id: u32,
        dst_cap: CapId,
        user_data: u64,
    ) -> Result<Cqe, i64> {
        let cqe = self.submit_sync(Sqe {
            opcode: opcode::OP_CAP_RECV,
            cap_or_grant: endpoint_cap.raw(),
            user_data,
            args: [grant_id as u64, dst_cap.raw() as u64, 0, 0],
            ..Sqe::default()
        })?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe)
        }
    }
}

/// `Sqe.flags` bit selecting relative nanosecond delay for `OP_TIMER_ARM`.
pub const TIMER_FLAG_RELATIVE: u16 = 1;

/// Builds an async `OP_TIMER_ARM` SQE whose completion CQE is delivered when the deadline
/// expires (`relative = true` -> `now + delay_ns`; `relative = false` -> absolute monotonic ns).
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

/// Builds an `OP_WAIT_ANY` SQE monitoring up to 3 capabilities simultaneously.
///
/// Encoding:
/// - `opcode = opcode::OP_WAIT_ANY` (`0x0038`)
/// - `args[0..3] = caps[0..3].raw() as u64` (`CapId::INVALID` marks an unused slot)
/// - `args[3] = timeout_ns`:
///   - `0`: non-blocking instant readiness check returning ready bitmask `(1 << i)` or `ERR_AGAIN`
///   - `> 0`: wait up to `timeout_ns` nanoseconds until any listed capability is ready,
///     returning ready bitmask `(1 << i)` in `Cqe.result` or `ERR_TIMEOUT` on expiry.
#[inline]
pub const fn sqe_wait_any(caps: [CapId; 3], timeout_ns: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_WAIT_ANY,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [
            caps[0].raw() as u64,
            caps[1].raw() as u64,
            caps[2].raw() as u64,
            timeout_ns,
        ],
    }
}

/// Builds an `OP_SYSCALL_TRAP_REGISTER` SQE registering the calling domain as the
/// foreign-ABI syscall supervisor for `child_domain_cap` and mapping the shared 1-page
/// [`SyscallTrapFrame`] RW into the supervisor (`dst_va_in_supervisor == 0` requests auto-VMA).
#[inline]
pub const fn sqe_syscall_trap_register(
    child_domain_cap: CapId,
    dst_va_in_supervisor: u64,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_SYSCALL_TRAP_REGISTER,
        flags: 0,
        cap_or_grant: child_domain_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [dst_va_in_supervisor, 0, 0, 0],
    }
}

/// Builds an `OP_SYSCALL_REPLY` SQE applying `ret_val` (and optional `new_tls_base` when
/// `action == syscall_reply::RESUME_SET_TLS`) to a trapped child VCore, or terminating it.
#[inline]
pub const fn sqe_syscall_reply(
    child_domain_cap: CapId,
    action: u64,
    ret_val: i64,
    new_tls_base: u64,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_SYSCALL_REPLY,
        flags: 0,
        cap_or_grant: child_domain_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [action, ret_val as u64, new_tls_base, 0],
    }
}

/// Builds an inline `OP_RANDOM` SQE requesting 8 hardware CSPRNG bytes returned directly
/// in `Cqe.aux64`.
#[inline]
pub const fn sqe_random_inline(user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_RANDOM,
        flags: sqe_flags::RANDOM_INLINE,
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

/// Builds an `OP_CLOCK_VDSO_MAP` SQE mapping Ring-0's read-only [`ClockVdsoPage`] into the
/// calling domain at `requested_va` (`0` requests kernel auto-VMA allocation).
#[inline]
pub const fn sqe_clock_vdso_map(requested_va: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_CLOCK_VDSO_MAP,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [requested_va, 0, 0, 0],
    }
}

/// Builds an `OP_FUTEX` wait SQE parking the calling VCore while `*(u32*)uaddr == expected`
/// for up to `timeout_ns` nanoseconds (`0` waits indefinitely).
#[inline]
pub const fn sqe_futex_wait(
    uaddr: u64,
    expected: u32,
    timeout_ns: u64,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_FUTEX,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [uaddr, futex_op::WAIT, expected as u64, timeout_ns],
    }
}

/// Builds an `OP_FUTEX` wake SQE waking up to `count` VCores parked on `uaddr`.
#[inline]
pub const fn sqe_futex_wake(uaddr: u64, count: u32, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_FUTEX,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [uaddr, futex_op::WAKE, count as u64, 0],
    }
}

/// Builds an `OP_DOORBELL_BIND_VCORE` SQE routing incoming doorbell notifications associated
/// with `doorbell_cap` to `target_vcore_idx` (or `u32::MAX` to target the calling VCore).
#[inline]
pub const fn sqe_doorbell_bind_vcore(
    doorbell_cap: CapId,
    target_vcore_idx: u32,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_DOORBELL_BIND_VCORE,
        flags: 0,
        cap_or_grant: doorbell_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [target_vcore_idx as u64, 0, 0, 0],
    }
}

/// Builds an `OP_VCORE_EXIT` SQE cleanly terminating the calling VCore without returning to userspace.
#[inline]
pub const fn sqe_vcore_exit(user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_VCORE_EXIT,
        flags: 0,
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

/// Builds an `OP_VCORE_SET_TLS` SQE updating the calling VCore's hardware TLS base register
/// (`TPIDR_EL0` on `aarch64`, `IA32_FS_BASE` on `x86_64`, `tp` on `riscv64`).
#[inline]
pub const fn sqe_vcore_set_tls(tls_base: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_VCORE_SET_TLS,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [tls_base, 0, 0, 0],
    }
}

/// Builds an `OP_VCORE_WAKE` SQE waking sibling `target_vcore_idx` within `CapId::SELF_DOMAIN`
/// out of `ring_enter(WAIT)` or `OP_WAIT_ANY(SELF_SYSTEM_RING)`.
#[inline]
pub const fn sqe_vcore_wake(target_vcore_idx: u32, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_VCORE_WAKE,
        flags: 0,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [target_vcore_idx as u64, 0, 0, 0],
    }
}

/// Builds an `OP_DOMAIN_SET_NAME` SQE setting a domain's kernel debug name (up to 24 ASCII bytes).
///
/// Packs the name inline across `args[0..3]` as 3 little-endian `u64` words with the byte
/// length in both `len` and `args[3]` (zero pointer dereference, zero slab copy).
#[inline]
pub const fn sqe_domain_set_name(dom_cap: CapId, name: &str, user_data: u64) -> Sqe {
    let (words, name_len) = cairn_abi::pack_domain_debug_name(name);
    Sqe {
        opcode: opcode::OP_DOMAIN_SET_NAME,
        flags: 0,
        cap_or_grant: dom_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: name_len as u32,
        args: [words[0], words[1], words[2], name_len as u64],
    }
}

/// Extracts the non-zero escrow `grant_id` from a successful `OP_CAP_SEND` completion `Cqe`.
#[inline]
pub fn extract_grant_id(cqe: &Cqe) -> Result<u32, i64> {
    if cqe.result < 0 {
        return Err(cqe.result);
    }
    if cqe.result > 0 {
        return Ok(cqe.result as u32);
    }
    if cqe.aux32 != 0 {
        return Ok(cqe.aux32);
    }
    if cqe.aux64 != 0 {
        return Ok(cqe.aux64 as u32);
    }
    Err(errno::ERR_INVAL)
}

/// Bounds-checked view over a mapped shared `BufferSlab`.
#[derive(Clone, Copy, Debug)]
pub struct SlabView {
    base: *mut u8,
    slab_slot: u16,
    slab_gen: u16,
    slot_size: u32,
    slot_count: u32,
}

impl SlabView {
    /// Creates a new `SlabView` over a mapped `BufferSlab`.
    ///
    /// # Safety
    /// `base` must point to a valid read/write mapping of at least `slot_size * slot_count` bytes
    /// that outlives this view.
    #[inline]
    pub const unsafe fn new(
        base: *mut u8,
        slab_slot: u16,
        slab_gen: u16,
        slot_size: u32,
        slot_count: u32,
    ) -> Self {
        Self {
            base,
            slab_slot,
            slab_gen,
            slot_size,
            slot_count,
        }
    }

    #[inline]
    pub const fn slab_slot(&self) -> u16 {
        self.slab_slot
    }

    #[inline]
    pub const fn slab_gen(&self) -> u16 {
        self.slab_gen
    }

    #[inline]
    pub const fn slot_size(&self) -> u32 {
        self.slot_size
    }

    #[inline]
    pub const fn slot_count(&self) -> u32 {
        self.slot_count
    }

    /// Validates `(slot_idx, offset, len)` against slab geometry using overflow-checked math,
    /// returning the byte offset from `base` on success.
    #[inline]
    pub fn validate_range(&self, slot_idx: u32, offset: u32, len: u32) -> Option<usize> {
        if self.base.is_null() || slot_idx >= self.slot_count {
            return None;
        }
        let end = offset.checked_add(len)?;
        if end > self.slot_size {
            return None;
        }
        let slot_base = (slot_idx as usize).checked_mul(self.slot_size as usize)?;
        slot_base.checked_add(offset as usize)
    }

    /// Returns a shared byte slice for `(slot_idx, offset, len)` if in bounds.
    ///
    /// Callers must ensure the slot is currently owned by this domain (SPSC handoff discipline).
    #[inline]
    pub fn slot_slice(&self, slot_idx: u32, offset: u32, len: u32) -> Option<&[u8]> {
        let byte_off = self.validate_range(slot_idx, offset, len)?;
        unsafe {
            Some(core::slice::from_raw_parts(
                self.base.add(byte_off),
                len as usize,
            ))
        }
    }

    /// Returns a mutable byte slice for `(slot_idx, offset, len)` if in bounds.
    ///
    /// Callers must ensure the slot is exclusively owned by this domain (SPSC handoff discipline).
    #[inline]
    pub fn slot_slice_mut(&mut self, slot_idx: u32, offset: u32, len: u32) -> Option<&mut [u8]> {
        let byte_off = self.validate_range(slot_idx, offset, len)?;
        unsafe {
            Some(core::slice::from_raw_parts_mut(
                self.base.add(byte_off),
                len as usize,
            ))
        }
    }

    /// Copies bytes from `(slot_idx, offset, dst.len())` into `dst`.
    #[inline]
    pub fn read_into(&self, slot_idx: u32, offset: u32, dst: &mut [u8]) -> bool {
        let Ok(len) = u32::try_from(dst.len()) else {
            return false;
        };
        if let Some(src) = self.slot_slice(slot_idx, offset, len) {
            dst.copy_from_slice(src);
            true
        } else {
            false
        }
    }

    /// Copies bytes from `src` into `(slot_idx, offset, src.len())`.
    #[inline]
    pub fn write_from(&mut self, slot_idx: u32, offset: u32, src: &[u8]) -> bool {
        let Ok(len) = u32::try_from(src.len()) else {
            return false;
        };
        if let Some(dst) = self.slot_slice_mut(slot_idx, offset, len) {
            dst.copy_from_slice(src);
            true
        } else {
            false
        }
    }
}

/// Private consumer-side bitset tracking in-flight `BufferSlab` slots.
///
/// Rejects duplicate concurrent submissions referencing the same `slot_idx`.
#[derive(Clone, Copy, Debug, Default)]
pub struct InflightSlotSet {
    words: [u64; 4],
}

impl InflightSlotSet {
    pub const MAX_SLOTS: u32 = 256;

    #[inline]
    pub const fn new() -> Self {
        Self { words: [0; 4] }
    }

    /// Marks `slot_idx` in-flight. Returns `false` if out of range or already in-flight.
    #[inline]
    pub fn acquire(&mut self, slot_idx: u32) -> bool {
        if slot_idx >= Self::MAX_SLOTS {
            return false;
        }
        let word = (slot_idx / 64) as usize;
        let mask = 1u64 << (slot_idx % 64);
        if (self.words[word] & mask) != 0 {
            return false;
        }
        self.words[word] |= mask;
        true
    }

    /// Releases `slot_idx`. Returns `true` if it was previously marked in-flight.
    #[inline]
    pub fn release(&mut self, slot_idx: u32) -> bool {
        if slot_idx >= Self::MAX_SLOTS {
            return false;
        }
        let word = (slot_idx / 64) as usize;
        let mask = 1u64 << (slot_idx % 64);
        let was_set = (self.words[word] & mask) != 0;
        self.words[word] &= !mask;
        was_set
    }

    /// Returns `true` if `slot_idx` is currently in-flight.
    #[inline]
    pub const fn is_inflight(&self, slot_idx: u32) -> bool {
        if slot_idx >= Self::MAX_SLOTS {
            return false;
        }
        let word = (slot_idx / 64) as usize;
        let mask = 1u64 << (slot_idx % 64);
        (self.words[word] & mask) != 0
    }
}

/// Base virtual address for dynamic userspace SPSC ring allocations (`64 GiB` mark — strictly
/// above bootstrap/DMA/heap/PIE and kernel `OP_MEM_MAP(va=0)` auto-VMAs `4..64 GiB`, well
/// below `MAX_USER_VA_END = 256 GiB`).
pub const RING_VA_POOL_BASE: u64 = 0x0000_0010_0000_0000;

/// Default virtual address stride per SPSC ring slot (`1 MiB` = 2 control pages + up to 254 slab pages).
pub const RING_VA_POOL_STRIDE: u64 = 0x0000_0000_0010_0000;

/// Fixed-overhead, pure `#![no_std]` O(1) reusable virtual address pool for SPSC ring mappings.
///
/// Tracks `1024` disjoint `stride`-aligned virtual windows (`1 GiB` total VA span by default)
/// using a 128-byte bitset with zero heap allocation.
#[derive(Clone, Copy, Debug)]
pub struct RingVaPool {
    base: u64,
    stride: u64,
    used: [u64; 16],
}

impl RingVaPool {
    /// Maximum concurrent ring slots tracked by a single pool (`1024`).
    pub const CAPACITY: usize = 16 * 64;

    /// Creates a new pool starting at [`RING_VA_POOL_BASE`] with [`RING_VA_POOL_STRIDE`] spacing.
    pub const fn new() -> Self {
        Self::with_range(RING_VA_POOL_BASE, RING_VA_POOL_STRIDE)
    }

    /// Creates a new pool starting at `base` with `stride` bytes per slot.
    pub const fn with_range(base: u64, stride: u64) -> Self {
        Self {
            base,
            stride,
            used: [0u64; 16],
        }
    }

    /// Allocates the lowest free ring virtual address in O(1), returning `None` only if all
    /// [`Self::CAPACITY`] (`1024`) slots are concurrently mapped.
    pub fn alloc(&mut self) -> Option<u64> {
        for (wi, word) in self.used.iter_mut().enumerate() {
            let free = !*word;
            if free != 0 {
                let bit = free.trailing_zeros() as usize;
                *word |= 1u64 << bit;
                let idx = (wi * 64 + bit) as u64;
                return self.base.checked_add(idx.checked_mul(self.stride)?);
            }
        }
        None
    }

    /// Releases a previously allocated ring virtual address back to the pool.
    pub fn free(&mut self, va: u64) -> bool {
        if self.stride == 0 || va < self.base {
            return false;
        }
        let off = va - self.base;
        if off % self.stride != 0 {
            return false;
        }
        let idx = (off / self.stride) as usize;
        if idx >= Self::CAPACITY {
            return false;
        }
        let wi = idx / 64;
        let mask = 1u64 << (idx % 64);
        let was_used = (self.used[wi] & mask) != 0;
        self.used[wi] &= !mask;
        was_used
    }

    /// Returns the number of currently allocated VA slots.
    pub fn in_use(&self) -> usize {
        self.used.iter().map(|w| w.count_ones() as usize).sum()
    }
}

impl Default for RingVaPool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_ring_enter_returns_nosys() {
        assert_eq!(ring_enter(enter_flags::SUBMIT, 0, 0), errno::ERR_NOSYS);
    }

    #[test]
    fn slab_view_bounds_and_overflow_checks() {
        let mut backing = [0u8; 256];
        let mut view = unsafe { SlabView::new(backing.as_mut_ptr(), 1, 7, 64, 4) };

        assert_eq!(view.slab_slot(), 1);
        assert_eq!(view.slab_gen(), 7);
        assert_eq!(view.validate_range(0, 0, 64), Some(0));
        assert_eq!(view.validate_range(3, 16, 48), Some(3 * 64 + 16));
        assert_eq!(view.validate_range(4, 0, 1), None);
        assert_eq!(view.validate_range(0, 64, 1), None);
        assert_eq!(view.validate_range(0, u32::MAX, 1), None);

        assert!(view.write_from(2, 8, b"cairn"));
        let mut out = [0u8; 5];
        assert!(view.read_into(2, 8, &mut out));
        assert_eq!(&out, b"cairn");
    }

    #[test]
    fn inflight_slot_set_rejects_duplicates() {
        let mut set = InflightSlotSet::new();
        assert!(set.acquire(0));
        assert!(!set.acquire(0));
        assert!(set.is_inflight(0));
        assert!(set.acquire(255));
        assert!(!set.acquire(256));
        assert!(set.release(0));
        assert!(!set.release(0));
        assert!(set.acquire(0));
    }

    #[test]
    fn ring_va_pool_allocates_disjoint_reusable_windows() {
        let mut pool = RingVaPool::new();
        let a = pool.alloc().unwrap();
        let b = pool.alloc().unwrap();
        assert_eq!(a, RING_VA_POOL_BASE);
        assert_eq!(b, RING_VA_POOL_BASE + RING_VA_POOL_STRIDE);
        assert_eq!(pool.in_use(), 2);
        assert!(pool.free(a));
        assert!(!pool.free(a));
        assert_eq!(pool.alloc(), Some(a));
        assert_eq!(pool.in_use(), 2);
    }

    #[test]
    fn extract_grant_id_variants() {
        assert_eq!(extract_grant_id(&Cqe::simple(1, 42, 0)), Ok(42));
        let aux32_cqe = Cqe {
            user_data: 1,
            result: 0,
            flags: 0,
            aux32: 99,
            aux64: 0,
        };
        assert_eq!(extract_grant_id(&aux32_cqe), Ok(99));
        assert_eq!(
            extract_grant_id(&Cqe::simple(1, errno::ERR_QUOTA, 0)),
            Err(errno::ERR_QUOTA)
        );
        assert_eq!(
            extract_grant_id(&Cqe::simple(1, 0, 0)),
            Err(errno::ERR_INVAL)
        );
    }

    #[test]
    fn syscall_trap_sqe_builders() {
        let reg = sqe_syscall_trap_register(CapId(12), 0, 77);
        assert_eq!(reg.opcode, opcode::OP_SYSCALL_TRAP_REGISTER);
        assert_eq!(reg.cap_or_grant, 12);
        assert_eq!(reg.user_data, 77);
        assert_eq!(reg.args, [0, 0, 0, 0]);

        let rep = sqe_syscall_reply(CapId(12), syscall_reply::RESUME_SET_TLS, -38, 0x1234_5000, 88);
        assert_eq!(rep.opcode, opcode::OP_SYSCALL_REPLY);
        assert_eq!(rep.cap_or_grant, 12);
        assert_eq!(rep.user_data, 88);
        assert_eq!(
            rep.args,
            [syscall_reply::RESUME_SET_TLS, (-38i64) as u64, 0x1234_5000, 0]
        );
    }

    #[test]
    fn sqe_wait_any_encoding() {
        let caps = [CapId(10), CapId::SELF_SYSTEM_RING, CapId::INVALID];
        let sqe = sqe_wait_any(caps, 5_000_000, 0xCAFE_BABE);
        assert_eq!(sqe.opcode, opcode::OP_WAIT_ANY);
        assert_eq!(sqe.opcode, 0x0038);
        assert_eq!(sqe.flags, 0);
        assert_eq!(sqe.cap_or_grant, 0);
        assert_eq!(sqe.user_data, 0xCAFE_BABE);
        assert_eq!(sqe.args[0], 10);
        assert_eq!(sqe.args[1], CapId::SELF_SYSTEM_RING.raw() as u64);
        assert_eq!(sqe.args[2], CapId::INVALID.raw() as u64);
        assert_eq!(sqe.args[3], 5_000_000);

        let poll_sqe = sqe_wait_any([CapId::SELF_DOMAIN, CapId::INVALID, CapId::INVALID], 0, 7);
        assert_eq!(poll_sqe.opcode, opcode::OP_WAIT_ANY);
        assert_eq!(poll_sqe.args[0], CapId::SELF_DOMAIN.raw() as u64);
        assert_eq!(poll_sqe.args[3], 0);
        assert_eq!(poll_sqe.user_data, 7);

        let sleep_sqe = sqe_timer_arm(12_500_000, true, 99);
        assert_eq!(sleep_sqe.opcode, opcode::OP_TIMER_ARM);
        assert_eq!(sleep_sqe.flags, TIMER_FLAG_RELATIVE);
        assert_eq!(sleep_sqe.args[0], 12_500_000);
        assert_eq!(sleep_sqe.user_data, 99);
    }

    #[test]
    fn wave1_random_vdso_futex_sqe_builders() {
        let rng = sqe_random_inline(101);
        assert_eq!(rng.opcode, opcode::OP_RANDOM);
        assert_eq!(rng.flags, sqe_flags::RANDOM_INLINE);
        assert_eq!(rng.user_data, 101);
        assert_eq!(rng.args, [0, 0, 0, 0]);

        let vdso = sqe_clock_vdso_map(0, 102);
        assert_eq!(vdso.opcode, opcode::OP_CLOCK_VDSO_MAP);
        assert_eq!(vdso.flags, 0);
        assert_eq!(vdso.user_data, 102);
        assert_eq!(vdso.args, [0, 0, 0, 0]);

        let vdso_fixed = sqe_clock_vdso_map(0x0040_0000, 103);
        assert_eq!(vdso_fixed.args[0], 0x0040_0000);

        let fw = sqe_futex_wait(0x1000_2000, 2, 5_000_000, 104);
        assert_eq!(fw.opcode, opcode::OP_FUTEX);
        assert_eq!(fw.flags, 0);
        assert_eq!(fw.user_data, 104);
        assert_eq!(fw.args, [0x1000_2000, futex_op::WAIT, 2, 5_000_000]);

        let fk = sqe_futex_wake(0x1000_2000, 1, 105);
        assert_eq!(fk.opcode, opcode::OP_FUTEX);
        assert_eq!(fk.flags, 0);
        assert_eq!(fk.user_data, 105);
        assert_eq!(fk.args, [0x1000_2000, futex_op::WAKE, 1, 0]);
    }

    #[test]
    fn per_vcore_sqe_builders() {
        let bind = sqe_doorbell_bind_vcore(CapId(22), 3, 201);
        assert_eq!(bind.opcode, opcode::OP_DOORBELL_BIND_VCORE);
        assert_eq!(bind.cap_or_grant, 22);
        assert_eq!(bind.user_data, 201);
        assert_eq!(bind.args, [3, 0, 0, 0]);

        let exit = sqe_vcore_exit(202);
        assert_eq!(exit.opcode, opcode::OP_VCORE_EXIT);
        assert_eq!(exit.user_data, 202);
        assert_eq!(exit.args, [0, 0, 0, 0]);

        let tls = sqe_vcore_set_tls(0x1000_4080, 203);
        assert_eq!(tls.opcode, opcode::OP_VCORE_SET_TLS);
        assert_eq!(tls.user_data, 203);
        assert_eq!(tls.args, [0x1000_4080, 0, 0, 0]);

        let wake = sqe_vcore_wake(5, 204);
        assert_eq!(wake.opcode, opcode::OP_VCORE_WAKE);
        assert_eq!(wake.cap_or_grant, CapId::SELF_DOMAIN.raw());
        assert_eq!(wake.user_data, 204);
        assert_eq!(wake.args, [5, 0, 0, 0]);
    }
}
