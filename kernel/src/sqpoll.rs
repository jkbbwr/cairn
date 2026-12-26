//! Architecture-independent lock-free kernel `SQPOLL` worker registry (§4).
//!
//! Allows a dedicated secondary core (e.g. Core 1) to continuously drain registered
//! userspace SPSC rings with zero `ring_enter` traps and zero heap allocations on
//! the polling hot path, while Core 0 safely registers/unregisters rings concurrently.

#![allow(dead_code)]

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use cairn_abi::ring::CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY;
use cairn_abi::{ConsumerControl, Cqe, ProducerControl, Sqe, errno, opcode};

/// Maximum number of concurrently registered `SQPOLL` rings.
pub const MAX_SQPOLL_RINGS: usize = 16;

/// Estimated arch-independent cycle cost charged per serviced SQE.
const CYCLES_PER_SQE: u64 = 64;

/// Slot lifecycle states ensuring lock-free concurrency between registration,
/// teardown, and continuous polling on secondary cores.
const SLOT_INACTIVE: u32 = 0;
const SLOT_CONFIGURING: u32 = 1;
const SLOT_ACTIVE: u32 = 2;
const SLOT_POLLING: u32 = 3;
const SLOT_UNREGISTERING: u32 = 4;

/// Global `SQPOLL` registry shared between BSP domain management and AP poller cores.
pub static SQPOLL: SqpollRegistry = SqpollRegistry::new();

struct SqpollSlot {
    state: AtomicU32,
    domain_id: AtomicU32,
    prod_ptr: AtomicUsize,
    cons_ptr: AtomicUsize,
    sq_ptr: AtomicUsize,
    cq_ptr: AtomicUsize,
    sq_len: AtomicU32,
    cq_len: AtomicU32,
    polls_serviced: AtomicU64,
    cycles_charged: AtomicU64,
}

impl SqpollSlot {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(SLOT_INACTIVE),
            domain_id: AtomicU32::new(0),
            prod_ptr: AtomicUsize::new(0),
            cons_ptr: AtomicUsize::new(0),
            sq_ptr: AtomicUsize::new(0),
            cq_ptr: AtomicUsize::new(0),
            sq_len: AtomicU32::new(0),
            cq_len: AtomicU32::new(0),
            polls_serviced: AtomicU64::new(0),
            cycles_charged: AtomicU64::new(0),
        }
    }

    /// Drains ready SQEs from this slot while held in `SLOT_POLLING` state.
    ///
    /// When `nop_only` is `true`, only `OP_NOP` entries are popped and completed so
    /// non-`OP_NOP` entries remain untouched for trap-based `ring_enter` handling.
    /// When `nop_only` is `false`, every ready SQE is passed to `handler(domain_id, sqe)`.
    fn drain<F>(&self, nop_only: bool, handler: &mut F) -> usize
    where
        F: FnMut(u32, Sqe) -> Cqe,
    {
        let prod_addr = self.prod_ptr.load(Ordering::Relaxed);
        let cons_addr = self.cons_ptr.load(Ordering::Relaxed);
        let sq_addr = self.sq_ptr.load(Ordering::Relaxed);
        let cq_addr = self.cq_ptr.load(Ordering::Relaxed);
        let sq_len = self.sq_len.load(Ordering::Relaxed);
        let cq_len = self.cq_len.load(Ordering::Relaxed);
        let domain_id = self.domain_id.load(Ordering::Relaxed);

        if prod_addr == 0 || cons_addr == 0 || sq_addr == 0 || cq_addr == 0 {
            return 0;
        }

        let prod = unsafe { &*(prod_addr as *const ProducerControl) };
        let cons = unsafe { &*(cons_addr as *const ConsumerControl) };
        let sq_base = sq_addr as *const Sqe;
        let cq_base = cq_addr as *mut Cqe;

        let mut sq_head = cons.sq_head.load(Ordering::Acquire);
        let sq_tail = prod.sq_tail.load(Ordering::Acquire);
        if sq_head == sq_tail {
            return 0;
        }

        // Clear SQ_NOTIFY_ON_EMPTY only if set, avoiding unnecessary dirtying on hot path.
        if (cons.flags.load(Ordering::Relaxed) & CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY) != 0 {
            cons.flags
                .fetch_and(!CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY, Ordering::Release);
        }

        let sq_mask = sq_len - 1;
        let cq_mask = cq_len - 1;
        let mut cq_tail = cons.cq_tail.load(Ordering::Acquire);
        let mut cq_head = prod.cq_head.load(Ordering::Acquire);
        let mut serviced = 0usize;

        // Bound each pass to `sq_len` entries for fairness across all active rings.
        while sq_head != sq_tail && serviced < (sq_len as usize) {
            if cq_tail.wrapping_sub(cq_head) >= cq_len {
                cq_head = prod.cq_head.load(Ordering::Acquire);
                if cq_tail.wrapping_sub(cq_head) >= cq_len {
                    // Lossless backpressure: leave remaining SQEs queued until producer drains CQ.
                    break;
                }
            }

            // Anti-TOCTOU single-fetch copy into private register/stack storage.
            let sq_idx = (sq_head & sq_mask) as usize;
            let sqe = unsafe { sq_base.add(sq_idx).read_volatile() };

            if nop_only && sqe.opcode != opcode::OP_NOP {
                break;
            }

            let cqe = handler(domain_id, sqe);
            let cq_idx = (cq_tail & cq_mask) as usize;
            unsafe {
                cq_base.add(cq_idx).write_volatile(cqe);
            }

            sq_head = sq_head.wrapping_add(1);
            cq_tail = cq_tail.wrapping_add(1);
            serviced += 1;
        }

        if serviced > 0 {
            cons.sq_head.store(sq_head, Ordering::Release);
            cons.cq_tail.store(cq_tail, Ordering::Release);
            self.polls_serviced
                .fetch_add(serviced as u64, Ordering::Relaxed);
            self.cycles_charged
                .fetch_add((serviced as u64) * CYCLES_PER_SQE, Ordering::Relaxed);
        }

        serviced
    }
}

/// Lock-free fixed-capacity registry of rings serviced by kernel `SQPOLL` workers.
pub struct SqpollRegistry {
    slots: [SqpollSlot; MAX_SQPOLL_RINGS],
    total_serviced: AtomicU64,
}

impl SqpollRegistry {
    /// Creates an empty `SqpollRegistry` usable in `static` storage.
    pub const fn new() -> Self {
        Self {
            slots: [const { SqpollSlot::new() }; MAX_SQPOLL_RINGS],
            total_serviced: AtomicU64::new(0),
        }
    }

    /// Registers a domain's SPSC ring pair (via kernel HHDM pointers) for `SQPOLL` polling.
    ///
    /// Returns the assigned slot index (`0..MAX_SQPOLL_RINGS`) on success, or a negative
    /// `cairn_abi::errno` code on invalid parameters or table exhaustion.
    ///
    /// # Safety
    /// - `prod_ptr`, `cons_ptr`, `sq_ptr`, and `cq_ptr` must be valid, properly aligned
    ///   kernel-accessible (HHDM) pointers backing at least `sq_len` `Sqe` entries and
    ///   `cq_len` `Cqe` entries.
    /// - The underlying ring memory must remain valid and mapped until
    ///   [`SqpollRegistry::unregister_domain`] completes for `domain_id`.
    pub unsafe fn register_ring(
        &self,
        domain_id: u32,
        prod_ptr: *const ProducerControl,
        cons_ptr: *mut ConsumerControl,
        sq_ptr: *const Sqe,
        sq_len: u32,
        cq_ptr: *mut Cqe,
        cq_len: u32,
    ) -> Result<usize, i64> {
        if prod_ptr.is_null()
            || cons_ptr.is_null()
            || sq_ptr.is_null()
            || cq_ptr.is_null()
            || !sq_len.is_power_of_two()
            || sq_len < 2
            || !cq_len.is_power_of_two()
            || cq_len < 2
        {
            return Err(errno::ERR_INVAL);
        }

        for (idx, slot) in self.slots.iter().enumerate() {
            if slot
                .state
                .compare_exchange(
                    SLOT_INACTIVE,
                    SLOT_CONFIGURING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                slot.domain_id.store(domain_id, Ordering::Relaxed);
                slot.prod_ptr.store(prod_ptr as usize, Ordering::Relaxed);
                slot.cons_ptr.store(cons_ptr as usize, Ordering::Relaxed);
                slot.sq_ptr.store(sq_ptr as usize, Ordering::Relaxed);
                slot.cq_ptr.store(cq_ptr as usize, Ordering::Relaxed);
                slot.sq_len.store(sq_len, Ordering::Relaxed);
                slot.cq_len.store(cq_len, Ordering::Relaxed);
                slot.polls_serviced.store(0, Ordering::Relaxed);
                slot.cycles_charged.store(0, Ordering::Relaxed);

                // Publish configured slot atomically to poller cores.
                slot.state.store(SLOT_ACTIVE, Ordering::Release);
                return Ok(idx);
            }
        }

        Err(errno::ERR_NOMEM)
    }

    /// Unregisters all `SQPOLL` rings belonging to `domain_id`.
    ///
    /// Waits for any in-flight poll on matching slots to exit before returning, so the
    /// caller may safely unmap or reclaim the ring frames immediately afterward.
    pub fn unregister_domain(&self, domain_id: u32) {
        for slot in &self.slots {
            loop {
                match slot.state.compare_exchange(
                    SLOT_ACTIVE,
                    SLOT_UNREGISTERING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        if slot.domain_id.load(Ordering::Acquire) == domain_id {
                            slot.prod_ptr.store(0, Ordering::Relaxed);
                            slot.cons_ptr.store(0, Ordering::Relaxed);
                            slot.sq_ptr.store(0, Ordering::Relaxed);
                            slot.cq_ptr.store(0, Ordering::Relaxed);
                            slot.sq_len.store(0, Ordering::Relaxed);
                            slot.cq_len.store(0, Ordering::Relaxed);
                            slot.domain_id.store(0, Ordering::Relaxed);
                            slot.state.store(SLOT_INACTIVE, Ordering::Release);
                        } else {
                            // Belongs to another domain; restore ACTIVE state.
                            slot.state.store(SLOT_ACTIVE, Ordering::Release);
                        }
                        break;
                    }
                    Err(SLOT_POLLING) => {
                        // Secondary core is actively draining this slot; wait briefly.
                        core::hint::spin_loop();
                    }
                    Err(_) => break,
                }
            }
        }
    }

    /// Polls all active rings once, servicing `OP_NOP` SQEs directly with zero traps.
    ///
    /// Non-`OP_NOP` entries are left queued for trap-based `ring_enter` execution.
    /// Returns the total number of SQEs serviced across all slots in this pass.
    pub fn poll_once(&self) -> usize {
        self.poll_internal(true, |_domain_id, sqe| {
            Cqe::simple(sqe.user_data, errno::OK, 0)
        })
    }

    /// Polls all active rings once, delegating every popped `Sqe` to `handler(domain_id, sqe)`.
    ///
    /// Returns the total number of SQEs serviced across all slots in this pass.
    pub fn poll_once_with<F>(&self, handler: F) -> usize
    where
        F: FnMut(u32, Sqe) -> Cqe,
    {
        self.poll_internal(false, handler)
    }

    fn poll_internal<F>(&self, nop_only: bool, mut handler: F) -> usize
    where
        F: FnMut(u32, Sqe) -> Cqe,
    {
        let mut total = 0usize;

        for slot in &self.slots {
            // Fast-path skip without atomic RMW when slot is not active.
            if slot.state.load(Ordering::Acquire) != SLOT_ACTIVE {
                continue;
            }
            if slot
                .state
                .compare_exchange(
                    SLOT_ACTIVE,
                    SLOT_POLLING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                continue;
            }

            let serviced = slot.drain(nop_only, &mut handler);
            slot.state.store(SLOT_ACTIVE, Ordering::Release);

            if serviced > 0 {
                total += serviced;
                self.total_serviced
                    .fetch_add(serviced as u64, Ordering::Relaxed);
            }
        }

        total
    }

    /// Sets or clears `CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY` on all currently active `SQPOLL`
    /// rings (used by Core 1's Dekker sleep protocol before parking in `WFI`/`HLT`).
    pub fn set_notify_on_empty(&self, notify: bool) {
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) != SLOT_ACTIVE {
                continue;
            }
            if slot
                .state
                .compare_exchange(
                    SLOT_ACTIVE,
                    SLOT_POLLING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                continue;
            }
            let cons_addr = slot.cons_ptr.load(Ordering::Relaxed);
            if cons_addr != 0 {
                // SAFETY: `SLOT_POLLING` prevents concurrent unregistration/reclamation.
                let cons = unsafe { &*(cons_addr as *const ConsumerControl) };
                if notify {
                    cons.flags
                        .fetch_or(CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY, Ordering::Release);
                } else {
                    cons.flags
                        .fetch_and(!CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY, Ordering::Release);
                }
            }
            slot.state.store(SLOT_ACTIVE, Ordering::Release);
        }
    }

    /// Returns the cumulative number of SQEs serviced by this registry across all domains.
    #[inline]
    pub fn total_serviced(&self) -> u64 {
        self.total_serviced.load(Ordering::Acquire)
    }

    /// Returns the number of currently active `SQPOLL` ring slots.
    pub fn active_count(&self) -> usize {
        let mut count = 0usize;
        for slot in &self.slots {
            let st = slot.state.load(Ordering::Acquire);
            if st == SLOT_ACTIVE || st == SLOT_POLLING {
                count += 1;
            }
        }
        count
    }

    /// Returns `(polls_serviced, cycles_charged)` summed over active slots for `domain_id`.
    pub fn domain_stats(&self, domain_id: u32) -> (u64, u64) {
        let mut polls = 0u64;
        let mut cycles = 0u64;
        for slot in &self.slots {
            let st = slot.state.load(Ordering::Acquire);
            if (st == SLOT_ACTIVE || st == SLOT_POLLING)
                && slot.domain_id.load(Ordering::Acquire) == domain_id
            {
                polls = polls.saturating_add(slot.polls_serviced.load(Ordering::Relaxed));
                cycles = cycles.saturating_add(slot.cycles_charged.load(Ordering::Relaxed));
            }
        }
        (polls, cycles)
    }
}

impl Default for SqpollRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Convenience wrapper registering a ring into the global [`SQPOLL`] registry.
///
/// # Safety
/// Same requirements as [`SqpollRegistry::register_ring`].
#[inline]
pub unsafe fn register_ring(
    domain_id: u32,
    prod_ptr: *const ProducerControl,
    cons_ptr: *mut ConsumerControl,
    sq_ptr: *const Sqe,
    sq_len: u32,
    cq_ptr: *mut Cqe,
    cq_len: u32,
) -> Result<usize, i64> {
    unsafe {
        SQPOLL.register_ring(
            domain_id, prod_ptr, cons_ptr, sq_ptr, sq_len, cq_ptr, cq_len,
        )
    }
}

/// Convenience wrapper unregistering `domain_id` from the global [`SQPOLL`] registry.
#[inline]
pub fn unregister_domain(domain_id: u32) {
    SQPOLL.unregister_domain(domain_id);
}

/// Convenience wrapper running one `OP_NOP` poll pass on the global [`SQPOLL`] registry.
#[inline]
pub fn poll_once() -> usize {
    SQPOLL.poll_once()
}

/// Convenience wrapper running one custom-handler poll pass on the global [`SQPOLL`] registry.
#[inline]
pub fn poll_once_with<F>(handler: F) -> usize
where
    F: FnMut(u32, Sqe) -> Cqe,
{
    SQPOLL.poll_once_with(handler)
}

/// Sets or clears `SQ_NOTIFY_ON_EMPTY` on all active global `SQPOLL` rings.
#[inline]
pub fn set_notify_on_empty(notify: bool) {
    SQPOLL.set_notify_on_empty(notify);
}

/// Returns total SQEs serviced by the global [`SQPOLL`] registry.
#[inline]
pub fn total_serviced() -> u64 {
    SQPOLL.total_serviced()
}

/// Returns the number of active slots in the global [`SQPOLL`] registry.
#[inline]
pub fn active_count() -> usize {
    SQPOLL.active_count()
}
