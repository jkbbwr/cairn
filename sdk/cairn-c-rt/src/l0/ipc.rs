//! Cairn-style concurrent child spawn & zero-copy SPSC IPC channel C ABI bridge.

use core::ffi::{CStr, c_char};
use core::ptr::NonNull;
use core::slice;
use core::sync::atomic::{AtomicU64, Ordering};

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingConsumer, RingProducer, Sqe,
    errno,
};
use cairn_rt::SlabView;
use cairn_svc::proc::{IPC_CHANNEL_DEFAULT_VA, LAUNCH_MAX_ARGS, LaunchPropValue};

use super::sys::split_nul_args;
use crate::RUNTIME;

pub(crate) const DEFAULT_IPC_SLAB_SLOTS: usize = 16;
const IPC_RING_VA_STRIDE: u64 = 0x0010_0000;
const IPC_RING_VA_SLOTS: u64 = 4;
const IPC_TAG_MASK: u64 = 0x7FFF_FFFF_FFFF_FFFF;

static NEXT_IPC_VA_SLOT: AtomicU64 = AtomicU64::new(0);

/// C ABI layout matching `cairn_ipc_channel_t` in `include/cairn_app.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CairnIpcChannel {
    pub ring_va: u64,
    pub child_handle: u32,
    pub peer_domain_id: u32,
    pub db_cap: u32,
    pub ring_len: u32,
    pub slot_size: u32,
    pub slab_slot: u16,
    pub slab_gen: u16,
    pub is_producer: u8,
    pub active: u8,
    pub last_slot_idx: u16,
    pub in_flight_mask: u16,
    pub next_slot: u16,
    pub next_tag: u64,
    pub slot_tags: [u64; DEFAULT_IPC_SLAB_SLOTS],
}

impl CairnIpcChannel {
    #[inline]
    fn find_free_slot(&self) -> Option<usize> {
        let start = (self.next_slot as usize) % DEFAULT_IPC_SLAB_SLOTS;
        for off in 0..DEFAULT_IPC_SLAB_SLOTS {
            let idx = (start + off) % DEFAULT_IPC_SLAB_SLOTS;
            if (self.in_flight_mask & (1u16 << idx)) == 0 {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    fn peek_next_tag(&self) -> u64 {
        let masked = self.next_tag & IPC_TAG_MASK;
        if masked == 0 { 1 } else { masked }
    }

    #[inline]
    fn commit_send_slot(&mut self, slot_idx: usize, tag: u64) {
        self.in_flight_mask |= 1u16 << slot_idx;
        self.slot_tags[slot_idx] = tag;
        self.next_slot = ((slot_idx + 1) % DEFAULT_IPC_SLAB_SLOTS) as u16;
        let next = tag.wrapping_add(1) & IPC_TAG_MASK;
        self.next_tag = if next == 0 { 1 } else { next };
    }

    #[inline]
    fn release_slot_for_cqe(&mut self, cqe: &Cqe) -> Option<usize> {
        for idx in 0..DEFAULT_IPC_SLAB_SLOTS {
            if (self.in_flight_mask & (1u16 << idx)) != 0 && self.slot_tags[idx] == cqe.user_data {
                self.in_flight_mask &= !(1u16 << idx);
                self.slot_tags[idx] = 0;
                return Some(idx);
            }
        }
        let hinted = (cqe.aux64 & 0xFFFF_FFFF) as usize;
        if hinted < DEFAULT_IPC_SLAB_SLOTS {
            self.in_flight_mask &= !(1u16 << hinted);
            self.slot_tags[hinted] = 0;
            return Some(hinted);
        }
        None
    }

    #[inline]
    fn record_child_slot(&mut self, tag: u64, slot_idx: u32) {
        self.last_slot_idx = slot_idx as u16;
        let idx = slot_idx as usize;
        if idx < DEFAULT_IPC_SLAB_SLOTS {
            self.in_flight_mask |= 1u16 << idx;
            self.slot_tags[idx] = tag;
        }
    }

    #[inline]
    fn take_child_slot(&mut self, tag: u64) -> u32 {
        for idx in 0..DEFAULT_IPC_SLAB_SLOTS {
            if (self.in_flight_mask & (1u16 << idx)) != 0 && self.slot_tags[idx] == tag {
                self.in_flight_mask &= !(1u16 << idx);
                self.slot_tags[idx] = 0;
                return idx as u32;
            }
        }
        self.last_slot_idx as u32
    }
}

unsafe fn channel_slab(ch: &CairnIpcChannel) -> Option<SlabView> {
    if ch.ring_va == 0 || ch.slot_size < PAGE_SIZE as u32 {
        return None;
    }
    let slab_va = (ch.ring_va + (2 * PAGE_SIZE) as u64) as usize as *mut u8;
    Some(unsafe {
        SlabView::new(
            slab_va,
            ch.slab_slot,
            ch.slab_gen,
            ch.slot_size,
            DEFAULT_IPC_SLAB_SLOTS as u32,
        )
    })
}

unsafe fn channel_producer(ch: &CairnIpcChannel) -> Option<RingProducer> {
    if ch.ring_va == 0 || ch.ring_len < 2 || !ch.ring_len.is_power_of_two() {
        return None;
    }
    let base = ch.ring_va;
    Some(unsafe {
        RingProducer::new(
            NonNull::new(base as usize as *mut ProducerControl)?,
            NonNull::new((base + PAGE_SIZE as u64) as usize as *mut ConsumerControl)?,
            NonNull::new((base + 64) as usize as *mut Sqe)?,
            ch.ring_len,
            NonNull::new((base + PAGE_SIZE as u64 + 64) as usize as *mut Cqe)?,
            ch.ring_len,
        )
    })
}

unsafe fn channel_consumer(ch: &CairnIpcChannel) -> Option<RingConsumer> {
    if ch.ring_va == 0 || ch.ring_len < 2 || !ch.ring_len.is_power_of_two() {
        return None;
    }
    let base = ch.ring_va;
    Some(unsafe {
        RingConsumer::new(
            NonNull::new(base as usize as *mut ProducerControl)?,
            NonNull::new((base + PAGE_SIZE as u64) as usize as *mut ConsumerControl)?,
            NonNull::new((base + 64) as usize as *mut Sqe)?,
            ch.ring_len,
            NonNull::new((base + PAGE_SIZE as u64 + 64) as usize as *mut Cqe)?,
            ch.ring_len,
        )
    })
}

fn ring_peer_doorbell(db_cap: CapId) {
    if db_cap == CapId::INVALID {
        return;
    }
    RUNTIME.with_lock(|slot| {
        if let Some(state) = slot.as_mut() {
            let ud = state.rt.next_user_data();
            if state.rt.sys().push_doorbell_ring(db_cap, ud).is_ok() {
                let _ = state.rt.sys().submit();
                let _ = state.rt.sys().drain_cq(|_| {});
            }
        }
    });
}

unsafe fn send_internal(
    ch: &mut CairnIpcChannel,
    op: u16,
    req: *const u8,
    req_len: usize,
    resp_hint_cap: usize,
) -> Result<(u64, usize), i64> {
    if ch.active == 0 || ch.is_producer == 0 {
        return Err(errno::ERR_INVAL);
    }
    if req_len > ch.slot_size as usize {
        return Err(errno::ERR_OVERFLOW);
    }

    let Some(mut prod) = (unsafe { channel_producer(ch) }) else {
        return Err(errno::ERR_INVAL);
    };
    let Some(mut slab) = (unsafe { channel_slab(ch) }) else {
        return Err(errno::ERR_INVAL);
    };

    let Some(slot_idx) = ch.find_free_slot() else {
        return Err(errno::ERR_AGAIN);
    };

    if req_len > 0 {
        let req_slice = unsafe { slice::from_raw_parts(req, req_len) };
        if !slab.write_from(slot_idx as u32, 0, req_slice) {
            return Err(errno::ERR_INVAL);
        }
    }

    let tag = ch.peek_next_tag();
    let sqe = Sqe {
        opcode: op,
        flags: 0,
        cap_or_grant: 0,
        user_data: tag,
        slab_slot: ch.slab_slot,
        slab_gen: ch.slab_gen,
        slot_idx: slot_idx as u32,
        slab_offset: 0,
        len: req_len as u32,
        args: [resp_hint_cap.min(ch.slot_size as usize) as u64, 0, 0, 0],
    };

    if prod.push_sqe(sqe).is_err() {
        return Err(errno::ERR_AGAIN);
    }
    ch.commit_send_slot(slot_idx, tag);
    let needs_notify = prod.flush_sq();
    if needs_notify {
        ring_peer_doorbell(CapId(ch.db_cap));
    }
    Ok((tag, slot_idx))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_ipc_spawn(
    prog: *const c_char,
    args_nul_sep: *const c_char,
    args_len: usize,
    out_ch: *mut CairnIpcChannel,
) -> i64 {
    if prog.is_null() || out_ch.is_null() || (args_len > 0 && args_nul_sep.is_null()) {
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

    let va_slot = NEXT_IPC_VA_SLOT.fetch_add(1, Ordering::Relaxed) % IPC_RING_VA_SLOTS;
    let parent_ring_va = IPC_CHANNEL_DEFAULT_VA + va_slot * IPC_RING_VA_STRIDE;

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.proc_spawn_ipc(
            state.rt.sys(),
            prog_str,
            &arg_slots[..argc],
            &[],
            parent_ring_va,
        ) {
            Ok(rep) => {
                unsafe {
                    out_ch.write(CairnIpcChannel {
                        ring_va: parent_ring_va,
                        child_handle: rep.child_handle,
                        peer_domain_id: rep.child_domain_id,
                        db_cap: rep.parent_db_cap,
                        ring_len: rep.ring_len,
                        slot_size: rep.slot_size,
                        slab_slot: rep.slab_slot,
                        slab_gen: rep.slab_gen,
                        is_producer: 1,
                        active: 1,
                        last_slot_idx: 0,
                        in_flight_mask: 0,
                        next_slot: 0,
                        next_tag: 1,
                        slot_tags: [0; DEFAULT_IPC_SLAB_SLOTS],
                    });
                }
                errno::OK
            }
            Err(e) => e,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_ipc_attach_parent(out_ch: *mut CairnIpcChannel) -> i64 {
    if out_ch.is_null() {
        return errno::ERR_INVAL;
    }
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_ref() else {
            return errno::ERR_INVAL;
        };
        let parsed = state.with_launch_view(|view| {
            let prop_u64 = |k: &str| match view.prop_by_key(k)? {
                LaunchPropValue::Int(v) if v >= 0 => Some(v as u64),
                _ => None,
            };
            let ring_va = prop_u64("IPC_RING_VA")?;
            let slab_slot = prop_u64("IPC_SLAB_SLOT")? as u16;
            let slab_gen = prop_u64("IPC_SLAB_GEN")? as u16;
            let slot_size = prop_u64("IPC_SLAB_SLOT_SIZE")? as u32;
            let ring_len = prop_u64("IPC_RING_LEN")? as u32;
            let db_cap = prop_u64("IPC_DB_CAP")? as u32;
            let is_producer = prop_u64("IPC_IS_PRODUCER").unwrap_or(0) as u8;
            let parent_dom = prop_u64("IPC_PARENT_DOM_ID").unwrap_or(0) as u32;
            if ring_va == 0
                || ring_len < 2
                || !ring_len.is_power_of_two()
                || slot_size < PAGE_SIZE as u32
            {
                return None;
            }
            Some(CairnIpcChannel {
                ring_va,
                child_handle: 0,
                peer_domain_id: parent_dom,
                db_cap,
                ring_len,
                slot_size,
                slab_slot,
                slab_gen,
                is_producer,
                active: 1,
                last_slot_idx: 0,
                in_flight_mask: 0,
                next_slot: 0,
                next_tag: 1,
                slot_tags: [0; DEFAULT_IPC_SLAB_SLOTS],
            })
        });
        match parsed.flatten() {
            Some(ch) => {
                unsafe {
                    out_ch.write(ch);
                }
                errno::OK
            }
            None => errno::ERR_INVAL,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_ipc_send(
    ch: *mut CairnIpcChannel,
    op: u16,
    req: *const u8,
    req_len: usize,
) -> i64 {
    if ch.is_null() || (req_len > 0 && req.is_null()) {
        return errno::ERR_INVAL;
    }
    let ch = unsafe { &mut *ch };
    let max_resp = ch.slot_size as usize;
    match unsafe { send_internal(ch, op, req, req_len, max_resp) } {
        Ok((tag, _)) => tag as i64,
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_ipc_poll_reply(
    ch: *mut CairnIpcChannel,
    out_tag: *mut u64,
    resp: *mut u8,
    resp_cap: usize,
    timeout_ms: u32,
) -> i64 {
    if !out_tag.is_null() {
        unsafe {
            out_tag.write(0);
        }
    }
    if ch.is_null() || (resp_cap > 0 && resp.is_null()) {
        return errno::ERR_INVAL;
    }
    let ch = unsafe { &mut *ch };
    if ch.active == 0 || ch.is_producer == 0 {
        return errno::ERR_INVAL;
    }

    let Some(mut prod) = (unsafe { channel_producer(ch) }) else {
        return errno::ERR_INVAL;
    };
    let Some(slab) = (unsafe { channel_slab(ch) }) else {
        return errno::ERR_INVAL;
    };

    let cqe = if timeout_ms == 0 {
        match prod.pop_cqe() {
            Some(c) => {
                prod.commit_cq();
                c
            }
            None => return errno::ERR_AGAIN,
        }
    } else {
        let deadline_ns = RUNTIME.with_lock(|slot| {
            slot.as_mut()
                .map_or(0, |s| s.rt.monotonic_ns())
                .saturating_add((timeout_ms as u64).saturating_mul(1_000_000))
        });

        let mut spins = 0u32;
        loop {
            if let Some(c) = prod.pop_cqe() {
                prod.commit_cq();
                break c;
            }
            spins = spins.wrapping_add(1);
            if spins < 32 {
                core::hint::spin_loop();
            } else {
                let outcome = RUNTIME.with_lock(|slot| {
                    let Some(state) = slot.as_mut() else {
                        return Err(errno::ERR_AGAIN);
                    };
                    if let Some(c) = prod.pop_cqe() {
                        prod.commit_cq();
                        return Ok(Some(c));
                    }
                    let now = state.rt.monotonic_ns();
                    if now >= deadline_ns {
                        return Err(errno::ERR_AGAIN);
                    }
                    if spins < 64 {
                        let _ = state.rt.sys().yield_now();
                        return Ok(None);
                    }
                    state.rt.sys().drain_wakeups();
                    if let Some(c) = prod.pop_cqe() {
                        prod.commit_cq();
                        return Ok(Some(c));
                    }
                    let rem = deadline_ns.saturating_sub(now).min(20_000_000);
                    let ud = state.rt.next_user_data();
                    let _ = state.rt.sys().wait_any(
                        [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                        rem,
                        ud,
                    );
                    let _ = state.rt.sys().drain_cq(|_| {});
                    Ok(None)
                });
                match outcome {
                    Ok(Some(c)) => break c,
                    Ok(None) => {}
                    Err(e) => return e,
                }
            }
        }
    };

    if !out_tag.is_null() {
        unsafe {
            out_tag.write(cqe.user_data);
        }
    }

    let slot_idx = ch.release_slot_for_cqe(&cqe);
    if cqe.result < 0 {
        return cqe.result;
    }

    let n = (cqe.result as usize).min(resp_cap).min(ch.slot_size as usize);
    if n > 0 {
        let Some(slot_idx) = slot_idx else {
            return errno::ERR_INVAL;
        };
        let out = unsafe { slice::from_raw_parts_mut(resp, n) };
        if !slab.read_into(slot_idx as u32, 0, out) {
            return errno::ERR_INVAL;
        }
    }
    cqe.result
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_ipc_call(
    ch: *mut CairnIpcChannel,
    op: u16,
    req: *const u8,
    req_len: usize,
    resp: *mut u8,
    resp_cap: usize,
) -> i64 {
    if ch.is_null() || (req_len > 0 && req.is_null()) || (resp_cap > 0 && resp.is_null()) {
        return errno::ERR_INVAL;
    }
    let ch = unsafe { &mut *ch };

    let (tag, sent_slot) = match unsafe { send_internal(ch, op, req, req_len, resp_cap) } {
        Ok(pair) => pair,
        Err(e) => return e,
    };

    let Some(mut prod) = (unsafe { channel_producer(ch) }) else {
        return errno::ERR_INVAL;
    };
    let Some(slab) = (unsafe { channel_slab(ch) }) else {
        return errno::ERR_INVAL;
    };

    let cqe = loop {
        let next_cqe = RUNTIME.with_lock(|slot| {
            let Some(state) = slot.as_mut() else {
                // Allow host unit tests without `RUNTIME` to consume pre-queued CQEs.
                return match prod.pop_cqe() {
                    Some(c) => {
                        prod.commit_cq();
                        Ok(c)
                    }
                    None => Err(errno::ERR_TIMEOUT),
                };
            };
            let mut spins = 0u32;
            loop {
                if let Some(c) = prod.pop_cqe() {
                    prod.commit_cq();
                    return Ok(c);
                }
                spins = spins.wrapping_add(1);
                if spins < 32 {
                    core::hint::spin_loop();
                } else if spins < 64 {
                    let _ = state.rt.sys().yield_now();
                } else {
                    state.rt.sys().drain_wakeups();
                    if let Some(c) = prod.pop_cqe() {
                        prod.commit_cq();
                        return Ok(c);
                    }
                    let ud = state.rt.next_user_data();
                    let _ = state.rt.sys().wait_any(
                        [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                        5_000_000,
                        ud,
                    );
                    if spins > 2_000 {
                        return Err(errno::ERR_TIMEOUT);
                    }
                }
            }
        });

        let c = match next_cqe {
            Ok(c) => c,
            Err(e) => return e,
        };
        let _ = ch.release_slot_for_cqe(&c);
        if c.user_data == tag {
            break c;
        }
    };

    if cqe.result < 0 {
        return cqe.result;
    }
    let n = (cqe.result as usize).min(resp_cap).min(ch.slot_size as usize);
    if n > 0 {
        let out = unsafe { slice::from_raw_parts_mut(resp, n) };
        if !slab.read_into(sent_slot as u32, 0, out) {
            return errno::ERR_INVAL;
        }
    }
    cqe.result
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_ipc_recv(
    ch: *mut CairnIpcChannel,
    out_op: *mut u16,
    out_tag: *mut u64,
    buf: *mut u8,
    cap: usize,
    timeout_ms: u32,
) -> i64 {
    if ch.is_null() || (cap > 0 && buf.is_null()) {
        return errno::ERR_INVAL;
    }
    let ch = unsafe { &mut *ch };
    if ch.active == 0 || ch.is_producer != 0 {
        return errno::ERR_INVAL;
    }

    let Some(mut cons) = (unsafe { channel_consumer(ch) }) else {
        return errno::ERR_INVAL;
    };
    let Some(slab) = (unsafe { channel_slab(ch) }) else {
        return errno::ERR_INVAL;
    };

    let deadline_ns = if timeout_ms == 0 {
        0u64
    } else {
        RUNTIME.with_lock(|slot| {
            slot.as_mut()
                .map_or(0, |s| s.rt.monotonic_ns())
                .saturating_add((timeout_ms as u64).saturating_mul(1_000_000))
        })
    };

    let sqe = loop {
        cons.clear_notify_on_empty();
        if let Some(sqe) = cons.pop_sqe() {
            cons.commit_sq();
            break sqe;
        }
        if timeout_ms == 0 {
            return errno::ERR_AGAIN;
        }
        let timed_out = RUNTIME.with_lock(|slot| {
            let Some(state) = slot.as_mut() else {
                return true;
            };
            let now = state.rt.monotonic_ns();
            if now >= deadline_ns {
                return true;
            }
            state.rt.sys().drain_wakeups();
            if cons.arm_notify_and_check_empty() {
                let rem = deadline_ns.saturating_sub(now).min(20_000_000);
                let ud = state.rt.next_user_data();
                let _ = state.rt.sys().wait_any(
                    [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                    rem,
                    ud,
                );
                let _ = state.rt.sys().drain_cq(|_| {});
            }
            false
        });
        if timed_out {
            return errno::ERR_AGAIN;
        }
    };

    ch.record_child_slot(sqe.user_data, sqe.slot_idx);
    if !out_op.is_null() {
        unsafe {
            out_op.write(sqe.opcode);
        }
    }
    if !out_tag.is_null() {
        unsafe {
            out_tag.write(sqe.user_data);
        }
    }

    let n = (sqe.len as usize).min(cap).min(ch.slot_size as usize);
    if n > 0 {
        let dst = unsafe { slice::from_raw_parts_mut(buf, n) };
        if !slab.read_into(sqe.slot_idx, sqe.slab_offset, dst) {
            return errno::ERR_INVAL;
        }
    }
    n as i64
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_ipc_reply(
    ch: *mut CairnIpcChannel,
    tag: u64,
    status: i64,
    resp: *const u8,
    resp_len: usize,
) -> i64 {
    if ch.is_null() || (resp_len > 0 && resp.is_null()) {
        return errno::ERR_INVAL;
    }
    let ch = unsafe { &mut *ch };
    if ch.active == 0 || ch.is_producer != 0 {
        return errno::ERR_INVAL;
    }
    if resp_len > ch.slot_size as usize {
        return errno::ERR_OVERFLOW;
    }

    let Some(mut cons) = (unsafe { channel_consumer(ch) }) else {
        return errno::ERR_INVAL;
    };
    let Some(mut slab) = (unsafe { channel_slab(ch) }) else {
        return errno::ERR_INVAL;
    };

    let slot_idx = ch.take_child_slot(tag);
    if resp_len > 0 && status >= 0 {
        let src = unsafe { slice::from_raw_parts(resp, resp_len) };
        if !slab.write_from(slot_idx, 0, src) {
            return errno::ERR_INVAL;
        }
    }

    let result = if status < 0 { status } else { resp_len as i64 };
    let cqe = Cqe::slab(tag, result, 0, ch.slab_slot, ch.slab_gen, slot_idx, 0);
    if cons.push_cqe(cqe).is_err() {
        return errno::ERR_AGAIN;
    }
    cons.flush_cq();

    ring_peer_doorbell(CapId(ch.db_cap));
    errno::OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_ipc_wait(
    ch: *mut CairnIpcChannel,
    flags: u32,
    exit_code_out: *mut i32,
) -> i64 {
    if ch.is_null() {
        return errno::ERR_INVAL;
    }
    let ch = unsafe { &mut *ch };
    if ch.active == 0 || ch.is_producer == 0 || ch.child_handle == 0 {
        return errno::ERR_INVAL;
    }

    let res = RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return Err(errno::ERR_INVAL);
        };
        let Some(pc) = state.proc.as_mut() else {
            return Err(errno::ERR_NOSYS);
        };
        pc.proc_wait_ipc(state.rt.sys(), ch.child_handle, flags as u64)
    });

    match res {
        Ok((code, faulted)) => {
            ch.active = 0;
            ch.child_handle = 0;
            if !exit_code_out.is_null() {
                unsafe {
                    exit_code_out.write(code);
                }
            }
            if faulted { 1 } else { 0 }
        }
        Err(e) => e,
    }
}
