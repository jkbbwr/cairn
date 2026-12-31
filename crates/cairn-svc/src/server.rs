//! Shared `#![no_std]` service daemon scaffolding for Cairn out-of-process SPSC servers.
//!
//! Consolidates the boilerplate duplicated across service daemons:
//! - [`attach_bootstrap_or_endpoint`]: attaches the primary consumer [`RpcServer`] either
//!   from pre-mapped [`UserBootstrap`] descriptors or dynamically via `OP_RING_CREATE` on
//!   the bootstrap endpoint, with leak-free rollback on validation failure.
//! - [`ClientSlotTable`]: manages multi-client SPSC attach/detach (`OP_CAP_RECV` +
//!   `OP_RING_CREATE` + validation + full cap/mapping rollback on every error path + clean
//!   detach teardown) for `audio-svc`, `net-svc`, `usb-svc`, `fb-svc`, etc.
//! - [`park_with_wait_any`] and [`wait_any_ready`]: race-free Dekker idle parking via
//!   Ring-0 `OP_WAIT_ANY`.

use core::ptr::NonNull;

use cairn_abi::{
    ActiveBitmap, CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingConsumer, Sqe,
    errno, opcode, sqe_flags,
};
use cairn_rt::{SlabView, SyncSqeRunner, SystemRing, UserBootstrap, bump_ud};

use crate::rpc::RpcServer;

/// Default shared `BufferSlab` slot count for 4 KiB-slot consumer rings.
pub const DEFAULT_CONSUMER_SLAB_SLOTS: u32 = 16;

/// Fallback unmap size (`2` ring control pages + `16` default 4 KiB slab slots) used when
/// rolling back a ring whose reported `slot_size` failed validation.
const FALLBACK_ROLLBACK_UNMAP_BYTES: u64 =
    ((2 + DEFAULT_CONSUMER_SLAB_SLOTS as usize) * PAGE_SIZE) as u64;

/// Best-effort close of a capability slot via `OP_CAP_CLOSE`.
#[inline]
fn close_cap<S: SyncSqeRunner + ?Sized>(sys: &mut S, next_ud: &mut u64, cap: CapId) {
    let _ = sys.submit_sqe_sync(Sqe {
        opcode: opcode::OP_CAP_CLOSE,
        cap_or_grant: cap.raw(),
        user_data: bump_ud(next_ud),
        ..Sqe::default()
    });
}

/// Best-effort cascading revoke of a capability via `OP_CAP_REVOKE(FORCE_CASCADE)`.
#[inline]
fn revoke_cap<S: SyncSqeRunner + ?Sized>(sys: &mut S, next_ud: &mut u64, cap: CapId) {
    let _ = sys.submit_sqe_sync(Sqe {
        opcode: opcode::OP_CAP_REVOKE,
        flags: sqe_flags::FORCE_CASCADE,
        cap_or_grant: cap.raw(),
        user_data: bump_ud(next_ud),
        ..Sqe::default()
    });
}

/// Best-effort unmap of a ring+slab region from `CapId::SELF_DOMAIN`.
#[inline]
fn unmap_ring<S: SyncSqeRunner + ?Sized>(sys: &mut S, next_ud: &mut u64, ring_va: u64, len: u64) {
    if ring_va == 0 || len == 0 {
        return;
    }
    let _ = sys.submit_sqe_sync(Sqe {
        opcode: opcode::OP_MEM_UNMAP,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: bump_ud(next_ud),
        args: [ring_va, len, 0, 0],
        ..Sqe::default()
    });
}

/// Computes `(slot_count, map_len)` for a consumer ring with `actual_slot_size`, returning
/// `None` on overflow.
#[inline]
fn ring_slab_geometry(actual_slot_size: u32) -> Option<(u32, u64)> {
    let slot_count = if actual_slot_size <= PAGE_SIZE as u32 {
        DEFAULT_CONSUMER_SLAB_SLOTS
    } else {
        8
    };
    let slab_bytes = (actual_slot_size as u64).checked_mul(slot_count as u64)?;
    let map_len = (2 * PAGE_SIZE as u64).checked_add(slab_bytes)?;
    Some((slot_count, map_len))
}

/// Attaches a daemon's primary consumer [`RpcServer`] either from pre-mapped
/// [`UserBootstrap`] descriptors or dynamically via `OP_RING_CREATE` on
/// `boot.cap_endpoint_cap` (falling back to `CapId::BOOTSTRAP_ENDPOINT`).
///
/// On any post-`OP_RING_CREATE` validation failure (`ring_len < 16`,
/// `slot_size < PAGE_SIZE`, or null `fallback_ring_va`), revokes the created doorbell
/// capability and unmaps the ring before returning `None`.
pub fn attach_bootstrap_or_endpoint<S: SyncSqeRunner + ?Sized>(
    boot: &UserBootstrap,
    sys: &mut S,
    next_ud: &mut u64,
    fallback_ring_va: u64,
    doorbell_tag: u64,
) -> Option<RpcServer> {
    if boot.peer_prod_va != 0
        && boot.peer_cons_va != 0
        && boot.peer_sq_va != 0
        && boot.peer_cq_va != 0
        && boot.peer_ring_len > 0
        && boot.slab_va != 0
        && boot.slab_slot_size > 0
        && boot.slab_slot_count >= 2
    {
        return Some(
            unsafe { RpcServer::from_bootstrap(boot, 0) }.with_doorbell_tag(doorbell_tag),
        );
    }

    if fallback_ring_va == 0 {
        return None;
    }

    let ep_cap = if boot.cap_endpoint_cap != 0 && boot.cap_endpoint_cap != CapId::INVALID.raw() {
        CapId(boot.cap_endpoint_cap)
    } else {
        CapId::BOOTSTRAP_ENDPOINT
    };

    let ring_cqe = sys
        .submit_sqe_sync(Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: 0,
            cap_or_grant: ep_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [fallback_ring_va, 0, 0, 0], // consumer role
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

    let geometry = if ring_len >= 16 && slot_size >= PAGE_SIZE as u32 {
        ring_slab_geometry(slot_size)
    } else {
        None
    };
    let Some((slot_count, _map_len)) = geometry else {
        let unmap_len = if slot_size >= PAGE_SIZE as u32 {
            ring_slab_geometry(slot_size)
                .map(|(_, len)| len)
                .unwrap_or(FALLBACK_ROLLBACK_UNMAP_BYTES)
        } else {
            FALLBACK_ROLLBACK_UNMAP_BYTES
        };
        revoke_cap(sys, next_ud, db_cap);
        unmap_ring(sys, next_ud, fallback_ring_va, unmap_len);
        return None;
    };

    let prod_ptr = NonNull::new(fallback_ring_va as *mut ProducerControl)?;
    let cons_ptr = NonNull::new((fallback_ring_va + PAGE_SIZE as u64) as *mut ConsumerControl)?;
    let sq_ptr = NonNull::new((fallback_ring_va + 64) as *mut Sqe)?;
    let cq_ptr = NonNull::new((fallback_ring_va + PAGE_SIZE as u64 + 64) as *mut Cqe)?;

    // SAFETY: `OP_RING_CREATE` mapped the consumer ring and slab at `fallback_ring_va` with
    // validated `ring_len >= 16` and `slot_size >= PAGE_SIZE`.
    let cons = unsafe { RingConsumer::new(prod_ptr, cons_ptr, sq_ptr, ring_len, cq_ptr, ring_len) };
    let slab = unsafe {
        SlabView::new(
            (fallback_ring_va + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            slot_count,
        )
    };
    Some(RpcServer::new(cons, slab, db_cap, 1).with_doorbell_tag(doorbell_tag))
}

/// Static address-space and capability layout configuration for [`ClientSlotTable`].
#[derive(Clone, Copy, Debug)]
pub struct ClientSlotConfig {
    /// Base virtual address for client slot 0's mapped SPSC ring + shared slab.
    pub ring_va_base: u64,
    /// Virtual address stride between consecutive client slots.
    pub ring_stride: u64,
    /// First capability slot reserved for claimed client `CapEndpoint`s (`base + slot`).
    pub ep_cap_base: u32,
    /// High-bit tag OR'd into per-client `OP_DOORBELL_RING` `user_data` values.
    pub doorbell_tag_base: u64,
    /// `OP_RING_CREATE` flags (`0` to preserve staged launch blocks, or `RING_CREATE_RESET`).
    pub ring_create_flags: u16,
    /// Default requested `BufferSlab` slot size when the caller passes `0` (`0` = kernel default).
    pub default_slot_size: u32,
}

/// Active per-client SPSC server slot owned by a [`ClientSlotTable`].
pub struct ClientSlot<M> {
    pub server: RpcServer,
    pub ring_va: u64,
    pub map_len: u64,
    pub endpoint_cap: CapId,
    pub db_cap: CapId,
    pub meta: M,
}

/// Fixed-capacity multi-client SPSC server slot table with leak-free attach/rollback and
/// clean detach teardown.
pub struct ClientSlotTable<M, const N: usize> {
    slots: [Option<ClientSlot<M>>; N],
    config: ClientSlotConfig,
}

impl<M, const N: usize> ClientSlotTable<M, N> {
    /// Creates an empty [`ClientSlotTable`] configured with `config`.
    #[inline]
    pub const fn new(config: ClientSlotConfig) -> Self {
        Self {
            slots: [const { None }; N],
            config,
        }
    }

    /// Returns a shared reference to slot `slot` if active.
    #[inline]
    pub fn get(&self, slot: usize) -> Option<&ClientSlot<M>> {
        self.slots.get(slot)?.as_ref()
    }

    /// Returns a mutable reference to slot `slot` if active.
    #[inline]
    pub fn get_mut(&mut self, slot: usize) -> Option<&mut ClientSlot<M>> {
        self.slots.get_mut(slot)?.as_mut()
    }

    /// Temporarily removes slot `slot` from the table (pair with [`Self::restore`] when
    /// dispatching a client SQE while borrowing the table mutably).
    #[inline]
    pub fn take(&mut self, slot: usize) -> Option<ClientSlot<M>> {
        self.slots.get_mut(slot)?.take()
    }

    /// Restores a slot previously removed via [`Self::take`].
    #[inline]
    pub fn restore(&mut self, slot: usize, client: ClientSlot<M>) {
        if let Some(entry) = self.slots.get_mut(slot) {
            *entry = Some(client);
        }
    }

    /// Iterates over all active client slots.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &ClientSlot<M>> {
        self.slots.iter().flatten()
    }

    /// Iterates mutably over all active client slots.
    #[inline]
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut ClientSlot<M>> {
        self.slots.iter_mut().flatten()
    }

    /// Iterates over `(slot_index, &ClientSlot<M>)` for all active slots.
    #[inline]
    pub fn iter_enumerated(&self) -> impl Iterator<Item = (usize, &ClientSlot<M>)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(idx, s)| s.as_ref().map(|c| (idx, c)))
    }

    /// Returns `true` if at least one direct client is currently attached.
    #[inline]
    pub fn any_active(&self) -> bool {
        self.slots.iter().any(Option::is_some)
    }

    /// Clears `SQ_NOTIFY_ON_EMPTY` on every active client ring.
    #[inline]
    pub fn clear_all_notify_on_empty(&mut self) {
        for client in self.slots.iter_mut().flatten() {
            client.server.peer_mut().clear_notify_on_empty();
        }
    }

    /// Arms `SQ_NOTIFY_ON_EMPTY` on every active client ring, returning `true` only if every
    /// active client SQ is confirmed empty.
    #[inline]
    pub fn arm_all_notify_and_check_empty(&mut self) -> bool {
        let mut all_empty = true;
        for client in self.slots.iter_mut().flatten() {
            if !client.server.peer_mut().arm_notify_and_check_empty() {
                all_empty = false;
            }
        }
        all_empty
    }

    /// Arms `SQ_NOTIFY_ON_EMPTY` on every active client ring except those matching `skip_client`.
    #[inline]
    pub fn arm_all_notify_and_check_empty_filtered(
        &mut self,
        mut skip_client: impl FnMut(&M) -> bool,
    ) -> bool {
        let mut all_empty = true;
        for slot in self.slots.iter_mut().flatten() {
            if skip_client(&slot.meta) {
                continue;
            }
            if !slot.server.peer_mut().arm_notify_and_check_empty() {
                all_empty = false;
            }
        }
        all_empty
    }

    /// Race-free multi-ring Dekker idle park: arms `SQ_NOTIFY_ON_EMPTY` on `primary` AND every
    /// active client ring, checks `active_bitmap`, and parks in `OP_WAIT_ANY(timeout_ns)`.
    #[inline]
    pub fn park_with_wait_any(
        &mut self,
        primary: &mut RpcServer,
        sys: &mut SystemRing,
        active_bitmap: &ActiveBitmap,
        next_ud: &mut u64,
        timeout_ns: u64,
    ) -> bool {
        self.park_with_wait_any_filtered(primary, sys, active_bitmap, next_ud, timeout_ns, |_| {
            false
        })
    }

    /// Like [`Self::park_with_wait_any`], skipping client slots for which `skip_client` returns
    /// `true` (e.g. a stalled client whose CQ is full and backpressured).
    #[inline]
    pub fn park_with_wait_any_filtered(
        &mut self,
        primary: &mut RpcServer,
        sys: &mut SystemRing,
        active_bitmap: &ActiveBitmap,
        next_ud: &mut u64,
        timeout_ns: u64,
        skip_client: impl FnMut(&M) -> bool,
    ) -> bool {
        let primary_empty = primary.peer_mut().arm_notify_and_check_empty();
        let clients_empty = self.arm_all_notify_and_check_empty_filtered(skip_client);
        if primary_empty && clients_empty && !active_bitmap.any_pending(primary.watch_words()) {
            let _ = sys.park_until_wakeup(timeout_ns, bump_ud(next_ud));
            true
        } else {
            false
        }
    }

    /// Claims an escrowed client `CapEndpoint` via `OP_CAP_RECV`, attaches the consumer SPSC
    /// ring via `OP_RING_CREATE`, validates ring/slab geometry, initializes per-slot metadata
    /// via `init_meta`, and installs the slot at `slot`.
    ///
    /// Guarantees leak-free rollback: any failure after `OP_CAP_RECV` closes `endpoint_cap`,
    /// and any failure after `OP_RING_CREATE` also revokes `db_cap` and unmaps `ring_va`.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_at<S: SyncSqeRunner + ?Sized>(
        &mut self,
        sys: &mut S,
        next_ud: &mut u64,
        supervisor_ep_cap: CapId,
        slot: usize,
        grant_id: u32,
        escrow_seq_token: u64,
        requested_slot_size: u32,
        init_meta: impl FnOnce(usize, u64, &SlabView) -> Result<M, i64>,
    ) -> Result<(), i64> {
        if slot >= N || grant_id == 0 {
            return Err(errno::ERR_INVAL);
        }
        if self.slots[slot].is_some() {
            return Err(errno::ERR_BUSY);
        }

        let ring_va = self
            .config
            .ring_va_base
            .checked_add((slot as u64).checked_mul(self.config.ring_stride).ok_or(errno::ERR_INVAL)?)
            .ok_or(errno::ERR_INVAL)?;
        if ring_va == 0 {
            return Err(errno::ERR_INVAL);
        }
        let req_slot_size = if requested_slot_size != 0 {
            requested_slot_size
        } else {
            self.config.default_slot_size
        };

        // When `ep_cap_base == 0`, let the kernel auto-allocate any free CSpace slot via
        // `OP_CAP_RECV(dst = 0)` so direct client endpoints never collide with dynamic caps.
        let auto_alloc_ep = self.config.ep_cap_base == 0;
        let dst_arg = if auto_alloc_ep {
            0u64
        } else {
            let explicit = CapId(self.config.ep_cap_base.wrapping_add(slot as u32));
            close_cap(sys, next_ud, explicit);
            explicit.raw() as u64
        };

        let recv_cqe = sys.submit_sqe_sync(Sqe {
            opcode: opcode::OP_CAP_RECV,
            cap_or_grant: supervisor_ep_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [grant_id as u64, dst_arg, escrow_seq_token, 0],
            ..Sqe::default()
        })?;
        if recv_cqe.result < 0 {
            return Err(recv_cqe.result);
        }
        let ep_cap = if auto_alloc_ep {
            if recv_cqe.result == 0 {
                return Err(errno::ERR_BADCAP);
            }
            CapId(recv_cqe.result as u32)
        } else {
            CapId(dst_arg as u32)
        };

        let ring_cqe = match sys.submit_sqe_sync(Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: self.config.ring_create_flags,
            cap_or_grant: ep_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [ring_va, 0, 0, req_slot_size as u64],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => cqe,
            Ok(cqe) => {
                close_cap(sys, next_ud, ep_cap);
                return Err(cqe.result);
            }
            Err(e) => {
                close_cap(sys, next_ud, ep_cap);
                return Err(e);
            }
        };

        let db_cap = CapId(ring_cqe.result as u32);
        let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
        let slab_gen = (ring_cqe.aux32 >> 16) as u16;
        let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
        let actual_slot_size = (ring_cqe.aux64 >> 32) as u32;

        let valid_geometry = if ring_len >= 16 && actual_slot_size >= PAGE_SIZE as u32 {
            ring_slab_geometry(actual_slot_size)
        } else {
            None
        };
        let Some((slot_count, map_len)) = valid_geometry else {
            let unmap_len = if actual_slot_size >= PAGE_SIZE as u32 {
                ring_slab_geometry(actual_slot_size)
                    .map(|(_, len)| len)
                    .unwrap_or(FALLBACK_ROLLBACK_UNMAP_BYTES)
            } else {
                FALLBACK_ROLLBACK_UNMAP_BYTES
            };
            revoke_cap(sys, next_ud, db_cap);
            unmap_ring(sys, next_ud, ring_va, unmap_len);
            close_cap(sys, next_ud, ep_cap);
            return Err(errno::ERR_INVAL);
        };

        let ptrs = (|| -> Option<(
            NonNull<ProducerControl>,
            NonNull<ConsumerControl>,
            NonNull<Sqe>,
            NonNull<Cqe>,
        )> {
            let prod_ptr = NonNull::new(ring_va as *mut ProducerControl)?;
            let cons_ptr = NonNull::new((ring_va + PAGE_SIZE as u64) as *mut ConsumerControl)?;
            let sq_ptr = NonNull::new((ring_va + 64) as *mut Sqe)?;
            let cq_ptr = NonNull::new((ring_va + PAGE_SIZE as u64 + 64) as *mut Cqe)?;
            Some((prod_ptr, cons_ptr, sq_ptr, cq_ptr))
        })();
        let Some((prod_ptr, cons_ptr, sq_ptr, cq_ptr)) = ptrs else {
            revoke_cap(sys, next_ud, db_cap);
            unmap_ring(sys, next_ud, ring_va, map_len);
            close_cap(sys, next_ud, ep_cap);
            return Err(errno::ERR_INVAL);
        };

        let peer = unsafe { RingConsumer::new(prod_ptr, cons_ptr, sq_ptr, ring_len, cq_ptr, ring_len) };
        let slab = unsafe {
            SlabView::new(
                (ring_va + (2 * PAGE_SIZE) as u64) as *mut u8,
                slab_slot,
                slab_gen,
                actual_slot_size,
                slot_count,
            )
        };

        let meta = match init_meta(slot, ring_va, &slab) {
            Ok(m) => m,
            Err(e) => {
                revoke_cap(sys, next_ud, db_cap);
                unmap_ring(sys, next_ud, ring_va, map_len);
                close_cap(sys, next_ud, ep_cap);
                return Err(e);
            }
        };

        let db_tag = self.config.doorbell_tag_base | (((slot as u64) + 1) << 40);
        let server = RpcServer::new(peer, slab, db_cap, 1).with_doorbell_tag(db_tag);

        self.slots[slot] = Some(ClientSlot {
            server,
            ring_va,
            map_len,
            endpoint_cap: ep_cap,
            db_cap,
            meta,
        });
        Ok(())
    }

    /// Attaches a new direct client into the first vacant slot, returning its slot index.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_first_free<S: SyncSqeRunner + ?Sized>(
        &mut self,
        sys: &mut S,
        next_ud: &mut u64,
        supervisor_ep_cap: CapId,
        grant_id: u32,
        escrow_seq_token: u64,
        requested_slot_size: u32,
        init_meta: impl FnOnce(usize, u64, &SlabView) -> Result<M, i64>,
    ) -> Result<usize, i64> {
        if grant_id == 0 {
            return Err(errno::ERR_INVAL);
        }
        let Some(slot) = self.slots.iter().position(Option::is_none) else {
            return Err(errno::ERR_BUSY);
        };
        self.attach_at(
            sys,
            next_ud,
            supervisor_ep_cap,
            slot,
            grant_id,
            escrow_seq_token,
            requested_slot_size,
            init_meta,
        )?;
        Ok(slot)
    }

    /// Detaches slot `slot`, revoking its doorbell capability, unmapping its ring+slab, and
    /// closing its endpoint capability. Returns `Ok(Some(meta))` if the slot was active or
    /// `Ok(None)` if it was already vacant.
    pub fn detach<S: SyncSqeRunner + ?Sized>(
        &mut self,
        slot: usize,
        sys: &mut S,
        next_ud: &mut u64,
    ) -> Result<Option<M>, i64> {
        if slot >= N {
            return Err(errno::ERR_INVAL);
        }
        let Some(client) = self.slots[slot].take() else {
            return Ok(None);
        };
        revoke_cap(sys, next_ud, client.db_cap);
        unmap_ring(sys, next_ud, client.ring_va, client.map_len);
        close_cap(sys, next_ud, client.endpoint_cap);
        Ok(Some(client.meta))
    }
}

/// Synchronously waits on up to 3 capabilities via Ring-0 `OP_WAIT_ANY`, returning the
/// ready capability bitmask `(1 << i)` or an error (`ERR_AGAIN`, `ERR_TIMEOUT`, `ERR_BADCAP`).
#[inline]
pub fn wait_any_ready(
    sys: &mut SystemRing,
    caps: [CapId; 3],
    timeout_ns: u64,
    next_ud: &mut u64,
) -> Result<u32, i64> {
    sys.wait_any(caps, timeout_ns, bump_ud(next_ud))
}

/// Race-free Dekker idle park for a single-ring daemon using Ring-0 `OP_WAIT_ANY`.
///
/// Arms `SQ_NOTIFY_ON_EMPTY`, verifies no `active_bitmap` watch bits are pending, and parks
/// on `CapId::SELF_SYSTEM_RING` for up to `timeout_ns`. Returns `true` if the VCore parked.
#[inline]
pub fn park_with_wait_any(
    server: &mut RpcServer,
    sys: &mut SystemRing,
    active_bitmap: &ActiveBitmap,
    next_ud: &mut u64,
    timeout_ns: u64,
) -> bool {
    if server.peer_mut().arm_notify_and_check_empty()
        && !active_bitmap.any_pending(server.watch_words())
    {
        let _ = sys.park_until_wakeup(timeout_ns, bump_ud(next_ud));
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    struct RecordingSys {
        sqes: Vec<Sqe>,
        cap_recv_result: Result<Cqe, i64>,
        ring_create_result: Result<Cqe, i64>,
    }

    impl RecordingSys {
        fn new(ring_create_result: Result<Cqe, i64>) -> Self {
            Self {
                sqes: Vec::new(),
                cap_recv_result: Ok(Cqe::simple(0, errno::OK, 0)),
                ring_create_result,
            }
        }
    }

    impl SyncSqeRunner for RecordingSys {
        fn submit_sqe_sync(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
            self.sqes.push(sqe);
            match sqe.opcode {
                opcode::OP_CAP_RECV => self.cap_recv_result,
                opcode::OP_RING_CREATE => self.ring_create_result,
                opcode::OP_CAP_CLOSE | opcode::OP_CAP_REVOKE | opcode::OP_MEM_UNMAP => {
                    Ok(Cqe::simple(sqe.user_data, errno::OK, 0))
                }
                _ => Ok(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
            }
        }
    }

    fn test_config() -> ClientSlotConfig {
        ClientSlotConfig {
            ring_va_base: 0x0B00_0000,
            ring_stride: 0x0010_0000,
            ep_cap_base: 32,
            doorbell_tag_base: 0x6175_0000_0000_0000,
            ring_create_flags: 0,
            default_slot_size: 0,
        }
    }

    fn ring_cqe(db_cap: u32, ring_len: u32, slot_size: u32) -> Cqe {
        Cqe {
            user_data: 0,
            result: db_cap as i64,
            flags: 0,
            aux32: (2u32 << 16) | 3u32,
            aux64: ((slot_size as u64) << 32) | (ring_len as u64),
        }
    }

    #[test]
    fn client_slot_table_attach_and_detach_happy_path() {
        let mut backing = std::vec![0u8; 18 * PAGE_SIZE].into_boxed_slice();
        let base_va = backing.as_mut_ptr() as u64;
        let mut cfg = test_config();
        cfg.ring_va_base = base_va;

        let mut table: ClientSlotTable<u32, 4> = ClientSlotTable::new(cfg);
        let mut sys = RecordingSys::new(Ok(ring_cqe(77, 64, PAGE_SIZE as u32)));
        let mut ud = 1u64;

        let slot = table
            .attach_first_free(&mut sys, &mut ud, CapId(5), 11, 99, 0, |idx, va, slab| {
                assert_eq!(idx, 0);
                assert_eq!(va, base_va);
                assert_eq!(slab.slot_size(), PAGE_SIZE as u32);
                assert_eq!(slab.slot_count(), 16);
                Ok(0xCAFE)
            })
            .expect("attach should succeed");
        assert_eq!(slot, 0);
        assert!(table.any_active());
        assert_eq!(table.get(0).unwrap().meta, 0xCAFE);
        assert_eq!(table.get(0).unwrap().endpoint_cap, CapId(32));
        assert_eq!(table.get(0).unwrap().db_cap, CapId(77));

        // Duplicate attach at occupied slot fails with ERR_BUSY without touching kernel.
        let prev_sqes = sys.sqes.len();
        assert_eq!(
            table.attach_at(&mut sys, &mut ud, CapId(5), 0, 12, 100, 0, |_, _, _| Ok(1)),
            Err(errno::ERR_BUSY)
        );
        assert_eq!(sys.sqes.len(), prev_sqes);

        // Detach revokes doorbell, unmaps ring, and closes endpoint cap cleanly.
        sys.sqes.clear();
        let meta = table
            .detach(0, &mut sys, &mut ud)
            .expect("detach should succeed");
        assert_eq!(meta, Some(0xCAFE));
        assert!(!table.any_active());
        let ops: Vec<(u16, u32)> = sys.sqes.iter().map(|s| (s.opcode, s.cap_or_grant)).collect();
        assert_eq!(
            ops,
            std::vec![
                (opcode::OP_CAP_REVOKE, 77),
                (opcode::OP_MEM_UNMAP, CapId::SELF_DOMAIN.raw()),
                (opcode::OP_CAP_CLOSE, 32),
            ]
        );
        assert_eq!(sys.sqes[1].args[0], base_va);
        assert_eq!(sys.sqes[1].args[1], (18 * PAGE_SIZE) as u64);
    }

    #[test]
    fn client_slot_table_auto_allocates_endpoint_cap_when_base_is_zero() {
        let mut backing = std::vec![0u8; 18 * PAGE_SIZE].into_boxed_slice();
        let base_va = backing.as_mut_ptr() as u64;
        let mut cfg = test_config();
        cfg.ring_va_base = base_va;
        cfg.ep_cap_base = 0;

        let mut table: ClientSlotTable<u32, 4> = ClientSlotTable::new(cfg);
        let mut sys = RecordingSys::new(Ok(ring_cqe(77, 64, PAGE_SIZE as u32)));
        sys.cap_recv_result = Ok(Cqe::simple(0, 123, 0));
        let mut ud = 1u64;

        let slot = table
            .attach_first_free(&mut sys, &mut ud, CapId(5), 11, 99, 0, |_, _, _| Ok(42))
            .expect("auto-allocated attach should succeed");
        assert_eq!(slot, 0);
        assert_eq!(table.get(0).unwrap().endpoint_cap, CapId(123));
        // Must NOT pre-close CapId(0) and must pass dst_slot == 0 to OP_CAP_RECV.
        assert_eq!(sys.sqes[0].opcode, opcode::OP_CAP_RECV);
        assert_eq!(sys.sqes[0].args[1], 0);
        assert_eq!(sys.sqes[1].opcode, opcode::OP_RING_CREATE);
        assert_eq!(sys.sqes[1].cap_or_grant, 123);

        sys.sqes.clear();
        assert_eq!(table.detach(0, &mut sys, &mut ud), Ok(Some(42)));
        let ops: Vec<(u16, u32)> = sys.sqes.iter().map(|s| (s.opcode, s.cap_or_grant)).collect();
        assert_eq!(
            ops,
            std::vec![
                (opcode::OP_CAP_REVOKE, 77),
                (opcode::OP_MEM_UNMAP, CapId::SELF_DOMAIN.raw()),
                (opcode::OP_CAP_CLOSE, 123),
            ]
        );
    }

    #[test]
    fn client_slot_table_rolls_back_caps_and_mapping_on_bad_ring_len_or_slot_size() {
        for (bad_ring_len, bad_slot_size) in [
            (8u32, PAGE_SIZE as u32),  // ring_len < 16
            (64u32, 512u32),           // slot_size < PAGE_SIZE
            (0u32, 0u32),              // both invalid
        ] {
            let mut table: ClientSlotTable<(), 4> = ClientSlotTable::new(test_config());
            let mut sys = RecordingSys::new(Ok(ring_cqe(88, bad_ring_len, bad_slot_size)));
            let mut ud = 1u64;

            let err = table.attach_at(&mut sys, &mut ud, CapId(5), 2, 19, 42, 0, |_, _, _| Ok(()));
            assert_eq!(err, Err(errno::ERR_INVAL));
            assert!(!table.any_active());

            let ops: Vec<(u16, u32)> = sys.sqes.iter().map(|s| (s.opcode, s.cap_or_grant)).collect();
            assert_eq!(
                ops,
                std::vec![
                    (opcode::OP_CAP_CLOSE, 34), // pre-clean slot
                    (opcode::OP_CAP_RECV, 5),
                    (opcode::OP_RING_CREATE, 34),
                    (opcode::OP_CAP_REVOKE, 88),
                    (opcode::OP_MEM_UNMAP, CapId::SELF_DOMAIN.raw()),
                    (opcode::OP_CAP_CLOSE, 34),
                ]
            );
            assert_eq!(sys.sqes[4].args[0], 0x0B20_0000);
            assert!(sys.sqes[4].args[1] >= (2 * PAGE_SIZE) as u64);
        }
    }

    #[test]
    fn client_slot_table_rolls_back_on_ring_create_failure_and_init_meta_failure() {
        // 1. OP_RING_CREATE negative result closes received ep_cap.
        let mut table: ClientSlotTable<(), 4> = ClientSlotTable::new(test_config());
        let mut sys = RecordingSys::new(Ok(Cqe::simple(0, errno::ERR_NOMEM, 0)));
        let mut ud = 1u64;
        assert_eq!(
            table.attach_at(&mut sys, &mut ud, CapId(5), 1, 20, 7, 0, |_, _, _| Ok(())),
            Err(errno::ERR_NOMEM)
        );
        assert_eq!(sys.sqes.last().unwrap().opcode, opcode::OP_CAP_CLOSE);
        assert_eq!(sys.sqes.last().unwrap().cap_or_grant, 33);

        // 2. OP_RING_CREATE transport error also closes received ep_cap.
        let mut sys2 = RecordingSys::new(Err(errno::ERR_AGAIN));
        assert_eq!(
            table.attach_at(&mut sys2, &mut ud, CapId(5), 1, 20, 7, 0, |_, _, _| Ok(())),
            Err(errno::ERR_AGAIN)
        );
        assert_eq!(sys2.sqes.last().unwrap().opcode, opcode::OP_CAP_CLOSE);
        assert_eq!(sys2.sqes.last().unwrap().cap_or_grant, 33);

        // 3. init_meta error rolls back db_cap, ring mapping, and ep_cap.
        let mut backing = std::vec![0u8; 2 * PAGE_SIZE + 8 * 8192].into_boxed_slice();
        let mut cfg3 = test_config();
        cfg3.ring_va_base = backing.as_mut_ptr() as u64;
        cfg3.ring_stride = 0;
        let mut table3: ClientSlotTable<(), 4> = ClientSlotTable::new(cfg3);
        let mut sys3 = RecordingSys::new(Ok(ring_cqe(91, 64, 8192)));
        assert_eq!(
            table3.attach_at(&mut sys3, &mut ud, CapId(5), 1, 20, 7, 8192, |_, _, _| {
                Err(errno::ERR_PERM)
            }),
            Err(errno::ERR_PERM)
        );
        let tail: Vec<(u16, u32)> = sys3.sqes[3..]
            .iter()
            .map(|s| (s.opcode, s.cap_or_grant))
            .collect();
        assert_eq!(
            tail,
            std::vec![
                (opcode::OP_CAP_REVOKE, 91),
                (opcode::OP_MEM_UNMAP, CapId::SELF_DOMAIN.raw()),
                (opcode::OP_CAP_CLOSE, 33),
            ]
        );
        assert_eq!(sys3.sqes[4].args[1], (2 * PAGE_SIZE + 8 * 8192) as u64);
    }

    #[test]
    fn attach_bootstrap_or_endpoint_rolls_back_on_invalid_ring_geometry() {
        let boot = UserBootstrap {
            sys_prod_va: 0,
            sys_cons_va: 0,
            sys_sq_va: 0,
            sys_cq_va: 0,
            sys_sq_len: 0,
            sys_cq_len: 0,
            active_bitmap_va: 0,
            peer_prod_va: 0,
            peer_cons_va: 0,
            peer_sq_va: 0,
            peer_cq_va: 0,
            peer_ring_len: 0,
            slab_va: 0,
            slab_slot: 0,
            slab_gen: 0,
            slab_slot_size: 0,
            slab_slot_count: 0,
            peer_doorbell_cap: 0,
            cap_endpoint_cap: 0,
            peer_watch_idx: 0,
            domain_id: 1,
            is_producer: 0,
        };
        let mut sys = RecordingSys::new(Ok(ring_cqe(55, 8, PAGE_SIZE as u32)));
        let mut ud = 1u64;
        assert!(attach_bootstrap_or_endpoint(&boot, &mut sys, &mut ud, 0x0400_0000, 0xAA00).is_none());
        let ops: Vec<(u16, u32)> = sys.sqes.iter().map(|s| (s.opcode, s.cap_or_grant)).collect();
        assert_eq!(
            ops,
            std::vec![
                (opcode::OP_RING_CREATE, CapId::BOOTSTRAP_ENDPOINT.raw()),
                (opcode::OP_CAP_REVOKE, 55),
                (opcode::OP_MEM_UNMAP, CapId::SELF_DOMAIN.raw()),
            ]
        );
    }
}
