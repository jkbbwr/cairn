//! Zero-copy SPSC out-of-process network stack service protocol (`net-svc`, `cairn.net.v1`).
//!
//! Connects a client domain (such as `init`, `cairn-sh`, `httpd`, or standalone apps via
//! `cairn::std::net`) to an isolated out-of-process VirtIO-PCI network driver + TCP/IP/DNS/TLS
//! service domain (`net-svc`) running in its own `VSpace` and hardware `IommuDomain` over a
//! direct SPSC `RingProducer`/`RingConsumer` pair, shared `BufferSlab`, and Dekker
//! `Doorbell`/`ActiveBitmap` wakeup channel.

#[cfg(feature = "alloc")]
use alloc::collections::{BTreeMap, VecDeque};
#[cfg(feature = "alloc")]
use alloc::format;
#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::fmt;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

use cairn_abi::{CapId, RingProducer, Sqe, cap_rights, errno, opcode};
use cairn_rt::{SlabView, SystemRing, extract_grant_id};

use crate::rpc::{RpcClient, SysRingOps};
use crate::wire::{WireReader, WireWriter};

/// Completion marker emitted via `OP_NOP` by `net-svc` after cleanly shutting down
/// its VirtIO-PCI NIC and unmapping its hardware IOMMU DMA region on [`net_op::SHUTDOWN`].
pub const NET_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_000A;

/// Default shared `BufferSlab` slot index used by synchronous [`NetServiceClient`] RPCs.
pub const DEFAULT_IO_SLOT_IDX: u32 = 0;

/// Default byte offset within the shared `BufferSlab` slot for network transfers.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Fixed wire size in bytes of [`NetInfo`].
pub const NET_INFO_SIZE: usize = 32;

/// Fixed wire size in bytes of [`UdpRecvHeader`].
pub const UDP_RECV_HEADER_SIZE: usize = 8;

/// Optional [`net_op::HTTP_GET`] flag (`args[1]`) forcing TLS 1.3 even without an `https://` prefix.
pub const HTTP_FLAG_TLS: u64 = 1 << 0;

/// Optional [`net_op::HTTP_GET`] flag (`args[1]`) opting out of strict TLS 1.3 X.509 certificate
/// verification (`https_get_insecure`). When clear (the default), `net-svc` enforces strict
/// WebPKI certificate verification (`https_get_default_strict`).
pub const HTTP_FLAG_INSECURE: u64 = 1 << 1;

/// Maximum concurrent direct client domains attached to `net-svc` alongside the supervisor ring.
pub const MAX_NET_CLIENTS: usize = 8;

/// High-throughput `BufferSlab` slot size (32 KiB x 8 slots = 256 KiB) for direct `net-svc` rings.
pub const NET_CLIENT_SLAB_SLOT_SIZE: u32 = 32 * 1024;

/// Default child-domain virtual address where `init` maps the primary direct `net-svc` client ring.
pub const NET_CLIENT_CHILD_VA: u64 = 0x0000_0000_0C00_0000;

/// Virtual address stride per direct `net-svc` channel mapped into a child domain (512 KiB).
pub const NET_CLIENT_CHILD_STRIDE: u64 = 0x0008_0000;

/// Magic word identifying an initialized shared [`NetReadinessPage`] inside the reserved
/// last slot (`slot_count - 1`) of a direct `net-svc` client `BufferSlab`.
pub const NET_READINESS_MAGIC: u32 = 0x4E52_4459; // "NRDY"

/// Number of `AtomicU64` words in [`NetReadinessPage::rx_ready`] (`16 * 64 = 1,024` connections).
pub const NET_READINESS_WORDS: usize = 16;

/// Shared lock-free socket readiness bitmap placed in the last `BufferSlab` slot
/// (`slot_count - 1`) of every direct `net-svc` client ring.
///
/// Allows clients (`cairn::task::io`) to test readiness of up to 1,024 sockets without IPC
/// and park at 0% CPU via Dekker `client_waiting` + `OP_WAIT_ANY`.
#[repr(C, align(64))]
pub struct NetReadinessPage {
    pub magic: AtomicU32,
    /// Client writes `1` before Dekker re-check + `OP_WAIT_ANY`; `net-svc` clears on doorbell wake.
    pub client_waiting: AtomicU32,
    /// Monotonic counter incremented whenever a listener receives a new incoming connection.
    pub accept_epoch: AtomicU64,
    /// Current count of established connections waiting for `TCP_ACCEPT`.
    pub accept_pending: AtomicU32,
    pub _pad0: [u32; 11],
    /// Bit `conn_id` is set while `conn_id` has unread RX bytes or has reached EOF.
    pub rx_ready: [AtomicU64; NET_READINESS_WORDS],
}

const _: () = {
    assert!(size_of::<NetReadinessPage>() <= 4096);
};

impl NetReadinessPage {
    /// Initializes a zeroed slab slot as a live [`NetReadinessPage`] (server side).
    #[inline]
    pub fn init(&self) {
        self.client_waiting.store(0, Ordering::Relaxed);
        self.accept_epoch.store(0, Ordering::Relaxed);
        self.accept_pending.store(0, Ordering::Relaxed);
        for w in &self.rx_ready {
            w.store(0, Ordering::Relaxed);
        }
        self.magic.store(NET_READINESS_MAGIC, Ordering::Release);
    }

    /// Publishes updated RX readiness words and pending accept count without touching
    /// `client_waiting` (used when clearing bits or refreshing the currently-serviced client's
    /// readiness page before committing its CQE).
    #[inline]
    pub fn publish(&self, rx_words: &[u64; NET_READINESS_WORDS], accept_pending: u32) {
        for (dst, &val) in self.rx_ready.iter().zip(rx_words.iter()) {
            dst.store(val, Ordering::Release);
        }
        let prev_accept = self.accept_pending.swap(accept_pending, Ordering::Release);
        if accept_pending > prev_accept {
            self.accept_epoch.fetch_add(1, Ordering::Release);
        }
    }

    /// Sets whether this client has a pending incoming TCP connection ready for `TCP_ACCEPT`,
    /// incrementing `accept_epoch` on a `false -> true` transition.
    #[inline]
    pub fn set_accept_ready(&self, ready: bool) {
        let next = u32::from(ready);
        let prev = self.accept_pending.swap(next, Ordering::Release);
        if next > prev {
            self.accept_epoch.fetch_add(1, Ordering::Release);
        }
    }

    /// Returns the current count of pending incoming TCP connections published to this client.
    #[inline]
    pub fn accept_pending_count(&self) -> u32 {
        self.accept_pending.load(Ordering::Acquire)
    }

    /// Publishes updated RX readiness words and accept count (server side).
    /// Returns `true` if the client was armed in `client_waiting` and needs a doorbell wakeup.
    #[inline]
    pub fn publish_and_needs_wake(&self, rx_words: &[u64; NET_READINESS_WORDS], accept_pending: u32) -> bool {
        let mut any_ready = accept_pending > 0;
        for (dst, &val) in self.rx_ready.iter().zip(rx_words.iter()) {
            dst.store(val, Ordering::Release);
            if val != 0 {
                any_ready = true;
            }
        }
        let prev_accept = self.accept_pending.swap(accept_pending, Ordering::Release);
        if accept_pending > prev_accept {
            self.accept_epoch.fetch_add(1, Ordering::Release);
        }
        if !any_ready {
            return false;
        }
        fence(Ordering::SeqCst);
        self.client_waiting.swap(0, Ordering::SeqCst) != 0
    }

    /// Returns `true` if `magic == NET_READINESS_MAGIC`.
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.magic.load(Ordering::Acquire) == NET_READINESS_MAGIC
    }

    /// Lock-free check whether `conn_id` has RX data or EOF ready.
    /// Conservatively returns `true` for `conn_id >= 1024`.
    #[inline]
    pub fn is_rx_ready(&self, conn_id: u32) -> bool {
        let word = (conn_id as usize) / 64;
        if word >= NET_READINESS_WORDS {
            return true;
        }
        let mask = 1u64 << ((conn_id as usize) % 64);
        (self.rx_ready[word].load(Ordering::Acquire) & mask) != 0
    }

    /// Lock-free check whether any listener has a pending accept.
    #[inline]
    pub fn is_accept_ready(&self) -> bool {
        self.accept_pending.load(Ordering::Acquire) > 0
    }

    /// Arms `client_waiting = 1` with a SeqCst fence so the caller can perform a Dekker
    /// re-check of `is_rx_ready` / `is_accept_ready` before parking in `OP_WAIT_ANY`.
    #[inline]
    pub fn arm_wait(&self) {
        self.client_waiting.store(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }

    /// Disarms `client_waiting` after waking up.
    #[inline]
    pub fn disarm_wait(&self) {
        self.client_waiting.store(0, Ordering::Release);
    }
}

/// Identifies which `net-svc` channel owns a listener subscription or TCP connection.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClientKey {
    /// Legacy supervisor (`init`) proxy ring.
    Supervisor,
    /// Direct multi-client SPSC ring slot (`0..MAX_NET_CLIENTS`).
    Direct(usize),
}

/// Established incoming TCP connection routed to a single subscribed client ring.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingAccept {
    pub port: u16,
    pub conn_id: usize,
    pub peer_ip: [u8; 4],
    pub peer_port: u16,
}

/// Cleanup actions returned when a client detaches from [`NetAcceptRouter`].
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DetachCleanup {
    /// Unaccepted `conn_id`s that had no remaining subscriber on their port and must be closed.
    pub orphaned_conns: Vec<usize>,
    /// Listening ports whose subscriber list became empty and can be unlistened in `NetStack`.
    pub empty_ports: Vec<u16>,
    /// Remaining clients that inherited reassigned pending accepts.
    pub reassigned_clients: Vec<ClientKey>,
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Default)]
struct ListenerShard {
    subscribers: Vec<ClientKey>,
    rr_cursor: usize,
}

#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
struct ClientRoutingState {
    pending_accepts: VecDeque<PendingAccept>,
    /// Bitmask of TCP `conn_id`s (`< 1,024`) owned by this client channel.
    owner_mask: [u64; NET_READINESS_WORDS],
    /// Last RX readiness words published to this client's `NetReadinessPage`.
    last_published_rx: [u64; NET_READINESS_WORDS],
    /// Last `accept_pending` count published to this client's `NetReadinessPage`.
    last_published_accept: u32,
}

#[cfg(feature = "alloc")]
impl ClientRoutingState {
    fn new() -> Self {
        Self {
            pending_accepts: VecDeque::new(),
            owner_mask: [0u64; NET_READINESS_WORDS],
            last_published_rx: [0u64; NET_READINESS_WORDS],
            last_published_accept: 0,
        }
    }

    fn reset(&mut self) {
        self.pending_accepts.clear();
        self.owner_mask = [0u64; NET_READINESS_WORDS];
        self.last_published_rx = [0u64; NET_READINESS_WORDS];
        self.last_published_accept = 0;
    }

    #[inline]
    fn set_owned_bit(&mut self, conn_id: usize, owned: bool) {
        let word = conn_id / 64;
        if word >= NET_READINESS_WORDS {
            return;
        }
        let mask = 1u64 << (conn_id % 64);
        if owned {
            self.owner_mask[word] |= mask;
        } else {
            self.owner_mask[word] &= !mask;
        }
    }
}

/// `SO_REUSEPORT`-style sharded accept and per-connection ownership router for `net-svc`.
///
/// Tracks per-port listener subscriber rings, distributes incoming TCP connections
/// round-robin to exactly one subscriber's `pending_accepts` queue, tracks `conn_owner`,
/// and isolates both `accept_pending` and `rx_ready` bits per `NetReadinessPage` so idle
/// worker rings experience zero thundering-herd wakeups.
#[cfg(feature = "alloc")]
pub struct NetAcceptRouter {
    shards: BTreeMap<u16, ListenerShard>,
    supervisor: ClientRoutingState,
    direct: [ClientRoutingState; MAX_NET_CLIENTS],
    conn_owner: Vec<Option<ClientKey>>,
    dirty: bool,
}

#[cfg(feature = "alloc")]
impl Default for NetAcceptRouter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "alloc")]
impl NetAcceptRouter {
    /// Creates an empty [`NetAcceptRouter`].
    pub fn new() -> Self {
        Self {
            shards: BTreeMap::new(),
            supervisor: ClientRoutingState::new(),
            direct: core::array::from_fn(|_| ClientRoutingState::new()),
            conn_owner: Vec::new(),
            dirty: false,
        }
    }

    #[inline]
    fn client_state(&self, client: ClientKey) -> Option<&ClientRoutingState> {
        match client {
            ClientKey::Supervisor => Some(&self.supervisor),
            ClientKey::Direct(idx) => self.direct.get(idx),
        }
    }

    #[inline]
    fn client_state_mut(&mut self, client: ClientKey) -> Option<&mut ClientRoutingState> {
        match client {
            ClientKey::Supervisor => Some(&mut self.supervisor),
            ClientKey::Direct(idx) => self.direct.get_mut(idx),
        }
    }

    /// Resets per-slot routing state when a direct client attaches to `slot_idx`.
    pub fn reset_direct_client(&mut self, slot_idx: usize) {
        if let Some(st) = self.direct.get_mut(slot_idx) {
            st.reset();
        }
    }

    /// Subscribes `client` to passively accept incoming connections on `port` (idempotent).
    pub fn subscribe(&mut self, port: u16, client: ClientKey) {
        if let ClientKey::Direct(idx) = client
            && idx >= MAX_NET_CLIENTS
        {
            return;
        }
        let shard = self.shards.entry(port).or_default();
        if !shard.subscribers.contains(&client) {
            shard.subscribers.push(client);
        }
    }

    /// Returns `true` if `client` is subscribed to `port`.
    #[inline]
    pub fn is_subscribed(&self, port: u16, client: ClientKey) -> bool {
        self.shards
            .get(&port)
            .is_some_and(|s| s.subscribers.contains(&client))
    }

    /// Returns the number of active subscribers for `port`.
    #[inline]
    pub fn subscriber_count(&self, port: u16) -> usize {
        self.shards.get(&port).map_or(0, |s| s.subscribers.len())
    }

    /// Selects the next subscriber for `port` in round-robin order without mutating pending queues.
    pub fn pick_subscriber(&mut self, port: u16) -> Option<ClientKey> {
        let shard = self.shards.get_mut(&port)?;
        if shard.subscribers.is_empty() {
            return None;
        }
        let idx = shard.rr_cursor % shard.subscribers.len();
        let chosen = shard.subscribers[idx];
        shard.rr_cursor = shard.rr_cursor.wrapping_add(1);
        Some(chosen)
    }

    /// Returns the number of currently owned TCP connections attributed to `client`.
    pub fn owned_conn_count(&self, client: ClientKey) -> usize {
        let mut count = self.client_state(client).map_or(0, |st| {
            st.owner_mask
                .iter()
                .map(|w| w.count_ones() as usize)
                .sum::<usize>()
        });
        let bitmap_cap = NET_READINESS_WORDS * 64;
        if self.conn_owner.len() > bitmap_cap {
            count += self.conn_owner[bitmap_cap..]
                .iter()
                .filter(|slot| **slot == Some(client))
                .count();
        }
        count
    }

    /// Assigns ownership of `conn_id` exclusively to `owner`.
    pub fn set_conn_owner(&mut self, conn_id: usize, owner: ClientKey) {
        if let ClientKey::Direct(idx) = owner
            && idx >= MAX_NET_CLIENTS
        {
            return;
        }
        if let Some(prev) = self.conn_owner.get(conn_id).copied().flatten() {
            if prev == owner {
                return;
            }
            if let Some(prev_st) = self.client_state_mut(prev) {
                prev_st.set_owned_bit(conn_id, false);
            }
        }
        if self.conn_owner.len() <= conn_id {
            self.conn_owner.resize(conn_id + 1, None);
        }
        self.conn_owner[conn_id] = Some(owner);
        if let Some(st) = self.client_state_mut(owner) {
            st.set_owned_bit(conn_id, true);
        }
        self.dirty = true;
    }

    /// Clears ownership of `conn_id` (e.g., on `TCP_CLOSE`).
    pub fn clear_conn_owner(&mut self, conn_id: usize) {
        let Some(slot) = self.conn_owner.get_mut(conn_id) else {
            return;
        };
        if let Some(prev) = slot.take() {
            if let Some(prev_st) = self.client_state_mut(prev) {
                prev_st.set_owned_bit(conn_id, false);
            }
            self.dirty = true;
        }
    }

    /// Returns the current owner of `conn_id`, if any.
    #[inline]
    pub fn conn_owner(&self, conn_id: usize) -> Option<ClientKey> {
        self.conn_owner.get(conn_id).copied().flatten()
    }

    /// Distributes a newly established incoming connection to exactly one subscriber of
    /// `accepted.port` in round-robin order, queueing it only on that subscriber and
    /// assigning `conn_owner[conn_id] = subscriber`.
    ///
    /// Returns `None` if `accepted.port` has no active subscribers.
    pub fn distribute_accept(&mut self, accepted: PendingAccept) -> Option<ClientKey> {
        let target = {
            let shard = self.shards.get_mut(&accepted.port)?;
            if shard.subscribers.is_empty() {
                return None;
            }
            let idx = shard.rr_cursor % shard.subscribers.len();
            let chosen = shard.subscribers[idx];
            shard.rr_cursor = shard.rr_cursor.wrapping_add(1);
            chosen
        };
        if let Some(st) = self.client_state_mut(target) {
            st.pending_accepts.push_back(accepted);
        }
        self.set_conn_owner(accepted.conn_id, target);
        self.dirty = true;
        Some(target)
    }

    /// Pops the oldest pending accept for `port` assigned to `client`.
    pub fn pop_pending_accept(&mut self, client: ClientKey, port: u16) -> Option<PendingAccept> {
        let st = self.client_state_mut(client)?;
        let pos = st.pending_accepts.iter().position(|a| a.port == port)?;
        let item = st.pending_accepts.remove(pos)?;
        self.dirty = true;
        Some(item)
    }

    /// Returns the number of pending accepts queued exclusively for `client`.
    #[inline]
    pub fn pending_accept_count(&self, client: ClientKey) -> u32 {
        self.client_state(client)
            .map_or(0, |st| st.pending_accepts.len() as u32)
    }

    /// Returns and clears whether any routing/ownership/pending-accept state changed.
    #[inline]
    pub fn take_dirty(&mut self) -> bool {
        let d = self.dirty;
        self.dirty = false;
        d
    }

    /// Computes the isolated RX readiness bitmap for `client` by masking `global_rx`
    /// with the exact set of connections owned by `client`.
    #[inline]
    pub fn client_rx_ready(
        &self,
        client: ClientKey,
        global_rx: &[u64; NET_READINESS_WORDS],
    ) -> [u64; NET_READINESS_WORDS] {
        let mut out = [0u64; NET_READINESS_WORDS];
        if let Some(st) = self.client_state(client) {
            for w in 0..NET_READINESS_WORDS {
                out[w] = global_rx[w] & st.owner_mask[w];
            }
        }
        out
    }

    /// Publishes isolated `(rx_ready, accept_pending)` state to `client`'s [`NetReadinessPage`].
    ///
    /// Performs zero writes to `page` when `client`'s readiness has not changed since the last
    /// publish. Returns `true` iff `allow_wake` is set, `client` gained new readiness, and
    /// `client` was armed in `client_waiting` (requiring a doorbell wakeup).
    pub fn sync_client_readiness(
        &mut self,
        client: ClientKey,
        global_rx: &[u64; NET_READINESS_WORDS],
        page: &NetReadinessPage,
        allow_wake: bool,
    ) -> bool {
        let Some(st) = self.client_state_mut(client) else {
            return false;
        };
        let mut client_rx = [0u64; NET_READINESS_WORDS];
        let mut gained_rx = false;
        let mut rx_changed = false;
        for w in 0..NET_READINESS_WORDS {
            let val = global_rx[w] & st.owner_mask[w];
            client_rx[w] = val;
            if val != st.last_published_rx[w] {
                rx_changed = true;
                if (val & !st.last_published_rx[w]) != 0 {
                    gained_rx = true;
                }
            }
        }
        let client_accept = st.pending_accepts.len() as u32;
        let accept_changed = client_accept != st.last_published_accept;
        if !rx_changed && !accept_changed {
            return false;
        }
        let gained_accept = client_accept > st.last_published_accept;
        st.last_published_rx = client_rx;
        st.last_published_accept = client_accept;

        if allow_wake && (gained_rx || gained_accept) {
            page.publish_and_needs_wake(&client_rx, client_accept)
        } else {
            page.publish(&client_rx, client_accept);
            false
        }
    }

    /// Detaches `client` from all listener shards, reassigns any unaccepted connections in its
    /// `pending_accepts` queue to remaining subscribers on the same port (or returns them in
    /// `orphaned_conns` when no subscribers remain), clears all `conn_owner` references to
    /// `client`, and returns ports whose subscriber lists became empty.
    pub fn detach_client(&mut self, client: ClientKey) -> DetachCleanup {
        let mut cleanup = DetachCleanup::default();

        for (&port, shard) in &mut self.shards {
            if let Some(pos) = shard.subscribers.iter().position(|&c| c == client) {
                let old_len = shard.subscribers.len();
                let cur = shard.rr_cursor % old_len;
                shard.subscribers.remove(pos);
                let new_len = shard.subscribers.len();
                if new_len == 0 {
                    shard.rr_cursor = 0;
                    cleanup.empty_ports.push(port);
                } else if pos < cur {
                    shard.rr_cursor = (cur - 1) % new_len;
                } else {
                    shard.rr_cursor = cur % new_len;
                }
            }
        }
        for &port in &cleanup.empty_ports {
            self.shards.remove(&port);
        }

        let drained: Vec<PendingAccept> = self
            .client_state_mut(client)
            .map(|st| st.pending_accepts.drain(..).collect())
            .unwrap_or_default();

        for pending in drained {
            if let Some(new_owner) = self.distribute_accept(pending) {
                if !cleanup.reassigned_clients.contains(&new_owner) {
                    cleanup.reassigned_clients.push(new_owner);
                }
            } else {
                self.clear_conn_owner(pending.conn_id);
                cleanup.orphaned_conns.push(pending.conn_id);
            }
        }

        for slot in &mut self.conn_owner {
            if *slot == Some(client) {
                *slot = None;
            }
        }
        if let Some(st) = self.client_state_mut(client) {
            st.reset();
        }
        self.dirty = true;
        cleanup
    }
}

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0x9E70_0000_0000_0000;

/// Wire opcodes for the Cairn out-of-process network service (`net-svc`, `cairn.net.v1`).
pub mod net_op {
    /// Query NIC configuration, link status, and hardware IOMMU kind.
    ///
    /// Server writes a 32-byte [`NetInfo`](super::NetInfo) into shared `BufferSlab`
    /// `(slab_slot, slab_gen, slot_idx, slab_offset)` and replies
    /// `Cqe::slab(ud, NET_INFO_SIZE as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const INFO: u16 = 1;

    /// Send an ICMP Echo Request to `dst_ip` (`args[0]` = BE `u32` IPv4), sequence
    /// `args[1] as u16`, with optional poll limit `args[2]` (`0` = service default).
    ///
    /// Completion: `Cqe::simple(ud, echoed_seq as i64, 0)`.
    pub const PING: u16 = 2;

    /// Resolve a UTF-8 hostname stored in shared `BufferSlab` (`len = hostname.len()`) via
    /// DNS over UDP port 53 (`args[0]` = optional DNS server BE `u32` IPv4, `0` = default).
    ///
    /// Completion: `Cqe::simple(ud, ipv4_be_u32 as i64, 0)` (or negative errno).
    pub const DNS_RESOLVE: u16 = 3;

    /// Perform an HTTP/1.0 or HTTPS (TLS 1.3) GET request for the UTF-8 URL stored in shared
    /// `BufferSlab` (`len = url.len()`).
    /// - `args[0]`: optional pre-resolved IPv4 (BE `u32`, `0` = resolve via DNS)
    /// - `args[1]`: flags (`HTTP_FLAG_TLS` bit 0, `HTTP_FLAG_INSECURE` bit 1)
    /// - `args[2]`: caller receive buffer capacity (`<= slab.slot_size()`)
    ///
    /// Server caches the full response body under transfer ID `sqe.user_data`, writes the first
    /// `min(total_bytes, args[2])` bytes into the same slab slot at offset 0, and replies
    /// `Cqe::slab(ud, written_bytes as i64, 0, slab_slot, slab_gen, slot_idx, total_bytes as u32)`.
    /// Callers can stream remaining bytes beyond the first slab chunk via [`Self::HTTP_READ_CHUNK`].
    pub const HTTP_GET: u16 = 4;

    /// Begin passively listening for incoming TCP connections on local port `args[0] as u16`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const TCP_LISTEN: u16 = 5;

    /// Accept an established incoming TCP connection on listening port `args[0] as u16`,
    /// polling up to `args[1]` iterations (`0` = non-blocking check).
    ///
    /// Completion: `Cqe { user_data, result: conn_id as i64, flags: 0, aux32: peer_port as u32, aux64: peer_ip_be as u64 }`
    /// or `Cqe::simple(ud, ERR_AGAIN, 0)` when no connection is pending.
    pub const TCP_ACCEPT: u16 = 6;

    /// Send `sqe.len` bytes from shared `BufferSlab` over TCP connection `args[0] as u32`.
    ///
    /// Completion: `Cqe::slab(ud, sent_bytes as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const TCP_SEND: u16 = 7;

    /// Receive up to `sqe.len` bytes from TCP connection `args[0] as u32` into shared
    /// `BufferSlab`, polling up to `args[1]` iterations (`0` = non-blocking).
    ///
    /// Completion: `Cqe::slab(ud, recv_bytes as i64, 0, slab_slot, slab_gen, slot_idx, 0)`
    /// (`0` = clean peer EOF, `ERR_AGAIN`/`ERR_TIMEOUT` = no data ready yet).
    pub const TCP_RECV: u16 = 8;

    /// Initiate clean TCP `FIN|ACK` close on connection `args[0] as u32`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const TCP_CLOSE: u16 = 9;

    /// Send a UDP datagram of `sqe.len` bytes from shared `BufferSlab`:
    /// - `args[0]`: destination IPv4 (BE `u32`)
    /// - `args[1]`: `((src_port as u64) << 16) | (dst_port as u64)`
    ///
    /// Completion: `Cqe::slab(ud, sent_bytes as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const UDP_SEND: u16 = 10;

    /// Receive a UDP datagram addressed to `local_port` (`args[0] as u16`), polling up to
    /// `args[1]` iterations (`0` = non-blocking).
    ///
    /// Server writes an 8-byte [`UdpRecvHeader`](super::UdpRecvHeader) followed by the
    /// datagram payload into shared `BufferSlab` (up to `sqe.len` total bytes) and replies
    /// `Cqe::slab(ud, total_bytes as i64, 0, slab_slot, slab_gen, slot_idx, 0)`
    /// (or `ERR_AGAIN` in `result` if no datagram is pending).
    pub const UDP_RECV: u16 = 11;

    /// Open an outbound TCP connection to `(args[0] as u32 BE IPv4, args[1] as u16 port)`
    /// with optional poll limit `args[2]`.
    ///
    /// Completion: `Cqe::simple(ud, conn_id as i64, 0)`.
    pub const TCP_CONNECT: u16 = 12;

    /// Quiesce the VirtIO-Net device, unmap its hardware IOMMU DMA region, reply `OK`,
    /// emit [`NET_SVC_SHUTDOWN_MARKER`](super::NET_SVC_SHUTDOWN_MARKER), and park cleanly.
    pub const SHUTDOWN: u16 = 13;

    /// Read a subsequent chunk of the most recent cached [`Self::HTTP_GET`] response body into
    /// shared `BufferSlab` (`len <= slab.slot_size()`):
    /// - `args[0]`: transfer ID (the original `HTTP_GET` `sqe.user_data`, or `0` for latest)
    /// - `args[1]`: byte offset into the cached response body
    ///
    /// Server writes up to `sqe.len` bytes at `(slot_idx, slab_offset)` and replies
    /// `Cqe::slab(ud, written_bytes as i64, 0, slab_slot, slab_gen, slot_idx, total_bytes as u32)`.
    pub const HTTP_READ_CHUNK: u16 = 14;

    /// Supervisor-only: attach a direct multi-client SPSC ring on a capability `CapEndpoint`
    /// transferred via `OP_CAP_SEND` escrow:
    /// - `cap_or_grant`: escrow `grant_id` (`u32`, non-zero) transferring the client `CapEndpoint`
    /// - `args[0]`: `slot_size` (`0` = default `NET_CLIENT_SLAB_SLOT_SIZE`)
    /// - `args[1]`: `escrow_seq_token: u64`
    ///
    /// Completion: `Cqe::simple(ud, client_slot as i64, 0)`.
    pub const ATTACH_CLIENT: u16 = 15;

    /// Supervisor-only: detach direct client slot `args[0]` from `net-svc`, unmapping its
    /// ring & revoking its peer doorbell.
    pub const DETACH_CLIENT: u16 = 16;

    /// Set or monotonically attenuate a client's [`NetPolicy`](super::NetPolicy).
    /// - Shared `BufferSlab` input: `NET_POLICY_WIRE_SIZE` (58) bytes encoded policy
    /// - `args[0]`: target client slot (`0..MAX_NET_CLIENTS` for supervisor, or `NET_POLICY_SELF`)
    /// - `args[1]`: optional flags (`NET_POLICY_FLAG_ATTENUATE` forces attenuation even for supervisor)
    ///
    /// Direct clients may only target `NET_POLICY_SELF` (or their own slot) and are ALWAYS
    /// strictly monotonically attenuated (they can never widen their policy).
    /// Completion: `Cqe::slab(ud, OK, 0, slab_slot, slab_gen, slot_idx, 0)` (or `ERR_PERM`).
    pub const SET_CLIENT_POLICY: u16 = 17;

    /// Query a client's active [`NetPolicy`](super::NetPolicy).
    /// - `args[0]`: target client slot (`0..MAX_NET_CLIENTS` for supervisor, or `NET_POLICY_SELF`)
    ///
    /// Server writes `NET_POLICY_WIRE_SIZE` bytes into shared `BufferSlab` and replies
    /// `Cqe::slab(ud, NET_POLICY_WIRE_SIZE as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const GET_CLIENT_POLICY: u16 = 18;

    /// Query local IPv6 interface configuration (EUI-64 link-local `fe80::...`, global/ULA
    /// address, and default router).
    ///
    /// Server writes a 56-byte [`NetIpv6Info`](super::NetIpv6Info) into shared `BufferSlab`
    /// and replies `Cqe::slab(ud, NET_IPV6_INFO_SIZE as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const IPV6_INFO: u16 = 19;

    /// Resolve a UTF-8 hostname stored in shared `BufferSlab` (`len = hostname.len()`) via
    /// DNS `QTYPE = AAAA` over UDP port 53 (`args[0]` = optional IPv4 DNS server BE `u32`,
    /// `0` = default).
    ///
    /// Server writes the 16-byte IPv6 address at `(slot_idx, 0)` in shared `BufferSlab`
    /// and replies `Cqe::slab(ud, 16, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const DNS_RESOLVE_AAAA: u16 = 20;

    /// Open an outbound IPv6 TCP connection:
    /// - `args[0]`: destination IPv6 bytes `0..8` (BE `u64`)
    /// - `args[1]`: destination IPv6 bytes `8..16` (BE `u64`)
    /// - `args[2]`: destination TCP port (`u16`)
    /// - `args[3]`: optional poll limit (`0` = service default)
    ///
    /// Completion: `Cqe::simple(ud, conn_id as i64, 0)`.
    pub const TCP_CONNECT_V6: u16 = 21;

    /// Begin passively listening for incoming IPv6 (or dual-stack) TCP connections:
    /// - `args[0]`: local port (`u16`)
    /// - `args[1]`: `v6_only` (`0` = dual-stack IPv4+IPv6, `1` = IPv6-only `IPV6_V6ONLY`)
    ///
    /// Completion: `Cqe::simple(ud, port as i64, 0)`.
    pub const TCP_LISTEN_V6: u16 = 22;

    /// Send an IPv6 UDP datagram of `sqe.len` bytes from shared `BufferSlab`:
    /// - `args[0]`: destination IPv6 bytes `0..8` (BE `u64`)
    /// - `args[1]`: destination IPv6 bytes `8..16` (BE `u64`)
    /// - `args[2]`: `((src_port as u64) << 16) | (dst_port as u64)`
    ///
    /// Completion: `Cqe::slab(ud, sent_bytes as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const UDP_SEND_V6: u16 = 23;

    /// Receive an IPv6 UDP datagram addressed to `local_port` (`args[0] as u16`), polling up to
    /// `args[1]` iterations (`0` = non-blocking).
    ///
    /// Server writes a 20-byte [`UdpRecvHeaderV6`](super::UdpRecvHeaderV6) followed by the
    /// datagram payload into shared `BufferSlab` and replies
    /// `Cqe::slab(ud, total_bytes as i64, 0, slab_slot, slab_gen, slot_idx, 0)` (or `ERR_AGAIN`).
    pub const UDP_RECV_V6: u16 = 24;

    /// Send an ICMPv6 Echo Request to `dst_ip`:
    /// - `args[0]`: destination IPv6 bytes `0..8` (BE `u64`)
    /// - `args[1]`: destination IPv6 bytes `8..16` (BE `u64`)
    /// - `args[2]`: Echo sequence (`u16`)
    /// - `args[3]`: optional poll limit (`0` = service default)
    ///
    /// Completion: `Cqe { user_data, result: rtt_us as i64, flags: 0, aux32: echoed_seq as u32, aux64: rtt_us }`.
    pub const PING6: u16 = 25;

    /// Accept an established incoming IPv6 (or dual-stack) TCP connection on `args[0] as u16`,
    /// polling up to `args[1]` iterations (`0` = non-blocking).
    ///
    /// Server writes a 20-byte peer descriptor (`[peer_ip: 16, peer_port: u16 LE, is_v6: u8, pad: u8]`)
    /// into shared `BufferSlab` and replies
    /// `Cqe::slab(ud, conn_id as i64, 0, slab_slot, slab_gen, slot_idx, peer_port as u32)`
    /// (or `ERR_AGAIN`).
    pub const TCP_ACCEPT_V6: u16 = 26;

    /// Supervisor-only: parse and apply a declarative `net.conf` document stored in shared
    /// `BufferSlab` (`len` UTF-8 bytes).
    ///
    /// Applies fallback IPv4 address/prefix/gateway, DNS server, hostname, and MTU; when
    /// `dhcp=true`, also attempts bounded DHCPv4 acquisition before falling back cleanly.
    /// Completion: `Cqe::slab(ud, OK, 0, slab_slot, slab_gen, slot_idx, 0)` (or `ERR_INVAL`/`ERR_PERM`).
    pub const LOAD_NET_CONF: u16 = 27;
}

// ============================================================================
// Declarative `net.conf` Schema, Parser & Formatter
// ============================================================================

/// Canonical `cairn-store` object name for declarative network configuration.
pub const NET_CONF_STORE_NAME: &str = "net.conf";

/// Canonical `cairn-store` `kind` tag for `net.conf`.
pub const NET_CONF_STORE_KIND: &str = "config";

/// Canonical `cairn-store` `role` tag for `net.conf`.
pub const NET_CONF_STORE_ROLE: &str = "network";

/// Canonical `cairn-store` `space` tag for `net.conf`.
pub const NET_CONF_STORE_SPACE: &str = "system";

/// Canonical `cairn-store` `schema` tag for `net.conf`.
pub const NET_CONF_STORE_SCHEMA: &str = "cairn.net.v1";

/// Minimum permitted IPv4 MTU (RFC 791).
pub const NET_CONF_MIN_MTU: u16 = 576;

/// Maximum permitted Ethernet/jumbo MTU.
pub const NET_CONF_MAX_MTU: u16 = 9000;

/// Maximum permitted `default_ping_count`.
pub const NET_CONF_MAX_PING_COUNT: u16 = 100;

/// Parse/validation error returned by [`NetConfig::parse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetConfError {
    /// 1-indexed source line where the error occurred.
    pub line: usize,
    /// Human-readable static explanation.
    pub reason: &'static str,
}

impl fmt::Display for NetConfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "net.conf:{}: {}", self.line, self.reason)
    }
}

/// Parses a strict dotted-quad IPv4 literal (`a.b.c.d`).
pub fn parse_ipv4_quad(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Converts an IPv4 CIDR prefix length (`0..=32`) to a 4-byte subnet mask.
#[inline]
pub const fn ipv4_prefix_to_mask(prefix: u8) -> [u8; 4] {
    if prefix == 0 {
        [0, 0, 0, 0]
    } else if prefix >= 32 {
        [255, 255, 255, 255]
    } else {
        (!0u32 << (32 - prefix)).to_be_bytes()
    }
}

/// Declarative network configuration parsed from `net.conf` in `cairn-store`
/// (`kind=config, role=network, space=system`).
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetConfig {
    pub interface: String,
    pub hostname: String,
    pub dhcp: bool,
    pub fallback_ip: [u8; 4],
    pub fallback_prefix: u8,
    pub fallback_gateway: [u8; 4],
    pub dns: [u8; 4],
    pub sntp_host: String,
    pub default_ping_ip: [u8; 4],
    pub default_ping_count: u16,
    pub mtu: u16,
}

#[cfg(feature = "alloc")]
impl Default for NetConfig {
    fn default() -> Self {
        Self {
            interface: String::from("eth0"),
            hostname: String::from("cairn"),
            dhcp: true,
            fallback_ip: [10, 0, 2, 15],
            fallback_prefix: 24,
            fallback_gateway: [10, 0, 2, 2],
            dns: [10, 0, 2, 3],
            sntp_host: String::from("pool.ntp.org"),
            default_ping_ip: [10, 0, 2, 2],
            default_ping_count: 3,
            mtu: 1500,
        }
    }
}

#[cfg(feature = "alloc")]
fn is_valid_conf_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(feature = "alloc")]
fn parse_conf_bool(s: &str) -> Option<bool> {
    match s {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(feature = "alloc")]
impl NetConfig {
    /// Returns the 4-byte IPv4 subnet mask corresponding to [`Self::fallback_prefix`].
    #[inline]
    pub const fn fallback_netmask(&self) -> [u8; 4] {
        ipv4_prefix_to_mask(self.fallback_prefix)
    }

    /// Parses a declarative `net.conf` document (`key=value` lines; `#` comments and blank
    /// lines are ignored). Omitted keys retain their sane [`Default`] values.
    pub fn parse(src: &str) -> Result<Self, NetConfError> {
        let mut cfg = Self::default();

        for (idx, raw_line) in src.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let effective = match trimmed.find(" #").or_else(|| trimmed.find("\t#")) {
                Some(pos) => trimmed[..pos].trim_end(),
                None => trimmed,
            };
            let (raw_k, raw_v) = effective.split_once('=').ok_or(NetConfError {
                line: line_no,
                reason: "expected key=value entry",
            })?;
            let k = raw_k.trim();
            let v = raw_v.trim();

            match k {
                "interface" => {
                    if !is_valid_conf_token(v, 32) {
                        return Err(NetConfError {
                            line: line_no,
                            reason: "invalid interface name",
                        });
                    }
                    cfg.interface = String::from(v);
                }
                "hostname" => {
                    if !is_valid_conf_token(v, 64) {
                        return Err(NetConfError {
                            line: line_no,
                            reason: "invalid hostname",
                        });
                    }
                    cfg.hostname = String::from(v);
                }
                "dhcp" => {
                    cfg.dhcp = parse_conf_bool(v).ok_or(NetConfError {
                        line: line_no,
                        reason: "invalid boolean for dhcp",
                    })?;
                }
                "fallback_ip" => {
                    cfg.fallback_ip = parse_ipv4_quad(v).ok_or(NetConfError {
                        line: line_no,
                        reason: "invalid IPv4 address for fallback_ip",
                    })?;
                }
                "fallback_prefix" => {
                    let prefix = v.parse::<u8>().ok().filter(|&p| p <= 32).ok_or(NetConfError {
                        line: line_no,
                        reason: "invalid CIDR prefix (expected 0..=32)",
                    })?;
                    cfg.fallback_prefix = prefix;
                }
                "fallback_gateway" => {
                    cfg.fallback_gateway = parse_ipv4_quad(v).ok_or(NetConfError {
                        line: line_no,
                        reason: "invalid IPv4 address for fallback_gateway",
                    })?;
                }
                "dns" => {
                    cfg.dns = parse_ipv4_quad(v).ok_or(NetConfError {
                        line: line_no,
                        reason: "invalid IPv4 address for dns",
                    })?;
                }
                "sntp_host" => {
                    if !is_valid_conf_token(v, 253) {
                        return Err(NetConfError {
                            line: line_no,
                            reason: "invalid sntp_host",
                        });
                    }
                    cfg.sntp_host = String::from(v);
                }
                "default_ping_ip" => {
                    cfg.default_ping_ip = parse_ipv4_quad(v).ok_or(NetConfError {
                        line: line_no,
                        reason: "invalid IPv4 address for default_ping_ip",
                    })?;
                }
                "default_ping_count" => {
                    let count = v
                        .parse::<u16>()
                        .ok()
                        .filter(|&c| (1..=NET_CONF_MAX_PING_COUNT).contains(&c))
                        .ok_or(NetConfError {
                            line: line_no,
                            reason: "invalid default_ping_count (expected 1..=100)",
                        })?;
                    cfg.default_ping_count = count;
                }
                "mtu" => {
                    let mtu = v
                        .parse::<u16>()
                        .ok()
                        .filter(|&m| (NET_CONF_MIN_MTU..=NET_CONF_MAX_MTU).contains(&m))
                        .ok_or(NetConfError {
                            line: line_no,
                            reason: "invalid mtu (expected 576..=9000)",
                        })?;
                    cfg.mtu = mtu;
                }
                _ => {
                    return Err(NetConfError {
                        line: line_no,
                        reason: "unknown net.conf key",
                    });
                }
            }
        }

        Ok(cfg)
    }

    /// Formats this configuration into canonical `net.conf` text.
    pub fn format_conf(&self) -> String {
        format!(
            "# Cairn OS declarative network configuration (`net.conf`).\n\
             interface={}\n\
             hostname={}\n\
             dhcp={}\n\
             fallback_ip={}.{}.{}.{}\n\
             fallback_prefix={}\n\
             fallback_gateway={}.{}.{}.{}\n\
             dns={}.{}.{}.{}\n\
             sntp_host={}\n\
             default_ping_ip={}.{}.{}.{}\n\
             default_ping_count={}\n\
             mtu={}\n",
            self.interface,
            self.hostname,
            self.dhcp,
            self.fallback_ip[0],
            self.fallback_ip[1],
            self.fallback_ip[2],
            self.fallback_ip[3],
            self.fallback_prefix,
            self.fallback_gateway[0],
            self.fallback_gateway[1],
            self.fallback_gateway[2],
            self.fallback_gateway[3],
            self.dns[0],
            self.dns[1],
            self.dns[2],
            self.dns[3],
            self.sntp_host,
            self.default_ping_ip[0],
            self.default_ping_ip[1],
            self.default_ping_ip[2],
            self.default_ping_ip[3],
            self.default_ping_count,
            self.mtu,
        )
    }
}

/// Parses a declarative `net.conf` document into a [`NetConfig`].
#[cfg(feature = "alloc")]
#[inline]
pub fn parse_net_conf(src: &str) -> Result<NetConfig, NetConfError> {
    NetConfig::parse(src)
}

/// Formats a [`NetConfig`] into canonical `net.conf` text.
#[cfg(feature = "alloc")]
#[inline]
pub fn format_net_conf(cfg: &NetConfig) -> String {
    cfg.format_conf()
}

/// Bitmask type for per-client attenuated network capabilities ([`NetPolicy::flags`]).
pub type NetCap = u32;

/// Allow IPv4 network operations.
pub const NET_CAP_IPV4: u32 = 1 << 0;
/// Allow IPv6 network operations.
pub const NET_CAP_IPV6: u32 = 1 << 1;
/// Allow outbound TCP connections (`TCP_CONNECT`, `TCP_CONNECT_V6`).
pub const NET_CAP_TCP_CONNECT: u32 = 1 << 2;
/// Allow passive TCP listening (`TCP_LISTEN`, `TCP_LISTEN_V6`).
pub const NET_CAP_TCP_LISTEN: u32 = 1 << 3;
/// Allow UDP datagram send and receive (`UDP_SEND`, `UDP_RECV`, `UDP_SEND_V6`, `UDP_RECV_V6`).
pub const NET_CAP_UDP: u32 = 1 << 4;
/// Allow DNS resolution (`DNS_RESOLVE`, `DNS_RESOLVE_AAAA`).
pub const NET_CAP_DNS: u32 = 1 << 5;
/// Allow ICMP / ICMPv6 echo (`PING`, `PING6`).
pub const NET_CAP_ICMP: u32 = 1 << 6;
/// Allow HTTP / HTTPS client requests (`HTTP_GET`, `HTTP_READ_CHUNK`).
pub const NET_CAP_HTTP: u32 = 1 << 7;
/// Allow traffic targeting loopback addresses (`127.0.0.0/8`, `::1`).
pub const NET_CAP_RAW_LOOPBACK: u32 = 1 << 8;
/// Union of all defined network capability bits.
pub const NET_CAP_ALL: u32 = NET_CAP_IPV4
    | NET_CAP_IPV6
    | NET_CAP_TCP_CONNECT
    | NET_CAP_TCP_LISTEN
    | NET_CAP_UDP
    | NET_CAP_DNS
    | NET_CAP_ICMP
    | NET_CAP_HTTP
    | NET_CAP_RAW_LOOPBACK;

/// Target slot sentinel for [`net_op::SET_CLIENT_POLICY`] / [`net_op::GET_CLIENT_POLICY`]
/// referring to the calling client channel itself.
pub const NET_POLICY_SELF: u64 = u64::MAX;

/// Flag (`args[1]`) for supervisor [`net_op::SET_CLIENT_POLICY`] forcing monotonic
/// attenuation against the slot's existing policy instead of direct assignment.
pub const NET_POLICY_FLAG_ATTENUATE: u64 = 1 << 0;

/// Fixed wire size in bytes of an encoded [`NetPolicy`].
pub const NET_POLICY_WIRE_SIZE: usize = 58;

/// Fixed wire size in bytes of [`NetIpv6Info`].
pub const NET_IPV6_INFO_SIZE: usize = 56;

/// Fixed wire size in bytes of [`UdpRecvHeaderV6`].
pub const UDP_RECV_V6_HEADER_SIZE: usize = 20;

/// Fixed wire size in bytes of the peer record written by [`net_op::TCP_ACCEPT_V6`].
pub const TCP_ACCEPTED_V6_WIRE_SIZE: usize = 20;

#[inline]
const fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

#[inline]
const fn cidr_is_valid(entry: (u32, u8)) -> bool {
    entry.1 > 0 && entry.1 <= 32
}

#[inline]
const fn cidr_canonical(entry: (u32, u8)) -> (u32, u8) {
    let mask = ipv4_prefix_mask(entry.1);
    (entry.0 & mask, entry.1)
}

#[inline]
const fn cidr_matches(ip_be: u32, entry: (u32, u8)) -> bool {
    if !cidr_is_valid(entry) {
        return false;
    }
    let mask = ipv4_prefix_mask(entry.1);
    (ip_be & mask) == (entry.0 & mask)
}

#[inline]
const fn cidr_intersect(a: (u32, u8), b: (u32, u8)) -> Option<(u32, u8)> {
    if !cidr_is_valid(a) || !cidr_is_valid(b) {
        return None;
    }
    let min_len = if a.1 < b.1 { a.1 } else { b.1 };
    let common_mask = ipv4_prefix_mask(min_len);
    if (a.0 & common_mask) != (b.0 & common_mask) {
        return None;
    }
    let chosen = if a.1 >= b.1 { a } else { b };
    Some(cidr_canonical(chosen))
}

#[inline]
const fn cidr_contains(outer: (u32, u8), inner: (u32, u8)) -> bool {
    if !cidr_is_valid(outer) || !cidr_is_valid(inner) || outer.1 > inner.1 {
        return false;
    }
    let mask = ipv4_prefix_mask(outer.1);
    (outer.0 & mask) == (inner.0 & mask)
}

#[inline]
fn dedup_ports(src: &[u16; 8]) -> ([u16; 8], usize) {
    let mut out = [0u16; 8];
    let mut len = 0usize;
    for &p in src {
        if p == 0 {
            continue;
        }
        if !out[..len].contains(&p) {
            out[len] = p;
            len += 1;
        }
    }
    (out, len)
}

#[inline]
fn intersect_ports(a: &[u16; 8], b: &[u16; 8]) -> ([u16; 8], bool, bool) {
    let a_has = a.iter().any(|&p| p != 0);
    let b_has = b.iter().any(|&p| p != 0);
    match (a_has, b_has) {
        (false, false) => ([0u16; 8], false, false),
        (false, true) => {
            let (ports, count) = dedup_ports(b);
            (ports, true, count == 0)
        }
        (true, false) => {
            let (ports, count) = dedup_ports(a);
            (ports, true, count == 0)
        }
        (true, true) => {
            let mut out = [0u16; 8];
            let mut len = 0usize;
            for &p in a {
                if p != 0 && b.contains(&p) && !out[..len].contains(&p) {
                    out[len] = p;
                    len += 1;
                }
            }
            (out, true, len == 0)
        }
    }
}

#[inline]
fn push_cidr_dedup(out: &mut [(u32, u8); 4], len: &mut usize, cand: (u32, u8)) {
    if !cidr_is_valid(cand) {
        return;
    }
    let c = cidr_canonical(cand);
    // Skip if already covered by an existing broader or equal entry.
    for existing in &out[..*len] {
        if cidr_contains(*existing, c) {
            return;
        }
    }
    // Remove any existing entries strictly narrower than `c`.
    let mut i = 0;
    while i < *len {
        if cidr_contains(c, out[i]) {
            let last = *len - 1;
            out[i] = out[last];
            out[last] = (0, 0);
            *len -= 1;
        } else {
            i += 1;
        }
    }
    if *len < 4 {
        out[*len] = c;
        *len += 1;
    }
}

#[inline]
fn intersect_cidrs(a: &[(u32, u8); 4], b: &[(u32, u8); 4]) -> ([(u32, u8); 4], bool) {
    let a_has = a.iter().any(|&c| c != (0, 0));
    let b_has = b.iter().any(|&c| c != (0, 0));
    let mut out = [(0u32, 0u8); 4];
    let mut len = 0usize;
    match (a_has, b_has) {
        (false, false) => (out, false),
        (false, true) => {
            for &c in b {
                push_cidr_dedup(&mut out, &mut len, c);
            }
            (out, len == 0)
        }
        (true, false) => {
            for &c in a {
                push_cidr_dedup(&mut out, &mut len, c);
            }
            (out, len == 0)
        }
        (true, true) => {
            for &ca in a {
                if !cidr_is_valid(ca) {
                    continue;
                }
                for &cb in b {
                    if let Some(inter) = cidr_intersect(ca, cb) {
                        push_cidr_dedup(&mut out, &mut len, inter);
                    }
                }
            }
            (out, len == 0)
        }
    }
}

/// Compact wire-serializable per-client attenuated network capability policy enforced by
/// `net-svc` on every client RPC (`cairn.net.v1`).
///
/// Capabilities are strictly monotonic under [`NetPolicy::attenuate`]: a child or self-attenuating
/// client can only restrict flags, ports, IPv4 CIDRs, and socket quotas — never widen them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetPolicy {
    /// Allowed operation bitmask (`NET_CAP_*`).
    pub flags: NetCap,
    /// Optional outbound destination port allowlist for TCP connect / UDP / HTTP.
    /// All-zero means any port is allowed (when the corresponding `flags` bit is set).
    pub allow_connect_ports: [u16; 8],
    /// Optional local bind/listen port allowlist for `TCP_LISTEN` / `TCP_LISTEN_V6`.
    /// All-zero means any port is allowed (when `NET_CAP_TCP_LISTEN` is set).
    pub allow_bind_ports: [u16; 8],
    /// Optional IPv4 destination `(ip_be, prefix_len)` CIDR allowlist (`prefix_len` in `1..=32`).
    /// All `(0, 0)` means any IPv4 address is allowed (when `NET_CAP_IPV4` is set).
    pub allow_cidrs_v4: [(u32, u8); 4],
    /// Optional maximum concurrent active sockets for this client (`0` = service default).
    pub max_sockets: u16,
}

impl Default for NetPolicy {
    fn default() -> Self {
        Self::full()
    }
}

impl NetPolicy {
    /// Unrestricted network policy granting all [`NET_CAP_ALL`] capabilities with no port,
    /// CIDR, or socket count restrictions.
    #[inline]
    pub const fn full() -> Self {
        Self {
            flags: NET_CAP_ALL,
            allow_connect_ports: [0; 8],
            allow_bind_ports: [0; 8],
            allow_cidrs_v4: [(0, 0); 4],
            max_sockets: 0,
        }
    }

    /// Empty deny-all network policy granting zero capabilities.
    #[inline]
    pub const fn none() -> Self {
        Self {
            flags: 0,
            allow_connect_ports: [0; 8],
            allow_bind_ports: [0; 8],
            allow_cidrs_v4: [(0, 0); 4],
            max_sockets: 0,
        }
    }

    /// Least-privilege HTTP/HTTPS server policy: allows dual-stack passive `TCP_LISTEN`
    /// strictly on `ports` (up to 8 non-zero ports; empty slice allows any bind port) with
    /// zero outbound connect, UDP, DNS, ICMP, HTTP client, or raw loopback rights.
    pub fn http_server(ports: &[u16]) -> Self {
        let mut allow_bind_ports = [0u16; 8];
        let mut idx = 0usize;
        for &p in ports {
            if p != 0 && idx < allow_bind_ports.len() && !allow_bind_ports[..idx].contains(&p) {
                allow_bind_ports[idx] = p;
                idx += 1;
            }
        }
        Self {
            flags: NET_CAP_IPV4 | NET_CAP_IPV6 | NET_CAP_TCP_LISTEN,
            allow_connect_ports: [0; 8],
            allow_bind_ports,
            allow_cidrs_v4: [(0, 0); 4],
            max_sockets: 0,
        }
    }

    /// Least-privilege outbound HTTPS-only client policy: allows dual-stack DNS resolution
    /// and outbound TCP/HTTPS strictly to destination port `443` (excluding loopback SSRF,
    /// passive listeners, raw UDP, and ICMP).
    #[inline]
    pub const fn outbound_https_only() -> Self {
        Self {
            flags: NET_CAP_IPV4 | NET_CAP_IPV6 | NET_CAP_TCP_CONNECT | NET_CAP_DNS | NET_CAP_HTTP,
            allow_connect_ports: [443, 0, 0, 0, 0, 0, 0, 0],
            allow_bind_ports: [0; 8],
            allow_cidrs_v4: [(0, 0); 4],
            max_sockets: 0,
        }
    }

    /// Strictly monotonic capability attenuation (`self ∩ mask`).
    ///
    /// Guarantees that for every network operation `op`,
    /// `self.attenuate(mask).allows(op) => self.allows(op) && mask.allows(op)`.
    /// Empty port or CIDR intersections fail closed by clearing the corresponding capability bits.
    pub fn attenuate(&self, mask: &NetPolicy) -> NetPolicy {
        let mut flags = (self.flags & mask.flags) & NET_CAP_ALL;

        let (allow_connect_ports, _, connect_empty) =
            intersect_ports(&self.allow_connect_ports, &mask.allow_connect_ports);
        if connect_empty {
            flags &= !(NET_CAP_TCP_CONNECT | NET_CAP_UDP | NET_CAP_HTTP);
        }

        let (allow_bind_ports, _, bind_empty) =
            intersect_ports(&self.allow_bind_ports, &mask.allow_bind_ports);
        if bind_empty {
            flags &= !NET_CAP_TCP_LISTEN;
        }

        let (allow_cidrs_v4, cidr_empty) =
            intersect_cidrs(&self.allow_cidrs_v4, &mask.allow_cidrs_v4);
        if cidr_empty {
            flags &= !NET_CAP_IPV4;
        }

        let max_sockets = match (self.max_sockets, mask.max_sockets) {
            (0, m) => m,
            (p, 0) => p,
            (p, m) => p.min(m),
        };

        NetPolicy {
            flags,
            allow_connect_ports,
            allow_bind_ports,
            allow_cidrs_v4,
            max_sockets,
        }
    }

    #[inline]
    fn allows_connect_port(&self, port: u16) -> bool {
        let restricted = self.allow_connect_ports.iter().any(|&p| p != 0);
        if !restricted {
            true
        } else {
            port != 0 && self.allow_connect_ports.contains(&port)
        }
    }

    /// Returns `true` if this policy permits targeting IPv4 address `ip` (checking `NET_CAP_IPV4`,
    /// `NET_CAP_RAW_LOOPBACK` for `127.0.0.0/8`, and `allow_cidrs_v4`).
    #[inline]
    pub fn allows_ipv4_addr(&self, ip: [u8; 4]) -> bool {
        if (self.flags & NET_CAP_IPV4) == 0 {
            return false;
        }
        if ip[0] == 127 && (self.flags & NET_CAP_RAW_LOOPBACK) == 0 {
            return false;
        }
        let has_cidrs = self.allow_cidrs_v4.iter().any(|&c| c != (0, 0));
        if !has_cidrs {
            return true;
        }
        let ip_be = u32::from_be_bytes(ip);
        self.allow_cidrs_v4
            .iter()
            .any(|&entry| cidr_matches(ip_be, entry))
    }

    /// Returns `true` if this policy permits targeting IPv6 address `ip` (checking `NET_CAP_IPV6`
    /// and `NET_CAP_RAW_LOOPBACK` for `::1`).
    #[inline]
    pub fn allows_ipv6_addr(&self, ip: [u8; 16]) -> bool {
        if (self.flags & NET_CAP_IPV6) == 0 {
            return false;
        }
        const V6_LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        if ip == V6_LOOPBACK && (self.flags & NET_CAP_RAW_LOOPBACK) == 0 {
            return false;
        }
        true
    }

    /// Returns `true` if this policy allows outbound IPv4 TCP connection to `(ip, port)`.
    #[inline]
    pub fn allows_connect_v4(&self, ip: [u8; 4], port: u16) -> bool {
        (self.flags & NET_CAP_TCP_CONNECT) != 0
            && self.allows_ipv4_addr(ip)
            && self.allows_connect_port(port)
    }

    /// Returns `true` if this policy allows outbound IPv6 TCP connection to `(ip, port)`.
    #[inline]
    pub fn allows_connect_v6(&self, ip: [u8; 16], port: u16) -> bool {
        (self.flags & NET_CAP_TCP_CONNECT) != 0
            && self.allows_ipv6_addr(ip)
            && self.allows_connect_port(port)
    }

    /// Returns `true` if this policy allows passively listening on local TCP `port`.
    #[inline]
    pub fn allows_bind(&self, port: u16) -> bool {
        if (self.flags & NET_CAP_TCP_LISTEN) == 0 {
            return false;
        }
        let restricted = self.allow_bind_ports.iter().any(|&p| p != 0);
        if !restricted {
            true
        } else {
            port != 0 && self.allow_bind_ports.contains(&port)
        }
    }

    /// Returns `true` if this policy allows passive IPv4 TCP listening on `port`.
    #[inline]
    pub fn allows_bind_v4(&self, port: u16) -> bool {
        (self.flags & NET_CAP_IPV4) != 0 && self.allows_bind(port)
    }

    /// Returns `true` if this policy allows passive IPv6 TCP listening on `port`.
    #[inline]
    pub fn allows_bind_v6(&self, port: u16) -> bool {
        (self.flags & NET_CAP_IPV6) != 0 && self.allows_bind(port)
    }

    /// Returns `true` if this policy allows DNS resolution (`DNS_RESOLVE` / `DNS_RESOLVE_AAAA`).
    #[inline]
    pub fn allows_dns(&self) -> bool {
        (self.flags & NET_CAP_DNS) != 0
    }

    /// Returns `true` if this policy allows UDP traffic targeting `port`.
    #[inline]
    pub fn allows_udp(&self, port: u16) -> bool {
        (self.flags & NET_CAP_UDP) != 0 && self.allows_connect_port(port)
    }

    /// Returns `true` if this policy allows sending an IPv4 UDP datagram to `(ip, port)`.
    #[inline]
    pub fn allows_udp_v4(&self, ip: [u8; 4], port: u16) -> bool {
        self.allows_udp(port) && self.allows_ipv4_addr(ip)
    }

    /// Returns `true` if this policy allows sending an IPv6 UDP datagram to `(ip, port)`.
    #[inline]
    pub fn allows_udp_v6(&self, ip: [u8; 16], port: u16) -> bool {
        self.allows_udp(port) && self.allows_ipv6_addr(ip)
    }

    /// Returns `true` if this policy allows ICMPv4 echo (`PING`) to `ip`.
    #[inline]
    pub fn allows_icmp_v4(&self, ip: [u8; 4]) -> bool {
        (self.flags & NET_CAP_ICMP) != 0 && self.allows_ipv4_addr(ip)
    }

    /// Returns `true` if this policy allows ICMPv6 echo (`PING6`) to `ip`.
    #[inline]
    pub fn allows_icmp_v6(&self, ip: [u8; 16]) -> bool {
        (self.flags & NET_CAP_ICMP) != 0 && self.allows_ipv6_addr(ip)
    }

    /// Returns `true` if this policy allows HTTP/HTTPS requests to IPv4 `(ip, port)`.
    #[inline]
    pub fn allows_http_v4(&self, ip: [u8; 4], port: u16) -> bool {
        (self.flags & NET_CAP_HTTP) != 0 && self.allows_connect_v4(ip, port)
    }

    /// Returns `true` if this policy allows HTTP/HTTPS requests to IPv6 `(ip, port)`.
    #[inline]
    pub fn allows_http_v6(&self, ip: [u8; 16], port: u16) -> bool {
        (self.flags & NET_CAP_HTTP) != 0 && self.allows_connect_v6(ip, port)
    }

    /// Returns `true` if opening one more socket does not exceed `max_sockets`.
    #[inline]
    pub fn allows_socket_count(&self, current_active: usize) -> bool {
        self.max_sockets == 0 || current_active < (self.max_sockets as usize)
    }

    /// Encodes this [`NetPolicy`] into `dst` (requires at least [`NET_POLICY_WIRE_SIZE`] bytes).
    pub fn encode(&self, dst: &mut [u8]) -> Option<usize> {
        if dst.len() < NET_POLICY_WIRE_SIZE {
            return None;
        }
        let mut w = WireWriter::new(dst);
        if !w.write_u32(self.flags & NET_CAP_ALL) {
            return None;
        }
        for &p in &self.allow_connect_ports {
            if !w.write_u16(p) {
                return None;
            }
        }
        for &p in &self.allow_bind_ports {
            if !w.write_u16(p) {
                return None;
            }
        }
        for &(ip, prefix_len) in &self.allow_cidrs_v4 {
            if !w.write_u32(ip) || !w.write_u8(prefix_len) {
                return None;
            }
        }
        if !w.write_u16(self.max_sockets) {
            return None;
        }
        Some(w.finish())
    }

    /// Serializes this [`NetPolicy`] into a fixed 58-byte wire buffer.
    pub fn to_bytes(&self) -> [u8; NET_POLICY_WIRE_SIZE] {
        let mut buf = [0u8; NET_POLICY_WIRE_SIZE];
        let _ = self.encode(&mut buf);
        buf
    }

    /// Decodes a [`NetPolicy`] from a wire slice (`>= NET_POLICY_WIRE_SIZE` bytes).
    /// Rejects malformed CIDR entries (`prefix_len > 32` or non-zero IP with `prefix_len == 0`).
    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < NET_POLICY_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(src);
        let flags = r.read_u32()? & NET_CAP_ALL;
        let mut allow_connect_ports = [0u16; 8];
        for slot in &mut allow_connect_ports {
            *slot = r.read_u16()?;
        }
        let mut allow_bind_ports = [0u16; 8];
        for slot in &mut allow_bind_ports {
            *slot = r.read_u16()?;
        }
        let mut allow_cidrs_v4 = [(0u32, 0u8); 4];
        for slot in &mut allow_cidrs_v4 {
            let ip = r.read_u32()?;
            let prefix_len = r.read_u8()?;
            if prefix_len > 32 || (prefix_len == 0 && ip != 0) {
                return None;
            }
            *slot = if prefix_len == 0 {
                (0, 0)
            } else {
                cidr_canonical((ip, prefix_len))
            };
        }
        let max_sockets = r.read_u16()?;
        Some(Self {
            flags,
            allow_connect_ports,
            allow_bind_ports,
            allow_cidrs_v4,
            max_sockets,
        })
    }
}

/// Packs a 16-byte network-order IPv6 address into two big-endian `u64` words for `Sqe::args`.
#[inline]
pub const fn ipv6_to_u64_pair(ip: [u8; 16]) -> (u64, u64) {
    let hi = u64::from_be_bytes([ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7]]);
    let lo = u64::from_be_bytes([
        ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15],
    ]);
    (hi, lo)
}

/// Unpacks two big-endian `u64` words from `Sqe::args` back into a 16-byte IPv6 address.
#[inline]
pub const fn ipv6_from_u64_pair(hi: u64, lo: u64) -> [u8; 16] {
    let h = hi.to_be_bytes();
    let l = lo.to_be_bytes();
    [
        h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], l[0], l[1], l[2], l[3], l[4], l[5], l[6],
        l[7],
    ]
}

/// Fixed 56-byte IPv6 interface configuration record returned by [`net_op::IPV6_INFO`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetIpv6Info {
    /// Interface EUI-64 link-local IPv6 address (`fe80::...`).
    pub link_local: [u8; 16],
    /// Configured or SLAAC-learned global/ULA IPv6 address (valid when `has_global != 0`).
    pub global: [u8; 16],
    /// Default IPv6 router link-local address (valid when `has_router != 0`).
    pub router: [u8; 16],
    /// Default IPv6 router MAC address (valid when `has_router != 0`).
    pub router_mac: [u8; 6],
    /// Non-zero when `global` is present.
    pub has_global: u8,
    /// Non-zero when `router` and `router_mac` are present.
    pub has_router: u8,
}

const _: () = {
    assert!(size_of::<NetIpv6Info>() == NET_IPV6_INFO_SIZE);
};

impl NetIpv6Info {
    /// Serializes this [`NetIpv6Info`] into a 56-byte wire buffer.
    pub fn to_bytes(&self) -> [u8; NET_IPV6_INFO_SIZE] {
        let mut buf = [0u8; NET_IPV6_INFO_SIZE];
        buf[0..16].copy_from_slice(&self.link_local);
        buf[16..32].copy_from_slice(&self.global);
        buf[32..48].copy_from_slice(&self.router);
        buf[48..54].copy_from_slice(&self.router_mac);
        buf[54] = self.has_global;
        buf[55] = self.has_router;
        buf
    }

    /// Parses a [`NetIpv6Info`] from a 56-byte wire slice.
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < NET_IPV6_INFO_SIZE {
            return None;
        }
        let mut link_local = [0u8; 16];
        let mut global = [0u8; 16];
        let mut router = [0u8; 16];
        let mut router_mac = [0u8; 6];
        link_local.copy_from_slice(&buf[0..16]);
        global.copy_from_slice(&buf[16..32]);
        router.copy_from_slice(&buf[32..48]);
        router_mac.copy_from_slice(&buf[48..54]);
        Some(Self {
            link_local,
            global,
            router,
            router_mac,
            has_global: buf[54],
            has_router: buf[55],
        })
    }

    /// Returns the configured global/ULA IPv6 address if present.
    #[inline]
    pub const fn global_addr(&self) -> Option<[u8; 16]> {
        if self.has_global != 0 {
            Some(self.global)
        } else {
            None
        }
    }

    /// Returns the default IPv6 router `(address, mac)` if present.
    #[inline]
    pub const fn router_info(&self) -> Option<([u8; 16], [u8; 6])> {
        if self.has_router != 0 {
            Some((self.router, self.router_mac))
        } else {
            None
        }
    }
}

/// Accepted incoming IPv6 (or dual-stack) TCP connection metadata returned by
/// [`NetServiceClient::tcp_accept_v6`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpAcceptedV6 {
    pub conn_id: u32,
    pub peer_ip: [u8; 16],
    pub peer_port: u16,
    /// `true` for native IPv6 peers; `false` when an IPv4 peer was mapped into `::ffff:a.b.c.d`.
    pub is_v6: bool,
}

impl TcpAcceptedV6 {
    /// Encodes the 20-byte peer descriptor written into shared `BufferSlab` by [`net_op::TCP_ACCEPT_V6`].
    pub fn encode_peer(peer_ip: [u8; 16], peer_port: u16, is_v6: bool) -> [u8; TCP_ACCEPTED_V6_WIRE_SIZE] {
        let mut buf = [0u8; TCP_ACCEPTED_V6_WIRE_SIZE];
        buf[0..16].copy_from_slice(&peer_ip);
        buf[16..18].copy_from_slice(&peer_port.to_le_bytes());
        buf[18] = u8::from(is_v6);
        buf[19] = 0;
        buf
    }

    /// Decodes the 20-byte peer descriptor from shared `BufferSlab` alongside `conn_id`.
    pub fn decode_peer(conn_id: u32, buf: &[u8]) -> Option<Self> {
        if buf.len() < TCP_ACCEPTED_V6_WIRE_SIZE {
            return None;
        }
        let mut peer_ip = [0u8; 16];
        peer_ip.copy_from_slice(&buf[0..16]);
        let peer_port = u16::from_le_bytes([buf[16], buf[17]]);
        let is_v6 = match buf[18] {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Self {
            conn_id,
            peer_ip,
            peer_port,
            is_v6,
        })
    }
}

/// 20-byte wire header prepended to shared `BufferSlab` payload returned by [`net_op::UDP_RECV_V6`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpRecvHeaderV6 {
    pub src_ip: [u8; 16],
    pub src_port: u16,
    pub payload_len: u16,
}

const _: () = {
    assert!(size_of::<UdpRecvHeaderV6>() == UDP_RECV_V6_HEADER_SIZE);
};

impl UdpRecvHeaderV6 {
    pub fn to_bytes(&self) -> [u8; UDP_RECV_V6_HEADER_SIZE] {
        let mut buf = [0u8; UDP_RECV_V6_HEADER_SIZE];
        buf[0..16].copy_from_slice(&self.src_ip);
        buf[16..18].copy_from_slice(&self.src_port.to_le_bytes());
        buf[18..20].copy_from_slice(&self.payload_len.to_le_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < UDP_RECV_V6_HEADER_SIZE {
            return None;
        }
        let mut src_ip = [0u8; 16];
        src_ip.copy_from_slice(&buf[0..16]);
        let src_port = u16::from_le_bytes([buf[16], buf[17]]);
        let payload_len = u16::from_le_bytes([buf[18], buf[19]]);
        Some(Self {
            src_ip,
            src_port,
            payload_len,
        })
    }
}

/// Fixed 32-byte NIC configuration and status record returned by [`net_op::INFO`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetInfo {
    pub mac: [u8; 6],
    pub link_up: u8,
    pub _reserved0: u8,
    pub ip: [u8; 4],
    pub mask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns: [u8; 4],
    pub iommu_kind: u32,
    pub _reserved1: u32,
}

const _: () = {
    assert!(size_of::<NetInfo>() == NET_INFO_SIZE);
};

impl NetInfo {
    /// Serializes this [`NetInfo`] into a 32-byte wire buffer.
    pub fn to_bytes(&self) -> [u8; NET_INFO_SIZE] {
        let mut buf = [0u8; NET_INFO_SIZE];
        buf[0..6].copy_from_slice(&self.mac);
        buf[6] = self.link_up;
        buf[7] = self._reserved0;
        buf[8..12].copy_from_slice(&self.ip);
        buf[12..16].copy_from_slice(&self.mask);
        buf[16..20].copy_from_slice(&self.gateway);
        buf[20..24].copy_from_slice(&self.dns);
        buf[24..28].copy_from_slice(&self.iommu_kind.to_le_bytes());
        buf[28..32].copy_from_slice(&self._reserved1.to_le_bytes());
        buf
    }

    /// Parses a [`NetInfo`] from a 32-byte wire slice.
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < NET_INFO_SIZE {
            return None;
        }
        let mut mac = [0u8; 6];
        let mut ip = [0u8; 4];
        let mut mask = [0u8; 4];
        let mut gateway = [0u8; 4];
        let mut dns = [0u8; 4];
        mac.copy_from_slice(&buf[0..6]);
        ip.copy_from_slice(&buf[8..12]);
        mask.copy_from_slice(&buf[12..16]);
        gateway.copy_from_slice(&buf[16..20]);
        dns.copy_from_slice(&buf[20..24]);
        let iommu_kind = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let _reserved1 = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
        Some(Self {
            mac,
            link_up: buf[6],
            _reserved0: buf[7],
            ip,
            mask,
            gateway,
            dns,
            iommu_kind,
            _reserved1,
        })
    }
}

/// Accepted incoming TCP connection metadata returned by [`NetServiceClient::tcp_accept`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpAccepted {
    pub conn_id: u32,
    pub peer_ip: [u8; 4],
    pub peer_port: u16,
}

/// 8-byte wire header prepended to shared `BufferSlab` payload returned by [`net_op::UDP_RECV`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpRecvHeader {
    pub src_ip: [u8; 4],
    pub src_port: u16,
    pub payload_len: u16,
}

const _: () = {
    assert!(size_of::<UdpRecvHeader>() == UDP_RECV_HEADER_SIZE);
};

impl UdpRecvHeader {
    pub fn to_bytes(&self) -> [u8; UDP_RECV_HEADER_SIZE] {
        let mut buf = [0u8; UDP_RECV_HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.src_ip);
        buf[4..6].copy_from_slice(&self.src_port.to_le_bytes());
        buf[6..8].copy_from_slice(&self.payload_len.to_le_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < UDP_RECV_HEADER_SIZE {
            return None;
        }
        let mut src_ip = [0u8; 4];
        src_ip.copy_from_slice(&buf[0..4]);
        let src_port = u16::from_le_bytes([buf[4], buf[5]]);
        let payload_len = u16::from_le_bytes([buf[6], buf[7]]);
        Some(Self {
            src_ip,
            src_port,
            payload_len,
        })
    }
}

/// High-bit tag applied to internal `OP_CAP_SEND` `user_data` values when attaching direct
/// multi-client `CapEndpoint` channels to `net-svc`.
const SYS_CAP_SEND_UD_TAG: u64 = 0x5E71_0000_0000_0000;

/// Client handle for an out-of-process Cairn network service (`net-svc`, `cairn.net.v1`).
pub struct NetServiceClient {
    rpc: RpcClient,
    endpoint: CapId,
}

impl NetServiceClient {
    /// Creates a new [`NetServiceClient`] over an established peer SPSC ring,
    /// shared `BufferSlab`, and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
            endpoint: CapId::INVALID,
        }
    }

    /// Associates a shared `CapEndpoint` capability with this client for supervisor-side
    /// direct client endpoint escrow transfers ([`Self::attach_client`]).
    #[inline]
    pub const fn with_endpoint(mut self, endpoint: CapId) -> Self {
        self.endpoint = endpoint;
        self
    }

    /// Returns a reference to the shared lock-free [`NetReadinessPage`] mapped in the
    /// reserved last `BufferSlab` slot (`slot_count - 1`), if initialized by `net-svc`.
    #[inline]
    pub fn readiness(&self) -> Option<&NetReadinessPage> {
        let count = self.rpc.slab().slot_count();
        if count < 2 || (self.rpc.slab().slot_size() as usize) < size_of::<NetReadinessPage>() {
            return None;
        }
        let slice = self
            .rpc
            .slab()
            .slot_slice(count - 1, 0, size_of::<NetReadinessPage>() as u32)?;
        // SAFETY: `BufferSlab` slots are page-aligned (>= 4096 bytes) and `NetReadinessPage`
        // contains only atomic fields with 64-byte alignment; `is_valid()` verifies initialization.
        let page = unsafe { &*(slice.as_ptr() as *const NetReadinessPage) };
        if page.is_valid() { Some(page) } else { None }
    }

    /// Returns a raw pointer to the shared [`NetReadinessPage`] (valid for the lifetime of the
    /// mapped direct client ring) so async executors can test socket readiness lock-free in L1
    /// cache without acquiring any client RPC lock.
    #[inline]
    pub fn readiness_ptr(&self) -> Option<*const NetReadinessPage> {
        self.readiness().map(|p| p as *const NetReadinessPage)
    }

    /// Queries NIC configuration, IPv4 parameters, link state, and hardware IOMMU kind.
    pub fn info(&mut self, sys: &mut SystemRing) -> Result<NetInfo, i64> {
        if self
            .rpc
            .slab()
            .validate_range(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                NET_INFO_SIZE as u32,
            )
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::INFO,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            NET_INFO_SIZE as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        if (cqe.result as usize) < NET_INFO_SIZE {
            return Err(errno::ERR_INVAL);
        }

        let mut buf = [0u8; NET_INFO_SIZE];
        if !self
            .rpc
            .slab()
            .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        NetInfo::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Sends an ICMP Echo Request to `dst_ip` and waits for the matching reply.
    pub fn ping(
        &mut self,
        sys: &mut SystemRing,
        dst_ip: [u8; 4],
        seq: u16,
        max_polls: u32,
    ) -> Result<u16, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::PING,
                user_data: ud,
                args: [u32::from_be_bytes(dst_ip) as u64, seq as u64, max_polls as u64, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u16)
        }
    }

    /// Resolves `hostname` to an IPv4 address via `net-svc` (RFC 1035 DNS over UDP port 53).
    ///
    /// Pass `dns_server = None` to use the service's default DNS forwarder (`10.0.2.3`).
    pub fn dns_resolve<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        hostname: &str,
        dns_server: Option<[u8; 4]>,
    ) -> Result<[u8; 4], i64> {
        let bytes = hostname.as_bytes();
        if bytes.is_empty() || bytes.len() > self.rpc.slab().slot_size() as usize {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, bytes)
        {
            return Err(errno::ERR_INVAL);
        }

        let server_be = dns_server.map(u32::from_be_bytes).unwrap_or(0) as u64;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::DNS_RESOLVE,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            bytes.len() as u32,
            [server_be, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok((cqe.result as u32).to_be_bytes())
    }

    /// Executes an HTTP/1.0 or HTTPS (TLS 1.3) GET request through `net-svc`, streaming
    /// multi-chunk responses (>4 KiB) via [`net_op::HTTP_READ_CHUNK`] up to `max_len` bytes.
    ///
    /// - `ip_override`: optional pre-resolved IPv4 address (`None` resolves via DNS).
    /// - `force_tls`: forces TLS 1.3 (`HTTP_FLAG_TLS`) even if `url` lacks an `https://` prefix.
    /// - `insecure`: sets `HTTP_FLAG_INSECURE` to opt out of strict TLS certificate verification
    ///   (defaults to strict WebPKI verification when `false`).
    #[cfg(feature = "alloc")]
    pub fn http_get_with_opts(
        &mut self,
        sys: &mut SystemRing,
        url: &str,
        ip_override: Option<[u8; 4]>,
        force_tls: bool,
        insecure: bool,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        let url_bytes = url.as_bytes();
        let slot_size = self.rpc.slab().slot_size() as usize;
        if url_bytes.is_empty() || url_bytes.len() > slot_size || max_len == 0 || slot_size == 0 {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, url_bytes)
        {
            return Err(errno::ERR_INVAL);
        }

        let first_cap = max_len.min(slot_size);
        let ip_arg = ip_override.map(u32::from_be_bytes).unwrap_or(0) as u64;
        let mut flags_arg = 0u64;
        if force_tls {
            flags_arg |= HTTP_FLAG_TLS;
        }
        if insecure {
            flags_arg |= HTTP_FLAG_INSECURE;
        }

        let xfer_id = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::HTTP_GET,
            xfer_id,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            url_bytes.len() as u32,
            [ip_arg, flags_arg, first_cap as u64, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;

        let first_n = (cqe.result as usize).min(first_cap);
        let total_len = (cqe.slab_extra() as usize).max(first_n);
        let target_len = total_len.min(max_len);

        let mut out = Vec::with_capacity(target_len);
        if first_n > 0 {
            out.resize(first_n, 0);
            if !self.rpc.slab().read_into(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                &mut out[..first_n],
            ) {
                return Err(errno::ERR_INVAL);
            }
        }

        while out.len() < target_len {
            let offset = out.len();
            let want = (target_len - offset).min(slot_size);
            if want == 0 {
                break;
            }
            let chunk_ud = self.rpc.next_user_data();
            let chunk_sqe = self.rpc.slab_sqe(
                net_op::HTTP_READ_CHUNK,
                chunk_ud,
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                want as u32,
                [xfer_id, offset as u64, 0, 0],
            );
            let chunk_cqe = self.rpc.submit_sqe(sys, chunk_sqe)?;
            if chunk_cqe.result < 0 {
                return Err(chunk_cqe.result);
            }
            self.rpc.verify_slab_cqe(&chunk_cqe, DEFAULT_IO_SLOT_IDX)?;

            let got = (chunk_cqe.result as usize).min(want);
            if got == 0 {
                break;
            }
            let start = out.len();
            out.resize(start + got, 0);
            if !self.rpc.slab().read_into(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                &mut out[start..start + got],
            ) {
                return Err(errno::ERR_INVAL);
            }
        }

        Ok(out)
    }

    /// Executes an HTTP/1.0 or HTTPS (TLS 1.3) GET request through `net-svc` (strict TLS
    /// verification by default), writing up to `out.len()` response bytes into `out` and
    /// returning the number of bytes written.
    pub fn http_get(
        &mut self,
        sys: &mut SystemRing,
        url: &str,
        resolved_ip: Option<[u8; 4]>,
        use_tls: bool,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.http_get_opts_into(sys, url, resolved_ip, use_tls, false, out)
    }

    /// Executes an HTTP/1.0 or HTTPS (TLS 1.3) GET request through `net-svc` into a caller-provided
    /// buffer (`no_std` / zero-alloc compatible), with optional `insecure` TLS verification opt-out.
    pub fn http_get_opts_into(
        &mut self,
        sys: &mut SystemRing,
        url: &str,
        resolved_ip: Option<[u8; 4]>,
        use_tls: bool,
        insecure: bool,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let url_bytes = url.as_bytes();
        let slot_size = self.rpc.slab().slot_size() as usize;
        if url_bytes.is_empty() || url_bytes.len() > slot_size || out.is_empty() || slot_size == 0 {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, url_bytes)
        {
            return Err(errno::ERR_INVAL);
        }

        let first_cap = out.len().min(slot_size);
        let ip_arg = resolved_ip.map(u32::from_be_bytes).unwrap_or(0) as u64;
        let mut flags_arg = if use_tls { HTTP_FLAG_TLS } else { 0 };
        if insecure {
            flags_arg |= HTTP_FLAG_INSECURE;
        }
        let xfer_id = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::HTTP_GET,
            xfer_id,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            url_bytes.len() as u32,
            [ip_arg, flags_arg, first_cap as u64, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;

        let first_n = (cqe.result as usize).min(first_cap);
        if first_n > 0
            && !self.rpc.slab().read_into(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                &mut out[..first_n],
            )
        {
            return Err(errno::ERR_INVAL);
        }

        let total_len = (cqe.slab_extra() as usize).max(first_n);
        let target_len = total_len.min(out.len());
        let mut written = first_n;
        while written < target_len {
            let want = (target_len - written).min(slot_size);
            if want == 0 {
                break;
            }
            let chunk_ud = self.rpc.next_user_data();
            let chunk_sqe = self.rpc.slab_sqe(
                net_op::HTTP_READ_CHUNK,
                chunk_ud,
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                want as u32,
                [xfer_id, written as u64, 0, 0],
            );
            let chunk_cqe = self.rpc.submit_sqe(sys, chunk_sqe)?;
            if chunk_cqe.result < 0 {
                return Err(chunk_cqe.result);
            }
            self.rpc.verify_slab_cqe(&chunk_cqe, DEFAULT_IO_SLOT_IDX)?;
            let got = (chunk_cqe.result as usize).min(want);
            if got == 0 {
                break;
            }
            if !self.rpc.slab().read_into(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                &mut out[written..written + got],
            ) {
                return Err(errno::ERR_INVAL);
            }
            written += got;
        }
        Ok(written)
    }

    /// Registers `port` on `net-svc` to passively accept incoming TCP connections.
    pub fn tcp_listen<S: SysRingOps + ?Sized>(&mut self, sys: &mut S, port: u16) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::TCP_LISTEN,
                user_data: ud,
                args: [port as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Accepts an established incoming TCP connection on `port`, returning `Ok(None)` if no
    /// connection is ready (`ERR_AGAIN`).
    pub fn tcp_accept<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        port: u16,
        max_polls: u32,
    ) -> Result<Option<TcpAccepted>, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::TCP_ACCEPT,
                user_data: ud,
                args: [port as u64, max_polls as u64, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result == errno::ERR_AGAIN {
            return Ok(None);
        }
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(Some(TcpAccepted {
            conn_id: cqe.result as u32,
            peer_ip: (cqe.aux64 as u32).to_be_bytes(),
            peer_port: cqe.aux32 as u16,
        }))
    }

    /// Opens an outbound TCP connection to `(dst_ip, dst_port)` and returns its `conn_id`.
    pub fn tcp_connect<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dst_ip: [u8; 4],
        dst_port: u16,
        max_polls: u32,
    ) -> Result<u32, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::TCP_CONNECT,
                user_data: ud,
                args: [
                    u32::from_be_bytes(dst_ip) as u64,
                    dst_port as u64,
                    max_polls as u64,
                    0,
                ],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Sends `data` over TCP connection `conn_id` (chunked automatically to shared slab slot size).
    pub fn tcp_send<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        conn_id: u32,
        data: &[u8],
    ) -> Result<usize, i64> {
        if data.is_empty() {
            return Ok(0);
        }
        let max_chunk = self.rpc.slab().slot_size() as usize;
        if max_chunk == 0 {
            return Err(errno::ERR_INVAL);
        }

        let mut total = 0usize;
        for chunk in data.chunks(max_chunk) {
            if !self
                .rpc
                .slab_mut()
                .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, chunk)
            {
                return Err(errno::ERR_INVAL);
            }
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                net_op::TCP_SEND,
                ud,
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                chunk.len() as u32,
                [conn_id as u64, 0, 0, 0],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
            let sent = (cqe.result as usize).min(chunk.len());
            total += sent;
            if sent < chunk.len() {
                break;
            }
        }
        Ok(total)
    }

    /// Vectored 2-slice TCP send: packs `head` + `tail` directly into `BufferSlab` slot 0
    /// when `head.len() + tail.len() <= slab.slot_size()` (avoiding intermediate HTTP
    /// header+body concatenation copies), falling back to sequential `tcp_send` if larger.
    pub fn tcp_send_pair<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        conn_id: u32,
        head: &[u8],
        tail: &[u8],
    ) -> Result<usize, i64> {
        let total_len = head.len().saturating_add(tail.len());
        if total_len == 0 {
            return Ok(0);
        }
        let max_chunk = self.rpc.slab().slot_size() as usize;
        if max_chunk == 0 {
            return Err(errno::ERR_INVAL);
        }
        if total_len <= max_chunk {
            {
                let slab = self.rpc.slab_mut();
                if !head.is_empty()
                    && !slab.write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, head)
                {
                    return Err(errno::ERR_INVAL);
                }
                if !tail.is_empty()
                    && !slab.write_from(
                        DEFAULT_IO_SLOT_IDX,
                        DEFAULT_IO_SLAB_OFFSET + head.len() as u32,
                        tail,
                    )
                {
                    return Err(errno::ERR_INVAL);
                }
            }
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                net_op::TCP_SEND,
                ud,
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                total_len as u32,
                [conn_id as u64, 0, 0, 0],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
            return Ok((cqe.result as usize).min(total_len));
        }
        let sent_head = self.tcp_send(sys, conn_id, head)?;
        if sent_head < head.len() {
            return Ok(sent_head);
        }
        let sent_tail = self.tcp_send(sys, conn_id, tail)?;
        Ok(sent_head + sent_tail)
    }

    /// Receives up to `out.len()` bytes from TCP connection `conn_id`.
    ///
    /// Returns `Ok(0)` on clean peer EOF, or `Err(ERR_AGAIN)` / `Err(ERR_TIMEOUT)` when no
    /// data arrived within `max_polls`.
    pub fn tcp_recv<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        conn_id: u32,
        max_polls: u32,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let req_len = out.len().min(self.rpc.slab().slot_size() as usize) as u32;
        if req_len == 0
            || self
                .rpc
                .slab()
                .validate_range(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::TCP_RECV,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [conn_id as u64, max_polls as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        let n = (cqe.result as usize).min(req_len as usize);
        if n > 0
            && !self
                .rpc
                .slab()
                .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Initiates a clean TCP close on `conn_id`.
    pub fn tcp_close<S: SysRingOps + ?Sized>(&mut self, sys: &mut S, conn_id: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::TCP_CLOSE,
                user_data: ud,
                args: [conn_id as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Sends a UDP datagram from `src_port` to `(dst_ip, dst_port)`.
    pub fn udp_send<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dst_ip: [u8; 4],
        dst_port: u16,
        src_port: u16,
        data: &[u8],
    ) -> Result<usize, i64> {
        if data.len() > self.rpc.slab().slot_size() as usize {
            return Err(errno::ERR_INVAL);
        }
        if !data.is_empty()
            && !self
                .rpc
                .slab_mut()
                .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, data)
        {
            return Err(errno::ERR_INVAL);
        }

        let ports = ((src_port as u64) << 16) | (dst_port as u64);
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::UDP_SEND,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            data.len() as u32,
            [u32::from_be_bytes(dst_ip) as u64, ports, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(cqe.result as usize)
    }

    /// Receives a UDP datagram addressed to `local_port`, copying payload bytes into `out`.
    ///
    /// Returns `Ok(Some((src_ip, src_port, payload_len)))` on arrival, or `Ok(None)` when
    /// no datagram is pending (`ERR_AGAIN`).
    pub fn udp_recv<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        local_port: u16,
        max_polls: u32,
        out: &mut [u8],
    ) -> Result<Option<([u8; 4], u16, usize)>, i64> {
        let slot_cap = self.rpc.slab().slot_size() as usize;
        if slot_cap <= UDP_RECV_HEADER_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let req_len = (UDP_RECV_HEADER_SIZE + out.len()).min(slot_cap) as u32;
        if self
            .rpc
            .slab()
            .validate_range(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::UDP_RECV,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [local_port as u64, max_polls as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result == errno::ERR_AGAIN {
            return Ok(None);
        }
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;

        let total = (cqe.result as usize).min(req_len as usize);
        if total < UDP_RECV_HEADER_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let mut hdr_bytes = [0u8; UDP_RECV_HEADER_SIZE];
        if !self
            .rpc
            .slab()
            .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut hdr_bytes)
        {
            return Err(errno::ERR_INVAL);
        }
        let hdr = UdpRecvHeader::from_bytes(&hdr_bytes).ok_or(errno::ERR_INVAL)?;
        let avail = total - UDP_RECV_HEADER_SIZE;
        let copy_len = (hdr.payload_len as usize).min(avail).min(out.len());
        if copy_len > 0
            && !self.rpc.slab().read_into(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET + UDP_RECV_HEADER_SIZE as u32,
                &mut out[..copy_len],
            )
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(Some((hdr.src_ip, hdr.src_port, copy_len)))
    }

    /// Supervisor-only: attach a direct client `CapEndpoint` already staged via `OP_CAP_SEND`
    /// (`grant_id`, `escrow_seq_token`) to `net-svc`, returning the allocated client slot index
    /// (`0..MAX_NET_CLIENTS`).
    pub fn attach_client_grant(
        &mut self,
        sys: &mut SystemRing,
        grant_id: u32,
        escrow_seq_token: u64,
        slot_size: u32,
    ) -> Result<u32, i64> {
        if grant_id == 0 {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::ATTACH_CLIENT,
                cap_or_grant: grant_id,
                user_data: ud,
                args: [slot_size as u64, escrow_seq_token, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Supervisor-only: transfers `client_endpoint_cap` via `OP_CAP_SEND` on `self.endpoint`
    /// and attaches a direct client ring (`slot_size`) to `net-svc`, returning the allocated
    /// client slot index (`0..MAX_NET_CLIENTS`).
    pub fn attach_client(
        &mut self,
        sys: &mut SystemRing,
        client_endpoint_cap: CapId,
        slot_size: u32,
    ) -> Result<u32, i64> {
        if self.endpoint == CapId::INVALID || client_endpoint_cap == CapId::INVALID {
            return Err(errno::ERR_BADCAP);
        }
        let seq_token = self.rpc.next_user_data();
        let send_ud = SYS_CAP_SEND_UD_TAG | seq_token;
        let send_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: self.endpoint.raw(),
            user_data: send_ud,
            args: [
                client_endpoint_cap.raw() as u64,
                (cap_rights::READ | cap_rights::WRITE | cap_rights::MAP | cap_rights::GRANT) as u64,
                seq_token,
                0,
            ],
            ..Sqe::default()
        })?;
        let grant_id = extract_grant_id(&send_cqe)?;
        let res = self.attach_client_grant(sys, grant_id, seq_token, slot_size);
        if res.is_err() {
            let cancel_ud = SYS_CAP_SEND_UD_TAG | self.rpc.next_user_data();
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CANCEL_GRANT,
                cap_or_grant: grant_id,
                user_data: cancel_ud,
                ..Sqe::default()
            });
        }
        res
    }

    /// Supervisor-only: detach direct client slot `slot` from `net-svc`.
    pub fn detach_client(&mut self, sys: &mut SystemRing, slot: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::DETACH_CLIENT,
                user_data: ud,
                args: [slot as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Queries the service's universal self-description (`SVC_OP_DESCRIBE`) into `out`,
    /// returning the number of UTF-8 bytes written.
    pub fn describe(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, DEFAULT_IO_SLOT_IDX, out)
    }

    /// Supervisor-only: uploads and applies a declarative `net.conf` document (`net_op::LOAD_NET_CONF`).
    pub fn load_net_conf<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        conf_text: &str,
    ) -> Result<(), i64> {
        let bytes = conf_text.as_bytes();
        if bytes.is_empty()
            || !self.rpc.slab_mut().write_from(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                bytes,
            )
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::LOAD_NET_CONF,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            bytes.len() as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
            Ok(())
        }
    }

    /// Sets or monotonically attenuates the [`NetPolicy`] for `target_slot`
    /// (`0..MAX_NET_CLIENTS` for supervisor, or [`NET_POLICY_SELF`] for self-attenuation).
    ///
    /// Direct clients can only monotonically self-attenuate their own policy; attempting to
    /// target another slot fails with `ERR_PERM`.
    pub fn set_client_policy<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        target_slot: u64,
        policy: &NetPolicy,
        attenuate_only: bool,
    ) -> Result<(), i64> {
        let encoded = policy.to_bytes();
        if !self.rpc.slab_mut().write_from(
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            &encoded,
        ) {
            return Err(errno::ERR_INVAL);
        }
        let flags = if attenuate_only {
            NET_POLICY_FLAG_ATTENUATE
        } else {
            0
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::SET_CLIENT_POLICY,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            NET_POLICY_WIRE_SIZE as u32,
            [target_slot, flags, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
            Ok(())
        }
    }

    /// Monotonically attenuates the calling client's own [`NetPolicy`] (`current = current.attenuate(mask)`).
    pub fn attenuate_self_policy<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        mask: &NetPolicy,
    ) -> Result<(), i64> {
        self.set_client_policy(sys, NET_POLICY_SELF, mask, true)
    }

    /// Queries the active [`NetPolicy`] for `target_slot` (`NET_POLICY_SELF` or `0..MAX_NET_CLIENTS`).
    pub fn get_client_policy<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        target_slot: u64,
    ) -> Result<NetPolicy, i64> {
        if self
            .rpc
            .slab()
            .validate_range(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                NET_POLICY_WIRE_SIZE as u32,
            )
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::GET_CLIENT_POLICY,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            NET_POLICY_WIRE_SIZE as u32,
            [target_slot, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        if (cqe.result as usize) < NET_POLICY_WIRE_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let mut buf = [0u8; NET_POLICY_WIRE_SIZE];
        if !self
            .rpc
            .slab()
            .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        NetPolicy::decode(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Queries the interface's IPv6 configuration (link-local, global/ULA, default router).
    pub fn ipv6_info<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<NetIpv6Info, i64> {
        if self
            .rpc
            .slab()
            .validate_range(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                NET_IPV6_INFO_SIZE as u32,
            )
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::IPV6_INFO,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            NET_IPV6_INFO_SIZE as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        if (cqe.result as usize) < NET_IPV6_INFO_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let mut buf = [0u8; NET_IPV6_INFO_SIZE];
        if !self
            .rpc
            .slab()
            .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        NetIpv6Info::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Resolves `hostname` to an IPv6 address via DNS `QTYPE = AAAA` over UDP port 53.
    pub fn dns_resolve_aaaa<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        hostname: &str,
        dns_server: Option<[u8; 4]>,
    ) -> Result<[u8; 16], i64> {
        let bytes = hostname.as_bytes();
        let slot_size = self.rpc.slab().slot_size() as usize;
        if bytes.is_empty() || bytes.len() > slot_size || slot_size < 16 {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, bytes)
        {
            return Err(errno::ERR_INVAL);
        }
        let server_be = dns_server.map(u32::from_be_bytes).unwrap_or(0) as u64;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::DNS_RESOLVE_AAAA,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            bytes.len() as u32,
            [server_be, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        if (cqe.result as usize) < 16 {
            return Err(errno::ERR_INVAL);
        }
        let mut addr = [0u8; 16];
        if !self
            .rpc
            .slab()
            .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut addr)
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(addr)
    }

    /// Opens an outbound IPv6 TCP connection to `(dst_ip, dst_port)` and returns its `conn_id`.
    pub fn tcp_connect_v6<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dst_ip: [u8; 16],
        dst_port: u16,
        max_polls: u32,
    ) -> Result<u32, i64> {
        let (hi, lo) = ipv6_to_u64_pair(dst_ip);
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::TCP_CONNECT_V6,
                user_data: ud,
                args: [hi, lo, dst_port as u64, max_polls as u64],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Registers `port` on `net-svc` to passively accept incoming IPv6 (or dual-stack) TCP
    /// connections, returning the listener port handle on success.
    pub fn tcp_listen_v6<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        port: u16,
        v6_only: bool,
    ) -> Result<u32, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::TCP_LISTEN_V6,
                user_data: ud,
                args: [port as u64, u64::from(v6_only), 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Accepts an established incoming IPv6 (or dual-stack) TCP connection on `port`, returning
    /// `Ok(None)` when no connection is ready (`ERR_AGAIN`).
    pub fn tcp_accept_v6<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        port: u16,
        max_polls: u32,
    ) -> Result<Option<TcpAcceptedV6>, i64> {
        if self
            .rpc
            .slab()
            .validate_range(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                TCP_ACCEPTED_V6_WIRE_SIZE as u32,
            )
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::TCP_ACCEPT_V6,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            TCP_ACCEPTED_V6_WIRE_SIZE as u32,
            [port as u64, max_polls as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result == errno::ERR_AGAIN {
            return Ok(None);
        }
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        let mut peer_buf = [0u8; TCP_ACCEPTED_V6_WIRE_SIZE];
        if !self.rpc.slab().read_into(
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            &mut peer_buf,
        ) {
            return Err(errno::ERR_INVAL);
        }
        TcpAcceptedV6::decode_peer(cqe.result as u32, &peer_buf)
            .map(Some)
            .ok_or(errno::ERR_INVAL)
    }

    /// Sends an IPv6 UDP datagram from `src_port` to `(dst_ip, dst_port)`.
    pub fn udp_send_v6<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dst_ip: [u8; 16],
        dst_port: u16,
        src_port: u16,
        data: &[u8],
    ) -> Result<usize, i64> {
        if data.len() > self.rpc.slab().slot_size() as usize {
            return Err(errno::ERR_INVAL);
        }
        if !data.is_empty()
            && !self
                .rpc
                .slab_mut()
                .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, data)
        {
            return Err(errno::ERR_INVAL);
        }
        let (hi, lo) = ipv6_to_u64_pair(dst_ip);
        let ports = ((src_port as u64) << 16) | (dst_port as u64);
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::UDP_SEND_V6,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            data.len() as u32,
            [hi, lo, ports, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(cqe.result as usize)
    }

    /// Receives an IPv6 UDP datagram addressed to `local_port`, copying payload bytes into `out`.
    ///
    /// Returns `Ok(Some((src_ip, src_port, payload_len)))` on arrival, or `Ok(None)` when
    /// no datagram is pending (`ERR_AGAIN`).
    pub fn udp_recv_v6<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        local_port: u16,
        max_polls: u32,
        out: &mut [u8],
    ) -> Result<Option<([u8; 16], u16, usize)>, i64> {
        let slot_cap = self.rpc.slab().slot_size() as usize;
        if slot_cap <= UDP_RECV_V6_HEADER_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let req_len = (UDP_RECV_V6_HEADER_SIZE + out.len()).min(slot_cap) as u32;
        if self
            .rpc
            .slab()
            .validate_range(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            net_op::UDP_RECV_V6,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [local_port as u64, max_polls as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result == errno::ERR_AGAIN {
            return Ok(None);
        }
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;

        let total = (cqe.result as usize).min(req_len as usize);
        if total < UDP_RECV_V6_HEADER_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let mut hdr_bytes = [0u8; UDP_RECV_V6_HEADER_SIZE];
        if !self.rpc.slab().read_into(
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            &mut hdr_bytes,
        ) {
            return Err(errno::ERR_INVAL);
        }
        let hdr = UdpRecvHeaderV6::from_bytes(&hdr_bytes).ok_or(errno::ERR_INVAL)?;
        let avail = total - UDP_RECV_V6_HEADER_SIZE;
        let copy_len = (hdr.payload_len as usize).min(avail).min(out.len());
        if copy_len > 0
            && !self.rpc.slab().read_into(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET + UDP_RECV_V6_HEADER_SIZE as u32,
                &mut out[..copy_len],
            )
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(Some((hdr.src_ip, hdr.src_port, copy_len)))
    }

    /// Sends an ICMPv6 Echo Request to `dst_ip` and returns the measured round-trip time
    /// in microseconds (`rtt_us`).
    pub fn ping6<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dst_ip: [u8; 16],
        seq: u16,
        max_polls: u32,
    ) -> Result<u64, i64> {
        let (hi, lo) = ipv6_to_u64_pair(dst_ip);
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::PING6,
                user_data: ud,
                args: [hi, lo, seq as u64, max_polls as u64],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u64)
        }
    }

    /// Quiesces the remote VirtIO-Net device, unmaps its IOMMU DMA region, and parks `net-svc`.
    pub fn shutdown_service(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: net_op::SHUTDOWN,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, Cqe, ProducerControl, RingConsumer, iommu_kind};
    use cairn_rt::InflightSlotSet;
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 5;
    const SLAB_GEN: u16 = 13;
    const SLAB_SLOT_SIZE: u32 = 4096;
    const SLAB_SLOT_COUNT: u32 = 4;

    struct RingBacking {
        prod: *mut ProducerControl,
        cons: *mut ConsumerControl,
        sq: Box<[Sqe]>,
        cq: Box<[Cqe]>,
    }

    impl RingBacking {
        fn new() -> Self {
            Self {
                prod: Box::into_raw(Box::new(ProducerControl::new())),
                cons: Box::into_raw(Box::new(ConsumerControl::new())),
                sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
                cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            let prod_nn = NonNull::new(self.prod).unwrap();
            let cons_nn = NonNull::new(self.cons).unwrap();
            let sq_nn = NonNull::new(self.sq.as_mut_ptr()).unwrap();
            let cq_nn = NonNull::new(self.cq.as_mut_ptr()).unwrap();
            unsafe {
                (
                    RingProducer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                    RingConsumer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                )
            }
        }
    }

    impl Drop for RingBacking {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.prod));
                drop(Box::from_raw(self.cons));
            }
        }
    }

    #[test]
    fn net_info_and_udp_header_roundtrip() {
        let info = NetInfo {
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            link_up: 1,
            _reserved0: 0,
            ip: [10, 0, 2, 15],
            mask: [255, 255, 255, 0],
            gateway: [10, 0, 2, 2],
            dns: [10, 0, 2, 3],
            iommu_kind: iommu_kind::ARM_SMMUV3,
            _reserved1: 0,
        };
        let encoded = info.to_bytes();
        assert_eq!(NetInfo::from_bytes(&encoded), Some(info));
        assert_eq!(NetInfo::from_bytes(&encoded[..16]), None);

        let hdr = UdpRecvHeader {
            src_ip: [10, 0, 2, 3],
            src_port: 53,
            payload_len: 42,
        };
        assert_eq!(UdpRecvHeader::from_bytes(&hdr.to_bytes()), Some(hdr));
        assert_eq!(UdpRecvHeader::from_bytes(&[0u8; 4]), None);
    }

    #[test]
    fn net_service_client_full_protocol_loopback() {
        let mut sys_backing = RingBacking::new();
        let (sys_prod, mut sys_cons) = sys_backing.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, mut peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown_seen);

        let server_thread = thread::spawn(move || {
            let mut server_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let mut inflight = InflightSlotSet::new();
            let mut listening_port: Option<u16> = None;
            let mut accepted_once = false;
            let mut tcp_rx: VecDeque<u8> = VecDeque::new();
            let mut tcp_closed = false;
            let mut udp_inbox: VecDeque<([u8; 4], u16, u16, Vec<u8>)> = VecDeque::new();
            let mut last_http_id: u64 = 0;
            let mut last_http_body: Vec<u8> = Vec::new();

            let nic_info = NetInfo {
                mac: [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC],
                link_up: 1,
                _reserved0: 0,
                ip: [10, 0, 2, 15],
                mask: [255, 255, 255, 0],
                gateway: [10, 0, 2, 2],
                dns: [10, 0, 2, 3],
                iommu_kind: iommu_kind::INTEL_VTD,
                _reserved1: 0,
            };

            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut done = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let reply = match sqe.opcode {
                        net_op::INFO => {
                            if !inflight.acquire(sqe.slot_idx) {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_DUP_SLOT,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                let bytes = nic_info.to_bytes();
                                let res = match server_slab.slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    bytes.len() as u32,
                                ) {
                                    Some(dst) => {
                                        dst.copy_from_slice(&bytes);
                                        bytes.len() as i64
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                let _ = inflight.release(sqe.slot_idx);
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                        }
                        net_op::PING => {
                            let dst = (sqe.args[0] as u32).to_be_bytes();
                            if dst == [10, 0, 2, 2] {
                                Cqe::simple(sqe.user_data, sqe.args[1] as i64, 0)
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_TIMEOUT, 0)
                            }
                        }
                        net_op::DNS_RESOLVE => {
                            let host = server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok());
                            match host {
                                Some("cairn.os") => {
                                    let ip = u32::from_be_bytes([93, 184, 216, 34]);
                                    Cqe::simple(sqe.user_data, ip as i64, 0)
                                }
                                _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        net_op::HTTP_GET => {
                            let url = server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .unwrap_or("");
                            let insecure = (sqe.args[1] & HTTP_FLAG_INSECURE) != 0;
                            let is_tls = url.starts_with("https://")
                                || (sqe.args[1] & HTTP_FLAG_TLS) != 0;
                            let body: Vec<u8> = if url.ends_with("/big") {
                                // > 4 KiB (10 KiB) deterministic payload for chunked streaming test
                                let mut v = Vec::with_capacity(10_240);
                                let tag: &[u8] = if insecure { b"INSEC:" } else { b"STRCT:" };
                                v.extend_from_slice(tag);
                                while v.len() < 10_240 {
                                    v.push((v.len() % 251) as u8);
                                }
                                v
                            } else if is_tls {
                                if insecure {
                                    b"HTTP/1.1 200 OK\r\n\r\ninsecure-cairn".to_vec()
                                } else {
                                    b"HTTP/1.1 200 OK\r\n\r\nsecure-cairn".to_vec()
                                }
                            } else {
                                b"HTTP/1.0 200 OK\r\n\r\nplain-cairn".to_vec()
                            };
                            let total = body.len();
                            let max_resp = (sqe.args[2] as usize).min(SLAB_SLOT_SIZE as usize);
                            let n = total.min(max_resp);
                            let res = match server_slab.slot_slice_mut(sqe.slot_idx, 0, n as u32) {
                                Some(dst) => {
                                    dst.copy_from_slice(&body[..n]);
                                    last_http_id = sqe.user_data;
                                    last_http_body = body;
                                    n as i64
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                total as u32,
                            )
                        }
                        net_op::HTTP_READ_CHUNK => {
                            let xfer_id = sqe.args[0];
                            let offset = sqe.args[1] as usize;
                            if last_http_id == 0 || (xfer_id != 0 && xfer_id != last_http_id) {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_INVAL,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                let total = last_http_body.len();
                                let avail = total.saturating_sub(offset);
                                let copy_len = avail.min(sqe.len as usize);
                                let res = if copy_len == 0 {
                                    0
                                } else {
                                    match server_slab.slot_slice_mut(
                                        sqe.slot_idx,
                                        sqe.slab_offset,
                                        copy_len as u32,
                                    ) {
                                        Some(dst) => {
                                            dst.copy_from_slice(
                                                &last_http_body[offset..offset + copy_len],
                                            );
                                            copy_len as i64
                                        }
                                        None => errno::ERR_INVAL,
                                    }
                                };
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    total as u32,
                                )
                            }
                        }
                        net_op::TCP_LISTEN => {
                            listening_port = Some(sqe.args[0] as u16);
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        net_op::TCP_ACCEPT => {
                            if listening_port == Some(sqe.args[0] as u16) && !accepted_once {
                                accepted_once = true;
                                tcp_rx.extend(b"GET / HTTP/1.1\r\n\r\n");
                                Cqe {
                                    user_data: sqe.user_data,
                                    result: 7,
                                    flags: 0,
                                    aux32: 51234,
                                    aux64: u32::from_be_bytes([10, 0, 2, 2]) as u64,
                                }
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_AGAIN, 0)
                            }
                        }
                        net_op::TCP_CONNECT => Cqe::simple(sqe.user_data, 8, 0),
                        net_op::TCP_SEND => {
                            let n = sqe.len as i64;
                            Cqe::slab(
                                sqe.user_data,
                                n,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        net_op::TCP_RECV => {
                            let take = tcp_rx.len().min(sqe.len as usize);
                            let res = if take > 0 {
                                match server_slab.slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    take as u32,
                                ) {
                                    Some(dst) => {
                                        for b in dst.iter_mut() {
                                            *b = tcp_rx.pop_front().unwrap();
                                        }
                                        take as i64
                                    }
                                    None => errno::ERR_INVAL,
                                }
                            } else if tcp_closed {
                                0
                            } else {
                                errno::ERR_AGAIN
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        net_op::TCP_CLOSE => {
                            tcp_closed = true;
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        net_op::UDP_SEND => {
                            let dst_ip = (sqe.args[0] as u32).to_be_bytes();
                            let src_port = (sqe.args[1] >> 16) as u16;
                            let dst_port = (sqe.args[1] & 0xFFFF) as u16;
                            let payload = server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .unwrap_or(&[])
                                .to_vec();
                            // Echo back to src_port.
                            udp_inbox.push_back((dst_ip, dst_port, src_port, payload));
                            Cqe::slab(
                                sqe.user_data,
                                sqe.len as i64,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        net_op::UDP_RECV => {
                            let local_port = sqe.args[0] as u16;
                            if let Some(pos) =
                                udp_inbox.iter().position(|(_, _, lp, _)| *lp == local_port)
                            {
                                let (sip, sport, _, data) = udp_inbox.remove(pos).unwrap();
                                let hdr = UdpRecvHeader {
                                    src_ip: sip,
                                    src_port: sport,
                                    payload_len: data.len() as u16,
                                };
                                let total = UDP_RECV_HEADER_SIZE + data.len();
                                let res = match server_slab.slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    total as u32,
                                ) {
                                    Some(dst) => {
                                        dst[..UDP_RECV_HEADER_SIZE]
                                            .copy_from_slice(&hdr.to_bytes());
                                        dst[UDP_RECV_HEADER_SIZE..].copy_from_slice(&data);
                                        total as i64
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_AGAIN,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                        }
                        crate::SVC_OP_DESCRIBE => {
                            let desc = b"service  : net-svc\nprotocol : cairn.net.v1\n";
                            let n = desc.len().min(sqe.len as usize);
                            let res = match server_slab.slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                n as u32,
                            ) {
                                Some(dst) => {
                                    dst.copy_from_slice(&desc[..n]);
                                    n as i64
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        net_op::SHUTDOWN => {
                            shutdown_srv.store(true, Ordering::SeqCst);
                            done = true;
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                    };

                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                    if done {
                        break;
                    }
                }

                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                    if done {
                        break;
                    }
                    continue;
                }

                if peer_cons.arm_notify_and_check_empty() {
                    thread::yield_now();
                }
            }
        });

        let mut client = NetServiceClient::new(peer_prod, client_slab, CapId(44));

        // 1. INFO + DESCRIBE
        let info = client.info(&mut sys).expect("info");
        assert_eq!(info.ip, [10, 0, 2, 15]);
        assert_eq!(info.iommu_kind, iommu_kind::INTEL_VTD);
        let mut desc_buf = [0u8; 256];
        let desc_n = client.describe(&mut sys, &mut desc_buf).expect("describe");
        assert!(core::str::from_utf8(&desc_buf[..desc_n])
            .unwrap()
            .contains("cairn.net.v1"));

        // 2. PING + DNS_RESOLVE
        assert_eq!(client.ping(&mut sys, [10, 0, 2, 2], 7, 16), Ok(7));
        assert_eq!(
            client.dns_resolve(&mut sys, "cairn.os", None),
            Ok([93, 184, 216, 34])
        );

        // 3. HTTP_GET (plain + strict HTTPS + insecure opt-out + >4 KiB chunked streaming)
        assert_eq!(HTTP_FLAG_TLS, 1);
        assert_eq!(HTTP_FLAG_INSECURE, 2);
        assert_eq!(net_op::HTTP_READ_CHUNK, 14);

        let mut http_buf = [0u8; 256];
        let n = client
            .http_get(&mut sys, "https://cairn.os/", None, false, &mut http_buf)
            .expect("https_get");
        assert_eq!(&http_buf[..n], b"HTTP/1.1 200 OK\r\n\r\nsecure-cairn");

        let insecure_body = client
            .http_get_with_opts(&mut sys, "https://cairn.os/", None, false, true, 256)
            .expect("https_get insecure");
        assert_eq!(insecure_body, b"HTTP/1.1 200 OK\r\n\r\ninsecure-cairn");

        // >4 KiB response (10 KiB across 3 slab chunks)
        let big_body = client
            .http_get_with_opts(&mut sys, "https://cairn.os/big", None, false, false, 64 * 1024)
            .expect("https_get >4KiB");
        assert_eq!(big_body.len(), 10_240);
        assert_eq!(&big_body[..6], b"STRCT:");
        for (idx, &byte) in big_body.iter().enumerate().skip(6) {
            assert_eq!(byte, (idx % 251) as u8, "mismatch at byte {idx}");
        }

        // Respect max_len cap cleanly on >4 KiB body
        let capped = client
            .http_get_with_opts(&mut sys, "https://cairn.os/big", None, false, true, 5000)
            .expect("https_get capped");
        assert_eq!(capped.len(), 5000);
        assert_eq!(&capped[..6], b"INSEC:");

        // 4. TCP listen / accept / recv / send / close + connect
        client.tcp_listen(&mut sys, 80).expect("tcp_listen");
        let acc = client
            .tcp_accept(&mut sys, 80, 16)
            .expect("tcp_accept")
            .expect("accepted");
        assert_eq!(acc.conn_id, 7);
        assert_eq!(acc.peer_ip, [10, 0, 2, 2]);
        assert_eq!(acc.peer_port, 51234);
        assert_eq!(client.tcp_accept(&mut sys, 80, 0), Ok(None));

        let mut rx = [0u8; 64];
        let rn = client.tcp_recv(&mut sys, acc.conn_id, 0, &mut rx).expect("tcp_recv");
        assert_eq!(&rx[..rn], b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(client.tcp_send(&mut sys, acc.conn_id, b"OK"), Ok(2));
        client.tcp_close(&mut sys, acc.conn_id).expect("tcp_close");
        assert_eq!(client.tcp_recv(&mut sys, acc.conn_id, 0, &mut rx), Ok(0));
        assert_eq!(client.tcp_connect(&mut sys, [10, 0, 2, 2], 443, 16), Ok(8));

        // 5. UDP send / recv
        assert_eq!(
            client.udp_send(&mut sys, [10, 0, 2, 3], 53, 50000, b"query"),
            Ok(5)
        );
        let mut ubuf = [0u8; 64];
        let (sip, sport, ulen) = client
            .udp_recv(&mut sys, 50000, 0, &mut ubuf)
            .expect("udp_recv")
            .expect("dgram");
        assert_eq!(sip, [10, 0, 2, 3]);
        assert_eq!(sport, 53);
        assert_eq!(&ubuf[..ulen], b"query");
        assert_eq!(client.udp_recv(&mut sys, 50000, 0, &mut ubuf), Ok(None));

        // 6. SHUTDOWN
        client.shutdown_service(&mut sys).expect("shutdown");
        server_thread.join().expect("server thread panicked");
        assert!(shutdown_seen.load(Ordering::SeqCst));

        // Drain any doorbell ring SQEs submitted to sys ring.
        while sys_cons.pop_sqe().is_some() {}
    }

    fn make_readiness_page() -> NetReadinessPage {
        let page = NetReadinessPage {
            magic: AtomicU32::new(0),
            client_waiting: AtomicU32::new(0),
            accept_epoch: AtomicU64::new(0),
            accept_pending: AtomicU32::new(0),
            _pad0: [0u32; 11],
            rx_ready: core::array::from_fn(|_| AtomicU64::new(0)),
        };
        page.init();
        page
    }

    #[test]
    fn sharded_accept_round_robin_and_readiness_isolation_across_three_subscribers() {
        let mut router = NetAcceptRouter::new();
        let pages = [
            make_readiness_page(),
            make_readiness_page(),
            make_readiness_page(),
        ];

        // Subscribe 3 direct worker rings to port 80 (idempotent duplicate subscribe ignored).
        for idx in 0..3 {
            router.subscribe(80, ClientKey::Direct(idx));
            router.subscribe(80, ClientKey::Direct(idx));
        }
        assert_eq!(router.subscriber_count(80), 3);

        let empty_rx = [0u64; NET_READINESS_WORDS];

        // Arm all 3 workers as parked waiters (Dekker client_waiting = 1).
        for p in &pages {
            p.arm_wait();
        }

        // Distribute 6 incoming connections one by one and verify:
        // 1. Round-robin assignment: 0, 1, 2, 0, 1, 2.
        // 2. Zero thundering herd: ONLY the assigned worker wakes and sees accept_ready == true.
        let mut assigned = Vec::new();
        for conn_id in 0..6usize {
            let target = router
                .distribute_accept(PendingAccept {
                    port: 80,
                    conn_id,
                    peer_ip: [10, 0, 2, (10 + conn_id) as u8],
                    peer_port: 40_000 + conn_id as u16,
                })
                .expect("assigned");
            assigned.push(target);
            assert_eq!(router.conn_owner(conn_id), Some(target));

            // Re-arm all idle workers before checking single-target wakeup on the first wave.
            let expected_slot = conn_id % 3;
            let mut woke_slots = Vec::new();
            for slot in 0..3 {
                if router.sync_client_readiness(
                    ClientKey::Direct(slot),
                    &empty_rx,
                    &pages[slot],
                    true,
                ) {
                    woke_slots.push(slot);
                }
            }
            // Only the assigned worker was woken on the first wave; other parked workers stay asleep.
            if conn_id < 3 {
                assert_eq!(woke_slots, vec![expected_slot]);
                for slot in 0..3 {
                    let should_be_ready = slot <= conn_id;
                    assert_eq!(pages[slot].is_accept_ready(), should_be_ready);
                }
            }
        }

        assert_eq!(
            assigned,
            vec![
                ClientKey::Direct(0),
                ClientKey::Direct(1),
                ClientKey::Direct(2),
                ClientKey::Direct(0),
                ClientKey::Direct(1),
                ClientKey::Direct(2),
            ]
        );

        // Each worker pops its own 2 connections; accept_ready clears once its queue empties.
        for slot in 0..3 {
            let first = router
                .pop_pending_accept(ClientKey::Direct(slot), 80)
                .expect("first");
            assert_eq!(first.conn_id, slot);
            router.sync_client_readiness(ClientKey::Direct(slot), &empty_rx, &pages[slot], false);
            assert!(pages[slot].is_accept_ready());
            assert_eq!(pages[slot].accept_pending_count(), 1);

            let second = router
                .pop_pending_accept(ClientKey::Direct(slot), 80)
                .expect("second");
            assert_eq!(second.conn_id, slot + 3);
            router.sync_client_readiness(ClientKey::Direct(slot), &empty_rx, &pages[slot], false);
            assert!(!pages[slot].is_accept_ready());
            assert_eq!(pages[slot].accept_pending_count(), 0);
            assert_eq!(router.pop_pending_accept(ClientKey::Direct(slot), 80), None);
        }

        // RX readiness isolation: RX data on conn_id 1 (owned by worker 1) wakes ONLY worker 1.
        for p in &pages {
            p.arm_wait();
        }
        let mut global_rx = [0u64; NET_READINESS_WORDS];
        global_rx[0] = 1u64 << 1; // conn_id = 1
        assert!(!router.sync_client_readiness(ClientKey::Direct(0), &global_rx, &pages[0], true));
        assert!(router.sync_client_readiness(ClientKey::Direct(1), &global_rx, &pages[1], true));
        assert!(!router.sync_client_readiness(ClientKey::Direct(2), &global_rx, &pages[2], true));
        assert!(!pages[0].is_rx_ready(1));
        assert!(pages[1].is_rx_ready(1));
        assert!(!pages[2].is_rx_ready(1));

        // Closing conn_id 1 clears ownership and clears bit 1 on worker 1.
        router.clear_conn_owner(1);
        assert_eq!(router.conn_owner(1), None);
        assert!(!router.sync_client_readiness(ClientKey::Direct(1), &global_rx, &pages[1], false));
        assert!(!pages[1].is_rx_ready(1));
    }

    #[test]
    fn sharded_accept_detach_reassigns_or_closes_without_leaks() {
        let mut router = NetAcceptRouter::new();
        let pages = [
            make_readiness_page(),
            make_readiness_page(),
            make_readiness_page(),
        ];

        for idx in 0..3 {
            router.subscribe(80, ClientKey::Direct(idx));
        }

        // Distribute 3 connections -> Direct(0): cid 10, Direct(1): cid 11, Direct(2): cid 12.
        for (i, cid) in [10usize, 11, 12].into_iter().enumerate() {
            let target = router
                .distribute_accept(PendingAccept {
                    port: 80,
                    conn_id: cid,
                    peer_ip: [10, 0, 2, 2],
                    peer_port: 50_000 + i as u16,
                })
                .expect("distributed");
            assert_eq!(target, ClientKey::Direct(i));
        }

        // Detach Direct(1) while cid 11 is still unaccepted in its queue.
        // Remaining subscribers [Direct(0), Direct(2)] must inherit cid 11 with zero leaks.
        let cleanup1 = router.detach_client(ClientKey::Direct(1));
        assert!(cleanup1.empty_ports.is_empty());
        assert!(cleanup1.orphaned_conns.is_empty());
        assert_eq!(cleanup1.reassigned_clients.len(), 1);
        let new_owner = cleanup1.reassigned_clients[0];
        assert_ne!(new_owner, ClientKey::Direct(1));
        assert_eq!(router.conn_owner(11), Some(new_owner));
        assert_eq!(router.subscriber_count(80), 2);

        // Future connections distribute cleanly across the 2 remaining subscribers [Direct(0), Direct(2)].
        let mut future_targets = Vec::new();
        for cid in 20..24usize {
            let target = router
                .distribute_accept(PendingAccept {
                    port: 80,
                    conn_id: cid,
                    peer_ip: [10, 0, 2, 2],
                    peer_port: 51_000 + cid as u16,
                })
                .expect("distributed");
            assert_ne!(target, ClientKey::Direct(1));
            future_targets.push(target);
        }
        assert_eq!(
            future_targets.iter().filter(|&&c| c == ClientKey::Direct(0)).count(),
            2
        );
        assert_eq!(
            future_targets.iter().filter(|&&c| c == ClientKey::Direct(2)).count(),
            2
        );

        // Detach Direct(0): all its pending accepts move to Direct(2).
        let cleanup0 = router.detach_client(ClientKey::Direct(0));
        assert!(cleanup0.empty_ports.is_empty());
        assert!(cleanup0.orphaned_conns.is_empty());
        assert_eq!(router.subscriber_count(80), 1);

        // Detach last subscriber Direct(2): port 80 becomes empty and all 7 unaccepted
        // connections are returned in `orphaned_conns` for immediate close (zero leaks).
        let cleanup2 = router.detach_client(ClientKey::Direct(2));
        assert_eq!(cleanup2.empty_ports, vec![80]);
        assert_eq!(cleanup2.orphaned_conns.len(), 7);
        for cid in [10usize, 11, 12, 20, 21, 22, 23] {
            assert!(cleanup2.orphaned_conns.contains(&cid));
            assert_eq!(router.conn_owner(cid), None);
        }
        assert_eq!(router.subscriber_count(80), 0);

        // Sanity-check NetReadinessPage helper `set_accept_ready`.
        pages[0].set_accept_ready(true);
        assert!(pages[0].is_accept_ready());
        assert_eq!(pages[0].accept_pending_count(), 1);
        pages[0].set_accept_ready(false);
        assert!(!pages[0].is_accept_ready());
        assert_eq!(pages[0].accept_pending_count(), 0);
    }

    #[test]
    fn single_subscriber_and_legacy_supervisor_proxy_unchanged() {
        let mut router = NetAcceptRouter::new();
        let direct_page = make_readiness_page();
        direct_page.arm_wait();

        // Legacy supervisor (`init`) proxy subscribes to port 8080; direct client 0 subscribes to 80.
        router.subscribe(8080, ClientKey::Supervisor);
        router.subscribe(80, ClientKey::Direct(0));

        // All port 8080 connections go to Supervisor, with zero wakeups on Direct(0).
        for cid in 0..3usize {
            assert_eq!(
                router.distribute_accept(PendingAccept {
                    port: 8080,
                    conn_id: cid,
                    peer_ip: [10, 0, 2, 2],
                    peer_port: 30_000 + cid as u16,
                }),
                Some(ClientKey::Supervisor)
            );
        }
        let empty_rx = [0u64; NET_READINESS_WORDS];
        assert!(!router.sync_client_readiness(ClientKey::Direct(0), &empty_rx, &direct_page, true));
        assert!(!direct_page.is_accept_ready());
        assert_eq!(router.pending_accept_count(ClientKey::Supervisor), 3);

        for cid in 0..3usize {
            let acc = router
                .pop_pending_accept(ClientKey::Supervisor, 8080)
                .expect("supervisor accept");
            assert_eq!(acc.conn_id, cid);
        }
        assert_eq!(router.pending_accept_count(ClientKey::Supervisor), 0);

        // All port 80 connections go to single subscriber Direct(0) and wake it.
        assert_eq!(
            router.distribute_accept(PendingAccept {
                port: 80,
                conn_id: 9,
                peer_ip: [10, 0, 2, 2],
                peer_port: 31_000,
            }),
            Some(ClientKey::Direct(0))
        );
        assert!(router.sync_client_readiness(ClientKey::Direct(0), &empty_rx, &direct_page, true));
        assert!(direct_page.is_accept_ready());
        assert_eq!(
            router
                .pop_pending_accept(ClientKey::Direct(0), 80)
                .expect("direct accept")
                .conn_id,
            9
        );
    }

    #[test]
    fn net_policy_presets_port_cidr_and_loopback_enforcement() {
        let full = NetPolicy::full();
        assert!(full.allows_connect_v4([93, 184, 216, 34], 443));
        assert!(full.allows_connect_v4([127, 0, 0, 1], 8080));
        assert!(full.allows_connect_v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 443));
        assert!(full.allows_bind(80));
        assert!(full.allows_dns());
        assert!(full.allows_udp(53));
        assert!(full.allows_icmp_v4([10, 0, 2, 2]));
        assert!(full.allows_icmp_v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));

        let http_srv = NetPolicy::http_server(&[8080, 8443]);
        assert!(http_srv.allows_bind(8080));
        assert!(http_srv.allows_bind(8443));
        assert!(http_srv.allows_bind_v4(8080));
        assert!(http_srv.allows_bind_v6(8443));
        assert!(!http_srv.allows_bind(80));
        assert!(!http_srv.allows_bind(0));
        assert!(!http_srv.allows_connect_v4([93, 184, 216, 34], 443));
        assert!(!http_srv.allows_dns());
        assert!(!http_srv.allows_udp(53));
        assert!(!http_srv.allows_icmp_v4([10, 0, 2, 2]));

        let https_only = NetPolicy::outbound_https_only();
        assert!(https_only.allows_connect_v4([93, 184, 216, 34], 443));
        assert!(https_only.allows_http_v4([93, 184, 216, 34], 443));
        assert!(!https_only.allows_connect_v4([93, 184, 216, 34], 80));
        assert!(!https_only.allows_http_v4([93, 184, 216, 34], 80));
        // SSRF guard: outbound_https_only lacks NET_CAP_RAW_LOOPBACK.
        assert!(!https_only.allows_connect_v4([127, 0, 0, 1], 443));
        assert!(!https_only.allows_connect_v6(
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            443
        ));
        assert!(https_only.allows_connect_v6(
            [0x26, 0x06, 0x28, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            443
        ));
        assert!(https_only.allows_dns());
        assert!(!https_only.allows_udp(443));
        assert!(!https_only.allows_bind(443));

        // IPv4 CIDR allowlist enforcement.
        let mut cidr_pol = NetPolicy::full();
        cidr_pol.allow_cidrs_v4[0] = (u32::from_be_bytes([10, 0, 2, 0]), 24);
        assert!(cidr_pol.allows_connect_v4([10, 0, 2, 15], 80));
        assert!(cidr_pol.allows_connect_v4([10, 0, 2, 255], 443));
        assert!(!cidr_pol.allows_connect_v4([10, 0, 3, 1], 80));
        assert!(!cidr_pol.allows_connect_v4([93, 184, 216, 34], 443));
        assert!(cidr_pol.allows_udp_v4([10, 0, 2, 3], 53));
        assert!(!cidr_pol.allows_udp_v4([8, 8, 8, 8], 53));

        // Socket quota enforcement.
        let mut quota_pol = NetPolicy::full();
        quota_pol.max_sockets = 2;
        assert!(quota_pol.allows_socket_count(0));
        assert!(quota_pol.allows_socket_count(1));
        assert!(!quota_pol.allows_socket_count(2));
    }

    #[test]
    fn net_policy_attenuate_is_strictly_monotonic() {
        // 1. Child CANNOT widen flags, ports, CIDRs, or socket quota with NetPolicy::full().
        let mut parent = NetPolicy::outbound_https_only();
        parent.allow_cidrs_v4[0] = (u32::from_be_bytes([10, 0, 0, 0]), 8);
        parent.max_sockets = 4;

        let attempted_widen = parent.attenuate(&NetPolicy::full());
        assert_eq!(attempted_widen.flags, parent.flags);
        assert_eq!(attempted_widen.allow_connect_ports, parent.allow_connect_ports);
        assert_eq!(attempted_widen.allow_cidrs_v4, parent.allow_cidrs_v4);
        assert_eq!(attempted_widen.max_sockets, 4);

        // 2. Narrowing CIDR (10.0.0.0/8 ∩ 10.0.2.0/24 = 10.0.2.0/24) + narrowing max_sockets.
        let mut child_mask = NetPolicy::full();
        child_mask.allow_cidrs_v4[0] = (u32::from_be_bytes([10, 0, 2, 99]), 24);
        child_mask.max_sockets = 2;
        let narrowed = parent.attenuate(&child_mask);
        assert_eq!(narrowed.allow_cidrs_v4[0], (u32::from_be_bytes([10, 0, 2, 0]), 24));
        assert!(narrowed.allows_connect_v4([10, 0, 2, 2], 443));
        assert!(!narrowed.allows_connect_v4([10, 0, 3, 2], 443));
        assert!(!narrowed.allows_connect_v4([10, 0, 2, 2], 80));
        assert_eq!(narrowed.max_sockets, 2);

        // Attempting to raise max_sockets back to 10 keeps 2.
        let mut raise_quota = NetPolicy::full();
        raise_quota.max_sockets = 10;
        assert_eq!(narrowed.attenuate(&raise_quota).max_sockets, 2);

        // 3. Disjoint port intersection must fail closed (never widen to all-zero "any port").
        let mut port80_mask = NetPolicy::full();
        port80_mask.allow_connect_ports = [80, 0, 0, 0, 0, 0, 0, 0];
        let disjoint_ports = parent.attenuate(&port80_mask);
        assert!(!disjoint_ports.allows_connect_v4([10, 0, 2, 2], 80));
        assert!(!disjoint_ports.allows_connect_v4([10, 0, 2, 2], 443));
        assert!(!disjoint_ports.allows_connect_v4([10, 0, 2, 2], 22));
        assert!(!disjoint_ports.allows_udp(53));
        assert!(!disjoint_ports.allows_http_v4([10, 0, 2, 2], 443));

        // 4. Disjoint bind port intersection MUST fail closed.
        let srv_a = NetPolicy::http_server(&[8080, 8443]);
        let srv_b = NetPolicy::http_server(&[9000]);
        let disjoint_bind = srv_a.attenuate(&srv_b);
        assert!(!disjoint_bind.allows_bind(8080));
        assert!(!disjoint_bind.allows_bind(9000));
        assert!(!disjoint_bind.allows_bind(80));

        // Overlapping bind port intersection keeps ONLY the shared port.
        let srv_c = NetPolicy::http_server(&[8443, 9000]);
        let shared_bind = srv_a.attenuate(&srv_c);
        assert!(shared_bind.allows_bind(8443));
        assert!(!shared_bind.allows_bind(8080));
        assert!(!shared_bind.allows_bind(9000));

        // 5. Disjoint CIDR intersection MUST fail closed on IPv4 while preserving IPv6.
        let mut other_cidr = NetPolicy::full();
        other_cidr.allow_cidrs_v4[0] = (u32::from_be_bytes([192, 168, 1, 0]), 24);
        let disjoint_cidr = parent.attenuate(&other_cidr);
        assert!(!disjoint_cidr.allows_connect_v4([10, 0, 2, 2], 443));
        assert!(!disjoint_cidr.allows_connect_v4([192, 168, 1, 1], 443));
        assert!((disjoint_cidr.flags & NET_CAP_IPV4) == 0);
        assert!(disjoint_cidr.allows_connect_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            443
        ));
    }

    #[test]
    fn net_policy_and_ipv6_wire_codecs_roundtrip() {
        let mut policy = NetPolicy::outbound_https_only();
        policy.allow_bind_ports = [8080, 8443, 0, 0, 0, 0, 0, 0];
        policy.allow_cidrs_v4 = [
            (u32::from_be_bytes([10, 0, 2, 0]), 24),
            (u32::from_be_bytes([198, 51, 100, 0]), 24),
            (0, 0),
            (0, 0),
        ];
        policy.max_sockets = 12;

        let mut buf = [0u8; NET_POLICY_WIRE_SIZE];
        assert_eq!(policy.encode(&mut buf), Some(NET_POLICY_WIRE_SIZE));
        assert_eq!(NetPolicy::decode(&buf), Some(policy));
        assert_eq!(NetPolicy::decode(&buf[..NET_POLICY_WIRE_SIZE - 1]), None);

        // Corrupt prefix_len > 32 must be rejected on decode.
        let mut bad_prefix = buf;
        bad_prefix[4 + 16 + 16 + 4] = 33;
        assert_eq!(NetPolicy::decode(&bad_prefix), None);

        // Corrupt non-zero IP with prefix_len == 0 must be rejected on decode.
        let mut bad_zero_prefix = buf;
        bad_zero_prefix[4 + 16 + 16 + 4] = 0;
        assert_eq!(NetPolicy::decode(&bad_zero_prefix), None);

        // NetIpv6Info roundtrip.
        let v6_info = NetIpv6Info {
            link_local: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0x00, 0xff, 0xfe, 0x12, 0x34, 0x56],
            global: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42],
            router: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01],
            router_mac: [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02],
            has_global: 1,
            has_router: 1,
        };
        let encoded_v6 = v6_info.to_bytes();
        assert_eq!(NetIpv6Info::from_bytes(&encoded_v6), Some(v6_info));
        assert_eq!(v6_info.global_addr(), Some(v6_info.global));
        assert_eq!(v6_info.router_info(), Some((v6_info.router, v6_info.router_mac)));
        assert_eq!(NetIpv6Info::from_bytes(&encoded_v6[..32]), None);

        // UdpRecvHeaderV6 roundtrip.
        let uh6 = UdpRecvHeaderV6 {
            src_ip: v6_info.global,
            src_port: 5353,
            payload_len: 128,
        };
        let ubytes = uh6.to_bytes();
        assert_eq!(UdpRecvHeaderV6::from_bytes(&ubytes), Some(uh6));
        assert_eq!(UdpRecvHeaderV6::from_bytes(&ubytes[..12]), None);

        // TcpAcceptedV6 peer codec roundtrip.
        let peer_bytes = TcpAcceptedV6::encode_peer(v6_info.link_local, 49152, true);
        let acc6 = TcpAcceptedV6::decode_peer(99, &peer_bytes).expect("decode peer");
        assert_eq!(acc6.conn_id, 99);
        assert_eq!(acc6.peer_ip, v6_info.link_local);
        assert_eq!(acc6.peer_port, 49152);
        assert!(acc6.is_v6);
        let mut bad_peer = peer_bytes;
        bad_peer[18] = 2; // invalid bool
        assert_eq!(TcpAcceptedV6::decode_peer(99, &bad_peer), None);

        // ipv6 u64 pair pack/unpack roundtrip.
        let (hi, lo) = ipv6_to_u64_pair(v6_info.global);
        assert_eq!(ipv6_from_u64_pair(hi, lo), v6_info.global);
    }

    #[test]
    fn net_service_client_ipv6_and_policy_rpc_loopback() {
        let mut sys_backing = RingBacking::new();
        let (sys_prod, mut sys_cons) = sys_backing.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, mut peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        let expected_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xff, 0xfe, 0x12, 0x34, 0x56];
        let expected_glb = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
        let expected_rtr = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
        let expected_aaaa = [0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x02];

        let server_thread = thread::spawn(move || {
            let mut server_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let mut active_policy = NetPolicy::full();
            let mut udp6_inbox: VecDeque<([u8; 16], u16, u16, Vec<u8>)> = VecDeque::new();
            let mut v6_listening: Option<(u16, bool)> = None;
            let mut v6_accepted_once = false;

            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut done = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let reply = match sqe.opcode {
                        net_op::SET_CLIENT_POLICY => {
                            let res = match server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(NetPolicy::decode)
                            {
                                Some(pol) => {
                                    if sqe.args[0] == NET_POLICY_SELF
                                        || (sqe.args[1] & NET_POLICY_FLAG_ATTENUATE) != 0
                                    {
                                        active_policy = active_policy.attenuate(&pol);
                                    } else {
                                        active_policy = pol;
                                    }
                                    errno::OK
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        net_op::GET_CLIENT_POLICY => {
                            let bytes = active_policy.to_bytes();
                            let res = match server_slab.slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                bytes.len() as u32,
                            ) {
                                Some(dst) => {
                                    dst.copy_from_slice(&bytes);
                                    bytes.len() as i64
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        net_op::IPV6_INFO => {
                            let info = NetIpv6Info {
                                link_local: expected_ll,
                                global: expected_glb,
                                router: expected_rtr,
                                router_mac: [0x52, 0x55, 0, 0, 0, 1],
                                has_global: 1,
                                has_router: 1,
                            };
                            let bytes = info.to_bytes();
                            let res = match server_slab.slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                bytes.len() as u32,
                            ) {
                                Some(dst) => {
                                    dst.copy_from_slice(&bytes);
                                    bytes.len() as i64
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        net_op::DNS_RESOLVE_AAAA => {
                            let res = if !active_policy.allows_dns()
                                || (active_policy.flags & NET_CAP_IPV6) == 0
                            {
                                errno::ERR_PERM
                            } else {
                                let host = server_slab
                                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .and_then(|b| core::str::from_utf8(b).ok())
                                    .map(std::string::String::from);
                                match host.as_deref() {
                                    Some("v6.cairn.os") => {
                                        match server_slab.slot_slice_mut(sqe.slot_idx, 0, 16) {
                                            Some(dst) => {
                                                dst.copy_from_slice(&expected_aaaa);
                                                16
                                            }
                                            None => errno::ERR_INVAL,
                                        }
                                    }
                                    _ => errno::ERR_INVAL,
                                }
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        net_op::TCP_CONNECT_V6 => {
                            let dst = ipv6_from_u64_pair(sqe.args[0], sqe.args[1]);
                            let port = sqe.args[2] as u16;
                            if !active_policy.allows_connect_v6(dst, port) {
                                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                            } else {
                                Cqe::simple(sqe.user_data, 42, 0)
                            }
                        }
                        net_op::TCP_LISTEN_V6 => {
                            let port = sqe.args[0] as u16;
                            let v6_only = sqe.args[1] != 0;
                            if !active_policy.allows_bind_v6(port) {
                                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                            } else {
                                v6_listening = Some((port, v6_only));
                                Cqe::simple(sqe.user_data, port as i64, 0)
                            }
                        }
                        net_op::TCP_ACCEPT_V6 => {
                            let port = sqe.args[0] as u16;
                            let res = if v6_listening.map(|(p, _)| p) == Some(port)
                                && !v6_accepted_once
                            {
                                v6_accepted_once = true;
                                let peer = TcpAcceptedV6::encode_peer(expected_aaaa, 55123, true);
                                match server_slab.slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    TCP_ACCEPTED_V6_WIRE_SIZE as u32,
                                ) {
                                    Some(dst) => {
                                        dst.copy_from_slice(&peer);
                                        77
                                    }
                                    None => errno::ERR_INVAL,
                                }
                            } else {
                                errno::ERR_AGAIN
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                55123,
                            )
                        }
                        net_op::UDP_SEND_V6 => {
                            let dst = ipv6_from_u64_pair(sqe.args[0], sqe.args[1]);
                            let src_port = (sqe.args[2] >> 16) as u16;
                            let dst_port = (sqe.args[2] & 0xFFFF) as u16;
                            let res = if !active_policy.allows_udp_v6(dst, dst_port) {
                                errno::ERR_PERM
                            } else {
                                let payload = server_slab
                                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .unwrap_or(&[])
                                    .to_vec();
                                udp6_inbox.push_back((dst, dst_port, src_port, payload));
                                sqe.len as i64
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        net_op::UDP_RECV_V6 => {
                            let local_port = sqe.args[0] as u16;
                            let res = if let Some(pos) =
                                udp6_inbox.iter().position(|(_, _, lp, _)| *lp == local_port)
                            {
                                let (sip, sport, _, data) = udp6_inbox.remove(pos).unwrap();
                                let hdr = UdpRecvHeaderV6 {
                                    src_ip: sip,
                                    src_port: sport,
                                    payload_len: data.len() as u16,
                                };
                                let total = UDP_RECV_V6_HEADER_SIZE + data.len();
                                match server_slab.slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    total as u32,
                                ) {
                                    Some(dst) => {
                                        dst[..UDP_RECV_V6_HEADER_SIZE]
                                            .copy_from_slice(&hdr.to_bytes());
                                        dst[UDP_RECV_V6_HEADER_SIZE..total]
                                            .copy_from_slice(&data);
                                        total as i64
                                    }
                                    None => errno::ERR_INVAL,
                                }
                            } else {
                                errno::ERR_AGAIN
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        net_op::PING6 => {
                            let dst = ipv6_from_u64_pair(sqe.args[0], sqe.args[1]);
                            let seq = sqe.args[2] as u16;
                            if !active_policy.allows_icmp_v6(dst) {
                                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                            } else {
                                Cqe {
                                    user_data: sqe.user_data,
                                    result: 350, // 350 us RTT
                                    flags: 0,
                                    aux32: seq as u32,
                                    aux64: 350,
                                }
                            }
                        }
                        net_op::SHUTDOWN => {
                            done = true;
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                    };

                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                    if done {
                        break;
                    }
                }

                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                    if done {
                        break;
                    }
                    continue;
                }
                if peer_cons.arm_notify_and_check_empty() {
                    thread::yield_now();
                }
            }
        });

        let mut client = NetServiceClient::new(peer_prod, client_slab, CapId(45));

        // 1. IPV6_INFO + DNS_RESOLVE_AAAA + PING6
        let info6 = client.ipv6_info(&mut sys).expect("ipv6_info");
        assert_eq!(info6.link_local, expected_ll);
        assert_eq!(info6.global_addr(), Some(expected_glb));
        assert_eq!(info6.router_info(), Some((expected_rtr, [0x52, 0x55, 0, 0, 0, 1])));
        assert_eq!(
            client.dns_resolve_aaaa(&mut sys, "v6.cairn.os", None),
            Ok(expected_aaaa)
        );
        assert_eq!(client.ping6(&mut sys, expected_rtr, 3, 16), Ok(350));

        // 2. TCP_LISTEN_V6 + TCP_ACCEPT_V6 + TCP_CONNECT_V6
        assert_eq!(client.tcp_listen_v6(&mut sys, 8443, true), Ok(8443));
        let acc6 = client
            .tcp_accept_v6(&mut sys, 8443, 4)
            .expect("tcp_accept_v6")
            .expect("accepted v6");
        assert_eq!(acc6.conn_id, 77);
        assert_eq!(acc6.peer_ip, expected_aaaa);
        assert_eq!(acc6.peer_port, 55123);
        assert!(acc6.is_v6);
        assert_eq!(client.tcp_accept_v6(&mut sys, 8443, 0), Ok(None));
        assert_eq!(client.tcp_connect_v6(&mut sys, expected_aaaa, 443, 16), Ok(42));

        // 3. UDP_SEND_V6 + UDP_RECV_V6
        assert_eq!(
            client.udp_send_v6(&mut sys, expected_aaaa, 5353, 45000, b"hello-v6"),
            Ok(8)
        );
        let mut u6_buf = [0u8; 64];
        let (sip6, sport6, u6_len) = client
            .udp_recv_v6(&mut sys, 45000, 0, &mut u6_buf)
            .expect("udp_recv_v6")
            .expect("dgram v6");
        assert_eq!(sip6, expected_aaaa);
        assert_eq!(sport6, 5353);
        assert_eq!(&u6_buf[..u6_len], b"hello-v6");
        assert_eq!(client.udp_recv_v6(&mut sys, 45000, 0, &mut u6_buf), Ok(None));

        // 4. Self-attenuation to outbound_https_only() enforces ERR_PERM and cannot be widened.
        assert_eq!(client.get_client_policy(&mut sys, NET_POLICY_SELF), Ok(NetPolicy::full()));
        client
            .attenuate_self_policy(&mut sys, &NetPolicy::outbound_https_only())
            .expect("self-attenuate");
        assert_eq!(
            client.get_client_policy(&mut sys, NET_POLICY_SELF),
            Ok(NetPolicy::outbound_https_only())
        );
        // Attempting to self-widen back to full() is a no-op (monotonic).
        client
            .attenuate_self_policy(&mut sys, &NetPolicy::full())
            .expect("monotonic no-op");
        assert_eq!(
            client.get_client_policy(&mut sys, NET_POLICY_SELF),
            Ok(NetPolicy::outbound_https_only())
        );

        // Allowed under outbound_https_only:
        assert_eq!(client.tcp_connect_v6(&mut sys, expected_aaaa, 443, 16), Ok(42));
        assert_eq!(
            client.dns_resolve_aaaa(&mut sys, "v6.cairn.os", None),
            Ok(expected_aaaa)
        );
        // Denied under outbound_https_only -> ERR_PERM:
        assert_eq!(
            client.tcp_connect_v6(&mut sys, expected_aaaa, 80, 16),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.tcp_listen_v6(&mut sys, 8080, false),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.udp_send_v6(&mut sys, expected_aaaa, 443, 45000, b"blocked"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.ping6(&mut sys, expected_rtr, 4, 16),
            Err(errno::ERR_PERM)
        );

        client.shutdown_service(&mut sys).expect("shutdown");
        server_thread.join().expect("server thread panicked");
        while sys_cons.pop_sqe().is_some() {}
    }

    #[test]
    fn declarative_net_conf_parse_format_and_validation() {
        let default_cfg = NetConfig::default();
        assert_eq!(default_cfg.interface, "eth0");
        assert_eq!(default_cfg.hostname, "cairn");
        assert!(default_cfg.dhcp);
        assert_eq!(default_cfg.fallback_ip, [10, 0, 2, 15]);
        assert_eq!(default_cfg.fallback_prefix, 24);
        assert_eq!(default_cfg.fallback_netmask(), [255, 255, 255, 0]);
        assert_eq!(default_cfg.fallback_gateway, [10, 0, 2, 2]);
        assert_eq!(default_cfg.dns, [10, 0, 2, 3]);
        assert_eq!(default_cfg.sntp_host, "pool.ntp.org");
        assert_eq!(default_cfg.default_ping_ip, [10, 0, 2, 2]);
        assert_eq!(default_cfg.default_ping_count, 3);
        assert_eq!(default_cfg.mtu, 1500);

        // Full custom config with comments & whitespace.
        let custom_src = "\
# Custom corporate network config
interface = virt0
hostname = cairn-lab
dhcp = false # static only
fallback_ip = 192.168.50.42
fallback_prefix = 16
fallback_gateway = 192.168.0.1
dns = 1.1.1.1
sntp_host = time.cloudflare.com
default_ping_ip = 1.1.1.1
default_ping_count = 5
mtu = 1420
";
        let cfg = parse_net_conf(custom_src).expect("parse custom net.conf");
        assert_eq!(cfg.interface, "virt0");
        assert_eq!(cfg.hostname, "cairn-lab");
        assert!(!cfg.dhcp);
        assert_eq!(cfg.fallback_ip, [192, 168, 50, 42]);
        assert_eq!(cfg.fallback_prefix, 16);
        assert_eq!(cfg.fallback_netmask(), [255, 255, 0, 0]);
        assert_eq!(cfg.fallback_gateway, [192, 168, 0, 1]);
        assert_eq!(cfg.dns, [1, 1, 1, 1]);
        assert_eq!(cfg.sntp_host, "time.cloudflare.com");
        assert_eq!(cfg.default_ping_ip, [1, 1, 1, 1]);
        assert_eq!(cfg.default_ping_count, 5);
        assert_eq!(cfg.mtu, 1420);

        // Canonical format -> parse round-trip.
        let formatted = format_net_conf(&cfg);
        let reparsed = parse_net_conf(&formatted).expect("round-trip net.conf");
        assert_eq!(reparsed, cfg);

        // Partial config retains defaults for omitted fields.
        let partial = parse_net_conf("sntp_host=time.nist.gov\ndefault_ping_count=4\n")
            .expect("partial net.conf");
        assert_eq!(partial.sntp_host, "time.nist.gov");
        assert_eq!(partial.default_ping_count, 4);
        assert_eq!(partial.fallback_ip, [10, 0, 2, 15]);

        // Validation rejections.
        assert_eq!(parse_net_conf("fallback_ip=999.0.0.1").unwrap_err().line, 1);
        assert_eq!(parse_net_conf("fallback_prefix=33").unwrap_err().line, 1);
        assert_eq!(parse_net_conf("dhcp=maybe").unwrap_err().line, 1);
        assert_eq!(parse_net_conf("mtu=128").unwrap_err().line, 1);
        assert_eq!(parse_net_conf("default_ping_count=0").unwrap_err().line, 1);
        assert_eq!(parse_net_conf("unknown_key=1").unwrap_err().line, 1);
        assert_eq!(parse_net_conf("missing_equals").unwrap_err().line, 1);

        // Prefix mask edge cases.
        assert_eq!(ipv4_prefix_to_mask(0), [0, 0, 0, 0]);
        assert_eq!(ipv4_prefix_to_mask(8), [255, 0, 0, 0]);
        assert_eq!(ipv4_prefix_to_mask(32), [255, 255, 255, 255]);
    }
}
