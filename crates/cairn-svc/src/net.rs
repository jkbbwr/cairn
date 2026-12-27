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
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

use cairn_abi::{CapId, RingProducer, Sqe, cap_rights, errno, opcode};
use cairn_rt::{SlabView, SystemRing, extract_grant_id};

use crate::rpc::{RpcClient, SysRingOps};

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
/// Allows clients (`cairn::task::io`) to test readiness of up to 1,024 sockets in L1 cache
/// (~2 ns, zero IPCs) and park at 0% CPU via Dekker `client_waiting` + `OP_WAIT_ANY`.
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

    /// Lock-free L1-cache check (~2 ns, zero IPCs) whether `conn_id` has RX data or EOF ready.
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

    /// Lock-free L1-cache check (~2 ns, zero IPCs) whether any listener has a pending accept.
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
        let flags_arg = if use_tls { HTTP_FLAG_TLS } else { 0 };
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

        // 100% of port 8080 connections go to Supervisor, with zero wakeups on Direct(0).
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

        // 100% of port 80 connections go to single subscriber Direct(0) and wake it.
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
}
