#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process VirtIO-PCI network driver & dual-stack TCP/IP/DNS/TLS
//! service domain (`net-svc`, protocol `cairn.net.v1`).
//!
//! Features:
//! - Isolated `VSpace` and native hardware `IommuDomain`.
//! - Multi-VCore VirtIO-Net Multiqueue (`VIRTIO_NET_F_MQ`) with zero-overhead single-queue
//!   fallback when the NIC advertises 1 queue pair.
//! - Per-client monotonically attenuated network capabilities ([`NetPolicy`]) enforced on
//!   every client request (`ERR_PERM` on violation).
//! - Full dual-stack IPv4 + IPv6 (`IPV6_INFO`, `DNS_RESOLVE_AAAA`, `TCP_CONNECT_V6`,
//!   `TCP_LISTEN_V6`, `TCP_ACCEPT_V6`, `UDP_SEND_V6`, `UDP_RECV_V6`, `PING6`, dual-stack `HTTP_GET`).

extern crate alloc;

mod dns_bridge;
mod mq;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::ptr::{self, NonNull};

use cairn_abi::{
    CLOCK_VDSO_MAGIC, ClockVdsoPage, ConsumerControl, ProducerControl, RingConsumer, iommu_kind,
};
use cairn_net::{
    IpAddr, Ipv4Addr, Ipv6Addr, MAX_NET_QUEUE_PAIRS, MQ_DMA_LEN, NetConfig, NetDevice, NetStack,
    TlsVerifyMode, VirtioNetDriver, default_root_ca_ders, format_ipv6, parse_url, sha256,
};
use cairn_rt::{
    CapId, Cqe, InflightSlotSet, PAGE_SIZE, SlabView, Sqe, SystemRing, UserBootstrap, enter_flags,
    errno, opcode, ring_enter, sqe_clock_vdso_map, sqe_flags,
};
use cairn_std::DemandZeroHeap;
use cairn_svc::net::{
    ClientKey, NET_CAP_HTTP, NET_CAP_IPV4, NET_CAP_IPV6, NET_CAP_UDP, NET_IPV6_INFO_SIZE,
    NET_POLICY_FLAG_ATTENUATE, NET_POLICY_SELF, NET_POLICY_WIRE_SIZE, NetAcceptRouter,
    NetConfig as DeclarativeNetConfig, NetIpv6Info, NetPolicy, PendingAccept,
    TCP_ACCEPTED_V6_WIRE_SIZE, TcpAcceptedV6, UDP_RECV_V6_HEADER_SIZE, UdpRecvHeaderV6,
    ipv6_from_u64_pair,
};
use cairn_svc::{
    DEFAULT_MAX_BATCH, HTTP_FLAG_INSECURE, HTTP_FLAG_TLS, MAX_NET_CLIENTS,
    NET_CLIENT_SLAB_SLOT_SIZE, NET_INFO_SIZE, NET_READINESS_WORDS, NET_SVC_SHUTDOWN_MARKER,
    NetInfo, NetReadinessPage, RpcServer, SVC_OP_DESCRIBE, ServerAction, TextWriter,
    UDP_RECV_HEADER_SIZE, UdpRecvHeader, net_op,
};

use dns_bridge::{DEFAULT_UPSTREAM_DNS_TTL_SECS, DnsCacheBridge};
use mq::{NetSvcDevice, QueueStats};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const BAR_MAP_BASE_VA: u64 = 0x0000_0000_0700_0000;
const DMA_VA: u64 = 0x0000_0000_0A00_0000;
const DMA_IOVA: u64 = 0x0000_0000_2800_0000;
const CLIENT_RING_BASE_VA: u64 = 0x0000_0000_0D00_0000;
const CLIENT_RING_STRIDE: u64 = 0x0010_0000; // 1 MiB per client ring+slab slot
const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 8 * 1024 * 1024;
const SERVER_MULTI_SPIN_ITERS: u32 = 2048;
const NET_IRQ_WATCH_IDX: u64 = 2;
const DESCRIBE_MAX_LEN: u32 = 1024;

const DEFAULT_NET_POLLS: usize = 4096;
const SYS_UD_DOORBELL_BASE: u64 = 0x9E00_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0A00;

fn iommu_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "SMMUv3",
        iommu_kind::INTEL_VTD => "VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V",
        _ => "identity",
    }
}

fn write_describe(
    dst: &mut [u8],
    info: &NetInfo,
    ipv6_info: &NetIpv6Info,
    net_conf: &DeclarativeNetConfig,
    qstats: &QueueStats,
    dns_hits: u64,
    dns_misses: u64,
    dns_remote: bool,
    requests_served: u64,
) -> usize {
    let mut w = TextWriter::new(dst);
    w.write_str("service  : net-svc\n");
    w.write_str("protocol : cairn.net.v1\n");
    w.write_str(
        "ops      : INFO(1) PING(2) DNS(3) HTTP(4,14) TCP(5-9,12) UDP(10-11) POLICY(17-18) IPV6(19-26) CONF(27) SHUTDOWN(13) DESCRIBE(65535)\n",
    );
    w.write_str("iface    : ");
    w.write_str(&net_conf.interface);
    w.write_str(" (host=");
    w.write_str(&net_conf.hostname);
    w.write_str(" mtu=");
    w.write_u64(net_conf.mtu as u64);
    w.write_str(" dhcp=");
    w.write_str(if net_conf.dhcp { "on" } else { "off" });
    w.write_str(")\nmac      : ");
    w.write_mac(info.mac);
    w.write_str("\nip       : ");
    w.write_ipv4(info.ip);
    w.write_str("\ndns      : ");
    w.write_ipv4(info.dns);
    w.write_str("\nipv6     : ");
    let ll_str = format_ipv6(Ipv6Addr(ipv6_info.link_local));
    w.write_str(&ll_str);
    w.write_str("\niommu    : ");
    w.write_str(iommu_name(info.iommu_kind));
    w.write_str("\nactive_queue_pairs   : ");
    w.write_u64(qstats.active_queue_pairs as u64);
    w.write_str("\nrx_packets_per_queue :");
    let qn = qstats.active_queue_pairs.min(MAX_NET_QUEUE_PAIRS);
    for q in 0..qn {
        w.write_str(" q");
        w.write_u64(q as u64);
        w.write_str("=");
        w.write_u64(qstats.rx_packets[q]);
    }
    w.write_str("\ntx_packets_per_queue :");
    for q in 0..qn {
        w.write_str(" q");
        w.write_u64(q as u64);
        w.write_str("=");
        w.write_u64(qstats.tx_packets[q]);
    }
    w.write_str("\ndns_backend          : ");
    w.write_str(if dns_remote {
        "dns-svc (cairn.dns.v1)"
    } else {
        "embedded (DnsEngine)"
    });
    w.write_str("\ndns_cache_hits       : ");
    w.write_u64(dns_hits);
    w.write_str("\ndns_cache_misses     : ");
    w.write_u64(dns_misses);
    w.write_str("\nrequests : ");
    w.write_u64(requests_served);
    w.write_str("\n");
    w.written()
}

/// Parses `"http[s]://host[:port][/path]"` (including bracketed IPv6 literals such as
/// `http://[::1]:8080/path`) or legacy bare `"host[:port][/path]"` into
/// `(is_tls, host, literal_ip, port, path)`.
fn parse_http_target<'a>(
    url: &'a str,
    force_tls: bool,
) -> Option<(bool, &'a str, Option<IpAddr>, u16, &'a str)> {
    if url.starts_with("http://") || url.starts_with("https://") {
        let parsed = parse_url(url).ok()?;
        let is_tls = parsed.is_https || force_tls;
        return Some((is_tls, parsed.host, parsed.ip, parsed.port, parsed.path));
    }

    let (authority, path) = match url.find('/') {
        Some(idx) => (&url[..idx], &url[idx..]),
        None => (url, "/"),
    };
    if authority.is_empty() {
        return None;
    }

    let default_port = if force_tls { 443 } else { 80 };
    if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let v6_str = &after_open[..close_idx];
        let v6 = Ipv6Addr::parse(v6_str)?;
        let tail = &after_open[close_idx + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            let p_str = tail.strip_prefix(':')?;
            let p = p_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        return Some((force_tls, v6_str, Some(IpAddr::V6(v6.0)), port, path));
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) if !h.is_empty() && !h.contains(':') => {
            let p = p_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            (h, p)
        }
        _ => (authority, default_port),
    };
    if host.is_empty() {
        return None;
    }
    let literal_ip = Ipv4Addr::parse(host).map(|v4| IpAddr::V4(v4.0));
    Some((force_tls, host, literal_ip, port, path))
}

/// Queries wall-clock Unix epoch seconds from the kernel RTC (`OP_SYS_INFO`, `args[0] = 4`)
/// for strict X.509 certificate validity enforcement in TLS 1.3.
fn query_unix_secs(sys: &mut SystemRing, next_ud: &mut u64) -> u64 {
    sys.submit_sync(Sqe {
        opcode: opcode::OP_SYS_INFO,
        user_data: bump_ud(next_ud),
        args: [4, 0, 0, 0],
        ..Sqe::default()
    })
    .ok()
    .filter(|c| c.result >= 0)
    .map(|c| c.aux64)
    .unwrap_or(0)
}

/// Draws 64 bytes of fresh TLS 1.3 handshake entropy from the kernel CSPRNG via
/// `OP_RANDOM` (`sqe_flags::RANDOM_INLINE`, 8 independent 8-byte `aux64` draws).
///
/// Falls back to a SHA-256 timestamp/MAC/domain/counter mix **only** if `OP_RANDOM`
/// returns `ERR_NOSYS`.
fn derive_tls_entropy(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    mac: [u8; 6],
    domain_id: u32,
    counter: u64,
) -> [u8; 64] {
    let mut raw = [0u8; 64];
    let mut csprng_ok = true;
    for chunk in raw.chunks_exact_mut(8) {
        match sys.submit_sync(Sqe {
            opcode: opcode::OP_RANDOM,
            flags: sqe_flags::RANDOM_INLINE,
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => {
                chunk.copy_from_slice(&cqe.aux64.to_le_bytes());
            }
            Ok(cqe) if cqe.result == errno::ERR_NOSYS => {
                csprng_ok = false;
                break;
            }
            Err(errno::ERR_NOSYS) => {
                csprng_ok = false;
                break;
            }
            _ => {
                csprng_ok = false;
                break;
            }
        }
    }

    if csprng_ok {
        return raw;
    }

    let clock_mix = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: bump_ud(next_ud),
            args: [3, 0, 0, 0],
            ..Sqe::default()
        })
        .map(|c| c.aux64 ^ (c.result as u64))
        .unwrap_or(0);

    let mut seed_a = [0u8; 32];
    seed_a[0..6].copy_from_slice(&mac);
    seed_a[6..10].copy_from_slice(&domain_id.to_le_bytes());
    seed_a[10..18].copy_from_slice(&counter.to_le_bytes());
    seed_a[18..26].copy_from_slice(&clock_mix.to_le_bytes());
    seed_a[26..32].copy_from_slice(b"CAIRN1");

    let mut seed_b = seed_a;
    seed_b[26..32].copy_from_slice(b"CAIRN2");

    let part_a = sha256(&seed_a);
    let part_b = sha256(&seed_b);

    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(&part_a);
    out[32..64].copy_from_slice(&part_b);
    out
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

#[inline]
fn yield_vcore() {
    let _ = ring_enter(enter_flags::YIELD, 0, 0);
}

fn current_net_info(stack: Option<&NetStack<NetSvcDevice>>, dns: Ipv4Addr) -> NetInfo {
    match stack {
        Some(st) => {
            let cfg = st.config();
            NetInfo {
                mac: st.mac(),
                link_up: 1,
                _reserved0: 0,
                ip: cfg.ip.octets(),
                mask: cfg.mask.octets(),
                gateway: cfg.gateway.octets(),
                dns: dns.octets(),
                iommu_kind: st.device().iommu_kind(),
                _reserved1: 0,
            }
        }
        None => NetInfo {
            mac: [0; 6],
            link_up: 0,
            _reserved0: 0,
            ip: [0; 4],
            mask: [0; 4],
            gateway: [0; 4],
            dns: dns.octets(),
            iommu_kind: iommu_kind::IDENTITY_FALLBACK,
            _reserved1: 0,
        },
    }
}

fn current_ipv6_info(stack: Option<&NetStack<NetSvcDevice>>) -> NetIpv6Info {
    match stack {
        Some(st) => {
            let link_local = st.ipv6_link_local().octets();
            let (global, has_global) = match st.ipv6_global() {
                Some(g) => (g.octets(), 1),
                None => ([0u8; 16], 0),
            };
            let (router, router_mac, has_router) = match st.ipv6_router() {
                Some((r, mac)) => (r.octets(), mac, 1),
                None => ([0u8; 16], [0u8; 6], 0),
            };
            NetIpv6Info {
                link_local,
                global,
                router,
                router_mac,
                has_global,
                has_router,
            }
        }
        None => NetIpv6Info::default(),
    }
}

fn current_queue_stats(stack: Option<&NetStack<NetSvcDevice>>) -> QueueStats {
    match stack {
        Some(st) => st.device().queue_stats(),
        None => QueueStats::default(),
    }
}

const CLIENT_EP_CAP_BASE: u32 = 160;

struct NetClientSlot {
    server: RpcServer,
    base_va: u64,
    map_len: u64,
    db_cap: CapId,
    endpoint_cap: CapId,
    readiness_va: u64,
}

impl NetClientSlot {
    #[inline]
    fn readiness(&self) -> Option<&NetReadinessPage> {
        if self.readiness_va == 0 {
            return None;
        }
        // SAFETY: `readiness_va` points to the reserved last page-aligned slab slot mapped RW
        // for the lifetime of this `NetClientSlot`.
        Some(unsafe { &*(self.readiness_va as *const NetReadinessPage) })
    }
}

#[derive(Clone, Copy)]
struct PendingAcceptV6 {
    port: u16,
    conn_id: usize,
    peer_ip: [u8; 16],
    peer_port: u16,
    is_v6: bool,
}

fn ipv4_to_v4mapped_v6(ip: [u8; 4]) -> [u8; 16] {
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, ip[0], ip[1], ip[2], ip[3],
    ]
}

fn distribute_pending_accepts(st: &mut NetState) {
    let mut newly_accepted = Vec::new();
    if let Some(net) = st.stack.as_mut() {
        while let Some(item) = net.tcp_pop_accepted_ip() {
            newly_accepted.push(item);
        }
    }
    for (port, conn_id, peer_ip, peer_port) in newly_accepted {
        match peer_ip {
            IpAddr::V4(v4) => {
                let pending = PendingAccept {
                    port,
                    conn_id,
                    peer_ip: v4,
                    peer_port,
                };
                if st.router.distribute_accept(pending).is_none()
                    && let Some(net) = st.stack.as_mut()
                {
                    let _ = net.tcp_close(conn_id);
                }
            }
            IpAddr::V6(v6) => {
                if let Some(target) = st.router.pick_subscriber(port) {
                    if let Some(q) = st.v6_accepts_mut(target) {
                        q.push_back(PendingAcceptV6 {
                            port,
                            conn_id,
                            peer_ip: v6,
                            peer_port,
                            is_v6: true,
                        });
                    }
                    st.router.set_conn_owner(conn_id, target);
                } else if let Some(net) = st.stack.as_mut() {
                    let _ = net.tcp_close(conn_id);
                }
            }
        }
    }
}

fn sync_single_client_readiness(
    st: &mut NetState,
    slot_idx: usize,
    client: &NetClientSlot,
    global_rx: &[u64; NET_READINESS_WORDS],
    sys: &mut SystemRing,
    allow_wake: bool,
) {
    if let Some(page) = client.readiness()
        && st.router.sync_client_readiness(
            ClientKey::Direct(slot_idx),
            global_rx,
            page,
            allow_wake,
        )
        && client.db_cap != CapId::INVALID
    {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_DOORBELL_RING,
            cap_or_grant: client.db_cap.raw(),
            user_data: bump_ud(&mut st.next_ud),
            ..Sqe::default()
        });
    }
}

fn sync_readiness_pages(
    st: &mut NetState,
    clients: &mut [Option<NetClientSlot>; MAX_NET_CLIENTS],
    active_client: Option<(usize, &NetClientSlot)>,
    sys: &mut SystemRing,
) {
    distribute_pending_accepts(st);
    let stack_dirty = st
        .stack
        .as_mut()
        .is_some_and(NetStack::take_readiness_dirty);
    let router_dirty = st.router.take_dirty();
    if !stack_dirty && !router_dirty {
        return;
    }
    let global_rx = st
        .stack
        .as_ref()
        .map_or([0u64; NET_READINESS_WORDS], |net| *net.tcp_rx_ready_words());

    if let Some((active_idx, active)) = active_client {
        sync_single_client_readiness(st, active_idx, active, &global_rx, sys, false);
    }
    for (idx, slot) in clients.iter().enumerate() {
        if let Some(client) = slot.as_ref() {
            sync_single_client_readiness(st, idx, client, &global_rx, sys, true);
        }
    }
}

struct NetState {
    stack: Option<NetStack<NetSvcDevice>>,
    net_conf: DeclarativeNetConfig,
    dns_server: Ipv4Addr,
    dns_bridge: DnsCacheBridge,
    router: NetAcceptRouter,
    supervisor_policy: NetPolicy,
    client_policies: [NetPolicy; MAX_NET_CLIENTS],
    supervisor_v6_accepts: VecDeque<PendingAcceptV6>,
    client_v6_accepts: [VecDeque<PendingAcceptV6>; MAX_NET_CLIENTS],
    supervisor_ep_cap: CapId,
    vdso_va: usize,
    next_ud: u64,
    domain_id: u32,
    requests_served: u64,
    last_http_id: u64,
    last_http_body: Vec<u8>,
}

impl NetState {
    #[inline]
    fn policy_for(&self, caller: ClientKey) -> NetPolicy {
        match caller {
            ClientKey::Supervisor => self.supervisor_policy,
            ClientKey::Direct(idx) => self
                .client_policies
                .get(idx)
                .copied()
                .unwrap_or_else(NetPolicy::none),
        }
    }

    fn set_policy(
        &mut self,
        caller: ClientKey,
        target: u64,
        flags: u64,
        requested: NetPolicy,
    ) -> i64 {
        let force_attenuate = (flags & NET_POLICY_FLAG_ATTENUATE) != 0;
        match caller {
            ClientKey::Supervisor => {
                if target == NET_POLICY_SELF {
                    self.supervisor_policy = if force_attenuate {
                        self.supervisor_policy.attenuate(&requested)
                    } else {
                        requested
                    };
                    errno::OK
                } else if (target as usize) < MAX_NET_CLIENTS {
                    let idx = target as usize;
                    self.client_policies[idx] = if force_attenuate {
                        self.client_policies[idx].attenuate(&requested)
                    } else {
                        requested
                    };
                    errno::OK
                } else {
                    errno::ERR_INVAL
                }
            }
            ClientKey::Direct(my_idx) => {
                // Direct clients may ONLY monotonically self-attenuate their own policy.
                if target != NET_POLICY_SELF && target != my_idx as u64 {
                    return errno::ERR_PERM;
                }
                if let Some(slot) = self.client_policies.get_mut(my_idx) {
                    *slot = slot.attenuate(&requested);
                    errno::OK
                } else {
                    errno::ERR_INVAL
                }
            }
        }
    }

    fn get_policy(&self, caller: ClientKey, target: u64) -> Result<NetPolicy, i64> {
        match caller {
            ClientKey::Supervisor => {
                if target == NET_POLICY_SELF {
                    Ok(self.supervisor_policy)
                } else if (target as usize) < MAX_NET_CLIENTS {
                    Ok(self.client_policies[target as usize])
                } else {
                    Err(errno::ERR_INVAL)
                }
            }
            ClientKey::Direct(my_idx) => {
                if target != NET_POLICY_SELF && target != my_idx as u64 {
                    return Err(errno::ERR_PERM);
                }
                self.client_policies
                    .get(my_idx)
                    .copied()
                    .ok_or(errno::ERR_INVAL)
            }
        }
    }

    #[inline]
    fn v6_accepts_mut(&mut self, key: ClientKey) -> Option<&mut VecDeque<PendingAcceptV6>> {
        match key {
            ClientKey::Supervisor => Some(&mut self.supervisor_v6_accepts),
            ClientKey::Direct(idx) => self.client_v6_accepts.get_mut(idx),
        }
    }

    fn pop_v6_accept(&mut self, key: ClientKey, port: u16) -> Option<PendingAcceptV6> {
        if let Some(q) = self.v6_accepts_mut(key)
            && let Some(pos) = q.iter().position(|a| a.port == port)
        {
            return q.remove(pos);
        }
        // Also allow dual-stack TCP_ACCEPT_V6 callers to receive IPv4 connections mapped as ::ffff:a.b.c.d.
        self.router
            .pop_pending_accept(key, port)
            .map(|a| PendingAcceptV6 {
                port: a.port,
                conn_id: a.conn_id,
                peer_ip: ipv4_to_v4mapped_v6(a.peer_ip),
                peer_port: a.peer_port,
                is_v6: false,
            })
    }

    #[inline]
    fn caller_owns_conn(&self, caller: ClientKey, conn_id: usize) -> bool {
        if caller == ClientKey::Supervisor {
            return true;
        }
        match self.router.conn_owner(conn_id) {
            Some(owner) => owner == caller,
            None => true,
        }
    }
}

fn prepare_net_sqe(sqe: &Sqe, slab: &SlabView, inflight: &mut InflightSlotSet) -> i64 {
    let uses_slab = matches!(
        sqe.opcode,
        net_op::INFO
            | net_op::DNS_RESOLVE
            | net_op::HTTP_GET
            | net_op::HTTP_READ_CHUNK
            | net_op::TCP_SEND
            | net_op::TCP_RECV
            | net_op::UDP_SEND
            | net_op::UDP_RECV
            | net_op::SET_CLIENT_POLICY
            | net_op::GET_CLIENT_POLICY
            | net_op::IPV6_INFO
            | net_op::DNS_RESOLVE_AAAA
            | net_op::UDP_SEND_V6
            | net_op::UDP_RECV_V6
            | net_op::TCP_ACCEPT_V6
            | net_op::LOAD_NET_CONF
    );
    if !uses_slab {
        return errno::OK;
    }
    let extra_valid = match sqe.opcode {
        net_op::INFO => (sqe.len as usize) >= NET_INFO_SIZE,
        net_op::SET_CLIENT_POLICY | net_op::GET_CLIENT_POLICY => {
            (sqe.len as usize) >= NET_POLICY_WIRE_SIZE
        }
        net_op::IPV6_INFO => (sqe.len as usize) >= NET_IPV6_INFO_SIZE,
        net_op::DNS_RESOLVE
        | net_op::TCP_RECV
        | net_op::HTTP_READ_CHUNK
        | net_op::LOAD_NET_CONF => sqe.len > 0,
        net_op::DNS_RESOLVE_AAAA => {
            sqe.len > 0 && slab.validate_range(sqe.slot_idx, 0, 16).is_some()
        }
        net_op::HTTP_GET => {
            let max_resp = sqe.args[2] as u32;
            sqe.len > 0
                && max_resp > 0
                && slab.validate_range(sqe.slot_idx, 0, max_resp).is_some()
        }
        net_op::TCP_SEND | net_op::UDP_SEND | net_op::UDP_SEND_V6 => true,
        net_op::UDP_RECV => (sqe.len as usize) >= UDP_RECV_HEADER_SIZE,
        net_op::UDP_RECV_V6 => (sqe.len as usize) >= UDP_RECV_V6_HEADER_SIZE,
        net_op::TCP_ACCEPT_V6 => (sqe.len as usize) >= TCP_ACCEPTED_V6_WIRE_SIZE,
        _ => false,
    };
    if !extra_valid {
        errno::ERR_INVAL
    } else {
        RpcServer::acquire_slab_range(slab, inflight, sqe, false)
    }
}

fn attach_direct_client(
    st: &mut NetState,
    clients: &mut [Option<NetClientSlot>; MAX_NET_CLIENTS],
    sys: &mut SystemRing,
    grant_id: u32,
    escrow_seq_token: u64,
    requested_slot_size: u32,
) -> Result<u32, i64> {
    if grant_id == 0 {
        return Err(errno::ERR_INVAL);
    }
    let Some(slot_idx) = clients.iter().position(Option::is_none) else {
        return Err(errno::ERR_BUSY);
    };
    let slot_size = if requested_slot_size != 0 {
        requested_slot_size
    } else {
        NET_CLIENT_SLAB_SLOT_SIZE
    };
    let base_va = CLIENT_RING_BASE_VA + (slot_idx as u64) * CLIENT_RING_STRIDE;
    let ep_cap = CapId(CLIENT_EP_CAP_BASE + slot_idx as u32);

    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_CLOSE,
        cap_or_grant: ep_cap.raw(),
        user_data: bump_ud(&mut st.next_ud),
        ..Sqe::default()
    });
    let recv_cqe = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_RECV,
        cap_or_grant: st.supervisor_ep_cap.raw(),
        user_data: bump_ud(&mut st.next_ud),
        args: [grant_id as u64, ep_cap.raw() as u64, escrow_seq_token, 0],
        ..Sqe::default()
    })?;
    if recv_cqe.result < 0 {
        return Err(recv_cqe.result);
    }

    let cqe = sys.submit_sync(Sqe {
        opcode: opcode::OP_RING_CREATE,
        flags: sqe_flags::RING_CREATE_RESET,
        cap_or_grant: ep_cap.raw(),
        user_data: bump_ud(&mut st.next_ud),
        args: [base_va, 0, 0, slot_size as u64],
        ..Sqe::default()
    })?;
    if cqe.result < 0 {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: ep_cap.raw(),
            user_data: bump_ud(&mut st.next_ud),
            ..Sqe::default()
        });
        return Err(cqe.result);
    }

    let db_cap = CapId(cqe.result as u32);
    let slab_slot = (cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (cqe.aux32 >> 16) as u16;
    let actual_slot_size = (cqe.aux64 >> 32) as u32;
    let ring_len = (cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_count = if actual_slot_size <= 4096 { 16 } else { 8 };
    let map_len = (2 * PAGE_SIZE as u64) + (actual_slot_size as u64) * (slot_count as u64);

    let prod_ptr = NonNull::new(base_va as *mut ProducerControl).ok_or(errno::ERR_INVAL)?;
    let cons_ptr =
        NonNull::new((base_va + PAGE_SIZE as u64) as *mut ConsumerControl).ok_or(errno::ERR_INVAL)?;
    let sq_ptr = NonNull::new((base_va + 64) as *mut Sqe).ok_or(errno::ERR_INVAL)?;
    let cq_ptr =
        NonNull::new((base_va + PAGE_SIZE as u64 + 64) as *mut Cqe).ok_or(errno::ERR_INVAL)?;

    let peer = unsafe { RingConsumer::new(prod_ptr, cons_ptr, sq_ptr, ring_len, cq_ptr, ring_len) };
    let slab = unsafe {
        SlabView::new(
            (base_va + 2 * PAGE_SIZE as u64) as *mut u8,
            slab_slot,
            slab_gen,
            actual_slot_size,
            slot_count,
        )
    };
    let readiness_va = if slot_count >= 2
        && (actual_slot_size as usize) >= core::mem::size_of::<NetReadinessPage>()
    {
        let va = base_va + 2 * PAGE_SIZE as u64 + ((slot_count - 1) as u64) * (actual_slot_size as u64);
        let page = unsafe { &*(va as *const NetReadinessPage) };
        page.init();
        va
    } else {
        0
    };
    st.router.reset_direct_client(slot_idx);
    st.client_policies[slot_idx] = NetPolicy::full();
    st.client_v6_accepts[slot_idx].clear();

    let srv = RpcServer::new(peer, slab, db_cap, 1)
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE | (((slot_idx as u64) + 1) << 40));

    clients[slot_idx] = Some(NetClientSlot {
        server: srv,
        base_va,
        map_len,
        db_cap,
        endpoint_cap: ep_cap,
        readiness_va,
    });
    Ok(slot_idx as u32)
}

fn detach_direct_client(
    st: &mut NetState,
    clients: &mut [Option<NetClientSlot>; MAX_NET_CLIENTS],
    sys: &mut SystemRing,
    slot_idx: usize,
) -> i64 {
    if slot_idx >= MAX_NET_CLIENTS {
        return errno::ERR_INVAL;
    }
    let Some(client) = clients[slot_idx].take() else {
        return errno::OK;
    };
    st.client_policies[slot_idx] = NetPolicy::full();
    let drained_v6: Vec<PendingAcceptV6> = st.client_v6_accepts[slot_idx].drain(..).collect();
    let cleanup = st.router.detach_client(ClientKey::Direct(slot_idx));

    for pending in drained_v6 {
        if let Some(new_owner) = st.router.pick_subscriber(pending.port) {
            if let Some(q) = st.v6_accepts_mut(new_owner) {
                q.push_back(pending);
            }
            st.router.set_conn_owner(pending.conn_id, new_owner);
        } else if let Some(net) = st.stack.as_mut() {
            let _ = net.tcp_close(pending.conn_id);
        }
    }

    if let Some(net) = st.stack.as_mut() {
        for port in cleanup.empty_ports {
            net.tcp_unlisten(port);
            while let Some(cid) = net.tcp_accept(port) {
                let _ = net.tcp_close(cid);
            }
        }
        for cid in cleanup.orphaned_conns {
            let _ = net.tcp_close(cid);
        }
    }
    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_CLOSE,
        cap_or_grant: client.endpoint_cap.raw(),
        user_data: bump_ud(&mut st.next_ud),
        ..Sqe::default()
    });
    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_REVOKE,
        flags: sqe_flags::FORCE_CASCADE,
        cap_or_grant: client.db_cap.raw(),
        user_data: bump_ud(&mut st.next_ud),
        ..Sqe::default()
    });
    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_MEM_UNMAP,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: bump_ud(&mut st.next_ud),
        args: [client.base_va, client.map_len, 0, 0],
        ..Sqe::default()
    });
    sync_readiness_pages(st, clients, None, sys);
    errno::OK
}

/// Reads monotonic nanoseconds from the read-only Clock vDSO page (zero-syscall, ~2 ns),
/// falling back to `OP_SYS_INFO(3)` if the vDSO page was not mapped.
#[inline]
fn monotonic_ns(vdso_va: usize, sys: &mut SystemRing, next_ud: &mut u64) -> Option<u64> {
    if vdso_va != 0 {
        let page = unsafe { &*(vdso_va as *const ClockVdsoPage) };
        if let Some(ns) = page.read_mono_ns() {
            return Some(ns);
        }
    }
    sys.submit_sync(Sqe {
        opcode: opcode::OP_SYS_INFO,
        user_data: bump_ud(next_ud),
        args: [3, 0, 0, 0],
        ..Sqe::default()
    })
    .ok()
    .filter(|c| c.result >= 0)
    .map(|c| c.aux64)
}

#[inline]
fn monotonic_ms(vdso_va: usize, sys: &mut SystemRing, next_ud: &mut u64) -> Option<u64> {
    monotonic_ns(vdso_va, sys, next_ud).map(|ns| ns / 1_000_000)
}

#[inline]
fn sync_stack_clock(st: &mut NetState, sys: &mut SystemRing) {
    if let Some(now_ms) = monotonic_ms(st.vdso_va, sys, &mut st.next_ud) {
        if let Some(net) = st.stack.as_mut() {
            net.set_monotonic_ms(now_ms);
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, 0) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    let mut next_ud: u64 = 1;

    // 1. Initialize lazy demand-zero heap for `cairn-net` (`alloc::vec::Vec`, DNS, TLS 1.3, MQ rings).
    if HEAP
        .init_via_system_ring(
            &mut sys,
            HEAP_BASE_VA,
            HEAP_SIZE_BYTES,
            bump_ud(&mut next_ud),
        )
        .is_err()
    {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    // 2. Register contiguous DMA region large enough for VirtIO-Net Multiqueue (`MQ_DMA_LEN`)
    //    and pre-touch every page before `OP_IOMMU_MAP`.
    match sys.submit_sync(Sqe {
        opcode: opcode::OP_ANON_RANGE_ADD,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: bump_ud(&mut next_ud),
        args: [DMA_VA, MQ_DMA_LEN, 0, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => {}
        _ => RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2),
    }

    let dma_pages = (MQ_DMA_LEN / PAGE_SIZE as u64) as usize;
    for page in 0..dma_pages {
        unsafe {
            ptr::write_volatile((DMA_VA + (page * PAGE_SIZE) as u64) as *mut u64, 0);
        }
    }

    // Map the kernel's read-only Clock vDSO page so TCP RTT/RTO/TIME_WAIT timers and PING6
    // RTT measurements run on real monotonic clocks (~2 ns read, zero syscall overhead).
    let vdso_va = match sys.submit_sync(sqe_clock_vdso_map(0, bump_ud(&mut next_ud))) {
        Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => {
            let va = cqe.aux64 as usize;
            let page = unsafe { &*(va as *const ClockVdsoPage) };
            if page.magic == CLOCK_VDSO_MAGIC {
                va
            } else {
                0
            }
        }
        _ => 0,
    };

    // 3. Probe and initialize VirtIO-PCI modern NIC with multiqueue (`VIRTIO_NET_F_MQ`)
    //    behind an isolated hardware IommuDomain, falling back cleanly to 1 queue pair.
    let drv_res = VirtioNetDriver::probe_and_init_mq(
        &mut sys,
        &mut next_ud,
        BAR_MAP_BASE_VA,
        DMA_VA,
        DMA_IOVA,
        MQ_DMA_LEN,
        MAX_NET_QUEUE_PAIRS,
    )
    .or_else(|_| {
        VirtioNetDriver::probe_and_init(
            &mut sys,
            &mut next_ud,
            BAR_MAP_BASE_VA,
            DMA_VA,
            DMA_IOVA,
        )
    });

    let mut stack = drv_res.ok().map(|drv| {
        let dev = NetSvcDevice::from_driver(drv, &mut sys, &mut next_ud);
        NetStack::new(dev, NetConfig::qemu_slirp())
    });

    if let (Some(net), Some(now_ms)) = (
        stack.as_mut(),
        monotonic_ms(vdso_va, &mut sys, &mut next_ud),
    ) {
        net.set_monotonic_ms(now_ms);
        // Kick off IPv6 Router Solicitation so SLAAC / default router discovery begins early.
        let _ = net.send_router_solicitation();
    }

    #[allow(unused_mut)]
    let mut irq_cap: Option<CapId> = None;
    if let Some(net) = stack.as_mut() {
        net.device().set_rx_interrupts(false);
        let hw_irq = net.device().irq_line();
        #[cfg(target_arch = "x86_64")]
        let irq_valid = hw_irq != 0 && hw_irq != 4;
        #[cfg(not(target_arch = "x86_64"))]
        let irq_valid = hw_irq != 0;
        if irq_valid {
            if let Ok(claim) = sys.submit_sync(Sqe {
                opcode: opcode::OP_IRQ_CLAIM,
                user_data: bump_ud(&mut next_ud),
                args: [hw_irq as u64, 0, 0, 0],
                ..Sqe::default()
            }) && claim.result >= 0
            {
                let cap = CapId(claim.result as u32);
                if let Ok(watch) = sys.submit_sync(Sqe {
                    opcode: opcode::OP_WATCH_ADD,
                    cap_or_grant: cap.raw(),
                    user_data: bump_ud(&mut next_ud),
                    args: [NET_IRQ_WATCH_IDX, 0, 0, 0],
                    ..Sqe::default()
                }) && watch.result >= 0
                {
                    let _ = net.device().ack_isr();
                    irq_cap = Some(cap);
                }
            }
        }
    }

    let local_v4 = stack
        .as_ref()
        .map(|net| net.config().ip.octets())
        .unwrap_or([10, 0, 2, 15]);
    let local_v6 = stack.as_ref().map(|net| net.ipv6_link_local().octets());
    let mut dns_bridge = DnsCacheBridge::new(local_v4, local_v6);
    dns_bridge.probe_and_attach(&boot, &mut sys, &mut next_ud);

    let default_conf = DeclarativeNetConfig::default();
    let mut state = NetState {
        stack,
        dns_server: Ipv4Addr(default_conf.dns),
        net_conf: default_conf,
        dns_bridge,
        router: NetAcceptRouter::new(),
        supervisor_policy: NetPolicy::full(),
        client_policies: [NetPolicy::full(); MAX_NET_CLIENTS],
        supervisor_v6_accepts: VecDeque::new(),
        client_v6_accepts: core::array::from_fn(|_| VecDeque::new()),
        supervisor_ep_cap: CapId(boot.cap_endpoint_cap),
        vdso_va,
        next_ud,
        domain_id: boot.domain_id,
        requests_served: 0,
        last_http_id: 0,
        last_http_body: Vec::new(),
    };
    let mut clients: [Option<NetClientSlot>; MAX_NET_CLIENTS] = core::array::from_fn(|_| None);

    fn dispatch_net_sqe(
        st: &mut NetState,
        clients: &mut [Option<NetClientSlot>; MAX_NET_CLIENTS],
        srv: &mut RpcServer,
        sys: &mut SystemRing,
        sqe: Sqe,
        err: i64,
        caller: ClientKey,
    ) -> ServerAction {
        let is_supervisor = caller == ClientKey::Supervisor;
        let policy = st.policy_for(caller);
        sync_stack_clock(st, sys);
        let mut is_shutdown = false;

        let reply = match sqe.opcode {
            net_op::ATTACH_CLIENT => {
                if !is_supervisor {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    match attach_direct_client(
                        st,
                        clients,
                        sys,
                        sqe.cap_or_grant,
                        sqe.args[1],
                        sqe.args[0] as u32,
                    ) {
                        Ok(slot) => Cqe::simple(sqe.user_data, slot as i64, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }
            }

            net_op::DETACH_CLIENT => {
                if !is_supervisor {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let res = detach_direct_client(st, clients, sys, sqe.args[0] as usize);
                    Cqe::simple(sqe.user_data, res, 0)
                }
            }

            net_op::SET_CLIENT_POLICY => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let decoded = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(NetPolicy::decode);
                    let _ = srv.release_slot(sqe.slot_idx);
                    let res = match decoded {
                        Some(pol) => st.set_policy(caller, sqe.args[0], sqe.args[1], pol),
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
            }

            net_op::GET_CLIENT_POLICY => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let res = match st.get_policy(caller, sqe.args[0]) {
                        Ok(pol) => {
                            let encoded = pol.to_bytes();
                            match srv.slab_mut().slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                NET_POLICY_WIRE_SIZE as u32,
                            ) {
                                Some(dst) => {
                                    dst.copy_from_slice(&encoded);
                                    NET_POLICY_WIRE_SIZE as i64
                                }
                                None => errno::ERR_INVAL,
                            }
                        }
                        Err(e) => e,
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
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

            net_op::INFO => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let info = current_net_info(st.stack.as_ref(), st.dns_server);
                    let encoded = info.to_bytes();
                    let res = match srv.slab_mut().slot_slice_mut(
                        sqe.slot_idx,
                        sqe.slab_offset,
                        NET_INFO_SIZE as u32,
                    ) {
                        Some(dst) => {
                            dst.copy_from_slice(&encoded);
                            NET_INFO_SIZE as i64
                        }
                        None => errno::ERR_INVAL,
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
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

            net_op::IPV6_INFO => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let info = current_ipv6_info(st.stack.as_ref());
                    let encoded = info.to_bytes();
                    let res = match srv.slab_mut().slot_slice_mut(
                        sqe.slot_idx,
                        sqe.slab_offset,
                        NET_IPV6_INFO_SIZE as u32,
                    ) {
                        Some(dst) => {
                            dst.copy_from_slice(&encoded);
                            NET_IPV6_INFO_SIZE as i64
                        }
                        None => errno::ERR_INVAL,
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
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
                let dst_ip = Ipv4Addr::from_u32(sqe.args[0] as u32);
                if !policy.allows_icmp_v4(dst_ip.octets()) {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let seq = sqe.args[1] as u16;
                    let polls = if sqe.args[2] == 0 {
                        DEFAULT_NET_POLLS
                    } else {
                        sqe.args[2] as usize
                    };
                    let res = match st.stack.as_mut() {
                        Some(net) => match net.ping(dst_ip, seq, polls, yield_vcore) {
                            Ok(echoed) => echoed as i64,
                            Err(e) => e,
                        },
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }
            }

            net_op::PING6 => {
                let dst_bytes = ipv6_from_u64_pair(sqe.args[0], sqe.args[1]);
                if !policy.allows_icmp_v6(dst_bytes) {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let dst_ip = Ipv6Addr::from_bytes(dst_bytes);
                    let seq = sqe.args[2] as u16;
                    let polls = if sqe.args[3] == 0 {
                        DEFAULT_NET_POLLS
                    } else {
                        sqe.args[3] as usize
                    };
                    let start_ns = monotonic_ns(st.vdso_va, sys, &mut st.next_ud).unwrap_or(0);
                    let ping_res = match st.stack.as_mut() {
                        Some(net) => net.ping6(dst_ip, seq, polls, yield_vcore),
                        None => Err(errno::ERR_INVAL),
                    };
                    match ping_res {
                        Ok(echoed) => {
                            let end_ns =
                                monotonic_ns(st.vdso_va, sys, &mut st.next_ud).unwrap_or(start_ns);
                            let rtt_us = end_ns.saturating_sub(start_ns) / 1_000;
                            Cqe {
                                user_data: sqe.user_data,
                                result: rtt_us.min(i64::MAX as u64) as i64,
                                flags: 0,
                                aux32: echoed as u32,
                                aux64: rtt_us,
                            }
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }
            }

            net_op::DNS_RESOLVE => {
                if err != errno::OK {
                    Cqe::simple(sqe.user_data, err, 0)
                } else if !policy.allows_dns() {
                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let server_ip = if sqe.args[0] == 0 {
                        st.dns_server
                    } else {
                        Ipv4Addr::from_u32(sqe.args[0] as u32)
                    };
                    let host_opt = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(|b| core::str::from_utf8(b).ok())
                        .map(String::from);
                    let _ = srv.release_slot(sqe.slot_idx);

                    let res = match host_opt {
                        Some(host) => {
                            let now_ns = monotonic_ns(st.vdso_va, sys, &mut st.next_ud).unwrap_or(0);
                            // 1. Consult DnsCacheBridge (dns-svc / embedded hosts + TTL cache) FIRST.
                            if let Some(cached_ip) = st.dns_bridge.lookup_a(sys, &host, now_ns) {
                                Ipv4Addr(cached_ip).to_u32() as i64
                            } else {
                                // 2. Cache miss -> perform upstream DNS lookup via cairn-net.
                                match st.stack.as_mut() {
                                    Some(net) => match net.dns_resolve(
                                        server_ip,
                                        &host,
                                        DEFAULT_NET_POLLS,
                                        yield_vcore,
                                    ) {
                                        Ok(ip) => {
                                            // 3. Writeback answer into DnsCacheBridge with TTL.
                                            let write_ns =
                                                monotonic_ns(st.vdso_va, sys, &mut st.next_ud)
                                                    .unwrap_or(now_ns);
                                            st.dns_bridge.insert_a(
                                                sys,
                                                &host,
                                                ip.octets(),
                                                DEFAULT_UPSTREAM_DNS_TTL_SECS,
                                                write_ns,
                                            );
                                            ip.to_u32() as i64
                                        }
                                        Err(e) => e,
                                    },
                                    None => errno::ERR_INVAL,
                                }
                            }
                        }
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }
            }

            net_op::DNS_RESOLVE_AAAA => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else if !policy.allows_dns() || (policy.flags & NET_CAP_IPV6) == 0 {
                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::slab(
                        sqe.user_data,
                        errno::ERR_PERM,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let server_ip = if sqe.args[0] == 0 {
                        IpAddr::V4(st.dns_server.octets())
                    } else {
                        IpAddr::V4(Ipv4Addr::from_u32(sqe.args[0] as u32).octets())
                    };
                    let host_opt = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(|b| core::str::from_utf8(b).ok())
                        .map(String::from);
                    let res = match host_opt {
                        Some(host) => {
                            let now_ns = monotonic_ns(st.vdso_va, sys, &mut st.next_ud).unwrap_or(0);
                            // 1. Consult DnsCacheBridge (dns-svc / embedded hosts + TTL cache) FIRST.
                            let resolved_v6 = if let Some(cached_v6) =
                                st.dns_bridge.lookup_aaaa(sys, &host, now_ns)
                            {
                                Ok(cached_v6)
                            } else {
                                // 2. Cache miss -> perform upstream AAAA lookup via cairn-net.
                                match st.stack.as_mut() {
                                    Some(net) => match net.dns_resolve_aaaa(
                                        server_ip,
                                        &host,
                                        DEFAULT_NET_POLLS,
                                        yield_vcore,
                                    ) {
                                        Ok(v6) => {
                                            // 3. Writeback answer into DnsCacheBridge with TTL.
                                            let write_ns =
                                                monotonic_ns(st.vdso_va, sys, &mut st.next_ud)
                                                    .unwrap_or(now_ns);
                                            st.dns_bridge.insert_aaaa(
                                                sys,
                                                &host,
                                                v6.octets(),
                                                DEFAULT_UPSTREAM_DNS_TTL_SECS,
                                                write_ns,
                                            );
                                            Ok(v6.octets())
                                        }
                                        Err(e) => Err(e),
                                    },
                                    None => Err(errno::ERR_INVAL),
                                }
                            };
                            match resolved_v6 {
                                Ok(v6_bytes) => {
                                    match srv.slab_mut().slot_slice_mut(sqe.slot_idx, 0, 16) {
                                        Some(dst) => {
                                            dst.copy_from_slice(&v6_bytes);
                                            16
                                        }
                                        None => errno::ERR_INVAL,
                                    }
                                }
                                Err(e) => e,
                            }
                        }
                        None => errno::ERR_INVAL,
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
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

            net_op::HTTP_GET => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else if (policy.flags & NET_CAP_HTTP) == 0 {
                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::slab(
                        sqe.user_data,
                        errno::ERR_PERM,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let url_opt = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(|b| core::str::from_utf8(b).ok())
                        .map(String::from);
                    let max_resp = sqe.args[2] as usize;
                    let force_tls = (sqe.args[1] & HTTP_FLAG_TLS) != 0;
                    let insecure = (sqe.args[1] & HTTP_FLAG_INSECURE) != 0;
                    let ip_hint = sqe.args[0] as u32;

                    let mut total_len: u32 = 0;
                    let result = match (st.stack.as_mut(), url_opt) {
                        (Some(net), Some(url)) => {
                            if let Some((is_tls, host, literal_ip, port, path)) =
                                parse_http_target(&url, force_tls)
                            {
                                let dst_res = if ip_hint != 0 {
                                    Ok(IpAddr::V4(Ipv4Addr::from_u32(ip_hint).octets()))
                                } else if let Some(ip) = literal_ip {
                                    Ok(ip)
                                } else if !policy.allows_dns() {
                                    Err(errno::ERR_PERM)
                                } else if (policy.flags & NET_CAP_IPV4) != 0 {
                                    let now_ns =
                                        monotonic_ns(st.vdso_va, sys, &mut st.next_ud).unwrap_or(0);
                                    if let Some(cached) = st.dns_bridge.lookup_a(sys, host, now_ns)
                                    {
                                        Ok(IpAddr::V4(cached))
                                    } else {
                                        net.dns_resolve(
                                            st.dns_server,
                                            host,
                                            DEFAULT_NET_POLLS,
                                            yield_vcore,
                                        )
                                        .map(|v4| {
                                            st.dns_bridge.insert_a(
                                                sys,
                                                host,
                                                v4.octets(),
                                                DEFAULT_UPSTREAM_DNS_TTL_SECS,
                                                now_ns,
                                            );
                                            IpAddr::V4(v4.octets())
                                        })
                                    }
                                } else if (policy.flags & NET_CAP_IPV6) != 0 {
                                    let now_ns =
                                        monotonic_ns(st.vdso_va, sys, &mut st.next_ud).unwrap_or(0);
                                    if let Some(cached) =
                                        st.dns_bridge.lookup_aaaa(sys, host, now_ns)
                                    {
                                        Ok(IpAddr::V6(cached))
                                    } else {
                                        net.dns_resolve_aaaa(
                                            IpAddr::V4(st.dns_server.octets()),
                                            host,
                                            DEFAULT_NET_POLLS,
                                            yield_vcore,
                                        )
                                        .map(|v6| {
                                            st.dns_bridge.insert_aaaa(
                                                sys,
                                                host,
                                                v6.octets(),
                                                DEFAULT_UPSTREAM_DNS_TTL_SECS,
                                                now_ns,
                                            );
                                            IpAddr::V6(v6.octets())
                                        })
                                    }
                                } else {
                                    Err(errno::ERR_PERM)
                                };

                                match dst_res {
                                    Ok(dst_ip) => {
                                        let allowed = match dst_ip {
                                            IpAddr::V4(v4) => policy.allows_http_v4(v4, port),
                                            IpAddr::V6(v6) => policy.allows_http_v6(v6, port),
                                        };
                                        if !allowed {
                                            errno::ERR_PERM
                                        } else {
                                            let fetch_res = if is_tls {
                                                let entropy = derive_tls_entropy(
                                                    sys,
                                                    &mut st.next_ud,
                                                    net.mac(),
                                                    st.domain_id,
                                                    st.requests_served,
                                                );
                                                if insecure {
                                                    net.https_get_verified_ip(
                                                        dst_ip,
                                                        port,
                                                        host,
                                                        path,
                                                        entropy,
                                                        TlsVerifyMode::InsecureNoVerify,
                                                        DEFAULT_NET_POLLS,
                                                        yield_vcore,
                                                    )
                                                } else {
                                                    let now_unix_secs =
                                                        query_unix_secs(sys, &mut st.next_ud);
                                                    let root_cas = default_root_ca_ders();
                                                    net.https_get_verified_ip(
                                                        dst_ip,
                                                        port,
                                                        host,
                                                        path,
                                                        entropy,
                                                        TlsVerifyMode::Strict {
                                                            root_cas_der: &root_cas,
                                                            now_unix_secs,
                                                        },
                                                        DEFAULT_NET_POLLS,
                                                        yield_vcore,
                                                    )
                                                }
                                            } else {
                                                net.http_get_ip(
                                                    dst_ip,
                                                    port,
                                                    host,
                                                    path,
                                                    DEFAULT_NET_POLLS,
                                                    yield_vcore,
                                                )
                                            };
                                            match fetch_res {
                                                Ok(resp) => {
                                                    total_len =
                                                        resp.len().min(u32::MAX as usize) as u32;
                                                    let copy_len = resp.len().min(max_resp);
                                                    let copy_res = if copy_len == 0 {
                                                        Ok(0i64)
                                                    } else {
                                                        match srv.slab_mut().slot_slice_mut(
                                                            sqe.slot_idx,
                                                            0,
                                                            copy_len as u32,
                                                        ) {
                                                            Some(dst) => {
                                                                dst.copy_from_slice(
                                                                    &resp[..copy_len],
                                                                );
                                                                Ok(copy_len as i64)
                                                            }
                                                            None => Err(errno::ERR_INVAL),
                                                        }
                                                    };
                                                    match copy_res {
                                                        Ok(written) => {
                                                            st.last_http_id = sqe.user_data;
                                                            st.last_http_body = resp;
                                                            written
                                                        }
                                                        Err(e) => e,
                                                    }
                                                }
                                                Err(e) => e,
                                            }
                                        }
                                    }
                                    Err(e) => e,
                                }
                            } else {
                                errno::ERR_INVAL
                            }
                        }
                        _ => errno::ERR_INVAL,
                    };

                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::slab(
                        sqe.user_data,
                        result,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        total_len,
                    )
                }
            }

            net_op::HTTP_READ_CHUNK => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else if (policy.flags & NET_CAP_HTTP) == 0 {
                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::slab(
                        sqe.user_data,
                        errno::ERR_PERM,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let transfer_id = sqe.args[0];
                    let offset = sqe.args[1] as usize;
                    let total = st.last_http_body.len();
                    let total_u32 = total.min(u32::MAX as usize) as u32;
                    let res = if st.last_http_id == 0
                        || (transfer_id != 0 && transfer_id != st.last_http_id)
                    {
                        errno::ERR_INVAL
                    } else if offset >= total {
                        0
                    } else {
                        let copy_len = (total - offset).min(sqe.len as usize);
                        match srv.slab_mut().slot_slice_mut(
                            sqe.slot_idx,
                            sqe.slab_offset,
                            copy_len as u32,
                        ) {
                            Some(dst) => {
                                dst.copy_from_slice(&st.last_http_body[offset..offset + copy_len]);
                                copy_len as i64
                            }
                            None => errno::ERR_INVAL,
                        }
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::slab(
                        sqe.user_data,
                        res,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        total_u32,
                    )
                }
            }

            net_op::TCP_LISTEN => {
                let port = sqe.args[0] as u16;
                if !policy.allows_bind_v4(port) {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let res = match st.stack.as_mut() {
                        Some(net) => {
                            net.tcp_listen(port);
                            st.router.subscribe(port, caller);
                            errno::OK
                        }
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }
            }

            net_op::TCP_LISTEN_V6 => {
                let port = sqe.args[0] as u16;
                let v6_only = sqe.args[1] != 0;
                if !policy.allows_bind_v6(port) {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let res = match st.stack.as_mut() {
                        Some(net) => {
                            if v6_only || (policy.flags & NET_CAP_IPV4) == 0 {
                                net.tcp_listen_v6_only(port);
                            } else {
                                net.tcp_listen(port);
                            }
                            st.router.subscribe(port, caller);
                            port as i64
                        }
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }
            }

            net_op::TCP_ACCEPT => {
                let port = sqe.args[0] as u16;
                let max_polls = sqe.args[1] as usize;
                if !policy.allows_bind_v4(port) {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else if st.stack.is_none() {
                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                } else {
                    let mut accepted = st.router.pop_pending_accept(caller, port);
                    if accepted.is_none() {
                        for attempt in 0..=max_polls {
                            if let Some(net) = st.stack.as_mut() {
                                let _ = net.poll_drain(32);
                            }
                            distribute_pending_accepts(st);
                            if let Some(acc) = st.router.pop_pending_accept(caller, port) {
                                accepted = Some(acc);
                                break;
                            }
                            if st.router.subscriber_count(port) == 0
                                && let Some(net) = st.stack.as_mut()
                                && let Some(cid) = net.tcp_accept(port)
                            {
                                let (peer_ip, peer_port) = net
                                    .tcp_peer_addr(cid)
                                    .unwrap_or((Ipv4Addr::UNSPECIFIED, 0));
                                st.router.set_conn_owner(cid, caller);
                                accepted = Some(PendingAccept {
                                    port,
                                    conn_id: cid,
                                    peer_ip: peer_ip.octets(),
                                    peer_port,
                                });
                                break;
                            }
                            if attempt < max_polls {
                                yield_vcore();
                            }
                        }
                    }
                    match accepted {
                        Some(acc) => Cqe {
                            user_data: sqe.user_data,
                            result: acc.conn_id as i64,
                            flags: 0,
                            aux32: acc.peer_port as u32,
                            aux64: u32::from_be_bytes(acc.peer_ip) as u64,
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_AGAIN, 0),
                    }
                }
            }

            net_op::TCP_ACCEPT_V6 => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let port = sqe.args[0] as u16;
                    let max_polls = sqe.args[1] as usize;
                    let (res, peer_port_aux) = if !policy.allows_bind_v6(port) {
                        (errno::ERR_PERM, 0u32)
                    } else if st.stack.is_none() {
                        (errno::ERR_INVAL, 0u32)
                    } else {
                        let mut accepted = st.pop_v6_accept(caller, port);
                        if accepted.is_none() {
                            for attempt in 0..=max_polls {
                                if let Some(net) = st.stack.as_mut() {
                                    let _ = net.poll_drain(32);
                                }
                                distribute_pending_accepts(st);
                                if let Some(acc) = st.pop_v6_accept(caller, port) {
                                    accepted = Some(acc);
                                    break;
                                }
                                if st.router.subscriber_count(port) == 0
                                    && let Some(net) = st.stack.as_mut()
                                    && let Some(cid) = net.tcp_accept(port)
                                {
                                    let (peer_ip, peer_port, is_v6) = match net.tcp_peer_ip(cid) {
                                        Some((IpAddr::V6(v6), pp)) => (v6, pp, true),
                                        Some((IpAddr::V4(v4), pp)) => {
                                            (ipv4_to_v4mapped_v6(v4), pp, false)
                                        }
                                        None => ([0u8; 16], 0, true),
                                    };
                                    st.router.set_conn_owner(cid, caller);
                                    accepted = Some(PendingAcceptV6 {
                                        port,
                                        conn_id: cid,
                                        peer_ip,
                                        peer_port,
                                        is_v6,
                                    });
                                    break;
                                }
                                if attempt < max_polls {
                                    yield_vcore();
                                }
                            }
                        }
                        match accepted {
                            Some(acc) => {
                                let encoded = TcpAcceptedV6::encode_peer(
                                    acc.peer_ip,
                                    acc.peer_port,
                                    acc.is_v6,
                                );
                                match srv.slab_mut().slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    TCP_ACCEPTED_V6_WIRE_SIZE as u32,
                                ) {
                                    Some(dst) => {
                                        dst.copy_from_slice(&encoded);
                                        (acc.conn_id as i64, acc.peer_port as u32)
                                    }
                                    None => (errno::ERR_INVAL, 0),
                                }
                            }
                            None => (errno::ERR_AGAIN, 0),
                        }
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::slab(
                        sqe.user_data,
                        res,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        peer_port_aux,
                    )
                }
            }

            net_op::TCP_CONNECT => {
                let dst_ip = Ipv4Addr::from_u32(sqe.args[0] as u32);
                let dst_port = sqe.args[1] as u16;
                let active_conns = st.router.owned_conn_count(caller);
                if !policy.allows_connect_v4(dst_ip.octets(), dst_port)
                    || !policy.allows_socket_count(active_conns)
                {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let polls = if sqe.args[2] == 0 {
                        DEFAULT_NET_POLLS
                    } else {
                        sqe.args[2] as usize
                    };
                    let res = match st.stack.as_mut() {
                        Some(net) => match net.tcp_connect(dst_ip, dst_port, polls, yield_vcore) {
                            Ok(cid) => {
                                st.router.set_conn_owner(cid, caller);
                                cid as i64
                            }
                            Err(e) => e,
                        },
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }
            }

            net_op::TCP_CONNECT_V6 => {
                let dst_bytes = ipv6_from_u64_pair(sqe.args[0], sqe.args[1]);
                let dst_port = sqe.args[2] as u16;
                let active_conns = st.router.owned_conn_count(caller);
                if !policy.allows_connect_v6(dst_bytes, dst_port)
                    || !policy.allows_socket_count(active_conns)
                {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let dst_ip = Ipv6Addr::from_bytes(dst_bytes);
                    let polls = if sqe.args[3] == 0 {
                        DEFAULT_NET_POLLS
                    } else {
                        sqe.args[3] as usize
                    };
                    let res = match st.stack.as_mut() {
                        Some(net) => match net.tcp_connect_v6(dst_ip, dst_port, polls, yield_vcore)
                        {
                            Ok(cid) => {
                                st.router.set_conn_owner(cid, caller);
                                cid as i64
                            }
                            Err(e) => e,
                        },
                        None => errno::ERR_INVAL,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }
            }

            net_op::TCP_SEND => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let conn_id = sqe.args[0] as usize;
                    let res = if !st.caller_owns_conn(caller, conn_id) {
                        errno::ERR_PERM
                    } else {
                        match (
                            st.stack.as_mut(),
                            srv.slab().slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len),
                        ) {
                            (Some(net), Some(src)) => match net.tcp_send(conn_id, src) {
                                Ok(n) => n as i64,
                                Err(e) => e,
                            },
                            _ => errno::ERR_INVAL,
                        }
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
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

            net_op::TCP_RECV => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let conn_id = sqe.args[0] as usize;
                    let max_polls = sqe.args[1] as usize;
                    let res = if !st.caller_owns_conn(caller, conn_id) {
                        errno::ERR_PERM
                    } else {
                        match (
                            st.stack.as_mut(),
                            srv.slab_mut()
                                .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len),
                        ) {
                            (Some(net), Some(dst)) => {
                                if max_polls == 0 {
                                    match net.tcp_recv_into(conn_id, dst, 0, || {}) {
                                        Ok(n) => n as i64,
                                        Err(errno::ERR_TIMEOUT) => errno::ERR_AGAIN,
                                        Err(e) => e,
                                    }
                                } else {
                                    match net.tcp_recv_into(conn_id, dst, max_polls, yield_vcore) {
                                        Ok(n) => n as i64,
                                        Err(e) => e,
                                    }
                                }
                            }
                            _ => errno::ERR_INVAL,
                        }
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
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

            net_op::TCP_CLOSE => {
                let conn_id = sqe.args[0] as usize;
                let res = if !st.caller_owns_conn(caller, conn_id) {
                    errno::ERR_PERM
                } else {
                    match st.stack.as_mut() {
                        Some(net) => match net.tcp_close(conn_id) {
                            Ok(()) => {
                                st.router.clear_conn_owner(conn_id);
                                errno::OK
                            }
                            Err(e) => e,
                        },
                        None => errno::ERR_INVAL,
                    }
                };
                Cqe::simple(sqe.user_data, res, 0)
            }

            net_op::UDP_SEND => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let dst_ip = Ipv4Addr::from_u32(sqe.args[0] as u32);
                    let src_port = (sqe.args[1] >> 16) as u16;
                    let dst_port = (sqe.args[1] & 0xFFFF) as u16;
                    let res = if !policy.allows_udp_v4(dst_ip.octets(), dst_port) {
                        errno::ERR_PERM
                    } else {
                        match (
                            st.stack.as_mut(),
                            srv.slab().slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len),
                        ) {
                            (Some(net), Some(src)) => {
                                match net.udp_send(dst_ip, dst_port, src_port, src, yield_vcore) {
                                    Ok(()) => src.len() as i64,
                                    Err(e) => e,
                                }
                            }
                            _ => errno::ERR_INVAL,
                        }
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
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

            net_op::UDP_RECV => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else if (policy.flags & (NET_CAP_UDP | NET_CAP_IPV4))
                    != (NET_CAP_UDP | NET_CAP_IPV4)
                {
                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::slab(
                        sqe.user_data,
                        errno::ERR_PERM,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let local_port = sqe.args[0] as u16;
                    let max_polls = sqe.args[1] as usize;
                    let res = match st.stack.as_mut() {
                        Some(net) => {
                            let mut found = None;
                            for attempt in 0..=max_polls {
                                let _ = net.poll_once();
                                if let Some(dgram) = net.udp_recv(local_port) {
                                    found = Some(dgram);
                                    break;
                                }
                                if attempt < max_polls {
                                    yield_vcore();
                                }
                            }
                            match found {
                                Some((src_ip, src_port, payload)) => {
                                    let max_payload = (sqe.len as usize) - UDP_RECV_HEADER_SIZE;
                                    let copy_len = payload.len().min(max_payload);
                                    let hdr = UdpRecvHeader {
                                        src_ip: src_ip.octets(),
                                        src_port,
                                        payload_len: copy_len as u16,
                                    };
                                    let total = UDP_RECV_HEADER_SIZE + copy_len;
                                    match srv.slab_mut().slot_slice_mut(
                                        sqe.slot_idx,
                                        sqe.slab_offset,
                                        total as u32,
                                    ) {
                                        Some(dst) => {
                                            dst[..UDP_RECV_HEADER_SIZE]
                                                .copy_from_slice(&hdr.to_bytes());
                                            dst[UDP_RECV_HEADER_SIZE..total]
                                                .copy_from_slice(&payload[..copy_len]);
                                            total as i64
                                        }
                                        None => errno::ERR_INVAL,
                                    }
                                }
                                None => errno::ERR_AGAIN,
                            }
                        }
                        None => errno::ERR_INVAL,
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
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

            net_op::UDP_SEND_V6 => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let dst_bytes = ipv6_from_u64_pair(sqe.args[0], sqe.args[1]);
                    let src_port = (sqe.args[2] >> 16) as u16;
                    let dst_port = (sqe.args[2] & 0xFFFF) as u16;
                    let res = if !policy.allows_udp_v6(dst_bytes, dst_port) {
                        errno::ERR_PERM
                    } else {
                        let dst_ip = Ipv6Addr::from_bytes(dst_bytes);
                        match (
                            st.stack.as_mut(),
                            srv.slab().slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len),
                        ) {
                            (Some(net), Some(src)) => {
                                match net.udp6_send(dst_ip, dst_port, src_port, src, yield_vcore) {
                                    Ok(()) => src.len() as i64,
                                    Err(e) => e,
                                }
                            }
                            _ => errno::ERR_INVAL,
                        }
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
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

            net_op::UDP_RECV_V6 => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else if (policy.flags & (NET_CAP_UDP | NET_CAP_IPV6))
                    != (NET_CAP_UDP | NET_CAP_IPV6)
                {
                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::slab(
                        sqe.user_data,
                        errno::ERR_PERM,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let local_port = sqe.args[0] as u16;
                    let max_polls = sqe.args[1] as usize;
                    let res = match st.stack.as_mut() {
                        Some(net) => {
                            let mut found = None;
                            for attempt in 0..=max_polls {
                                let _ = net.poll_once();
                                if let Some(dgram) = net.udp6_recv(local_port) {
                                    found = Some(dgram);
                                    break;
                                }
                                if attempt < max_polls {
                                    yield_vcore();
                                }
                            }
                            match found {
                                Some((src_ip, src_port, payload)) => {
                                    let max_payload =
                                        (sqe.len as usize) - UDP_RECV_V6_HEADER_SIZE;
                                    let copy_len = payload.len().min(max_payload);
                                    let hdr = UdpRecvHeaderV6 {
                                        src_ip: src_ip.octets(),
                                        src_port,
                                        payload_len: copy_len as u16,
                                    };
                                    let total = UDP_RECV_V6_HEADER_SIZE + copy_len;
                                    match srv.slab_mut().slot_slice_mut(
                                        sqe.slot_idx,
                                        sqe.slab_offset,
                                        total as u32,
                                    ) {
                                        Some(dst) => {
                                            dst[..UDP_RECV_V6_HEADER_SIZE]
                                                .copy_from_slice(&hdr.to_bytes());
                                            dst[UDP_RECV_V6_HEADER_SIZE..total]
                                                .copy_from_slice(&payload[..copy_len]);
                                            total as i64
                                        }
                                        None => errno::ERR_INVAL,
                                    }
                                }
                                None => errno::ERR_AGAIN,
                            }
                        }
                        None => errno::ERR_INVAL,
                    };
                    let _ = srv.release_slot(sqe.slot_idx);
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

            net_op::LOAD_NET_CONF => {
                if err != errno::OK {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else if !is_supervisor {
                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::slab(
                        sqe.user_data,
                        errno::ERR_PERM,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    let parsed = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(|b| core::str::from_utf8(b).ok())
                        .and_then(|s| DeclarativeNetConfig::parse(s).ok());
                    let _ = srv.release_slot(sqe.slot_idx);
                    let res = match parsed {
                        Some(cfg) => {
                            let fallback_cfg = NetConfig {
                                ip: Ipv4Addr(cfg.fallback_ip),
                                mask: Ipv4Addr(cfg.fallback_netmask()),
                                gateway: Ipv4Addr(cfg.fallback_gateway),
                            };
                            let mut active_dns = Ipv4Addr(cfg.dns);
                            if let Some(net) = st.stack.as_mut() {
                                net.set_config(fallback_cfg);
                                if cfg.dhcp
                                    && let Ok(lease) = net.dhcp_acquire(256, yield_vcore)
                                    && let Some(lease_dns) = lease.dns
                                {
                                    active_dns = lease_dns;
                                }
                            }
                            st.dns_server = active_dns;
                            st.net_conf = cfg;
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
            }

            SVC_OP_DESCRIBE => {
                let info = current_net_info(st.stack.as_ref(), st.dns_server);
                let ipv6_info = current_ipv6_info(st.stack.as_ref());
                let qstats = current_queue_stats(st.stack.as_ref());
                let dns_hits = st.dns_bridge.hits();
                let dns_misses = st.dns_bridge.misses();
                let dns_remote = st.dns_bridge.has_remote();
                let reqs = st.requests_served;
                let net_conf = st.net_conf.clone();
                srv.handle_describe(&sqe, err, DESCRIBE_MAX_LEN, |dst| {
                    write_describe(
                        dst,
                        &info,
                        &ipv6_info,
                        &net_conf,
                        &qstats,
                        dns_hits,
                        dns_misses,
                        dns_remote,
                        reqs,
                    )
                })
            }

            net_op::SHUTDOWN => {
                if !is_supervisor {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    is_shutdown = true;
                    for idx in 0..MAX_NET_CLIENTS {
                        let _ = detach_direct_client(st, clients, sys, idx);
                    }
                    st.last_http_id = 0;
                    st.last_http_body.clear();
                    let res = match st.stack.take() {
                        Some(net) => {
                            match net.into_device().shutdown_and_unmap(sys, &mut st.next_ud) {
                                Ok(()) => errno::OK,
                                Err(e) => e,
                            }
                        }
                        None => errno::OK,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }
            }

            _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
        };

        st.requests_served = st.requests_served.saturating_add(1);
        if is_shutdown {
            ServerAction::Shutdown(reply)
        } else {
            ServerAction::Reply(reply)
        }
    }

    // Multi-ring Dekker + NAPI IRQ event loop serving both the supervisor ring and direct clients.
    'service: loop {
        let mut irq_fired = false;
        server.drain_wakeups(&mut sys, active_bitmap, |watch_idx| {
            if watch_idx == NET_IRQ_WATCH_IDX as usize {
                irq_fired = true;
            }
        });
        for client in clients.iter_mut().flatten() {
            client.server.peer_mut().clear_notify_on_empty();
        }
        sync_stack_clock(&mut state, &mut sys);
        if let Some(net) = state.stack.as_mut() {
            if irq_cap.is_some() {
                // Suppress NIC interrupts while actively draining (NAPI mode).
                net.device().set_rx_interrupts(false);
            }
            let _ = net.poll_drain(32);
            if irq_fired {
                // Deassert level-triggered PCI INTx before unmasking via OP_IRQ_ACK.
                let _ = net.device().ack_isr();
                if let Some(cap) = irq_cap {
                    let _ = sys.submit_sync(Sqe {
                        opcode: opcode::OP_IRQ_ACK,
                        cap_or_grant: cap.raw(),
                        user_data: bump_ud(&mut state.next_ud),
                        ..Sqe::default()
                    });
                }
            }
        }
        sync_readiness_pages(&mut state, &mut clients, None, &mut sys);

        let mut did_work = false;

        // 1. Service supervisor ring (`init`).
        let (sup_batch, sup_len) =
            server.poll_batch::<DEFAULT_MAX_BATCH>(|op| op == net_op::SHUTDOWN, prepare_net_sqe);
        if sup_len > 0 {
            did_work = true;
            let mut should_shutdown = false;
            for &(sqe, err) in &sup_batch[..sup_len] {
                let reply = match dispatch_net_sqe(
                    &mut state,
                    &mut clients,
                    &mut server,
                    &mut sys,
                    sqe,
                    err,
                    ClientKey::Supervisor,
                ) {
                    ServerAction::Reply(cqe) => cqe,
                    ServerAction::Shutdown(cqe) => {
                        should_shutdown = true;
                        cqe
                    }
                };
                server.push_cqe_retry(reply);
                if should_shutdown {
                    break;
                }
            }
            server.commit_and_notify(&mut sys);
            if should_shutdown {
                break 'service;
            }
        }

        // 2. Service direct client rings (`httpd`, `sshd`, L0 apps).
        for idx in 0..MAX_NET_CLIENTS {
            let Some(mut client) = clients[idx].take() else {
                continue;
            };
            let (cli_batch, cli_len) = client
                .server
                .poll_batch::<DEFAULT_MAX_BATCH>(|_| false, prepare_net_sqe);
            if cli_len > 0 {
                did_work = true;
                for &(sqe, err) in &cli_batch[..cli_len] {
                    let reply = match dispatch_net_sqe(
                        &mut state,
                        &mut clients,
                        &mut client.server,
                        &mut sys,
                        sqe,
                        err,
                        ClientKey::Direct(idx),
                    ) {
                        ServerAction::Reply(cqe) | ServerAction::Shutdown(cqe) => cqe,
                    };
                    client.server.push_cqe_retry(reply);
                }
                sync_readiness_pages(&mut state, &mut clients, Some((idx, &client)), &mut sys);
                client.server.commit_and_notify(&mut sys);
            }
            clients[idx] = Some(client);
        }

        sync_readiness_pages(&mut state, &mut clients, None, &mut sys);

        if did_work {
            continue;
        }

        // Warm user-space spin across supervisor + active client rings (~12 us) while
        // periodically draining VirtIO-net RX (and auxiliary MQ SPSC rings).
        let mut woke = false;
        for spin in 0..SERVER_MULTI_SPIN_ITERS {
            if server.peer_mut().has_pending_sq() || active_bitmap.any_pending(1) {
                woke = true;
                break;
            }
            for client in clients.iter_mut().flatten() {
                if client.server.peer_mut().has_pending_sq() {
                    woke = true;
                    break;
                }
            }
            if woke {
                break;
            }
            if (spin & 255) == 255 {
                if let Some(net) = state.stack.as_mut() {
                    if net.poll_drain(32).unwrap_or(0) > 0 {
                        sync_readiness_pages(&mut state, &mut clients, None, &mut sys);
                        woke = true;
                        break;
                    }
                }
            }
            core::hint::spin_loop();
        }
        if woke {
            continue;
        }

        // Arm Dekker SQ_NOTIFY_ON_EMPTY across supervisor, all active clients, and NIC RX IRQ.
        let mut all_empty = server.peer_mut().arm_notify_and_check_empty();
        if all_empty {
            for client in clients.iter_mut().flatten() {
                if !client.server.peer_mut().arm_notify_and_check_empty() {
                    all_empty = false;
                    break;
                }
            }
        }
        if all_empty {
            if let Some(net) = state.stack.as_ref() {
                if irq_cap.is_some() {
                    net.device().set_rx_interrupts(true);
                }
                if net.device().has_rx_pending() {
                    if irq_cap.is_some() {
                        net.device().set_rx_interrupts(false);
                    }
                    all_empty = false;
                }
            }
        }
        if all_empty && !active_bitmap.any_pending(1) {
            let has_clients = clients.iter().any(Option::is_some);
            let is_mq = state
                .stack
                .as_ref()
                .is_some_and(|n| n.device().queue_stats().active_queue_pairs > 1);
            let park_deadline = if has_clients || is_mq {
                let horizon_ns = if irq_cap.is_some() && !is_mq {
                    10_000_000u64 // 10 ms TCP RTO/TIME_WAIT safety horizon (IRQ wakes immediately)
                } else {
                    500_000u64 // 500 us poll horizon for MQ auxiliary rings or IRQ-less NICs
                };
                monotonic_ns(state.vdso_va, &mut sys, &mut state.next_ud)
                    .map(|ns| ns.saturating_add(horizon_ns))
                    .unwrap_or(0)
            } else {
                0
            };
            let _ = sys.wait(1, park_deadline);
        }
    }

    RpcServer::shutdown_and_park(&mut sys, NET_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
