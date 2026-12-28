//! Live `net-svc` ↔ `dns-svc` (`cairn.dns.v1`) caching & local hosts bridge.
//!
//! Wraps an optional out-of-process [`DnsServiceClient`] (attached at startup when
//! `init`/supervisor grants a `dns-svc` endpoint via a `CapId` slot or `LaunchBlock`
//! properties) and always maintains an embedded [`DnsEngine`] fallback cache +
//! `localhost` / `.local` hosts table so standalone `net-svc` gets instant local
//! overrides and TTL caching with zero network packets.

use alloc::vec;
use core::ptr::NonNull;

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, errno, opcode,
};
use cairn_rt::{SlabView, SystemRing, UserBootstrap};
use cairn_svc::dns::{
    DNS_QTYPE_A, DNS_QTYPE_AAAA, DnsAddr, DnsEngine, DnsServiceClient, DnsSource,
    MDNS_DEFAULT_TTL_SECS,
};
use cairn_svc::proc::{LAUNCH_SLAB_SLOT_IDX, LaunchPropValue, LaunchView};

/// Default TTL (5 minutes) applied when caching upstream `cairn-net` DNS answers.
pub const DEFAULT_UPSTREAM_DNS_TTL_SECS: u32 = 300;

/// Well-known optional CSpace slot where `init`/supervisor may pre-grant a `dns-svc`
/// (`cairn.dns.v1`) `CapEndpoint` capability to `net-svc`.
const DNS_SVC_EP_CAP: CapId = CapId(10);

/// Dedicated virtual address window for attaching the optional `dns-svc` SPSC ring.
const DNS_SVC_RING_VA: u64 = 0x0000_0000_0C00_0000;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

fn attach_dns_endpoint(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    ep_cap: CapId,
) -> Option<DnsServiceClient> {
    if ep_cap == CapId::INVALID {
        return None;
    }
    let cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: 0,
            cap_or_grant: ep_cap.raw(),
            user_data: bump_ud(next_ud),
            // role = 1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
            args: [DNS_SVC_RING_VA, 1, 0, 0],
            ..Sqe::default()
        })
        .ok()?;
    if cqe.result < 0 {
        return None;
    }
    let db_cap = CapId(cqe.result as u32);
    let slab_slot = (cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (cqe.aux32 >> 16) as u16;
    let ring_len = (cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (cqe.aux64 >> 32) as u32;
    if ring_len < 2 || !ring_len.is_power_of_two() || slot_size < PAGE_SIZE as u32 {
        return None;
    }
    let slot_count = if slot_size <= PAGE_SIZE as u32 { 16 } else { 8 };
    if slot_count < 2 {
        return None;
    }
    let base = DNS_SVC_RING_VA as usize;
    let ring = unsafe {
        RingProducer::new(
            NonNull::new(base as *mut ProducerControl)?,
            NonNull::new((base + PAGE_SIZE) as *mut ConsumerControl)?,
            NonNull::new((base + 64) as *mut Sqe)?,
            ring_len,
            NonNull::new((base + PAGE_SIZE + 64) as *mut Cqe)?,
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (base + 2 * PAGE_SIZE) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            slot_count,
        )
    };
    Some(DnsServiceClient::new(ring, slab, db_cap))
}

fn probe_dns_from_launch_block(
    boot: &UserBootstrap,
) -> (Option<DnsServiceClient>, Option<CapId>) {
    if boot.slab_va == 0
        || boot.slab_slot_count <= LAUNCH_SLAB_SLOT_IDX
        || boot.slab_slot_size < 64
    {
        return (None, None);
    }
    let slab = unsafe { boot.slab_view() };
    let Some(slot15) = slab.slot_slice(LAUNCH_SLAB_SLOT_IDX, 0, boot.slab_slot_size) else {
        return (None, None);
    };
    let Some(view) = LaunchView::parse(slot15) else {
        return (None, None);
    };

    let ep_override = match view.prop_by_key("DNS_ENDPOINT_CAP") {
        Some(LaunchPropValue::Cap(c)) => Some(c),
        _ => None,
    };

    let prop_u64 = |k: &str| match view.prop_by_key(k) {
        Some(LaunchPropValue::Int(v)) if v > 0 => Some(v as u64),
        _ => None,
    };
    let (
        Some(prod_va),
        Some(cons_va),
        Some(sq_va),
        Some(cq_va),
        Some(ring_len),
        Some(slab_va),
        Some(slab_slot),
        Some(slab_gen),
        Some(slot_size),
        Some(slot_count),
    ) = (
        prop_u64("DNS_PROD_VA"),
        prop_u64("DNS_CONS_VA"),
        prop_u64("DNS_SQ_VA"),
        prop_u64("DNS_CQ_VA"),
        prop_u64("DNS_RING_LEN"),
        prop_u64("DNS_SLAB_VA"),
        prop_u64("DNS_SLAB_SLOT"),
        prop_u64("DNS_SLAB_GEN"),
        prop_u64("DNS_SLAB_SLOT_SIZE"),
        prop_u64("DNS_SLAB_SLOT_COUNT"),
    )
    else {
        return (None, ep_override);
    };

    let ring_len = ring_len as u32;
    let slot_size = slot_size as u32;
    let slot_count = slot_count as u32;
    if ring_len < 2 || !ring_len.is_power_of_two() || slot_size == 0 || slot_count < 2 {
        return (None, ep_override);
    }

    let db_cap = match view.prop_by_key("DNS_DOORBELL_CAP") {
        Some(LaunchPropValue::Cap(c)) => c,
        Some(LaunchPropValue::Int(v)) if v > 0 => CapId(v as u32),
        _ => CapId::INVALID,
    };

    let client = (|| {
        let ring = unsafe {
            RingProducer::new(
                NonNull::new(prod_va as usize as *mut ProducerControl)?,
                NonNull::new(cons_va as usize as *mut ConsumerControl)?,
                NonNull::new(sq_va as usize as *mut Sqe)?,
                ring_len,
                NonNull::new(cq_va as usize as *mut Cqe)?,
                ring_len,
            )
        };
        let slab = unsafe {
            SlabView::new(
                slab_va as usize as *mut u8,
                slab_slot as u16,
                slab_gen as u16,
                slot_size,
                slot_count,
            )
        };
        Some(DnsServiceClient::new(ring, slab, db_cap))
    })();

    (client, ep_override)
}

/// Bridges `net-svc` DNS resolution to an optional remote `dns-svc` (`cairn.dns.v1`)
/// daemon with an embedded [`DnsEngine`] local hosts + `.local` + TTL cache fallback.
pub struct DnsCacheBridge {
    remote: Option<DnsServiceClient>,
    local: DnsEngine,
    hits: u64,
    misses: u64,
}

impl DnsCacheBridge {
    /// Creates a new [`DnsCacheBridge`] seeded with standard loopback (`localhost`) and
    /// `cairn.local` host/mDNS records for `local_v4` and optional `local_v6`.
    pub fn new(local_v4: [u8; 4], local_v6: Option<[u8; 16]>) -> Self {
        let mut local = DnsEngine::new();
        local.seed_default_hosts();
        if local_v4 != [0, 0, 0, 0] {
            let _ = local.add_host("cairn.local", DnsAddr::V4(local_v4));
            let _ = local.register_mdns_host(
                "cairn.local",
                DnsAddr::V4(local_v4),
                MDNS_DEFAULT_TTL_SECS,
            );
        }
        if let Some(v6) = local_v6
            && v6 != [0u8; 16]
        {
            let _ = local.add_host("cairn.local", DnsAddr::V6(v6));
            let _ = local.register_mdns_host(
                "cairn.local",
                DnsAddr::V6(v6),
                MDNS_DEFAULT_TTL_SECS,
            );
        }
        Self {
            remote: None,
            local,
            hits: 0,
            misses: 0,
        }
    }

    /// Discovers and attaches an optional `dns-svc` endpoint from `LaunchBlock` properties
    /// or the well-known `DNS_SVC_EP_CAP` slot via `OP_RING_CREATE`.
    pub fn probe_and_attach(
        &mut self,
        boot: &UserBootstrap,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) {
        let (launch_client, ep_override) = probe_dns_from_launch_block(boot);
        if let Some(cli) = launch_client {
            self.remote = Some(cli);
            return;
        }
        let ep_cap = ep_override.unwrap_or(DNS_SVC_EP_CAP);
        if let Some(cli) = attach_dns_endpoint(sys, next_ud, ep_cap) {
            self.remote = Some(cli);
        }
    }

    #[inline]
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    #[inline]
    pub const fn misses(&self) -> u64 {
        self.misses
    }

    #[inline]
    pub const fn has_remote(&self) -> bool {
        self.remote.is_some()
    }

    /// Checks `dns-svc` (if attached) and the embedded [`DnsEngine`] hosts/mDNS/TTL cache
    /// for an IPv4 `A` record. Returns `Some(ip)` on hit (zero network packets!) or `None`
    /// on miss.
    pub fn lookup_a(
        &mut self,
        sys: &mut SystemRing,
        host: &str,
        now_mono_ns: u64,
    ) -> Option<[u8; 4]> {
        if let Some(remote) = self.remote.as_mut() {
            match remote.resolve_a(sys, host) {
                Ok(ans) => {
                    self.hits = self.hits.saturating_add(1);
                    if ans.source != DnsSource::Hosts {
                        let _ = self.local.cache_insert_positive(
                            host,
                            DNS_QTYPE_A,
                            vec![DnsAddr::V4(ans.ip)],
                            ans.ttl_secs,
                            now_mono_ns,
                        );
                    }
                    return Some(ans.ip);
                }
                Err(errno::ERR_REVOKED) | Err(errno::ERR_BADCAP) => {
                    self.remote = None;
                }
                Err(_) => {}
            }
        }

        match self
            .local
            .resolve_a(host, now_mono_ns, &mut |_, _, _, _| Err(errno::ERR_AGAIN))
        {
            Ok(ans) => {
                self.hits = self.hits.saturating_add(1);
                Some(ans.ip)
            }
            Err(_) => {
                self.misses = self.misses.saturating_add(1);
                None
            }
        }
    }

    /// Checks `dns-svc` (if attached) and the embedded [`DnsEngine`] hosts/mDNS/TTL cache
    /// for an IPv6 `AAAA` record. Returns `Some(ip)` on hit (zero network packets!) or `None`
    /// on miss.
    pub fn lookup_aaaa(
        &mut self,
        sys: &mut SystemRing,
        host: &str,
        now_mono_ns: u64,
    ) -> Option<[u8; 16]> {
        if let Some(remote) = self.remote.as_mut() {
            match remote.resolve_aaaa(sys, host) {
                Ok(ans) => {
                    self.hits = self.hits.saturating_add(1);
                    if ans.source != DnsSource::Hosts {
                        let _ = self.local.cache_insert_positive(
                            host,
                            DNS_QTYPE_AAAA,
                            vec![DnsAddr::V6(ans.ip)],
                            ans.ttl_secs,
                            now_mono_ns,
                        );
                    }
                    return Some(ans.ip);
                }
                Err(errno::ERR_REVOKED) | Err(errno::ERR_BADCAP) => {
                    self.remote = None;
                }
                Err(_) => {}
            }
        }

        match self
            .local
            .resolve_aaaa(host, now_mono_ns, &mut |_, _, _, _| Err(errno::ERR_AGAIN))
        {
            Ok(ans) => {
                self.hits = self.hits.saturating_add(1);
                Some(ans.ip)
            }
            Err(_) => {
                self.misses = self.misses.saturating_add(1);
                None
            }
        }
    }

    /// Inserts a resolved upstream IPv4 `A` record into the local TTL cache and writes it
    /// back to `dns-svc` (`dns_op::CACHE_INSERT`) when attached.
    pub fn insert_a(
        &mut self,
        sys: &mut SystemRing,
        host: &str,
        ip: [u8; 4],
        ttl_secs: u32,
        now_mono_ns: u64,
    ) {
        let _ = self.local.cache_insert_positive(
            host,
            DNS_QTYPE_A,
            vec![DnsAddr::V4(ip)],
            ttl_secs,
            now_mono_ns,
        );
        if let Some(remote) = self.remote.as_mut() {
            match remote.cache_insert(
                sys,
                host,
                DNS_QTYPE_A,
                false,
                ttl_secs,
                DnsSource::Udp,
                &[DnsAddr::V4(ip)],
            ) {
                Err(errno::ERR_REVOKED) | Err(errno::ERR_BADCAP) => {
                    self.remote = None;
                }
                _ => {}
            }
        }
    }

    /// Inserts a resolved upstream IPv6 `AAAA` record into the local TTL cache and writes it
    /// back to `dns-svc` (`dns_op::CACHE_INSERT`) when attached.
    pub fn insert_aaaa(
        &mut self,
        sys: &mut SystemRing,
        host: &str,
        ip: [u8; 16],
        ttl_secs: u32,
        now_mono_ns: u64,
    ) {
        let _ = self.local.cache_insert_positive(
            host,
            DNS_QTYPE_AAAA,
            vec![DnsAddr::V6(ip)],
            ttl_secs,
            now_mono_ns,
        );
        if let Some(remote) = self.remote.as_mut() {
            match remote.cache_insert(
                sys,
                host,
                DNS_QTYPE_AAAA,
                false,
                ttl_secs,
                DnsSource::Udp,
                &[DnsAddr::V6(ip)],
            ) {
                Err(errno::ERR_REVOKED) | Err(errno::ERR_BADCAP) => {
                    self.remote = None;
                }
                _ => {}
            }
        }
    }
}
