#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process VirtIO-PCI network driver & TCP/IP/DNS/TLS service
//! domain (`net-svc`, protocol `cairn.net.v1`).
//!
//! Runs in its own isolated `VSpace` and native hardware `IommuDomain`, driving
//! `VirtioNetDriver` + `NetStack` and serving zero-copy SPSC requests (`INFO`, `PING`,
//! `DNS_RESOLVE`, `HTTP_GET`, `TCP_LISTEN`, `TCP_ACCEPT`, `TCP_CONNECT`, `TCP_SEND`,
//! `TCP_RECV`, `TCP_CLOSE`, `UDP_SEND`, `UDP_RECV`, `SHUTDOWN`, `SVC_OP_DESCRIBE`)
//! over a shared `BufferSlab` and Dekker `Doorbell`/`ActiveBitmap` wakeup channel.

extern crate alloc;

use alloc::string::String;
use core::panic::PanicInfo;
use core::ptr;

use cairn_abi::iommu_kind;
use cairn_net::{
    DMA_LEN, Ipv4Addr, NetConfig, NetStack, VirtioNetDriver, sha256,
};
use cairn_rt::{
    ACTIVE_BITMAP_WORDS, CapId, Cqe, InflightSlotSet, PAGE_SIZE, RingConsumer, Sqe, SystemRing,
    UserBootstrap, enter_flags, errno, opcode, ring_enter,
};
use cairn_std::DemandZeroHeap;
use cairn_svc::{
    HTTP_FLAG_TLS, NET_INFO_SIZE, NET_SVC_SHUTDOWN_MARKER, NetInfo, SVC_OP_DESCRIBE,
    UDP_RECV_HEADER_SIZE, UdpRecvHeader, net_op,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const BAR_MAP_BASE_VA: u64 = 0x0000_0000_0700_0000;
const DMA_VA: u64 = 0x0000_0000_0A00_0000;
const DMA_IOVA: u64 = 0x0000_0000_2800_0000;
const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 4 * 1024 * 1024;

const MAX_BATCH: usize = 8;
const DESCRIBE_MAX_LEN: u32 = 512;
const DEFAULT_NET_POLLS: usize = 4096;
const SYS_UD_DOORBELL_BASE: u64 = 0x9E00_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0A00;

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
    }

    fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    fn write_u64(&mut self, mut n: u64) {
        let mut tmp = [0u8; 20];
        let mut idx = tmp.len();
        loop {
            idx -= 1;
            tmp[idx] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.write_bytes(&tmp[idx..]);
    }

    fn write_hex_byte(&mut self, b: u8) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.write_bytes(&[HEX[(b >> 4) as usize], HEX[(b & 0x0F) as usize]]);
    }

    fn write_mac(&mut self, mac: [u8; 6]) {
        for (i, &b) in mac.iter().enumerate() {
            if i > 0 {
                self.write_str(":");
            }
            self.write_hex_byte(b);
        }
    }

    fn write_ipv4(&mut self, ip: [u8; 4]) {
        for (i, &oct) in ip.iter().enumerate() {
            if i > 0 {
                self.write_str(".");
            }
            self.write_u64(oct as u64);
        }
    }

    fn written(&self) -> usize {
        self.pos
    }
}

fn iommu_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "SMMUv3",
        iommu_kind::INTEL_VTD => "VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V",
        _ => "identity",
    }
}

fn write_describe(dst: &mut [u8], info: &NetInfo, requests_served: u64) -> usize {
    let mut w = SliceWriter::new(dst);
    w.write_str("service  : net-svc\n");
    w.write_str("protocol : cairn.net.v1\n");
    w.write_str(
        "ops      : INFO(1) PING(2) DNS_RESOLVE(3) HTTP_GET(4) TCP_LISTEN(5) TCP_ACCEPT(6) TCP_SEND(7) TCP_RECV(8) TCP_CLOSE(9) UDP_SEND(10) UDP_RECV(11) TCP_CONNECT(12) SHUTDOWN(13) DESCRIBE(65535)\n",
    );
    w.write_str("mac      : ");
    w.write_mac(info.mac);
    w.write_str("\nip       : ");
    w.write_ipv4(info.ip);
    w.write_str("\niommu    : ");
    w.write_str(iommu_name(info.iommu_kind));
    w.write_str("\nrequests : ");
    w.write_u64(requests_served);
    w.write_str("\n");
    w.written()
}

/// Parses `"http[s]://host[:port][/path]"` or `"host[:port][/path]"` into
/// `(is_tls, host, port, path)`.
fn parse_http_url<'a>(url: &'a str, force_tls: bool) -> Option<(bool, &'a str, u16, &'a str)> {
    let (is_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (force_tls, r)
    } else {
        (force_tls, url)
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }

    let default_port = if is_tls { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) if !h.is_empty() => {
            let p = p_str.parse::<u16>().ok()?;
            (h, p)
        }
        _ => (authority, default_port),
    };
    if host.is_empty() {
        return None;
    }

    Some((is_tls, host, port, path))
}

fn derive_tls_entropy(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    mac: [u8; 6],
    domain_id: u32,
    counter: u64,
) -> [u8; 64] {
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

fn push_cqe_retry(peer: &mut RingConsumer, cqe: Cqe) {
    while peer.push_cqe(cqe).is_err() {
        peer.flush_cq();
        yield_vcore();
    }
}

fn fail_and_park(sys: &mut SystemRing, code: u64) -> ! {
    let _ = sys.nop(FAIL_MARKER_BASE | code);
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

fn current_net_info(stack: Option<&NetStack<VirtioNetDriver>>) -> NetInfo {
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
                dns: Ipv4Addr::QEMU_DNS.octets(),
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
            dns: Ipv4Addr::QEMU_DNS.octets(),
            iommu_kind: iommu_kind::IDENTITY_FALLBACK,
            _reserved1: 0,
        },
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut peer = unsafe { boot.peer_consumer() };
    let mut slab = unsafe { boot.slab_view() };
    let mut inflight = InflightSlotSet::new();

    let watch_words = ((boot.peer_watch_idx as usize) / 64 + 1).min(ACTIVE_BITMAP_WORDS);
    let mut next_ud: u64 = 1;
    let mut doorbell_seq: u64 = 0;

    // 1. Initialize lazy demand-zero heap for `cairn-net` (`alloc::vec::Vec`, DNS, TLS 1.3).
    if HEAP
        .init_via_system_ring(
            &mut sys,
            HEAP_BASE_VA,
            HEAP_SIZE_BYTES,
            bump_ud(&mut next_ud),
        )
        .is_err()
    {
        fail_and_park(&mut sys, 1);
    }

    // 2. Register the 16-page (64 KiB) DMA region and touch every page before OP_IOMMU_MAP.
    match sys.submit_sync(Sqe {
        opcode: opcode::OP_ANON_RANGE_ADD,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: bump_ud(&mut next_ud),
        args: [DMA_VA, DMA_LEN, 0, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => {}
        _ => fail_and_park(&mut sys, 2),
    }

    let dma_pages = (DMA_LEN / PAGE_SIZE as u64) as usize;
    for page in 0..dma_pages {
        unsafe {
            ptr::write_volatile((DMA_VA + (page * PAGE_SIZE) as u64) as *mut u64, 0);
        }
    }

    // 3. Probe and initialize VirtIO-PCI modern NIC behind an isolated hardware IommuDomain.
    let mut stack: Option<NetStack<VirtioNetDriver>> =
        match VirtioNetDriver::probe_and_init(&mut sys, &mut next_ud, BAR_MAP_BASE_VA, DMA_VA, DMA_IOVA)
        {
            Ok(drv) => Some(NetStack::new(drv, NetConfig::qemu_slirp())),
            Err(_) => None,
        };

    let mut requests_served: u64 = 0;

    loop {
        // Drain coalesced System CQ / ActiveBitmap wakeups and clear SQ_NOTIFY_ON_EMPTY.
        let _ = sys.drain_cq(|_| {});
        let _ = active_bitmap.drain_range(watch_words, |_| {});
        peer.clear_notify_on_empty();

        // Service any pending inbound Ethernet frames (ARP, ICMP, TCP, UDP).
        if let Some(st) = stack.as_mut() {
            for _ in 0..8 {
                match st.poll_once() {
                    Ok(true) => {}
                    _ => break,
                }
            }
        }

        // Pop a burst of SQEs by value (anti-TOCTOU) and acquire in-flight BufferSlab slots.
        let mut batch = [Sqe::default(); MAX_BATCH];
        let mut batch_err = [errno::OK; MAX_BATCH];
        let mut batch_len = 0usize;

        while batch_len < MAX_BATCH {
            let Some(sqe) = peer.pop_sqe() else {
                break;
            };
            let mut err = errno::OK;
            let uses_slab = matches!(
                sqe.opcode,
                net_op::INFO
                    | net_op::DNS_RESOLVE
                    | net_op::HTTP_GET
                    | net_op::TCP_SEND
                    | net_op::TCP_RECV
                    | net_op::UDP_SEND
                    | net_op::UDP_RECV
                    | SVC_OP_DESCRIBE
            );

            if uses_slab {
                let valid = if sqe.slab_slot != boot.slab_slot || sqe.slab_gen != boot.slab_gen {
                    false
                } else {
                    match sqe.opcode {
                        net_op::INFO => {
                            (sqe.len as usize) >= NET_INFO_SIZE
                                && slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_some()
                        }
                        net_op::DNS_RESOLVE | net_op::TCP_RECV | SVC_OP_DESCRIBE => {
                            sqe.len > 0
                                && slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_some()
                        }
                        net_op::HTTP_GET => {
                            let max_resp = sqe.args[2] as u32;
                            sqe.len > 0
                                && max_resp > 0
                                && slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_some()
                                && slab.validate_range(sqe.slot_idx, 0, max_resp).is_some()
                        }
                        net_op::TCP_SEND | net_op::UDP_SEND => slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_some(),
                        net_op::UDP_RECV => {
                            (sqe.len as usize) >= UDP_RECV_HEADER_SIZE
                                && slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_some()
                        }
                        _ => false,
                    }
                };

                if !valid {
                    err = errno::ERR_INVAL;
                } else if !inflight.acquire(sqe.slot_idx) {
                    err = errno::ERR_DUP_SLOT;
                }
            }

            batch[batch_len] = sqe;
            batch_err[batch_len] = err;
            batch_len += 1;
            if sqe.opcode == net_op::SHUTDOWN {
                break;
            }
        }

        if batch_len > 0 {
            let mut should_shutdown = false;

            for i in 0..batch_len {
                let sqe = batch[i];
                let err = batch_err[i];

                let reply = match sqe.opcode {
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
                            let info = current_net_info(stack.as_ref());
                            let encoded = info.to_bytes();
                            let res = match slab.slot_slice_mut(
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
                        let dst_ip = Ipv4Addr::from_u32(sqe.args[0] as u32);
                        let seq = sqe.args[1] as u16;
                        let polls = if sqe.args[2] == 0 {
                            DEFAULT_NET_POLLS
                        } else {
                            sqe.args[2] as usize
                        };
                        let res = match stack.as_mut() {
                            Some(st) => match st.ping(dst_ip, seq, polls, yield_vcore) {
                                Ok(echoed) => echoed as i64,
                                Err(e) => e,
                            },
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }

                    net_op::DNS_RESOLVE => {
                        if err != errno::OK {
                            Cqe::simple(sqe.user_data, err, 0)
                        } else {
                            let server = if sqe.args[0] == 0 {
                                Ipv4Addr::QEMU_DNS
                            } else {
                                Ipv4Addr::from_u32(sqe.args[0] as u32)
                            };
                            let host_opt = slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .map(String::from);
                            let _ = inflight.release(sqe.slot_idx);

                            let res = match (stack.as_mut(), host_opt) {
                                (Some(st), Some(host)) => {
                                    match st.dns_resolve(server, &host, DEFAULT_NET_POLLS, yield_vcore)
                                    {
                                        Ok(ip) => ip.to_u32() as i64,
                                        Err(e) => e,
                                    }
                                }
                                _ => errno::ERR_INVAL,
                            };
                            Cqe::simple(sqe.user_data, res, 0)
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
                        } else {
                            let url_opt = slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .map(String::from);
                            let max_resp = sqe.args[2] as usize;
                            let force_tls = (sqe.args[1] & HTTP_FLAG_TLS) != 0;
                            let ip_hint = sqe.args[0] as u32;

                            let mut total_len: u32 = 0;
                            let result = match (stack.as_mut(), url_opt) {
                                (Some(st), Some(url)) => {
                                    if let Some((is_tls, host, port, path)) =
                                        parse_http_url(&url, force_tls)
                                    {
                                        let dst_res = if ip_hint != 0 {
                                            Ok(Ipv4Addr::from_u32(ip_hint))
                                        } else {
                                            st.dns_resolve(
                                                Ipv4Addr::QEMU_DNS,
                                                host,
                                                DEFAULT_NET_POLLS,
                                                yield_vcore,
                                            )
                                        };
                                        match dst_res {
                                            Ok(dst_ip) => {
                                                let fetch_res = if is_tls {
                                                    let entropy = derive_tls_entropy(
                                                        &mut sys,
                                                        &mut next_ud,
                                                        st.mac(),
                                                        boot.domain_id,
                                                        requests_served,
                                                    );
                                                    st.https_get(
                                                        dst_ip,
                                                        port,
                                                        host,
                                                        path,
                                                        entropy,
                                                        DEFAULT_NET_POLLS,
                                                        yield_vcore,
                                                    )
                                                } else {
                                                    st.http_get(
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
                                                        total_len = resp.len() as u32;
                                                        let copy_len = resp.len().min(max_resp);
                                                        match slab.slot_slice_mut(
                                                            sqe.slot_idx,
                                                            0,
                                                            copy_len as u32,
                                                        ) {
                                                            Some(dst) => {
                                                                dst.copy_from_slice(&resp[..copy_len]);
                                                                copy_len as i64
                                                            }
                                                            None => errno::ERR_INVAL,
                                                        }
                                                    }
                                                    Err(e) => e,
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

                            let _ = inflight.release(sqe.slot_idx);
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

                    net_op::TCP_LISTEN => {
                        let res = match stack.as_mut() {
                            Some(st) => {
                                st.tcp_listen(sqe.args[0] as u16);
                                errno::OK
                            }
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }

                    net_op::TCP_ACCEPT => {
                        let port = sqe.args[0] as u16;
                        let max_polls = sqe.args[1] as usize;
                        match stack.as_mut() {
                            Some(st) => {
                                let mut accepted = None;
                                for attempt in 0..=max_polls {
                                    let _ = st.poll_once();
                                    if let Some(cid) = st.tcp_accept(port) {
                                        accepted = Some(cid);
                                        break;
                                    }
                                    if attempt < max_polls {
                                        yield_vcore();
                                    }
                                }
                                match accepted {
                                    Some(cid) => {
                                        let (peer_ip, peer_port) = st
                                            .tcp_peer_addr(cid)
                                            .unwrap_or((Ipv4Addr::UNSPECIFIED, 0));
                                        Cqe {
                                            user_data: sqe.user_data,
                                            result: cid as i64,
                                            flags: 0,
                                            aux32: peer_port as u32,
                                            aux64: peer_ip.to_u32() as u64,
                                        }
                                    }
                                    None => Cqe::simple(sqe.user_data, errno::ERR_AGAIN, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    }

                    net_op::TCP_CONNECT => {
                        let dst_ip = Ipv4Addr::from_u32(sqe.args[0] as u32);
                        let dst_port = sqe.args[1] as u16;
                        let polls = if sqe.args[2] == 0 {
                            DEFAULT_NET_POLLS
                        } else {
                            sqe.args[2] as usize
                        };
                        let res = match stack.as_mut() {
                            Some(st) => match st.tcp_connect(dst_ip, dst_port, polls, yield_vcore) {
                                Ok(cid) => cid as i64,
                                Err(e) => e,
                            },
                            None => errno::ERR_INVAL,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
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
                            let res = match (
                                stack.as_mut(),
                                slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len),
                            ) {
                                (Some(st), Some(src)) => match st.tcp_send(conn_id, src) {
                                    Ok(n) => n as i64,
                                    Err(e) => e,
                                },
                                _ => errno::ERR_INVAL,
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
                            let res = match (
                                stack.as_mut(),
                                slab.slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len),
                            ) {
                                (Some(st), Some(dst)) => {
                                    match st.tcp_recv_into(conn_id, dst, max_polls, yield_vcore) {
                                        Ok(n) => n as i64,
                                        Err(errno::ERR_TIMEOUT) if max_polls == 0 => {
                                            errno::ERR_AGAIN
                                        }
                                        Err(e) => e,
                                    }
                                }
                                _ => errno::ERR_INVAL,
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

                    net_op::TCP_CLOSE => {
                        let conn_id = sqe.args[0] as usize;
                        let res = match stack.as_mut() {
                            Some(st) => match st.tcp_close(conn_id) {
                                Ok(()) => errno::OK,
                                Err(e) => e,
                            },
                            None => errno::ERR_INVAL,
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
                            let res = match (
                                stack.as_mut(),
                                slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len),
                            ) {
                                (Some(st), Some(src)) => {
                                    match st.udp_send(dst_ip, dst_port, src_port, src, yield_vcore)
                                    {
                                        Ok(()) => src.len() as i64,
                                        Err(e) => e,
                                    }
                                }
                                _ => errno::ERR_INVAL,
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
                        } else {
                            let local_port = sqe.args[0] as u16;
                            let max_polls = sqe.args[1] as usize;
                            let res = match stack.as_mut() {
                                Some(st) => {
                                    let mut found = None;
                                    for attempt in 0..=max_polls {
                                        let _ = st.poll_once();
                                        if let Some(dgram) = st.udp_recv(local_port) {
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
                                                (sqe.len as usize) - UDP_RECV_HEADER_SIZE;
                                            let copy_len = payload.len().min(max_payload);
                                            let hdr = UdpRecvHeader {
                                                src_ip: src_ip.octets(),
                                                src_port,
                                                payload_len: copy_len as u16,
                                            };
                                            let total = UDP_RECV_HEADER_SIZE + copy_len;
                                            match slab.slot_slice_mut(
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

                    SVC_OP_DESCRIBE => {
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
                            let max_len = sqe.len.min(DESCRIBE_MAX_LEN);
                            let info = current_net_info(stack.as_ref());
                            let res = match slab.slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                max_len,
                            ) {
                                Some(dst) => write_describe(dst, &info, requests_served) as i64,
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

                    net_op::SHUTDOWN => {
                        should_shutdown = true;
                        let res = match stack.take() {
                            Some(st) => {
                                match st.into_device().shutdown_and_unmap(&mut sys, &mut next_ud) {
                                    Ok(()) => errno::OK,
                                    Err(e) => e,
                                }
                            }
                            None => errno::OK,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }

                    _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                };

                requests_served = requests_served.saturating_add(1);
                push_cqe_retry(&mut peer, reply);
            }

            peer.commit_sq();
            peer.flush_cq();

            // Wake peer producer via its doorbell.
            if boot.peer_doorbell_cap != CapId::INVALID.raw() {
                doorbell_seq = doorbell_seq.wrapping_add(1);
                if sys
                    .push_doorbell_ring(
                        CapId(boot.peer_doorbell_cap),
                        SYS_UD_DOORBELL_BASE | doorbell_seq,
                    )
                    .is_ok()
                {
                    let _ = sys.submit();
                    let _ = sys.drain_cq(|_| {});
                }
            }

            if should_shutdown {
                let _ = sys.nop(NET_SVC_SHUTDOWN_MARKER);
                loop {
                    let _ = ring_enter(enter_flags::WAIT, 1, 0);
                }
            }
            continue;
        }

        // Dekker idle park protocol: arm SQ_NOTIFY_ON_EMPTY + SeqCst fence + re-check sq_tail.
        if peer.arm_notify_and_check_empty() && !active_bitmap.any_pending(watch_words) {
            let _ = sys.wait(1, 0);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
