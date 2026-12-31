//! TCP connection state machine, receive-window flow control, Jacobson/Karels RTO,
//! out-of-order reassembly, retransmission, `Closed`/`TimeWait` slot reuse, and socket API.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use cairn_abi::errno;

use crate::ipv6::{
    ETHERTYPE_IPV6, IPV6_HEADER_LEN, IPV6_NEXT_TCP, Ipv6Addr, Ipv6Header, ipv6_pseudo_checksum,
    ipv6_pseudo_sum,
};
use crate::proto::{
    ETH_HEADER_LEN, ETH_IPV4, IP_PROTO_TCP, IPV4_HEADER_LEN, IpAddr, Ipv4Addr, TCP_ACK, TCP_FIN,
    TCP_HEADER_LEN, TCP_PSH, TCP_RST, TCP_SYN, TcpHeader, checksum16, transport_checksum,
    transport_pseudo_sum,
};
use crate::virtio_net::NetDevice;

use super::NetStack;

/// Maximum per-connection receive buffer capacity and receive window ceiling (64 KiB).
pub const TCP_MAX_RX_WINDOW: usize = 65_536;

/// Fast in-memory loopback receive buffer capacity (256 KiB) for `127.0.0.1` / `::1` / self-IP sockets.
const LOOPBACK_MAX_RX_BUF: usize = 256 * 1024;

const TCP_MSS: usize = 1460;
const TCP_MSS_V6: usize = 1440;
const TCP_MAX_OOO_SEGMENTS: usize = 16;
const TCP_MAX_OOO_BYTES: usize = 32 * 1024;

// Poll-tick mode RTO/TIME_WAIT parameters (default for deterministic loopback & poll loops).
const TCP_INITIAL_RTO_TICKS: u64 = 8;
const TCP_MIN_RTO_TICKS: u64 = 4;
const TCP_MAX_RTO_TICKS: u64 = 256;
const TCP_GRANULARITY_TICKS: u64 = 1;
const TCP_TIME_WAIT_TICKS: u64 = 8;

// Real-time millisecond mode RTO/TIME_WAIT parameters (RFC 6298 when `set_monotonic_ms` is used).
const TCP_INITIAL_RTO_MS: u64 = 1_000;
const TCP_MIN_RTO_MS: u64 = 200;
const TCP_MAX_RTO_MS: u64 = 60_000;
const TCP_GRANULARITY_MS: u64 = 10;
const TCP_TIME_WAIT_MS: u64 = 2_000;

const TCP_MAX_RETRIES: u8 = 8;
/// Maximum concurrent half-open passive (`SynReceived`) connections across the stack.
const TCP_MAX_SYN_RECEIVED: usize = 128;

/// TCP connection lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    LastAck,
    TimeWait,
    Closed,
}

/// Fixed-point RFC 6298 (Jacobson/Karels) SRTT / RTTVAR / RTO estimator.
///
/// Uses integer shift scaling (`srtt_x8 = 8 * SRTT`, `rttvar_x4 = 4 * RTTVAR`) so it is
/// completely `#![no_std]` and floating-point free across all bare-metal targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RttEstimator {
    srtt_x8: u64,
    rttvar_x4: u64,
    rto: u64,
    min_rto: u64,
    max_rto: u64,
    granularity: u64,
    initialized: bool,
}

impl RttEstimator {
    pub(super) const fn for_poll_ticks() -> Self {
        Self {
            srtt_x8: 0,
            rttvar_x4: 0,
            rto: TCP_INITIAL_RTO_TICKS,
            min_rto: TCP_MIN_RTO_TICKS,
            max_rto: TCP_MAX_RTO_TICKS,
            granularity: TCP_GRANULARITY_TICKS,
            initialized: false,
        }
    }

    pub(super) const fn for_millis() -> Self {
        Self {
            srtt_x8: 0,
            rttvar_x4: 0,
            rto: TCP_INITIAL_RTO_MS,
            min_rto: TCP_MIN_RTO_MS,
            max_rto: TCP_MAX_RTO_MS,
            granularity: TCP_GRANULARITY_MS,
            initialized: false,
        }
    }

    /// Incorporates a fresh (non-retransmitted) RTT sample `R` per RFC 6298 §2.2–2.3:
    /// - First sample: `SRTT = R`, `RTTVAR = R / 2`
    /// - Subsequent: `RTTVAR = 3/4 * RTTVAR + 1/4 * |SRTT - R|`,
    ///   `SRTT = 7/8 * SRTT + 1/8 * R`
    /// - `RTO = clamp(SRTT + max(G, 4 * RTTVAR), min_rto, max_rto)`
    pub(super) fn update(&mut self, rtt_sample: u64) {
        if !self.initialized {
            self.srtt_x8 = rtt_sample.saturating_mul(8);
            self.rttvar_x4 = rtt_sample.saturating_mul(2);
            self.initialized = true;
        } else {
            let r_x8 = rtt_sample.saturating_mul(8);
            let err_x8 = r_x8.abs_diff(self.srtt_x8);
            // 4 * RTTVAR' = 3/4 * (4 * RTTVAR) + |SRTT - R|
            self.rttvar_x4 = self
                .rttvar_x4
                .saturating_sub(self.rttvar_x4 >> 2)
                .saturating_add(err_x8 >> 3);
            // 8 * SRTT' = 7/8 * (8 * SRTT) + R
            self.srtt_x8 = self
                .srtt_x8
                .saturating_sub(self.srtt_x8 >> 3)
                .saturating_add(rtt_sample);
        }

        let srtt = self.srtt_x8 >> 3;
        let raw_rto = srtt.saturating_add(self.granularity.max(self.rttvar_x4));
        self.rto = raw_rto.clamp(self.min_rto, self.max_rto);
    }

    /// Applies RFC 6298 §5.5 exponential backoff (`RTO = min(2 * RTO, max_rto)`).
    pub(super) fn backoff(&mut self) {
        self.rto = self.rto.saturating_mul(2).min(self.max_rto);
    }

    #[inline]
    pub(super) const fn rto(&self) -> u64 {
        self.rto
    }

    #[inline]
    pub(super) const fn max_rto(&self) -> u64 {
        self.max_rto
    }

    #[cfg(test)]
    #[inline]
    pub(super) const fn srtt(&self) -> u64 {
        self.srtt_x8 >> 3
    }

    #[cfg(test)]
    #[inline]
    pub(super) const fn rttvar(&self) -> u64 {
        self.rttvar_x4 >> 2
    }
}

struct TcpControlReply {
    dst_mac: [u8; 6],
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
}

pub(super) struct OooSegment {
    seq: u32,
    data: Vec<u8>,
}

pub(super) struct TxUnackedSegment {
    seq: u32,
    payload_len: u16,
    flags: u8,
    sent_at: u64,
    last_tx_at: u64,
    rto: u64,
    retries: u8,
}

impl TxUnackedSegment {
    fn seq_len(&self) -> u32 {
        let mut len = self.payload_len as u32;
        if (self.flags & (TCP_SYN | TCP_FIN)) != 0 {
            len = len.wrapping_add(1);
        }
        len
    }

    fn end_seq(&self) -> u32 {
        self.seq.wrapping_add(self.seq_len())
    }
}

pub(super) struct TcpConn {
    pub(super) local_port: u16,
    pub(super) remote_ip: IpAddr,
    pub(super) remote_port: u16,
    pub(super) remote_mac: [u8; 6],
    state: TcpState,
    snd_una: u32,
    snd_nxt: u32,
    pub(super) rcv_nxt: u32,
    pub(super) peer_window: u32,
    pub(super) peer_wscale: u8,
    pub(super) rtt: RttEstimator,
    syn_sent_at: Option<u64>,
    time_wait_since: Option<u64>,
    pub(super) rx_buf: VecDeque<u8>,
    pub(super) ooo_buf: Vec<OooSegment>,
    pub(super) ooo_bytes: usize,
    peer_fin_seq: Option<u32>,
    /// Contiguous unacked TX payload ring (zero per-segment heap allocations on `tcp_send`).
    pub(super) tx_buf: VecDeque<u8>,
    pub(super) tx_unacked: VecDeque<TxUnackedSegment>,
    accepted: bool,
    /// When set, this socket is paired directly with a local `127.0.0.1`/self-IP peer slot
    /// inside this [`NetStack`] for zero-segmentation, zero-checksum loopback transfers.
    loopback_peer: Option<usize>,
}

impl TcpConn {
    /// Returns the exact remaining receive window (`TCP_MAX_RX_WINDOW - rx_buf.len()`)
    /// clamped to the 16-bit TCP header window field (`u16::MAX`).
    #[inline]
    pub(super) fn rcv_wnd(&self) -> u16 {
        TCP_MAX_RX_WINDOW
            .saturating_sub(self.rx_buf.len())
            .min(u16::MAX as usize) as u16
    }

    #[inline]
    fn time_wait_expired(&self, now: u64, tw_duration: u64) -> bool {
        self.state == TcpState::TimeWait
            && self
                .time_wait_since
                .is_some_and(|t| now.saturating_sub(t) >= tw_duration)
    }

    /// Appends up to the remaining `TCP_MAX_RX_WINDOW` capacity of `fresh` in-order bytes
    /// to `rx_buf`, advances `rcv_nxt`, and drains any newly contiguous OOO segments.
    fn accept_in_order_bytes(&mut self, fresh: &[u8]) -> usize {
        let avail = TCP_MAX_RX_WINDOW.saturating_sub(self.rx_buf.len());
        let take = fresh.len().min(avail);
        if take > 0 {
            self.rx_buf.extend(fresh[..take].iter().copied());
            self.rcv_nxt = self.rcv_nxt.wrapping_add(take as u32);
            self.drain_ooo_contiguous();
        }
        take
    }

    fn drain_ooo_contiguous(&mut self) {
        loop {
            let mut progressed = false;
            let mut idx = 0;
            while idx < self.ooo_buf.len() {
                let rel = self.ooo_buf[idx].seq.wrapping_sub(self.rcv_nxt) as i32;
                if rel <= 0 {
                    let avail = TCP_MAX_RX_WINDOW.saturating_sub(self.rx_buf.len());
                    if avail == 0 {
                        return;
                    }
                    let seg = self.ooo_buf.swap_remove(idx);
                    self.ooo_bytes = self.ooo_bytes.saturating_sub(seg.data.len());
                    let overlap = (-rel) as usize;
                    if overlap < seg.data.len() {
                        let fresh = &seg.data[overlap..];
                        let take = fresh.len().min(avail);
                        self.rx_buf.extend(fresh[..take].iter().copied());
                        self.rcv_nxt = self.rcv_nxt.wrapping_add(take as u32);
                        progressed = true;
                        if take < fresh.len() {
                            let rem = fresh[take..].to_vec();
                            self.ooo_bytes += rem.len();
                            self.ooo_buf.push(OooSegment {
                                seq: self.rcv_nxt,
                                data: rem,
                            });
                            return;
                        }
                    }
                } else {
                    idx += 1;
                }
            }
            if !progressed {
                break;
            }
        }
    }

    fn buffer_ooo_segment(&mut self, seq: u32, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let rel = seq.wrapping_sub(self.rcv_nxt) as i32;
        if rel <= 0 || (rel as usize) > TCP_MAX_OOO_BYTES {
            return;
        }
        // Avoid buffering an exact duplicate future segment.
        if self
            .ooo_buf
            .iter()
            .any(|s| s.seq == seq && s.data.len() >= payload.len())
        {
            return;
        }
        if self.ooo_buf.len() >= TCP_MAX_OOO_SEGMENTS
            || self.ooo_bytes.saturating_add(payload.len()) > TCP_MAX_OOO_BYTES
        {
            return;
        }
        self.ooo_bytes += payload.len();
        self.ooo_buf.push(OooSegment {
            seq,
            data: payload.to_vec(),
        });
    }

    fn ack_tx_unacked(&mut self, ack: u32, now: u64) {
        let mut advanced = false;
        let mut drain_bytes = 0usize;
        while let Some(front) = self.tx_unacked.front_mut() {
            let end = front.end_seq();
            if ack.wrapping_sub(end) as i32 >= 0 {
                let seg = self.tx_unacked.pop_front().unwrap();
                drain_bytes += seg.payload_len as usize;
                // Karn's algorithm: only sample RTT from segments that were not retransmitted.
                if seg.retries == 0 {
                    let sample = now.saturating_sub(seg.sent_at);
                    self.rtt.update(sample);
                }
                advanced = true;
            } else {
                // Handle partial acknowledgement of a data segment.
                let acked = ack.wrapping_sub(front.seq) as i32;
                if acked > 0 && (acked as usize) < (front.payload_len as usize) {
                    drain_bytes += acked as usize;
                    front.payload_len -= acked as u16;
                    front.seq = ack;
                    advanced = true;
                }
                break;
            }
        }
        if drain_bytes > 0 {
            let actual = drain_bytes.min(self.tx_buf.len());
            self.tx_buf.drain(..actual);
        }
        if advanced {
            if let Some(front) = self.tx_unacked.front_mut() {
                front.last_tx_at = now;
                front.rto = self.rtt.rto();
            }
        }
    }
}

impl<D: NetDevice> NetStack<D> {
    #[inline]
    fn new_rtt_estimator(&self) -> RttEstimator {
        if self.uses_realtime_ms() {
            RttEstimator::for_millis()
        } else {
            RttEstimator::for_poll_ticks()
        }
    }

    #[inline]
    fn tcp_time_wait_duration(&self) -> u64 {
        if self.uses_realtime_ms() {
            TCP_TIME_WAIT_MS
        } else {
            TCP_TIME_WAIT_TICKS
        }
    }

    /// 8-byte TCP SYN/SYN-ACK options for IPv4: MSS = 1460 + NOP + RFC 7323 WScale = 0.
    const SYN_OPTIONS: [u8; 8] = [2, 4, (TCP_MSS >> 8) as u8, (TCP_MSS & 0xFF) as u8, 1, 3, 3, 0];

    /// 8-byte TCP SYN/SYN-ACK options for IPv6: MSS = 1440 + NOP + RFC 7323 WScale = 0.
    const SYN_OPTIONS_V6: [u8; 8] = [
        2,
        4,
        (TCP_MSS_V6 >> 8) as u8,
        (TCP_MSS_V6 & 0xFF) as u8,
        1,
        3,
        3,
        0,
    ];

    #[inline]
    fn syn_options_for(ip: IpAddr) -> &'static [u8] {
        match ip {
            IpAddr::V4(_) => &Self::SYN_OPTIONS,
            IpAddr::V6(_) => &Self::SYN_OPTIONS_V6,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_tcp_segment_inner(
        &mut self,
        dst_mac: [u8; 6],
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        opts: &[u8],
        payload: &[u8],
        staged: bool,
    ) -> Result<(), i64> {
        debug_assert!(opts.len() % 4 == 0 && opts.len() <= 40);
        let tcp_hdr_len = TCP_HEADER_LEN + opts.len();
        let tcp_len = tcp_hdr_len + payload.len();
        let our_mac = self.mac();
        let mut frame = [0u8; super::RX_SCRATCH_LEN];

        let (tcp_start, total_len, use_csum_offload) = match dst_ip {
            IpAddr::V4(v4_bytes) => {
                let dst_v4 = Ipv4Addr(v4_bytes);
                let tcp_start = ETH_HEADER_LEN + IPV4_HEADER_LEN;
                let total_len = tcp_start + tcp_len;
                if total_len > super::RX_SCRATCH_LEN {
                    return Err(errno::ERR_INVAL);
                }
                let src_v4 = if dst_v4 == Ipv4Addr::LOCALHOST {
                    Ipv4Addr::LOCALHOST
                } else {
                    self.config.ip
                };
                let id = self.next_ip_id();

                frame[0..6].copy_from_slice(&dst_mac);
                frame[6..12].copy_from_slice(&our_mac);
                frame[12..14].copy_from_slice(&ETH_IPV4.to_be_bytes());

                let ip_total = (IPV4_HEADER_LEN + tcp_len) as u16;
                {
                    let ip = &mut frame[ETH_HEADER_LEN..tcp_start];
                    ip[0] = 0x45;
                    ip[1] = 0;
                    ip[2..4].copy_from_slice(&ip_total.to_be_bytes());
                    ip[4..6].copy_from_slice(&id.to_be_bytes());
                    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
                    ip[8] = 64;
                    ip[9] = IP_PROTO_TCP;
                    ip[10..12].copy_from_slice(&0u16.to_be_bytes());
                    ip[12..16].copy_from_slice(&src_v4.0);
                    ip[16..20].copy_from_slice(&dst_v4.0);
                    let ip_csum = checksum16(ip);
                    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
                }

                let use_csum_offload = !self.is_local_loopback(dst_v4)
                    && self.device.tx_csum_offload()
                    && !payload.is_empty();
                {
                    let tcp = &mut frame[tcp_start..total_len];
                    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
                    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
                    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
                    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
                    tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
                    tcp[13] = flags;
                    tcp[14..16].copy_from_slice(&window.to_be_bytes());
                    tcp[16..18].copy_from_slice(&0u16.to_be_bytes());
                    tcp[18..20].copy_from_slice(&0u16.to_be_bytes());
                    if !opts.is_empty() {
                        tcp[TCP_HEADER_LEN..tcp_hdr_len].copy_from_slice(opts);
                    }
                    tcp[tcp_hdr_len..].copy_from_slice(payload);
                    let tcp_csum = if use_csum_offload {
                        transport_pseudo_sum(src_v4, dst_v4, IP_PROTO_TCP, tcp.len() as u16)
                    } else {
                        transport_checksum(src_v4, dst_v4, IP_PROTO_TCP, tcp)
                    };
                    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
                }
                (tcp_start, total_len, use_csum_offload)
            }
            IpAddr::V6(v6_bytes) => {
                let dst_v6 = Ipv6Addr(v6_bytes);
                let tcp_start = ETH_HEADER_LEN + IPV6_HEADER_LEN;
                let total_len = tcp_start + tcp_len;
                if total_len > super::RX_SCRATCH_LEN || tcp_len > u16::MAX as usize {
                    return Err(errno::ERR_INVAL);
                }
                let src_v6 = self.select_ipv6_src(dst_v6);

                frame[0..6].copy_from_slice(&dst_mac);
                frame[6..12].copy_from_slice(&our_mac);
                frame[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

                let ip6 = Ipv6Header {
                    traffic_class: 0,
                    flow_label: 0,
                    payload_len: tcp_len as u16,
                    next_header: IPV6_NEXT_TCP,
                    hop_limit: 64,
                    src: src_v6,
                    dst: dst_v6,
                };
                frame[ETH_HEADER_LEN..tcp_start].copy_from_slice(&ip6.encode());

                let use_csum_offload = !self.is_local_ipv6(dst_v6)
                    && self.device.tx_csum_offload()
                    && !payload.is_empty();
                {
                    let tcp = &mut frame[tcp_start..total_len];
                    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
                    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
                    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
                    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
                    tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
                    tcp[13] = flags;
                    tcp[14..16].copy_from_slice(&window.to_be_bytes());
                    tcp[16..18].copy_from_slice(&0u16.to_be_bytes());
                    tcp[18..20].copy_from_slice(&0u16.to_be_bytes());
                    if !opts.is_empty() {
                        tcp[TCP_HEADER_LEN..tcp_hdr_len].copy_from_slice(opts);
                    }
                    tcp[tcp_hdr_len..].copy_from_slice(payload);
                    let tcp_csum = if use_csum_offload {
                        ipv6_pseudo_sum(src_v6, dst_v6, IPV6_NEXT_TCP, tcp.len() as u32)
                    } else {
                        ipv6_pseudo_checksum(src_v6, dst_v6, IPV6_NEXT_TCP, tcp)
                    };
                    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
                }
                (tcp_start, total_len, use_csum_offload)
            }
        };

        if use_csum_offload {
            self.transmit_frame_csum_ip(dst_ip, &frame[..total_len], tcp_start as u16, 16, staged)
        } else if staged {
            self.transmit_frame_staged_ip(dst_ip, &frame[..total_len])
        } else {
            self.transmit_frame_ip(dst_ip, &frame[..total_len])
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_tcp_segment_staged(
        &mut self,
        dst_mac: [u8; 6],
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
    ) -> Result<(), i64> {
        self.send_tcp_segment_inner(
            dst_mac, dst_ip, src_port, dst_port, seq, ack, flags, window, &[], payload, true,
        )
    }

    /// Offloads a `TcpConn` currently in `TcpState::TimeWait` into the compact `tcp_time_wait`
    /// table and frees its `tcp_conns` slot so `tcp_conns` stays O(active) under heavy
    /// `Connection: close` churn without losing RFC 9293 TIME_WAIT state.
    fn offload_time_wait_slot(&mut self, conn_id: usize, now: u64) -> bool {
        let tw_dur = self.tcp_time_wait_duration();
        let is_tw = self
            .tcp_conns
            .get(conn_id)
            .and_then(|s| s.as_ref())
            .is_some_and(|c| c.state == TcpState::TimeWait);
        if !is_tw {
            return false;
        }
        let Some(c) = self.tcp_conns[conn_id].take() else {
            return false;
        };
        let key = (c.local_port, c.remote_ip, c.remote_port);
        if self.tcp_index.get(&key) == Some(&conn_id) {
            self.tcp_index.remove(&key);
        }
        self.set_rx_ready_bit(conn_id, false);
        let expires_at = c
            .time_wait_since
            .unwrap_or(now)
            .saturating_add(tw_dur);
        if now < expires_at {
            while self.tcp_time_wait.len() >= 4096 {
                if let Some((old_key, old_exp)) = self.tcp_time_wait_queue.pop_front() {
                    if self
                        .tcp_time_wait
                        .get(&old_key)
                        .is_some_and(|e| e.expires_at == old_exp)
                    {
                        self.tcp_time_wait.remove(&old_key);
                    }
                } else {
                    break;
                }
            }
            let tw = super::TimeWaitEntry {
                remote_mac: c.remote_mac,
                snd_nxt: c.snd_nxt,
                rcv_nxt: c.rcv_nxt,
                expires_at,
            };
            self.tcp_time_wait.insert(key, tw);
            self.tcp_time_wait_queue.push_back((key, expires_at));
        }
        true
    }

    #[inline]
    fn expire_time_wait_queue(&mut self, now: u64) {
        while let Some(&(key, exp)) = self.tcp_time_wait_queue.front() {
            if now < exp {
                break;
            }
            self.tcp_time_wait_queue.pop_front();
            if self
                .tcp_time_wait
                .get(&key)
                .is_some_and(|e| e.expires_at <= now)
            {
                self.tcp_time_wait.remove(&key);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_tcp_segment(
        &mut self,
        dst_mac: [u8; 6],
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
    ) -> Result<(), i64> {
        self.send_tcp_segment_inner(
            dst_mac, dst_ip, src_port, dst_port, seq, ack, flags, window, &[], payload, false,
        )
    }

    fn maybe_send_window_update(&mut self, conn_id: usize, prev_wnd: u16) {
        let update = self
            .tcp_conns
            .get(conn_id)
            .and_then(|s| s.as_ref())
            .and_then(|conn| {
                let new_wnd = conn.rcv_wnd();
                if conn.state == TcpState::Established
                    && (prev_wnd as usize) < TCP_MSS
                    && (new_wnd as usize) >= TCP_MSS
                {
                    Some(TcpControlReply {
                        dst_mac: conn.remote_mac,
                        dst_ip: conn.remote_ip,
                        src_port: conn.local_port,
                        dst_port: conn.remote_port,
                        seq: conn.snd_nxt,
                        ack: conn.rcv_nxt,
                        flags: TCP_ACK,
                        window: new_wnd,
                    })
                } else {
                    None
                }
            });
        if let Some(r) = update {
            let _ = self.send_tcp_segment(
                r.dst_mac,
                r.dst_ip,
                r.src_port,
                r.dst_port,
                r.seq,
                r.ack,
                r.flags,
                r.window,
                &[],
            );
        }
    }

    #[inline]
    pub(super) fn set_rx_ready_bit(&mut self, conn_id: usize, ready: bool) {
        let word = conn_id / 64;
        if word >= self.tcp_rx_ready.len() {
            return;
        }
        let mask = 1u64 << (conn_id % 64);
        let old = self.tcp_rx_ready[word];
        let new = if ready { old | mask } else { old & !mask };
        if new != old {
            self.tcp_rx_ready[word] = new;
            self.tcp_readiness_dirty = true;
        }
    }

    #[inline]
    pub(super) fn sync_conn_rx_ready(&mut self, conn_id: usize) {
        let ready = self
            .tcp_conns
            .get(conn_id)
            .and_then(|s| s.as_ref())
            .is_some_and(|c| {
                !c.rx_buf.is_empty()
                    || matches!(
                        c.state,
                        TcpState::CloseWait | TcpState::TimeWait | TcpState::Closed
                    )
            });
        self.set_rx_ready_bit(conn_id, ready);
    }

    /// Returns and clears whether any TCP RX readiness bit or accept queue count changed.
    #[inline]
    pub fn take_readiness_dirty(&mut self) -> bool {
        let dirty = self.tcp_readiness_dirty;
        self.tcp_readiness_dirty = false;
        dirty
    }

    /// Returns the current 1,024-bit TCP RX/EOF readiness bitmap.
    #[inline]
    pub fn tcp_rx_ready_words(&self) -> &[u64; 16] {
        &self.tcp_rx_ready
    }

    /// Returns the number of established passive TCP connections waiting for `tcp_accept`.
    #[inline]
    pub fn tcp_accept_pending(&self) -> u32 {
        self.tcp_accept_queue.len() as u32
    }

    /// Returns the upper bound (exclusive) of allocated TCP connection slot IDs.
    #[inline]
    pub fn tcp_conn_capacity(&self) -> usize {
        self.tcp_conns.len()
    }

    pub(super) fn tcp_retransmit_tick(&mut self) {
        if let Some(ms) = self.monotonic_ms {
            if self.last_retransmit_ms == Some(ms) {
                return;
            }
            self.last_retransmit_ms = Some(ms);
        }
        let now = self.now_tcp_ticks();
        let tw_dur = self.tcp_time_wait_duration();
        let mut to_resend: Vec<([u8; 6], IpAddr, u16, u16, u32, u32, u8, u16, Vec<u8>)> =
            Vec::new();

        for idx in 0..self.tcp_conns.len() {
            let mut reclaim_key: Option<(u16, IpAddr, u16)> = None;
            let mut notify_closed_key: Option<(u16, IpAddr, u16)> = None;
            {
                let Some(conn) = self.tcp_conns[idx].as_mut() else {
                    continue;
                };
                if conn.state == TcpState::TimeWait {
                    if conn.time_wait_expired(now, tw_dur) {
                        conn.state = TcpState::Closed;
                        conn.time_wait_since = None;
                        conn.tx_unacked.clear();
                        conn.tx_buf.clear();
                        conn.ooo_buf.clear();
                        conn.ooo_bytes = 0;
                        conn.rx_buf.clear();
                        reclaim_key = Some((
                            conn.local_port,
                            conn.remote_ip,
                            conn.remote_port,
                        ));
                    }
                    if reclaim_key.is_none() {
                        continue;
                    }
                } else if conn.state == TcpState::Closed {
                    continue;
                } else {
                    let rcv_wnd = conn.rcv_wnd();
                    let max_rto = conn.rtt.max_rto();
                    let mut timed_out = false;
                    if let Some(seg) = conn.tx_unacked.front_mut() {
                        if now.saturating_sub(seg.last_tx_at) >= seg.rto {
                            if seg.retries >= TCP_MAX_RETRIES {
                                let key = (
                                    conn.local_port,
                                    conn.remote_ip,
                                    conn.remote_port,
                                );
                                let should_reclaim = matches!(
                                    conn.state,
                                    TcpState::SynReceived
                                        | TcpState::FinWait1
                                        | TcpState::LastAck
                                );
                                conn.state = TcpState::Closed;
                                conn.tx_unacked.clear();
                                conn.tx_buf.clear();
                                conn.ooo_buf.clear();
                                conn.ooo_bytes = 0;
                                if should_reclaim {
                                    conn.rx_buf.clear();
                                    reclaim_key = Some(key);
                                } else {
                                    notify_closed_key = Some(key);
                                }
                            } else {
                                seg.last_tx_at = now;
                                seg.retries += 1;
                                seg.rto = seg.rto.saturating_mul(2).min(max_rto);
                                timed_out = true;
                                let plen = (seg.payload_len as usize).min(conn.tx_buf.len());
                                let mut payload = Vec::with_capacity(plen);
                                if plen > 0 {
                                    let (head, tail) = conn.tx_buf.as_slices();
                                    let first = plen.min(head.len());
                                    payload.extend_from_slice(&head[..first]);
                                    if first < plen {
                                        payload.extend_from_slice(&tail[..plen - first]);
                                    }
                                }
                                to_resend.push((
                                    conn.remote_mac,
                                    conn.remote_ip,
                                    conn.local_port,
                                    conn.remote_port,
                                    seg.seq,
                                    conn.rcv_nxt,
                                    seg.flags,
                                    rcv_wnd,
                                    payload,
                                ));
                            }
                        }
                    }
                    if timed_out {
                        conn.rtt.backoff();
                    }
                    if reclaim_key.is_none() && notify_closed_key.is_none() {
                        continue;
                    }
                }
            }
            if let Some(key) = reclaim_key {
                if self.tcp_index.get(&key) == Some(&idx) {
                    self.tcp_index.remove(&key);
                }
                if self.tcp_conns.len() > 64 {
                    self.tcp_conns[idx] = None;
                }
                self.set_rx_ready_bit(idx, false);
                self.tcp_free_slots.push(idx);
            } else if let Some(key) = notify_closed_key {
                if self.tcp_index.get(&key) == Some(&idx) {
                    self.tcp_index.remove(&key);
                }
                self.sync_conn_rx_ready(idx);
            }
        }

        // Expire compact TIME_WAIT entries in O(expired) FIFO order.
        self.expire_time_wait_queue(now);

        // Compact trailing empty/closed slots when high-water bursts finish so future timer ticks stay O(active).
        if self.tcp_conns.len() > 64 {
            while self.tcp_conns.len() > 64
                && self
                    .tcp_conns
                    .last()
                    .is_some_and(|s| s.as_ref().is_none_or(|c| c.state == TcpState::Closed))
            {
                self.tcp_conns.pop();
            }
            let new_len = self.tcp_conns.len();
            self.tcp_free_slots.retain(|&i| i < new_len);
        }

        for (mac, ip, sport, dport, seq, ack, flags, window, payload) in to_resend {
            let opts: &[u8] = if (flags & TCP_SYN) != 0 {
                Self::syn_options_for(ip)
            } else {
                &[]
            };
            let _ = self.send_tcp_segment_inner(
                mac, ip, sport, dport, seq, ack, flags, window, opts, &payload, false,
            );
        }
    }

    /// Allocates a slot in `tcp_conns` in O(1) amortized time, reclaiming empty (`None`),
    /// `TcpState::Closed`, or expired `TcpState::TimeWait` slots before growing the table.
    fn alloc_tcp_slot(&mut self, conn: TcpConn) -> usize {
        let key = (conn.local_port, conn.remote_ip, conn.remote_port);

        while let Some(idx) = self.tcp_free_slots.pop() {
            if let Some(slot) = self.tcp_conns.get_mut(idx) {
                if slot.is_none() {
                    *slot = Some(conn);
                    self.tcp_index.insert(key, idx);
                    self.set_rx_ready_bit(idx, false);
                    return idx;
                }
                if let Some(existing) = slot.as_ref()
                    && existing.state == TcpState::Closed
                {
                    let old_key = (
                        existing.local_port,
                        existing.remote_ip,
                        existing.remote_port,
                    );
                    if self.tcp_index.get(&old_key) == Some(&idx) {
                        self.tcp_index.remove(&old_key);
                    }
                    *slot = Some(conn);
                    self.tcp_index.insert(key, idx);
                    self.set_rx_ready_bit(idx, false);
                    return idx;
                }
            }
        }

        let now = self.now_tcp_ticks();
        let tw_dur = self.tcp_time_wait_duration();

        // Once `tcp_conns` has >= 32 slots, offload the oldest in-slot TIME_WAIT connection into
        // the compact `tcp_time_wait` table in O(1) so `conn_id` never grows past active conns.
        if self.tcp_conns.len() >= 32 {
            while let Some(tw_idx) = self.tcp_time_wait_slots.pop_front() {
                if self.offload_time_wait_slot(tw_idx, now) {
                    self.tcp_conns[tw_idx] = Some(conn);
                    self.tcp_index.insert(key, tw_idx);
                    self.set_rx_ready_bit(tw_idx, false);
                    return tw_idx;
                }
            }
        }

        if let Some((idx, slot)) = self.tcp_conns.iter_mut().enumerate().find(|(_, s)| {
            let Some(existing) = s.as_ref() else {
                return true;
            };
            existing.state == TcpState::Closed || existing.time_wait_expired(now, tw_dur)
        }) {
            if let Some(existing) = slot.as_ref() {
                let old_key = (
                    existing.local_port,
                    existing.remote_ip,
                    existing.remote_port,
                );
                if self.tcp_index.get(&old_key) == Some(&idx) {
                    self.tcp_index.remove(&old_key);
                }
            }
            *slot = Some(conn);
            self.tcp_index.insert(key, idx);
            self.set_rx_ready_bit(idx, false);
            return idx;
        }

        let idx = self.tcp_conns.len();
        self.tcp_conns.push(Some(conn));
        self.tcp_index.insert(key, idx);
        self.set_rx_ready_bit(idx, false);
        idx
    }

    #[inline]
    fn tcp_port_accepts_ip(&self, port: u16, peer_ip: IpAddr) -> bool {
        if self.tcp_listeners.contains(&port) {
            return true;
        }
        peer_ip.is_v6() && self.tcp_v6_only_listeners.contains(&port)
    }

    pub(super) fn handle_tcp_segment_ip(
        &mut self,
        src_mac: [u8; 6],
        src_ip: IpAddr,
        tcp: TcpHeader,
        payload: &[u8],
    ) {
        let now = self.now_tcp_ticks();
        let tw_dur = self.tcp_time_wait_duration();

        // O(log N) 4-tuple lookup (ignoring Closed & expired TimeWait).
        // If a pure SYN arrives on a reused ephemeral port matching an in-slot TIME_WAIT TCB,
        // reincarnate immediately per RFC 1122 §4.2.2.13 / RFC 9293 §3.10.7.4.
        let lookup_key = (tcp.dst_port, src_ip, tcp.src_port);
        let mut tw_min_isn: Option<u32> = None;
        let matching_id = self.tcp_index.get(&lookup_key).copied().filter(|&id| {
            let Some(c) = self.tcp_conns.get(id).and_then(|s| s.as_ref()) else {
                return false;
            };
            c.state != TcpState::Closed
                && !c.time_wait_expired(now, tw_dur)
                && c.local_port == tcp.dst_port
                && c.remote_ip == src_ip
                && c.remote_port == tcp.src_port
        });
        let matching_id = if let Some(id) = matching_id
            && (tcp.flags & TCP_SYN) != 0
            && (tcp.flags & TCP_ACK) == 0
            && self.tcp_conns[id]
                .as_ref()
                .is_some_and(|c| c.state == TcpState::TimeWait)
        {
            if let Some(c) = self.tcp_conns[id].as_mut() {
                tw_min_isn = Some(c.snd_nxt.wrapping_add(65_536));
                c.state = TcpState::Closed;
                c.time_wait_since = None;
                c.tx_unacked.clear();
                c.tx_buf.clear();
                c.ooo_buf.clear();
                c.ooo_bytes = 0;
                c.rx_buf.clear();
            }
            self.tcp_index.remove(&lookup_key);
            self.set_rx_ready_bit(id, false);
            self.tcp_free_slots.push(id);
            None
        } else {
            matching_id
        };

        let Some(conn_id) = matching_id else {
            // Check compact RFC 9293 TIME_WAIT table before treating as a fresh passive SYN.
            if let Some(&tw) = self.tcp_time_wait.get(&lookup_key) {
                if now >= tw.expires_at {
                    self.tcp_time_wait.remove(&lookup_key);
                } else if (tcp.flags & TCP_SYN) != 0 && (tcp.flags & TCP_ACK) == 0 {
                    // RFC 1122 §4.2.2.13 / RFC 9293 §3.10.7.4: allow immediate reincarnation
                    // on a fresh pure SYN (reused ephemeral port), ensuring new ISN advances
                    // strictly past the previous connection's `snd_nxt`.
                    self.tcp_time_wait.remove(&lookup_key);
                    tw_min_isn = Some(tw.snd_nxt.wrapping_add(65_536));
                } else if (tcp.flags & TCP_FIN) != 0 {
                    // Re-ACK retransmitted FIN and refresh TIME_WAIT expiry.
                    let new_exp = now.saturating_add(tw_dur);
                    if let Some(entry) = self.tcp_time_wait.get_mut(&lookup_key) {
                        entry.expires_at = new_exp;
                    }
                    self.tcp_time_wait_queue.push_back((lookup_key, new_exp));
                    let _ = self.send_tcp_segment_staged(
                        tw.remote_mac,
                        src_ip,
                        tcp.dst_port,
                        tcp.src_port,
                        tw.snd_nxt,
                        tw.rcv_nxt,
                        TCP_ACK,
                        (TCP_MAX_RX_WINDOW.min(u16::MAX as usize)) as u16,
                        &[],
                    );
                    return;
                } else {
                    return;
                }
            }

            // Check for an incoming passive SYN on a listening port.
            if (tcp.flags & TCP_SYN) != 0
                && (tcp.flags & TCP_ACK) == 0
                && self.tcp_port_accepts_ip(tcp.dst_port, src_ip)
            {
                let syn_rcvd_count = self
                    .tcp_conns
                    .iter()
                    .filter(|s| s.as_ref().is_some_and(|c| c.state == TcpState::SynReceived))
                    .count();
                if syn_rcvd_count >= TCP_MAX_SYN_RECEIVED {
                    return;
                }
                let mut isn = self.next_isn_ip(tcp.dst_port, src_ip, tcp.src_port);
                if let Some(min_isn) = tw_min_isn {
                    if (isn.wrapping_sub(min_isn) as i32) < 0 {
                        isn = min_isn;
                    }
                }
                let rcv_nxt = tcp.seq.wrapping_add(1);
                let peer_wscale = tcp.wscale.unwrap_or(0);
                let use_syn_opts = tcp.wscale.is_some();
                let rtt = self.new_rtt_estimator();
                let initial_rto = rtt.rto();
                let mut tx_unacked = VecDeque::new();
                tx_unacked.push_back(TxUnackedSegment {
                    seq: isn,
                    payload_len: 0,
                    flags: TCP_SYN | TCP_ACK,
                    sent_at: now,
                    last_tx_at: now,
                    rto: initial_rto,
                    retries: 0,
                });
                let conn = TcpConn {
                    local_port: tcp.dst_port,
                    remote_ip: src_ip,
                    remote_port: tcp.src_port,
                    remote_mac: src_mac,
                    state: TcpState::SynReceived,
                    snd_una: isn,
                    snd_nxt: isn.wrapping_add(1),
                    rcv_nxt,
                    peer_window: tcp.window as u32,
                    peer_wscale,
                    rtt,
                    syn_sent_at: None,
                    time_wait_since: None,
                    rx_buf: VecDeque::new(),
                    ooo_buf: Vec::new(),
                    ooo_bytes: 0,
                    peer_fin_seq: None,
                    tx_buf: VecDeque::new(),
                    tx_unacked,
                    accepted: false,
                    loopback_peer: None,
                };
                let rcv_wnd = conn.rcv_wnd();
                self.alloc_tcp_slot(conn);
                let opts: &[u8] = if use_syn_opts {
                    Self::syn_options_for(src_ip)
                } else {
                    &[]
                };
                let _ = self.send_tcp_segment_inner(
                    src_mac,
                    src_ip,
                    tcp.dst_port,
                    tcp.src_port,
                    isn,
                    rcv_nxt,
                    TCP_SYN | TCP_ACK,
                    rcv_wnd,
                    opts,
                    &[],
                    true,
                );
            }
            return;
        };

        let mut reply: Option<TcpControlReply> = None;
        let mut newly_acceptable: Option<(u16, usize)> = None;
        let mut newly_closed = false;
        let mut entered_time_wait = false;

        if let Some(conn) = self.tcp_conns[conn_id].as_mut() {
            if (tcp.flags & TCP_RST) != 0 {
                match conn.state {
                    TcpState::SynSent => {
                        // RFC 9293 §3.10.7.3: in SYN-SENT, RST is acceptable only if ACK == SND.NXT.
                        if (tcp.flags & TCP_ACK) != 0 && tcp.ack == conn.snd_nxt {
                            conn.state = TcpState::Closed;
                            conn.tx_unacked.clear();
                            conn.tx_buf.clear();
                            conn.ooo_buf.clear();
                            conn.ooo_bytes = 0;
                            newly_closed = true;
                        }
                    }
                    TcpState::Closed => {}
                    _ => {
                        // RFC 5961 §3.2: validate RST sequence number before teardown.
                        // Exact match (`seg.seq == rcv_nxt`) resets immediately; in-window
                        // non-exact RST elicits a challenge ACK without tearing down;
                        // out-of-window RST is silently dropped.
                        let rel = tcp.seq.wrapping_sub(conn.rcv_nxt);
                        let rcv_wnd = conn.rcv_wnd();
                        if rel == 0 {
                            let can_reclaim_now = !conn.accepted || conn.rx_buf.is_empty();
                            conn.state = TcpState::Closed;
                            conn.time_wait_since = None;
                            conn.tx_unacked.clear();
                            conn.tx_buf.clear();
                            conn.ooo_buf.clear();
                            conn.ooo_bytes = 0;
                            if can_reclaim_now {
                                newly_closed = true;
                            }
                        } else if rel < rcv_wnd.max(1) as u32 {
                            reply = Some(TcpControlReply {
                                dst_mac: conn.remote_mac,
                                dst_ip: conn.remote_ip,
                                src_port: conn.local_port,
                                dst_port: conn.remote_port,
                                seq: conn.snd_nxt,
                                ack: conn.rcv_nxt,
                                flags: TCP_ACK,
                                window: rcv_wnd,
                            });
                        }
                    }
                }
                if newly_closed {
                    if self.tcp_index.get(&lookup_key) == Some(&conn_id) {
                        self.tcp_index.remove(&lookup_key);
                    }
                    self.tcp_free_slots.push(conn_id);
                }
                self.sync_conn_rx_ready(conn_id);

                if let Some(item) = newly_acceptable {
                    self.tcp_accept_queue.push_back(item);
                    self.tcp_readiness_dirty = true;
                }

                if let Some(r) = reply {
                    let _ = self.send_tcp_segment_staged(
                        r.dst_mac,
                        r.dst_ip,
                        r.src_port,
                        r.dst_port,
                        r.seq,
                        r.ack,
                        r.flags,
                        r.window,
                        &[],
                    );
                }
                return;
            }

            // Advance snd_una, update peer_window (scaled per RFC 7323 on non-SYN segments),
            // and drop acknowledged segments from tx_unacked.
            if (tcp.flags & TCP_ACK) != 0 {
                let ack_diff = tcp.ack.wrapping_sub(conn.snd_una) as i32;
                let max_diff = conn.snd_nxt.wrapping_sub(conn.snd_una) as i32;
                if ack_diff >= 0 && ack_diff <= max_diff {
                    if (tcp.flags & TCP_SYN) == 0 {
                        conn.peer_window = (tcp.window as u32) << conn.peer_wscale;
                    } else {
                        conn.peer_window = tcp.window as u32;
                    }
                    if ack_diff > 0 {
                        conn.snd_una = tcp.ack;
                        conn.ack_tx_unacked(tcp.ack, now);
                    }
                }
            }

            match conn.state {
                TcpState::SynSent => {
                    if (tcp.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
                        && tcp.ack == conn.snd_nxt
                    {
                        conn.snd_una = tcp.ack;
                        conn.peer_wscale = tcp.wscale.unwrap_or(0);
                        conn.peer_window = tcp.window as u32;
                        if let Some(sent_at) = conn.syn_sent_at.take() {
                            conn.rtt.update(now.saturating_sub(sent_at));
                        }
                        conn.ack_tx_unacked(tcp.ack, now);
                        conn.rcv_nxt = tcp.seq.wrapping_add(1);
                        conn.state = TcpState::Established;
                        reply = Some(TcpControlReply {
                            dst_mac: conn.remote_mac,
                            dst_ip: conn.remote_ip,
                            src_port: conn.local_port,
                            dst_port: conn.remote_port,
                            seq: conn.snd_nxt,
                            ack: conn.rcv_nxt,
                            flags: TCP_ACK,
                            window: conn.rcv_wnd(),
                        });
                    }
                }
                TcpState::SynReceived => {
                    if (tcp.flags & TCP_ACK) != 0 && tcp.ack == conn.snd_nxt {
                        if let Some(sent_at) = conn.syn_sent_at.take() {
                            conn.rtt.update(now.saturating_sub(sent_at));
                        }
                        conn.state = TcpState::Established;
                        if !conn.accepted {
                            newly_acceptable = Some((conn.local_port, conn_id));
                        }
                        // Fall through to handle any piggybacked payload within receive window.
                        if !payload.is_empty() && tcp.seq == conn.rcv_nxt {
                            conn.accept_in_order_bytes(payload);
                            reply = Some(TcpControlReply {
                                dst_mac: conn.remote_mac,
                                dst_ip: conn.remote_ip,
                                src_port: conn.local_port,
                                dst_port: conn.remote_port,
                                seq: conn.snd_nxt,
                                ack: conn.rcv_nxt,
                                flags: TCP_ACK,
                                window: conn.rcv_wnd(),
                            });
                        }
                    }
                }
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2 => {
                    let mut need_ack = false;

                    if !payload.is_empty() {
                        let rel = tcp.seq.wrapping_sub(conn.rcv_nxt) as i32;
                        if rel <= 0 {
                            let overlap = (-rel) as usize;
                            if overlap < payload.len() {
                                let fresh = &payload[overlap..];
                                conn.accept_in_order_bytes(fresh);
                                need_ack = true;
                            } else {
                                // Duplicate segment; re-ACK our current rcv_nxt.
                                need_ack = true;
                            }
                        } else {
                            // Future out-of-order segment: buffer and send duplicate ACK.
                            conn.buffer_ooo_segment(tcp.seq, payload);
                            need_ack = true;
                        }
                    }

                    if conn.state == TcpState::FinWait1
                        && (tcp.flags & TCP_ACK) != 0
                        && conn.snd_una == conn.snd_nxt
                    {
                        conn.state = TcpState::FinWait2;
                    }

                    if (tcp.flags & TCP_FIN) != 0 {
                        let fin_seq = tcp.seq.wrapping_add(payload.len() as u32);
                        conn.peer_fin_seq = Some(fin_seq);
                    }

                    if conn.peer_fin_seq == Some(conn.rcv_nxt) {
                        conn.peer_fin_seq = None;
                        conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                        need_ack = true;
                        conn.state = match conn.state {
                            TcpState::Established => TcpState::CloseWait,
                            TcpState::FinWait1 => {
                                if conn.snd_una == conn.snd_nxt {
                                    conn.time_wait_since = Some(now);
                                    entered_time_wait = true;
                                    TcpState::TimeWait
                                } else {
                                    TcpState::LastAck
                                }
                            }
                            TcpState::FinWait2 => {
                                conn.time_wait_since = Some(now);
                                entered_time_wait = true;
                                TcpState::TimeWait
                            }
                            other => other,
                        };
                    }

                    if need_ack {
                        reply = Some(TcpControlReply {
                            dst_mac: conn.remote_mac,
                            dst_ip: conn.remote_ip,
                            src_port: conn.local_port,
                            dst_port: conn.remote_port,
                            seq: conn.snd_nxt,
                            ack: conn.rcv_nxt,
                            flags: TCP_ACK,
                            window: conn.rcv_wnd(),
                        });
                    }
                }
                TcpState::LastAck => {
                    if (tcp.flags & TCP_ACK) != 0 && conn.snd_una == conn.snd_nxt {
                        conn.state = TcpState::Closed;
                        conn.tx_unacked.clear();
                        conn.tx_buf.clear();
                        newly_closed = true;
                    }
                }
                TcpState::TimeWait => {
                    // RFC 9293 §3.10.7.4: re-ACK retransmitted FIN and refresh TIME_WAIT timer.
                    if (tcp.flags & TCP_FIN) != 0 {
                        conn.time_wait_since = Some(now);
                        reply = Some(TcpControlReply {
                            dst_mac: conn.remote_mac,
                            dst_ip: conn.remote_ip,
                            src_port: conn.local_port,
                            dst_port: conn.remote_port,
                            seq: conn.snd_nxt,
                            ack: conn.rcv_nxt,
                            flags: TCP_ACK,
                            window: conn.rcv_wnd(),
                        });
                    }
                }
                TcpState::CloseWait | TcpState::Closed => {}
            }
        }

        if entered_time_wait {
            self.tcp_time_wait_slots.push_back(conn_id);
        }
        if newly_closed {
            if self.tcp_index.get(&lookup_key) == Some(&conn_id) {
                self.tcp_index.remove(&lookup_key);
            }
            self.tcp_free_slots.push(conn_id);
        }
        self.sync_conn_rx_ready(conn_id);

        if let Some(item) = newly_acceptable {
            self.tcp_accept_queue.push_back(item);
            self.tcp_readiness_dirty = true;
        }

        if let Some(r) = reply {
            let _ = self.send_tcp_segment_staged(
                r.dst_mac,
                r.dst_ip,
                r.src_port,
                r.dst_port,
                r.seq,
                r.ack,
                r.flags,
                r.window,
                &[],
            );
        }
    }

    /// Registers `port` to passively accept incoming dual-stack (IPv4 + IPv6) TCP connections.
    ///
    /// Calling `tcp_listen` repeatedly for an already-listening port is cleanly idempotent,
    /// allowing multiple worker channels to subscribe to the same port (`SO_REUSEPORT` style).
    pub fn tcp_listen(&mut self, port: u16) {
        if !self.tcp_listeners.contains(&port) {
            self.tcp_listeners.push(port);
        }
    }

    /// Registers `port` to passively accept incoming IPv6-only (`::` with `IPV6_V6ONLY`)
    /// TCP connections.
    pub fn tcp_listen_v6_only(&mut self, port: u16) {
        if !self.tcp_v6_only_listeners.contains(&port) {
            self.tcp_v6_only_listeners.push(port);
        }
    }

    /// Stops passively listening for new incoming TCP connections on `port`.
    ///
    /// Existing established connections on `port` remain unaffected until explicitly closed.
    pub fn tcp_unlisten(&mut self, port: u16) {
        self.tcp_listeners.retain(|&p| p != port);
        self.tcp_v6_only_listeners.retain(|&p| p != port);
    }

    /// Returns `true` if `port` is currently registered as a passive TCP listener.
    #[inline]
    pub fn tcp_is_listening(&self, port: u16) -> bool {
        self.tcp_listeners.contains(&port) || self.tcp_v6_only_listeners.contains(&port)
    }

    /// Pops the next newly established incoming IPv4 TCP connection from any listening port,
    /// returning `(local_port, conn_id, peer_ip, peer_port)` and marking it accepted.
    ///
    /// For dual-stack callers accepting both IPv4 and IPv6 peers, use [`Self::tcp_pop_accepted_ip`].
    pub fn tcp_pop_accepted(&mut self) -> Option<(u16, usize, Ipv4Addr, u16)> {
        let qlen = self.tcp_accept_queue.len();
        for _ in 0..qlen {
            let (qport, id) = self.tcp_accept_queue.pop_front()?;
            let Some(conn) = self.tcp_conns.get_mut(id).and_then(|s| s.as_mut()) else {
                continue;
            };
            if conn.accepted
                || conn.local_port != qport
                || !matches!(conn.state, TcpState::Established | TcpState::CloseWait)
            {
                continue;
            }
            if let Some(peer_v4) = conn.remote_ip.as_v4() {
                conn.accepted = true;
                let peer_port = conn.remote_port;
                self.tcp_readiness_dirty = true;
                return Some((qport, id, peer_v4, peer_port));
            }
            // Leave IPv6 connections in the accept queue for `tcp_pop_accepted_ip` / `tcp_accept`.
            self.tcp_accept_queue.push_back((qport, id));
        }
        None
    }

    /// Pops the next newly established incoming dual-stack (IPv4 or IPv6) TCP connection
    /// from any listening port, returning `(local_port, conn_id, peer_ip, peer_port)`.
    pub fn tcp_pop_accepted_ip(&mut self) -> Option<(u16, usize, IpAddr, u16)> {
        while let Some((qport, id)) = self.tcp_accept_queue.pop_front() {
            if let Some(conn) = self.tcp_conns.get_mut(id).and_then(|s| s.as_mut())
                && !conn.accepted
                && conn.local_port == qport
                && matches!(conn.state, TcpState::Established | TcpState::CloseWait)
            {
                conn.accepted = true;
                let peer_ip = conn.remote_ip;
                let peer_port = conn.remote_port;
                self.tcp_readiness_dirty = true;
                return Some((qport, id, peer_ip, peer_port));
            }
        }
        None
    }

    /// Accepts an established incoming TCP connection on `port`, returning its `conn_id`.
    pub fn tcp_accept(&mut self, port: u16) -> Option<usize> {
        let qlen = self.tcp_accept_queue.len();
        for _ in 0..qlen {
            let (qport, id) = self.tcp_accept_queue.pop_front()?;
            if qport != port {
                self.tcp_accept_queue.push_back((qport, id));
                continue;
            }
            if let Some(conn) = self.tcp_conns.get_mut(id).and_then(|s| s.as_mut())
                && !conn.accepted
                && conn.local_port == port
                && matches!(conn.state, TcpState::Established | TcpState::CloseWait)
            {
                conn.accepted = true;
                self.tcp_readiness_dirty = true;
                return Some(id);
            }
        }
        None
    }

    /// Returns the current [`TcpState`] of `conn_id`, if valid.
    pub fn tcp_state(&self, conn_id: usize) -> Option<TcpState> {
        self.tcp_conns.get(conn_id)?.as_ref().map(|c| c.state)
    }

    /// Returns the total number of allocated slots in `tcp_conns`.
    #[inline]
    pub fn tcp_slot_count(&self) -> usize {
        self.tcp_conns.len()
    }

    /// Returns the last receive window advertised by the peer on `conn_id` (clamped to `u16::MAX`).
    pub fn tcp_peer_window(&self, conn_id: usize) -> Option<u16> {
        self.tcp_conns
            .get(conn_id)?
            .as_ref()
            .map(|c| c.peer_window.min(u16::MAX as u32) as u16)
    }

    /// Returns the exact receive window currently advertised by this stack on `conn_id`.
    pub fn tcp_rcv_window(&self, conn_id: usize) -> Option<u16> {
        self.tcp_conns.get(conn_id)?.as_ref().map(TcpConn::rcv_wnd)
    }

    /// Returns the current adaptive RTO (in poll ticks or ms) for `conn_id`.
    pub fn tcp_rto(&self, conn_id: usize) -> Option<u64> {
        self.tcp_conns.get(conn_id)?.as_ref().map(|c| c.rtt.rto())
    }

    /// Returns the remote IPv4 `(ip, port)` of `conn_id`, if valid and IPv4.
    pub fn tcp_peer_addr(&self, conn_id: usize) -> Option<(Ipv4Addr, u16)> {
        self.tcp_conns
            .get(conn_id)?
            .as_ref()
            .and_then(|c| c.remote_ip.as_v4().map(|ip| (ip, c.remote_port)))
    }

    /// Returns the remote dual-stack `(ip, port)` of `conn_id`, if valid.
    pub fn tcp_peer_ip(&self, conn_id: usize) -> Option<(IpAddr, u16)> {
        self.tcp_conns
            .get(conn_id)?
            .as_ref()
            .map(|c| (c.remote_ip, c.remote_port))
    }

    /// Opens an outbound IPv4 TCP connection via full 3-way handshake (`SYN` -> `SYN|ACK` -> `ACK`),
    /// returning the allocated `conn_id`.
    pub fn tcp_connect(
        &mut self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<usize, i64> {
        self.tcp_connect_ip(IpAddr::V4(dst_ip.0), dst_port, max_polls, yield_fn)
    }

    /// Opens an outbound IPv6 TCP connection via full 3-way handshake (or local `::1` loopback),
    /// returning the allocated `conn_id`.
    pub fn tcp_connect_v6(
        &mut self,
        dst_ip: Ipv6Addr,
        dst_port: u16,
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<usize, i64> {
        self.tcp_connect_ip(IpAddr::V6(dst_ip.0), dst_port, max_polls, yield_fn)
    }

    /// Opens an outbound dual-stack (IPv4 or IPv6) TCP connection via full 3-way handshake
    /// (`SYN` -> `SYN|ACK` -> `ACK`) or zero-copy local loopback (`127.0.0.1` / `::1` / self-IP).
    pub fn tcp_connect_ip(
        &mut self,
        dst_ip: IpAddr,
        dst_port: u16,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<usize, i64> {
        // Fast zero-copy local loopback connect for `127.0.0.1`, `::1`, and self-IP sockets:
        // pairs client and server slots directly without synthetic Ethernet/IP/TCP wire frames.
        if self.is_local_loopback_ip(dst_ip) {
            if !self.tcp_port_accepts_ip(dst_port, dst_ip) {
                return Err(errno::ERR_INVAL);
            }
            let local_port = self.alloc_ephemeral_port();
            let our_mac = self.mac();
            let cli_conn = TcpConn {
                local_port,
                remote_ip: dst_ip,
                remote_port: dst_port,
                remote_mac: our_mac,
                state: TcpState::Established,
                snd_una: 1,
                snd_nxt: 1,
                rcv_nxt: 1,
                peer_window: LOOPBACK_MAX_RX_BUF as u32,
                peer_wscale: 0,
                rtt: self.new_rtt_estimator(),
                syn_sent_at: None,
                time_wait_since: None,
                rx_buf: VecDeque::with_capacity(32 * 1024),
                ooo_buf: Vec::new(),
                ooo_bytes: 0,
                peer_fin_seq: None,
                tx_buf: VecDeque::new(),
                tx_unacked: VecDeque::new(),
                accepted: true,
                loopback_peer: None,
            };
            let cli_id = self.alloc_tcp_slot(cli_conn);

            let srv_conn = TcpConn {
                local_port: dst_port,
                remote_ip: dst_ip,
                remote_port: local_port,
                remote_mac: our_mac,
                state: TcpState::Established,
                snd_una: 1,
                snd_nxt: 1,
                rcv_nxt: 1,
                peer_window: LOOPBACK_MAX_RX_BUF as u32,
                peer_wscale: 0,
                rtt: self.new_rtt_estimator(),
                syn_sent_at: None,
                time_wait_since: None,
                rx_buf: VecDeque::with_capacity(32 * 1024),
                ooo_buf: Vec::new(),
                ooo_bytes: 0,
                peer_fin_seq: None,
                tx_buf: VecDeque::new(),
                tx_unacked: VecDeque::new(),
                accepted: false,
                loopback_peer: Some(cli_id),
            };
            let srv_id = self.alloc_tcp_slot(srv_conn);
            if let Some(c) = self.tcp_conns[cli_id].as_mut() {
                c.loopback_peer = Some(srv_id);
            }
            self.tcp_accept_queue.push_back((dst_port, srv_id));
            self.tcp_readiness_dirty = true;
            return Ok(cli_id);
        }

        let dst_mac = match dst_ip {
            IpAddr::V4(b) => self.resolve_arp(Ipv4Addr(b), max_polls, &mut yield_fn)?,
            IpAddr::V6(b) => self.resolve_ndp(Ipv6Addr(b), max_polls, &mut yield_fn)?,
        };
        let local_port = self.alloc_ephemeral_port();
        let isn = self.next_isn_ip(local_port, dst_ip, dst_port);
        let now = self.now_tcp_ticks();

        let conn = TcpConn {
            local_port,
            remote_ip: dst_ip,
            remote_port: dst_port,
            remote_mac: dst_mac,
            state: TcpState::SynSent,
            snd_una: isn,
            snd_nxt: isn.wrapping_add(1),
            rcv_nxt: 0,
            peer_window: u16::MAX as u32,
            peer_wscale: 0,
            rtt: self.new_rtt_estimator(),
            syn_sent_at: Some(now),
            time_wait_since: None,
            rx_buf: VecDeque::new(),
            ooo_buf: Vec::new(),
            ooo_bytes: 0,
            peer_fin_seq: None,
            tx_buf: VecDeque::new(),
            tx_unacked: VecDeque::new(),
            accepted: true,
            loopback_peer: None,
        };
        let init_wnd = conn.rcv_wnd();
        let conn_id = self.alloc_tcp_slot(conn);

        self.send_tcp_segment_inner(
            dst_mac,
            dst_ip,
            local_port,
            dst_port,
            isn,
            0,
            TCP_SYN,
            init_wnd,
            Self::syn_options_for(dst_ip),
            &[],
            false,
        )?;

        let retry_interval = (max_polls / 4).max(32);
        for attempt in 0..max_polls {
            let _ = self.poll_once()?;
            match self.tcp_state(conn_id) {
                Some(TcpState::Established) => return Ok(conn_id),
                Some(TcpState::Closed) => {
                    self.tcp_conns[conn_id] = None;
                    return Err(errno::ERR_INVAL);
                }
                _ => {}
            }
            if attempt > 0 && attempt % retry_interval == 0 {
                // Karn's algorithm: discard SYN timestamp on retransmission.
                if let Some(c) = self.tcp_conns[conn_id].as_mut() {
                    c.syn_sent_at = None;
                }
                let _ = self.send_tcp_segment_inner(
                    dst_mac,
                    dst_ip,
                    local_port,
                    dst_port,
                    isn,
                    0,
                    TCP_SYN,
                    init_wnd,
                    Self::syn_options_for(dst_ip),
                    &[],
                    false,
                );
            }
            yield_fn();
        }

        self.tcp_conns[conn_id] = None;
        Err(errno::ERR_TIMEOUT)
    }

    /// Sends payload bytes over an established TCP connection (`PSH|ACK`), chunking at MSS
    /// and respecting the peer's advertised receive window (`max_flight = peer_window.max(1)`).
    ///
    /// Returns the number of bytes transmitted (`0` if the peer's window is currently full).
    pub fn tcp_send(&mut self, conn_id: usize, data: &[u8]) -> Result<usize, i64> {
        // Zero-segmentation, zero-checksum fast path for local `127.0.0.1` loopback peers.
        if let Some(peer_id) = self
            .tcp_conns
            .get(conn_id)
            .and_then(|s| s.as_ref())
            .and_then(|c| {
                if matches!(c.state, TcpState::Established | TcpState::CloseWait) {
                    c.loopback_peer
                } else {
                    None
                }
            })
        {
            if data.is_empty() {
                return Ok(0);
            }
            let Some(peer) = self.tcp_conns.get_mut(peer_id).and_then(|s| s.as_mut()) else {
                return Err(errno::ERR_INVAL);
            };
            if peer.loopback_peer != Some(conn_id)
                || !matches!(peer.state, TcpState::Established | TcpState::CloseWait)
            {
                return Err(errno::ERR_INVAL);
            }
            let avail = LOOPBACK_MAX_RX_BUF.saturating_sub(peer.rx_buf.len());
            let take = data.len().min(avail);
            if take > 0 {
                peer.rx_buf.extend(&data[..take]);
                self.set_rx_ready_bit(peer_id, true);
            }
            return Ok(take);
        }

        // Only drain NIC RX ACKs when the peer's advertised send window cannot fit `data`.
        let need_ack_drain = self
            .tcp_conns
            .get(conn_id)
            .and_then(|s| s.as_ref())
            .is_some_and(|conn| {
                let in_flight = conn.snd_nxt.wrapping_sub(conn.snd_una) as usize;
                let max_flight = (conn.peer_window as usize).max(1);
                max_flight.saturating_sub(in_flight) < data.len()
            });
        if need_ack_drain {
            let _ = self.poll_drain(32);
        }
        let now = self.now_tcp_ticks();
        let (mac, dst_ip, sport, dport, mut seq, ack, rcv_wnd, to_send, rto) = {
            let conn = self
                .tcp_conns
                .get(conn_id)
                .and_then(|s| s.as_ref())
                .ok_or(errno::ERR_INVAL)?;
            if !matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
                return Err(errno::ERR_INVAL);
            }
            let in_flight = conn.snd_nxt.wrapping_sub(conn.snd_una) as usize;
            let max_flight = (conn.peer_window as usize).max(1);
            let avail = max_flight.saturating_sub(in_flight);
            let to_send = data.len().min(avail);
            (
                conn.remote_mac,
                conn.remote_ip,
                conn.local_port,
                conn.remote_port,
                conn.snd_nxt,
                conn.rcv_nxt,
                conn.rcv_wnd(),
                to_send,
                conn.rtt.rto(),
            )
        };

        if to_send == 0 {
            return Ok(0);
        }

        let mss = if dst_ip.is_v6() { TCP_MSS_V6 } else { TCP_MSS };
        let slice = &data[..to_send];
        let start_seq = seq;
        let mut sent_bytes: usize = 0;
        let mut first_err: Option<i64> = None;
        for chunk in slice.chunks(mss) {
            match self.send_tcp_segment_inner(
                mac,
                dst_ip,
                sport,
                dport,
                seq,
                ack,
                TCP_PSH | TCP_ACK,
                rcv_wnd,
                &[],
                chunk,
                true,
            ) {
                Ok(()) => {
                    seq = seq.wrapping_add(chunk.len() as u32);
                    sent_bytes += chunk.len();
                }
                Err(e) => {
                    first_err = Some(e);
                    break;
                }
            }
        }
        if sent_bytes == 0 {
            return Err(first_err.unwrap_or(errno::ERR_AGAIN));
        }
        self.device.flush_tx();

        let committed = &slice[..sent_bytes];
        if let Some(conn) = self.tcp_conns[conn_id].as_mut() {
            conn.snd_nxt = seq;
            conn.tx_buf.extend(committed);
            let mut s = start_seq;
            for chunk in committed.chunks(mss) {
                conn.tx_unacked.push_back(TxUnackedSegment {
                    seq: s,
                    payload_len: chunk.len() as u16,
                    flags: TCP_PSH | TCP_ACK,
                    sent_at: now,
                    last_tx_at: now,
                    rto,
                    retries: 0,
                });
                s = s.wrapping_add(chunk.len() as u32);
            }
        }
        Ok(sent_bytes)
    }

    /// Receives available bytes on `conn_id`, polling up to `max_polls`.
    /// Returns `Ok(empty)` on clean peer EOF (`CloseWait`/`TimeWait`/`Closed`), or
    /// `Err(ERR_TIMEOUT)` if the connection remains open with no data arriving within `max_polls`.
    pub fn tcp_recv(
        &mut self,
        conn_id: usize,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        for _ in 0..=max_polls {
            let drained = if let Some(conn) =
                self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut())
            {
                if !conn.rx_buf.is_empty() {
                    let prev_wnd = conn.rcv_wnd();
                    let data: Vec<u8> = conn.rx_buf.drain(..).collect();
                    conn.drain_ooo_contiguous();
                    Some((data, prev_wnd))
                } else if matches!(
                    conn.state,
                    TcpState::CloseWait | TcpState::TimeWait | TcpState::Closed
                ) {
                    return Ok(Vec::new());
                } else {
                    None
                }
            } else {
                return Err(errno::ERR_INVAL);
            };

            if let Some((data, prev_wnd)) = drained {
                self.sync_conn_rx_ready(conn_id);
                self.maybe_send_window_update(conn_id, prev_wnd);
                return Ok(data);
            }

            let _ = self.poll_once()?;

            let drained = if let Some(conn) =
                self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut())
            {
                if !conn.rx_buf.is_empty() {
                    let prev_wnd = conn.rcv_wnd();
                    let data: Vec<u8> = conn.rx_buf.drain(..).collect();
                    conn.drain_ooo_contiguous();
                    Some((data, prev_wnd))
                } else if matches!(
                    conn.state,
                    TcpState::CloseWait | TcpState::TimeWait | TcpState::Closed
                ) {
                    return Ok(Vec::new());
                } else {
                    None
                }
            } else {
                return Err(errno::ERR_INVAL);
            };

            if let Some((data, prev_wnd)) = drained {
                self.sync_conn_rx_ready(conn_id);
                self.maybe_send_window_update(conn_id, prev_wnd);
                return Ok(data);
            }
            yield_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }

    /// Initiates a clean TCP `FIN|ACK` close on `conn_id`.
    pub fn tcp_close(&mut self, conn_id: usize) -> Result<(), i64> {
        // Fast local loopback teardown: deliver clean EOF (`CloseWait`) to the peer immediately,
        // and when the second side closes after its peer already detached (`loopback_peer == None`),
        // finish closing locally without emitting a spurious Ethernet FIN|ACK.
        let is_loopback_dst = self
            .tcp_conns
            .get(conn_id)
            .and_then(|s| s.as_ref())
            .is_some_and(|c| self.is_local_loopback_ip(c.remote_ip));
        let loopback_close = {
            let conn = self
                .tcp_conns
                .get_mut(conn_id)
                .and_then(|s| s.as_mut())
                .ok_or(errno::ERR_INVAL)?;
            if let Some(peer_id) = conn.loopback_peer.take() {
                conn.state = TcpState::Closed;
                conn.rx_buf.clear();
                Some(Some(peer_id))
            } else if is_loopback_dst && matches!(conn.state, TcpState::CloseWait | TcpState::Closed)
            {
                conn.state = TcpState::Closed;
                conn.rx_buf.clear();
                Some(None)
            } else {
                None
            }
        };
        if let Some(maybe_peer) = loopback_close {
            self.set_rx_ready_bit(conn_id, false);
            self.tcp_free_slots.push(conn_id);
            if let Some(peer_id) = maybe_peer
                && let Some(peer) = self.tcp_conns.get_mut(peer_id).and_then(|s| s.as_mut())
            {
                if peer.loopback_peer == Some(conn_id) {
                    peer.loopback_peer = None;
                    peer.state = match peer.state {
                        TcpState::Established => TcpState::CloseWait,
                        _ => {
                            self.tcp_free_slots.push(peer_id);
                            TcpState::Closed
                        }
                    };
                    self.set_rx_ready_bit(peer_id, true);
                }
            }
            return Ok(());
        }

        let now = self.now_tcp_ticks();
        let send_fin = {
            let conn = self
                .tcp_conns
                .get_mut(conn_id)
                .and_then(|s| s.as_mut())
                .ok_or(errno::ERR_INVAL)?;
            match conn.state {
                TcpState::Established => {
                    let seq = conn.snd_nxt;
                    conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
                    conn.state = TcpState::FinWait1;
                    Some((
                        conn.remote_mac,
                        conn.remote_ip,
                        conn.local_port,
                        conn.remote_port,
                        seq,
                        conn.rcv_nxt,
                        conn.rcv_wnd(),
                        conn.rtt.rto(),
                    ))
                }
                TcpState::CloseWait => {
                    let seq = conn.snd_nxt;
                    conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
                    conn.state = TcpState::LastAck;
                    Some((
                        conn.remote_mac,
                        conn.remote_ip,
                        conn.local_port,
                        conn.remote_port,
                        seq,
                        conn.rcv_nxt,
                        conn.rcv_wnd(),
                        conn.rtt.rto(),
                    ))
                }
                TcpState::TimeWait | TcpState::Closed => None,
                _ => None,
            }
        };

        if let Some((mac, dst_ip, sport, dport, seq, ack, rcv_wnd, rto)) = send_fin {
            self.send_tcp_segment(
                mac,
                dst_ip,
                sport,
                dport,
                seq,
                ack,
                TCP_FIN | TCP_ACK,
                rcv_wnd,
                &[],
            )?;
            if let Some(conn) = self.tcp_conns[conn_id].as_mut() {
                conn.tx_unacked.push_back(TxUnackedSegment {
                    seq,
                    payload_len: 0,
                    flags: TCP_FIN | TCP_ACK,
                    sent_at: now,
                    last_tx_at: now,
                    rto,
                    retries: 0,
                });
            }
        }
        Ok(())
    }

    /// Receives up to `out.len()` available bytes on `conn_id` into `out`, polling up to
    /// `max_polls`. Leaves any unread buffered bytes queued for subsequent reads.
    ///
    /// Returns `Ok(0)` on clean peer EOF (`CloseWait`/`TimeWait`/`Closed`), or
    /// `Err(ERR_TIMEOUT)` if the connection remains open with no data arriving within `max_polls`.
    pub fn tcp_recv_into(
        &mut self,
        conn_id: usize,
        out: &mut [u8],
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        for _ in 0..=max_polls {
            let taken = if let Some(conn) =
                self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut())
            {
                if !conn.rx_buf.is_empty() {
                    let prev_wnd = conn.rcv_wnd();
                    let take = conn.rx_buf.len().min(out.len());
                    let (head, tail) = conn.rx_buf.as_slices();
                    let first = take.min(head.len());
                    out[..first].copy_from_slice(&head[..first]);
                    if first < take {
                        out[first..take].copy_from_slice(&tail[..take - first]);
                    }
                    conn.rx_buf.drain(..take);
                    if conn.rx_buf.is_empty() {
                        conn.rx_buf.clear();
                    }
                    conn.drain_ooo_contiguous();
                    Some((take, prev_wnd))
                } else if matches!(
                    conn.state,
                    TcpState::CloseWait | TcpState::TimeWait | TcpState::Closed
                ) {
                    return Ok(0);
                } else {
                    None
                }
            } else {
                return Err(errno::ERR_INVAL);
            };

            if let Some((take, prev_wnd)) = taken {
                self.sync_conn_rx_ready(conn_id);
                self.maybe_send_window_update(conn_id, prev_wnd);
                return Ok(take);
            }

            let _ = self.poll_drain(32)?;

            let taken = if let Some(conn) =
                self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut())
            {
                if !conn.rx_buf.is_empty() {
                    let prev_wnd = conn.rcv_wnd();
                    let take = conn.rx_buf.len().min(out.len());
                    let (head, tail) = conn.rx_buf.as_slices();
                    let first = take.min(head.len());
                    out[..first].copy_from_slice(&head[..first]);
                    if first < take {
                        out[first..take].copy_from_slice(&tail[..take - first]);
                    }
                    conn.rx_buf.drain(..take);
                    if conn.rx_buf.is_empty() {
                        conn.rx_buf.clear();
                    }
                    conn.drain_ooo_contiguous();
                    Some((take, prev_wnd))
                } else if matches!(
                    conn.state,
                    TcpState::CloseWait | TcpState::TimeWait | TcpState::Closed
                ) {
                    return Ok(0);
                } else {
                    None
                }
            } else {
                return Err(errno::ERR_INVAL);
            };

            if let Some((take, prev_wnd)) = taken {
                self.sync_conn_rx_ready(conn_id);
                self.maybe_send_window_update(conn_id, prev_wnd);
                return Ok(take);
            }
            yield_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }
}
