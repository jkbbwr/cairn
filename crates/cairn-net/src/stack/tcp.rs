//! TCP connection state machine, out-of-order reassembly, retransmission, and socket API.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use cairn_abi::errno;

use crate::proto::{
    IP_PROTO_TCP, Ipv4Addr, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpHeader, encode_tcp,
};
use crate::virtio_net::NetDevice;

use super::NetStack;

const TCP_WINDOW_SIZE: u16 = 16384;
const TCP_MSS: usize = 1460;
const TCP_MAX_OOO_SEGMENTS: usize = 16;
const TCP_MAX_OOO_BYTES: usize = 32 * 1024;
const TCP_INITIAL_RTO_POLLS: usize = 8;
const TCP_MAX_RTO_POLLS: usize = 256;
const TCP_MAX_RETRIES: u8 = 8;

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
    Closed,
}

struct TcpControlReply {
    dst_mac: [u8; 6],
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
}

pub(super) struct OooSegment {
    seq: u32,
    data: Vec<u8>,
}

pub(super) struct TxUnackedSegment {
    seq: u32,
    flags: u8,
    payload: Vec<u8>,
    polls_since_tx: usize,
    rto_polls: usize,
    retries: u8,
}

impl TxUnackedSegment {
    fn seq_len(&self) -> u32 {
        let mut len = self.payload.len() as u32;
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
    pub(super) remote_ip: Ipv4Addr,
    pub(super) remote_port: u16,
    pub(super) remote_mac: [u8; 6],
    state: TcpState,
    snd_una: u32,
    snd_nxt: u32,
    pub(super) rcv_nxt: u32,
    pub(super) rx_buf: VecDeque<u8>,
    pub(super) ooo_buf: Vec<OooSegment>,
    pub(super) ooo_bytes: usize,
    peer_fin_seq: Option<u32>,
    pub(super) tx_unacked: VecDeque<TxUnackedSegment>,
    accepted: bool,
}

impl TcpConn {
    fn drain_ooo_contiguous(&mut self) {
        loop {
            let mut progressed = false;
            let mut idx = 0;
            while idx < self.ooo_buf.len() {
                let rel = self.ooo_buf[idx].seq.wrapping_sub(self.rcv_nxt) as i32;
                if rel <= 0 {
                    let seg = self.ooo_buf.swap_remove(idx);
                    self.ooo_bytes = self.ooo_bytes.saturating_sub(seg.data.len());
                    let overlap = (-rel) as usize;
                    if overlap < seg.data.len() {
                        let fresh = &seg.data[overlap..];
                        self.rx_buf.extend(fresh.iter().copied());
                        self.rcv_nxt = self.rcv_nxt.wrapping_add(fresh.len() as u32);
                        progressed = true;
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

    fn ack_tx_unacked(&mut self, ack: u32) {
        let mut advanced = false;
        while let Some(front) = self.tx_unacked.front_mut() {
            let end = front.end_seq();
            if ack.wrapping_sub(end) as i32 >= 0 {
                self.tx_unacked.pop_front();
                advanced = true;
            } else {
                // Handle partial acknowledgement of a data segment.
                let acked = ack.wrapping_sub(front.seq) as i32;
                if acked > 0 && (acked as usize) < front.payload.len() {
                    front.payload.drain(..acked as usize);
                    front.seq = ack;
                    advanced = true;
                }
                break;
            }
        }
        if advanced {
            if let Some(front) = self.tx_unacked.front_mut() {
                front.polls_since_tx = 0;
            }
        }
    }
}

impl<D: NetDevice> NetStack<D> {
    #[allow(clippy::too_many_arguments)]
    fn send_tcp_segment(
        &mut self,
        dst_mac: [u8; 6],
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Result<(), i64> {
        let seg = encode_tcp(
            self.config.ip,
            dst_ip,
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            TCP_WINDOW_SIZE,
            payload,
        );
        self.send_ipv4_frame(dst_mac, dst_ip, IP_PROTO_TCP, &seg)
    }

    pub(super) fn tcp_retransmit_tick(&mut self) {
        let mut to_resend: Vec<([u8; 6], Ipv4Addr, u16, u16, u32, u32, u8, Vec<u8>)> = Vec::new();

        for slot in &mut self.tcp_conns {
            let Some(conn) = slot.as_mut() else {
                continue;
            };
            if conn.state == TcpState::Closed {
                continue;
            }
            let Some(seg) = conn.tx_unacked.front_mut() else {
                continue;
            };
            seg.polls_since_tx += 1;
            if seg.polls_since_tx >= seg.rto_polls {
                if seg.retries >= TCP_MAX_RETRIES {
                    conn.state = TcpState::Closed;
                    conn.tx_unacked.clear();
                    conn.ooo_buf.clear();
                    conn.ooo_bytes = 0;
                    continue;
                }
                seg.polls_since_tx = 0;
                seg.retries += 1;
                seg.rto_polls = seg.rto_polls.saturating_mul(2).min(TCP_MAX_RTO_POLLS);
                to_resend.push((
                    conn.remote_mac,
                    conn.remote_ip,
                    conn.local_port,
                    conn.remote_port,
                    seg.seq,
                    conn.rcv_nxt,
                    seg.flags,
                    seg.payload.clone(),
                ));
            }
        }

        for (mac, ip, sport, dport, seq, ack, flags, payload) in to_resend {
            let _ = self.send_tcp_segment(mac, ip, sport, dport, seq, ack, flags, &payload);
        }
    }

    fn alloc_tcp_slot(&mut self, conn: TcpConn) -> usize {
        if let Some((idx, slot)) = self
            .tcp_conns
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.is_none())
        {
            *slot = Some(conn);
            idx
        } else {
            let idx = self.tcp_conns.len();
            self.tcp_conns.push(Some(conn));
            idx
        }
    }

    pub(super) fn handle_tcp_segment(
        &mut self,
        src_mac: [u8; 6],
        src_ip: Ipv4Addr,
        tcp: TcpHeader,
        payload: &[u8],
    ) {
        // Find an existing matching 4-tuple connection.
        let matching_id = self.tcp_conns.iter().enumerate().find_map(|(id, slot)| {
            let c = slot.as_ref()?;
            if c.state != TcpState::Closed
                && c.local_port == tcp.dst_port
                && c.remote_ip == src_ip
                && c.remote_port == tcp.src_port
            {
                Some(id)
            } else {
                None
            }
        });

        let Some(conn_id) = matching_id else {
            // Check for an incoming passive SYN on a listening port.
            if (tcp.flags & TCP_SYN) != 0
                && (tcp.flags & TCP_ACK) == 0
                && self.tcp_listeners.contains(&tcp.dst_port)
            {
                let isn = self.next_isn(tcp.dst_port, src_ip, tcp.src_port);
                let rcv_nxt = tcp.seq.wrapping_add(1);
                let conn = TcpConn {
                    local_port: tcp.dst_port,
                    remote_ip: src_ip,
                    remote_port: tcp.src_port,
                    remote_mac: src_mac,
                    state: TcpState::SynReceived,
                    snd_una: isn,
                    snd_nxt: isn.wrapping_add(1),
                    rcv_nxt,
                    rx_buf: VecDeque::new(),
                    ooo_buf: Vec::new(),
                    ooo_bytes: 0,
                    peer_fin_seq: None,
                    tx_unacked: VecDeque::new(),
                    accepted: false,
                };
                self.alloc_tcp_slot(conn);
                let _ = self.send_tcp_segment(
                    src_mac,
                    src_ip,
                    tcp.dst_port,
                    tcp.src_port,
                    isn,
                    rcv_nxt,
                    TCP_SYN | TCP_ACK,
                    &[],
                );
            }
            return;
        };

        let mut reply: Option<TcpControlReply> = None;

        if let Some(conn) = self.tcp_conns[conn_id].as_mut() {
            if (tcp.flags & TCP_RST) != 0 {
                match conn.state {
                    TcpState::SynSent => {
                        // RFC 9293 §3.10.7.3: in SYN-SENT, RST is acceptable only if ACK == SND.NXT.
                        if (tcp.flags & TCP_ACK) != 0 && tcp.ack == conn.snd_nxt {
                            conn.state = TcpState::Closed;
                            conn.tx_unacked.clear();
                            conn.ooo_buf.clear();
                            conn.ooo_bytes = 0;
                        }
                    }
                    TcpState::Closed => {}
                    _ => {
                        // RFC 5961 §3.2: validate RST sequence number before teardown.
                        // Exact match (`seg.seq == rcv_nxt`) resets immediately; in-window
                        // non-exact RST elicits a challenge ACK without tearing down;
                        // out-of-window RST is silently dropped.
                        let rel = tcp.seq.wrapping_sub(conn.rcv_nxt);
                        if rel == 0 {
                            conn.state = TcpState::Closed;
                            conn.tx_unacked.clear();
                            conn.ooo_buf.clear();
                            conn.ooo_bytes = 0;
                        } else if rel < TCP_WINDOW_SIZE as u32 {
                            reply = Some(TcpControlReply {
                                dst_mac: conn.remote_mac,
                                dst_ip: conn.remote_ip,
                                src_port: conn.local_port,
                                dst_port: conn.remote_port,
                                seq: conn.snd_nxt,
                                ack: conn.rcv_nxt,
                                flags: TCP_ACK,
                            });
                        }
                    }
                }
                if let Some(r) = reply {
                    let _ = self.send_tcp_segment(
                        r.dst_mac,
                        r.dst_ip,
                        r.src_port,
                        r.dst_port,
                        r.seq,
                        r.ack,
                        r.flags,
                        &[],
                    );
                }
                return;
            }

            // Advance snd_una and drop acknowledged segments from tx_unacked.
            if (tcp.flags & TCP_ACK) != 0 {
                let ack_diff = tcp.ack.wrapping_sub(conn.snd_una) as i32;
                let max_diff = conn.snd_nxt.wrapping_sub(conn.snd_una) as i32;
                if ack_diff > 0 && ack_diff <= max_diff {
                    conn.snd_una = tcp.ack;
                    conn.ack_tx_unacked(tcp.ack);
                }
            }

            match conn.state {
                TcpState::SynSent => {
                    if (tcp.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
                        && tcp.ack == conn.snd_nxt
                    {
                        conn.snd_una = tcp.ack;
                        conn.ack_tx_unacked(tcp.ack);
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
                        });
                    }
                }
                TcpState::SynReceived => {
                    if (tcp.flags & TCP_ACK) != 0 && tcp.ack == conn.snd_nxt {
                        conn.state = TcpState::Established;
                        // Fall through to handle any piggybacked payload.
                        if !payload.is_empty() && tcp.seq == conn.rcv_nxt {
                            conn.rx_buf.extend(payload.iter().copied());
                            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(payload.len() as u32);
                            conn.drain_ooo_contiguous();
                            reply = Some(TcpControlReply {
                                dst_mac: conn.remote_mac,
                                dst_ip: conn.remote_ip,
                                src_port: conn.local_port,
                                dst_port: conn.remote_port,
                                seq: conn.snd_nxt,
                                ack: conn.rcv_nxt,
                                flags: TCP_ACK,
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
                                conn.rx_buf.extend(fresh.iter().copied());
                                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(fresh.len() as u32);
                                conn.drain_ooo_contiguous();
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
                                    TcpState::Closed
                                } else {
                                    TcpState::LastAck
                                }
                            }
                            TcpState::FinWait2 => TcpState::Closed,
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
                        });
                    }
                }
                TcpState::LastAck => {
                    if (tcp.flags & TCP_ACK) != 0 && conn.snd_una == conn.snd_nxt {
                        conn.state = TcpState::Closed;
                        conn.tx_unacked.clear();
                    }
                }
                TcpState::CloseWait | TcpState::Closed => {}
            }
        }

        if let Some(r) = reply {
            let _ = self.send_tcp_segment(
                r.dst_mac,
                r.dst_ip,
                r.src_port,
                r.dst_port,
                r.seq,
                r.ack,
                r.flags,
                &[],
            );
        }
    }

    /// Registers `port` to passively accept incoming TCP connections.
    pub fn tcp_listen(&mut self, port: u16) {
        if !self.tcp_listeners.contains(&port) {
            self.tcp_listeners.push(port);
        }
    }

    /// Accepts an established incoming TCP connection on `port`, returning its `conn_id`.
    pub fn tcp_accept(&mut self, port: u16) -> Option<usize> {
        for (id, slot) in self.tcp_conns.iter_mut().enumerate() {
            if let Some(conn) = slot.as_mut()
                && !conn.accepted
                && conn.local_port == port
                && matches!(conn.state, TcpState::Established | TcpState::CloseWait)
            {
                conn.accepted = true;
                return Some(id);
            }
        }
        None
    }

    /// Returns the current [`TcpState`] of `conn_id`, if valid.
    pub fn tcp_state(&self, conn_id: usize) -> Option<TcpState> {
        self.tcp_conns.get(conn_id)?.as_ref().map(|c| c.state)
    }

    /// Returns the remote `(ip, port)` of `conn_id`, if valid.
    pub fn tcp_peer_addr(&self, conn_id: usize) -> Option<(Ipv4Addr, u16)> {
        self.tcp_conns
            .get(conn_id)?
            .as_ref()
            .map(|c| (c.remote_ip, c.remote_port))
    }

    /// Opens an outbound TCP connection via full 3-way handshake (`SYN` -> `SYN|ACK` -> `ACK`),
    /// returning the allocated `conn_id`.
    pub fn tcp_connect(
        &mut self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<usize, i64> {
        let dst_mac = self.resolve_arp(dst_ip, max_polls, &mut yield_fn)?;
        let local_port = self.alloc_ephemeral_port();
        let isn = self.next_isn(local_port, dst_ip, dst_port);

        let conn_id = self.alloc_tcp_slot(TcpConn {
            local_port,
            remote_ip: dst_ip,
            remote_port: dst_port,
            remote_mac: dst_mac,
            state: TcpState::SynSent,
            snd_una: isn,
            snd_nxt: isn.wrapping_add(1),
            rcv_nxt: 0,
            rx_buf: VecDeque::new(),
            ooo_buf: Vec::new(),
            ooo_bytes: 0,
            peer_fin_seq: None,
            tx_unacked: VecDeque::new(),
            accepted: true,
        });

        self.send_tcp_segment(dst_mac, dst_ip, local_port, dst_port, isn, 0, TCP_SYN, &[])?;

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
                let _ = self.send_tcp_segment(
                    dst_mac, dst_ip, local_port, dst_port, isn, 0, TCP_SYN, &[],
                );
            }
            yield_fn();
        }

        self.tcp_conns[conn_id] = None;
        Err(errno::ERR_TIMEOUT)
    }

    /// Sends payload bytes over an established TCP connection (`PSH|ACK`), chunking at MSS.
    pub fn tcp_send(&mut self, conn_id: usize, data: &[u8]) -> Result<usize, i64> {
        let (mac, dst_ip, sport, dport, mut seq, ack) = {
            let conn = self
                .tcp_conns
                .get(conn_id)
                .and_then(|s| s.as_ref())
                .ok_or(errno::ERR_INVAL)?;
            if !matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
                return Err(errno::ERR_INVAL);
            }
            (
                conn.remote_mac,
                conn.remote_ip,
                conn.local_port,
                conn.remote_port,
                conn.snd_nxt,
                conn.rcv_nxt,
            )
        };

        if data.is_empty() {
            return Ok(0);
        }

        let mut queued = Vec::new();
        for chunk in data.chunks(TCP_MSS) {
            self.send_tcp_segment(
                mac,
                dst_ip,
                sport,
                dport,
                seq,
                ack,
                TCP_PSH | TCP_ACK,
                chunk,
            )?;
            queued.push(TxUnackedSegment {
                seq,
                flags: TCP_PSH | TCP_ACK,
                payload: chunk.to_vec(),
                polls_since_tx: 0,
                rto_polls: TCP_INITIAL_RTO_POLLS,
                retries: 0,
            });
            seq = seq.wrapping_add(chunk.len() as u32);
        }

        if let Some(conn) = self.tcp_conns[conn_id].as_mut() {
            conn.snd_nxt = seq;
            conn.tx_unacked.extend(queued);
        }
        Ok(data.len())
    }

    /// Receives available bytes on `conn_id`, polling up to `max_polls`.
    /// Returns `Ok(empty)` on clean peer EOF (`CloseWait`/`Closed`), or `Err(ERR_TIMEOUT)`
    /// if the connection remains open with no data arriving within `max_polls`.
    pub fn tcp_recv(
        &mut self,
        conn_id: usize,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        for _ in 0..=max_polls {
            if let Some(conn) = self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut()) {
                if !conn.rx_buf.is_empty() {
                    return Ok(conn.rx_buf.drain(..).collect());
                }
                if matches!(conn.state, TcpState::CloseWait | TcpState::Closed) {
                    return Ok(Vec::new());
                }
            } else {
                return Err(errno::ERR_INVAL);
            }

            let _ = self.poll_once()?;
            if let Some(conn) = self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut()) {
                if !conn.rx_buf.is_empty() {
                    return Ok(conn.rx_buf.drain(..).collect());
                }
                if matches!(conn.state, TcpState::CloseWait | TcpState::Closed) {
                    return Ok(Vec::new());
                }
            }
            yield_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }

    /// Initiates a clean TCP `FIN|ACK` close on `conn_id`.
    pub fn tcp_close(&mut self, conn_id: usize) -> Result<(), i64> {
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
                    ))
                }
                TcpState::Closed => None,
                _ => None,
            }
        };

        if let Some((mac, dst_ip, sport, dport, seq, ack)) = send_fin {
            self.send_tcp_segment(mac, dst_ip, sport, dport, seq, ack, TCP_FIN | TCP_ACK, &[])?;
            if let Some(conn) = self.tcp_conns[conn_id].as_mut() {
                conn.tx_unacked.push_back(TxUnackedSegment {
                    seq,
                    flags: TCP_FIN | TCP_ACK,
                    payload: Vec::new(),
                    polls_since_tx: 0,
                    rto_polls: TCP_INITIAL_RTO_POLLS,
                    retries: 0,
                });
            }
        }
        Ok(())
    }

    /// Receives up to `out.len()` available bytes on `conn_id` into `out`, polling up to
    /// `max_polls`. Leaves any unread buffered bytes queued for subsequent reads.
    ///
    /// Returns `Ok(0)` on clean peer EOF (`CloseWait`/`Closed`), or `Err(ERR_TIMEOUT)`
    /// if the connection remains open with no data arriving within `max_polls`.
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
            if let Some(conn) = self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut()) {
                if !conn.rx_buf.is_empty() {
                    let take = conn.rx_buf.len().min(out.len());
                    for dst in &mut out[..take] {
                        *dst = conn.rx_buf.pop_front().unwrap_or(0);
                    }
                    return Ok(take);
                }
                if matches!(conn.state, TcpState::CloseWait | TcpState::Closed) {
                    return Ok(0);
                }
            } else {
                return Err(errno::ERR_INVAL);
            }

            let _ = self.poll_once()?;
            if let Some(conn) = self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut()) {
                if !conn.rx_buf.is_empty() {
                    let take = conn.rx_buf.len().min(out.len());
                    for dst in &mut out[..take] {
                        *dst = conn.rx_buf.pop_front().unwrap_or(0);
                    }
                    return Ok(take);
                }
                if matches!(conn.state, TcpState::CloseWait | TcpState::Closed) {
                    return Ok(0);
                }
            }
            yield_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }
}
