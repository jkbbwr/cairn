//! Zero-dependency `#![no_std]` + `alloc` IPv6 packet framing (RFC 8200),
//! ICMPv6 Echo Request/Reply (RFC 4443), and NDP Neighbor Solicitation /
//! Neighbor Advertisement (RFC 4861) codecs.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::proto::{
    Ipv4Addr, TCP_HEADER_LEN, TcpHeader, UDP_HEADER_LEN, UdpHeader, checksum_add,
    checksum_finalize,
};

/// Ethernet II EtherType for Internet Protocol version 6 (IPv6).
pub const ETHERTYPE_IPV6: u16 = 0x86DD;

/// Fixed IPv6 base header length in bytes (RFC 8200 §3).
pub const IPV6_HEADER_LEN: usize = 40;

/// IPv6 Next Header value for TCP.
pub const IPV6_NEXT_TCP: u8 = 6;
/// IPv6 Next Header value for UDP.
pub const IPV6_NEXT_UDP: u8 = 17;
/// IPv6 Next Header value for ICMPv6 (RFC 4443).
pub const IPV6_NEXT_ICMPV6: u8 = 58;

/// ICMPv6 Echo Request type (RFC 4443 §4.1).
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
/// ICMPv6 Echo Reply type (RFC 4443 §4.2).
pub const ICMPV6_ECHO_REPLY: u8 = 129;
/// Fixed ICMPv6 Echo header length in bytes.
pub const ICMPV6_ECHO_HEADER_LEN: usize = 8;

/// NDP Router Solicitation ICMPv6 type (RFC 4861 §4.1).
pub const ICMPV6_ROUTER_SOLICITATION: u8 = 133;
/// NDP Router Advertisement ICMPv6 type (RFC 4861 §4.2).
pub const ICMPV6_ROUTER_ADVERTISEMENT: u8 = 134;
/// NDP Neighbor Solicitation ICMPv6 type (RFC 4861 §4.3).
pub const ICMPV6_NEIGHBOR_SOLICITATION: u8 = 135;
/// NDP Neighbor Advertisement ICMPv6 type (RFC 4861 §4.4).
pub const ICMPV6_NEIGHBOR_ADVERTISEMENT: u8 = 136;

/// Fixed NDP Router Solicitation header length in bytes (before options).
pub const NDP_RS_HEADER_LEN: usize = 8;
/// Fixed NDP Router Advertisement header length in bytes (before options).
pub const NDP_RA_HEADER_LEN: usize = 16;
/// Fixed NDP NS/NA header length in bytes (before any TLV options).
pub const NDP_HEADER_LEN: usize = 24;
/// NDP Option Type 1: Source Link-Layer Address (RFC 4861 §4.6.1).
pub const NDP_OPT_SOURCE_LINK_LAYER: u8 = 1;
/// NDP Option Type 2: Target Link-Layer Address (RFC 4861 §4.6.1).
pub const NDP_OPT_TARGET_LINK_LAYER: u8 = 2;
/// NDP Option Type 3: Prefix Information (RFC 4861 §4.6.2).
pub const NDP_OPT_PREFIX_INFO: u8 = 3;

/// NDP Prefix Information flag: On-link (`L`).
pub const NDP_PREFIX_FLAG_ONLINK: u8 = 0x80;
/// NDP Prefix Information flag: Autonomous address-configuration (`A`, SLAAC).
pub const NDP_PREFIX_FLAG_AUTONOMOUS: u8 = 0x40;

/// NDP Neighbor Advertisement flag: Router (`R`).
pub const NDP_NA_FLAG_ROUTER: u32 = 0x8000_0000;
/// NDP Neighbor Advertisement flag: Solicited (`S`).
pub const NDP_NA_FLAG_SOLICITED: u32 = 0x4000_0000;
/// NDP Neighbor Advertisement flag: Override (`O`).
pub const NDP_NA_FLAG_OVERRIDE: u32 = 0x2000_0000;

/// 128-bit IPv6 address (RFC 4291).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ipv6Addr(pub [u8; 16]);

impl Ipv6Addr {
    /// Unspecified address (`::`).
    pub const UNSPECIFIED: Self = Self([0; 16]);
    /// Loopback address (`::1`).
    pub const LOOPBACK: Self = Self([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    /// Link-local all-nodes multicast address (`ff02::1`).
    pub const ALL_NODES_MULTICAST: Self =
        Self([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    /// Link-local all-routers multicast address (`ff02::2`).
    pub const ALL_ROUTERS_MULTICAST: Self =
        Self([0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

    /// Constructs an [`Ipv6Addr`] from eight 16-bit big-endian segments.
    #[inline]
    pub const fn new(segments: [u16; 8]) -> Self {
        let mut out = [0u8; 16];
        let mut i = 0;
        while i < 8 {
            let b = segments[i].to_be_bytes();
            out[i * 2] = b[0];
            out[i * 2 + 1] = b[1];
            i += 1;
        }
        Self(out)
    }

    /// Constructs an [`Ipv6Addr`] from raw network-order bytes.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the 16 raw bytes in network byte order.
    #[inline]
    pub const fn octets(self) -> [u8; 16] {
        self.0
    }

    /// Returns the eight 16-bit segments of this address.
    #[inline]
    pub const fn segments(self) -> [u16; 8] {
        [
            u16::from_be_bytes([self.0[0], self.0[1]]),
            u16::from_be_bytes([self.0[2], self.0[3]]),
            u16::from_be_bytes([self.0[4], self.0[5]]),
            u16::from_be_bytes([self.0[6], self.0[7]]),
            u16::from_be_bytes([self.0[8], self.0[9]]),
            u16::from_be_bytes([self.0[10], self.0[11]]),
            u16::from_be_bytes([self.0[12], self.0[13]]),
            u16::from_be_bytes([self.0[14], self.0[15]]),
        ]
    }

    /// Derives the RFC 4291 Modified EUI-64 link-local IPv6 address (`fe80::/64`)
    /// from a 48-bit Ethernet MAC address by inverting the Universal/Local bit (`0x02`)
    /// and inserting `ff:fe` between the OUI and NIC portions.
    #[inline]
    pub const fn from_eui64_link_local(mac: [u8; 6]) -> Self {
        Self([
            0xFE,
            0x80,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            mac[0] ^ 0x02,
            mac[1],
            mac[2],
            0xFF,
            0xFE,
            mac[3],
            mac[4],
            mac[5],
        ])
    }

    /// Computes the solicited-node multicast address (`ff02::1:ffXX:XXXX`, RFC 4291 §2.7.1)
    /// used as the destination for NDP Neighbor Solicitations.
    #[inline]
    pub const fn solicited_node_multicast(self) -> Self {
        Self([
            0xFF,
            0x02,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x01,
            0xFF,
            self.0[13],
            self.0[14],
            self.0[15],
        ])
    }

    /// Maps an IPv6 multicast address to its Ethernet multicast MAC (`33:33:xx:xx:xx:xx`,
    /// RFC 2464 §7).
    #[inline]
    pub const fn multicast_mac(self) -> [u8; 6] {
        [0x33, 0x33, self.0[12], self.0[13], self.0[14], self.0[15]]
    }

    /// Derives a SLAAC IPv6 address from a `/64` `prefix` (first 8 bytes) and a 48-bit
    /// Ethernet MAC address using RFC 4291 Modified EUI-64.
    #[inline]
    pub const fn from_prefix_eui64(prefix: [u8; 8], mac: [u8; 6]) -> Self {
        Self([
            prefix[0],
            prefix[1],
            prefix[2],
            prefix[3],
            prefix[4],
            prefix[5],
            prefix[6],
            prefix[7],
            mac[0] ^ 0x02,
            mac[1],
            mac[2],
            0xFF,
            0xFE,
            mac[3],
            mac[4],
            mac[5],
        ])
    }

    /// Parses an RFC 4291 / RFC 5952 IPv6 address literal (including `::` zero compression
    /// and optional trailing IPv4 dotted-quad such as `::ffff:192.0.2.128`).
    pub fn parse(s: &str) -> Option<Self> {
        if s.is_empty() {
            return None;
        }
        let mut head = [0u16; 8];
        let mut head_len = 0usize;
        let mut tail = [0u16; 8];
        let mut tail_len = 0usize;

        let (left_str, right_opt) = match s.split_once("::") {
            Some((l, r)) => {
                // At most one "::" allowed.
                if r.contains("::") {
                    return None;
                }
                (l, Some(r))
            }
            None => (s, None),
        };

        fn parse_hextet(part: &str) -> Option<u16> {
            if part.is_empty() || part.len() > 4 {
                return None;
            }
            let mut val = 0u16;
            for b in part.bytes() {
                let digit = match b {
                    b'0'..=b'9' => (b - b'0') as u16,
                    b'a'..=b'f' => (b - b'a' + 10) as u16,
                    b'A'..=b'F' => (b - b'A' + 10) as u16,
                    _ => return None,
                };
                val = (val << 4) | digit;
            }
            Some(val)
        }

        fn parse_side(
            side: &str,
            out: &mut [u16; 8],
            out_len: &mut usize,
            allow_v4_tail: bool,
        ) -> Option<()> {
            if side.is_empty() {
                return Some(());
            }
            // Reject leading or trailing single colon inside a side.
            if side.starts_with(':') || side.ends_with(':') {
                return None;
            }
            let mut parts = side.split(':').peekable();
            while let Some(part) = parts.next() {
                if allow_v4_tail && parts.peek().is_none() && part.contains('.') {
                    let v4 = Ipv4Addr::parse(part)?;
                    if *out_len + 2 > 8 {
                        return None;
                    }
                    out[*out_len] = u16::from_be_bytes([v4.0[0], v4.0[1]]);
                    out[*out_len + 1] = u16::from_be_bytes([v4.0[2], v4.0[3]]);
                    *out_len += 2;
                } else {
                    if *out_len >= 8 {
                        return None;
                    }
                    out[*out_len] = parse_hextet(part)?;
                    *out_len += 1;
                }
            }
            Some(())
        }

        match right_opt {
            None => {
                parse_side(left_str, &mut head, &mut head_len, true)?;
                if head_len != 8 {
                    return None;
                }
                Some(Self::new(head))
            }
            Some(right_str) => {
                parse_side(left_str, &mut head, &mut head_len, false)?;
                parse_side(right_str, &mut tail, &mut tail_len, true)?;
                // "::" must represent at least one 16-bit zero group (so head + tail <= 7).
                if head_len + tail_len >= 8 {
                    return None;
                }
                let mut segs = [0u16; 8];
                segs[..head_len].copy_from_slice(&head[..head_len]);
                let tail_start = 8 - tail_len;
                segs[tail_start..].copy_from_slice(&tail[..tail_len]);
                Some(Self::new(segs))
            }
        }
    }

    /// Returns `true` if this address is the unspecified address (`::`).
    #[inline]
    pub const fn is_unspecified(self) -> bool {
        let mut i = 0;
        while i < 16 {
            if self.0[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Returns `true` if this address is the loopback address (`::1`).
    #[inline]
    pub const fn is_loopback(self) -> bool {
        let mut i = 0;
        while i < 15 {
            if self.0[i] != 0 {
                return false;
            }
            i += 1;
        }
        self.0[15] == 1
    }

    /// Returns `true` if this address is a multicast address (`ff00::/8`).
    #[inline]
    pub const fn is_multicast(self) -> bool {
        self.0[0] == 0xFF
    }

    /// Returns `true` if this address is a link-local unicast address (`fe80::/10`).
    #[inline]
    pub const fn is_link_local(self) -> bool {
        self.0[0] == 0xFE && (self.0[1] & 0xC0) == 0x80
    }

    /// Returns `true` if this address is a Unique Local Address (`fc00::/7`).
    #[inline]
    pub const fn is_unique_local(self) -> bool {
        (self.0[0] & 0xFE) == 0xFC
    }

    /// Returns `true` if `self` and `other` share the same `/64` network prefix.
    #[inline]
    pub const fn same_prefix64(self, other: Self) -> bool {
        let mut i = 0;
        while i < 8 {
            if self.0[i] != other.0[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Parses an RFC 4291 / RFC 5952 IPv6 address literal string into an [`Ipv6Addr`].
#[inline]
pub fn parse_ipv6_addr(s: &str) -> Option<Ipv6Addr> {
    Ipv6Addr::parse(s)
}

/// Formats an [`Ipv6Addr`] in canonical RFC 5952 lowercase `::`-compressed textual form.
#[inline]
pub fn format_ipv6(addr: Ipv6Addr) -> String {
    format!("{addr}")
}

impl fmt::Display for Ipv6Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let segs = self.segments();

        // RFC 5952 §4.2: find the longest run of >= 2 consecutive zero segments.
        let mut best_start = 0usize;
        let mut best_len = 0usize;
        let mut cur_start = 0usize;
        let mut cur_len = 0usize;
        for (i, &seg) in segs.iter().enumerate() {
            if seg == 0 {
                if cur_len == 0 {
                    cur_start = i;
                }
                cur_len += 1;
                if cur_len > best_len {
                    best_start = cur_start;
                    best_len = cur_len;
                }
            } else {
                cur_len = 0;
            }
        }
        let compress = best_len >= 2;
        let comp_end = best_start + best_len;

        let mut i = 0usize;
        while i < 8 {
            if compress && i == best_start {
                f.write_str("::")?;
                i = comp_end;
                continue;
            }
            if i > 0 && !(compress && i == comp_end) {
                f.write_str(":")?;
            }
            write!(f, "{:x}", segs[i])?;
            i += 1;
        }
        Ok(())
    }
}

/// Fixed 40-byte IPv6 packet header (RFC 8200 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Header {
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_len: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
}

impl Ipv6Header {
    /// Encodes this IPv6 header into its 40-byte network-order wire representation.
    pub fn encode(&self) -> [u8; IPV6_HEADER_LEN] {
        let mut buf = [0u8; IPV6_HEADER_LEN];
        let vtf = (6u32 << 28)
            | ((self.traffic_class as u32) << 20)
            | (self.flow_label & 0x000F_FFFF);
        buf[0..4].copy_from_slice(&vtf.to_be_bytes());
        buf[4..6].copy_from_slice(&self.payload_len.to_be_bytes());
        buf[6] = self.next_header;
        buf[7] = self.hop_limit;
        buf[8..24].copy_from_slice(&self.src.0);
        buf[24..40].copy_from_slice(&self.dst.0);
        buf
    }

    /// Parses a 40-byte IPv6 header from `data`, validating version `6` and `payload_len`
    /// bounds, returning `(header, payload)`.
    pub fn parse(data: &[u8]) -> Option<(Self, &[u8])> {
        if data.len() < IPV6_HEADER_LEN {
            return None;
        }
        let vtf = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let version = (vtf >> 28) as u8;
        if version != 6 {
            return None;
        }
        let traffic_class = ((vtf >> 20) & 0xFF) as u8;
        let flow_label = vtf & 0x000F_FFFF;
        let payload_len = u16::from_be_bytes([data[4], data[5]]);
        let end = IPV6_HEADER_LEN.checked_add(payload_len as usize)?;
        if data.len() < end {
            return None;
        }
        let next_header = data[6];
        let hop_limit = data[7];
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src.copy_from_slice(&data[8..24]);
        dst.copy_from_slice(&data[24..40]);

        Some((
            Self {
                traffic_class,
                flow_label,
                payload_len,
                next_header,
                hop_limit,
                src: Ipv6Addr(src),
                dst: Ipv6Addr(dst),
            },
            &data[IPV6_HEADER_LEN..end],
        ))
    }
}

/// Encodes a complete IPv6 packet (40-byte header + `payload`).
pub fn encode_ipv6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    let hdr = Ipv6Header {
        traffic_class: 0,
        flow_label: 0,
        payload_len: payload.len() as u16,
        next_header,
        hop_limit,
        src,
        dst,
    };
    let mut out = Vec::with_capacity(IPV6_HEADER_LEN + payload.len());
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(payload);
    out
}

/// Parses an IPv6 packet and returns `(header, payload)`.
#[inline]
pub fn parse_ipv6(data: &[u8]) -> Option<(Ipv6Header, &[u8])> {
    Ipv6Header::parse(data)
}

/// Computes the RFC 8200 §8.1 IPv6 pseudo-header + upper-layer payload Internet checksum
/// (used by ICMPv6, TCP, and UDP over IPv6).
pub fn ipv6_transport_checksum(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    payload: &[u8],
) -> u16 {
    let len_bytes = (payload.len() as u32).to_be_bytes();
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src.0);
    pseudo[16..32].copy_from_slice(&dst.0);
    pseudo[32..36].copy_from_slice(&len_bytes);
    // bytes 36..39 are zero
    pseudo[39] = next_header;

    let acc = checksum_add(0, &pseudo);
    checksum_finalize(checksum_add(acc, payload))
}

/// Alias for [`ipv6_transport_checksum`]: computes the RFC 8200 §8.1 IPv6 pseudo-header
/// checksum for TCP, UDP, or ICMPv6 upper-layer payloads.
#[inline]
pub fn ipv6_pseudo_checksum(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    payload: &[u8],
) -> u16 {
    ipv6_transport_checksum(src, dst, next_header, payload)
}

/// Computes the un-inverted 16-bit one's-complement sum of the IPv6 pseudo-header
/// (placed in the TCP/UDP checksum field when using VirtIO `VIRTIO_NET_HDR_F_NEEDS_CSUM`).
#[inline]
pub fn ipv6_pseudo_sum(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload_len: u32) -> u16 {
    let len_bytes = payload_len.to_be_bytes();
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src.0);
    pseudo[16..32].copy_from_slice(&dst.0);
    pseudo[32..36].copy_from_slice(&len_bytes);
    pseudo[39] = next_header;
    let mut acc = checksum_add(0, &pseudo);
    while (acc >> 16) != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    acc as u16
}

/// Encodes a UDP datagram with mandatory RFC 8200 §8.1 IPv6 pseudo-header checksum.
pub fn encode_udp_v6(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let len = (UDP_HEADER_LEN + payload.len()) as u16;
    let mut buf = Vec::with_capacity(len as usize);
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(payload);
    let csum = ipv6_pseudo_checksum(src_ip, dst_ip, IPV6_NEXT_UDP, &buf);
    // RFC 8200 §8.1: a computed checksum of 0 MUST be transmitted as 0xFFFF.
    let wire_csum = if csum == 0 { 0xFFFF } else { csum };
    buf[6..8].copy_from_slice(&wire_csum.to_be_bytes());
    buf
}

/// Parses and checksum-validates a UDP over IPv6 datagram (RFC 8200 §8.1: rejects zero checksum).
pub fn parse_udp_v6(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    data: &[u8],
) -> Option<(UdpHeader, &[u8])> {
    if data.len() < UDP_HEADER_LEN {
        return None;
    }
    let length = u16::from_be_bytes([data[4], data[5]]);
    if (length as usize) < UDP_HEADER_LEN || data.len() < length as usize {
        return None;
    }
    let slice = &data[..length as usize];
    let checksum = u16::from_be_bytes([data[6], data[7]]);
    // RFC 8200 §8.1: IPv6 UDP receivers MUST discard packets with checksum == 0.
    if checksum == 0 || ipv6_pseudo_checksum(src_ip, dst_ip, IPV6_NEXT_UDP, slice) != 0 {
        return None;
    }
    let hdr = UdpHeader {
        src_port: u16::from_be_bytes([data[0], data[1]]),
        dst_port: u16::from_be_bytes([data[2], data[3]]),
        length,
        checksum,
    };
    Some((hdr, &slice[UDP_HEADER_LEN..]))
}

/// Encodes a TCP segment (20-byte header + `payload`) with IPv6 pseudo-header checksum.
#[allow(clippy::too_many_arguments)]
pub fn encode_tcp_v6(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(TCP_HEADER_LEN + payload.len());
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&ack.to_be_bytes());
    buf.push(5 << 4);
    buf.push(flags);
    buf.extend_from_slice(&window.to_be_bytes());
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(payload);
    let csum = ipv6_pseudo_checksum(src_ip, dst_ip, IPV6_NEXT_TCP, &buf);
    buf[16..18].copy_from_slice(&csum.to_be_bytes());
    buf
}

/// Parses and checksum-validates a TCP over IPv6 segment, returning `(header, payload)`.
pub fn parse_tcp_v6(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    data: &[u8],
) -> Option<(TcpHeader, &[u8])> {
    if data.len() < TCP_HEADER_LEN {
        return None;
    }
    let data_offset = data[12] >> 4;
    let hdr_len = (data_offset as usize) * 4;
    if hdr_len < TCP_HEADER_LEN || data.len() < hdr_len {
        return None;
    }
    if ipv6_pseudo_checksum(src_ip, dst_ip, IPV6_NEXT_TCP, data) != 0 {
        return None;
    }
    let mut mss = None;
    let mut wscale = None;
    let mut opt_i = TCP_HEADER_LEN;
    while opt_i < hdr_len {
        match data[opt_i] {
            0 => break,
            1 => opt_i += 1,
            kind => {
                if opt_i + 1 >= hdr_len {
                    break;
                }
                let opt_len = data[opt_i + 1] as usize;
                if opt_len < 2 || opt_i + opt_len > hdr_len {
                    break;
                }
                if kind == 2 && opt_len == 4 {
                    mss = Some(u16::from_be_bytes([data[opt_i + 2], data[opt_i + 3]]));
                } else if kind == 3 && opt_len == 3 {
                    wscale = Some(data[opt_i + 2].min(14));
                }
                opt_i += opt_len;
            }
        }
    }

    let hdr = TcpHeader {
        src_port: u16::from_be_bytes([data[0], data[1]]),
        dst_port: u16::from_be_bytes([data[2], data[3]]),
        seq: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        ack: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
        data_offset,
        flags: data[13],
        window: u16::from_be_bytes([data[14], data[15]]),
        checksum: u16::from_be_bytes([data[16], data[17]]),
        urgent_ptr: u16::from_be_bytes([data[18], data[19]]),
        mss,
        wscale,
    };
    Some((hdr, &data[hdr_len..]))
}

/// Decoded ICMPv6 Echo Request (`128`) or Echo Reply (`129`) header (RFC 4443).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Icmpv6Echo {
    pub icmp_type: u8,
    pub code: u8,
    pub id: u16,
    pub seq: u16,
}

/// Encodes an ICMPv6 Echo Request (`128`) or Echo Reply (`129`) with a valid RFC 8200
/// pseudo-header checksum.
pub fn encode_icmpv6_echo(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    icmp_type: u8,
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ICMPV6_ECHO_HEADER_LEN + payload.len());
    buf.push(icmp_type);
    buf.push(0); // code
    buf.extend_from_slice(&[0, 0]); // checksum placeholder
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(payload);
    let csum = ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, &buf);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());
    buf
}

/// Parses and checksum-validates an ICMPv6 Echo Request or Reply message.
pub fn parse_icmpv6_echo(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    data: &[u8],
) -> Option<(Icmpv6Echo, &[u8])> {
    if data.len() < ICMPV6_ECHO_HEADER_LEN {
        return None;
    }
    let icmp_type = data[0];
    let code = data[1];
    if (icmp_type != ICMPV6_ECHO_REQUEST && icmp_type != ICMPV6_ECHO_REPLY) || code != 0 {
        return None;
    }
    if ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, data) != 0 {
        return None;
    }
    let hdr = Icmpv6Echo {
        icmp_type,
        code,
        id: u16::from_be_bytes([data[4], data[5]]),
        seq: u16::from_be_bytes([data[6], data[7]]),
    };
    Some((hdr, &data[ICMPV6_ECHO_HEADER_LEN..]))
}

/// Decoded NDP Neighbor Solicitation message (RFC 4861 §4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeighborSolicitation {
    pub target: Ipv6Addr,
    pub source_mac: Option<[u8; 6]>,
}

/// Decoded NDP Neighbor Advertisement message (RFC 4861 §4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeighborAdvertisement {
    pub router: bool,
    pub solicited: bool,
    pub override_flag: bool,
    pub target: Ipv6Addr,
    pub target_mac: Option<[u8; 6]>,
}

/// Walks RFC 4861 NDP TLV options (each length unit = 8 bytes), rejecting zero-length
/// or truncated options, and returns the 6-byte Ethernet link-layer address for `wanted_opt`.
fn parse_ndp_lladdr_option(options: &[u8], wanted_opt: u8) -> Option<Option<[u8; 6]>> {
    let mut found = None;
    let mut pos = 0usize;
    while pos < options.len() {
        if pos + 2 > options.len() {
            return None;
        }
        let opt_type = options[pos];
        let opt_units = options[pos + 1] as usize;
        if opt_units == 0 {
            return None;
        }
        let opt_len = opt_units.checked_mul(8)?;
        let opt_end = pos.checked_add(opt_len)?;
        if opt_end > options.len() {
            return None;
        }
        if opt_type == wanted_opt && opt_len == 8 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&options[pos + 2..pos + 8]);
            found = Some(mac);
        }
        pos = opt_end;
    }
    Some(found)
}

/// Encodes an NDP Neighbor Solicitation (ICMPv6 type 135) with optional Source Link-Layer
/// Address option (type 1) and a valid RFC 8200 ICMPv6 checksum.
pub fn encode_neighbor_solicitation(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    target: Ipv6Addr,
    source_mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let opt_len = if source_mac.is_some() { 8 } else { 0 };
    let mut buf = Vec::with_capacity(NDP_HEADER_LEN + opt_len);
    buf.push(ICMPV6_NEIGHBOR_SOLICITATION);
    buf.push(0); // code
    buf.extend_from_slice(&[0, 0]); // checksum placeholder
    buf.extend_from_slice(&[0, 0, 0, 0]); // reserved
    buf.extend_from_slice(&target.0);
    if let Some(mac) = source_mac {
        buf.push(NDP_OPT_SOURCE_LINK_LAYER);
        buf.push(1); // length in units of 8 octets
        buf.extend_from_slice(&mac);
    }
    let csum = ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, &buf);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());
    buf
}

/// Parses and validates an NDP Neighbor Solicitation (ICMPv6 type 135) message.
pub fn parse_neighbor_solicitation(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    data: &[u8],
) -> Option<NeighborSolicitation> {
    if data.len() < NDP_HEADER_LEN {
        return None;
    }
    if data[0] != ICMPV6_NEIGHBOR_SOLICITATION || data[1] != 0 {
        return None;
    }
    if ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, data) != 0 {
        return None;
    }
    let mut target_bytes = [0u8; 16];
    target_bytes.copy_from_slice(&data[8..24]);
    let target = Ipv6Addr(target_bytes);
    // RFC 4861 §7.1.1: Target Address must not be a multicast address.
    if target.is_multicast() {
        return None;
    }
    let source_mac = parse_ndp_lladdr_option(&data[NDP_HEADER_LEN..], NDP_OPT_SOURCE_LINK_LAYER)?;
    Some(NeighborSolicitation { target, source_mac })
}

/// Encodes an NDP Neighbor Advertisement (ICMPv6 type 136) with `R`/`S`/`O` flags, optional
/// Target Link-Layer Address option (type 2), and a valid RFC 8200 ICMPv6 checksum.
pub fn encode_neighbor_advertisement(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    na: &NeighborAdvertisement,
) -> Vec<u8> {
    let opt_len = if na.target_mac.is_some() { 8 } else { 0 };
    let mut buf = Vec::with_capacity(NDP_HEADER_LEN + opt_len);
    buf.push(ICMPV6_NEIGHBOR_ADVERTISEMENT);
    buf.push(0); // code
    buf.extend_from_slice(&[0, 0]); // checksum placeholder
    let mut flags = 0u32;
    if na.router {
        flags |= NDP_NA_FLAG_ROUTER;
    }
    if na.solicited {
        flags |= NDP_NA_FLAG_SOLICITED;
    }
    if na.override_flag {
        flags |= NDP_NA_FLAG_OVERRIDE;
    }
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&na.target.0);
    if let Some(mac) = na.target_mac {
        buf.push(NDP_OPT_TARGET_LINK_LAYER);
        buf.push(1); // length in units of 8 octets
        buf.extend_from_slice(&mac);
    }
    let csum = ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, &buf);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());
    buf
}

/// Parses and validates an NDP Neighbor Advertisement (ICMPv6 type 136) message.
pub fn parse_neighbor_advertisement(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    data: &[u8],
) -> Option<NeighborAdvertisement> {
    if data.len() < NDP_HEADER_LEN {
        return None;
    }
    if data[0] != ICMPV6_NEIGHBOR_ADVERTISEMENT || data[1] != 0 {
        return None;
    }
    if ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, data) != 0 {
        return None;
    }
    let flags = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let mut target_bytes = [0u8; 16];
    target_bytes.copy_from_slice(&data[8..24]);
    let target = Ipv6Addr(target_bytes);
    // RFC 4861 §7.1.2: Target Address must not be a multicast address.
    if target.is_multicast() {
        return None;
    }
    let target_mac = parse_ndp_lladdr_option(&data[NDP_HEADER_LEN..], NDP_OPT_TARGET_LINK_LAYER)?;
    Some(NeighborAdvertisement {
        router: (flags & NDP_NA_FLAG_ROUTER) != 0,
        solicited: (flags & NDP_NA_FLAG_SOLICITED) != 0,
        override_flag: (flags & NDP_NA_FLAG_OVERRIDE) != 0,
        target,
        target_mac,
    })
}

/// Decoded NDP Router Solicitation message (RFC 4861 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouterSolicitation {
    pub source_mac: Option<[u8; 6]>,
}

/// Decoded NDP Prefix Information option (RFC 4861 §4.6.2, type 3, length 32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdpPrefixInfo {
    pub prefix_len: u8,
    pub on_link: bool,
    pub autonomous: bool,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub prefix: Ipv6Addr,
}

/// Decoded NDP Router Advertisement message (RFC 4861 §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouterAdvertisement {
    pub cur_hop_limit: u8,
    pub managed_flag: bool,
    pub other_flag: bool,
    pub router_lifetime: u16,
    pub reachable_time: u32,
    pub retrans_timer: u32,
    pub source_mac: Option<[u8; 6]>,
    pub prefix_info: Option<NdpPrefixInfo>,
}

/// Encodes an NDP Router Solicitation (ICMPv6 type 133) with optional Source Link-Layer
/// Address option (type 1) and a valid RFC 8200 ICMPv6 checksum.
pub fn encode_router_solicitation(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    source_mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let opt_len = if source_mac.is_some() { 8 } else { 0 };
    let mut buf = Vec::with_capacity(NDP_RS_HEADER_LEN + opt_len);
    buf.push(ICMPV6_ROUTER_SOLICITATION);
    buf.push(0); // code
    buf.extend_from_slice(&[0, 0]); // checksum placeholder
    buf.extend_from_slice(&[0, 0, 0, 0]); // reserved
    if let Some(mac) = source_mac {
        buf.push(NDP_OPT_SOURCE_LINK_LAYER);
        buf.push(1);
        buf.extend_from_slice(&mac);
    }
    let csum = ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, &buf);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());
    buf
}

/// Parses and validates an NDP Router Solicitation (ICMPv6 type 133).
pub fn parse_router_solicitation(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    data: &[u8],
) -> Option<RouterSolicitation> {
    if data.len() < NDP_RS_HEADER_LEN {
        return None;
    }
    if data[0] != ICMPV6_ROUTER_SOLICITATION || data[1] != 0 {
        return None;
    }
    if ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, data) != 0 {
        return None;
    }
    let source_mac =
        parse_ndp_lladdr_option(&data[NDP_RS_HEADER_LEN..], NDP_OPT_SOURCE_LINK_LAYER)?;
    Some(RouterSolicitation { source_mac })
}

/// Encodes an NDP Router Advertisement (ICMPv6 type 134) with optional Source Link-Layer
/// Address and Prefix Information options and a valid RFC 8200 ICMPv6 checksum.
pub fn encode_router_advertisement(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    ra: &RouterAdvertisement,
) -> Vec<u8> {
    let opt_len =
        if ra.source_mac.is_some() { 8 } else { 0 } + if ra.prefix_info.is_some() { 32 } else { 0 };
    let mut buf = Vec::with_capacity(NDP_RA_HEADER_LEN + opt_len);
    buf.push(ICMPV6_ROUTER_ADVERTISEMENT);
    buf.push(0); // code
    buf.extend_from_slice(&[0, 0]); // checksum placeholder
    buf.push(ra.cur_hop_limit);
    let mut flags = 0u8;
    if ra.managed_flag {
        flags |= 0x80;
    }
    if ra.other_flag {
        flags |= 0x40;
    }
    buf.push(flags);
    buf.extend_from_slice(&ra.router_lifetime.to_be_bytes());
    buf.extend_from_slice(&ra.reachable_time.to_be_bytes());
    buf.extend_from_slice(&ra.retrans_timer.to_be_bytes());
    if let Some(mac) = ra.source_mac {
        buf.push(NDP_OPT_SOURCE_LINK_LAYER);
        buf.push(1);
        buf.extend_from_slice(&mac);
    }
    if let Some(pi) = ra.prefix_info {
        buf.push(NDP_OPT_PREFIX_INFO);
        buf.push(4); // 4 * 8 = 32 bytes
        buf.push(pi.prefix_len);
        let mut pflags = 0u8;
        if pi.on_link {
            pflags |= NDP_PREFIX_FLAG_ONLINK;
        }
        if pi.autonomous {
            pflags |= NDP_PREFIX_FLAG_AUTONOMOUS;
        }
        buf.push(pflags);
        buf.extend_from_slice(&pi.valid_lifetime.to_be_bytes());
        buf.extend_from_slice(&pi.preferred_lifetime.to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, 0]); // reserved2
        buf.extend_from_slice(&pi.prefix.0);
    }
    let csum = ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, &buf);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());
    buf
}

/// Parses and validates an NDP Router Advertisement (ICMPv6 type 134).
pub fn parse_router_advertisement(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    data: &[u8],
) -> Option<RouterAdvertisement> {
    if data.len() < NDP_RA_HEADER_LEN {
        return None;
    }
    if data[0] != ICMPV6_ROUTER_ADVERTISEMENT || data[1] != 0 {
        return None;
    }
    if ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, data) != 0 {
        return None;
    }
    let cur_hop_limit = data[4];
    let flags = data[5];
    let router_lifetime = u16::from_be_bytes([data[6], data[7]]);
    let reachable_time = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    let retrans_timer = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);

    let mut source_mac = None;
    let mut prefix_info = None;
    let options = &data[NDP_RA_HEADER_LEN..];
    let mut pos = 0usize;
    while pos < options.len() {
        if pos + 2 > options.len() {
            return None;
        }
        let opt_type = options[pos];
        let opt_units = options[pos + 1] as usize;
        if opt_units == 0 {
            return None;
        }
        let opt_len = opt_units.checked_mul(8)?;
        let opt_end = pos.checked_add(opt_len)?;
        if opt_end > options.len() {
            return None;
        }
        if opt_type == NDP_OPT_SOURCE_LINK_LAYER && opt_len == 8 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&options[pos + 2..pos + 8]);
            source_mac = Some(mac);
        } else if opt_type == NDP_OPT_PREFIX_INFO && opt_len == 32 && prefix_info.is_none() {
            let prefix_len = options[pos + 2];
            let pflags = options[pos + 3];
            let valid_lifetime = u32::from_be_bytes([
                options[pos + 4],
                options[pos + 5],
                options[pos + 6],
                options[pos + 7],
            ]);
            let preferred_lifetime = u32::from_be_bytes([
                options[pos + 8],
                options[pos + 9],
                options[pos + 10],
                options[pos + 11],
            ]);
            let mut pfx = [0u8; 16];
            pfx.copy_from_slice(&options[pos + 16..pos + 32]);
            prefix_info = Some(NdpPrefixInfo {
                prefix_len,
                on_link: (pflags & NDP_PREFIX_FLAG_ONLINK) != 0,
                autonomous: (pflags & NDP_PREFIX_FLAG_AUTONOMOUS) != 0,
                valid_lifetime,
                preferred_lifetime,
                prefix: Ipv6Addr(pfx),
            });
        }
        pos = opt_end;
    }

    Some(RouterAdvertisement {
        cur_hop_limit,
        managed_flag: (flags & 0x80) != 0,
        other_flag: (flags & 0x40) != 0,
        router_lifetime,
        reachable_time,
        retrans_timer,
        source_mac,
        prefix_info,
    })
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn ipv6_constants_display_and_eui64_link_local() {
        assert_eq!(format!("{}", Ipv6Addr::UNSPECIFIED), "::");
        assert_eq!(format!("{}", Ipv6Addr::LOOPBACK), "::1");
        assert_eq!(format!("{}", Ipv6Addr::ALL_NODES_MULTICAST), "ff02::1");
        assert!(Ipv6Addr::ALL_NODES_MULTICAST.is_multicast());
        assert_eq!(
            Ipv6Addr::ALL_NODES_MULTICAST.multicast_mac(),
            [0x33, 0x33, 0x00, 0x00, 0x00, 0x01]
        );

        // RFC 4291 Modified EUI-64: MAC 52:54:00:12:34:56 -> fe80::5054:ff:fe12:3456
        let ll = Ipv6Addr::from_eui64_link_local([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        assert!(ll.is_link_local());
        assert_eq!(
            ll,
            Ipv6Addr::new([0xfe80, 0, 0, 0, 0x5054, 0x00ff, 0xfe12, 0x3456])
        );
        assert_eq!(format!("{ll}"), "fe80::5054:ff:fe12:3456");

        // MAC 00:0c:29:ab:cd:ef -> U/L bit inverted to 0x02 -> fe80::20c:29ff:feab:cdef
        let ll2 = Ipv6Addr::from_eui64_link_local([0x00, 0x0c, 0x29, 0xab, 0xcd, 0xef]);
        assert_eq!(format!("{ll2}"), "fe80::20c:29ff:feab:cdef");

        // Solicited-node multicast: ff02::1:ffab:cdef
        let sn = ll2.solicited_node_multicast();
        assert_eq!(format!("{sn}"), "ff02::1:ffab:cdef");
        assert_eq!(sn.multicast_mac(), [0x33, 0x33, 0xff, 0xab, 0xcd, 0xef]);
    }

    #[test]
    fn ipv6_header_roundtrip_and_validation() {
        let src = Ipv6Addr::from_eui64_link_local([0x52, 0x54, 0x00, 0x11, 0x22, 0x33]);
        let dst = Ipv6Addr::ALL_NODES_MULTICAST;
        let payload = b"cairn-ipv6-payload";

        let hdr = Ipv6Header {
            traffic_class: 0x28,
            flow_label: 0x0ABCDE,
            payload_len: payload.len() as u16,
            next_header: IPV6_NEXT_ICMPV6,
            hop_limit: 255,
            src,
            dst,
        };
        let mut pkt = hdr.encode().to_vec();
        pkt.extend_from_slice(payload);
        assert_eq!(pkt.len(), IPV6_HEADER_LEN + payload.len());

        let (decoded, decoded_payload) = parse_ipv6(&pkt).expect("parse ipv6");
        assert_eq!(decoded, hdr);
        assert_eq!(decoded_payload, payload);

        // Wrong IP version (4 instead of 6) -> rejected.
        let mut bad_ver = pkt.clone();
        bad_ver[0] = (4 << 4) | (bad_ver[0] & 0x0F);
        assert!(parse_ipv6(&bad_ver).is_none());

        // Truncated payload -> rejected.
        assert!(parse_ipv6(&pkt[..pkt.len() - 1]).is_none());
        // Truncated header -> rejected.
        assert!(parse_ipv6(&pkt[..39]).is_none());
    }

    #[test]
    fn icmpv6_echo_checksum_and_roundtrip() {
        let src = Ipv6Addr::from_eui64_link_local([0x52, 0x54, 0x00, 0x01, 0x02, 0x03]);
        let dst = Ipv6Addr::from_eui64_link_local([0x52, 0x54, 0x00, 0x04, 0x05, 0x06]);

        let req = encode_icmpv6_echo(src, dst, ICMPV6_ECHO_REQUEST, 0x1234, 7, b"ping6");
        assert_eq!(ipv6_transport_checksum(src, dst, IPV6_NEXT_ICMPV6, &req), 0);

        let (hdr, body) = parse_icmpv6_echo(src, dst, &req).expect("parse echo request");
        assert_eq!(hdr.icmp_type, ICMPV6_ECHO_REQUEST);
        assert_eq!(hdr.code, 0);
        assert_eq!(hdr.id, 0x1234);
        assert_eq!(hdr.seq, 7);
        assert_eq!(body, b"ping6");

        // Changing destination address invalidates RFC 8200 pseudo-header checksum.
        assert!(parse_icmpv6_echo(src, Ipv6Addr::LOOPBACK, &req).is_none());

        // Flipping a payload bit invalidates checksum.
        let mut corrupt = req.clone();
        corrupt[9] ^= 0x01;
        assert!(parse_icmpv6_echo(src, dst, &corrupt).is_none());

        // Echo Reply roundtrip inside an IPv6 packet.
        let reply = encode_icmpv6_echo(dst, src, ICMPV6_ECHO_REPLY, 0x1234, 7, b"ping6");
        let ip6_pkt = encode_ipv6(dst, src, IPV6_NEXT_ICMPV6, 64, &reply);
        let (ip6_hdr, ip6_body) = parse_ipv6(&ip6_pkt).expect("parse ipv6 reply");
        assert_eq!(ip6_hdr.next_header, IPV6_NEXT_ICMPV6);
        let (rep_hdr, rep_body) =
            parse_icmpv6_echo(ip6_hdr.src, ip6_hdr.dst, ip6_body).expect("parse echo reply");
        assert_eq!(rep_hdr.icmp_type, ICMPV6_ECHO_REPLY);
        assert_eq!(rep_body, b"ping6");
    }

    #[test]
    fn ndp_neighbor_solicitation_and_advertisement_roundtrip() {
        let client_mac = [0x52, 0x54, 0x00, 0xAA, 0xBB, 0x01];
        let router_mac = [0x52, 0x54, 0x00, 0xAA, 0xBB, 0x02];
        let client_ip = Ipv6Addr::from_eui64_link_local(client_mac);
        let router_ip = Ipv6Addr::from_eui64_link_local(router_mac);
        let sn_mcast = router_ip.solicited_node_multicast();

        // 1. Neighbor Solicitation from client -> solicited-node multicast of router.
        let ns_bytes =
            encode_neighbor_solicitation(client_ip, sn_mcast, router_ip, Some(client_mac));
        assert_eq!(ns_bytes.len(), NDP_HEADER_LEN + 8);
        let ns = parse_neighbor_solicitation(client_ip, sn_mcast, &ns_bytes).expect("parse NS");
        assert_eq!(ns.target, router_ip);
        assert_eq!(ns.source_mac, Some(client_mac));

        // NS with multicast target MUST be rejected per RFC 4861 §7.1.1.
        let bad_ns = encode_neighbor_solicitation(
            client_ip,
            sn_mcast,
            Ipv6Addr::ALL_NODES_MULTICAST,
            Some(client_mac),
        );
        assert!(parse_neighbor_solicitation(client_ip, sn_mcast, &bad_ns).is_none());

        // NS with zero-length option MUST be rejected per RFC 4861 §7.1.1.
        let mut zero_opt_ns = encode_neighbor_solicitation(client_ip, sn_mcast, router_ip, None);
        zero_opt_ns.extend_from_slice(&[NDP_OPT_SOURCE_LINK_LAYER, 0, 0, 0, 0, 0, 0, 0]);
        zero_opt_ns[2..4].copy_from_slice(&[0, 0]);
        let csum = ipv6_transport_checksum(client_ip, sn_mcast, IPV6_NEXT_ICMPV6, &zero_opt_ns);
        zero_opt_ns[2..4].copy_from_slice(&csum.to_be_bytes());
        assert!(parse_neighbor_solicitation(client_ip, sn_mcast, &zero_opt_ns).is_none());

        // 2. Neighbor Advertisement from router -> client (R=1, S=1, O=1).
        let na_in = NeighborAdvertisement {
            router: true,
            solicited: true,
            override_flag: true,
            target: router_ip,
            target_mac: Some(router_mac),
        };
        let na_bytes = encode_neighbor_advertisement(router_ip, client_ip, &na_in);
        assert_eq!(na_bytes.len(), NDP_HEADER_LEN + 8);
        let na_out =
            parse_neighbor_advertisement(router_ip, client_ip, &na_bytes).expect("parse NA");
        assert_eq!(na_out, na_in);

        // Corrupt NA checksum -> rejected.
        let mut bad_na = na_bytes.clone();
        bad_na[4] ^= 0x10;
        assert!(parse_neighbor_advertisement(router_ip, client_ip, &bad_na).is_none());
    }

    #[test]
    fn ipv6_parse_and_format_rfc5952_and_ipaddr() {
        use crate::proto::IpAddr;

        assert_eq!(parse_ipv6_addr("::"), Some(Ipv6Addr::UNSPECIFIED));
        assert_eq!(format_ipv6(Ipv6Addr::UNSPECIFIED), "::");
        assert_eq!(parse_ipv6_addr("::1"), Some(Ipv6Addr::LOOPBACK));
        assert_eq!(format_ipv6(Ipv6Addr::LOOPBACK), "::1");

        let full = parse_ipv6_addr("2001:0db8:0000:0000:0000:ff00:0042:8329").expect("full ipv6");
        assert_eq!(format_ipv6(full), "2001:db8::ff00:42:8329");
        assert_eq!(parse_ipv6_addr("2001:DB8::FF00:42:8329"), Some(full));

        // RFC 5952 §4.2.2: single zero segment MUST NOT be shortened to "::".
        let single_zero = parse_ipv6_addr("2001:db8:0:1:1:1:1:1").expect("single zero");
        assert_eq!(format_ipv6(single_zero), "2001:db8:0:1:1:1:1:1");

        // Trailing "::" compression.
        let pfx = parse_ipv6_addr("2001:db8::").expect("trailing ::");
        assert_eq!(format_ipv6(pfx), "2001:db8::");

        // Embedded IPv4-mapped IPv6 address.
        let v4mapped = parse_ipv6_addr("::ffff:192.0.2.128").expect("v4 mapped");
        assert_eq!(
            v4mapped,
            Ipv6Addr::new([0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0280])
        );

        // Invalid literals must be rejected.
        for bad in [
            "",
            ":::",
            "2001::db8::1",
            "1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:8:9",
            "12345::1",
            "2001:db8::g",
            ":1:2",
            "1:2:",
            "2001:db8:1:2:3:4:5:6::",
        ] {
            assert_eq!(parse_ipv6_addr(bad), None, "expected None for {bad:?}");
        }

        // IpAddr dual-stack parse/display.
        let v4 = IpAddr::parse("10.0.2.15").expect("ip v4");
        assert_eq!(v4, IpAddr::V4([10, 0, 2, 15]));
        assert_eq!(format!("{v4}"), "10.0.2.15");
        let v6 = IpAddr::parse("2001:db8::1").expect("ip v6");
        assert!(v6.is_v6());
        assert_eq!(format!("{v6}"), "2001:db8::1");
        assert!(IpAddr::parse("::1").unwrap().is_loopback());
        assert!(IpAddr::parse("127.0.0.1").unwrap().is_loopback());
    }

    #[test]
    fn ipv6_udp_tcp_and_ndp_rs_ra_codecs() {
        use crate::proto::{TCP_ACK, TCP_SYN};

        let src = parse_ipv6_addr("2001:db8::10").unwrap();
        let dst = parse_ipv6_addr("2001:db8::20").unwrap();

        // UDP over IPv6 roundtrip + mandatory non-zero checksum (RFC 8200 §8.1).
        let udp = encode_udp_v6(src, dst, 40000, 5353, b"hello-v6-udp");
        let (uhdr, upl) = parse_udp_v6(src, dst, &udp).expect("parse udp v6");
        assert_eq!(uhdr.src_port, 40000);
        assert_eq!(uhdr.dst_port, 5353);
        assert_eq!(upl, b"hello-v6-udp");
        assert_ne!(uhdr.checksum, 0);

        let mut zero_csum = udp.clone();
        zero_csum[6] = 0;
        zero_csum[7] = 0;
        assert!(parse_udp_v6(src, dst, &zero_csum).is_none());

        // TCP over IPv6 roundtrip + pseudo-header validation.
        let tcp = encode_tcp_v6(src, dst, 50000, 443, 1000, 2000, TCP_SYN | TCP_ACK, 32768, b"ok");
        let (thdr, tpl) = parse_tcp_v6(src, dst, &tcp).expect("parse tcp v6");
        assert_eq!(thdr.src_port, 50000);
        assert_eq!(thdr.dst_port, 443);
        assert_eq!(thdr.seq, 1000);
        assert_eq!(thdr.ack, 2000);
        assert_eq!(tpl, b"ok");
        assert!(parse_tcp_v6(src, Ipv6Addr::LOOPBACK, &tcp).is_none());

        // NDP Router Solicitation & Router Advertisement roundtrip.
        let host_mac = [0x52, 0x54, 0x00, 0x01, 0x02, 0x03];
        let rtr_mac = [0x52, 0x54, 0x00, 0xFE, 0xFE, 0x01];
        let host_ll = Ipv6Addr::from_eui64_link_local(host_mac);
        let rtr_ll = Ipv6Addr::from_eui64_link_local(rtr_mac);

        let rs_bytes = encode_router_solicitation(host_ll, Ipv6Addr::ALL_ROUTERS_MULTICAST, Some(host_mac));
        let rs = parse_router_solicitation(host_ll, Ipv6Addr::ALL_ROUTERS_MULTICAST, &rs_bytes)
            .expect("parse RS");
        assert_eq!(rs.source_mac, Some(host_mac));

        let ra_in = RouterAdvertisement {
            cur_hop_limit: 64,
            managed_flag: false,
            other_flag: true,
            router_lifetime: 1800,
            reachable_time: 0,
            retrans_timer: 0,
            source_mac: Some(rtr_mac),
            prefix_info: Some(NdpPrefixInfo {
                prefix_len: 64,
                on_link: true,
                autonomous: true,
                valid_lifetime: 86400,
                preferred_lifetime: 14400,
                prefix: parse_ipv6_addr("2001:db8:cafe::").unwrap(),
            }),
        };
        let ra_bytes = encode_router_advertisement(rtr_ll, Ipv6Addr::ALL_NODES_MULTICAST, &ra_in);
        let ra_out = parse_router_advertisement(rtr_ll, Ipv6Addr::ALL_NODES_MULTICAST, &ra_bytes)
            .expect("parse RA");
        assert_eq!(ra_out, ra_in);
    }
}
