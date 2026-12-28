//! Zero-dependency `#![no_std]` + `alloc` wire-format codecs and RFC 1071 checksums
//! for Ethernet II, ARP, IPv4, ICMP Echo, UDP, and TCP.

use alloc::vec::Vec;
use core::fmt;

/// Broadcast Ethernet MAC address (`ff:ff:ff:ff:ff:ff`).
pub const MAC_BROADCAST: [u8; 6] = [0xFF; 6];

/// Ethernet II header length in bytes.
pub const ETH_HEADER_LEN: usize = 14;
/// EtherType for Address Resolution Protocol (ARP).
pub const ETH_ARP: u16 = 0x0806;
/// EtherType for Internet Protocol version 4 (IPv4).
pub const ETH_IPV4: u16 = 0x0800;

/// ARP packet payload length in bytes (Ethernet + IPv4).
pub const ARP_LEN: usize = 28;
pub const ARP_HTYPE_ETH: u16 = 1;
pub const ARP_OP_REQUEST: u16 = 1;
pub const ARP_OP_REPLY: u16 = 2;

/// Minimum IPv4 header length in bytes (without options).
pub const IPV4_HEADER_LEN: usize = 20;
pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;

/// ICMP Echo header length in bytes.
pub const ICMP_HEADER_LEN: usize = 8;
pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_ECHO_REQUEST: u8 = 8;

/// UDP header length in bytes.
pub const UDP_HEADER_LEN: usize = 8;

/// Minimum TCP header length in bytes (without options).
pub const TCP_HEADER_LEN: usize = 20;
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// IPv4 address (`a.b.c.d`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ipv4Addr(pub [u8; 4]);

impl Ipv4Addr {
    pub const UNSPECIFIED: Self = Self([0, 0, 0, 0]);
    pub const BROADCAST: Self = Self([255, 255, 255, 255]);
    pub const LOOPBACK: Self = Self([127, 0, 0, 1]);
    pub const LOCALHOST: Self = Self::LOOPBACK;

    /// Default QEMU user-mode (SLIRP) guest IP address (`10.0.2.15`).
    pub const QEMU_GUEST: Self = Self([10, 0, 2, 15]);
    /// Default QEMU user-mode (SLIRP) gateway IP address (`10.0.2.2`).
    pub const QEMU_GATEWAY: Self = Self([10, 0, 2, 2]);
    /// Default QEMU user-mode (SLIRP) DNS forwarder IP address (`10.0.2.3`).
    pub const QEMU_DNS: Self = Self([10, 0, 2, 3]);

    #[inline]
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }

    #[inline]
    pub const fn octets(self) -> [u8; 4] {
        self.0
    }

    #[inline]
    pub const fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        Self(v.to_be_bytes())
    }

    /// Parses a dotted-quad IPv4 string such as `"10.0.2.2"`.
    pub fn parse(s: &str) -> Option<Self> {
        let mut octets = [0u8; 4];
        let mut count = 0usize;
        for part in s.split('.') {
            if count >= 4 || part.is_empty() || part.len() > 3 {
                return None;
            }
            let mut val: u16 = 0;
            for b in part.bytes() {
                if !b.is_ascii_digit() {
                    return None;
                }
                val = val * 10 + (b - b'0') as u16;
            }
            if val > 255 {
                return None;
            }
            octets[count] = val as u8;
            count += 1;
        }
        if count == 4 {
            Some(Self(octets))
        } else {
            None
        }
    }

    /// Returns `true` if `self` and `other` share the same subnet under `mask`.
    #[inline]
    pub const fn same_subnet(self, other: Self, mask: Self) -> bool {
        (self.to_u32() & mask.to_u32()) == (other.to_u32() & mask.to_u32())
    }
}

impl fmt::Display for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

/// Dual-stack IP address (IPv4 or IPv6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpAddr {
    /// 32-bit IPv4 address in network byte order.
    V4([u8; 4]),
    /// 128-bit IPv6 address in network byte order.
    V6([u8; 16]),
}

impl IpAddr {
    /// Constructs an [`IpAddr::V4`] from an [`Ipv4Addr`].
    #[inline]
    pub const fn v4(addr: Ipv4Addr) -> Self {
        Self::V4(addr.0)
    }

    /// Constructs an [`IpAddr::V6`] from an [`crate::ipv6::Ipv6Addr`].
    #[inline]
    pub const fn v6(addr: crate::ipv6::Ipv6Addr) -> Self {
        Self::V6(addr.0)
    }

    /// Returns the inner [`Ipv4Addr`] if this is [`IpAddr::V4`].
    #[inline]
    pub const fn as_v4(self) -> Option<Ipv4Addr> {
        match self {
            Self::V4(b) => Some(Ipv4Addr(b)),
            Self::V6(_) => None,
        }
    }

    /// Returns the inner [`crate::ipv6::Ipv6Addr`] if this is [`IpAddr::V6`].
    #[inline]
    pub const fn as_v6(self) -> Option<crate::ipv6::Ipv6Addr> {
        match self {
            Self::V4(_) => None,
            Self::V6(b) => Some(crate::ipv6::Ipv6Addr(b)),
        }
    }

    /// Returns `true` if this is an IPv4 address.
    #[inline]
    pub const fn is_v4(self) -> bool {
        matches!(self, Self::V4(_))
    }

    /// Returns `true` if this is an IPv6 address.
    #[inline]
    pub const fn is_v6(self) -> bool {
        matches!(self, Self::V6(_))
    }

    /// Returns `true` if this address is `127.0.0.1` or `::1`.
    #[inline]
    pub const fn is_loopback(self) -> bool {
        match self {
            Self::V4(b) => b[0] == 127 && b[1] == 0 && b[2] == 0 && b[3] == 1,
            Self::V6(b) => crate::ipv6::Ipv6Addr(b).is_loopback(),
        }
    }

    /// Returns `true` if this address is `0.0.0.0` or `::`.
    #[inline]
    pub const fn is_unspecified(self) -> bool {
        match self {
            Self::V4(b) => b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0,
            Self::V6(b) => crate::ipv6::Ipv6Addr(b).is_unspecified(),
        }
    }

    /// Parses either a dotted-quad IPv4 literal or an RFC 4291/5952 IPv6 literal.
    pub fn parse(s: &str) -> Option<Self> {
        if let Some(v4) = Ipv4Addr::parse(s) {
            return Some(Self::V4(v4.0));
        }
        if let Some(v6) = crate::ipv6::Ipv6Addr::parse(s) {
            return Some(Self::V6(v6.0));
        }
        None
    }
}

impl From<Ipv4Addr> for IpAddr {
    #[inline]
    fn from(addr: Ipv4Addr) -> Self {
        Self::V4(addr.0)
    }
}

impl From<crate::ipv6::Ipv6Addr> for IpAddr {
    #[inline]
    fn from(addr: crate::ipv6::Ipv6Addr) -> Self {
        Self::V6(addr.0)
    }
}

impl fmt::Display for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4(b) => write!(f, "{}", Ipv4Addr(b)),
            Self::V6(b) => write!(f, "{}", crate::ipv6::Ipv6Addr(b)),
        }
    }
}

/// Static IPv4 interface configuration (defaults to QEMU SLIRP `10.0.2.15/24 gw 10.0.2.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetConfig {
    pub ip: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub gateway: Ipv4Addr,
}

impl NetConfig {
    /// Default QEMU SLIRP configuration (`10.0.2.15 / 255.255.255.0 / 10.0.2.2`).
    pub const fn qemu_slirp() -> Self {
        Self {
            ip: Ipv4Addr::QEMU_GUEST,
            mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Ipv4Addr::QEMU_GATEWAY,
        }
    }

    /// Returns the Layer-2 next-hop IPv4 address for reaching `dst`
    /// (`dst` directly if on-subnet, otherwise `self.gateway`).
    #[inline]
    pub const fn next_hop(&self, dst: Ipv4Addr) -> Ipv4Addr {
        if self.ip.same_subnet(dst, self.mask) {
            dst
        } else {
            self.gateway
        }
    }
}

impl Default for NetConfig {
    fn default() -> Self {
        Self::qemu_slirp()
    }
}

/// Accumulates big-endian 16-bit one's-complement words into `acc` (RFC 1071) using
/// 64-bit word accumulation (~4x faster than 16-bit scalar loops across all 64-bit arches).
#[inline]
pub fn checksum_add(acc: u32, data: &[u8]) -> u32 {
    let mut sum: u64 = acc as u64;
    let (chunks8, rem8) = data.as_chunks::<8>();
    for chunk in chunks8 {
        let w = u64::from_be_bytes(*chunk);
        let (next, carry) = sum.overflowing_add(w);
        sum = next.wrapping_add(carry as u64);
    }
    // Fold 64-bit sum into <= 32 bits before accumulating the <8-byte tail in u64,
    // then fold carries again so no 32-bit wraparound can drop a carry bit.
    sum = (sum & 0xFFFF_FFFF) + (sum >> 32);
    sum = (sum & 0xFFFF_FFFF) + (sum >> 32);
    let (chunks2, rem2) = rem8.as_chunks::<2>();
    for &[hi, lo] in chunks2 {
        sum += u16::from_be_bytes([hi, lo]) as u64;
    }
    if let [last] = rem2 {
        sum += (*last as u64) << 8;
    }
    sum = (sum & 0xFFFF_FFFF) + (sum >> 32);
    ((sum & 0xFFFF_FFFF) + (sum >> 32)) as u32
}

/// Folds carry bits and returns the one's-complement 16-bit checksum (RFC 1071).
#[inline]
pub fn checksum_finalize(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !(acc as u16)
}

/// Computes the un-inverted 16-bit one's-complement sum of the IPv4 pseudo-header
/// (placed in the TCP/UDP checksum field when using VirtIO `VIRTIO_NET_HDR_F_NEEDS_CSUM`).
#[inline]
pub fn transport_pseudo_sum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment_len: u16) -> u16 {
    let len_bytes = segment_len.to_be_bytes();
    let pseudo = [
        src.0[0],
        src.0[1],
        src.0[2],
        src.0[3],
        dst.0[0],
        dst.0[1],
        dst.0[2],
        dst.0[3],
        0,
        proto,
        len_bytes[0],
        len_bytes[1],
    ];
    let mut acc = checksum_add(0, &pseudo);
    while (acc >> 16) != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    acc as u16
}

/// Computes the standard RFC 1071 Internet checksum over `data`.
#[inline]
pub fn checksum16(data: &[u8]) -> u16 {
    checksum_finalize(checksum_add(0, data))
}

/// Computes the IPv4 pseudo-header + transport segment checksum (UDP/TCP).
pub fn transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let len_bytes = (segment.len() as u16).to_be_bytes();
    let pseudo = [
        src.0[0],
        src.0[1],
        src.0[2],
        src.0[3],
        dst.0[0],
        dst.0[1],
        dst.0[2],
        dst.0[3],
        0,
        proto,
        len_bytes[0],
        len_bytes[1],
    ];
    let acc = checksum_add(0, &pseudo);
    checksum_finalize(checksum_add(acc, segment))
}

/// Decoded Ethernet II frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthHeader {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub ethertype: u16,
}

impl EthHeader {
    /// Parses an Ethernet II header and returns `(header, payload)`.
    pub fn parse(frame: &[u8]) -> Option<(Self, &[u8])> {
        if frame.len() < ETH_HEADER_LEN {
            return None;
        }
        let mut dst = [0u8; 6];
        let mut src = [0u8; 6];
        dst.copy_from_slice(&frame[0..6]);
        src.copy_from_slice(&frame[6..12]);
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        Some((Self { dst, src, ethertype }, &frame[ETH_HEADER_LEN..]))
    }
}

/// Encodes an Ethernet II frame (`dst`, `src`, `ethertype`, `payload`).
pub fn encode_eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ETH_HEADER_LEN + payload.len());
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Ethernet/IPv4 ARP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub oper: u16,
    pub sha: [u8; 6],
    pub spa: Ipv4Addr,
    pub tha: [u8; 6],
    pub tpa: Ipv4Addr,
}

impl ArpPacket {
    /// Encodes this ARP packet into its 28-byte wire representation.
    pub fn encode(&self) -> [u8; ARP_LEN] {
        let mut buf = [0u8; ARP_LEN];
        buf[0..2].copy_from_slice(&ARP_HTYPE_ETH.to_be_bytes());
        buf[2..4].copy_from_slice(&ETH_IPV4.to_be_bytes());
        buf[4] = 6;
        buf[5] = 4;
        buf[6..8].copy_from_slice(&self.oper.to_be_bytes());
        buf[8..14].copy_from_slice(&self.sha);
        buf[14..18].copy_from_slice(&self.spa.0);
        buf[18..24].copy_from_slice(&self.tha);
        buf[24..28].copy_from_slice(&self.tpa.0);
        buf
    }

    /// Parses an Ethernet/IPv4 ARP packet from wire bytes.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < ARP_LEN {
            return None;
        }
        let htype = u16::from_be_bytes([data[0], data[1]]);
        let ptype = u16::from_be_bytes([data[2], data[3]]);
        if htype != ARP_HTYPE_ETH || ptype != ETH_IPV4 || data[4] != 6 || data[5] != 4 {
            return None;
        }
        let oper = u16::from_be_bytes([data[6], data[7]]);
        let mut sha = [0u8; 6];
        let mut tha = [0u8; 6];
        sha.copy_from_slice(&data[8..14]);
        tha.copy_from_slice(&data[18..24]);
        let spa = Ipv4Addr([data[14], data[15], data[16], data[17]]);
        let tpa = Ipv4Addr([data[24], data[25], data[26], data[27]]);
        Some(Self {
            oper,
            sha,
            spa,
            tha,
            tpa,
        })
    }
}

/// Decoded IPv4 packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Header {
    pub ihl: u8,
    pub total_len: u16,
    pub identification: u16,
    pub flags_frag: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

/// Encodes an IPv4 packet (20-byte header with valid RFC 1071 checksum + `payload`).
pub fn encode_ipv4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    identification: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (IPV4_HEADER_LEN + payload.len()) as u16;
    let mut hdr = [0u8; IPV4_HEADER_LEN];
    hdr[0] = 0x45; // Version 4, IHL 5 (20 bytes)
    hdr[1] = 0x00; // DSCP / ECN
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[4..6].copy_from_slice(&identification.to_be_bytes());
    hdr[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    hdr[8] = 64; // TTL
    hdr[9] = protocol;
    hdr[12..16].copy_from_slice(&src.0);
    hdr[16..20].copy_from_slice(&dst.0);
    let csum = checksum16(&hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut out = Vec::with_capacity(IPV4_HEADER_LEN + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    out
}

/// Parses and checksum-validates an IPv4 packet, returning `(header, payload)`.
pub fn parse_ipv4(data: &[u8]) -> Option<(Ipv4Header, &[u8])> {
    if data.len() < IPV4_HEADER_LEN {
        return None;
    }
    let version = data[0] >> 4;
    let ihl = data[0] & 0x0F;
    let hdr_len = (ihl as usize) * 4;
    if version != 4 || hdr_len < IPV4_HEADER_LEN || data.len() < hdr_len {
        return None;
    }
    let total_len = u16::from_be_bytes([data[2], data[3]]);
    if (total_len as usize) < hdr_len || data.len() < total_len as usize {
        return None;
    }
    if checksum16(&data[..hdr_len]) != 0 {
        return None;
    }
    let hdr = Ipv4Header {
        ihl,
        total_len,
        identification: u16::from_be_bytes([data[4], data[5]]),
        flags_frag: u16::from_be_bytes([data[6], data[7]]),
        ttl: data[8],
        protocol: data[9],
        checksum: u16::from_be_bytes([data[10], data[11]]),
        src: Ipv4Addr([data[12], data[13], data[14], data[15]]),
        dst: Ipv4Addr([data[16], data[17], data[18], data[19]]),
    };
    Some((hdr, &data[hdr_len..total_len as usize]))
}

/// Decoded ICMP Echo Request/Reply header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpEcho {
    pub icmp_type: u8,
    pub code: u8,
    pub id: u16,
    pub seq: u16,
}

/// Encodes an ICMP Echo Request (`type=8`) or Echo Reply (`type=0`) message.
pub fn encode_icmp_echo(icmp_type: u8, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ICMP_HEADER_LEN + payload.len());
    buf.push(icmp_type);
    buf.push(0); // code
    buf.extend_from_slice(&[0, 0]); // checksum placeholder
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(payload);
    let csum = checksum16(&buf);
    buf[2..4].copy_from_slice(&csum.to_be_bytes());
    buf
}

/// Parses and checksum-validates an ICMP Echo message, returning `(header, payload)`.
pub fn parse_icmp_echo(data: &[u8]) -> Option<(IcmpEcho, &[u8])> {
    if data.len() < ICMP_HEADER_LEN {
        return None;
    }
    if checksum16(data) != 0 {
        return None;
    }
    let hdr = IcmpEcho {
        icmp_type: data[0],
        code: data[1],
        id: u16::from_be_bytes([data[4], data[5]]),
        seq: u16::from_be_bytes([data[6], data[7]]),
    };
    Some((hdr, &data[ICMP_HEADER_LEN..]))
}

/// Decoded UDP datagram header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
}

/// Encodes a UDP datagram with IPv4 pseudo-header checksum.
pub fn encode_udp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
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
    let csum = transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, &buf);
    let wire_csum = if csum == 0 { 0xFFFF } else { csum };
    buf[6..8].copy_from_slice(&wire_csum.to_be_bytes());
    buf
}

/// Parses and validates a UDP datagram, returning `(header, payload)`.
pub fn parse_udp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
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
    if checksum != 0 && transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, slice) != 0 {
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

/// Decoded TCP segment header (including RFC 7323 Window Scale & MSS options when present).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
}

/// Encodes a TCP segment (20-byte header + `payload`) with IPv4 pseudo-header checksum.
#[allow(clippy::too_many_arguments)]
pub fn encode_tcp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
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
    buf.push(5 << 4); // data_offset = 5 (20 bytes)
    buf.push(flags);
    buf.extend_from_slice(&window.to_be_bytes());
    buf.extend_from_slice(&[0, 0]); // checksum placeholder
    buf.extend_from_slice(&[0, 0]); // urgent pointer
    buf.extend_from_slice(payload);
    let csum = transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, &buf);
    buf[16..18].copy_from_slice(&csum.to_be_bytes());
    buf
}

/// Parses and checksum-validates a TCP segment, returning `(header, payload)`.
pub fn parse_tcp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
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
    if transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, data) != 0 {
        return None;
    }
    let mut mss = None;
    let mut wscale = None;
    let mut opt_i = TCP_HEADER_LEN;
    while opt_i < hdr_len {
        match data[opt_i] {
            0 => break, // EOL
            1 => opt_i += 1, // NOP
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
