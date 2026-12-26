//! Zero-dependency `#![no_std]` + `alloc` IPv6 packet framing (RFC 8200),
//! ICMPv6 Echo Request/Reply (RFC 4443), and NDP Neighbor Solicitation /
//! Neighbor Advertisement (RFC 4861) codecs.

use alloc::vec::Vec;
use core::fmt;

use crate::proto::{checksum_add, checksum_finalize};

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

/// NDP Neighbor Solicitation ICMPv6 type (RFC 4861 §4.3).
pub const ICMPV6_NEIGHBOR_SOLICITATION: u8 = 135;
/// NDP Neighbor Advertisement ICMPv6 type (RFC 4861 §4.4).
pub const ICMPV6_NEIGHBOR_ADVERTISEMENT: u8 = 136;

/// Fixed NDP NS/NA header length in bytes (before any TLV options).
pub const NDP_HEADER_LEN: usize = 24;
/// NDP Option Type 1: Source Link-Layer Address (RFC 4861 §4.6.1).
pub const NDP_OPT_SOURCE_LINK_LAYER: u8 = 1;
/// NDP Option Type 2: Target Link-Layer Address (RFC 4861 §4.6.1).
pub const NDP_OPT_TARGET_LINK_LAYER: u8 = 2;

/// NDP Neighbor Advertisement flag: Router (`R`).
pub const NDP_NA_FLAG_ROUTER: u32 = 0x8000_0000;
/// NDP Neighbor Advertisement flag: Solicited (`S`).
pub const NDP_NA_FLAG_SOLICITED: u32 = 0x4000_0000;
/// NDP Neighbor Advertisement flag: Override (`O`).
pub const NDP_NA_FLAG_OVERRIDE: u32 = 0x2000_0000;

/// 128-bit IPv6 address (RFC 4291).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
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
}
