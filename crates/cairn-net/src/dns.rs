//! Zero-dependency `#![no_std]` + `alloc` RFC 1035 DNS client codec over UDP port 53.
//!
//! Encodes standard recursive `A` (`IN`) queries and parses DNS responses with full
//! RFC 1035 §4.1.4 name-compression pointer support (`0xC0`) guarded against out-of-bounds
//! and cyclic pointers, skipping `CNAME` and other non-`A` resource records cleanly.

use alloc::vec::Vec;

use cairn_abi::errno;

use crate::ipv6::Ipv6Addr;
use crate::proto::Ipv4Addr;

/// Standard DNS UDP/TCP service port (RFC 1035).
pub const DNS_PORT: u16 = 53;

/// Fixed DNS message header size in bytes (RFC 1035 §4.1.1).
pub const DNS_HEADER_LEN: usize = 12;

/// Default QEMU SLIRP DNS forwarder (`10.0.2.3`).
pub const DEFAULT_DNS_SERVER: Ipv4Addr = Ipv4Addr::QEMU_DNS;

/// DNS header flag: Query/Response bit (`1` = response).
pub const DNS_FLAG_QR: u16 = 0x8000;
/// DNS header flag: Truncated message bit.
pub const DNS_FLAG_TC: u16 = 0x0200;
/// DNS header flag: Recursion Desired bit.
pub const DNS_FLAG_RD: u16 = 0x0100;
/// DNS header mask for the 4-bit response code (`RCODE`).
pub const DNS_RCODE_MASK: u16 = 0x000F;

/// DNS RR type: IPv4 host address (`A`, RFC 1035).
pub const DNS_TYPE_A: u16 = 1;
/// DNS RR type: Canonical name alias (`CNAME`, RFC 1035).
pub const DNS_TYPE_CNAME: u16 = 5;
/// DNS RR type: IPv6 host address (`AAAA`, RFC 3596).
pub const DNS_TYPE_AAAA: u16 = 28;
/// DNS RR class: Internet (`IN`).
pub const DNS_CLASS_IN: u16 = 1;

/// Dual-stack DNS address answer record (`A` or `AAAA`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsRecord {
    /// IPv4 address (`TYPE = A`, 4 bytes).
    A(Ipv4Addr),
    /// IPv6 address (`TYPE = AAAA`, 16 bytes).
    Aaaa(Ipv6Addr),
}

/// Maximum valid DNS hostname length in textual form (RFC 1035 §2.3.4).
pub const MAX_DNS_NAME_LEN: usize = 253;
/// Maximum valid single DNS label length in bytes (RFC 1035 §2.3.4).
pub const MAX_DNS_LABEL_LEN: usize = 63;

const MAX_COMPRESSION_JUMPS: usize = 32;
const MAX_WIRE_NAME_LEN: usize = 255;

/// Encodes an RFC 1035 DNS standard recursive query (`RD = 1`, `QCLASS = IN(1)`) with
/// explicit `qtype` (e.g. [`DNS_TYPE_A`] or [`DNS_TYPE_AAAA`]).
pub fn encode_dns_query_type(id: u16, hostname: &str, qtype: u16) -> Result<Vec<u8>, i64> {
    let trimmed = hostname.strip_suffix('.').unwrap_or(hostname);
    if trimmed.is_empty() || trimmed.len() > MAX_DNS_NAME_LEN {
        return Err(errno::ERR_INVAL);
    }

    // Reserve header (12) + wire name (len + 2) + QTYPE (2) + QCLASS (2).
    let mut pkt = Vec::with_capacity(DNS_HEADER_LEN + trimmed.len() + 6);

    // 12-byte RFC 1035 header.
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&DNS_FLAG_RD.to_be_bytes()); // standard query, RD = 1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    // QNAME labels.
    let mut wire_len = 0usize;
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
            return Err(errno::ERR_INVAL);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'.' && b != b'/')
        {
            return Err(errno::ERR_INVAL);
        }
        wire_len += 1 + label.len();
        if wire_len + 1 > MAX_WIRE_NAME_LEN {
            return Err(errno::ERR_INVAL);
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label terminator.

    // QTYPE, QCLASS = IN (1).
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    Ok(pkt)
}

/// Encodes an RFC 1035 DNS standard recursive query (`RD = 1`, `QTYPE = A(1)`, `QCLASS = IN(1)`)
/// for `hostname` with transaction identifier `id`.
pub fn encode_dns_query(id: u16, hostname: &str) -> Result<Vec<u8>, i64> {
    encode_dns_query_type(id, hostname, DNS_TYPE_A)
}

/// Encodes an RFC 3596 DNS standard recursive `AAAA` query (`RD = 1`, `QTYPE = AAAA(28)`,
/// `QCLASS = IN(1)`) for `hostname` with transaction identifier `id`.
pub fn encode_dns_aaaa_query(id: u16, hostname: &str) -> Result<Vec<u8>, i64> {
    encode_dns_query_type(id, hostname, DNS_TYPE_AAAA)
}

/// Validates and skips an RFC 1035 domain name starting at `start_offset` in `pkt`,
/// returning the byte offset immediately following the name in the wire stream.
///
/// Follows `0xC0` compression pointers solely to verify bounds, label syntax, total
/// expanded wire length (`<= 255`), and acyclicity (rejecting self-loops and pointer cycles).
fn skip_dns_name(pkt: &[u8], start_offset: usize) -> Result<usize, i64> {
    if start_offset >= pkt.len() {
        return Err(errno::ERR_INVAL);
    }

    let mut cur = start_offset;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut visited = [0usize; MAX_COMPRESSION_JUMPS];
    let mut total_wire = 0usize;

    loop {
        if cur >= pkt.len() {
            return Err(errno::ERR_INVAL);
        }
        let tag = pkt[cur];

        if tag == 0 {
            total_wire += 1;
            if total_wire > MAX_WIRE_NAME_LEN {
                return Err(errno::ERR_INVAL);
            }
            return Ok(end_offset.unwrap_or(cur + 1));
        }

        let top2 = tag & 0xC0;
        if top2 == 0xC0 {
            // Compression pointer: 2 bytes carrying a 14-bit offset from byte 0 of `pkt`.
            if cur + 1 >= pkt.len() {
                return Err(errno::ERR_INVAL);
            }
            let ptr = (((tag & 0x3F) as usize) << 8) | (pkt[cur + 1] as usize);
            if ptr >= pkt.len() || ptr == cur {
                return Err(errno::ERR_INVAL);
            }
            if jumps >= MAX_COMPRESSION_JUMPS {
                return Err(errno::ERR_INVAL);
            }
            // Reject any previously visited jump source or target (cycle protection).
            for &seen in &visited[..jumps] {
                if seen == ptr || seen == cur {
                    return Err(errno::ERR_INVAL);
                }
            }
            if end_offset.is_none() {
                end_offset = Some(cur + 2);
            }
            visited[jumps] = cur;
            jumps += 1;
            cur = ptr;
        } else if top2 == 0x00 {
            // Standard uncompressed label (1..=63 bytes).
            let label_len = tag as usize;
            if label_len > MAX_DNS_LABEL_LEN {
                return Err(errno::ERR_INVAL);
            }
            let next = cur
                .checked_add(1)
                .and_then(|v| v.checked_add(label_len))
                .ok_or(errno::ERR_INVAL)?;
            if next > pkt.len() {
                return Err(errno::ERR_INVAL);
            }
            total_wire += 1 + label_len;
            if total_wire >= MAX_WIRE_NAME_LEN {
                return Err(errno::ERR_INVAL);
            }
            cur = next;
        } else {
            // Reserved label type bits (`0x40` or `0x80`).
            return Err(errno::ERR_INVAL);
        }
    }
}

/// Parses an RFC 1035 / RFC 3596 DNS response packet `pkt` matching `expected_id` and
/// returns all IPv4 (`A`) and IPv6 (`AAAA`) answer records in wire order.
pub fn parse_dns_records(pkt: &[u8], expected_id: u16) -> Result<Vec<DnsRecord>, i64> {
    if pkt.len() < DNS_HEADER_LEN {
        return Err(errno::ERR_INVAL);
    }

    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    if id != expected_id {
        return Err(errno::ERR_INVAL);
    }
    if (flags & DNS_FLAG_QR) == 0 {
        return Err(errno::ERR_INVAL);
    }
    if (flags & DNS_RCODE_MASK) != 0 {
        return Err(errno::ERR_INVAL);
    }

    let mut pos = DNS_HEADER_LEN;

    // Skip Question section entries.
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos.checked_add(4).is_none_or(|end| end > pkt.len()) {
            return Err(errno::ERR_INVAL);
        }
        pos += 4; // QTYPE (2) + QCLASS (2)
    }

    // Parse Answer section entries.
    let mut records = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos.checked_add(10).is_none_or(|end| end > pkt.len()) {
            return Err(errno::ERR_INVAL);
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        // TTL at pos + 4..pos + 8
        let rdlength = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;

        let rdata_end = pos.checked_add(rdlength).ok_or(errno::ERR_INVAL)?;
        if rdata_end > pkt.len() {
            return Err(errno::ERR_INVAL);
        }

        if rtype == DNS_TYPE_A && rclass == DNS_CLASS_IN {
            if rdlength != 4 {
                return Err(errno::ERR_INVAL);
            }
            records.push(DnsRecord::A(Ipv4Addr::new(
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            )));
        } else if rtype == DNS_TYPE_AAAA && rclass == DNS_CLASS_IN {
            if rdlength != 16 {
                return Err(errno::ERR_INVAL);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[pos..pos + 16]);
            records.push(DnsRecord::Aaaa(Ipv6Addr(octets)));
        } else if rtype == DNS_TYPE_CNAME && rclass == DNS_CLASS_IN {
            // Validate CNAME target compression pointers so malformed aliases are rejected.
            let _ = skip_dns_name(pkt, pos)?;
        }

        pos = rdata_end;
    }

    Ok(records)
}

/// Parses an RFC 1035 DNS response packet `pkt` matching `expected_id` and returns all
/// IPv4 `A` (`IN`) answer records in wire order.
///
/// - Verifies transaction ID, `QR = 1` (response), and `RCODE = 0` (`NOERROR`).
/// - Handles RFC 1035 name compression pointers (`0xC0`) with bounds and cycle checks.
/// - Cleanly skips `CNAME`, `AAAA`, and any other non-`A` answer resource records.
pub fn parse_dns_response(pkt: &[u8], expected_id: u16) -> Result<Vec<Ipv4Addr>, i64> {
    let records = parse_dns_records(pkt, expected_id)?;
    Ok(records
        .into_iter()
        .filter_map(|r| match r {
            DnsRecord::A(ip) => Some(ip),
            DnsRecord::Aaaa(_) => None,
        })
        .collect())
}

/// Parses an RFC 3596 DNS response packet `pkt` matching `expected_id` and returns all
/// IPv6 `AAAA` (`IN`) answer records in wire order.
pub fn parse_dns_aaaa(pkt: &[u8], expected_id: u16) -> Result<Vec<Ipv6Addr>, i64> {
    let records = parse_dns_records(pkt, expected_id)?;
    Ok(records
        .into_iter()
        .filter_map(|r| match r {
            DnsRecord::Aaaa(ip) => Some(ip),
            DnsRecord::A(_) => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn encode_dns_query_valid_and_fqdn() {
        let q = encode_dns_query(0x1234, "example.com").expect("encode query");
        // 12 header + 1+7+1+3+1 name + 4 qtype/qclass = 29 bytes
        assert_eq!(q.len(), 29);
        assert_eq!(&q[0..2], &[0x12, 0x34]); // ID
        assert_eq!(&q[2..4], &[0x01, 0x00]); // RD = 1
        assert_eq!(&q[4..6], &[0x00, 0x01]); // QDCOUNT = 1
        assert_eq!(&q[6..12], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(
            &q[12..25],
            &[
                7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0
            ]
        );
        assert_eq!(&q[25..29], &[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        // Trailing dot (FQDN) encodes identically.
        let q_fqdn = encode_dns_query(0x1234, "example.com.").expect("encode fqdn");
        assert_eq!(q, q_fqdn);
    }

    #[test]
    fn encode_dns_query_rejects_invalid_names() {
        assert_eq!(encode_dns_query(1, ""), Err(errno::ERR_INVAL));
        assert_eq!(encode_dns_query(1, "."), Err(errno::ERR_INVAL));
        assert_eq!(encode_dns_query(1, ".example.com"), Err(errno::ERR_INVAL));
        assert_eq!(encode_dns_query(1, "a..b"), Err(errno::ERR_INVAL));
        assert_eq!(encode_dns_query(1, "bad host.com"), Err(errno::ERR_INVAL));

        // 64-byte label (> 63) must fail.
        let long_label = "a".repeat(64);
        assert_eq!(encode_dns_query(1, &long_label), Err(errno::ERR_INVAL));

        // Exactly 63-byte label must succeed.
        let max_label = "a".repeat(63);
        assert!(encode_dns_query(1, &max_label).is_ok());

        // > 253 total length must fail (5 * 50 + 4 dots = 254).
        let mut over_max = String::new();
        for i in 0..5 {
            if i > 0 {
                over_max.push('.');
            }
            over_max.push_str(&"x".repeat(50));
        }
        assert_eq!(over_max.len(), 254);
        assert_eq!(encode_dns_query(1, &over_max), Err(errno::ERR_INVAL));
    }

    #[test]
    fn parse_dns_response_compressed_cname_and_multi_a() {
        // Build a realistic DNS response for "www.cairn.os":
        // Question: www.cairn.os (offset 12)
        // Answer 1: 0xC00C (www.cairn.os) CNAME -> edge.0xC010 (edge.cairn.os)
        // Answer 2: pointer to edge.cairn.os A -> 93.184.216.34
        // Answer 3: pointer to edge.cairn.os A -> 93.184.216.35
        let mut pkt = Vec::new();
        // Header: ID=0xBEEF, QR=1|RD=1|RA=1 (0x8180), QD=1, AN=3, NS=0, AR=0
        pkt.extend_from_slice(&0xBEEFu16.to_be_bytes());
        pkt.extend_from_slice(&0x8180u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&3u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());

        // Offset 12: 3 "www" (12..16), Offset 16: 5 "cairn" 2 "os" 0
        let qname_off = pkt.len();
        assert_eq!(qname_off, 12);
        pkt.extend_from_slice(&[3, b'w', b'w', b'w']);
        let domain_off = pkt.len();
        assert_eq!(domain_off, 16);
        pkt.extend_from_slice(&[5, b'c', b'a', b'i', b'r', b'n', 2, b'o', b's', 0]);
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

        // Answer 1: CNAME www.cairn.os -> edge.cairn.os
        pkt.extend_from_slice(&[0xC0, qname_off as u8]);
        pkt.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes()); // TTL
        let cname_rdata_len: u16 = 1 + 4 + 2; // "edge" + 0xC010
        pkt.extend_from_slice(&cname_rdata_len.to_be_bytes());
        let cname_target_off = pkt.len();
        pkt.extend_from_slice(&[4, b'e', b'd', b'g', b'e', 0xC0, domain_off as u8]);

        // Answer 2: A record for edge.cairn.os -> 93.184.216.34
        pkt.extend_from_slice(&[0xC0, cname_target_off as u8]);
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[93, 184, 216, 34]);

        // Answer 3: A record for edge.cairn.os -> 93.184.216.35
        pkt.extend_from_slice(&[0xC0, cname_target_off as u8]);
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[93, 184, 216, 35]);

        let addrs = parse_dns_response(&pkt, 0xBEEF).expect("parse response");
        assert_eq!(
            addrs,
            vec![
                Ipv4Addr::new(93, 184, 216, 34),
                Ipv4Addr::new(93, 184, 216, 35),
            ]
        );

        // Wrong transaction ID must be rejected.
        assert_eq!(parse_dns_response(&pkt, 0x1111), Err(errno::ERR_INVAL));
    }

    #[test]
    fn parse_dns_response_rejects_truncated_nxdomain_and_pointer_loops() {
        // Too short.
        assert_eq!(parse_dns_response(&[0u8; 11], 0), Err(errno::ERR_INVAL));

        // Query packet (QR = 0) rejected as response.
        let q = encode_dns_query(0x42, "cairn.os").unwrap();
        assert_eq!(parse_dns_response(&q, 0x42), Err(errno::ERR_INVAL));

        // NXDOMAIN (RCODE = 3).
        let mut nx = q.clone();
        nx[2] = 0x81;
        nx[3] = 0x83;
        assert_eq!(parse_dns_response(&nx, 0x42), Err(errno::ERR_INVAL));

        // Self-loop compression pointer at offset 12 -> 0xC00C.
        let mut self_loop = vec![
            0x00, 0x07, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        self_loop.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_dns_response(&self_loop, 7), Err(errno::ERR_INVAL));

        // Two-node mutual compression cycle: offset 12 -> 14, offset 14 -> 12.
        let mut cycle = vec![
            0x00, 0x08, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        cycle.extend_from_slice(&[0xC0, 0x0E, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_dns_response(&cycle, 8), Err(errno::ERR_INVAL));

        // Out-of-bounds compression pointer -> 0xC0FF.
        let mut oob = vec![
            0x00, 0x09, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        oob.extend_from_slice(&[0xC0, 0xFF, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_dns_response(&oob, 9), Err(errno::ERR_INVAL));

        // Truncated answer RDATA (rdlength=4, only 2 bytes present).
        let mut trunc = vec![
            0x00, 0x0A, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        trunc.extend_from_slice(&[
            1, b'a', 0, // name
            0, 1, 0, 1, // A, IN
            0, 0, 0, 60, // TTL
            0, 4, // RDLENGTH = 4
            10, 0, // truncated!
        ]);
        assert_eq!(parse_dns_response(&trunc, 10), Err(errno::ERR_INVAL));
    }

    #[test]
    fn encode_dns_aaaa_query_and_parse_dual_records() {
        let q = encode_dns_aaaa_query(0x4321, "ipv6.cairn.os").expect("encode AAAA query");
        assert_eq!(&q[0..2], &[0x43, 0x21]);
        // QTYPE = AAAA (28 = 0x001C), QCLASS = IN (1 = 0x0001).
        assert_eq!(&q[q.len() - 4..], &[0x00, 0x1C, 0x00, 0x01]);

        let v6_a = Ipv6Addr::parse("2001:db8::1").unwrap();
        let v6_b = Ipv6Addr::parse("2001:db8::2").unwrap();

        // Build dual-stack response containing CNAME + A + 2 AAAA records.
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, NOERROR
        resp[6..8].copy_from_slice(&3u16.to_be_bytes()); // ANCOUNT = 3

        // Answer 1: A -> 203.0.113.10
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[203, 0, 113, 10]);

        // Answer 2: AAAA -> 2001:db8::1
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&v6_a.0);

        // Answer 3: AAAA -> 2001:db8::2
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&v6_b.0);

        assert_eq!(parse_dns_aaaa(&resp, 0x4321), Ok(vec![v6_a, v6_b]));
        assert_eq!(
            parse_dns_response(&resp, 0x4321),
            Ok(vec![Ipv4Addr::new(203, 0, 113, 10)])
        );
        assert_eq!(
            parse_dns_records(&resp, 0x4321),
            Ok(vec![
                DnsRecord::A(Ipv4Addr::new(203, 0, 113, 10)),
                DnsRecord::Aaaa(v6_a),
                DnsRecord::Aaaa(v6_b),
            ])
        );

        // Malformed AAAA with RDLENGTH != 16 must fail.
        let mut bad_aaaa = vec![
            0x00, 0x0B, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        bad_aaaa.extend_from_slice(&[1, b'v', 0, 0, 28, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert_eq!(parse_dns_aaaa(&bad_aaaa, 11), Err(errno::ERR_INVAL));
    }
}
