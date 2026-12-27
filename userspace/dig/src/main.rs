#![no_std]
#![no_main]

//! Cairn OS DNS lookup utility (`dig.elf`).
//!
//! Resolves `A`, `AAAA`, `ANY`, and other DNS record types via `cairn::std::net` or direct
//! RFC 1035 UDP/TCP queries to `@<server>`, printing BIND-style output or compact `+short` results.

use core::fmt::Write as _;

use cairn::abi::errno;
use cairn::prelude::*;
use cairn::std::net::{Ipv4Addr, TcpStream, UdpSocket};
use cairn::std::{env, io, net, random, time};
use cairn_net::{
    DEFAULT_DNS_SERVER, DNS_CLASS_IN, DNS_FLAG_QR, DNS_FLAG_RD, DNS_HEADER_LEN, DNS_PORT,
    DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME, Ipv6Addr, encode_dns_query_type, format_ipv6,
};

const RESET: &str = "\x1b[0m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_RED: &str = "\x1b[1;31m";
const DIM_GRAY: &str = "\x1b[90m";

const DNS_TYPE_NS: u16 = 2;
const DNS_TYPE_SOA: u16 = 6;
const DNS_TYPE_PTR: u16 = 12;
const DNS_TYPE_MX: u16 = 15;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_ANY: u16 = 255;

const DNS_FLAG_AA: u16 = 0x0400;
const DNS_FLAG_TC: u16 = 0x0200;
const DNS_FLAG_RA: u16 = 0x0080;
const DNS_RCODE_MASK: u16 = 0x000F;

const MAX_COMPRESSION_JUMPS: usize = 32;

fn print_help() {
    println!("{BOLD_CYAN}dig{RESET} — Cairn OS DNS lookup utility");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  dig [@<server>] <domain> [A|AAAA|ANY|CNAME|NS|MX|TXT|PTR|SOA] [+short] [+tcp]");
    println!();
    println!("{BOLD_WHITE}OPTIONS:{RESET}");
    println!("  @<server>                Query specific DNS server (IPv4 or hostname) via RFC 1035");
    println!("  A | AAAA | ANY | ...     Record type to query (default: A)");
    println!("  +short                   Compact output: print only answer values");
    println!("  +tcp                     Use TCP transport (RFC 1035 §4.2.2) instead of UDP");
    println!("  -h, --help               Show this help message");
}

fn parse_qtype(s: &str) -> Option<u16> {
    if s.eq_ignore_ascii_case("A") {
        Some(DNS_TYPE_A)
    } else if s.eq_ignore_ascii_case("AAAA") {
        Some(DNS_TYPE_AAAA)
    } else if s.eq_ignore_ascii_case("ANY") {
        Some(DNS_TYPE_ANY)
    } else if s.eq_ignore_ascii_case("CNAME") {
        Some(DNS_TYPE_CNAME)
    } else if s.eq_ignore_ascii_case("NS") {
        Some(DNS_TYPE_NS)
    } else if s.eq_ignore_ascii_case("MX") {
        Some(DNS_TYPE_MX)
    } else if s.eq_ignore_ascii_case("TXT") {
        Some(DNS_TYPE_TXT)
    } else if s.eq_ignore_ascii_case("PTR") {
        Some(DNS_TYPE_PTR)
    } else if s.eq_ignore_ascii_case("SOA") {
        Some(DNS_TYPE_SOA)
    } else {
        None
    }
}

fn qtype_name(qtype: u16) -> &'static str {
    match qtype {
        DNS_TYPE_A => "A",
        DNS_TYPE_NS => "NS",
        DNS_TYPE_CNAME => "CNAME",
        DNS_TYPE_SOA => "SOA",
        DNS_TYPE_PTR => "PTR",
        DNS_TYPE_MX => "MX",
        DNS_TYPE_TXT => "TXT",
        DNS_TYPE_AAAA => "AAAA",
        DNS_TYPE_ANY => "ANY",
        _ => "TYPE?",
    }
}

fn rcode_name(rcode: u16) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "UNKNOWN",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AnswerRecord {
    name: String,
    ttl: u32,
    rtype: u16,
    rdata: String,
}

#[derive(Debug)]
struct DnsReply {
    id: u16,
    flags: u16,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
    answers: Vec<AnswerRecord>,
    wire_len: usize,
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Result<(String, usize)> {
    if start >= pkt.len() {
        return Err(Error::Errno(errno::ERR_INVAL));
    }
    let mut cur = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut visited = [0usize; MAX_COMPRESSION_JUMPS];
    let mut labels: Vec<String> = Vec::new();
    let mut total_wire = 0usize;

    loop {
        if cur >= pkt.len() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        let tag = pkt[cur];
        if tag == 0 {
            let next = end_offset.unwrap_or(cur + 1);
            let fqdn = if labels.is_empty() {
                String::from(".")
            } else {
                let mut s = labels.join(".");
                s.push('.');
                s
            };
            return Ok((fqdn, next));
        }

        let top2 = tag & 0xC0;
        if top2 == 0xC0 {
            if cur + 1 >= pkt.len() {
                return Err(Error::Errno(errno::ERR_INVAL));
            }
            let ptr = (((tag & 0x3F) as usize) << 8) | (pkt[cur + 1] as usize);
            if ptr >= pkt.len() || ptr == cur || jumps >= MAX_COMPRESSION_JUMPS {
                return Err(Error::Errno(errno::ERR_INVAL));
            }
            for &seen in &visited[..jumps] {
                if seen == ptr || seen == cur {
                    return Err(Error::Errno(errno::ERR_INVAL));
                }
            }
            if end_offset.is_none() {
                end_offset = Some(cur + 2);
            }
            visited[jumps] = cur;
            jumps += 1;
            cur = ptr;
        } else if top2 == 0x00 {
            let len = tag as usize;
            let next = cur
                .checked_add(1)
                .and_then(|v| v.checked_add(len))
                .ok_or(Error::Errno(errno::ERR_INVAL))?;
            if next > pkt.len() {
                return Err(Error::Errno(errno::ERR_INVAL));
            }
            total_wire += 1 + len;
            if total_wire > 255 {
                return Err(Error::Errno(errno::ERR_INVAL));
            }
            let label = core::str::from_utf8(&pkt[cur + 1..next]).unwrap_or("?");
            labels.push(String::from(label));
            cur = next;
        } else {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
    }
}

fn format_rdata(pkt: &[u8], rtype: u16, pos: usize, rdlen: usize) -> String {
    let slice = &pkt[pos..pos + rdlen];
    match rtype {
        DNS_TYPE_A if rdlen == 4 => format!("{}.{}.{}.{}", slice[0], slice[1], slice[2], slice[3]),
        DNS_TYPE_AAAA if rdlen == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(slice);
            format_ipv6(Ipv6Addr(octets))
        }
        DNS_TYPE_CNAME | DNS_TYPE_NS | DNS_TYPE_PTR => decode_dns_name(pkt, pos)
            .map(|(n, _)| n)
            .unwrap_or_else(|_| String::from("<invalid-name>")),
        DNS_TYPE_MX if rdlen >= 3 => {
            let pref = u16::from_be_bytes([slice[0], slice[1]]);
            let target = decode_dns_name(pkt, pos + 2)
                .map(|(n, _)| n)
                .unwrap_or_else(|_| String::from("<invalid-name>"));
            format!("{pref} {target}")
        }
        DNS_TYPE_TXT => {
            let mut out = String::new();
            let mut idx = 0;
            while idx < slice.len() {
                let len = slice[idx] as usize;
                idx += 1;
                let end = (idx + len).min(slice.len());
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push('"');
                for &b in &slice[idx..end] {
                    if (0x20..=0x7E).contains(&b) && b != b'"' {
                        out.push(b as char);
                    } else {
                        let _ = write!(out, "\\{b:03}");
                    }
                }
                out.push('"');
                idx = end;
            }
            out
        }
        DNS_TYPE_SOA => {
            if let Ok((mname, p1)) = decode_dns_name(pkt, pos)
                && let Ok((rname, p2)) = decode_dns_name(pkt, p1)
                && p2 + 20 <= pos + rdlen
            {
                let serial = u32::from_be_bytes([pkt[p2], pkt[p2 + 1], pkt[p2 + 2], pkt[p2 + 3]]);
                let refresh =
                    u32::from_be_bytes([pkt[p2 + 4], pkt[p2 + 5], pkt[p2 + 6], pkt[p2 + 7]]);
                let retry =
                    u32::from_be_bytes([pkt[p2 + 8], pkt[p2 + 9], pkt[p2 + 10], pkt[p2 + 11]]);
                let expire =
                    u32::from_be_bytes([pkt[p2 + 12], pkt[p2 + 13], pkt[p2 + 14], pkt[p2 + 15]]);
                let min_ttl =
                    u32::from_be_bytes([pkt[p2 + 16], pkt[p2 + 17], pkt[p2 + 18], pkt[p2 + 19]]);
                return format!("{mname} {rname} {serial} {refresh} {retry} {expire} {min_ttl}");
            }
            String::from("<malformed-soa>")
        }
        _ => {
            let mut out = format!("\\# {rdlen}");
            for &b in slice.iter().take(32) {
                let _ = write!(out, " {b:02x}");
            }
            if slice.len() > 32 {
                out.push_str(" ...");
            }
            out
        }
    }
}

fn parse_dns_reply(pkt: &[u8], expected_id: u16) -> Result<DnsReply> {
    if pkt.len() < DNS_HEADER_LEN {
        return Err(Error::Errno(errno::ERR_INVAL));
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);

    if id != expected_id || (flags & DNS_FLAG_QR) == 0 {
        return Err(Error::Errno(errno::ERR_INVAL));
    }

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(pkt, pos)?;
        if next + 4 > pkt.len() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        pos = next + 4;
    }

    let mut answers = Vec::with_capacity(ancount as usize);
    for _ in 0..ancount {
        let (name, next) = decode_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or(Error::Errno(errno::ERR_INVAL))?;
        if rdata_end > pkt.len() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        if rclass == DNS_CLASS_IN {
            let rdata = format_rdata(pkt, rtype, rdata_start, rdlen);
            answers.push(AnswerRecord {
                name,
                ttl,
                rtype,
                rdata,
            });
        }
        pos = rdata_end;
    }

    Ok(DnsReply {
        id,
        flags,
        qdcount,
        ancount,
        nscount,
        arcount,
        answers,
        wire_len: pkt.len(),
    })
}

fn next_txid() -> u16 {
    let raw = (random::next_u64() as u16) ^ ((time::now_ns() >> 8) as u16);
    if raw == 0 { 0x4242 } else { raw }
}

fn query_udp(server: Ipv4Addr, domain: &str, qtype: u16) -> Result<DnsReply> {
    let txid = next_txid();
    let pkt = encode_dns_query_type(txid, domain, qtype).map_err(Error::Errno)?;
    let local_port = 49152u16 + (txid % 16000);
    let sock = UdpSocket::bind(local_port);
    sock.send_to(&pkt, server, DNS_PORT)?;

    let mut resp = [0u8; 2048];
    let deadline_ns = time::now_ns().saturating_add(3_000_000_000); // 3s
    for _ in 0..40 {
        match sock.recv_from(&mut resp) {
            Ok((n, _src_ip, _src_port)) if n >= DNS_HEADER_LEN => {
                if let Ok(parsed) = parse_dns_reply(&resp[..n], txid) {
                    return Ok(parsed);
                }
            }
            Ok(_) => {}
            Err(Error::Errno(errno::ERR_AGAIN)) | Err(Error::Errno(errno::ERR_TIMEOUT)) => {
                if time::now_ns() >= deadline_ns {
                    break;
                }
                time::sleep_ms(10);
            }
            Err(e) => return Err(e),
        }
    }
    Err(Error::Errno(errno::ERR_TIMEOUT))
}

fn tcp_read_exact(stream: &mut TcpStream, dst: &mut [u8], deadline_ns: u64) -> Result<()> {
    let mut got = 0usize;
    while got < dst.len() {
        match stream.read(&mut dst[got..]) {
            Ok(0) => return Err(Error::Errno(errno::ERR_INVAL)),
            Ok(n) => got += n,
            Err(Error::Errno(errno::ERR_AGAIN)) | Err(Error::Errno(errno::ERR_TIMEOUT)) => {
                if time::now_ns() >= deadline_ns {
                    return Err(Error::Errno(errno::ERR_TIMEOUT));
                }
                time::sleep_ms(5);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn query_tcp(server: Ipv4Addr, domain: &str, qtype: u16) -> Result<DnsReply> {
    let txid = next_txid();
    let pkt = encode_dns_query_type(txid, domain, qtype).map_err(Error::Errno)?;
    let mut framed = Vec::with_capacity(2 + pkt.len());
    framed.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
    framed.extend_from_slice(&pkt);

    let mut stream = TcpStream::connect(server, DNS_PORT)?;
    stream.write_all(&framed)?;

    let deadline_ns = time::now_ns().saturating_add(5_000_000_000);
    let mut len_buf = [0u8; 2];
    tcp_read_exact(&mut stream, &mut len_buf, deadline_ns)?;
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len < DNS_HEADER_LEN || msg_len > 16384 {
        return Err(Error::Errno(errno::ERR_INVAL));
    }
    let mut resp = vec![0u8; msg_len];
    tcp_read_exact(&mut stream, &mut resp, deadline_ns)?;
    let _ = stream.close();
    parse_dns_reply(&resp, txid)
}

fn query_direct(server: Ipv4Addr, domain: &str, qtype: u16, use_tcp: bool) -> Result<DnsReply> {
    if use_tcp {
        query_tcp(server, domain, qtype)
    } else {
        query_udp(server, domain, qtype)
    }
}

fn resolve_aaaa_via_net_svc(domain: &str) -> Result<Ipv6Addr> {
    if let Some(ip6) = Ipv6Addr::parse(domain) {
        return Ok(ip6);
    }
    if let Some(res) =
        cairn::__rt::with_net_direct(|net, sys| net.dns_resolve_aaaa(sys, domain, None))
    {
        return Ok(Ipv6Addr(res?));
    }
    Err(Error::NotAvailable("direct net-svc channel"))
}

fn normalize_fqdn(domain: &str) -> String {
    let trimmed = domain.trim_end_matches('.');
    format!("{trimmed}.")
}

fn format_flags(flags: u16) -> String {
    let mut parts: Vec<&'static str> = Vec::new();
    if (flags & DNS_FLAG_QR) != 0 {
        parts.push("qr");
    }
    if (flags & DNS_FLAG_AA) != 0 {
        parts.push("aa");
    }
    if (flags & DNS_FLAG_TC) != 0 {
        parts.push("tc");
    }
    if (flags & DNS_FLAG_RD) != 0 {
        parts.push("rd");
    }
    if (flags & DNS_FLAG_RA) != 0 {
        parts.push("ra");
    }
    parts.join(" ")
}

#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    if args.is_empty() {
        print_help();
        return Ok(());
    }

    let mut server_spec: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut qtype: Option<u16> = None;
    let mut short = false;
    let mut use_tcp = false;

    for arg in &args {
        let s = arg.as_str();
        if s == "-h" || s == "--help" {
            print_help();
            return Ok(());
        } else if s == "+short" {
            short = true;
        } else if s == "+tcp" {
            use_tcp = true;
        } else if let Some(srv) = s.strip_prefix('@') {
            if srv.is_empty() {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}dig:{RESET} '@' requires a server address"),
                ));
            }
            server_spec = Some(String::from(srv));
        } else if s.starts_with('+') {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}dig:{RESET} unsupported query option '{s}' (supported: +short, +tcp)"),
            ));
        } else if s.starts_with('-') {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}dig:{RESET} unknown option '{s}' (run 'dig --help')"),
            ));
        } else if domain.is_some() && qtype.is_none() {
            if let Some(qt) = parse_qtype(s) {
                qtype = Some(qt);
            } else {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}dig:{RESET} unknown record type '{s}' (expected A|AAAA|ANY|CNAME|NS|MX|TXT|PTR|SOA)"),
                ));
            }
        } else if domain.is_none() {
            if let Some(qt) = parse_qtype(s)
                && qtype.is_none()
            {
                qtype = Some(qt);
            } else {
                domain = Some(String::from(s));
            }
        } else {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}dig:{RESET} unexpected argument '{s}'"),
            ));
        }
    }

    let domain = domain.ok_or_else(|| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}dig:{RESET} missing domain name (run 'dig --help')"),
        )
    })?;
    let qtype = qtype.unwrap_or(DNS_TYPE_A);
    let fqdn = normalize_fqdn(&domain);
    let default_server = Ipv4Addr(DEFAULT_DNS_SERVER.0);

    let server_ip = if let Some(ref srv) = server_spec {
        if let Some(ip) = Ipv4Addr::parse(srv) {
            ip
        } else {
            net::resolve(srv).map_err(|e| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}dig:{RESET} failed to resolve DNS server '{srv}': {e}"),
                )
            })?
        }
    } else {
        default_server
    };

    let start_ns = time::now_ns();
    let direct_mode = server_spec.is_some()
        || use_tcp
        || !matches!(qtype, DNS_TYPE_A | DNS_TYPE_AAAA | DNS_TYPE_ANY);

    let reply: DnsReply = if direct_mode {
        match query_direct(server_ip, &domain, qtype, use_tcp) {
            Ok(mut rep) => {
                // Modern recursive resolvers often reject RFC 8482 ANY; merge A + AAAA as fallback.
                if qtype == DNS_TYPE_ANY
                    && (rep.answers.is_empty() || (rep.flags & DNS_RCODE_MASK) != 0)
                {
                    let mut combined = Vec::new();
                    if let Ok(a_rep) = query_direct(server_ip, &domain, DNS_TYPE_A, use_tcp) {
                        combined.extend(a_rep.answers);
                    }
                    if let Ok(aaaa_rep) = query_direct(server_ip, &domain, DNS_TYPE_AAAA, use_tcp) {
                        combined.extend(aaaa_rep.answers);
                    }
                    if !combined.is_empty() {
                        rep.ancount = combined.len() as u16;
                        rep.answers = combined;
                        rep.flags &= !DNS_RCODE_MASK;
                    }
                }
                rep
            }
            Err(e) => {
                return Err(Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}dig:{RESET} query to {server_ip}#{DNS_PORT} failed: {e}"
                    ),
                ));
            }
        }
    } else {
        // Native `cairn::std::net` resolution path (with direct RFC 1035 UDP fallback for AAAA).
        let mut answers: Vec<AnswerRecord> = Vec::new();
        let mut last_err: Option<Error> = None;

        if qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY {
            match net::resolve(&domain) {
                Ok(ip4) => answers.push(AnswerRecord {
                    name: fqdn.clone(),
                    ttl: 300,
                    rtype: DNS_TYPE_A,
                    rdata: format!("{ip4}"),
                }),
                Err(e) => last_err = Some(e),
            }
        }

        if qtype == DNS_TYPE_AAAA || qtype == DNS_TYPE_ANY {
            match resolve_aaaa_via_net_svc(&domain) {
                Ok(ip6) => answers.push(AnswerRecord {
                    name: fqdn.clone(),
                    ttl: 300,
                    rtype: DNS_TYPE_AAAA,
                    rdata: format_ipv6(ip6),
                }),
                Err(_) => match query_udp(server_ip, &domain, DNS_TYPE_AAAA) {
                    Ok(rep) => answers.extend(rep.answers),
                    Err(e) => {
                        if answers.is_empty() {
                            last_err = Some(e);
                        }
                    }
                },
            }
        }

        if answers.is_empty()
            && let Some(e) = last_err
        {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}dig:{RESET} resolution failed for '{domain}': {e}"),
            ));
        }

        DnsReply {
            id: next_txid(),
            flags: DNS_FLAG_QR | DNS_FLAG_RD | DNS_FLAG_RA,
            qdcount: 1,
            ancount: answers.len() as u16,
            nscount: 0,
            arcount: 0,
            wire_len: DNS_HEADER_LEN + domain.len() + 6 + answers.len() * 16,
            answers,
        }
    };

    let elapsed_ns = time::now_ns().saturating_sub(start_ns);
    let elapsed_ms = elapsed_ns / 1_000_000;

    if short {
        for rr in &reply.answers {
            println!("{}", rr.rdata);
        }
        io::flush();
        return Ok(());
    }

    let rcode = rcode_name(reply.flags & DNS_RCODE_MASK);
    let flags_str = format_flags(reply.flags);
    let proto = if use_tcp { "TCP" } else { "UDP" };

    println!(
        "{DIM_GRAY}; <<>> Cairn dig 0.1 <<>> {} {}{RESET}",
        domain,
        qtype_name(qtype)
    );
    println!(
        ";; ->>HEADER<<- opcode: QUERY, status: {BOLD_WHITE}{rcode}{RESET}, id: {}",
        reply.id
    );
    println!(
        ";; flags: {flags_str}; QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}",
        reply.qdcount, reply.ancount, reply.nscount, reply.arcount
    );
    println!();
    println!("{BOLD_CYAN};; QUESTION SECTION:{RESET}");
    println!(";{:<24}\tIN\t{}", fqdn, qtype_name(qtype));

    if !reply.answers.is_empty() {
        println!();
        println!("{BOLD_CYAN};; ANSWER SECTION:{RESET}");
        for rr in &reply.answers {
            println!(
                "{:<24}\t{}\tIN\t{}\t{BOLD_WHITE}{}{RESET}",
                rr.name,
                rr.ttl,
                qtype_name(rr.rtype),
                rr.rdata
            );
        }
    }

    println!();
    println!(";; Query time: {elapsed_ms} msec");
    println!(";; SERVER: {server_ip}#{DNS_PORT}({server_ip}) ({proto})");
    println!(";; MSG SIZE  rcvd: {}", reply.wire_len);
    io::flush();
    Ok(())
}
