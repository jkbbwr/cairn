#![no_std]
#![no_main]

//! Cairn OS standalone L0 WireGuard CLI utility (`wg.elf`).
//!
//! Native `#[cairn::main]` utility built on `cairn-crypto` and `cairn-net::wireguard`:
//! - `wg genkey` — Generates a clamped Curve25519 private key via Ring-0 `OP_RANDOM` CSPRNG
//! - `wg pubkey [base64-key]` — Derives a Curve25519 public key from arg or stdin
//! - `wg genpsk` — Generates a 32-byte random Pre-Shared Key via Ring-0 `OP_RANDOM` CSPRNG
//! - `wg selftest` — Runs a live in-process `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshake
//!   + bidirectional encrypted IPv4 & IPv6 tunnel verification
//! - `wg show [interface] [--cap <id>]` — Displays WireGuard interface & peer status
//! - `wg --help` — Prints usage information.

use core::ptr::NonNull;

use cairn::abi::{
    ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, errno, opcode,
};
use cairn::prelude::*;
use cairn::std::{env, io, random, time};
use cairn::svc::wg::{
    WG_SVC_PROTOCOL, WgInterfaceStatus, WgServiceClient, clamp_x25519_private_key,
    wg_base64_decode_32, wg_base64_encode_string,
};
use cairn_crypto::{x25519_public_key, zeroize_bytes};
use cairn_net::ipv6::{IPV6_NEXT_UDP, Ipv6Addr, encode_ipv6};
use cairn_net::proto::{IP_PROTO_UDP, IpAddr, Ipv4Addr, encode_ipv4};
use cairn_net::wireguard::{
    HANDSHAKE_INITIATION_LEN, HANDSHAKE_RESPONSE_LEN, PeerConfig, TRANSPORT_MIN_LEN, Tai64n,
    WgEndpoint, WgError, WgEvent, WgInterface, generate_public_key,
};

const RESET: &str = "\x1b[0m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_GREEN: &str = "\x1b[1;32m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_RED: &str = "\x1b[1;31m";
const DIM_GRAY: &str = "\x1b[90m";

/// Collision-free virtual base address for attaching to a `wg-svc` endpoint capability.
const WG_CLIENT_RING_VA: u64 = 0x0000_0000_0600_0000;
const WG_CLIENT_SLAB_SLOTS: u32 = 4;

fn print_help() {
    println!("{BOLD_CYAN}wg{RESET} — Cairn OS WireGuard VPN utility (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s)");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  wg <subcommand> [options]");
    println!();
    println!("{BOLD_WHITE}SUBCOMMANDS:{RESET}");
    println!("  genkey                   Generate a Curve25519 private key via OP_RANDOM CSPRNG");
    println!("  pubkey [<privkey-b64>]   Derive Curve25519 public key from argument or stdin");
    println!("  genpsk                   Generate a random 32-byte Pre-Shared Key via OP_RANDOM");
    println!("  selftest                 Run live Noise_IKpsk2 handshake & IPv4/IPv6 tunnel test");
    println!("  show [<iface>] [--cap <id>]  Show WireGuard interface and peer status");
    println!("  -h, --help               Show this help message");
}

fn cmd_genkey() -> Result<()> {
    let mut key = [0u8; 32];
    random::fill_bytes(&mut key);
    clamp_x25519_private_key(&mut key);
    let b64 = wg_base64_encode_string(&key);
    zeroize_bytes(&mut key);
    println!("{b64}");
    io::flush();
    Ok(())
}

fn cmd_genpsk() -> Result<()> {
    let mut psk = [0u8; 32];
    random::fill_bytes(&mut psk);
    let b64 = wg_base64_encode_string(&psk);
    zeroize_bytes(&mut psk);
    println!("{b64}");
    io::flush();
    Ok(())
}

fn read_key_from_stdin() -> Option<String> {
    let mut collected = Vec::with_capacity(64);
    let mut buf = [0u8; 64];
    let deadline_ns = time::now_ns().saturating_add(250_000_000); // 250ms bounded poll
    for _ in 0..50 {
        match io::read_stdin(&mut buf) {
            Ok(n) if n > 0 => {
                collected.extend_from_slice(&buf[..n]);
                if collected.contains(&b'\n')
                    || collected.contains(&b'\r')
                    || collected.len() >= 44
                {
                    break;
                }
            }
            _ => {
                if !collected.is_empty() || time::now_ns() >= deadline_ns {
                    break;
                }
                time::sleep_ms(5);
            }
        }
    }
    let text = core::str::from_utf8(&collected).ok()?.trim();
    if text.is_empty() {
        None
    } else {
        Some(String::from(text))
    }
}

fn cmd_pubkey(args: &[String]) -> Result<()> {
    let raw_key = if let Some(arg) = args.first() {
        arg.clone()
    } else if let Some(stdin_key) = read_key_from_stdin() {
        stdin_key
    } else {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}wg pubkey:{RESET} expected base64 private key as argument or on stdin"),
        ));
    };

    let Some(mut privkey) = wg_base64_decode_32(&raw_key) else {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}wg pubkey:{RESET} invalid base64 WireGuard private key (expected 44-char RFC 4648 base64)"),
        ));
    };
    let pubkey = x25519_public_key(privkey);
    zeroize_bytes(&mut privkey);
    let b64 = wg_base64_encode_string(&pubkey);
    println!("{b64}");
    io::flush();
    Ok(())
}

fn cmd_selftest() -> Result<()> {
    let t0_ns = time::now_ns();
    println!("{BOLD_CYAN}wg selftest:{RESET} running in-process Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s verification...");

    // 1. Generate fresh CSPRNG static keys, PSK, and ephemeral keys via OP_RANDOM.
    let mut init_priv = [0u8; 32];
    let mut resp_priv = [0u8; 32];
    let mut psk = [0u8; 32];
    let mut eph_i = [0u8; 32];
    let mut eph_r = [0u8; 32];
    random::fill_bytes(&mut init_priv);
    random::fill_bytes(&mut resp_priv);
    random::fill_bytes(&mut psk);
    random::fill_bytes(&mut eph_i);
    random::fill_bytes(&mut eph_r);
    clamp_x25519_private_key(&mut init_priv);
    clamp_x25519_private_key(&mut resp_priv);
    clamp_x25519_private_key(&mut eph_i);
    clamp_x25519_private_key(&mut eph_r);

    let init_pub = generate_public_key(init_priv);
    let resp_pub = generate_public_key(resp_priv);

    let mut initiator = WgInterface::new(init_priv);
    let mut responder = WgInterface::new(resp_priv);
    zeroize_bytes(&mut init_priv);
    zeroize_bytes(&mut resp_priv);

    let init_ep = WgEndpoint::new(IpAddr::V4([198, 51, 100, 1]), 51820);
    let resp_ep = WgEndpoint::new(IpAddr::V4([198, 51, 100, 2]), 51820);

    let init_v6 = Ipv6Addr::new([0xfd00, 0, 0, 0, 0, 0, 0, 1]);
    let resp_v6 = Ipv6Addr::new([0xfd00, 0, 0, 0, 0, 0, 0, 2]);

    let mut resp_cfg = PeerConfig::new(resp_pub);
    resp_cfg.psk = psk;
    resp_cfg.endpoint = Some(resp_ep);
    resp_cfg.allowed_ips = vec![
        (IpAddr::V4([10, 200, 0, 2]), 32),
        (IpAddr::V6(resp_v6.octets()), 128),
    ];
    resp_cfg.persistent_keepalive_secs = 25;
    initiator
        .add_peer(resp_cfg)
        .map_err(|_| Error::exit_with(1, String::from("failed to add responder peer")))?;

    let mut init_cfg = PeerConfig::new(init_pub);
    init_cfg.psk = psk;
    init_cfg.endpoint = Some(init_ep);
    init_cfg.allowed_ips = vec![
        (IpAddr::V4([10, 200, 0, 1]), 32),
        (IpAddr::V6(init_v6.octets()), 128),
    ];
    responder
        .add_peer(init_cfg)
        .map_err(|_| Error::exit_with(1, String::from("failed to add initiator peer")))?;
    zeroize_bytes(&mut psk);

    // 2. Noise_IKpsk2 Type 1 Handshake Initiation (148B) -> Type 2 Response (92B) -> Complete.
    let now_secs = 1_000u64;
    let ts = Tai64n::from_unix(1_735_689_600, (t0_ns % 1_000_000_000) as u32);
    let init_msg = initiator
        .create_initiation(&resp_pub, eph_i, ts, now_secs)
        .map_err(|e| Error::exit_with(1, format!("create_initiation failed: {e:?}")))?;
    zeroize_bytes(&mut eph_i);
    if init_msg.len() != HANDSHAKE_INITIATION_LEN {
        return Err(Error::exit_with(1, String::from("unexpected Type 1 length")));
    }

    let resp_msg = match responder
        .receive_datagram(Some(init_ep), &init_msg, now_secs, eph_r)
        .map_err(|e| Error::exit_with(1, format!("responder initiation failed: {e:?}")))?
    {
        WgEvent::HandshakeResponse {
            peer_pubkey,
            response,
        } if peer_pubkey == init_pub && response.len() == HANDSHAKE_RESPONSE_LEN => response,
        other => {
            zeroize_bytes(&mut eph_r);
            return Err(Error::exit_with(
                1,
                format!("unexpected responder handshake event: {other:?}"),
            ));
        }
    };
    zeroize_bytes(&mut eph_r);

    match initiator
        .receive_datagram(Some(resp_ep), &resp_msg, now_secs, [0u8; 32])
        .map_err(|e| Error::exit_with(1, format!("initiator response failed: {e:?}")))?
    {
        WgEvent::HandshakeComplete { peer_pubkey } if peer_pubkey == resp_pub => {}
        other => {
            return Err(Error::exit_with(
                1,
                format!("unexpected initiator handshake event: {other:?}"),
            ));
        }
    }
    println!(
        "  {BOLD_GREEN}[PASS]{RESET} Noise_IKpsk2 handshake (Type 1: {}B, Type 2: {}B, PSK active)",
        init_msg.len(),
        resp_msg.len()
    );

    // 3. Encrypted IPv4 tunnel verification (Initiator -> Responder).
    let pkt_v4 = encode_ipv4(
        Ipv4Addr([10, 200, 0, 1]),
        Ipv4Addr([10, 200, 0, 2]),
        IP_PROTO_UDP,
        1,
        b"cairn-wireguard-ipv4-selftest",
    );
    let enc_v4 = initiator
        .encapsulate(&pkt_v4, now_secs + 1)
        .map_err(|e| Error::exit_with(1, format!("IPv4 encapsulate failed: {e:?}")))?;
    match responder
        .receive_datagram(Some(init_ep), &enc_v4.datagram, now_secs + 1, [0u8; 32])
        .map_err(|e| Error::exit_with(1, format!("IPv4 decapsulate failed: {e:?}")))?
    {
        WgEvent::Packet {
            peer_pubkey,
            ip_packet,
        } if peer_pubkey == init_pub && ip_packet == pkt_v4 => {}
        other => {
            return Err(Error::exit_with(
                1,
                format!("IPv4 tunnel mismatch: {other:?}"),
            ));
        }
    }
    println!(
        "  {BOLD_GREEN}[PASS]{RESET} Encrypted IPv4 tunnel (plain {}B -> wire {}B, 16B padded)",
        pkt_v4.len(),
        enc_v4.datagram.len()
    );

    // 4. Encrypted IPv6 tunnel verification (Responder -> Initiator).
    let pkt_v6 = encode_ipv6(
        resp_v6,
        init_v6,
        IPV6_NEXT_UDP,
        64,
        b"cairn-wireguard-ipv6-selftest",
    );
    let enc_v6 = responder
        .encapsulate(&pkt_v6, now_secs + 2)
        .map_err(|e| Error::exit_with(1, format!("IPv6 encapsulate failed: {e:?}")))?;
    match initiator
        .receive_datagram(Some(resp_ep), &enc_v6.datagram, now_secs + 2, [0u8; 32])
        .map_err(|e| Error::exit_with(1, format!("IPv6 decapsulate failed: {e:?}")))?
    {
        WgEvent::Packet {
            peer_pubkey,
            ip_packet,
        } if peer_pubkey == resp_pub && ip_packet == pkt_v6 => {}
        other => {
            return Err(Error::exit_with(
                1,
                format!("IPv6 tunnel mismatch: {other:?}"),
            ));
        }
    }
    println!(
        "  {BOLD_GREEN}[PASS]{RESET} Encrypted IPv6 tunnel (plain {}B -> wire {}B, 16B padded)",
        pkt_v6.len(),
        enc_v6.datagram.len()
    );

    // 5. Security invariants: anti-replay, tampered AEAD tag, keepalive, spoofed AllowedIPs.
    if responder.receive_datagram(None, &enc_v4.datagram, now_secs + 2, [0u8; 32])
        != Err(WgError::ReplayedCounter)
    {
        return Err(Error::exit_with(
            1,
            String::from("anti-replay check failed to reject duplicate counter"),
        ));
    }

    let mut tampered = enc_v6.datagram.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    if initiator.receive_datagram(None, &tampered, now_secs + 2, [0u8; 32])
        != Err(WgError::DecryptionFailed)
    {
        return Err(Error::exit_with(
            1,
            String::from("AEAD tag check failed to reject tampered packet"),
        ));
    }

    let spoofed = encode_ipv4(
        Ipv4Addr([10, 200, 0, 99]),
        Ipv4Addr([10, 200, 0, 2]),
        IP_PROTO_UDP,
        2,
        b"spoofed",
    );
    let enc_spoof = initiator
        .encapsulate(&spoofed, now_secs + 3)
        .map_err(|e| Error::exit_with(1, format!("spoof encapsulate failed: {e:?}")))?;
    if responder.receive_datagram(None, &enc_spoof.datagram, now_secs + 3, [0u8; 32])
        != Err(WgError::AllowedIpMismatch)
    {
        return Err(Error::exit_with(
            1,
            String::from("cryptokey reverse-path check failed to reject spoofed source IP"),
        ));
    }

    let ka = initiator
        .encapsulate_keepalive(&resp_pub, now_secs + 4)
        .map_err(|e| Error::exit_with(1, format!("keepalive failed: {e:?}")))?;
    if ka.datagram.len() != TRANSPORT_MIN_LEN
        || responder.receive_datagram(None, &ka.datagram, now_secs + 4, [0u8; 32])
            != Ok(WgEvent::Keepalive {
                peer_pubkey: init_pub,
            })
    {
        return Err(Error::exit_with(
            1,
            String::from("keepalive roundtrip failed"),
        ));
    }
    println!(
        "  {BOLD_GREEN}[PASS]{RESET} Anti-replay window, Poly1305 tamper reject, AllowedIPs RPF, keepalive ({}B)",
        ka.datagram.len()
    );

    let elapsed_us = time::now_ns().saturating_sub(t0_ns) / 1_000;
    println!(
        "{BOLD_GREEN}wg selftest OK{RESET} {DIM_GRAY}(init={}.. resp={}.. elapsed={} us){RESET}",
        &wg_base64_encode_string(&init_pub)[..8],
        &wg_base64_encode_string(&resp_pub)[..8],
        elapsed_us
    );
    io::flush();
    Ok(())
}

fn parse_cap_arg(raw: &str) -> Option<CapId> {
    let s = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    let val = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        s.parse::<u32>().ok()?
    };
    Some(CapId(val))
}

fn query_wg_svc_status(ep_cap: CapId) -> Result<WgInterfaceStatus> {
    cairn::__rt::try_with_runtime(|rt| {
        let ud = rt.alloc_ud();
        let ring_cqe = rt
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_RING_CREATE,
                flags: 0,
                cap_or_grant: ep_cap.raw(),
                user_data: ud,
                args: [WG_CLIENT_RING_VA, 1, 0, 0], // producer role
                ..Sqe::default()
            })
            .map_err(Error::Errno)?;
        if ring_cqe.result < 0 {
            return Err(Error::Errno(ring_cqe.result));
        }

        let db_cap = CapId(ring_cqe.result as u32);
        let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
        let slab_gen = (ring_cqe.aux32 >> 16) as u16;
        let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
        let slot_size = (ring_cqe.aux64 >> 32) as u32;
        if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
            return Err(Error::Errno(errno::ERR_INVAL));
        }

        let prod = unsafe {
            RingProducer::new(
                NonNull::new_unchecked(WG_CLIENT_RING_VA as *mut ProducerControl),
                NonNull::new_unchecked(
                    (WG_CLIENT_RING_VA + PAGE_SIZE as u64) as *mut ConsumerControl,
                ),
                NonNull::new_unchecked((WG_CLIENT_RING_VA + 64) as *mut Sqe),
                ring_len,
                NonNull::new_unchecked((WG_CLIENT_RING_VA + PAGE_SIZE as u64 + 64) as *mut Cqe),
                ring_len,
            )
        };
        let slab = unsafe {
            cairn::lowlevel::SlabView::new(
                (WG_CLIENT_RING_VA + (2 * PAGE_SIZE) as u64) as *mut u8,
                slab_slot,
                slab_gen,
                slot_size,
                WG_CLIENT_SLAB_SLOTS,
            )
        };
        let mut client = WgServiceClient::new(prod, slab, db_cap);
        client.get_status(rt.sys).map_err(Error::Errno)
    })
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{}.{:02} MiB", bytes / (1024 * 1024), ((bytes % (1024 * 1024)) * 100) / (1024 * 1024))
    } else if bytes >= 1024 {
        format!("{}.{:02} KiB", bytes / 1024, ((bytes % 1024) * 100) / 1024)
    } else {
        format!("{bytes} B")
    }
}

fn print_status(iface_name: &str, st: &WgInterfaceStatus) {
    println!("{BOLD_GREEN}interface{RESET}: {BOLD_WHITE}{iface_name}{RESET}");
    if st.configured {
        println!("  {BOLD_WHITE}public key{RESET}: {}", wg_base64_encode_string(&st.pubkey));
    } else {
        println!("  {BOLD_WHITE}public key{RESET}: {DIM_GRAY}(not set){RESET}");
    }
    println!("  {BOLD_WHITE}private key{RESET}: {DIM_GRAY}(isolated in wg-svc){RESET}");
    println!("  {BOLD_WHITE}listening port{RESET}: {}", st.listen_port);
    if let Some((ip, pfx)) = st.local_ipv4 {
        println!("  {BOLD_WHITE}address (v4){RESET}: {}/{pfx}", Ipv4Addr(ip));
    }
    if let Some((ip, pfx)) = st.local_ipv6 {
        println!("  {BOLD_WHITE}address (v6){RESET}: {}/{pfx}", Ipv6Addr(ip));
    }

    for peer in &st.peers {
        println!();
        println!(
            "{BOLD_CYAN}peer{RESET}: {BOLD_WHITE}{}{RESET}",
            wg_base64_encode_string(&peer.pubkey)
        );
        if let Some(ep) = peer.endpoint {
            match ep.ip {
                IpAddr::V4(b) => println!("  endpoint: {}:{}" , Ipv4Addr(b), ep.port),
                IpAddr::V6(b) => println!("  endpoint: [{}]:{}", Ipv6Addr(b), ep.port),
            }
        }
        if !peer.allowed_ips.is_empty() {
            let mut list = String::new();
            for (i, &(ip, pfx)) in peer.allowed_ips.iter().enumerate() {
                if i > 0 {
                    list.push_str(", ");
                }
                list.push_str(&format!("{ip}/{pfx}"));
            }
            println!("  allowed ips: {list}");
        } else {
            println!("  allowed ips: (none)");
        }
        if let Some(age) = peer.last_handshake_age_secs {
            println!("  latest handshake: {age} seconds ago");
        }
        println!(
            "  transfer: {} received, {} sent",
            format_bytes(peer.rx_bytes),
            format_bytes(peer.tx_bytes)
        );
        if peer.persistent_keepalive_secs > 0 {
            println!(
                "  persistent keepalive: every {} seconds",
                peer.persistent_keepalive_secs
            );
        }
    }
}

fn cmd_show(args: &[String]) -> Result<()> {
    let mut iface_name = "wg0";
    let mut cap: Option<CapId> = env::var::<CapId>("WG_SVC");

    let mut i = 0;
    while i < args.len() {
        let s = args[i].as_str();
        if s == "--cap" {
            let val = args.get(i + 1).ok_or_else(|| {
                Error::exit_with(1, format!("{BOLD_RED}wg show:{RESET} --cap requires a capability ID"))
            })?;
            cap = Some(parse_cap_arg(val).ok_or_else(|| {
                Error::exit_with(1, format!("{BOLD_RED}wg show:{RESET} invalid capability ID '{val}'"))
            })?);
            i += 2;
        } else if s.starts_with('-') {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}wg show:{RESET} unknown option '{s}'"),
            ));
        } else {
            iface_name = s;
            i += 1;
        }
    }

    if let Some(ep_cap) = cap {
        let st = query_wg_svc_status(ep_cap).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}wg show:{RESET} failed to query wg-svc (@{}): {e}", ep_cap.raw()),
            )
        })?;
        print_status(iface_name, &st);
    } else {
        println!(
            "{DIM_GRAY}wg: no active {WG_SVC_PROTOCOL} service capability attached (pass --cap <id> or run 'wg selftest' / 'wg --help'){RESET}"
        );
    }
    io::flush();
    Ok(())
}

#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    if args.is_empty() {
        return cmd_show(&[]);
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            io::flush();
            Ok(())
        }
        "genkey" => cmd_genkey(),
        "pubkey" => cmd_pubkey(&args[1..]),
        "genpsk" => cmd_genpsk(),
        "selftest" => cmd_selftest(),
        "show" => cmd_show(&args[1..]),
        other => Err(Error::exit_with(
            1,
            format!("{BOLD_RED}wg:{RESET} unknown subcommand '{other}' (run 'wg --help')"),
        )),
    }
}
