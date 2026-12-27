#![no_std]
//! Cairn OS native userspace VirtIO-PCI 1.0 network driver and zero-dependency
//! Ethernet / ARP / IPv4 / ICMP / UDP / TCP stack.

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod dhcp;
pub mod dns;
pub mod ipv6;
pub mod proto;
pub mod sntp;
pub mod stack;
pub mod tls;
pub mod virtio_net;
pub mod wireguard;
pub use cairn_crypto::roots;
pub use cairn_crypto::x509;
pub use cairn_crypto::{DEFAULT_ROOT_CAS, EmbeddedRootCa, default_root_ca_ders};

pub use dhcp::{
    DHCP_ACK, DHCP_CLIENT_PORT, DHCP_DECLINE, DHCP_DISCOVER, DHCP_FLAG_BROADCAST, DHCP_HEADER_LEN,
    DHCP_HLEN_ETH, DHCP_HTYPE_ETH, DHCP_MAGIC_COOKIE, DHCP_MAGIC_COOKIE_BYTES, DHCP_MIN_LEN,
    DHCP_NAK, DHCP_OFFER, DHCP_OP_BOOTREPLY, DHCP_OP_BOOTREQUEST, DHCP_OPT_DNS, DHCP_OPT_END,
    DHCP_OPT_LEASE_TIME, DHCP_OPT_MSG_TYPE, DHCP_OPT_PAD, DHCP_OPT_PARAM_REQ_LIST,
    DHCP_OPT_REQUESTED_IP, DHCP_OPT_ROUTER, DHCP_OPT_SERVER_ID, DHCP_OPT_SUBNET_MASK, DHCP_RELEASE,
    DHCP_REQUEST, DHCP_SERVER_PORT, DhcpLease, DhcpMessage, encode_dhcp_discover,
    encode_dhcp_reply, encode_dhcp_request, parse_dhcp_message,
};
pub use dns::{
    DEFAULT_DNS_SERVER, DNS_CLASS_IN, DNS_FLAG_QR, DNS_FLAG_RD, DNS_HEADER_LEN, DNS_PORT,
    DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME, DnsRecord, MAX_DNS_LABEL_LEN, MAX_DNS_NAME_LEN,
    encode_dns_aaaa_query, encode_dns_query, encode_dns_query_type, parse_dns_aaaa,
    parse_dns_records, parse_dns_response,
};
pub use ipv6::{
    ETHERTYPE_IPV6, ICMPV6_ECHO_HEADER_LEN, ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST,
    ICMPV6_NEIGHBOR_ADVERTISEMENT, ICMPV6_NEIGHBOR_SOLICITATION, ICMPV6_ROUTER_ADVERTISEMENT,
    ICMPV6_ROUTER_SOLICITATION, IPV6_HEADER_LEN, IPV6_NEXT_ICMPV6, IPV6_NEXT_TCP, IPV6_NEXT_UDP,
    Icmpv6Echo, Ipv6Addr, Ipv6Header, NDP_HEADER_LEN, NDP_NA_FLAG_OVERRIDE, NDP_NA_FLAG_ROUTER,
    NDP_NA_FLAG_SOLICITED, NDP_OPT_PREFIX_INFO, NDP_OPT_SOURCE_LINK_LAYER,
    NDP_OPT_TARGET_LINK_LAYER, NDP_PREFIX_FLAG_AUTONOMOUS, NDP_PREFIX_FLAG_ONLINK,
    NDP_RA_HEADER_LEN, NDP_RS_HEADER_LEN, NdpPrefixInfo, NeighborAdvertisement,
    NeighborSolicitation, RouterAdvertisement, RouterSolicitation, encode_icmpv6_echo, encode_ipv6,
    encode_neighbor_advertisement, encode_neighbor_solicitation, encode_router_advertisement,
    encode_router_solicitation, encode_tcp_v6, encode_udp_v6, format_ipv6, ipv6_pseudo_checksum,
    ipv6_pseudo_sum, ipv6_transport_checksum, parse_icmpv6_echo, parse_ipv6, parse_ipv6_addr,
    parse_neighbor_advertisement, parse_neighbor_solicitation, parse_router_advertisement,
    parse_router_solicitation, parse_tcp_v6, parse_udp_v6,
};
pub use proto::{
    ARP_LEN, ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, ETH_ARP, ETH_HEADER_LEN, ETH_IPV4,
    EthHeader, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_HEADER_LEN, IP_PROTO_ICMP, IP_PROTO_TCP,
    IP_PROTO_UDP, IPV4_HEADER_LEN, IcmpEcho, IpAddr, Ipv4Addr, Ipv4Header, MAC_BROADCAST,
    NetConfig, TCP_ACK, TCP_FIN, TCP_HEADER_LEN, TCP_PSH, TCP_RST, TCP_SYN, TcpHeader,
    UDP_HEADER_LEN, UdpHeader, checksum16, encode_eth, encode_icmp_echo, encode_ipv4, encode_tcp,
    encode_udp, parse_icmp_echo, parse_ipv4, parse_tcp, parse_udp, transport_checksum,
};
pub use sntp::{
    DateTime, NTP_UNIX_EPOCH_DELTA, SNTP_PACKET_LEN, SNTP_PORT, SntpTimestamp, encode_sntp_request,
    parse_sntp_response,
};
pub use stack::{NetStack, ParsedUrl, TCP_MAX_RX_WINDOW, TcpState, parse_url};
pub use tls::{
    AEAD_TAG_LEN, Ed25519Signer, HELLO_RETRY_REQUEST_RANDOM, SIG_SCHEME_ECDSA_SECP256R1_SHA256,
    SIG_SCHEME_ECDSA_SECP384R1_SHA384, SIG_SCHEME_ED25519, SelfSignedCertParams, ServerStepOutput,
    Sha256, Sha384, Sha512, TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
    TLS_CHACHA20_POLY1305_SHA256, Tls13Client, Tls13Server, TlsError, TlsServerState, TlsSigner,
    TlsState, TlsVerifyMode, X25519_BASEPOINT, aes128_encrypt_block, aes128_gcm_open,
    aes128_gcm_seal, aes256_encrypt_block, aes256_gcm_open, aes256_gcm_seal, chacha20_block,
    chacha20_poly1305_open, chacha20_poly1305_seal, chacha20_xor, derive_secret,
    derive_secret_sha384, ecdsa_p256_verify, ecdsa_p256_verify_digest, ecdsa_p384_verify,
    ecdsa_p384_verify_message, ecdsa_p384_verify_slices, ed25519_public_key, ed25519_sign,
    ed25519_verify, generate_default_self_signed_ed25519_cert, generate_self_signed_ed25519_cert,
    hkdf_expand, hkdf_expand_label, hkdf_expand_label_sha384, hkdf_expand_sha384, hkdf_extract,
    hkdf_extract_sha384, hmac_sha256, hmac_sha384, poly1305_mac, sha256, sha384, sha512,
    tls13_server_cert_verify_input, tls13_server_cert_verify_input_sha384, x25519,
    x25519_public_key,
};
pub use virtio_net::{
    BAR_MAP_STRIDE, CTRL_DMA_LEN, DEFAULT_DMA_IOVA, DEFAULT_MAC, DMA_LEN, MAX_FRAME_LEN,
    MAX_NET_QUEUE_PAIRS, MQ_DMA_LEN, NET_BUF_SIZE, NetDevice, QUEUE_PAIR_DMA_STRIDE,
    VIRTIO_NET_HDR_LEN, VirtioNet, VirtioNetControl, VirtioNetDriver, VirtioNetQueuePair,
    dma_len_for_queue_pairs,
};
pub use wireguard::{
    ANTI_REPLAY_WINDOW_SIZE, AntiReplayWindow, CONSTRUCTION, COOKIE_LIFETIME_SECS,
    COOKIE_REPLY_LEN, CookieReply, EncapsulatedPacket, HANDSHAKE_INITIATION_LEN,
    HANDSHAKE_RESPONSE_LEN, HandshakeInitiation, HandshakeResponse, IDENTIFIER,
    KEEPALIVE_TIMEOUT_SECS, LABEL_COOKIE, LABEL_MAC1, MAX_PEERS, MSG_COOKIE_REPLY,
    MSG_HANDSHAKE_INITIATION, MSG_HANDSHAKE_RESPONSE, MSG_TRANSPORT_DATA, PeerConfig, PeerStats,
    REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME_SECS, REKEY_AFTER_MESSAGES, REKEY_AFTER_TIME_SECS,
    REKEY_TIMEOUT_SECS, TRANSPORT_HEADER_LEN, TRANSPORT_MIN_LEN, TRANSPORT_PADDING_ALIGN, Tai64n,
    TransportHeader, WgEndpoint, WgError, WgEvent, WgInterface, WgTimerAction, compute_cookie,
    generate_public_key, ip_matches_prefix, xchacha20_poly1305_open, xchacha20_poly1305_seal,
};
pub use x509::{
    DerElem, DerReader, SignatureAlgorithm, SubjectPublicKey, X509Certificate, X509Error,
    dns_hostname_matches, parse_ecdsa_sig_der, parse_ecdsa_sig_der_48, parse_x509_time,
    verify_cert_chain, verify_cert_chain_detailed,
};

#[cfg(test)]
mod tests {
    use alloc::collections::VecDeque;
    use alloc::rc::Rc;
    use alloc::vec::Vec;
    use core::cell::RefCell;

    use super::*;

    type FrameQueue = Rc<RefCell<VecDeque<Vec<u8>>>>;

    /// In-memory paired loopback [`NetDevice`] connecting two `NetStack` instances.
    struct LoopbackNetDevice {
        mac: [u8; 6],
        tx: FrameQueue,
        rx: FrameQueue,
    }

    impl LoopbackNetDevice {
        fn pair(mac_a: [u8; 6], mac_b: [u8; 6]) -> (Self, Self) {
            let a_to_b = Rc::new(RefCell::new(VecDeque::new()));
            let b_to_a = Rc::new(RefCell::new(VecDeque::new()));
            (
                Self {
                    mac: mac_a,
                    tx: Rc::clone(&a_to_b),
                    rx: Rc::clone(&b_to_a),
                },
                Self {
                    mac: mac_b,
                    tx: b_to_a,
                    rx: a_to_b,
                },
            )
        }
    }

    impl NetDevice for LoopbackNetDevice {
        fn mac(&self) -> [u8; 6] {
            self.mac
        }

        fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
            self.tx.borrow_mut().push_back(frame.to_vec());
            Ok(())
        }

        fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
            let Some(frame) = self.rx.borrow_mut().pop_front() else {
                return Ok(None);
            };
            if frame.len() > out.len() {
                return Err(cairn_abi::errno::ERR_OVERFLOW);
            }
            out[..frame.len()].copy_from_slice(&frame);
            Ok(Some(frame.len()))
        }
    }

    fn make_paired_stacks() -> (
        NetStack<LoopbackNetDevice>,
        NetStack<LoopbackNetDevice>,
    ) {
        let (dev_a, dev_b) = LoopbackNetDevice::pair(
            [0x52, 0x54, 0x00, 0x11, 0x22, 0x33],
            [0x52, 0x54, 0x00, 0x44, 0x55, 0x66],
        );
        let cfg_a = NetConfig::qemu_slirp(); // 10.0.2.15/24 gw 10.0.2.2
        let cfg_b = NetConfig {
            ip: Ipv4Addr::QEMU_GATEWAY, // 10.0.2.2
            mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Ipv4Addr::QEMU_GATEWAY,
        };
        (NetStack::new(dev_a, cfg_a), NetStack::new(dev_b, cfg_b))
    }

    #[test]
    fn ipv4_parse_display_and_checksums() {
        let ip = Ipv4Addr::parse("10.0.2.2").expect("parse ipv4");
        assert_eq!(ip, Ipv4Addr::QEMU_GATEWAY);
        assert_eq!(alloc::format!("{ip}"), "10.0.2.2");
        assert_eq!(Ipv4Addr::parse("256.0.0.1"), None);
        assert_eq!(Ipv4Addr::parse("10.0.2"), None);
        assert_eq!(Ipv4Addr::parse("10.0.2.2.1"), None);
        assert_eq!(Ipv4Addr::parse("10.0.a.2"), None);

        // RFC 1071 IPv4 header checksum roundtrip.
        let pkt = encode_ipv4(Ipv4Addr::QEMU_GUEST, Ipv4Addr::QEMU_GATEWAY, IP_PROTO_UDP, 42, b"hi");
        let (hdr, payload) = parse_ipv4(&pkt).expect("valid ipv4");
        assert_eq!(hdr.src, Ipv4Addr::QEMU_GUEST);
        assert_eq!(hdr.dst, Ipv4Addr::QEMU_GATEWAY);
        assert_eq!(payload, b"hi");

        // Flip a header bit -> checksum verification rejects packet.
        let mut corrupt = pkt.clone();
        corrupt[8] ^= 0x01;
        assert!(parse_ipv4(&corrupt).is_none());
    }

    #[test]
    fn arp_request_reply_and_gateway_routing() {
        let (mut guest, mut gw) = make_paired_stacks();
        assert_eq!(guest.arp_lookup(Ipv4Addr::QEMU_GATEWAY), None);

        // Resolving an off-subnet IP resolves the gateway MAC (10.0.2.2).
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        let mac = guest
            .resolve_arp(remote, 16, || {
                let _ = gw.poll_once();
            })
            .expect("arp resolve");
        assert_eq!(mac, gw.mac());
        assert_eq!(guest.arp_lookup(Ipv4Addr::QEMU_GATEWAY), Some(gw.mac()));
        assert_eq!(gw.arp_lookup(Ipv4Addr::QEMU_GUEST), Some(guest.mac()));
    }

    #[test]
    fn icmp_echo_request_reply_roundtrip() {
        let (mut guest, mut gw) = make_paired_stacks();

        for seq in 1..=3 {
            let echoed = guest
                .ping(Ipv4Addr::QEMU_GATEWAY, seq, 32, || {
                    let _ = gw.poll_once();
                })
                .expect("ping reply");
            assert_eq!(echoed, seq);
        }
    }

    #[test]
    fn udp_send_and_recv_roundtrip() {
        let (mut guest, mut gw) = make_paired_stacks();

        guest
            .udp_send(Ipv4Addr::QEMU_GATEWAY, 5353, 40000, b"hello udp!", || {
                let _ = gw.poll_once();
            })
            .expect("udp send");

        // Pump gateway until it receives the UDP datagram.
        for _ in 0..8 {
            let _ = gw.poll_once();
        }
        let (src_ip, src_port, body) = gw.udp_recv(5353).expect("udp datagram");
        assert_eq!(src_ip, Ipv4Addr::QEMU_GUEST);
        assert_eq!(src_port, 40000);
        assert_eq!(body, b"hello udp!");
        assert_eq!(gw.udp_recv(5353), None);

        // Send reply back to guest.
        gw.udp_send(src_ip, src_port, 5353, b"udp pong", || {
            let _ = guest.poll_once();
        })
        .expect("udp reply");
        for _ in 0..8 {
            let _ = guest.poll_once();
        }
        let (r_ip, r_port, r_body) = guest.udp_recv(40000).expect("guest udp recv");
        assert_eq!(r_ip, Ipv4Addr::QEMU_GATEWAY);
        assert_eq!(r_port, 5353);
        assert_eq!(r_body, b"udp pong");
    }

    #[test]
    fn tcp_three_way_handshake_bidirectional_transfer_and_fin_close() {
        let (mut client, mut server) = make_paired_stacks();
        server.tcp_listen(8080);

        // 1. 3-way handshake: SYN -> SYN|ACK -> ACK.
        let cli_conn = client
            .tcp_connect(Ipv4Addr::QEMU_GATEWAY, 8080, 32, || {
                let _ = server.poll_once();
            })
            .expect("tcp connect");
        // Pump server to receive client's final ACK and transition to Established.
        for _ in 0..4 {
            let _ = server.poll_once();
        }
        let srv_conn = server.tcp_accept(8080).expect("tcp accept");
        assert_eq!(client.tcp_state(cli_conn), Some(TcpState::Established));
        assert_eq!(server.tcp_state(srv_conn), Some(TcpState::Established));

        // 2. Client -> Server payload transfer (including >1 MSS chunking!).
        let mut big_msg = Vec::with_capacity(2000);
        for i in 0..2000 {
            big_msg.push((i & 0xFF) as u8);
        }
        assert_eq!(client.tcp_send(cli_conn, &big_msg), Ok(2000));

        let mut received_on_server = Vec::new();
        while received_on_server.len() < big_msg.len() {
            let chunk = server
                .tcp_recv(srv_conn, 16, || {
                    let _ = client.poll_once();
                })
                .expect("server recv");
            assert!(!chunk.is_empty());
            received_on_server.extend_from_slice(&chunk);
        }
        assert_eq!(received_on_server, big_msg);

        // 3. Server -> Client payload transfer.
        assert_eq!(server.tcp_send(srv_conn, b"HTTP/1.0 200 OK\r\n\r\nCairn!"), Ok(25));
        let reply = client
            .tcp_recv(cli_conn, 16, || {
                let _ = server.poll_once();
            })
            .expect("client recv");
        assert_eq!(reply, b"HTTP/1.0 200 OK\r\n\r\nCairn!");

        // 4. Clean FIN teardown from both ends.
        client.tcp_close(cli_conn).expect("client FIN");
        assert_eq!(client.tcp_state(cli_conn), Some(TcpState::FinWait1));

        // Server receives FIN -> returns EOF (empty vec) and enters CloseWait.
        let eof = server
            .tcp_recv(srv_conn, 16, || {
                let _ = client.poll_once();
            })
            .expect("server EOF");
        assert!(eof.is_empty());
        assert_eq!(server.tcp_state(srv_conn), Some(TcpState::CloseWait));

        // Client receives server's ACK -> enters FinWait2.
        let _ = client.poll_once();
        assert_eq!(client.tcp_state(cli_conn), Some(TcpState::FinWait2));

        // Server sends its FIN -> enters LastAck; client ACKs -> TimeWait -> Closed;
        // server receives ACK -> Closed.
        server.tcp_close(srv_conn).expect("server FIN");
        assert_eq!(server.tcp_state(srv_conn), Some(TcpState::LastAck));
        let cli_eof = client
            .tcp_recv(cli_conn, 16, || {
                let _ = server.poll_once();
            })
            .expect("client EOF");
        assert!(cli_eof.is_empty());
        let _ = server.poll_once();

        assert_eq!(client.tcp_state(cli_conn), Some(TcpState::TimeWait));
        assert_eq!(server.tcp_state(srv_conn), Some(TcpState::Closed));

        // Pump client past TIME_WAIT expiry -> transitions cleanly to Closed.
        for _ in 0..10 {
            let _ = client.poll_once();
        }
        assert_eq!(client.tcp_state(cli_conn), Some(TcpState::Closed));
    }

    #[test]
    fn http_get_end_to_end_over_loopback() {
        let (mut client, mut server) = make_paired_stacks();
        server.tcp_listen(80);

        let mut served = false;
        let mut srv_conn: Option<usize> = None;
        let resp = client
            .http_get(Ipv4Addr::QEMU_GATEWAY, 80, "cairn.local", "/status", 64, || {
                let _ = server.poll_once();
                if srv_conn.is_none() {
                    srv_conn = server.tcp_accept(80);
                }
                if !served
                    && let Some(cid) = srv_conn
                    && let Ok(req) = server.tcp_recv(cid, 0, || {})
                    && !req.is_empty()
                {
                    assert!(req.starts_with(b"GET /status HTTP/1.0\r\n"));
                    let _ = server.tcp_send(cid, b"HTTP/1.0 200 OK\r\n\r\nok");
                    let _ = server.tcp_close(cid);
                    served = true;
                }
            })
            .expect("http_get");

        assert!(served);
        assert_eq!(resp, b"HTTP/1.0 200 OK\r\n\r\nok");
    }

    #[test]
    fn dns_resolve_ipv4_literal_and_udp_loopback() {
        let (mut guest, mut dns_srv) = make_paired_stacks();

        // 1. Direct IPv4 literal resolves immediately without sending UDP.
        let lit = guest
            .dns_resolve(Ipv4Addr::QEMU_GATEWAY, "10.0.2.2", 4, || {})
            .expect("ipv4 literal");
        assert_eq!(lit, Ipv4Addr::QEMU_GATEWAY);

        // 2. Full UDP port 53 DNS query/response roundtrip over loopback.
        let mut answered = false;
        let resolved = guest
            .dns_resolve(Ipv4Addr::QEMU_GATEWAY, "api.cairn.os", 64, || {
                let _ = dns_srv.poll_once();
                if let Some((src_ip, src_port, query)) = dns_srv.udp_recv(DNS_PORT) {
                    // Build compressed DNS response mirroring the query's ID and question.
                    let mut resp = query.clone();
                    resp[2] = 0x81; // QR=1, RD=1
                    resp[3] = 0x80; // RA=1, RCODE=0
                    resp[6] = 0x00;
                    resp[7] = 0x01; // ANCOUNT=1
                    // Compressed pointer to QNAME at offset 12 (0xC00C) + A record -> 198.51.100.7
                    resp.extend_from_slice(&[
                        0xC0, 0x0C, // name pointer
                        0x00, 0x01, // TYPE = A
                        0x00, 0x01, // CLASS = IN
                        0x00, 0x00, 0x00, 0x3C, // TTL = 60
                        0x00, 0x04, // RDLENGTH = 4
                        198, 51, 100, 7,
                    ]);
                    let _ = dns_srv.udp_send(src_ip, src_port, DNS_PORT, &resp, || {});
                    answered = true;
                }
            })
            .expect("dns_resolve loopback");

        assert!(answered);
        assert_eq!(resolved, Ipv4Addr::new(198, 51, 100, 7));
    }

    #[test]
    fn https_get_end_to_end_tls13_over_loopback_tcp() {
        let (mut client, mut server) = make_paired_stacks();
        server.tcp_listen(443);

        let mut tls_srv =
            crate::tls::test_server::LoopbackTls13Server::new([0x33; 32], [0x77; 32]);
        let mut srv_conn: Option<usize> = None;
        let mut ch_done = false;
        let mut responded = false;

        let mut entropy = [0u8; 64];
        for (i, b) in entropy.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }

        let resp = client
            .https_get_insecure(
                Ipv4Addr::QEMU_GATEWAY,
                443,
                "secure.cairn.os",
                "/v1/health",
                entropy,
                128,
                || {
                    let _ = server.poll_once();
                    if srv_conn.is_none() {
                        srv_conn = server.tcp_accept(443);
                    }
                    if let Some(cid) = srv_conn
                        && let Ok(chunk) = server.tcp_recv(cid, 0, || {})
                        && !chunk.is_empty()
                    {
                        if !ch_done {
                            let flight = tls_srv
                                .handle_client_hello(&chunk)
                                .expect("server handle ClientHello");
                            if !flight.is_empty() {
                                let _ = server.tcp_send(cid, &flight);
                                ch_done = true;
                            }
                        } else if !responded {
                            let app = tls_srv
                                .handle_client_bytes(&chunk)
                                .expect("server handle client bytes");
                            if !app.is_empty() {
                                assert!(app.starts_with(b"GET /v1/health HTTP/1.1\r\n"));
                                let enc = tls_srv
                                    .encrypt_response_and_close(
                                        b"HTTP/1.1 200 OK\r\n\r\n{\"tls\":\"1.3\"}",
                                    )
                                    .expect("server encrypt response");
                                let _ = server.tcp_send(cid, &enc);
                                let _ = server.tcp_close(cid);
                                responded = true;
                            }
                        }
                    }
                },
            )
            .expect("https_get_insecure over loopback TCP");

        assert!(tls_srv.handshake_done);
        assert!(responded);
        assert_eq!(tls_srv.received_sni.as_deref(), Some("secure.cairn.os"));
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\n{\"tls\":\"1.3\"}");
    }

    #[test]
    fn https_get_verified_strict_over_loopback_tcp_aes128_gcm() {
        use crate::tls::test_server::{LoopbackTls13Server, TEST_NOW_UNIX};

        let (mut client, mut server) = make_paired_stacks();
        server.tcp_listen(443);

        let mut tls_srv = LoopbackTls13Server::new_configured(
            [0x55; 32],
            [0x88; 32],
            TLS_AES_128_GCM_SHA256,
            &["*.cairn.os"],
            TEST_NOW_UNIX - 3600,
            TEST_NOW_UNIX + 3600,
        );
        let root_ca = tls_srv.root_ca_der().to_vec();
        let roots: [&[u8]; 1] = [root_ca.as_slice()];

        let mut srv_conn: Option<usize> = None;
        let mut ch_done = false;
        let mut responded = false;

        let mut entropy = [0u8; 64];
        for (i, b) in entropy.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }

        let resp = client
            .https_get_verified(
                Ipv4Addr::QEMU_GATEWAY,
                443,
                "verified.cairn.os",
                "/v1/verified",
                entropy,
                TlsVerifyMode::Strict {
                    root_cas_der: &roots,
                    now_unix_secs: TEST_NOW_UNIX,
                },
                128,
                || {
                    let _ = server.poll_once();
                    if srv_conn.is_none() {
                        srv_conn = server.tcp_accept(443);
                    }
                    if let Some(cid) = srv_conn
                        && let Ok(chunk) = server.tcp_recv(cid, 0, || {})
                        && !chunk.is_empty()
                    {
                        if !ch_done {
                            let flight = tls_srv
                                .handle_client_hello(&chunk)
                                .expect("server handle ClientHello");
                            if !flight.is_empty() {
                                let _ = server.tcp_send(cid, &flight);
                                ch_done = true;
                            }
                        } else if !responded {
                            let app = tls_srv
                                .handle_client_bytes(&chunk)
                                .expect("server handle client bytes");
                            if !app.is_empty() {
                                let enc = tls_srv
                                    .encrypt_response_and_close(
                                        b"HTTP/1.1 200 OK\r\n\r\nverified-aes-gcm",
                                    )
                                    .expect("server encrypt response");
                                let _ = server.tcp_send(cid, &enc);
                                let _ = server.tcp_close(cid);
                                responded = true;
                            }
                        }
                    }
                },
            )
            .expect("https_get_verified over loopback TCP");

        assert!(tls_srv.handshake_done);
        assert!(responded);
        assert_eq!(tls_srv.received_sni.as_deref(), Some("verified.cairn.os"));
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\nverified-aes-gcm");
    }

    #[test]
    fn https_get_verified_strict_over_loopback_tcp_aes256_gcm_sha384() {
        use crate::tls::test_server::{LoopbackTls13Server, TEST_NOW_UNIX};

        let (mut client, mut server) = make_paired_stacks();
        server.tcp_listen(443);

        let mut tls_srv = LoopbackTls13Server::new_configured(
            [0x66; 32],
            [0x99; 32],
            TLS_AES_256_GCM_SHA384,
            &["*.cairn.os"],
            TEST_NOW_UNIX - 3600,
            TEST_NOW_UNIX + 3600,
        );
        let root_ca = tls_srv.root_ca_der().to_vec();
        let roots: [&[u8]; 1] = [root_ca.as_slice()];

        let mut srv_conn: Option<usize> = None;
        let mut ch_done = false;
        let mut responded = false;

        let mut entropy = [0u8; 64];
        for (i, b) in entropy.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(43).wrapping_add(11);
        }

        let resp = client
            .https_get_verified(
                Ipv4Addr::QEMU_GATEWAY,
                443,
                "sha384.cairn.os",
                "/v1/sha384",
                entropy,
                TlsVerifyMode::Strict {
                    root_cas_der: &roots,
                    now_unix_secs: TEST_NOW_UNIX,
                },
                128,
                || {
                    let _ = server.poll_once();
                    if srv_conn.is_none() {
                        srv_conn = server.tcp_accept(443);
                    }
                    if let Some(cid) = srv_conn
                        && let Ok(chunk) = server.tcp_recv(cid, 0, || {})
                        && !chunk.is_empty()
                    {
                        if !ch_done {
                            let flight = tls_srv
                                .handle_client_hello(&chunk)
                                .expect("server handle ClientHello");
                            if !flight.is_empty() {
                                let _ = server.tcp_send(cid, &flight);
                                ch_done = true;
                            }
                        } else if !responded {
                            let app = tls_srv
                                .handle_client_bytes(&chunk)
                                .expect("server handle client bytes");
                            if !app.is_empty() {
                                let enc = tls_srv
                                    .encrypt_response_and_close(
                                        b"HTTP/1.1 200 OK\r\n\r\nverified-aes256-sha384",
                                    )
                                    .expect("server encrypt response");
                                let _ = server.tcp_send(cid, &enc);
                                let _ = server.tcp_close(cid);
                                responded = true;
                            }
                        }
                    }
                },
            )
            .expect("https_get_verified AES-256-GCM-SHA384 over loopback TCP");

        assert!(tls_srv.handshake_done);
        assert!(responded);
        assert_eq!(tls_srv.received_sni.as_deref(), Some("sha384.cairn.os"));
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\nverified-aes256-sha384");
    }

    #[test]
    fn https_get_default_strict_rejects_untrusted_cert_and_insecure_allows_opt_out() {
        use crate::tls::test_server::{LoopbackTls13Server, TEST_NOW_UNIX};

        assert!(!DEFAULT_ROOT_CAS.is_empty());
        assert_eq!(default_root_ca_ders().len(), DEFAULT_ROOT_CAS.len());

        // 1. Default strict verification via https_get() MUST reject a self-signed cert
        // not chained to DEFAULT_ROOT_CAS.
        {
            let (mut client, mut server) = make_paired_stacks();
            client.set_wall_clock_unix_secs(TEST_NOW_UNIX);
            server.tcp_listen(443);

            let mut tls_srv =
                LoopbackTls13Server::new([0x41; 32], [0x62; 32]);
            let mut srv_conn: Option<usize> = None;
            let mut ch_done = false;
            let entropy = [0x99u8; 64];

            let err = client
                .https_get(
                    Ipv4Addr::QEMU_GATEWAY,
                    443,
                    "selfsigned.cairn.os",
                    "/",
                    entropy,
                    128,
                    || {
                        let _ = server.poll_once();
                        if srv_conn.is_none() {
                            srv_conn = server.tcp_accept(443);
                        }
                        if let Some(cid) = srv_conn
                            && !ch_done
                            && let Ok(chunk) = server.tcp_recv(cid, 0, || {})
                            && !chunk.is_empty()
                        {
                            let flight = tls_srv
                                .handle_client_hello(&chunk)
                                .expect("server handle ClientHello");
                            if !flight.is_empty() {
                                let _ = server.tcp_send(cid, &flight);
                                ch_done = true;
                            }
                        }
                    },
                )
                .expect_err("https_get must default to strict TLS and reject self-signed cert");
            assert_eq!(err, cairn_abi::errno::ERR_PERM);
        }

        // 2. Explicit opt-out via https_get_insecure succeeds against the same self-signed server.
        {
            let (mut client, mut server) = make_paired_stacks();
            server.tcp_listen(443);

            let mut tls_srv =
                LoopbackTls13Server::new([0x41; 32], [0x62; 32]);
            let mut srv_conn: Option<usize> = None;
            let mut ch_done = false;
            let mut responded = false;
            let entropy = [0x99u8; 64];

            let resp = client
                .https_get_insecure(
                    Ipv4Addr::QEMU_GATEWAY,
                    443,
                    "selfsigned.cairn.os",
                    "/opt-out",
                    entropy,
                    128,
                    || {
                        let _ = server.poll_once();
                        if srv_conn.is_none() {
                            srv_conn = server.tcp_accept(443);
                        }
                        if let Some(cid) = srv_conn
                            && let Ok(chunk) = server.tcp_recv(cid, 0, || {})
                            && !chunk.is_empty()
                        {
                            if !ch_done {
                                let flight = tls_srv
                                    .handle_client_hello(&chunk)
                                    .expect("server handle ClientHello");
                                if !flight.is_empty() {
                                    let _ = server.tcp_send(cid, &flight);
                                    ch_done = true;
                                }
                            } else if !responded {
                                let app = tls_srv
                                    .handle_client_bytes(&chunk)
                                    .expect("server handle client bytes");
                                if !app.is_empty() {
                                    let enc = tls_srv
                                        .encrypt_response_and_close(
                                            b"HTTP/1.1 200 OK\r\n\r\ninsecure-ok",
                                        )
                                        .expect("server encrypt response");
                                    let _ = server.tcp_send(cid, &enc);
                                    let _ = server.tcp_close(cid);
                                    responded = true;
                                }
                            }
                        }
                    },
                )
                .expect("https_get_insecure should succeed");
            assert!(responded);
            assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\ninsecure-ok");
        }
    }
}
