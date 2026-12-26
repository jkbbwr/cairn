#![no_std]
//! Cairn OS native userspace VirtIO-PCI 1.0 network driver and zero-dependency
//! Ethernet / ARP / IPv4 / ICMP / UDP / TCP stack.

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod proto;
pub mod sntp;
pub mod stack;
pub mod virtio_net;

pub use proto::{
    ARP_LEN, ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, ETH_ARP, ETH_HEADER_LEN, ETH_IPV4,
    EthHeader, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_HEADER_LEN, IP_PROTO_ICMP, IP_PROTO_TCP,
    IP_PROTO_UDP, IPV4_HEADER_LEN, IcmpEcho, Ipv4Addr, Ipv4Header, MAC_BROADCAST, NetConfig,
    TCP_ACK, TCP_FIN, TCP_HEADER_LEN, TCP_PSH, TCP_RST, TCP_SYN, TcpHeader, UDP_HEADER_LEN,
    UdpHeader, checksum16, encode_eth, encode_icmp_echo, encode_ipv4, encode_tcp, encode_udp,
    parse_icmp_echo, parse_ipv4, parse_tcp, parse_udp, transport_checksum,
};
pub use sntp::{
    DateTime, NTP_UNIX_EPOCH_DELTA, SNTP_PACKET_LEN, SNTP_PORT, SntpTimestamp, encode_sntp_request,
    parse_sntp_response,
};
pub use stack::{NetStack, TcpState};
pub use virtio_net::{
    BAR_MAP_STRIDE, DEFAULT_DMA_IOVA, DEFAULT_MAC, DMA_LEN, MAX_FRAME_LEN, NET_BUF_SIZE,
    NetDevice, VIRTIO_NET_HDR_LEN, VirtioNetDriver,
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

        // Server sends its FIN -> enters LastAck; client ACKs -> Closed; server receives ACK -> Closed.
        server.tcp_close(srv_conn).expect("server FIN");
        assert_eq!(server.tcp_state(srv_conn), Some(TcpState::LastAck));
        let cli_eof = client
            .tcp_recv(cli_conn, 16, || {
                let _ = server.poll_once();
            })
            .expect("client EOF");
        assert!(cli_eof.is_empty());
        let _ = server.poll_once();

        assert_eq!(client.tcp_state(cli_conn), Some(TcpState::Closed));
        assert_eq!(server.tcp_state(srv_conn), Some(TcpState::Closed));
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
}
