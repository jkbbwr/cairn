use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use cairn_abi::errno;

use crate::proto::{Ipv4Addr, NetConfig};
use crate::virtio_net::NetDevice;

use super::NetStack;

type FrameQueue = Rc<RefCell<VecDeque<Vec<u8>>>>;

struct FaultyLoopbackDevice {
    mac: [u8; 6],
    tx: FrameQueue,
    rx: FrameQueue,
}

impl FaultyLoopbackDevice {
    fn pair(mac_a: [u8; 6], mac_b: [u8; 6]) -> (Self, Self, FrameQueue, FrameQueue) {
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
                tx: Rc::clone(&b_to_a),
                rx: Rc::clone(&a_to_b),
            },
            a_to_b,
            b_to_a,
        )
    }
}

impl NetDevice for FaultyLoopbackDevice {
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
            return Err(errno::ERR_OVERFLOW);
        }
        out[..frame.len()].copy_from_slice(&frame);
        Ok(Some(frame.len()))
    }
}

fn setup_connected_pair() -> (
    NetStack<FaultyLoopbackDevice>,
    NetStack<FaultyLoopbackDevice>,
    usize,
    usize,
    FrameQueue,
    FrameQueue,
) {
    let (dev_c, dev_s, c_to_s, s_to_c) = FaultyLoopbackDevice::pair(
        [0x52, 0x54, 0x00, 0xAA, 0xBB, 0x01],
        [0x52, 0x54, 0x00, 0xAA, 0xBB, 0x02],
    );
    let mut client = NetStack::new(dev_c, NetConfig::qemu_slirp());
    let mut server = NetStack::new(
        dev_s,
        NetConfig {
            ip: Ipv4Addr::QEMU_GATEWAY,
            mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Ipv4Addr::QEMU_GATEWAY,
        },
    );
    server.tcp_listen(9000);
    let cli_conn = client
        .tcp_connect(Ipv4Addr::QEMU_GATEWAY, 9000, 32, || {
            let _ = server.poll_once();
        })
        .expect("tcp connect");
    for _ in 0..4 {
        let _ = server.poll_once();
    }
    let srv_conn = server.tcp_accept(9000).expect("tcp accept");
    (client, server, cli_conn, srv_conn, c_to_s, s_to_c)
}

#[test]
fn tcp_out_of_order_segments_reassemble_cleanly() {
    let (mut client, mut server, cli_conn, srv_conn, c_to_s, _s_to_c) = setup_connected_pair();

    // Send 3 separate TCP data segments from client -> server.
    assert_eq!(client.tcp_send(cli_conn, b"FIRST-SEG|"), Ok(10));
    assert_eq!(client.tcp_send(cli_conn, b"SECOND-SEG|"), Ok(11));
    assert_eq!(client.tcp_send(cli_conn, b"THIRD-SEG!"), Ok(10));

    // Reorder wire frames from [seg1, seg2, seg3] into [seg2, seg3, seg1].
    {
        let mut q = c_to_s.borrow_mut();
        assert_eq!(q.len(), 3);
        let seg1 = q.pop_front().unwrap();
        let seg2 = q.pop_front().unwrap();
        let seg3 = q.pop_front().unwrap();
        q.push_back(seg2);
        q.push_back(seg3);
        q.push_back(seg1);
    }

    // Process seg2 and seg3 first: receiver buffers them out-of-order, nothing readable yet.
    assert_eq!(server.poll_once(), Ok(true));
    assert_eq!(server.poll_once(), Ok(true));
    {
        let conn = server.tcp_conns[srv_conn].as_ref().expect("srv conn");
        assert!(conn.rx_buf.is_empty());
        assert_eq!(conn.ooo_buf.len(), 2);
        assert_eq!(conn.ooo_bytes, 21);
    }

    // Process seg1: triggers immediate contiguous drain of seg1 + seg2 + seg3 in exact order!
    assert_eq!(server.poll_once(), Ok(true));
    {
        let conn = server.tcp_conns[srv_conn].as_ref().expect("srv conn");
        assert!(conn.ooo_buf.is_empty());
        assert_eq!(conn.ooo_bytes, 0);
    }
    let received = server.tcp_recv(srv_conn, 0, || {}).expect("reassembled data");
    assert_eq!(received, b"FIRST-SEG|SECOND-SEG|THIRD-SEG!");
}

#[test]
fn tcp_dropped_data_segment_is_automatically_retransmitted() {
    let (mut client, mut server, cli_conn, srv_conn, c_to_s, _s_to_c) = setup_connected_pair();

    assert_eq!(client.tcp_send(cli_conn, b"seg-one/"), Ok(8));
    assert_eq!(client.tcp_send(cli_conn, b"seg-two-dropped/"), Ok(16));
    assert_eq!(client.tcp_send(cli_conn, b"seg-three!"), Ok(10));

    // Simulate packet loss: drop the 2nd data segment in flight!
    {
        let mut q = c_to_s.borrow_mut();
        assert_eq!(q.len(), 3);
        let seg1 = q.pop_front().unwrap();
        let _dropped_seg2 = q.pop_front().unwrap();
        let seg3 = q.pop_front().unwrap();
        q.push_back(seg1);
        q.push_back(seg3);
    }

    // Pump both stacks: seg1 arrives, seg3 is buffered OOO, client RTO fires and
    // retransmits seg2, server reassembles all 34 bytes intact, and client drains tx_unacked!
    let mut received = Vec::new();
    for _ in 0..48 {
        let _ = server.poll_once();
        let _ = client.poll_once();
        if let Ok(chunk) = server.tcp_recv(srv_conn, 0, || {}) {
            received.extend_from_slice(&chunk);
        }
        if received.len() == 34 {
            break;
        }
    }
    assert_eq!(received, b"seg-one/seg-two-dropped/seg-three!");

    // Pump ACKs back to client and confirm tx_unacked queue is completely drained.
    for _ in 0..8 {
        let _ = server.poll_once();
        let _ = client.poll_once();
    }
    let unacked_len = client.tcp_conns[cli_conn]
        .as_ref()
        .expect("conn alive")
        .tx_unacked
        .len();
    assert_eq!(unacked_len, 0);
}

#[test]
fn tcp_isn_is_non_linear_and_mixes_runtime_entropy() {
    let (dev_a, _dev_b, _, _) = FaultyLoopbackDevice::pair(
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        [0x52, 0x54, 0x00, 0x65, 0x43, 0x21],
    );
    let (dev_c, _dev_d, _, _) = FaultyLoopbackDevice::pair(
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        [0x52, 0x54, 0x00, 0x65, 0x43, 0x21],
    );

    let mut s1 = NetStack::new(dev_a, NetConfig::qemu_slirp());
    let mut s2 = NetStack::new(dev_c, NetConfig::qemu_slirp());

    let isn1 = s1.next_isn(50000, Ipv4Addr::QEMU_GATEWAY, 443);
    let isn2 = s1.next_isn(50000, Ipv4Addr::QEMU_GATEWAY, 443);
    let isn3 = s1.next_isn(50000, Ipv4Addr::QEMU_GATEWAY, 443);

    // Must not use constant linear increment (e.g. old `mac + 0x0001_0001`).
    assert_ne!(isn2.wrapping_sub(isn1), 0x0001_0001);
    assert_ne!(isn3.wrapping_sub(isn2), isn2.wrapping_sub(isn1));

    // Two distinct stack instances with identical MAC/IP must still yield different ISNs.
    let isn_other = s2.next_isn(50000, Ipv4Addr::QEMU_GATEWAY, 443);
    assert_ne!(isn1, isn_other);

    // Mixing caller entropy mutates the secret state.
    let secret_before = s1.isn_secret;
    s1.mix_isn_entropy(b"hardware-rng-sample");
    assert_ne!(s1.isn_secret, secret_before);
}

#[test]
fn tcp_rst_validates_seq_and_does_not_overwrite_remote_mac() {
    use crate::proto::{
        ETH_IPV4, EthHeader, IP_PROTO_TCP, TCP_ACK, TCP_RST, encode_eth, encode_ipv4, encode_tcp,
        parse_ipv4, parse_tcp,
    };
    use super::TcpState;

    let (client, mut server, cli_conn, srv_conn, c_to_s, s_to_c) = setup_connected_pair();

    let (cli_port, srv_port, expected_rcv_nxt, orig_remote_mac) = {
        let conn = server.tcp_conns[srv_conn].as_ref().expect("srv conn");
        (
            conn.remote_port,
            conn.local_port,
            conn.rcv_nxt,
            conn.remote_mac,
        )
    };
    let rogue_mac = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01];

    // 1. Spoofed out-of-window RST from a rogue MAC -> MUST be ignored AND must NOT overwrite remote_mac!
    let bad_rst_oob = encode_tcp(
        Ipv4Addr::QEMU_GUEST,
        Ipv4Addr::QEMU_GATEWAY,
        cli_port,
        srv_port,
        expected_rcv_nxt.wrapping_add(100_000),
        0,
        TCP_RST,
        16384,
        &[],
    );
    let ip_oob = encode_ipv4(
        Ipv4Addr::QEMU_GUEST,
        Ipv4Addr::QEMU_GATEWAY,
        IP_PROTO_TCP,
        77,
        &bad_rst_oob,
    );
    let frame_oob = encode_eth(server.mac(), rogue_mac, ETH_IPV4, &ip_oob);
    c_to_s.borrow_mut().push_back(frame_oob);

    assert_eq!(server.poll_once(), Ok(true));
    assert_eq!(server.tcp_state(srv_conn), Some(TcpState::Established));
    assert_eq!(
        server.tcp_conns[srv_conn].as_ref().unwrap().remote_mac,
        orig_remote_mac
    );
    assert!(s_to_c.borrow().is_empty());

    // 2. Spoofed in-window non-exact RST from rogue MAC -> RFC 5961 challenge ACK to orig_remote_mac,
    //    connection remains Established, remote_mac untouched!
    let bad_rst_inwin = encode_tcp(
        Ipv4Addr::QEMU_GUEST,
        Ipv4Addr::QEMU_GATEWAY,
        cli_port,
        srv_port,
        expected_rcv_nxt.wrapping_add(16),
        0,
        TCP_RST,
        16384,
        &[],
    );
    let ip_inwin = encode_ipv4(
        Ipv4Addr::QEMU_GUEST,
        Ipv4Addr::QEMU_GATEWAY,
        IP_PROTO_TCP,
        78,
        &bad_rst_inwin,
    );
    let frame_inwin = encode_eth(server.mac(), rogue_mac, ETH_IPV4, &ip_inwin);
    c_to_s.borrow_mut().push_back(frame_inwin);

    assert_eq!(server.poll_once(), Ok(true));
    assert_eq!(server.tcp_state(srv_conn), Some(TcpState::Established));
    assert_eq!(
        server.tcp_conns[srv_conn].as_ref().unwrap().remote_mac,
        orig_remote_mac
    );

    // Verify challenge ACK was sent to original peer MAC (not rogue_mac).
    let challenge = s_to_c
        .borrow_mut()
        .pop_front()
        .expect("RFC 5961 challenge ACK");
    let (eth, eth_pl) = EthHeader::parse(&challenge).expect("eth");
    assert_eq!(eth.dst, orig_remote_mac);
    let (ip, ip_pl) = parse_ipv4(eth_pl).expect("ip");
    let (tcp, _) = parse_tcp(ip.src, ip.dst, ip_pl).expect("tcp");
    assert_eq!(tcp.flags, TCP_ACK);
    assert_eq!(tcp.ack, expected_rcv_nxt);

    // 3. Valid exact-sequence RST (`seq == rcv_nxt`) tears down the connection cleanly.
    let valid_rst = encode_tcp(
        Ipv4Addr::QEMU_GUEST,
        Ipv4Addr::QEMU_GATEWAY,
        cli_port,
        srv_port,
        expected_rcv_nxt,
        0,
        TCP_RST,
        16384,
        &[],
    );
    let ip_valid = encode_ipv4(
        Ipv4Addr::QEMU_GUEST,
        Ipv4Addr::QEMU_GATEWAY,
        IP_PROTO_TCP,
        79,
        &valid_rst,
    );
    let frame_valid = encode_eth(server.mac(), orig_remote_mac, ETH_IPV4, &ip_valid);
    c_to_s.borrow_mut().push_back(frame_valid);

    assert_eq!(server.poll_once(), Ok(true));
    assert_eq!(server.tcp_state(srv_conn), Some(TcpState::Closed));

    // Keep client live until end so paired queues stay valid.
    assert_eq!(client.tcp_state(cli_conn), Some(TcpState::Established));
}

#[test]
fn arp_table_bounded_eviction_and_unsolicited_reply_rejection() {
    use crate::proto::{
        ARP_OP_REPLY, ArpPacket, ETH_ARP, ETH_IPV4, IP_PROTO_UDP, encode_eth, encode_ipv4,
        encode_udp,
    };

    let (dev_a, _dev_b, _a_to_b, b_to_a) = FaultyLoopbackDevice::pair(
        [0x52, 0x54, 0x00, 0x11, 0x22, 0x33],
        [0x52, 0x54, 0x00, 0x44, 0x55, 0x66],
    );
    let mut stack = NetStack::new(dev_a, NetConfig::qemu_slirp());

    // 1. Unsolicited ARP reply (not in arp_pending) MUST be ignored!
    let unsolicited_ip = Ipv4Addr::new(10, 0, 2, 99);
    let rogue_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    let arp_reply = ArpPacket {
        oper: ARP_OP_REPLY,
        sha: rogue_mac,
        spa: unsolicited_ip,
        tha: stack.mac(),
        tpa: stack.config().ip,
    };
    let arp_frame = encode_eth(stack.mac(), rogue_mac, ETH_ARP, &arp_reply.encode());
    b_to_a.borrow_mut().push_back(arp_frame);
    assert_eq!(stack.poll_once(), Ok(true));
    assert_eq!(stack.arp_lookup(unsolicited_ip), None);
    assert_eq!(stack.arp_len(), 0);

    // 2. Spoofed on-subnet IPv4 frame MUST NOT passively populate arp_table!
    let spoof_ip = Ipv4Addr::new(10, 0, 2, 88);
    let udp = encode_udp(spoof_ip, stack.config().ip, 1234, 5678, b"spoof");
    let ip_pkt = encode_ipv4(spoof_ip, stack.config().ip, IP_PROTO_UDP, 1, &udp);
    let ip_frame = encode_eth(stack.mac(), rogue_mac, ETH_IPV4, &ip_pkt);
    b_to_a.borrow_mut().push_back(ip_frame);
    assert_eq!(stack.poll_once(), Ok(true));
    assert_eq!(stack.arp_lookup(spoof_ip), None);
    assert_eq!(stack.arp_len(), 0);

    // 3. Explicit ARP table inserts are capped at 64 entries with oldest-entry FIFO eviction.
    for i in 1u8..=80 {
        let ip = Ipv4Addr::new(10, 0, 2, i);
        let mac = [0x02, 0x00, 0x00, 0x00, 0x01, i];
        stack.arp_insert(ip, mac);
    }
    assert_eq!(stack.arp_len(), 64);
    // Oldest 16 entries (1..=16) evicted; newest 64 (17..=80) retained.
    assert_eq!(stack.arp_lookup(Ipv4Addr::new(10, 0, 2, 1)), None);
    assert_eq!(stack.arp_lookup(Ipv4Addr::new(10, 0, 2, 16)), None);
    assert_eq!(
        stack.arp_lookup(Ipv4Addr::new(10, 0, 2, 17)),
        Some([0x02, 0x00, 0x00, 0x00, 0x01, 17])
    );
    assert_eq!(
        stack.arp_lookup(Ipv4Addr::new(10, 0, 2, 80)),
        Some([0x02, 0x00, 0x00, 0x00, 0x01, 80])
    );
}

#[test]
fn dhcp_four_way_handshake_and_config_application() {
    use crate::dhcp::{
        DHCP_ACK, DHCP_CLIENT_PORT, DHCP_DISCOVER, DHCP_OFFER, DHCP_REQUEST, DHCP_SERVER_PORT,
        DhcpLease, encode_dhcp_reply, parse_dhcp_message,
    };
    use crate::proto::{
        ETH_IPV4, EthHeader, IP_PROTO_UDP, MAC_BROADCAST, encode_eth, encode_ipv4, encode_udp,
        parse_ipv4, parse_udp,
    };

    let client_mac = [0x52, 0x54, 0x00, 0xDE, 0xAD, 0x01];
    let server_mac = [0x52, 0x54, 0x00, 0xDE, 0xAD, 0x02];
    let (dev_client, _dev_srv, c_to_s, s_to_c) =
        FaultyLoopbackDevice::pair(client_mac, server_mac);

    // Client starts completely unconfigured (`0.0.0.0`).
    let unconfigured = NetConfig {
        ip: Ipv4Addr::UNSPECIFIED,
        mask: Ipv4Addr::UNSPECIFIED,
        gateway: Ipv4Addr::UNSPECIFIED,
    };
    let mut client = NetStack::new(dev_client, unconfigured);

    let offered_lease = DhcpLease {
        ip: Ipv4Addr::new(10, 42, 0, 50),
        netmask: Ipv4Addr::new(255, 255, 255, 0),
        gateway: Ipv4Addr::new(10, 42, 0, 1),
        dns: Some(Ipv4Addr::new(10, 42, 0, 53)),
        server_ip: Ipv4Addr::new(10, 42, 0, 1),
        lease_secs: 7_200,
    };

    let mut saw_discover = false;
    let mut saw_request = false;

    let lease = client
        .dhcp_acquire(64, || {
            while let Some(frame) = c_to_s.borrow_mut().pop_front() {
                let (eth, eth_pl) = EthHeader::parse(&frame).expect("eth");
                assert_eq!(eth.dst, MAC_BROADCAST);
                assert_eq!(eth.src, client_mac);
                assert_eq!(eth.ethertype, ETH_IPV4);

                let (ip, ip_pl) = parse_ipv4(eth_pl).expect("ipv4");
                assert_eq!(ip.src, Ipv4Addr::UNSPECIFIED);
                assert_eq!(ip.dst, Ipv4Addr::BROADCAST);
                assert_eq!(ip.protocol, IP_PROTO_UDP);

                let (udp, udp_pl) = parse_udp(ip.src, ip.dst, ip_pl).expect("udp");
                assert_eq!(udp.src_port, DHCP_CLIENT_PORT);
                assert_eq!(udp.dst_port, DHCP_SERVER_PORT);

                let msg = parse_dhcp_message(udp_pl).expect("dhcp msg");
                assert_eq!(msg.chaddr, client_mac);

                let reply_type = match msg.msg_type {
                    DHCP_DISCOVER => {
                        saw_discover = true;
                        DHCP_OFFER
                    }
                    DHCP_REQUEST => {
                        saw_request = true;
                        assert_eq!(msg.requested_ip, Some(offered_lease.ip));
                        assert_eq!(msg.server_id, Some(offered_lease.server_ip));
                        DHCP_ACK
                    }
                    other => panic!("unexpected dhcp msg_type {other}"),
                };

                let reply_dhcp =
                    encode_dhcp_reply(msg.xid, client_mac, reply_type, &offered_lease);
                let reply_udp = encode_udp(
                    offered_lease.server_ip,
                    Ipv4Addr::BROADCAST,
                    DHCP_SERVER_PORT,
                    DHCP_CLIENT_PORT,
                    &reply_dhcp,
                );
                let reply_ip = encode_ipv4(
                    offered_lease.server_ip,
                    Ipv4Addr::BROADCAST,
                    IP_PROTO_UDP,
                    10,
                    &reply_udp,
                );
                let reply_frame = encode_eth(MAC_BROADCAST, server_mac, ETH_IPV4, &reply_ip);
                s_to_c.borrow_mut().push_back(reply_frame);
            }
        })
        .expect("dhcp_acquire succeeds");

    assert!(saw_discover);
    assert!(saw_request);
    assert_eq!(lease, offered_lease);
    assert_eq!(
        client.config(),
        NetConfig {
            ip: Ipv4Addr::new(10, 42, 0, 50),
            mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Ipv4Addr::new(10, 42, 0, 1),
        }
    );
}

#[test]
fn tcp_receive_window_advertisement_and_rx_bound() {
    use crate::proto::{
        ETH_IPV4, EthHeader, IP_PROTO_TCP, TCP_ACK, TCP_PSH, encode_eth, encode_ipv4, encode_tcp,
        parse_ipv4, parse_tcp,
    };
    use super::TCP_MAX_RX_WINDOW;

    let (mut client, mut server, cli_conn, srv_conn, c_to_s, s_to_c) = setup_connected_pair();

    // Initially empty rx_buf advertises max 16-bit window (65535).
    assert_eq!(server.tcp_rcv_window(srv_conn), Some(u16::MAX));

    // Send 1000 bytes without server draining rx_buf -> server ACK must advertise 65536 - 1000 = 64536.
    assert_eq!(client.tcp_send(cli_conn, &[0x5Au8; 1000]), Ok(1000));
    assert_eq!(server.poll_once(), Ok(true));
    assert_eq!(server.tcp_rcv_window(srv_conn), Some((TCP_MAX_RX_WINDOW - 1000) as u16));

    let ack_frame = s_to_c.borrow_mut().pop_front().expect("server ACK");
    let (_, eth_pl) = EthHeader::parse(&ack_frame).expect("eth");
    let (ip, ip_pl) = parse_ipv4(eth_pl).expect("ip");
    let (tcp, _) = parse_tcp(ip.src, ip.dst, ip_pl).expect("tcp");
    assert_eq!(tcp.flags, TCP_ACK);
    assert_eq!(tcp.window, (TCP_MAX_RX_WINDOW - 1000) as u16);

    // Deliver the ACK to client and confirm client tracks peer_window accurately.
    s_to_c.borrow_mut().push_back(ack_frame);
    assert_eq!(client.poll_once(), Ok(true));
    assert_eq!(
        client.tcp_peer_window(cli_conn),
        Some((TCP_MAX_RX_WINDOW - 1000) as u16)
    );

    // Fill server rx_buf to exact TCP_MAX_RX_WINDOW ceiling using raw in-order segments.
    let (cli_port, srv_port, cli_mac) = {
        let conn = server.tcp_conns[srv_conn].as_ref().unwrap();
        (conn.remote_port, conn.local_port, conn.remote_mac)
    };
    let mut next_seq = server.tcp_conns[srv_conn].as_ref().unwrap().rcv_nxt;
    let remaining = TCP_MAX_RX_WINDOW - 1000;
    let mut pushed = 0usize;
    let mut ip_id = 100u16;
    while pushed < remaining {
        let chunk_len = (remaining - pushed).min(1460);
        let payload = alloc::vec![0x77u8; chunk_len];
        let seg = encode_tcp(
            Ipv4Addr::QEMU_GUEST,
            Ipv4Addr::QEMU_GATEWAY,
            cli_port,
            srv_port,
            next_seq,
            server.tcp_conns[srv_conn].as_ref().unwrap().rcv_nxt,
            TCP_PSH | TCP_ACK,
            u16::MAX,
            &payload,
        );
        let ip_pkt = encode_ipv4(
            Ipv4Addr::QEMU_GUEST,
            Ipv4Addr::QEMU_GATEWAY,
            IP_PROTO_TCP,
            ip_id,
            &seg,
        );
        ip_id = ip_id.wrapping_add(1);
        c_to_s
            .borrow_mut()
            .push_back(encode_eth(server.mac(), cli_mac, ETH_IPV4, &ip_pkt));
        assert_eq!(server.poll_once(), Ok(true));
        next_seq = next_seq.wrapping_add(chunk_len as u32);
        pushed += chunk_len;
    }

    // rx_buf is now completely full (65_536 bytes) and advertises zero window!
    assert_eq!(
        server.tcp_conns[srv_conn].as_ref().unwrap().rx_buf.len(),
        TCP_MAX_RX_WINDOW
    );
    assert_eq!(server.tcp_rcv_window(srv_conn), Some(0));

    // Check last ACK on wire advertised window == 0.
    let last_ack = s_to_c.borrow_mut().pop_back().expect("zero-window ACK");
    s_to_c.borrow_mut().clear();
    let (_, eth_pl) = EthHeader::parse(&last_ack).expect("eth");
    let (ip, ip_pl) = parse_ipv4(eth_pl).expect("ip");
    let (tcp, _) = parse_tcp(ip.src, ip.dst, ip_pl).expect("tcp");
    assert_eq!(tcp.window, 0);

    // Extra bytes arriving when rx_buf is full MUST NOT exceed TCP_MAX_RX_WINDOW or advance rcv_nxt.
    let seg_over = encode_tcp(
        Ipv4Addr::QEMU_GUEST,
        Ipv4Addr::QEMU_GATEWAY,
        cli_port,
        srv_port,
        next_seq,
        0,
        TCP_PSH | TCP_ACK,
        u16::MAX,
        b"overflow-dropped",
    );
    let ip_over = encode_ipv4(
        Ipv4Addr::QEMU_GUEST,
        Ipv4Addr::QEMU_GATEWAY,
        IP_PROTO_TCP,
        999,
        &seg_over,
    );
    c_to_s
        .borrow_mut()
        .push_back(encode_eth(server.mac(), cli_mac, ETH_IPV4, &ip_over));
    assert_eq!(server.poll_once(), Ok(true));
    assert_eq!(
        server.tcp_conns[srv_conn].as_ref().unwrap().rx_buf.len(),
        TCP_MAX_RX_WINDOW
    );
    assert_eq!(server.tcp_conns[srv_conn].as_ref().unwrap().rcv_nxt, next_seq);

    // Draining rx_buf restores full window and emits a window-update ACK.
    s_to_c.borrow_mut().clear();
    let drained = server.tcp_recv(srv_conn, 0, || {}).expect("drain full rx_buf");
    assert_eq!(drained.len(), TCP_MAX_RX_WINDOW);
    assert_eq!(server.tcp_rcv_window(srv_conn), Some(u16::MAX));
    let wnd_update = s_to_c.borrow_mut().pop_front().expect("window update ACK");
    let (_, eth_pl) = EthHeader::parse(&wnd_update).expect("eth");
    let (ip, ip_pl) = parse_ipv4(eth_pl).expect("ip");
    let (tcp, _) = parse_tcp(ip.src, ip.dst, ip_pl).expect("tcp");
    assert_eq!(tcp.flags, TCP_ACK);
    assert_eq!(tcp.window, u16::MAX);
}

#[test]
fn tcp_peer_window_throttles_inflight_and_allows_zero_window_probe() {
    use crate::proto::{
        ETH_IPV4, IP_PROTO_TCP, TCP_ACK, encode_eth, encode_ipv4, encode_tcp,
    };

    let (mut client, server, cli_conn, srv_conn, c_to_s, s_to_c) = setup_connected_pair();

    let client_mac = client.mac();
    let (cli_port, srv_port, srv_mac) = {
        let c = client.tcp_conns[cli_conn].as_ref().unwrap();
        (c.local_port, c.remote_port, c.remote_mac)
    };
    let inject_peer_ack = |ack_num: u32, window: u16, id: u16| {
        let srv_seq = server.tcp_conns[srv_conn].as_ref().unwrap().rcv_nxt;
        let seg = encode_tcp(
            Ipv4Addr::QEMU_GATEWAY,
            Ipv4Addr::QEMU_GUEST,
            srv_port,
            cli_port,
            srv_seq,
            ack_num,
            TCP_ACK,
            window,
            &[],
        );
        let ip_pkt = encode_ipv4(
            Ipv4Addr::QEMU_GATEWAY,
            Ipv4Addr::QEMU_GUEST,
            IP_PROTO_TCP,
            id,
            &seg,
        );
        s_to_c
            .borrow_mut()
            .push_back(encode_eth(client_mac, srv_mac, ETH_IPV4, &ip_pkt));
    };

    // 1. Peer advertises a tight 1000-byte window.
    assert_eq!(client.tcp_conns[cli_conn].as_ref().unwrap().tx_unacked.len(), 0);
    let snd_una = server.tcp_conns[srv_conn].as_ref().unwrap().rcv_nxt;
    inject_peer_ack(snd_una, 1000, 1);
    assert_eq!(client.poll_once(), Ok(true));
    assert_eq!(client.tcp_peer_window(cli_conn), Some(1000));

    // Attempt to send 3000 bytes -> throttled strictly to 1000 bytes!
    let big = alloc::vec![0xABu8; 3000];
    assert_eq!(client.tcp_send(cli_conn, &big), Ok(1000));
    assert_eq!(c_to_s.borrow().len(), 1);
    // Window is now full (1000 in flight) -> further sends return Ok(0) with no frames emitted.
    assert_eq!(client.tcp_send(cli_conn, &big[1000..]), Ok(0));
    assert_eq!(c_to_s.borrow().len(), 1);

    // 2. Peer ACKs the 1000 bytes but advertises zero window (`window == 0`).
    c_to_s.borrow_mut().clear();
    inject_peer_ack(snd_una.wrapping_add(1000), 0, 2);
    assert_eq!(client.poll_once(), Ok(true));
    assert_eq!(client.tcp_peer_window(cli_conn), Some(0));

    // `max_flight = peer_window.max(1) = 1`: allows exactly a 1-byte zero-window probe.
    assert_eq!(client.tcp_send(cli_conn, &big[1000..]), Ok(1));
    assert_eq!(c_to_s.borrow().len(), 1);
    // While the 1-byte probe is in flight, no additional bytes may be transmitted.
    assert_eq!(client.tcp_send(cli_conn, &big[1001..]), Ok(0));

    // 3. Peer ACKs the 1-byte probe and reopens window to 4096 -> remaining 1999 bytes flow freely.
    c_to_s.borrow_mut().clear();
    inject_peer_ack(snd_una.wrapping_add(1001), 4096, 3);
    assert_eq!(client.poll_once(), Ok(true));
    assert_eq!(client.tcp_peer_window(cli_conn), Some(4096));
    assert_eq!(client.tcp_send(cli_conn, &big[1001..]), Ok(1999));
}

#[test]
fn tcp_jacobson_karels_rto_adaptation_and_backoff() {
    use super::tcp::RttEstimator;

    // 1. Verify exact RFC 6298 fixed-point SRTT/RTTVAR/RTO arithmetic in ms mode.
    let mut est = RttEstimator::for_millis();
    assert_eq!(est.rto(), 1_000);

    // First sample R = 100 ms -> SRTT = 100, RTTVAR = 50, RTO = 100 + 4*50 = 300 ms.
    est.update(100);
    assert_eq!(est.srtt(), 100);
    assert_eq!(est.rttvar(), 50);
    assert_eq!(est.rto(), 300);

    // Second sample R = 120 ms -> RTTVAR = 42 (4*RTTVAR=170), SRTT = 102, RTO = 102 + 170 = 272 ms.
    est.update(120);
    assert_eq!(est.srtt(), 102);
    assert_eq!(est.rttvar(), 42);
    assert_eq!(est.rto(), 272);

    // Large latency spike R = 500 ms -> RTO increases sharply to absorb jitter.
    est.update(500);
    assert!(est.rto() > 500);

    // Exponential backoff doubles RTO and caps cleanly at 60_000 ms.
    let before = est.rto();
    est.backoff();
    assert_eq!(est.rto(), (before * 2).min(60_000));
    for _ in 0..20 {
        est.backoff();
    }
    assert_eq!(est.rto(), 60_000);

    // 2. End-to-end real-time ms clock retransmission test on NetStack.
    let (dev_c, dev_s, c_to_s, _s_to_c) = FaultyLoopbackDevice::pair(
        [0x52, 0x54, 0x00, 0x33, 0x44, 0x01],
        [0x52, 0x54, 0x00, 0x33, 0x44, 0x02],
    );
    let mut client = NetStack::new(dev_c, NetConfig::qemu_slirp());
    let mut server = NetStack::new(
        dev_s,
        NetConfig {
            ip: Ipv4Addr::QEMU_GATEWAY,
            mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Ipv4Addr::QEMU_GATEWAY,
        },
    );
    let mut now_ms = 1_000u64;
    client.set_monotonic_ms(now_ms);
    server.set_monotonic_ms(now_ms);
    server.tcp_listen(7000);

    let cli_conn = client
        .tcp_connect(Ipv4Addr::QEMU_GATEWAY, 7000, 32, || {
            let _ = server.poll_once();
        })
        .expect("ms-mode connect");
    for _ in 0..4 {
        let _ = server.poll_once();
    }
    let srv_conn = server.tcp_accept(7000).expect("accept");

    // Measure a 100 ms RTT sample on a real data segment -> SRTT/RTTVAR adapt RTO cleanly!
    assert_eq!(client.tcp_send(cli_conn, b"probe"), Ok(5));
    assert_eq!(server.poll_once(), Ok(true));
    assert_eq!(server.tcp_recv(srv_conn, 0, || {}).expect("probe"), b"probe");
    now_ms += 100;
    client.set_monotonic_ms(now_ms);
    server.set_monotonic_ms(now_ms);
    assert_eq!(client.poll_once(), Ok(true));

    let adapted_rto = client.tcp_rto(cli_conn).expect("rto");
    assert!(adapted_rto >= 200 && adapted_rto <= 1_000);

    // Send a segment and drop it in flight.
    assert_eq!(client.tcp_send(cli_conn, b"ms-retransmit-test"), Ok(18));
    c_to_s.borrow_mut().clear();

    // Advance less than adapted_rto -> MUST NOT retransmit prematurely.
    now_ms += adapted_rto - 1;
    client.set_monotonic_ms(now_ms);
    let _ = client.poll_once();
    assert!(c_to_s.borrow().is_empty());

    // Advance 1 more ms -> RTO fires and retransmits!
    now_ms += 1;
    client.set_monotonic_ms(now_ms);
    let _ = client.poll_once();
    assert_eq!(c_to_s.borrow().len(), 1);
    // RTO backed off cleanly.
    assert_eq!(client.tcp_rto(cli_conn), Some(adapted_rto * 2));

    // Deliver retransmitted segment to server.
    assert_eq!(server.poll_once(), Ok(true));
    assert_eq!(
        server.tcp_recv(srv_conn, 0, || {}).expect("recv"),
        b"ms-retransmit-test"
    );
}

#[test]
fn tcp_closed_and_time_wait_slots_are_reused_across_many_connections() {
    let (dev_c, dev_s, _, _) = FaultyLoopbackDevice::pair(
        [0x52, 0x54, 0x00, 0x77, 0x88, 0x01],
        [0x52, 0x54, 0x00, 0x77, 0x88, 0x02],
    );
    let mut client = NetStack::new(dev_c, NetConfig::qemu_slirp());
    let mut server = NetStack::new(
        dev_s,
        NetConfig {
            ip: Ipv4Addr::QEMU_GATEWAY,
            mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Ipv4Addr::QEMU_GATEWAY,
        },
    );
    server.tcp_listen(80);

    // Run 80 sequential connections (> 64!) alternating active-closer roles so BOTH
    // `Closed` (passive closer) and expired `TimeWait` (active closer) slots are exercised.
    for i in 0..80usize {
        let cli_conn = client
            .tcp_connect(Ipv4Addr::QEMU_GATEWAY, 80, 32, || {
                let _ = server.poll_once();
            })
            .expect("connect");
        for _ in 0..4 {
            let _ = server.poll_once();
        }
        let srv_conn = server.tcp_accept(80).expect("accept");

        assert_eq!(client.tcp_send(cli_conn, b"GET / HTTP/1.0\r\n\r\n"), Ok(18));
        let req = server
            .tcp_recv(srv_conn, 16, || {
                let _ = client.poll_once();
            })
            .expect("server recv");
        assert_eq!(req, b"GET / HTTP/1.0\r\n\r\n");

        assert_eq!(server.tcp_send(srv_conn, b"OK"), Ok(2));
        let resp = client
            .tcp_recv(cli_conn, 16, || {
                let _ = server.poll_once();
            })
            .expect("client recv");
        assert_eq!(resp, b"OK");

        if i % 2 == 0 {
            // Server closes first (httpd pattern -> server enters TimeWait, client enters Closed).
            server.tcp_close(srv_conn).expect("srv close");
            let eof = client
                .tcp_recv(cli_conn, 16, || {
                    let _ = server.poll_once();
                })
                .expect("cli eof");
            assert!(eof.is_empty());
            client.tcp_close(cli_conn).expect("cli close");
            for _ in 0..12 {
                let _ = server.poll_once();
                let _ = client.poll_once();
            }
        } else {
            // Client closes first (client enters TimeWait, server enters Closed).
            client.tcp_close(cli_conn).expect("cli close");
            let eof = server
                .tcp_recv(srv_conn, 16, || {
                    let _ = client.poll_once();
                })
                .expect("srv eof");
            assert!(eof.is_empty());
            server.tcp_close(srv_conn).expect("srv close");
            for _ in 0..12 {
                let _ = client.poll_once();
                let _ = server.poll_once();
            }
        }
    }

    // Across 80 sequential connections, slot tables MUST NOT grow linearly!
    assert!(
        server.tcp_slot_count() <= 4,
        "server leaked tcp_conns slots: {}",
        server.tcp_slot_count()
    );
    assert!(
        client.tcp_slot_count() <= 4,
        "client leaked tcp_conns slots: {}",
        client.tcp_slot_count()
    );
}

#[test]
fn tcp_listen_is_idempotent_and_pop_accepted_drains_multi_port_connections() {
    let (dev_c, dev_s, _, _) = FaultyLoopbackDevice::pair(
        [0x52, 0x54, 0x00, 0x99, 0x11, 0x01],
        [0x52, 0x54, 0x00, 0x99, 0x11, 0x02],
    );
    let mut client = NetStack::new(dev_c, NetConfig::qemu_slirp());
    let mut server = NetStack::new(
        dev_s,
        NetConfig {
            ip: Ipv4Addr::QEMU_GATEWAY,
            mask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Ipv4Addr::QEMU_GATEWAY,
        },
    );

    // Repeated tcp_listen calls on the same port must remain idempotent.
    server.tcp_listen(8080);
    server.tcp_listen(8080);
    server.tcp_listen(8080);
    server.tcp_listen(8443);
    assert!(server.tcp_is_listening(8080));
    assert!(server.tcp_is_listening(8443));
    assert_eq!(server.tcp_listeners.iter().filter(|&&p| p == 8080).count(), 1);

    let c1 = client
        .tcp_connect(Ipv4Addr::QEMU_GATEWAY, 8080, 32, || {
            let _ = server.poll_once();
        })
        .expect("connect 8080");
    let c2 = client
        .tcp_connect(Ipv4Addr::QEMU_GATEWAY, 8443, 32, || {
            let _ = server.poll_once();
        })
        .expect("connect 8443");
    for _ in 0..6 {
        let _ = server.poll_once();
    }
    assert_eq!(server.tcp_accept_pending(), 2);

    let (p1, s1, ip1, port1) = server.tcp_pop_accepted().expect("pop first");
    let (p2, s2, ip2, port2) = server.tcp_pop_accepted().expect("pop second");
    assert_eq!(server.tcp_pop_accepted(), None);
    assert_eq!(server.tcp_accept_pending(), 0);
    assert_eq!((p1, ip1), (8080, Ipv4Addr::QEMU_GUEST));
    assert_eq!((p2, ip2), (8443, Ipv4Addr::QEMU_GUEST));
    assert_ne!(port1, 0);
    assert_ne!(port2, 0);
    assert_ne!(s1, s2);

    // Unlistening stops future connections while preserving active established streams.
    server.tcp_unlisten(8080);
    assert!(!server.tcp_is_listening(8080));
    assert!(server.tcp_is_listening(8443));
    assert_eq!(client.tcp_send(c1, b"still-open"), Ok(10));
    let got = server
        .tcp_recv(s1, 16, || {
            let _ = client.poll_once();
        })
        .expect("recv on active conn after unlisten");
    assert_eq!(got, b"still-open");

    let _ = client.tcp_close(c1);
    let _ = client.tcp_close(c2);
    let _ = server.tcp_close(s1);
    let _ = server.tcp_close(s2);
}

#[test]
fn ipv6_ndp_ns_na_ra_slaac_and_ping6() {
    use crate::ipv6::{
        ETHERTYPE_IPV6, IPV6_NEXT_ICMPV6, Ipv6Addr, NdpPrefixInfo, RouterAdvertisement,
        encode_ipv6, encode_router_advertisement, parse_ipv6, parse_router_solicitation,
    };
    use crate::proto::{EthHeader, encode_eth};

    let mac_a = [0x52, 0x54, 0x00, 0x10, 0x20, 0x30];
    let mac_b = [0x52, 0x54, 0x00, 0x40, 0x50, 0x60];
    let (dev_a, dev_b, a_to_b, b_to_a) = FaultyLoopbackDevice::pair(mac_a, mac_b);

    let mut host = NetStack::new(dev_a, NetConfig::qemu_slirp());
    let mut peer = NetStack::new(dev_b, NetConfig::qemu_slirp());

    // Verify automatic EUI-64 link-local derivation.
    assert_eq!(host.ipv6_link_local(), Ipv6Addr::from_eui64_link_local(mac_a));
    assert_eq!(peer.ipv6_link_local(), Ipv6Addr::from_eui64_link_local(mac_b));
    assert!(host.ipv6_link_local().is_link_local());

    // 1. NDP Neighbor Solicitation / Advertisement resolves peer's link-local MAC.
    assert_eq!(host.ndp_lookup(peer.ipv6_link_local()), None);
    let resolved_mac = host
        .resolve_ndp(peer.ipv6_link_local(), 32, || {
            let _ = peer.poll_once();
        })
        .expect("NDP resolve");
    assert_eq!(resolved_mac, mac_b);
    assert_eq!(host.ndp_lookup(peer.ipv6_link_local()), Some(mac_b));
    assert_eq!(peer.ndp_lookup(host.ipv6_link_local()), Some(mac_a));

    // 2. ICMPv6 Echo Request / Reply (ping6) roundtrip.
    let seq = host
        .ping6(peer.ipv6_link_local(), 42, 32, || {
            let _ = peer.poll_once();
        })
        .expect("ping6");
    assert_eq!(seq, 42);

    // 3. Router Solicitation + Router Advertisement installs default router & SLAAC global IPv6.
    host.send_router_solicitation().expect("send RS");
    let rs_frame = a_to_b.borrow_mut().pop_front().expect("RS frame on wire");
    let (eth, eth_pl) = EthHeader::parse(&rs_frame).expect("eth");
    assert_eq!(eth.ethertype, ETHERTYPE_IPV6);
    assert_eq!(eth.dst, Ipv6Addr::ALL_ROUTERS_MULTICAST.multicast_mac());
    let (ip6, ip6_pl) = parse_ipv6(eth_pl).expect("ipv6");
    assert_eq!(ip6.hop_limit, 255);
    let rs = parse_router_solicitation(ip6.src, ip6.dst, ip6_pl).expect("valid RS");
    assert_eq!(rs.source_mac, Some(mac_a));

    // Inject a Router Advertisement with 2001:db8:cafe::/64 SLAAC prefix.
    let ra = RouterAdvertisement {
        cur_hop_limit: 64,
        managed_flag: false,
        other_flag: false,
        router_lifetime: 1800,
        reachable_time: 0,
        retrans_timer: 0,
        source_mac: Some(mac_b),
        prefix_info: Some(NdpPrefixInfo {
            prefix_len: 64,
            on_link: true,
            autonomous: true,
            valid_lifetime: 86400,
            preferred_lifetime: 14400,
            prefix: Ipv6Addr::parse("2001:db8:cafe::").unwrap(),
        }),
    };
    let ra_icmp = encode_router_advertisement(
        peer.ipv6_link_local(),
        Ipv6Addr::ALL_NODES_MULTICAST,
        &ra,
    );
    let ra_ip6 = encode_ipv6(
        peer.ipv6_link_local(),
        Ipv6Addr::ALL_NODES_MULTICAST,
        IPV6_NEXT_ICMPV6,
        255,
        &ra_icmp,
    );
    let ra_frame = encode_eth(
        Ipv6Addr::ALL_NODES_MULTICAST.multicast_mac(),
        mac_b,
        ETHERTYPE_IPV6,
        &ra_ip6,
    );
    b_to_a.borrow_mut().push_back(ra_frame);
    assert_eq!(host.poll_once(), Ok(true));

    assert_eq!(host.ipv6_router(), Some((peer.ipv6_link_local(), mac_b)));
    let expected_slaac =
        Ipv6Addr::from_prefix_eui64([0x20, 0x01, 0x0d, 0xb8, 0xca, 0xfe, 0x00, 0x00], mac_a);
    assert_eq!(host.ipv6_global(), Some(expected_slaac));
}

#[test]
fn ipv6_udp_loopback_and_wire_framing() {
    use crate::ipv6::{ETHERTYPE_IPV6, IPV6_NEXT_UDP, Ipv6Addr, parse_ipv6, parse_udp_v6};
    use crate::proto::EthHeader;

    let (dev_a, dev_b, a_to_b, _b_to_a) = FaultyLoopbackDevice::pair(
        [0x52, 0x54, 0x00, 0x11, 0x00, 0x01],
        [0x52, 0x54, 0x00, 0x11, 0x00, 0x02],
    );
    let mut stack_a = NetStack::new(dev_a, NetConfig::qemu_slirp());
    let mut stack_b = NetStack::new(dev_b, NetConfig::qemu_slirp());

    // 1. Local ::1 UDP loopback (no external frames emitted).
    stack_a
        .udp6_send(Ipv6Addr::LOOPBACK, 9999, 41000, b"loopback-v6", || {})
        .expect("udp6 loopback send");
    assert!(a_to_b.borrow().is_empty());
    assert_eq!(stack_a.poll_once(), Ok(true));
    let (src_ip, src_port, body) = stack_a.udp6_recv(9999).expect("udp6 loopback recv");
    assert_eq!(src_ip, Ipv6Addr::LOOPBACK);
    assert_eq!(src_port, 41000);
    assert_eq!(body, b"loopback-v6");

    // 2. Wire IPv6 UDP between two stacks (with NDP resolution and EtherType 0x86DD check).
    let b_ll = stack_b.ipv6_link_local();
    stack_a
        .udp6_send(b_ll, 5353, 42000, b"wire-ipv6-udp", || {
            let _ = stack_b.poll_once();
        })
        .expect("udp6 wire send");

    // Inspect the raw Ethernet frame queued for stack_b before stack_b consumes it.
    {
        let q = a_to_b.borrow();
        let raw = q.back().expect("wire udp6 frame");
        let (eth, eth_pl) = EthHeader::parse(raw).expect("eth");
        assert_eq!(eth.ethertype, ETHERTYPE_IPV6);
        let (ip6, ip6_pl) = parse_ipv6(eth_pl).expect("ipv6");
        assert_eq!(ip6.next_header, IPV6_NEXT_UDP);
        assert_eq!(ip6.src, stack_a.ipv6_link_local());
        assert_eq!(ip6.dst, b_ll);
        let (uhdr, upl) = parse_udp_v6(ip6.src, ip6.dst, ip6_pl).expect("udp6");
        assert_eq!(uhdr.src_port, 42000);
        assert_eq!(uhdr.dst_port, 5353);
        assert_eq!(upl, b"wire-ipv6-udp");
    }

    for _ in 0..8 {
        let _ = stack_b.poll_once();
    }
    let (r_ip, r_port, r_body) = stack_b.udp6_recv(5353).expect("stack_b udp6 recv");
    assert_eq!(r_ip, stack_a.ipv6_link_local());
    assert_eq!(r_port, 42000);
    assert_eq!(r_body, b"wire-ipv6-udp");
}

#[test]
fn ipv6_tcp_wire_handshake_transfer_retransmit_and_loopback() {
    use crate::ipv6::Ipv6Addr;
    use crate::proto::IpAddr;
    use super::TcpState;

    let (dev_c, dev_s, c_to_s, _s_to_c) = FaultyLoopbackDevice::pair(
        [0x52, 0x54, 0x00, 0x66, 0x00, 0x01],
        [0x52, 0x54, 0x00, 0x66, 0x00, 0x02],
    );
    let mut client = NetStack::new(dev_c, NetConfig::qemu_slirp());
    let mut server = NetStack::new(dev_s, NetConfig::qemu_slirp());

    let cli_v6 = Ipv6Addr::parse("2001:db8::10").unwrap();
    let srv_v6 = Ipv6Addr::parse("2001:db8::20").unwrap();
    client.set_ipv6_global(Some(cli_v6));
    server.set_ipv6_global(Some(srv_v6));

    // Dual-stack tcp_listen accepts IPv6 connections.
    server.tcp_listen(8080);

    // 1. Wire IPv6 TCP 3-way handshake over virtual Ethernet frames.
    let cli_conn = client
        .tcp_connect_v6(srv_v6, 8080, 64, || {
            let _ = server.poll_once();
        })
        .expect("tcp_connect_v6");
    for _ in 0..8 {
        let _ = server.poll_once();
    }
    let (lport, srv_conn, peer_ip, _peer_port) =
        server.tcp_pop_accepted_ip().expect("tcp_pop_accepted_ip");
    assert_eq!(lport, 8080);
    assert_eq!(peer_ip, IpAddr::V6(cli_v6.0));
    assert_eq!(client.tcp_peer_ip(cli_conn).map(|(ip, _)| ip), Some(IpAddr::V6(srv_v6.0)));
    assert_eq!(client.tcp_state(cli_conn), Some(TcpState::Established));
    assert_eq!(server.tcp_state(srv_conn), Some(TcpState::Established));

    // 2. Multi-MSS (>1440B) transfer + dropped-segment retransmission over IPv6!
    let mut big_payload = Vec::with_capacity(2600);
    for i in 0usize..2600 {
        big_payload.push((i.wrapping_mul(13) & 0xFF) as u8);
    }
    assert_eq!(client.tcp_send(cli_conn, &big_payload), Ok(2600));
    // Verify IPv6 MSS = 1440 split 2600 bytes into 2 segments, then drop the 1st to force RTO!
    {
        let mut q = c_to_s.borrow_mut();
        assert_eq!(q.len(), 2);
        let _dropped_first = q.pop_front().unwrap();
    }

    let mut received = Vec::new();
    for _ in 0..64 {
        let _ = server.poll_once();
        let _ = client.poll_once();
        if let Ok(chunk) = server.tcp_recv(srv_conn, 0, || {}) {
            received.extend_from_slice(&chunk);
        }
        if received.len() == big_payload.len() {
            break;
        }
    }
    assert_eq!(received, big_payload);

    // 3. Server -> Client reply + clean 4-way FIN close over IPv6.
    assert_eq!(server.tcp_send(srv_conn, b"hello-over-ipv6"), Ok(15));
    let reply = client
        .tcp_recv(cli_conn, 16, || {
            let _ = server.poll_once();
        })
        .expect("client ipv6 recv");
    assert_eq!(reply, b"hello-over-ipv6");

    client.tcp_close(cli_conn).expect("client FIN");
    let srv_eof = server
        .tcp_recv(srv_conn, 16, || {
            let _ = client.poll_once();
        })
        .expect("server EOF");
    assert!(srv_eof.is_empty());
    assert_eq!(server.tcp_state(srv_conn), Some(TcpState::CloseWait));

    server.tcp_close(srv_conn).expect("server FIN");
    let cli_eof = client
        .tcp_recv(cli_conn, 16, || {
            let _ = server.poll_once();
        })
        .expect("client EOF");
    assert!(cli_eof.is_empty());
    let _ = server.poll_once();
    assert_eq!(client.tcp_state(cli_conn), Some(TcpState::TimeWait));
    assert_eq!(server.tcp_state(srv_conn), Some(TcpState::Closed));

    // 4. Local ::1 TCP loopback + IPv6-only listener rejection of IPv4.
    client.tcp_listen_v6_only(9090);
    assert_eq!(
        client.tcp_connect(Ipv4Addr::LOCALHOST, 9090, 4, || {}),
        Err(errno::ERR_INVAL)
    );
    let lo_cli = client
        .tcp_connect_v6(Ipv6Addr::LOOPBACK, 9090, 4, || {})
        .expect("::1 tcp loopback connect");
    let lo_srv = client.tcp_accept(9090).expect("::1 tcp loopback accept");
    assert_eq!(client.tcp_send(lo_cli, b"ping-::1"), Ok(8));
    assert_eq!(client.tcp_recv(lo_srv, 0, || {}).expect("recv ::1"), b"ping-::1");
    client.tcp_close(lo_cli).expect("close lo_cli");
    assert_eq!(client.tcp_recv(lo_srv, 0, || {}).expect("eof ::1"), b"");
    client.tcp_close(lo_srv).expect("close lo_srv");
}

#[test]
fn ipv6_dns_aaaa_and_http_bracketed_url_parsing() {
    use crate::dns::{DNS_CLASS_IN, DNS_PORT, DNS_TYPE_AAAA};
    use crate::ipv6::Ipv6Addr;
    use crate::proto::IpAddr;
    use super::parse_url;

    // 1. Bracketed IPv6 URL parsing tests.
    let u1 = parse_url("http://[::1]:8080/path").expect("http [::1]:8080/path");
    assert!(!u1.is_https);
    assert_eq!(u1.host, "::1");
    assert_eq!(u1.ip, Some(IpAddr::V6(Ipv6Addr::LOOPBACK.0)));
    assert_eq!(u1.port, 8080);
    assert_eq!(u1.path, "/path");
    assert_eq!(u1.host_header(), "[::1]:8080");

    let u2 = parse_url("https://[2001:db8::1]/").expect("https [2001:db8::1]/");
    assert!(u2.is_https);
    assert_eq!(u2.host, "2001:db8::1");
    assert_eq!(
        u2.ip,
        Some(IpAddr::V6(Ipv6Addr::parse("2001:db8::1").unwrap().0))
    );
    assert_eq!(u2.port, 443);
    assert_eq!(u2.path, "/");
    assert_eq!(u2.host_header(), "[2001:db8::1]");

    let u3 = parse_url("http://[fe80::1]").expect("http [fe80::1] no path");
    assert_eq!(u3.port, 80);
    assert_eq!(u3.path, "/");
    assert_eq!(u3.host_header(), "[fe80::1]");

    let u4 = parse_url("http://10.0.2.2:8080/status").expect("ipv4 url");
    assert_eq!(u4.ip, Some(IpAddr::V4([10, 0, 2, 2])));
    assert_eq!(u4.port, 8080);
    assert_eq!(u4.host_header(), "10.0.2.2:8080");

    let u5 = parse_url("https://cairn.os/v1/health").expect("hostname url");
    assert!(u5.is_https);
    assert_eq!(u5.ip, None);
    assert_eq!(u5.port, 443);
    assert_eq!(u5.host_header(), "cairn.os");

    // Reject malformed / unbracketed IPv6 URLs.
    for bad in [
        "http://2001:db8::1/path",
        "http://[::1/path",
        "http://[]/path",
        "http://[not-ipv6]/",
        "http://[::1]:0/",
        "http://[::1]:70000/",
        "http://[::1]junk/",
        "ftp://[::1]/",
        "http://[::1]/bad\r\nheader",
    ] {
        assert_eq!(parse_url(bad), Err(errno::ERR_INVAL), "expected Err for {bad:?}");
    }

    // 2. End-to-end DNS AAAA resolution over IPv6 UDP + HTTP GET over IPv6 TCP.
    let (dev_c, dev_s, _, _) = FaultyLoopbackDevice::pair(
        [0x52, 0x54, 0x00, 0x77, 0x00, 0x01],
        [0x52, 0x54, 0x00, 0x77, 0x00, 0x02],
    );
    let mut client = NetStack::new(dev_c, NetConfig::qemu_slirp());
    let mut server = NetStack::new(dev_s, NetConfig::qemu_slirp());

    let cli_v6 = Ipv6Addr::parse("2001:db8::a").unwrap();
    let srv_v6 = Ipv6Addr::parse("2001:db8::b").unwrap();
    client.set_ipv6_global(Some(cli_v6));
    server.set_ipv6_global(Some(srv_v6));

    // Direct IPv6 literal resolves immediately.
    assert_eq!(
        client.dns_resolve_aaaa(IpAddr::V6(srv_v6.0), "::1", 4, || {}),
        Ok(Ipv6Addr::LOOPBACK)
    );

    // DNS AAAA UDP query/response over IPv6.
    let resolved_v6 = client
        .dns_resolve_aaaa(IpAddr::V6(srv_v6.0), "web.cairn.os", 64, || {
            let _ = server.poll_once();
            if let Some((src_ip, src_port, query)) = server.udp6_recv(DNS_PORT) {
                let mut resp = query.clone();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[6..8].copy_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&[0xC0, 0x0C]);
                resp.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
                resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                resp.extend_from_slice(&60u32.to_be_bytes());
                resp.extend_from_slice(&16u16.to_be_bytes());
                resp.extend_from_slice(&srv_v6.0);
                let _ = server.udp6_send(src_ip, src_port, DNS_PORT, &resp, || {});
            }
        })
        .expect("dns_resolve_aaaa over IPv6");
    assert_eq!(resolved_v6, srv_v6);

    // HTTP GET over IPv6 TCP to the resolved AAAA address (verifying bracketed Host header!).
    server.tcp_listen(80);
    let mut srv_cid = None;
    let mut served = false;
    let body = client
        .http_get_v6(resolved_v6, 80, "2001:db8::b", "/v6", 64, || {
            let _ = server.poll_once();
            if srv_cid.is_none() {
                srv_cid = server.tcp_accept(80);
            }
            if !served
                && let Some(cid) = srv_cid
                && let Ok(req) = server.tcp_recv(cid, 0, || {})
                && !req.is_empty()
            {
                let req_str = core::str::from_utf8(&req).expect("utf8 http req");
                assert!(req_str.starts_with("GET /v6 HTTP/1.0\r\n"));
                assert!(req_str.contains("Host: [2001:db8::b]\r\n"));
                let _ = server.tcp_send(cid, b"HTTP/1.0 200 OK\r\n\r\nipv6-ok");
                let _ = server.tcp_close(cid);
                served = true;
            }
        })
        .expect("http_get_v6");
    assert!(served);
    assert_eq!(body, b"HTTP/1.0 200 OK\r\n\r\nipv6-ok");
}
