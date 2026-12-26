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
