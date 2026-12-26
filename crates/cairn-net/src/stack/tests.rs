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
