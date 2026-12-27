//! Networking (`NET_*`) SQE handlers for `cairn.proc.v1`.

use alloc::string::String;
use alloc::vec;

use cairn_rt::InflightSlotSet;
use cairn_svc::proc_op;
use cairn_test::{Cqe, SlabView, Sqe, SystemRing, cqe_flags, errno};

use super::io_trait::{ProcCaps, ProcIo};

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_net_sqe<IO: ProcIo>(
    sqe: Sqe,
    slab: &mut SlabView,
    inflight: &mut InflightSlotSet,
    expected_slab_slot: u16,
    expected_slab_gen: u16,
    caps: ProcCaps,
    sys: &mut SystemRing,
    next_ud: &mut u64,
    io: &mut IO,
) -> Cqe {
    if !caps.contains(ProcCaps::NET) {
        io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::NET);
        return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
    }
    match sqe.opcode {
        proc_op::NET_DNS_RESOLVE => {
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || sqe.len == 0
                || slab
                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(sqe.slot_idx) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let host_opt = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(|b| core::str::from_utf8(b).ok())
                    .map(String::from);
                let reply = match host_opt {
                    Some(hostname) => match io.net_dns_resolve(sys, next_ud, &hostname) {
                        Ok(ip) => Cqe {
                            user_data: sqe.user_data,
                            result: errno::OK,
                            flags: 0,
                            aux32: u32::from_be_bytes(ip),
                            aux64: 0,
                        },
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                let _ = inflight.release(sqe.slot_idx);
                reply
            }
        }

        proc_op::NET_TCP_CONNECT => {
            let ip = (sqe.args[0] as u32).to_be_bytes();
            let port = sqe.args[1] as u16;
            match io.net_tcp_connect(sys, next_ud, ip, port) {
                Ok(cid) => Cqe::simple(sqe.user_data, cid as i64, 0),
                Err(e) => Cqe::simple(sqe.user_data, e, 0),
            }
        }

        proc_op::NET_TCP_LISTEN => {
            let port = sqe.args[0] as u16;
            match io.net_tcp_listen(sys, next_ud, port) {
                Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                Err(e) => Cqe::simple(sqe.user_data, e, 0),
            }
        }

        proc_op::NET_TCP_ACCEPT => {
            let port = sqe.args[0] as u16;
            let max_polls = sqe.args[1] as u32;
            match io.net_tcp_accept(sys, next_ud, port, max_polls) {
                Ok((cid, peer_ip, peer_port)) => Cqe {
                    user_data: sqe.user_data,
                    result: cid as i64,
                    flags: 0,
                    aux32: u32::from_be_bytes(peer_ip),
                    aux64: peer_port as u64,
                },
                Err(e) => Cqe::simple(sqe.user_data, e, 0),
            }
        }

        proc_op::NET_TCP_SEND => {
            let conn_id = sqe.args[0] as u32;
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab
                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(sqe.slot_idx) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let reply = match slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                    Some(data) => match io.net_tcp_send(sys, next_ud, conn_id, data) {
                        Ok(n) => Cqe::simple(sqe.user_data, n as i64, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                let _ = inflight.release(sqe.slot_idx);
                reply
            }
        }

        proc_op::NET_TCP_RECV => {
            let dst_slot = sqe.args[0] as u32;
            let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
            let conn_id = sqe.args[2] as u32;
            let max_polls = sqe.args[3] as u32;
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(dst_slot) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let mut stack_buf = [0u8; 4096];
                let mut heap_buf = if dst_max > stack_buf.len() {
                    vec![0u8; dst_max]
                } else {
                    alloc::vec::Vec::new()
                };
                let dst = if dst_max <= stack_buf.len() {
                    &mut stack_buf[..dst_max]
                } else {
                    &mut heap_buf[..dst_max]
                };
                let reply = match io.net_tcp_recv(sys, next_ud, conn_id, max_polls, dst) {
                    Ok(n) => {
                        let n = n.min(dst_max);
                        if n == 0 || slab.write_from(dst_slot, 0, &dst[..n]) {
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                expected_slab_slot,
                                expected_slab_gen,
                                dst_slot,
                                0,
                            )
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                let _ = inflight.release(dst_slot);
                reply
            }
        }

        proc_op::NET_TCP_CLOSE => {
            let conn_id = sqe.args[0] as u32;
            match io.net_tcp_close(sys, next_ud, conn_id) {
                Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                Err(e) => Cqe::simple(sqe.user_data, e, 0),
            }
        }

        proc_op::NET_UDP_SEND => {
            let dst_ip = (sqe.args[0] as u32).to_be_bytes();
            let dst_port = sqe.args[1] as u16;
            let src_port = sqe.args[2] as u16;
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab
                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(sqe.slot_idx) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let data_opt = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .map(<[u8]>::to_vec);
                let reply = match data_opt {
                    Some(data) => {
                        match io.net_udp_send(sys, next_ud, dst_ip, dst_port, src_port, &data) {
                            Ok(n) => Cqe::simple(sqe.user_data, n as i64, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                let _ = inflight.release(sqe.slot_idx);
                reply
            }
        }

        proc_op::NET_UDP_RECV => {
            let dst_slot = sqe.args[0] as u32;
            let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
            let local_port = sqe.args[2] as u16;
            if sqe.slab_slot != expected_slab_slot
                || sqe.slab_gen != expected_slab_gen
                || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
            {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            } else if !inflight.acquire(dst_slot) {
                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
            } else {
                let mut tmp = vec![0u8; dst_max];
                let reply = match io.net_udp_recv(sys, next_ud, local_port, &mut tmp) {
                    Ok((n, src_ip, src_port)) => {
                        let n = n.min(dst_max);
                        if n == 0 || slab.write_from(dst_slot, 0, &tmp[..n]) {
                            Cqe {
                                user_data: sqe.user_data,
                                result: n as i64,
                                flags: cqe_flags::SLAB,
                                aux32: u32::from_be_bytes(src_ip),
                                aux64: src_port as u64,
                            }
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                let _ = inflight.release(dst_slot);
                reply
            }
        }

        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
    }
}
