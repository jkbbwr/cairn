#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process service registry & capability broker (`broker-svc`).
//!
//! Runs as `IPC_CONSUMER` (`is_producer == 0`) in its own isolated `VSpace` serving
//! zero-copy SPSC service registry & capability brokering RPCs (`REGISTER`, `LOOKUP`,
//! `LIST`, `UNREGISTER`, `SHUTDOWN`, `GRANT_CONNECT`, `LIST_COUNT`, `SVC_OP_DESCRIBE`)
//! over protocol `cairn.broker.v1` using a shared `BufferSlab` and Dekker
//! `Doorbell`/`ActiveBitmap` wakeup channel.
//!
//! Maintains a dynamic `alloc::vec::Vec<ServiceEntry>` registry (capped at 128 services)
//! with per-service owner domain ACLs and `TrustTier` connection gating.

extern crate alloc;

use alloc::vec::Vec;
use core::panic::PanicInfo;

use cairn_abi::TrustTier;
use cairn_rt::{Cqe, UserBootstrap, errno};
use cairn_std::DemandZeroHeap;
use cairn_svc::{
    BROKER_NAME_MAX, BROKER_RECORD_SIZE, BROKER_SHUTDOWN_MARKER, BrokerRecord,
    DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE, ServerAction,
    TextWriter, broker_op,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0900;

const MAX_SERVICES: usize = 128;
const SYS_UD_DOORBELL_BASE: u64 = 0x7200_0000_0000_0000;

struct ServiceEntry {
    record: BrokerRecord,
    owner_domain_id: u32,
    min_tier: u8,
    max_client_tier: u8,
    connect_grants: u64,
}

struct BrokerState {
    services: Vec<ServiceEntry>,
    next_token_seq: u64,
    total_grants: u64,
}

impl BrokerState {
    fn new() -> Self {
        Self {
            services: Vec::with_capacity(16),
            next_token_seq: 0,
            total_grants: 0,
        }
    }

    fn next_endpoint_token(&mut self, endpoint_id: u32, domain_id: u32) -> u64 {
        self.next_token_seq = self.next_token_seq.wrapping_add(1).max(1);
        (((endpoint_id as u64) & 0xFFFF) << 48)
            | (((domain_id as u64) & 0xFFFF) << 32)
            | (self.next_token_seq & 0xFFFF_FFFF)
    }
}

fn write_describe(dst: &mut [u8], state: &BrokerState) -> usize {
    let mut w = TextWriter::new(dst);
    w.write_str("service: broker-svc\n");
    w.write_str("protocol: cairn.broker.v1\n");
    w.write_str(
        "ops: REGISTER(1) LOOKUP(2) LIST(3) UNREGISTER(4) SHUTDOWN(5) GRANT_CONNECT(6) LIST_COUNT(7) DESCRIBE(65535)\n",
    );
    w.write_str("services: ");
    w.write_u64(state.services.len() as u64);
    w.write_str("\ncapacity: ");
    w.write_u64(MAX_SERVICES as u64);
    w.write_str("\ngrants: ");
    w.write_u64(state.total_grants);
    w.write_str("\n");
    w.written()
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, 0) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    if HEAP.init_default(&mut sys).is_err() {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    let mut state = BrokerState::new();

    server.run_loop::<DEFAULT_MAX_BATCH, BrokerState>(
        &mut sys,
        active_bitmap,
        &mut state,
        |_st, _idx| {},
        |_st, _sys| {},
        |sqe, slab, inflight| {
            let uses_slab = matches!(
                sqe.opcode,
                broker_op::REGISTER
                    | broker_op::LOOKUP
                    | broker_op::LIST
                    | broker_op::UNREGISTER
                    | broker_op::GRANT_CONNECT
            );
            if !uses_slab {
                return errno::OK;
            }
            let extra_valid = match sqe.opcode {
                broker_op::REGISTER => (sqe.len as usize) >= BROKER_RECORD_SIZE,
                broker_op::LOOKUP => {
                    sqe.len > 0
                        && (sqe.len as usize) <= BROKER_NAME_MAX
                        && slab
                            .validate_range(sqe.slot_idx, 0, BROKER_RECORD_SIZE as u32)
                            .is_some()
                }
                broker_op::LIST => true,
                broker_op::UNREGISTER | broker_op::GRANT_CONNECT => {
                    sqe.len > 0 && (sqe.len as usize) <= BROKER_NAME_MAX
                }
                _ => false,
            };
            if !extra_valid {
                errno::ERR_INVAL
            } else {
                RpcServer::acquire_slab_range(slab, inflight, sqe, false)
            }
        },
        |op| op == broker_op::SHUTDOWN,
        |state, srv, _sys, sqe, err| match sqe.opcode {
            broker_op::REGISTER => {
                if err != errno::OK {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, err, 0));
                }
                let owner_domain_id = u32::try_from(sqe.args[0]).unwrap_or(0);
                let max_client_tier_raw = sqe.args[1];
                let res = if owner_domain_id == 0
                    || max_client_tier_raw > (TrustTier::Untrusted as u64)
                {
                    errno::ERR_INVAL
                } else {
                    match srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(BrokerRecord::from_bytes)
                    {
                        Some(rec) => {
                            let name_valid = rec.name_len > 0
                                && core::str::from_utf8(&rec.name[..rec.name_len as usize])
                                    .is_ok();
                            let proto_valid =
                                core::str::from_utf8(&rec.protocol[..rec.proto_len as usize])
                                    .is_ok();
                            if !name_valid || !proto_valid {
                                errno::ERR_INVAL
                            } else {
                                let min_tier = rec.tier.min(TrustTier::Untrusted as u8);
                                let max_client_tier = max_client_tier_raw as u8;
                                let target_name = rec.name_str();

                                if let Some(existing) = state
                                    .services
                                    .iter_mut()
                                    .find(|e| e.record.name_str() == target_name)
                                {
                                    if owner_domain_id != existing.owner_domain_id {
                                        errno::ERR_PERM
                                    } else {
                                        existing.record = rec;
                                        existing.min_tier = min_tier;
                                        existing.max_client_tier = max_client_tier;
                                        errno::OK
                                    }
                                } else if state.services.len() >= MAX_SERVICES {
                                    errno::ERR_NOMEM
                                } else {
                                    state.services.push(ServiceEntry {
                                        record: rec,
                                        owner_domain_id,
                                        min_tier,
                                        max_client_tier,
                                        connect_grants: 0,
                                    });
                                    errno::OK
                                }
                            }
                        }
                        None => errno::ERR_INVAL,
                    }
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
            }

            broker_op::LOOKUP => {
                if err != errno::OK {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, err, 0));
                }
                let mut name_buf = [0u8; BROKER_NAME_MAX];
                let name_len = (sqe.len as usize).min(BROKER_NAME_MAX);
                let matched = srv
                    .slab()
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, name_len as u32)
                    .and_then(|src| {
                        name_buf[..name_len].copy_from_slice(src);
                        core::str::from_utf8(&name_buf[..name_len]).ok()
                    })
                    .and_then(|name| {
                        state
                            .services
                            .iter()
                            .find(|e| e.record.name_str() == name)
                            .map(|e| e.record)
                    });

                let cqe = match matched {
                    Some(rec) => {
                        let wire = rec.to_bytes();
                        if srv.slab_mut().write_from(sqe.slot_idx, 0, &wire) {
                            Cqe::slab(
                                sqe.user_data,
                                BROKER_RECORD_SIZE as i64,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(cqe)
            }

            broker_op::LIST => {
                if err != errno::OK {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, err, 0));
                }
                let max_fit = (sqe.len as usize) / BROKER_RECORD_SIZE;
                let cqe = match srv
                    .slab_mut()
                    .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len)
                {
                    Some(dst) => {
                        let mut count = 0usize;
                        for entry in &state.services {
                            if count >= max_fit {
                                break;
                            }
                            let start = count * BROKER_RECORD_SIZE;
                            dst[start..start + BROKER_RECORD_SIZE]
                                .copy_from_slice(&entry.record.to_bytes());
                            count += 1;
                        }
                        let byte_len = (count * BROKER_RECORD_SIZE) as u32;
                        Cqe::slab(
                            sqe.user_data,
                            count as i64,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            byte_len,
                        )
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(cqe)
            }

            broker_op::UNREGISTER => {
                if err != errno::OK {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, err, 0));
                }
                let caller_domain_id = u32::try_from(sqe.args[0]).unwrap_or(0);
                let res = if caller_domain_id == 0 {
                    errno::ERR_INVAL
                } else {
                    match srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(|bytes| core::str::from_utf8(bytes).ok())
                    {
                        Some(name) => {
                            if let Some(pos) = state
                                .services
                                .iter()
                                .position(|e| e.record.name_str() == name)
                            {
                                let entry = &state.services[pos];
                                if caller_domain_id == entry.owner_domain_id {
                                    state.services.remove(pos);
                                    errno::OK
                                } else {
                                    errno::ERR_PERM
                                }
                            } else {
                                errno::ERR_INVAL
                            }
                        }
                        None => errno::ERR_INVAL,
                    }
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
            }

            broker_op::GRANT_CONNECT => {
                if err != errno::OK {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, err, 0));
                }
                let caller_tier = sqe.args[0];
                let mut name_buf = [0u8; BROKER_NAME_MAX];
                let name_len = (sqe.len as usize).min(BROKER_NAME_MAX);
                let matched_idx = srv
                    .slab()
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, name_len as u32)
                    .and_then(|src| {
                        name_buf[..name_len].copy_from_slice(src);
                        core::str::from_utf8(&name_buf[..name_len]).ok()
                    })
                    .and_then(|name| {
                        state
                            .services
                            .iter()
                            .position(|e| e.record.name_str() == name)
                    });

                let cqe = match matched_idx {
                    Some(idx) => {
                        if caller_tier > (TrustTier::Untrusted as u64) {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        } else {
                            let (dom_id, endpoint_id, max_tier) = {
                                let e = &state.services[idx];
                                (e.record.domain_id, e.record.endpoint_id, e.max_client_tier)
                            };
                            if (caller_tier as u8) > max_tier {
                                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                            } else {
                                let token = state.next_endpoint_token(endpoint_id, dom_id);
                                state.services[idx].connect_grants =
                                    state.services[idx].connect_grants.saturating_add(1);
                                state.total_grants = state.total_grants.saturating_add(1);
                                Cqe {
                                    user_data: sqe.user_data,
                                    result: dom_id as i64,
                                    flags: 0,
                                    aux32: endpoint_id,
                                    aux64: token,
                                }
                            }
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(cqe)
            }

            broker_op::LIST_COUNT => ServerAction::Reply(Cqe::simple(
                sqe.user_data,
                state.services.len() as i64,
                MAX_SERVICES as u32,
            )),

            SVC_OP_DESCRIBE => ServerAction::Reply(srv.handle_describe(
                &sqe,
                err,
                DEFAULT_DESCRIBE_MAX_LEN,
                |dst| write_describe(dst, state),
            )),

            broker_op::SHUTDOWN => {
                ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
            }

            _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
        },
    );

    RpcServer::shutdown_and_park(&mut sys, BROKER_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
