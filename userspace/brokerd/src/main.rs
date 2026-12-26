#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process service registry & capability broker (`broker-svc`).
//!
//! Runs as `IPC_CONSUMER` (`is_producer == 0`) in its own isolated `VSpace` serving
//! zero-copy SPSC service registry RPCs (`REGISTER`, `LOOKUP`, `LIST`, `UNREGISTER`,
//! `SHUTDOWN`, `SVC_OP_DESCRIBE`) over protocol `cairn.broker.v1` using a shared
//! `BufferSlab` and Dekker `Doorbell`/`ActiveBitmap` wakeup channel.

use core::panic::PanicInfo;

use cairn_rt::{Cqe, UserBootstrap, errno};
use cairn_std::DemandZeroHeap;
use cairn_svc::{
    BROKER_NAME_MAX, BROKER_RECORD_SIZE, BROKER_SHUTDOWN_MARKER, BrokerRecord,
    DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE, ServerAction,
    TextWriter, broker_op,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const MAX_SERVICES: usize = 32;
const SYS_UD_DOORBELL_BASE: u64 = 0x7200_0000_0000_0000;

fn write_describe(dst: &mut [u8], service_count: usize) -> usize {
    let mut w = TextWriter::new(dst);
    w.write_str("service: broker-svc\n");
    w.write_str("protocol: cairn.broker.v1\n");
    w.write_str("ops: REGISTER(1) LOOKUP(2) LIST(3) UNREGISTER(4) SHUTDOWN(5) DESCRIBE(65535)\n");
    w.write_str("services: ");
    w.write_u64(service_count as u64);
    w.write_str("\n");
    w.written()
}

fn live_count(services: &[Option<BrokerRecord>; MAX_SERVICES]) -> usize {
    let mut count = 0usize;
    for entry in services.iter() {
        if entry.is_some() {
            count += 1;
        }
    }
    count
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, 0) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    let mut services: [Option<BrokerRecord>; MAX_SERVICES] = [None; MAX_SERVICES];

    server.run_loop::<DEFAULT_MAX_BATCH, [Option<BrokerRecord>; MAX_SERVICES]>(
        &mut sys,
        active_bitmap,
        &mut services,
        |_st, _idx| {},
        |_st, _sys| {},
        |sqe, slab, inflight| {
            let uses_slab = matches!(
                sqe.opcode,
                broker_op::REGISTER
                    | broker_op::LOOKUP
                    | broker_op::LIST
                    | broker_op::UNREGISTER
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
                broker_op::UNREGISTER => sqe.len > 0 && (sqe.len as usize) <= BROKER_NAME_MAX,
                _ => false,
            };
            if !extra_valid {
                errno::ERR_INVAL
            } else {
                RpcServer::acquire_slab_range(slab, inflight, sqe, false)
            }
        },
        |op| op == broker_op::SHUTDOWN,
        |services, srv, _sys, sqe, err| match sqe.opcode {
            broker_op::REGISTER => {
                if err != errno::OK {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, err, 0));
                }
                let res = match srv
                    .slab()
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(BrokerRecord::from_bytes)
                {
                    Some(rec) => {
                        let target_name = rec.name_str();
                        let mut updated = false;
                        let mut free_idx: Option<usize> = None;

                        for (idx, slot) in services.iter_mut().enumerate() {
                            if let Some(existing) = slot {
                                if existing.name_str() == target_name {
                                    *existing = rec;
                                    updated = true;
                                    break;
                                }
                            } else if free_idx.is_none() {
                                free_idx = Some(idx);
                            }
                        }

                        if updated {
                            errno::OK
                        } else if let Some(idx) = free_idx {
                            services[idx] = Some(rec);
                            errno::OK
                        } else {
                            errno::ERR_NOMEM
                        }
                    }
                    None => errno::ERR_INVAL,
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
                        services
                            .iter()
                            .flatten()
                            .copied()
                            .find(|rec| rec.name_str() == name)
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
                        for rec in services.iter().flatten() {
                            if count >= max_fit {
                                break;
                            }
                            let start = count * BROKER_RECORD_SIZE;
                            dst[start..start + BROKER_RECORD_SIZE]
                                .copy_from_slice(&rec.to_bytes());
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
                let res = match srv
                    .slab()
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .and_then(|bytes| core::str::from_utf8(bytes).ok())
                {
                    Some(name) => {
                        let mut removed = false;
                        for slot in services.iter_mut() {
                            if let Some(rec) = slot {
                                if rec.name_str() == name {
                                    *slot = None;
                                    removed = true;
                                    break;
                                }
                            }
                        }
                        if removed { errno::OK } else { errno::ERR_INVAL }
                    }
                    None => errno::ERR_INVAL,
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
            }

            SVC_OP_DESCRIBE => {
                let count = live_count(services);
                ServerAction::Reply(srv.handle_describe(
                    &sqe,
                    err,
                    DEFAULT_DESCRIBE_MAX_LEN,
                    |dst| write_describe(dst, count),
                ))
            }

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
