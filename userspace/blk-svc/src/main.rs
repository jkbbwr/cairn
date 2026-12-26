#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process VirtIO-PCI block driver service (`blk-svc`).
//!
//! Runs in its own isolated `VSpace` and native hardware `IommuDomain`, serving
//! zero-copy SPSC block I/O requests (`ATTACH`, `INFO`, `READ_SECTOR`,
//! `WRITE_SECTOR`, `FLUSH`, `SHUTDOWN`, `SVC_OP_DESCRIBE`) over a shared
//! `BufferSlab` and Dekker doorbell/ActiveBitmap wakeup channel.

use core::panic::PanicInfo;
use core::ptr;

use cairn_abi::iommu_kind;
use cairn_fs::{SECTOR_SIZE, VirtioBlkDriver, virtio::DMA_LEN};
use cairn_rt::{CapId, Cqe, PAGE_SIZE, Sqe, UserBootstrap, errno, opcode};
use cairn_svc::{
    BLK_SVC_SHUTDOWN_MARKER, DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer,
    SVC_OP_DESCRIBE, ServerAction, TextWriter, blk_op,
};

const BAR_MAP_BASE_VA: u64 = 0x0000_0000_0700_0000;
const DMA_VA: u64 = 0x0000_0000_0A00_0000;
const DMA_IOVA: u64 = 0x0000_0000_2200_0000;

const SYS_UD_DOORBELL_BASE: u64 = 0x6000_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0600;

fn iommu_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "SMMUv3",
        iommu_kind::INTEL_VTD => "VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V",
        _ => "identity",
    }
}

fn write_describe(dst: &mut [u8], sectors: u64, kind: u32, requests_served: u64) -> usize {
    let mut w = TextWriter::new(dst);
    w.write_str("service  : blk-svc\n");
    w.write_str("protocol : cairn.blk.v1\n");
    w.write_str(
        "ops      : ATTACH(1) INFO(2) READ_SECTOR(3) WRITE_SECTOR(4) FLUSH(5) SHUTDOWN(6) DESCRIBE(65535)\n",
    );
    w.write_str("sectors  : ");
    w.write_u64(sectors);
    w.write_str("\niommu    : ");
    w.write_str(iommu_name(kind));
    w.write_str("\nrequests : ");
    w.write_u64(requests_served);
    w.write_str("\n");
    w.written()
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

struct BlkState {
    driver: Option<VirtioBlkDriver>,
    next_ud: u64,
    requests_served: u64,
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, 0) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    let mut state = BlkState {
        driver: None,
        next_ud: 1,
        requests_served: 0,
    };

    // Register a 2-page (8 KiB) demand-zero DMA buffer and touch both pages so
    // physical frames are backed before OP_IOMMU_MAP.
    match sys.submit_sync(Sqe {
        opcode: opcode::OP_ANON_RANGE_ADD,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: bump_ud(&mut state.next_ud),
        args: [DMA_VA, DMA_LEN, 0, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => {}
        _ => RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1),
    }

    unsafe {
        ptr::write_volatile(DMA_VA as *mut u64, 0);
        ptr::write_volatile((DMA_VA + PAGE_SIZE as u64) as *mut u64, 0);
    }

    server.run_loop::<DEFAULT_MAX_BATCH, BlkState>(
        &mut sys,
        active_bitmap,
        &mut state,
        |_st, _idx| {},
        |_st, _sys| {},
        |sqe, slab, inflight| {
            if sqe.opcode == blk_op::READ_SECTOR || sqe.opcode == blk_op::WRITE_SECTOR {
                if sqe.len != SECTOR_SIZE as u32 {
                    errno::ERR_INVAL
                } else {
                    RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                }
            } else {
                errno::OK
            }
        },
        |op| op == blk_op::SHUTDOWN,
        |st, srv, sys, sqe, err| {
            let mut is_shutdown = false;
            let reply = match sqe.opcode {
                blk_op::ATTACH => {
                    if st.driver.is_some() {
                        Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0)
                    } else {
                        match VirtioBlkDriver::probe_nth(
                            sys,
                            &mut st.next_ud,
                            sqe.args[0] as usize,
                            BAR_MAP_BASE_VA,
                            DMA_VA,
                            DMA_IOVA,
                        ) {
                            Ok(drv) => {
                                let cap = drv.capacity_sectors() as i64;
                                let kind = drv.iommu_kind();
                                st.driver = Some(drv);
                                Cqe {
                                    user_data: sqe.user_data,
                                    result: cap,
                                    flags: 0,
                                    aux32: kind,
                                    aux64: 0,
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                }

                blk_op::INFO => match st.driver.as_ref() {
                    Some(drv) => Cqe {
                        user_data: sqe.user_data,
                        result: drv.capacity_sectors() as i64,
                        flags: 0,
                        aux32: drv.iommu_kind(),
                        aux64: 0,
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                },

                blk_op::READ_SECTOR => {
                    if err != errno::OK {
                        Cqe::slab(
                            sqe.user_data,
                            err,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else {
                        let mut tmp = [0u8; SECTOR_SIZE];
                        let io_res = match st.driver.as_mut() {
                            Some(drv) => drv.read_sector(sqe.args[0], &mut tmp),
                            None => Err(errno::ERR_INVAL),
                        };
                        let result = match io_res {
                            Ok(()) => match srv.slab_mut().slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                SECTOR_SIZE as u32,
                            ) {
                                Some(dst) => {
                                    dst.copy_from_slice(&tmp);
                                    SECTOR_SIZE as i64
                                }
                                None => errno::ERR_INVAL,
                            },
                            Err(e) => e,
                        };
                        let _ = srv.release_slot(sqe.slot_idx);
                        Cqe::slab(
                            sqe.user_data,
                            result,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    }
                }

                blk_op::WRITE_SECTOR => {
                    if err != errno::OK {
                        Cqe::slab(
                            sqe.user_data,
                            err,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else {
                        let mut tmp = [0u8; SECTOR_SIZE];
                        let result = match srv.slab().slot_slice(
                            sqe.slot_idx,
                            sqe.slab_offset,
                            SECTOR_SIZE as u32,
                        ) {
                            Some(src) => {
                                tmp.copy_from_slice(src);
                                match st.driver.as_mut() {
                                    Some(drv) => match drv.write_sector(sqe.args[0], &tmp) {
                                        Ok(()) => SECTOR_SIZE as i64,
                                        Err(e) => e,
                                    },
                                    None => errno::ERR_INVAL,
                                }
                            }
                            None => errno::ERR_INVAL,
                        };
                        let _ = srv.release_slot(sqe.slot_idx);
                        Cqe::slab(
                            sqe.user_data,
                            result,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    }
                }

                blk_op::FLUSH => match st.driver.as_mut() {
                    Some(drv) => match drv.flush() {
                        Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                },

                SVC_OP_DESCRIBE => {
                    let (sectors, kind) = match st.driver.as_ref() {
                        Some(drv) => (drv.capacity_sectors(), drv.iommu_kind()),
                        None => (0, iommu_kind::IDENTITY_FALLBACK),
                    };
                    let reqs = st.requests_served;
                    srv.handle_describe(&sqe, err, DEFAULT_DESCRIBE_MAX_LEN, |dst| {
                        write_describe(dst, sectors, kind, reqs)
                    })
                }

                blk_op::SHUTDOWN => {
                    is_shutdown = true;
                    let res = match st.driver.take() {
                        Some(drv) => match drv.shutdown_and_unmap(sys, &mut st.next_ud) {
                            Ok(()) => errno::OK,
                            Err(e) => e,
                        },
                        None => errno::OK,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }

                _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
            };

            st.requests_served = st.requests_served.saturating_add(1);
            if is_shutdown {
                ServerAction::Shutdown(reply)
            } else {
                ServerAction::Reply(reply)
            }
        },
    );

    RpcServer::shutdown_and_park(&mut sys, BLK_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
