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
use cairn_rt::{
    ACTIVE_BITMAP_WORDS, CapId, Cqe, InflightSlotSet, PAGE_SIZE, RingConsumer, Sqe, SystemRing,
    UserBootstrap, enter_flags, errno, opcode, ring_enter,
};
use cairn_svc::{BLK_SVC_SHUTDOWN_MARKER, SVC_OP_DESCRIBE, blk_op};

const BAR_MAP_BASE_VA: u64 = 0x0000_0000_0700_0000;
const DMA_VA: u64 = 0x0000_0000_0A00_0000;
const DMA_IOVA: u64 = 0x0000_0000_2200_0000;

const MAX_BATCH: usize = 8;
const DESCRIBE_MAX_LEN: u32 = 512;
const SYS_UD_DOORBELL_BASE: u64 = 0x6000_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0600;

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
    }

    fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    fn write_u64(&mut self, mut n: u64) {
        let mut tmp = [0u8; 20];
        let mut idx = tmp.len();
        loop {
            idx -= 1;
            tmp[idx] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.write_bytes(&tmp[idx..]);
    }

    fn written(&self) -> usize {
        self.pos
    }
}

fn iommu_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "SMMUv3",
        iommu_kind::INTEL_VTD => "VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V",
        _ => "identity",
    }
}

fn write_describe(dst: &mut [u8], sectors: u64, kind: u32, requests_served: u64) -> usize {
    let mut w = SliceWriter::new(dst);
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

fn push_cqe_retry(peer: &mut RingConsumer, cqe: Cqe) {
    while peer.push_cqe(cqe).is_err() {
        peer.flush_cq();
        let _ = ring_enter(enter_flags::YIELD, 0, 0);
    }
}

fn fail_and_park(sys: &mut SystemRing, code: u64) -> ! {
    let _ = sys.nop(FAIL_MARKER_BASE | code);
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut peer = unsafe { boot.peer_consumer() };
    let mut slab = unsafe { boot.slab_view() };
    let mut inflight = InflightSlotSet::new();

    let watch_words = ((boot.peer_watch_idx as usize) / 64 + 1).min(ACTIVE_BITMAP_WORDS);
    let mut next_ud: u64 = 1;
    let mut doorbell_seq: u64 = 0;

    // Register a 2-page (8 KiB) demand-zero DMA buffer and touch both pages so
    // physical frames are backed before OP_IOMMU_MAP.
    match sys.submit_sync(Sqe {
        opcode: opcode::OP_ANON_RANGE_ADD,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: bump_ud(&mut next_ud),
        args: [DMA_VA, DMA_LEN, 0, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => {}
        _ => fail_and_park(&mut sys, 1),
    }

    unsafe {
        ptr::write_volatile(DMA_VA as *mut u64, 0);
        ptr::write_volatile((DMA_VA + PAGE_SIZE as u64) as *mut u64, 0);
    }

    let mut driver: Option<VirtioBlkDriver> = None;
    let mut requests_served: u64 = 0;

    loop {
        // Drain coalesced System CQ / ActiveBitmap wakeups and clear SQ_NOTIFY_ON_EMPTY.
        let _ = sys.drain_cq(|_| {});
        let _ = active_bitmap.drain_range(watch_words, |_| {});
        peer.clear_notify_on_empty();

        // Pop a burst of SQEs by value (anti-TOCTOU) and acquire in-flight BufferSlab
        // slots up-front so duplicate concurrent submissions receive ERR_DUP_SLOT.
        let mut batch = [Sqe::default(); MAX_BATCH];
        let mut batch_err = [errno::OK; MAX_BATCH];
        let mut batch_len = 0usize;

        while batch_len < MAX_BATCH {
            let Some(sqe) = peer.pop_sqe() else {
                break;
            };
            let mut err = errno::OK;
            if sqe.opcode == blk_op::READ_SECTOR || sqe.opcode == blk_op::WRITE_SECTOR {
                if sqe.slab_slot != boot.slab_slot
                    || sqe.slab_gen != boot.slab_gen
                    || sqe.len != SECTOR_SIZE as u32
                    || slab
                        .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .is_none()
                {
                    err = errno::ERR_INVAL;
                } else if !inflight.acquire(sqe.slot_idx) {
                    err = errno::ERR_DUP_SLOT;
                }
            } else if sqe.opcode == SVC_OP_DESCRIBE {
                if sqe.slab_slot != boot.slab_slot
                    || sqe.slab_gen != boot.slab_gen
                    || sqe.len == 0
                    || slab
                        .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .is_none()
                {
                    err = errno::ERR_INVAL;
                } else if !inflight.acquire(sqe.slot_idx) {
                    err = errno::ERR_DUP_SLOT;
                }
            }
            batch[batch_len] = sqe;
            batch_err[batch_len] = err;
            batch_len += 1;
            if sqe.opcode == blk_op::SHUTDOWN {
                break;
            }
        }

        if batch_len > 0 {
            let mut should_shutdown = false;

            for i in 0..batch_len {
                let sqe = batch[i];
                let err = batch_err[i];

                let reply = match sqe.opcode {
                    blk_op::ATTACH => {
                        if driver.is_some() {
                            Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0)
                        } else {
                            match VirtioBlkDriver::probe_nth(
                                &mut sys,
                                &mut next_ud,
                                sqe.args[0] as usize,
                                BAR_MAP_BASE_VA,
                                DMA_VA,
                                DMA_IOVA,
                            ) {
                                Ok(drv) => {
                                    let cap = drv.capacity_sectors() as i64;
                                    let kind = drv.iommu_kind();
                                    driver = Some(drv);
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

                    blk_op::INFO => match driver.as_ref() {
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
                            let io_res = match driver.as_mut() {
                                Some(drv) => drv.read_sector(sqe.args[0], &mut tmp),
                                None => Err(errno::ERR_INVAL),
                            };
                            let result = match io_res {
                                Ok(()) => match slab.slot_slice_mut(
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
                            let _ = inflight.release(sqe.slot_idx);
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
                            let result = match slab.slot_slice(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                SECTOR_SIZE as u32,
                            ) {
                                Some(src) => {
                                    tmp.copy_from_slice(src);
                                    match driver.as_mut() {
                                        Some(drv) => match drv.write_sector(sqe.args[0], &tmp) {
                                            Ok(()) => SECTOR_SIZE as i64,
                                            Err(e) => e,
                                        },
                                        None => errno::ERR_INVAL,
                                    }
                                }
                                None => errno::ERR_INVAL,
                            };
                            let _ = inflight.release(sqe.slot_idx);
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

                    blk_op::FLUSH => match driver.as_mut() {
                        Some(drv) => match drv.flush() {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    },

                    SVC_OP_DESCRIBE => {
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
                            let max_len = sqe.len.min(DESCRIBE_MAX_LEN);
                            let (sectors, kind) = match driver.as_ref() {
                                Some(drv) => (drv.capacity_sectors(), drv.iommu_kind()),
                                None => (0, iommu_kind::IDENTITY_FALLBACK),
                            };
                            let result = match slab.slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                max_len,
                            ) {
                                Some(dst) => {
                                    write_describe(dst, sectors, kind, requests_served) as i64
                                }
                                None => errno::ERR_INVAL,
                            };
                            let _ = inflight.release(sqe.slot_idx);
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

                    blk_op::SHUTDOWN => {
                        should_shutdown = true;
                        let res = match driver.take() {
                            Some(drv) => match drv.shutdown_and_unmap(&mut sys, &mut next_ud) {
                                Ok(()) => errno::OK,
                                Err(e) => e,
                            },
                            None => errno::OK,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }

                    _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                };

                requests_served = requests_served.saturating_add(1);
                push_cqe_retry(&mut peer, reply);
            }

            peer.commit_sq();
            peer.flush_cq();

            // Wake peer producer via its doorbell.
            if boot.peer_doorbell_cap != CapId::INVALID.raw() {
                doorbell_seq = doorbell_seq.wrapping_add(1);
                if sys
                    .push_doorbell_ring(
                        CapId(boot.peer_doorbell_cap),
                        SYS_UD_DOORBELL_BASE | doorbell_seq,
                    )
                    .is_ok()
                {
                    let _ = sys.submit();
                    let _ = sys.drain_cq(|_| {});
                }
            }

            if should_shutdown {
                let _ = sys.nop(BLK_SVC_SHUTDOWN_MARKER);
                loop {
                    let _ = ring_enter(enter_flags::WAIT, 1, 0);
                }
            }
            continue;
        }

        // Dekker idle park protocol: arm SQ_NOTIFY_ON_EMPTY + SeqCst fence + re-check sq_tail.
        if peer.arm_notify_and_check_empty() && !active_bitmap.any_pending(watch_words) {
            let _ = sys.wait(1, 0);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
