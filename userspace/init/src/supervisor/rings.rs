//! Kernel read-only page mappings, DMA buffer allocation, initrd discovery,
//! and SPSC peer ring/slab attachment helpers.

use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU8, Ordering};

use cairn_abi::kmsg::{KernelLogPage, SystemTelemetryPage};
use cairn_fs::virtio::DMA_LEN;
use cairn_net::DMA_LEN as NET_DMA_LEN;
use cairn_rt::{RingConsumer, RingProducer};
use cairn_test::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, SlabView, Sqe, SystemRing,
    boot_module_id, errno, opcode, sqe_anon_range_add, sqe_boot_module_info, sqe_boot_module_map,
    sqe_cap_revoke, sqe_flags,
};

use crate::{
    BLK_SVC_RING_LEN_BYTES, BLK_SVC_RING_VA, BLK_SVC_SLAB_SLOTS, BLK0_DMA_VA, BLK1_DMA_VA,
    BLK2_DMA_VA, INITRD_VA, KMSG_VA, MAX_BOOT_MODULES, NET_DMA_VA, RING_CREATE_FLAG_RESET,
    RNG_DMA_VA, SYS_TELEM_VA, bump_ud, submit_checked,
};

static DMA_BUF_READY_MASK: AtomicU8 = AtomicU8::new(0);
static RO_PAGE_READY_MASK: AtomicU8 = AtomicU8::new(0);
const RO_PAGE_KMSG_BIT: u8 = 1 << 0;
const RO_PAGE_SYS_TELEM_BIT: u8 = 1 << 1;

pub(crate) fn ensure_kmsg_mapped(
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<&'static KernelLogPage, i64> {
    if (RO_PAGE_READY_MASK.load(Ordering::Acquire) & RO_PAGE_KMSG_BIT) == 0 {
        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_KMSG_MAP,
                user_data: bump_ud(next_ud),
                args: [KMSG_VA, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        RO_PAGE_READY_MASK.fetch_or(RO_PAGE_KMSG_BIT, Ordering::Release);
    }
    Ok(unsafe { &*(KMSG_VA as *const KernelLogPage) })
}

pub(crate) fn ensure_sys_telemetry_mapped(
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<&'static SystemTelemetryPage, i64> {
    if (RO_PAGE_READY_MASK.load(Ordering::Acquire) & RO_PAGE_SYS_TELEM_BIT) == 0 {
        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_SYS_TELEMETRY_MAP,
                user_data: bump_ud(next_ud),
                args: [SYS_TELEM_VA, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        RO_PAGE_READY_MASK.fetch_or(RO_PAGE_SYS_TELEM_BIT, Ordering::Release);
    }
    Ok(unsafe { &*(SYS_TELEM_VA as *const SystemTelemetryPage) })
}

pub(crate) fn ensure_dma_buffer_at(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dma_va: u64,
) -> Result<(), i64> {
    let (bit, len): (u8, u64) = match dma_va {
        BLK0_DMA_VA => (1 << 0, DMA_LEN),
        BLK1_DMA_VA => (1 << 1, DMA_LEN),
        BLK2_DMA_VA => (1 << 2, DMA_LEN),
        NET_DMA_VA => (1 << 3, NET_DMA_LEN),
        RNG_DMA_VA => (1 << 4, 2 * (PAGE_SIZE as u64)),
        _ => return Err(errno::ERR_INVAL),
    };
    if (DMA_BUF_READY_MASK.load(Ordering::Acquire) & bit) != 0 {
        return Ok(());
    }
    let _ = submit_checked(
        sys,
        sqe_anon_range_add(CapId::SELF_DOMAIN, dma_va, len, bump_ud(next_ud)),
    )?;
    // Touch every 4 KiB page once so demand-zero backs them with physical frames before OP_IOMMU_MAP.
    let pages = (len as usize) / PAGE_SIZE;
    for p in 0..pages {
        unsafe {
            ptr::write_volatile((dma_va + (p * PAGE_SIZE) as u64) as *mut u64, 0);
        }
    }
    DMA_BUF_READY_MASK.fetch_or(bit, Ordering::Release);
    Ok(())
}

pub(crate) fn discover_and_map_initrd(
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Option<(u32, &'static [u8])> {
    let mut initrd_idx: Option<u32> = None;
    for idx in 0..MAX_BOOT_MODULES {
        match sys.submit_sync(sqe_boot_module_info(idx, bump_ud(next_ud))) {
            Ok(cqe) if cqe.result > 0 => {
                if cqe.aux32 == boot_module_id::INITRD {
                    initrd_idx = Some(idx);
                    break;
                }
            }
            _ => break,
        }
    }
    let mod_idx = initrd_idx?;
    let map_cqe = submit_checked(
        sys,
        sqe_boot_module_map(mod_idx, INITRD_VA, bump_ud(next_ud)),
    )
    .ok()?;
    let size = map_cqe.result as usize;
    if size == 0 {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(INITRD_VA as *const u8, size) };
    Some((mod_idx, slice))
}

/// Mints a fresh capability-backed `CapEndpoint` via `OP_ENDPOINT_CREATE`, returning
/// `(endpoint_cap, endpoint_id)`.
pub(crate) fn create_endpoint(
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(CapId, u32), i64> {
    let cqe = submit_checked(
        sys,
        Sqe {
            opcode: opcode::OP_ENDPOINT_CREATE,
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        },
    )?;
    Ok((CapId(cqe.result as u32), cqe.aux64 as u32))
}

/// Allocates a fresh `CapEndpoint` and attaches the calling domain as the producer end of
/// its peer SPSC ring + shared `BufferSlab` at `base_va`.
pub(crate) fn create_producer_ring(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    base_va: u64,
) -> Result<(RingProducer, SlabView, CapId, CapId, u32), i64> {
    let (prod, slab, db_cap, ep_cap, ep_id, _) =
        create_producer_ring_full(sys, next_ud, base_va, RING_CREATE_FLAG_RESET)?;
    Ok((prod, slab, db_cap, ep_cap, ep_id))
}

/// Allocates a fresh `CapEndpoint` and attaches the calling domain as the producer end of
/// its peer SPSC ring + shared `BufferSlab` at `base_va`, also returning `ring_len`.
pub(crate) fn create_producer_ring_full(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    base_va: u64,
    flags: u16,
) -> Result<(RingProducer, SlabView, CapId, CapId, u32, u32), i64> {
    let (ep_cap, ep_id) = create_endpoint(sys, next_ud)?;
    match attach_producer_ring_full(sys, next_ud, ep_cap, base_va, flags) {
        Ok((prod, slab, db_cap, ring_len)) => Ok((prod, slab, db_cap, ep_cap, ep_id, ring_len)),
        Err(e) => {
            let _ = sys.submit_sync(sqe_cap_revoke(
                ep_cap,
                sqe_flags::FORCE_CASCADE,
                bump_ud(next_ud),
            ));
            Err(e)
        }
    }
}

pub(crate) fn attach_producer_ring_full(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    endpoint_cap: CapId,
    base_va: u64,
    flags: u16,
) -> Result<(RingProducer, SlabView, CapId, u32), i64> {
    let ring_cqe = submit_checked(
        sys,
        Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags,
            cap_or_grant: endpoint_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [base_va, 1, 0, 0],
            ..Sqe::default()
        },
    )?;

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        let _ = sys.submit_sync(sqe_cap_revoke(
            db_cap,
            sqe_flags::FORCE_CASCADE,
            bump_ud(next_ud),
        ));
        unmap_peer_ring(sys, next_ud, base_va);
        return Err(errno::ERR_INVAL);
    }

    let prod = unsafe {
        RingProducer::new(
            NonNull::new_unchecked(base_va as *mut ProducerControl),
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((base_va + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (base_va + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            BLK_SVC_SLAB_SLOTS,
        )
    };
    Ok((prod, slab, db_cap, ring_len))
}

/// Allocates a fresh `CapEndpoint` and attaches the calling domain as the consumer end of
/// its peer SPSC ring + shared `BufferSlab` at `base_va`.
pub(crate) fn create_consumer_ring(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    base_va: u64,
) -> Result<(RingConsumer, SlabView, CapId, CapId, u32), i64> {
    let (ep_cap, ep_id) = create_endpoint(sys, next_ud)?;
    match attach_consumer_ring(sys, next_ud, ep_cap, base_va) {
        Ok((cons, slab, db_cap)) => Ok((cons, slab, db_cap, ep_cap, ep_id)),
        Err(e) => {
            let _ = sys.submit_sync(sqe_cap_revoke(
                ep_cap,
                sqe_flags::FORCE_CASCADE,
                bump_ud(next_ud),
            ));
            Err(e)
        }
    }
}

pub(crate) fn attach_consumer_ring(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    endpoint_cap: CapId,
    base_va: u64,
) -> Result<(RingConsumer, SlabView, CapId), i64> {
    let ring_cqe = submit_checked(
        sys,
        Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: RING_CREATE_FLAG_RESET,
            cap_or_grant: endpoint_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [base_va, 0, 0, 0],
            ..Sqe::default()
        },
    )?;

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        let _ = sys.submit_sync(sqe_cap_revoke(
            db_cap,
            sqe_flags::FORCE_CASCADE,
            bump_ud(next_ud),
        ));
        unmap_peer_ring(sys, next_ud, base_va);
        return Err(errno::ERR_INVAL);
    }

    let cons = unsafe {
        RingConsumer::new(
            NonNull::new_unchecked(base_va as *mut ProducerControl),
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((base_va + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (base_va + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            BLK_SVC_SLAB_SLOTS,
        )
    };
    Ok((cons, slab, db_cap))
}

pub(crate) fn unmap_peer_ring(sys: &mut SystemRing, next_ud: &mut u64, base_va: u64) {
    let _ = sys.submit_sync(cairn_std::elf::sqe_mem_unmap(
        CapId::SELF_DOMAIN,
        base_va,
        BLK_SVC_RING_LEN_BYTES,
        bump_ud(next_ud),
    ));
}

pub(crate) fn unmap_blk_svc_ring(sys: &mut SystemRing, next_ud: &mut u64) {
    unmap_peer_ring(sys, next_ud, BLK_SVC_RING_VA);
}
