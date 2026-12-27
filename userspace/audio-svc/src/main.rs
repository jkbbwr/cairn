#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process Intel HDA + software mixer audio service (`audio-svc`).
//!
//! Runs in its own isolated `TrustTier::System` `VSpace` and hardware `IommuDomain`,
//! serving `cairn.audio.v1` playback, capture, mixer, and synth RPCs over SPSC rings.

extern crate alloc;

use core::panic::PanicInfo;
use core::ptr::{self, NonNull};

use cairn_abi::{
    ConsumerControl, ProducerControl, RingConsumer, cap_rights, errno, iommu_kind, sqe_flags,
};
use cairn_audio::{HDA_DMA_LEN, HDA_PCM_PERIOD_BYTES, HdaController};
use cairn_rt::{CapId, Cqe, PAGE_SIZE, SlabView, Sqe, SystemRing, UserBootstrap, opcode};
use cairn_std::DemandZeroHeap;
use cairn_svc::audio::{
    AUDIO_SVC_SHUTDOWN_MARKER, AudioHwStatus, AudioRouter, MAX_AUDIO_CLIENTS, audio_backend,
    audio_op, audio_rights,
};
use cairn_svc::{DEFAULT_MAX_BATCH, RpcServer, ServerAction};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 4 * 1024 * 1024;

const HDA_BAR_VA: u64 = 0x0000_0000_0700_0000;
const HDA_DMA_VA: u64 = 0x0000_0000_0A00_0000;
const HDA_DMA_IOVA: u64 = 0x0000_0000_2900_0000;

const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0800_0000;
const CLIENT_RING_VA_BASE: u64 = 0x0000_0000_0B00_0000;
const CLIENT_RING_STRIDE: u64 = 0x0000_0000_0010_0000;
const CLIENT_EP_CAP_BASE: u32 = 32;
const DEFAULT_SLAB_SLOTS: u32 = 16;

struct AudioClientSlot {
    server: RpcServer,
    ring_va: u64,
    endpoint_cap: CapId,
    db_cap: CapId,
    rights: u32,
}

fn attach_audio_client(
    clients: &mut [Option<AudioClientSlot>; MAX_AUDIO_CLIENTS],
    sys: &mut SystemRing,
    next_ud: &mut u64,
    supervisor_ep_cap: CapId,
    slot: usize,
    grant_id: u32,
    seq_token: u64,
    rights: u32,
) -> Result<(), i64> {
    if slot >= MAX_AUDIO_CLIENTS || grant_id == 0 {
        return Err(errno::ERR_INVAL);
    }
    if clients[slot].is_some() {
        return Err(errno::ERR_BUSY);
    }
    let ring_va = CLIENT_RING_VA_BASE + (slot as u64) * CLIENT_RING_STRIDE;
    let ep_cap = CapId(CLIENT_EP_CAP_BASE + slot as u32);
    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_CLOSE,
        cap_or_grant: ep_cap.raw(),
        user_data: bump_ud(next_ud),
        ..Sqe::default()
    });
    let recv = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_RECV,
        cap_or_grant: supervisor_ep_cap.raw(),
        user_data: bump_ud(next_ud),
        args: [grant_id as u64, ep_cap.raw() as u64, seq_token, 0],
        ..Sqe::default()
    })?;
    if recv.result < 0 {
        return Err(recv.result);
    }
    let ring_cqe = sys.submit_sync(Sqe {
        opcode: opcode::OP_RING_CREATE,
        flags: 0,
        cap_or_grant: ep_cap.raw(),
        user_data: bump_ud(next_ud),
        args: [ring_va, 0, 0, 0],
        ..Sqe::default()
    })?;
    if ring_cqe.result < 0 {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: ep_cap.raw(),
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        });
        return Err(ring_cqe.result);
    }
    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        return Err(errno::ERR_INVAL);
    }
    let cons = unsafe {
        RingConsumer::new(
            NonNull::new_unchecked(ring_va as *mut ProducerControl),
            NonNull::new_unchecked((ring_va + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((ring_va + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((ring_va + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (ring_va + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            DEFAULT_SLAB_SLOTS,
        )
    };
    let srv = RpcServer::new(cons, slab, db_cap, 1)
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE | ((slot as u64 + 1) << 40));
    clients[slot] = Some(AudioClientSlot {
        server: srv,
        ring_va,
        endpoint_cap: ep_cap,
        db_cap,
        rights: rights & audio_rights::ALL,
    });
    Ok(())
}

fn detach_audio_client(
    clients: &mut [Option<AudioClientSlot>; MAX_AUDIO_CLIENTS],
    router: &mut AudioRouter,
    sys: &mut SystemRing,
    next_ud: &mut u64,
    slot: usize,
) -> Result<(), i64> {
    if slot >= MAX_AUDIO_CLIENTS {
        return Err(errno::ERR_INVAL);
    }
    router.close_owner_streams(slot + 1);
    if let Some(c) = clients[slot].take() {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_REVOKE,
            flags: sqe_flags::FORCE_CASCADE,
            cap_or_grant: c.db_cap.raw(),
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        });
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_UNMAP,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: bump_ud(next_ud),
            args: [c.ring_va, (18 * PAGE_SIZE) as u64, 0, 0],
            ..Sqe::default()
        });
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: c.endpoint_cap.raw(),
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        });
    }
    Ok(())
}

const SYS_UD_DOORBELL_BASE: u64 = 0x6175_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_2500;

/// Tight 4 ms wakeup slice while playback/capture DMA is active (~85 ms BDL ring = >20x margin).
const ACTIVE_POLL_NS: u64 = 4_000_000;
/// Relaxed 50 ms idle park when no audio streams are active.
const IDLE_POLL_NS: u64 = 50_000_000;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

fn attach_bootstrap_server(
    boot: &UserBootstrap,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Option<RpcServer> {
    if boot.peer_prod_va != 0
        && boot.peer_cons_va != 0
        && boot.peer_sq_va != 0
        && boot.peer_cq_va != 0
        && boot.peer_ring_len > 0
        && boot.slab_va != 0
        && boot.slab_slot_size > 0
        && boot.slab_slot_count >= 2
    {
        return Some(
            unsafe { RpcServer::from_bootstrap(boot, 0) }.with_doorbell_tag(SYS_UD_DOORBELL_BASE),
        );
    }

    let ep_cap = if boot.cap_endpoint_cap != 0 && boot.cap_endpoint_cap != CapId::INVALID.raw() {
        CapId(boot.cap_endpoint_cap)
    } else {
        CapId::BOOTSTRAP_ENDPOINT
    };

    let ring_cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: 0,
            cap_or_grant: ep_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [BOOTSTRAP_RING_VA, 0, 0, 0],
            ..Sqe::default()
        })
        .ok()?;
    if ring_cqe.result < 0 {
        return None;
    }

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        return None;
    }

    let cons = unsafe {
        RingConsumer::new(
            NonNull::new_unchecked(BOOTSTRAP_RING_VA as *mut ProducerControl),
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (BOOTSTRAP_RING_VA + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            DEFAULT_SLAB_SLOTS,
        )
    };
    Some(RpcServer::new(cons, slab, db_cap, 1).with_doorbell_tag(SYS_UD_DOORBELL_BASE))
}

fn hw_status(hda: Option<&HdaController>) -> AudioHwStatus {
    match hda {
        Some(h) => AudioHwStatus {
            backend_kind: audio_backend::INTEL_HDA,
            iommu_kind: h.iommu_kind(),
            codec_vendor_id: h.codec().vendor_id,
            has_input: h.has_input(),
            lpib_out: h.output_lpib(),
            lpib_in: h.input_lpib(),
        },
        None => AudioHwStatus {
            backend_kind: audio_backend::SOFTWARE,
            iommu_kind: iommu_kind::IDENTITY_FALLBACK,
            codec_vendor_id: 0,
            has_input: true,
            lpib_out: 0,
            lpib_in: 0,
        },
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut next_ud: u64 = 1;

    // 1. Initialize lazy demand-zero heap for mixer rings and synth buffers.
    if HEAP
        .init_via_system_ring(
            &mut sys,
            HEAP_BASE_VA,
            HEAP_SIZE_BYTES,
            bump_ud(&mut next_ud),
        )
        .is_err()
    {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    let supervisor_ep_cap =
        if boot.cap_endpoint_cap != 0 && boot.cap_endpoint_cap != CapId::INVALID.raw() {
            CapId(boot.cap_endpoint_cap)
        } else {
            CapId::BOOTSTRAP_ENDPOINT
        };

    // 2. Attach bootstrap SPSC RPC channel.
    let Some(mut server) = attach_bootstrap_server(&boot, &mut sys, &mut next_ud) else {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2);
    };
    let mut clients: [Option<AudioClientSlot>; MAX_AUDIO_CLIENTS] = Default::default();

    // 3. Allocate 64 KiB DMA pool via OP_MEM_ALLOC + OP_MEM_MAP and probe Intel HDA PCIe
    //    controller (falls back cleanly to headless software mixer if no HDA is present).
    let dma_pages = (HDA_DMA_LEN as u64) / (PAGE_SIZE as u64);
    let dma_mem_cap = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_MEM_ALLOC,
            cap_or_grant: CapId::SELF_QUOTA.raw(),
            user_data: bump_ud(&mut next_ud),
            args: [dma_pages, 0, 0, 0],
            ..Sqe::default()
        })
        .ok()
        .and_then(|c| (c.result >= 0).then_some(CapId(c.result as u32)));

    let dma_mapped_va = dma_mem_cap.and_then(|mcap| {
        sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_MAP,
            cap_or_grant: mcap.raw(),
            user_data: bump_ud(&mut next_ud),
            args: [
                CapId::SELF_DOMAIN.raw() as u64,
                HDA_DMA_VA,
                (cap_rights::READ | cap_rights::WRITE) as u64,
                0,
            ],
            ..Sqe::default()
        })
        .ok()
        .and_then(|c| {
            if c.result >= 0 {
                Some(if c.aux64 != 0 { c.aux64 } else { HDA_DMA_VA })
            } else {
                None
            }
        })
    });

    let mut hda = if let Some(dma_va) = dma_mapped_va {
        let pages = (HDA_DMA_LEN as usize) / PAGE_SIZE;
        for p in 0..pages {
            unsafe {
                ptr::write_volatile((dma_va + (p * PAGE_SIZE) as u64) as *mut u64, 0);
            }
        }
        HdaController::probe_and_init(&mut sys, &mut next_ud, HDA_BAR_VA, dma_va, HDA_DMA_IOVA).ok()
    } else {
        None
    };

    let mut router = AudioRouter::new();
    let mut mix_buf = [0u8; HDA_PCM_PERIOD_BYTES];
    let mut cap_buf = [0u8; HDA_PCM_PERIOD_BYTES];
    let mut silent_ticks: u32 = 0;

    loop {
        server.drain_wakeups(&mut sys, active_bitmap, |_| {});

        let (batch, batch_len) = server
            .poll_batch::<DEFAULT_MAX_BATCH>(|op| op == audio_op::SHUTDOWN, AudioRouter::prepare_sqe);

        if batch_len > 0 {
            let mut should_shutdown = false;
            for &(sqe, err) in &batch[..batch_len] {
                let status = hw_status(hda.as_ref());
                let reply = match sqe.opcode {
                    audio_op::ATTACH_CLIENT => {
                        let slot = sqe.args[0] as usize;
                        let rights = sqe.args[1] as u32;
                        let seq_token = sqe.args[2];
                        let res = match attach_audio_client(
                            &mut clients,
                            &mut sys,
                            &mut next_ud,
                            supervisor_ep_cap,
                            slot,
                            sqe.cap_or_grant,
                            seq_token,
                            rights,
                        ) {
                            Ok(()) => errno::OK,
                            Err(e) => e,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                    audio_op::DETACH_CLIENT => {
                        let slot = sqe.args[0] as usize;
                        let res = match detach_audio_client(
                            &mut clients,
                            &mut router,
                            &mut sys,
                            &mut next_ud,
                            slot,
                        ) {
                            Ok(()) => errno::OK,
                            Err(e) => e,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                    _ => {
                        match router.handle_sqe(
                            &mut server,
                            &sqe,
                            err,
                            0,
                            audio_rights::ALL,
                            status,
                        ) {
                            ServerAction::Reply(cqe) => cqe,
                            ServerAction::Shutdown(cqe) => {
                                should_shutdown = true;
                                cqe
                            }
                        }
                    }
                };
                server.push_cqe_retry(reply);
            }
            server.commit_and_notify(&mut sys);
            if should_shutdown {
                break;
            }
        }

        // Poll all attached direct client channels (enforcing per-slot attenuated rights).
        for slot in 0..MAX_AUDIO_CLIENTS {
            let Some(c) = clients[slot].as_mut() else {
                continue;
            };
            let (cbatch, clen) =
                c.server
                    .poll_batch::<DEFAULT_MAX_BATCH>(|_| false, AudioRouter::prepare_sqe);
            if clen == 0 {
                continue;
            }
            let owner_id = slot + 1;
            let rights = c.rights;
            for &(sqe, err) in &cbatch[..clen] {
                let status = hw_status(hda.as_ref());
                let reply = match sqe.opcode {
                    audio_op::ATTACH_CLIENT | audio_op::DETACH_CLIENT | audio_op::SHUTDOWN => {
                        Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                    }
                    _ => match router.handle_sqe(
                        &mut c.server,
                        &sqe,
                        err,
                        owner_id,
                        rights,
                        status,
                    ) {
                        ServerAction::Reply(cqe) | ServerAction::Shutdown(cqe) => cqe,
                    },
                };
                c.server.push_cqe_retry(reply);
            }
            c.server.commit_and_notify(&mut sys);
        }

        // Pump hardware playback DMA ring from software mixer.
        let has_play = router.mixer().active_playback_count() > 0;
        let has_cap = router.mixer().open_capture_count() > 0;

        if let Some(ref mut ctrl) = hda {
            if has_play {
                silent_ticks = 0;
                // Pre-fill before starting DMA on first chunk so hardware plays cleanly.
                let writable = ctrl.output_writable_bytes().min(mix_buf.len());
                if writable >= 256 {
                    let _ = router.mixer_mut().mix_output(&mut mix_buf[..writable]);
                    let _ = ctrl.write_output_pcm(&mix_buf[..writable]);
                }
                if !ctrl.output_running() {
                    ctrl.start_output();
                }
            } else if ctrl.output_running() {
                // Feed silence until the cyclic ring drains cleanly, then stop DMA.
                let writable = ctrl.output_writable_bytes().min(mix_buf.len());
                if writable >= 256 {
                    mix_buf[..writable].fill(0);
                    let _ = ctrl.write_output_pcm(&mix_buf[..writable]);
                }
                silent_ticks = silent_ticks.saturating_add(1);
                if silent_ticks >= 40 {
                    ctrl.stop_output();
                    silent_ticks = 0;
                }
            }

            if has_cap {
                if !ctrl.input_running() {
                    let _ = ctrl.start_input();
                }
                let got = ctrl.read_input_pcm(&mut cap_buf);
                if got > 0 {
                    let _ = router.mixer_mut().push_captured_pcm(&cap_buf[..got]);
                }
            } else if ctrl.input_running() {
                ctrl.stop_input();
            }
        } else {
            // Headless software backend: advance mixer/capture counters for host/headless tests.
            if has_play {
                let _ = router.mixer_mut().mix_output(&mut mix_buf[..1024]);
            }
            if has_cap {
                cap_buf[..1024].fill(0);
                let _ = router.mixer_mut().push_captured_pcm(&cap_buf[..1024]);
            }
        }

        let any_client = clients.iter().any(Option::is_some);
        let park_ns = if has_play
            || has_cap
            || any_client
            || hda.as_ref().is_some_and(HdaController::output_running)
        {
            ACTIVE_POLL_NS
        } else {
            IDLE_POLL_NS
        };

        let mut all_empty = server.peer_mut().arm_notify_and_check_empty();
        for c in clients.iter_mut().flatten() {
            if !c.server.peer_mut().arm_notify_and_check_empty() {
                all_empty = false;
            }
        }
        if all_empty && !active_bitmap.any_pending(server.watch_words()) {
            let wait_ud = bump_ud(&mut next_ud);
            let _ = sys.wait_any(
                [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                park_ns,
                wait_ud,
            );
        }
    }

    if let Some(ctrl) = hda.take() {
        let _ = ctrl.shutdown_and_unmap(&mut sys, &mut next_ud);
    }
    RpcServer::shutdown_and_park(&mut sys, AUDIO_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
