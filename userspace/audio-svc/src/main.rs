#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process Intel HDA + software mixer audio service (`audio-svc`).
//!
//! Runs in its own isolated `TrustTier::System` `VSpace` and hardware `IommuDomain`,
//! serving `cairn.audio.v1` playback, capture, mixer, and synth RPCs over SPSC rings.

extern crate alloc;

use core::panic::PanicInfo;
use core::ptr;

use cairn_abi::{cap_rights, errno, iommu_kind};
use cairn_audio::{HDA_DMA_LEN, HDA_PCM_PERIOD_BYTES, HdaController};
use cairn_rt::{CapId, ClockVdso, Cqe, PAGE_SIZE, Sqe, UserBootstrap, bump_ud, opcode};
use cairn_std::DemandZeroHeap;
use cairn_svc::audio::{
    AUDIO_SVC_SHUTDOWN_MARKER, AudioHwStatus, AudioRouter, MAX_AUDIO_CLIENTS, audio_backend,
    audio_op, audio_rights,
};
use cairn_svc::{
    ClientSlotConfig, ClientSlotTable, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE,
    ServerAction, attach_bootstrap_or_endpoint,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();


const HDA_BAR_VA: u64 = 0x0000_0000_0700_0000;
const HDA_DMA_VA: u64 = 0x0000_0000_0A00_0000;
const HDA_DMA_IOVA: u64 = 0x0000_0000_2900_0000;

const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0800_0000;
const CLIENT_SLOT_CONFIG: ClientSlotConfig = ClientSlotConfig {
    ring_va_base: cairn_rt::RING_VA_POOL_BASE,
    ring_stride: cairn_rt::RING_VA_POOL_STRIDE,
    ep_cap_base: 0,
    doorbell_tag_base: SYS_UD_DOORBELL_BASE,
    ring_create_flags: 0,
    default_slot_size: 0,
};

struct AudioClientMeta {
    rights: u32,
    pending_cqe: Option<Cqe>,
}

type AudioClientTable = ClientSlotTable<AudioClientMeta, MAX_AUDIO_CLIENTS>;

const SYS_UD_DOORBELL_BASE: u64 = 0x6175_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_2500;

/// Tight 4 ms wakeup slice while playback/capture DMA is active.
const ACTIVE_POLL_NS: u64 = 4_000_000;
/// Relaxed 50 ms idle park when no audio streams are active.
const IDLE_POLL_NS: u64 = 50_000_000;
/// Low-latency target HDA output cushion: 6,144 B = 1,536 stereo frames (~32 ms at 48 kHz).
/// Keeps play/pause responsive while preventing jitter underruns under QEMU CoreAudio.
const TARGET_HDA_BUFFERED_BYTES: usize = 6144;
/// Maximum wall-time without HDA LPIB progress before stopping DMA to avoid stale audio loops.
const STALL_TIMEOUT_NS: u64 = 250_000_000;
/// Grace window after hardware output buffer drains to 0 before stopping DMA.
const IDLE_DRAIN_GRACE_NS: u64 = 16_000_000;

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
    if HEAP.init_default(&mut sys).is_err() {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    let supervisor_ep_cap =
        if boot.cap_endpoint_cap != 0 && boot.cap_endpoint_cap != CapId::INVALID.raw() {
            CapId(boot.cap_endpoint_cap)
        } else {
            CapId::BOOTSTRAP_ENDPOINT
        };

    // 2. Attach bootstrap SPSC RPC channel.
    let Some(mut server) = attach_bootstrap_or_endpoint(
        &boot,
        &mut sys,
        &mut next_ud,
        BOOTSTRAP_RING_VA,
        SYS_UD_DOORBELL_BASE,
    ) else {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2);
    };
    let mut clients: AudioClientTable = ClientSlotTable::new(CLIENT_SLOT_CONFIG);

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

    let mut clock = ClockVdso::map(&mut sys, &mut next_ud).with_fallback(1_000_000, 1_000);
    let mut router = AudioRouter::new();
    let mut mix_buf = [0u8; HDA_PCM_PERIOD_BYTES];
    let mut cap_buf = [0u8; HDA_PCM_PERIOD_BYTES];
    let mut last_lpib_advance_ns: u64 = 0;
    let mut drained_since_ns: u64 = 0;

    loop {
        server.drain_wakeups(&mut sys, active_bitmap, |_| {});

        let (batch, batch_len) = server
            .poll_batch::<DEFAULT_MAX_BATCH>(|op| op == audio_op::SHUTDOWN, AudioRouter::prepare_sqe);

        if batch_len > 0 {
            let mut should_shutdown = false;
            for &(sqe, err) in &batch[..batch_len] {
                let status = if sqe.opcode == audio_op::INFO || sqe.opcode == SVC_OP_DESCRIBE {
                    hw_status(hda.as_ref())
                } else {
                    AudioHwStatus::default()
                };
                let reply = match sqe.opcode {
                    audio_op::ATTACH_CLIENT => {
                        let slot = sqe.args[0] as usize;
                        let rights = (sqe.args[1] as u32) & audio_rights::ALL;
                        let seq_token = sqe.args[2];
                        let res = match clients.attach_at(
                            &mut sys,
                            &mut next_ud,
                            supervisor_ep_cap,
                            slot,
                            sqe.cap_or_grant,
                            seq_token,
                            0,
                            |_, _, _| {
                                Ok(AudioClientMeta {
                                    rights,
                                    pending_cqe: None,
                                })
                            },
                        ) {
                            Ok(()) => errno::OK,
                            Err(e) => e,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                    audio_op::DETACH_CLIENT => {
                        let slot = sqe.args[0] as usize;
                        let res = if slot >= MAX_AUDIO_CLIENTS {
                            errno::ERR_INVAL
                        } else {
                            router.close_owner_streams(slot + 1);
                            match clients.detach(slot, &mut sys, &mut next_ud) {
                                Ok(_) => errno::OK,
                                Err(e) => e,
                            }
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
        // Never call unbounded `push_cqe_retry` on direct clients: bound popped SQEs to
        // available CQ slots and stash any undeliverable CQE so a stalled/malicious client
        // cannot freeze HDA DMA pumping or starve other clients.
        for slot in 0..MAX_AUDIO_CLIENTS {
            let Some(c) = clients.get_mut(slot) else {
                continue;
            };
            let mut client_did_work = false;
            if let Some(pending) = c.meta.pending_cqe {
                if c.server.peer_mut().push_cqe(pending).is_ok() {
                    c.meta.pending_cqe = None;
                    client_did_work = true;
                } else {
                    c.server.peer_mut().flush_cq();
                    continue;
                }
            }

            let cq_free = c.server.peer_mut().cq_free_slots() as usize;
            if cq_free == 0 {
                if client_did_work {
                    c.server.commit_and_notify(&mut sys);
                }
                continue;
            }

            let owner_id = slot + 1;
            let rights = c.meta.rights;
            let max_pop = cq_free.min(DEFAULT_MAX_BATCH);
            for _ in 0..max_pop {
                let (cbatch, clen) = c.server.poll_batch::<1>(|_| false, AudioRouter::prepare_sqe);
                if clen == 0 {
                    break;
                }
                client_did_work = true;
                let (sqe, err) = cbatch[0];
                let status = if sqe.opcode == audio_op::INFO || sqe.opcode == SVC_OP_DESCRIBE {
                    hw_status(hda.as_ref())
                } else {
                    AudioHwStatus::default()
                };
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
                if c.server.peer_mut().push_cqe(reply).is_err() {
                    c.meta.pending_cqe = Some(reply);
                    break;
                }
            }
            if client_did_work {
                c.server.commit_and_notify(&mut sys);
            }
        }

        // Pump hardware playback DMA ring from software mixer with low-latency pacing.
        // Instead of stuffing the entire 16 KiB (85 ms) BDL ring at 5x realtime (which drains
        // client streams prematurely and causes mid-stream silence glitches + pause lag), we keep
        // hardware buffered near `TARGET_HDA_BUFFERED_BYTES` (~32 ms) and only mix bytes that
        // clients actually have ready.
        let ready_bytes = router.mixer().max_ready_playback_bytes();
        let has_play = ready_bytes > 0;
        let has_cap = router.mixer().open_capture_count() > 0;

        if let Some(ref mut ctrl) = hda {
            let now_ns = clock.mono_ns();
            if ctrl.output_running() {
                let consumed = ctrl.advance_output_lpib();
                if consumed > 0 || last_lpib_advance_ns == 0 {
                    last_lpib_advance_ns = now_ns;
                } else if now_ns.saturating_sub(last_lpib_advance_ns) >= STALL_TIMEOUT_NS {
                    // If host audio DMA stalls completely (e.g. macOS CoreAudio suspended on
                    // tab-out) for > 250 ms, stop DMA cleanly so stale audio cannot loop.
                    ctrl.stop_output();
                    last_lpib_advance_ns = 0;
                    drained_since_ns = 0;
                }
            } else {
                last_lpib_advance_ns = 0;
                drained_since_ns = 0;
            }

            if has_play {
                drained_since_ns = 0;
                if !ctrl.output_running() {
                    ctrl.sync_output_write_pos();
                    let prefill = ready_bytes
                        .min(TARGET_HDA_BUFFERED_BYTES)
                        .min(mix_buf.len())
                        & !3;
                    if prefill >= 4 {
                        let _ = router.mixer_mut().mix_output(&mut mix_buf[..prefill]);
                        let written = ctrl.write_output_pcm(&mix_buf[..prefill]);
                        if written > 0 {
                            ctrl.start_output();
                            last_lpib_advance_ns = now_ns;
                        }
                    }
                } else {
                    let buffered = ctrl.output_buffered_bytes();
                    let need = TARGET_HDA_BUFFERED_BYTES.saturating_sub(buffered) & !3;
                    let take = need
                        .min(ready_bytes)
                        .min(ctrl.output_writable_bytes())
                        .min(mix_buf.len())
                        & !3;
                    if take >= 128
                        || (take >= 4 && (ready_bytes < 128 || buffered < HDA_PCM_PERIOD_BYTES))
                    {
                        let _ = router.mixer_mut().mix_output(&mut mix_buf[..take]);
                        let _ = ctrl.write_output_pcm(&mix_buf[..take]);
                    }
                }
            } else if ctrl.output_running() {
                if router.mixer().unpaused_playback_count() == 0 {
                    // All playback streams are paused or closed -> stop DMA immediately for
                    // immediate pause response.
                    ctrl.stop_output();
                    last_lpib_advance_ns = 0;
                    drained_since_ns = 0;
                } else {
                    // Unpaused stream finished or briefly between chunks: `advance_output_lpib`
                    // zeroes played-out bytes behind `LPIB`, so already-queued PCM drains into
                    // clean silence; stop DMA promptly once drained (~16 ms grace).
                    if ctrl.output_buffered_bytes() == 0 {
                        if drained_since_ns == 0 {
                            drained_since_ns = now_ns;
                        } else if now_ns.saturating_sub(drained_since_ns) >= IDLE_DRAIN_GRACE_NS {
                            ctrl.stop_output();
                            last_lpib_advance_ns = 0;
                            drained_since_ns = 0;
                        }
                    } else {
                        drained_since_ns = 0;
                    }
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

        // Only use the 4 ms active DMA timer while audio is playing, capturing, or
        // draining; idle connected clients wake immediately via doorbell in OP_WAIT_ANY.
        let park_ns = if has_play
            || has_cap
            || hda.as_ref().is_some_and(HdaController::output_running)
        {
            ACTIVE_POLL_NS
        } else {
            IDLE_POLL_NS
        };

        clients.park_with_wait_any(&mut server, &mut sys, active_bitmap, &mut next_ud, park_ns);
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
