//! Cairn OS Layer-0 Audio Playback C ABI (`cairn.audio.v1`).
//!
//! Claims the `AUDIO_GRANT_ID` / `AUDIO_SEQ_TOKEN` direct playback channel provisioned
//! by `init` for `audio=play` GUI applications, establishes an SPSC ring directly to
//! `audio-svc` (matching `userspace/tracker`), and streams PCM frames cleanly without
//! blocking the caller if audio is unavailable.

use core::ptr::NonNull;
use core::slice;

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, errno, opcode,
};
use cairn_rt::SlabView;
use cairn_svc::{LaunchPropValue, LaunchView, RpcClient};

use crate::{AppState, RUNTIME};

/// Client PCM format codes matching `cairn_audio::SampleFormat` and `include/cairn_app.h`.
pub const CAIRN_AUDIO_FMT_U8: u16 = 1;
pub const CAIRN_AUDIO_FMT_S16LE: u16 = 2;
pub const CAIRN_AUDIO_FMT_F32LE: u16 = 3;

const AUDIO_RING_VA: u64 = 0x0000_0000_0D00_0000;
const DEFAULT_SLAB_SLOTS: u32 = 16;
const AUDIO_REQ_SLOT_IDX: u32 = 0;
const SYS_DOORBELL_UD_TAG: u64 = 0x6175_0000_0000_0000;

const AUDIO_DIR_PLAYBACK: u8 = 1;
const AUDIO_RIGHT_PLAY: u32 = 1 << 0;

const AUDIO_OP_STREAM_OPEN: u16 = 2;
const AUDIO_OP_STREAM_WRITE: u16 = 3;
const AUDIO_OP_STREAM_CLOSE: u16 = 6;

/// C-ABI audio playback stream descriptor populated by [`cairn_audio_open`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CairnAudio {
    pub stream_id: u32,
    pub sample_rate: u32,
    pub channels: u16,
    pub format: u16,
    pub active: u32,
    pub _reserved: u32,
}

impl CairnAudio {
    pub const fn zeroed() -> Self {
        Self {
            stream_id: 0,
            sample_rate: 0,
            channels: 0,
            format: 0,
            active: 0,
            _reserved: 0,
        }
    }
}

/// Per-domain direct SPSC client connection to `audio-svc`.
pub(crate) struct AudioClientState {
    rpc: RpcClient,
}

fn prop_u64(view: &LaunchView<'_>, key: &str) -> Option<u64> {
    match view.prop_by_key(key)? {
        LaunchPropValue::Int(v) if v >= 0 => Some(v as u64),
        _ => None,
    }
}

fn prop_cap(view: &LaunchView<'_>, key: &str) -> Option<CapId> {
    match view.prop_by_key(key)? {
        LaunchPropValue::Cap(c) => Some(c),
        LaunchPropValue::Int(v) if v >= 0 => Some(CapId(v as u32)),
        _ => None,
    }
}

fn connect_audio_channel(state: &mut AppState) -> Result<AudioClientState, i64> {
    let launch_info = state.with_launch_view(|view| {
        let grant_id = prop_u64(&view, "AUDIO_GRANT_ID").unwrap_or(0);
        let seq_tok = prop_u64(&view, "AUDIO_SEQ_TOKEN").unwrap_or(0);
        let recv_ep = if prop_u64(&view, "FB_GRANT_ID").is_some_and(|v| v > 0) {
            CapId::BOOTSTRAP_ENDPOINT
        } else {
            prop_cap(&view, "FB_ENDPOINT_CAP")
                .unwrap_or(CapId(state.rt.bootstrap().cap_endpoint_cap))
        };
        (grant_id, seq_tok, recv_ep)
    });

    let Some((grant_id, seq_tok, fb_ep)) = launch_info else {
        return Err(errno::ERR_NOSYS);
    };
    if grant_id == 0 || fb_ep == CapId::INVALID {
        return Err(errno::ERR_NOSYS);
    }

    let ud_recv = state.rt.next_user_data();
    let recv = state.rt.sys().submit_sync(Sqe {
        opcode: opcode::OP_CAP_RECV,
        cap_or_grant: fb_ep.raw(),
        user_data: ud_recv,
        args: [grant_id, 0, seq_tok, 0],
        ..Sqe::default()
    })?;
    if recv.result <= 0 {
        return Err(if recv.result < 0 { recv.result } else { errno::ERR_BADCAP });
    }
    let audio_ep_cap = CapId(recv.result as u32);

    let ud_ring = state.rt.next_user_data();
    let ring = state.rt.sys().submit_sync(Sqe {
        opcode: opcode::OP_RING_CREATE,
        flags: 0,
        cap_or_grant: audio_ep_cap.raw(),
        user_data: ud_ring,
        // role=1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
        args: [AUDIO_RING_VA, 1, 0, 0],
        ..Sqe::default()
    })?;
    if ring.result < 0 {
        return Err(ring.result);
    }

    let db_cap = CapId(ring.result as u32);
    let slab_slot = (ring.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring.aux32 >> 16) as u16;
    let ring_len = (ring.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring.aux64 >> 32) as u32;
    if ring_len < 16 || !ring_len.is_power_of_two() || slot_size < PAGE_SIZE as u32 {
        return Err(errno::ERR_INVAL);
    }

    let Some(prod_ptr) = NonNull::new(AUDIO_RING_VA as usize as *mut ProducerControl) else {
        return Err(errno::ERR_INVAL);
    };
    let Some(cons_ptr) =
        NonNull::new((AUDIO_RING_VA + PAGE_SIZE as u64) as usize as *mut ConsumerControl)
    else {
        return Err(errno::ERR_INVAL);
    };
    let Some(sq_ptr) = NonNull::new((AUDIO_RING_VA + 64) as usize as *mut Sqe) else {
        return Err(errno::ERR_INVAL);
    };
    let Some(cq_ptr) =
        NonNull::new((AUDIO_RING_VA + PAGE_SIZE as u64 + 64) as usize as *mut Cqe)
    else {
        return Err(errno::ERR_INVAL);
    };

    // SAFETY: `OP_RING_CREATE` mapped the audio-svc SPSC ring and shared slab at `AUDIO_RING_VA`.
    let prod = unsafe { RingProducer::new(prod_ptr, cons_ptr, sq_ptr, ring_len, cq_ptr, ring_len) };
    let slab = unsafe {
        SlabView::new(
            (AUDIO_RING_VA + (2 * PAGE_SIZE) as u64) as usize as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            DEFAULT_SLAB_SLOTS,
        )
    };
    let rpc = RpcClient::new(prod, slab, db_cap).with_doorbell_tag(SYS_DOORBELL_UD_TAG);
    Ok(AudioClientState { rpc })
}

#[inline]
const fn bytes_per_sample(format: u16) -> usize {
    match format {
        CAIRN_AUDIO_FMT_U8 => 1,
        CAIRN_AUDIO_FMT_S16LE => 2,
        CAIRN_AUDIO_FMT_F32LE => 4,
        _ => 0,
    }
}

/// Opens a playback audio stream on `audio-svc` (`cairn.audio.v1`).
///
/// - `sample_rate`: Hz (e.g. `48000`; `0` defaults to `48000`).
/// - `channels`: `1` (mono) or `2` (stereo); `0` defaults to `2`.
/// - `format`: `CAIRN_AUDIO_FMT_U8` (1), `CAIRN_AUDIO_FMT_S16LE` (2), or
///   `CAIRN_AUDIO_FMT_F32LE` (3); `0` defaults to `CAIRN_AUDIO_FMT_S16LE`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code if audio is
/// unavailable (callers should degrade cleanly to silent mode).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_audio_open(
    sample_rate: u32,
    channels: u16,
    format: u16,
    out: *mut CairnAudio,
) -> i64 {
    if out.is_null() {
        return errno::ERR_INVAL;
    }
    unsafe {
        out.write(CairnAudio::zeroed());
    }

    let eff_rate = if sample_rate == 0 { 48_000 } else { sample_rate };
    let eff_ch = if channels == 0 { 2 } else { channels };
    let eff_fmt = if format == 0 {
        CAIRN_AUDIO_FMT_S16LE
    } else {
        format
    };
    if eff_ch < 1 || eff_ch > 2 || bytes_per_sample(eff_fmt) == 0 {
        return errno::ERR_INVAL;
    }

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        if state.audio.is_none() {
            match connect_audio_channel(state) {
                Ok(cli) => state.audio = Some(cli),
                Err(e) => return e,
            }
        }
        let Some(audio) = state.audio.as_mut() else {
            return errno::ERR_NOSYS;
        };

        let label = b"cairn-c";
        let packed = (AUDIO_DIR_PLAYBACK as u64)
            | ((eff_fmt as u64) << 8)
            | ((eff_ch as u64) << 16)
            | (95u64 << 24);
        let ud = audio.rpc.next_user_data();
        let sqe = if audio
            .rpc
            .slab_mut()
            .write_from(AUDIO_REQ_SLOT_IDX, 0, label)
        {
            audio.rpc.slab_sqe(
                AUDIO_OP_STREAM_OPEN,
                ud,
                AUDIO_REQ_SLOT_IDX,
                0,
                label.len() as u32,
                [packed, eff_rate as u64, AUDIO_RIGHT_PLAY as u64, 0],
            )
        } else {
            Sqe {
                opcode: AUDIO_OP_STREAM_OPEN,
                user_data: ud,
                args: [packed, eff_rate as u64, AUDIO_RIGHT_PLAY as u64, 0],
                ..Sqe::default()
            }
        };

        let cqe = match audio.rpc.submit_sqe(state.rt.sys(), sqe) {
            Ok(c) => c,
            Err(e) => return e,
        };
        if cqe.result < 0 {
            return cqe.result;
        }

        unsafe {
            out.write(CairnAudio {
                stream_id: cqe.result as u32,
                sample_rate: eff_rate,
                channels: eff_ch,
                format: eff_fmt,
                active: 1,
                _reserved: 0,
            });
        }
        errno::OK
    })
}

/// Writes `frames` interleaved PCM frames (`int16_t` for `S16LE`, or packed bytes for other
/// formats) to an open playback stream.
///
/// Returns the number of frames accepted (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_audio_write(
    au: *mut CairnAudio,
    pcm: *const i16,
    frames: u32,
) -> i64 {
    if au.is_null() {
        return errno::ERR_INVAL;
    }
    let acopy = unsafe { *au };
    if acopy.active == 0 {
        return errno::ERR_INVAL;
    }
    if frames == 0 {
        return 0;
    }
    if pcm.is_null() {
        return errno::ERR_INVAL;
    }

    let bps = bytes_per_sample(acopy.format);
    let frame_bytes = bps.saturating_mul(acopy.channels as usize);
    if frame_bytes == 0 {
        return errno::ERR_INVAL;
    }
    let Some(total_bytes) = (frames as usize).checked_mul(frame_bytes) else {
        return errno::ERR_INVAL;
    };
    let bytes = unsafe { slice::from_raw_parts(pcm.cast::<u8>(), total_bytes) };

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(audio) = state.audio.as_mut() else {
            return errno::ERR_NOSYS;
        };
        let slot_size = audio.rpc.slab().slot_size() as usize;
        let max_chunk = (slot_size / frame_bytes) * frame_bytes;
        if max_chunk == 0 {
            return errno::ERR_INVAL;
        }

        let mut written_bytes = 0usize;
        for chunk in bytes.chunks(max_chunk) {
            if !audio
                .rpc
                .slab_mut()
                .write_from(AUDIO_REQ_SLOT_IDX, 0, chunk)
            {
                return errno::ERR_INVAL;
            }
            let ud = audio.rpc.next_user_data();
            let sqe = audio.rpc.slab_sqe(
                AUDIO_OP_STREAM_WRITE,
                ud,
                AUDIO_REQ_SLOT_IDX,
                0,
                chunk.len() as u32,
                [acopy.stream_id as u64, 0, 0, 0],
            );
            let cqe = match audio.rpc.submit_sqe(state.rt.sys(), sqe) {
                Ok(c) => c,
                Err(e) => {
                    return if written_bytes > 0 {
                        (written_bytes / frame_bytes) as i64
                    } else {
                        e
                    };
                }
            };
            if cqe.result < 0 {
                return if written_bytes > 0 {
                    (written_bytes / frame_bytes) as i64
                } else {
                    cqe.result
                };
            }
            let consumed = cqe.result as usize;
            written_bytes += consumed;
            if consumed < chunk.len() {
                break;
            }
        }
        (written_bytes / frame_bytes) as i64
    })
}

/// Closes an open playback stream on `audio-svc` cleanly.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_audio_close(au: *mut CairnAudio) -> i64 {
    if au.is_null() {
        return errno::ERR_INVAL;
    }
    let acopy = unsafe { *au };
    unsafe {
        au.write(CairnAudio::zeroed());
    }
    if acopy.active == 0 {
        return errno::OK;
    }

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(audio) = state.audio.as_mut() else {
            return errno::OK;
        };
        let ud = audio.rpc.next_user_data();
        match audio.rpc.submit_sqe(
            state.rt.sys(),
            Sqe {
                opcode: AUDIO_OP_STREAM_CLOSE,
                user_data: ud,
                args: [acopy.stream_id as u64, 0, 0, 0],
                ..Sqe::default()
            },
        ) {
            Ok(cqe) if cqe.result >= 0 => errno::OK,
            Ok(cqe) => cqe.result,
            Err(e) => e,
        }
    })
}
