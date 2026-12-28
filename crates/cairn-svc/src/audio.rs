//! Out-of-process Intel HDA + software mixer audio service protocol (`cairn.audio.v1`).
//!
//! Connects clients to the isolated `audio-svc` domain over a zero-copy SPSC ring and shared
//! `BufferSlab`, enforcing separate playback (`PLAY`), microphone capture (`CAPTURE`), and
//! mixer control (`MIXER_CTRL`) capability rights.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::{CapId, Cqe, ErrorDetail, ErrorKind, ErrorSubsys, RingProducer, Sqe, cap_rights, errno, iommu_kind, opcode};
use cairn_audio::{
    AudioMixer, AudioStreamDir, MIXER_CHANNELS, MIXER_SAMPLE_RATE, PcmFormat, SampleFormat,
    StreamId, StreamInfo, generate_chime_s16, generate_chord_s16, generate_melody_s16,
    generate_tone_s16,
};
use cairn_rt::{SlabView, SystemRing};

use crate::rpc::{DEFAULT_DESCRIBE_MAX_LEN, RpcClient, RpcServer, ServerAction};
use crate::wire::{TextWriter, WireReader, WireWriter};
use crate::SVC_OP_DESCRIBE;

/// Service protocol string registered in `broker-svc`.
pub const AUDIO_SVC_PROTOCOL: &str = "cairn.audio.v1";

/// Completion marker emitted by `audio-svc` on clean `SHUTDOWN`.
pub const AUDIO_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0025;

/// Shared `BufferSlab` request slot index.
pub const AUDIO_REQ_SLOT_IDX: u32 = 0;
/// Shared `BufferSlab` response slot index.
pub const AUDIO_RESP_SLOT_IDX: u32 = 1;
/// Wire size of [`AudioInfo`] in bytes.
pub const AUDIO_INFO_WIRE_SIZE: usize = 56;

/// Maximum number of concurrent direct SPSC audio clients attached via [`audio_op::ATTACH_CLIENT`].
pub const MAX_AUDIO_CLIENTS: usize = 32;

const SYS_DOORBELL_UD_TAG: u64 = 0x6175_0000_0000_0000;
const SYS_CAP_SEND_UD_TAG: u64 = 0x6176_0000_0000_0000;

/// Attenuatable capability rights enforced by `audio-svc` per client channel.
pub mod audio_rights {
    /// Authority to open and write playback streams or trigger built-in tones.
    pub const PLAY: u32 = 1 << 0;
    /// Authority to open and read microphone capture streams (separate from PLAY!).
    pub const CAPTURE: u32 = 1 << 1;
    /// Authority to adjust master volume/mute and inspect all streams.
    pub const MIXER_CTRL: u32 = 1 << 2;
    /// Full audio rights (supervisor / trusted admin).
    pub const ALL: u32 = PLAY | CAPTURE | MIXER_CTRL;
}

/// Active audio hardware backend identifier reported in [`AudioInfo`].
pub mod audio_backend {
    pub const SOFTWARE: u32 = 0;
    pub const INTEL_HDA: u32 = 1;
}

/// Built-in synth preset kinds accepted by [`audio_op::PLAY_TONE`].
pub mod audio_tone_kind {
    pub const SINE: u32 = 0;
    pub const CHORD: u32 = 1;
    pub const CHIME: u32 = 2;
    pub const MELODY: u32 = 3;
}

/// Wire opcodes for `cairn.audio.v1`.
pub mod audio_op {
    /// Query device, mixer, and hardware LPIB status (`AudioInfo` in resp slot).
    pub const INFO: u16 = 1;
    /// Open playback or capture stream.
    /// - `args[0]`: `dir (u8) | (sample_fmt << 8) | (channels << 16) | (volume << 24)`
    /// - `args[1]`: `sample_rate_hz`
    /// - `args[2]`: optional caller rights override mask (only attenuating; `0` = use channel rights)
    /// - slab req slot: optional UTF-8 stream label.
    /// - Completion: `result = stream_id as i64`.
    pub const STREAM_OPEN: u16 = 2;
    /// Write PCM bytes from slab req slot to playback stream `args[0] = stream_id`.
    /// - Completion: `result = bytes_consumed as i64`.
    pub const STREAM_WRITE: u16 = 3;
    /// Read up to `args[1]` captured PCM bytes from capture stream `args[0] = stream_id` into resp slot.
    /// - Completion: `Cqe::slab(..., bytes_read, ..., AUDIO_RESP_SLOT_IDX, 0)`.
    pub const STREAM_READ: u16 = 4;
    /// Control stream `args[0] = stream_id`:
    /// - `args[1]`: flags (`bit 0 = set_vol`, `bit 1 = set_mute`, `bit 2 = set_pause`)
    /// - `args[2]`: `vol | ((muted as u64) << 8) | ((paused as u64) << 16)`.
    pub const STREAM_CTRL: u16 = 5;
    /// Close stream `args[0] = stream_id`.
    pub const STREAM_CLOSE: u16 = 6;
    /// Get master mixer state: `result = master_volume`, `aux32 = muted as u32`.
    pub const MIXER_GET: u16 = 7;
    /// Set master mixer state: `args[0] = volume (0..=100)`, `args[1] = muted (0|1)`.
    pub const MIXER_SET: u16 = 8;
    /// Play a built-in synth tone/chord/chime/melody:
    /// `args[0] = freq_hz`, `args[1] = duration_ms`, `args[2] = volume (0..=100)`, `args[3] = tone_kind`.
    pub const PLAY_TONE: u16 = 9;
    /// List open audio streams into resp slot (`u16 count`, then encoded stream records).
    pub const LIST_STREAMS: u16 = 10;
    /// Clean service shutdown (`AUDIO_SVC_SHUTDOWN_MARKER`).
    pub const SHUTDOWN: u16 = 11;
    /// Supervisor-only: attach a direct audio client `CapEndpoint` via escrow grant.
    /// - `cap_or_grant`: escrow `grant_id`
    /// - `args[0]`: `client_slot` (`0..MAX_AUDIO_CLIENTS`)
    /// - `args[1]`: attenuated `audio_rights::*` mask
    /// - `args[2]`: `escrow_seq_token`
    pub const ATTACH_CLIENT: u16 = 12;
    /// Supervisor-only: detach direct audio client slot `args[0]` and close all streams it owns.
    pub const DETACH_CLIENT: u16 = 13;
}

/// Live audio hardware and mixer telemetry returned by [`audio_op::INFO`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioInfo {
    pub backend_kind: u32,
    pub iommu_kind: u32,
    pub codec_vendor_id: u32,
    pub sample_rate: u32,
    pub channels: u8,
    pub master_volume: u8,
    pub master_muted: bool,
    pub has_input: bool,
    pub open_playback: u16,
    pub open_capture: u16,
    pub lpib_out: u32,
    pub lpib_in: u32,
    pub frames_mixed: u64,
    pub frames_captured: u64,
    pub requests_served: u64,
}

impl AudioInfo {
    pub fn to_bytes(&self) -> [u8; AUDIO_INFO_WIRE_SIZE] {
        let mut out = [0u8; AUDIO_INFO_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.backend_kind.to_le_bytes());
        out[4..8].copy_from_slice(&self.iommu_kind.to_le_bytes());
        out[8..12].copy_from_slice(&self.codec_vendor_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.sample_rate.to_le_bytes());
        out[16] = self.channels;
        out[17] = self.master_volume;
        out[18] = u8::from(self.master_muted);
        out[19] = u8::from(self.has_input);
        out[20..22].copy_from_slice(&self.open_playback.to_le_bytes());
        out[22..24].copy_from_slice(&self.open_capture.to_le_bytes());
        out[24..28].copy_from_slice(&self.lpib_out.to_le_bytes());
        out[28..32].copy_from_slice(&self.lpib_in.to_le_bytes());
        out[32..40].copy_from_slice(&self.frames_mixed.to_le_bytes());
        out[40..48].copy_from_slice(&self.frames_captured.to_le_bytes());
        out[48..56].copy_from_slice(&self.requests_served.to_le_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < AUDIO_INFO_WIRE_SIZE {
            return None;
        }
        Some(Self {
            backend_kind: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            iommu_kind: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            codec_vendor_id: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            sample_rate: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            channels: b[16],
            master_volume: b[17],
            master_muted: b[18] != 0,
            has_input: b[19] != 0,
            open_playback: u16::from_le_bytes([b[20], b[21]]),
            open_capture: u16::from_le_bytes([b[22], b[23]]),
            lpib_out: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
            lpib_in: u32::from_le_bytes([b[28], b[29], b[30], b[31]]),
            frames_mixed: u64::from_le_bytes([b[32], b[33], b[34], b[35], b[36], b[37], b[38], b[39]]),
            frames_captured: u64::from_le_bytes([b[40], b[41], b[42], b[43], b[44], b[45], b[46], b[47]]),
            requests_served: u64::from_le_bytes([b[48], b[49], b[50], b[51], b[52], b[53], b[54], b[55]]),
        })
    }
}

/// Encodes one [`StreamInfo`] record into a wire buffer.
pub fn encode_stream_info(w: &mut WireWriter<'_>, info: &StreamInfo) -> bool {
    w.write_u32(info.id)
        && w.write_u8(info.dir as u8)
        && w.write_u8(info.format.sample_fmt as u8)
        && w.write_u8(info.format.channels)
        && w.write_u8(info.volume)
        && w.write_u8(u8::from(info.muted) | (u8::from(info.paused) << 1))
        && w.write_u32(info.format.sample_rate)
        && w.write_u32(info.buffered_frames.min(u32::MAX as usize) as u32)
        && w.write_str16(&info.label)
}

/// Decodes one [`StreamInfo`] record from a wire reader.
pub fn decode_stream_info(r: &mut WireReader<'_>) -> Option<StreamInfo> {
    let id = r.read_u32()?;
    let dir = AudioStreamDir::from_u8(r.read_u8()?)?;
    let sample_fmt = SampleFormat::from_u8(r.read_u8()?)?;
    let channels = r.read_u8()?;
    let volume = r.read_u8()?;
    let flags = r.read_u8()?;
    let sample_rate = r.read_u32()?;
    let buffered_frames = r.read_u32()? as usize;
    let label = String::from(r.read_str16()?);
    Some(StreamInfo {
        id,
        dir,
        format: PcmFormat {
            sample_rate,
            channels,
            sample_fmt,
        },
        volume,
        muted: (flags & 1) != 0,
        paused: (flags & 2) != 0,
        buffered_frames,
        label,
    })
}

/// Hardware status snapshot supplied by `audio-svc` to [`AudioRouter`].
#[derive(Clone, Copy, Debug, Default)]
pub struct AudioHwStatus {
    pub backend_kind: u32,
    pub iommu_kind: u32,
    pub codec_vendor_id: u32,
    pub has_input: bool,
    pub lpib_out: u32,
    pub lpib_in: u32,
}

/// Pure `#![no_std]` capability-enforcing audio service router wrapping [`AudioMixer`].
pub struct AudioRouter {
    mixer: AudioMixer,
    tone_stream_id: Option<StreamId>,
    requests_served: u64,
}

impl Default for AudioRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioRouter {
    pub const fn new() -> Self {
        Self {
            mixer: AudioMixer::new(),
            tone_stream_id: None,
            requests_served: 0,
        }
    }

    #[inline]
    pub fn mixer(&self) -> &AudioMixer {
        &self.mixer
    }

    #[inline]
    pub fn mixer_mut(&mut self) -> &mut AudioMixer {
        &mut self.mixer
    }

    /// Slab range pre-acquisition filter for `RpcServer::poll_batch`.
    pub fn prepare_sqe(
        sqe: &Sqe,
        slab: &SlabView,
        inflight: &mut cairn_rt::InflightSlotSet,
    ) -> i64 {
        match sqe.opcode {
            audio_op::STREAM_WRITE => RpcServer::acquire_slab_range(slab, inflight, sqe, false),
            audio_op::STREAM_OPEN => {
                if sqe.len > 0 {
                    RpcServer::acquire_slab_range(slab, inflight, sqe, false)
                } else {
                    errno::OK
                }
            }
            _ => errno::OK,
        }
    }

    /// Handles one `cairn.audio.v1` SQE from client channel `owner_slot` holding `channel_rights`.
    pub fn handle_sqe(
        &mut self,
        srv: &mut RpcServer,
        sqe: &Sqe,
        acquire_err: i64,
        owner_slot: usize,
        channel_rights: u32,
        hw: AudioHwStatus,
    ) -> ServerAction {
        let slot_size = srv.slab().slot_size() as usize;
        let slab_slot = srv.slab().slab_slot();
        let slab_gen = srv.slab().slab_gen();
        self.requests_served = self.requests_served.saturating_add(1);

        match sqe.opcode {
            audio_op::INFO => {
                let info = AudioInfo {
                    backend_kind: hw.backend_kind,
                    iommu_kind: hw.iommu_kind,
                    codec_vendor_id: hw.codec_vendor_id,
                    sample_rate: MIXER_SAMPLE_RATE,
                    channels: MIXER_CHANNELS,
                    master_volume: self.mixer.master_volume(),
                    master_muted: self.mixer.master_muted(),
                    has_input: hw.has_input,
                    open_playback: self.mixer.open_playback_count() as u16,
                    open_capture: self.mixer.open_capture_count() as u16,
                    lpib_out: hw.lpib_out,
                    lpib_in: hw.lpib_in,
                    frames_mixed: self.mixer.frames_mixed(),
                    frames_captured: self.mixer.frames_captured(),
                    requests_served: self.requests_served,
                };
                let wire = info.to_bytes();
                let cqe = if srv.slab_mut().write_from(AUDIO_RESP_SLOT_IDX, 0, &wire) {
                    Cqe::slab(
                        sqe.user_data,
                        AUDIO_INFO_WIRE_SIZE as i64,
                        0,
                        slab_slot,
                        slab_gen,
                        AUDIO_RESP_SLOT_IDX,
                        0,
                    )
                } else {
                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                };
                ServerAction::Reply(cqe)
            }

            audio_op::STREAM_OPEN => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let packed = sqe.args[0];
                    let dir_raw = (packed & 0xFF) as u8;
                    let fmt_raw = ((packed >> 8) & 0xFF) as u8;
                    let channels = ((packed >> 16) & 0xFF) as u8;
                    let volume = ((packed >> 24) & 0xFF) as u8;
                    let sample_rate = sqe.args[1] as u32;
                    // Optional attenuating rights mask in `args[2]` (lets supervisor/tests
                    // enforce attenuated PLAY-only vs CAPTURE rights over the same channel).
                    let req_mask = sqe.args[2] as u32;
                    let eff_rights = if req_mask == 0 {
                        channel_rights
                    } else {
                        channel_rights & req_mask
                    };

                    let label = if sqe.len > 0 {
                        srv.slab()
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(|s| core::str::from_utf8(s).ok())
                            .map(String::from)
                            .unwrap_or_else(|| String::from("stream"))
                    } else {
                        String::from("stream")
                    };

                    match (
                        AudioStreamDir::from_u8(dir_raw),
                        SampleFormat::from_u8(fmt_raw),
                    ) {
                        (Some(dir), Some(sample_fmt)) => {
                            let needed_right = match dir {
                                AudioStreamDir::Playback => audio_rights::PLAY,
                                AudioStreamDir::Capture => audio_rights::CAPTURE,
                            };
                            if (eff_rights & needed_right) == 0 {
                                let hint = if dir == AudioStreamDir::Capture {
                                    "channel is attenuated without CAPTURE right; attach with audio_rights::CAPTURE to record"
                                } else {
                                    "channel lacks PLAY right; attach with audio_rights::PLAY to play audio"
                                };
                                let detail = ErrorDetail::new(
                                    ErrorSubsys::Audio,
                                    ErrorKind::CapMissingRight,
                                    errno::ERR_PERM,
                                    if dir == AudioStreamDir::Capture {
                                        "capture stream denied on PLAY-only channel"
                                    } else {
                                        "playback stream denied without PLAY right"
                                    },
                                )
                                .with_subject(label)
                                .with_rights(needed_right, eff_rights)
                                .with_hint(hint);
                                srv.reply_error_detail(sqe.user_data, AUDIO_RESP_SLOT_IDX, &detail)
                            } else {
                                let fmt = PcmFormat {
                                    sample_rate,
                                    channels,
                                    sample_fmt,
                                };
                                match self.mixer.open_stream(owner_slot, dir, fmt, volume, &label) {
                                    Ok(id) => Cqe::simple(sqe.user_data, id as i64, 0),
                                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                }
                            }
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if sqe.len > 0 && acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                ServerAction::Reply(cqe)
            }

            audio_op::STREAM_WRITE => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else if (channel_rights & audio_rights::PLAY) == 0 {
                    let detail = ErrorDetail::new(
                        ErrorSubsys::Audio,
                        ErrorKind::CapMissingRight,
                        errno::ERR_PERM,
                        "PCM write denied without PLAY right",
                    )
                    .with_rights(audio_rights::PLAY, channel_rights)
                    .with_hint("attach to audio-svc with audio_rights::PLAY");
                    srv.reply_error_detail(sqe.user_data, AUDIO_RESP_SLOT_IDX, &detail)
                } else {
                    let sid = sqe.args[0] as StreamId;
                    let data = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match data {
                        Some(bytes) => match self.mixer.write_playback(owner_slot, sid, &bytes) {
                            Ok(n) => Cqe::simple(sqe.user_data, n as i64, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                ServerAction::Reply(cqe)
            }

            audio_op::STREAM_READ => {
                if (channel_rights & audio_rights::CAPTURE) == 0 {
                    let detail = ErrorDetail::new(
                        ErrorSubsys::Audio,
                        ErrorKind::CapMissingRight,
                        errno::ERR_PERM,
                        "PCM capture read denied without CAPTURE right",
                    )
                    .with_rights(audio_rights::CAPTURE, channel_rights)
                    .with_hint("channel is PLAY-only; request audio_rights::CAPTURE to record");
                    return ServerAction::Reply(srv.reply_error_detail(
                        sqe.user_data,
                        AUDIO_RESP_SLOT_IDX,
                        &detail,
                    ));
                }
                let sid = sqe.args[0] as StreamId;
                let max_len = if sqe.args[1] == 0 {
                    slot_size
                } else {
                    (sqe.args[1] as usize).min(slot_size)
                };
                let cqe = match srv
                    .slab_mut()
                    .slot_slice_mut(AUDIO_RESP_SLOT_IDX, 0, max_len as u32)
                {
                    Some(dst) => match self.mixer.read_capture(owner_slot, sid, dst) {
                        Ok(n) => Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            slab_slot,
                            slab_gen,
                            AUDIO_RESP_SLOT_IDX,
                            0,
                        ),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                ServerAction::Reply(cqe)
            }

            audio_op::STREAM_CTRL => {
                let sid = sqe.args[0] as StreamId;
                let flags = sqe.args[1];
                let packed = sqe.args[2];
                let vol = if (flags & 1) != 0 {
                    Some((packed & 0xFF) as u8)
                } else {
                    None
                };
                let muted = if (flags & 2) != 0 {
                    Some(((packed >> 8) & 1) != 0)
                } else {
                    None
                };
                let paused = if (flags & 4) != 0 {
                    Some(((packed >> 16) & 1) != 0)
                } else {
                    None
                };
                let res = if (channel_rights & audio_rights::MIXER_CTRL) != 0 {
                    self.mixer
                        .control_stream_any(sid, vol, muted, paused)
                        .err()
                        .unwrap_or(errno::OK)
                } else {
                    self.mixer
                        .control_stream(owner_slot, sid, vol, muted, paused)
                        .err()
                        .unwrap_or(errno::OK)
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
            }

            audio_op::STREAM_CLOSE => {
                let sid = sqe.args[0] as StreamId;
                let res = self
                    .mixer
                    .close_stream(owner_slot, sid)
                    .err()
                    .unwrap_or(errno::OK);
                ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
            }

            audio_op::MIXER_GET => ServerAction::Reply(Cqe {
                user_data: sqe.user_data,
                result: self.mixer.master_volume() as i64,
                flags: 0,
                aux32: u32::from(self.mixer.master_muted()),
                aux64: ((self.mixer.open_capture_count() as u64) << 32)
                    | (self.mixer.open_playback_count() as u64),
            }),

            audio_op::MIXER_SET => {
                if (channel_rights & audio_rights::MIXER_CTRL) == 0 {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let vol = (sqe.args[0] as u8).min(100);
                let muted = sqe.args[1] != 0;
                self.mixer.set_master(vol, muted);
                ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
            }

            audio_op::PLAY_TONE => {
                if (channel_rights & audio_rights::PLAY) == 0 {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let freq = (sqe.args[0] as u32).clamp(20, 20_000);
                let dur_ms = (sqe.args[1] as u32).clamp(10, 3000);
                let vol = (sqe.args[2] as u8).min(100);
                let kind = sqe.args[3] as u32;
                let pcm = match kind {
                    audio_tone_kind::CHORD => generate_chord_s16(dur_ms, vol),
                    audio_tone_kind::CHIME => generate_chime_s16(vol),
                    audio_tone_kind::MELODY => generate_melody_s16(vol),
                    _ => generate_tone_s16(freq, dur_ms, vol),
                };

                // Reuse or open a dedicated internal synth stream (owner_slot = usize::MAX).
                let sid = match self.tone_stream_id {
                    Some(id) => {
                        let _ = self
                            .mixer
                            .control_stream(usize::MAX, id, None, None, Some(false));
                        id
                    }
                    None => match self.mixer.open_stream(
                        usize::MAX,
                        AudioStreamDir::Playback,
                        PcmFormat::NATIVE,
                        100,
                        "synth",
                    ) {
                        Ok(id) => {
                            self.tone_stream_id = Some(id);
                            id
                        }
                        Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                    },
                };
                let res = match self.mixer.write_playback(usize::MAX, sid, &pcm) {
                    Ok(n) => (n / 4) as i64,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
            }

            audio_op::LIST_STREAMS => {
                let streams = if (channel_rights & audio_rights::MIXER_CTRL) != 0 {
                    self.mixer.list_streams()
                } else {
                    self.mixer.list_streams_for_owner(owner_slot)
                };
                let mut buf = vec![0u8; slot_size];
                let mut w = WireWriter::new(&mut buf);
                let _ = w.write_u16(0);
                let mut count = 0u16;
                for s in &streams {
                    if !encode_stream_info(&mut w, s) {
                        break;
                    }
                    count = count.saturating_add(1);
                }
                let _ = w.patch_u16(0, count);
                let len = w.finish();
                let cqe = if srv.slab_mut().write_from(AUDIO_RESP_SLOT_IDX, 0, &buf[..len]) {
                    Cqe::slab(
                        sqe.user_data,
                        len as i64,
                        0,
                        slab_slot,
                        slab_gen,
                        AUDIO_RESP_SLOT_IDX,
                        count as u32,
                    )
                } else {
                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                };
                ServerAction::Reply(cqe)
            }

            SVC_OP_DESCRIBE => {
                ServerAction::Reply(srv.handle_describe(
                    sqe,
                    acquire_err,
                    DEFAULT_DESCRIBE_MAX_LEN,
                    |dst| self.write_describe(dst, hw),
                ))
            }

            audio_op::SHUTDOWN => ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0)),

            _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
        }
    }

    pub fn write_describe(&self, dst: &mut [u8], hw: AudioHwStatus) -> usize {
        let mut w = TextWriter::new(dst);
        w.write_str("service  : audio-svc\nprotocol : ");
        w.write_str(AUDIO_SVC_PROTOCOL);
        w.write_str("\nops      : INFO(1) STREAM_OPEN(2) STREAM_WRITE(3) STREAM_READ(4) STREAM_CTRL(5) STREAM_CLOSE(6) MIXER_GET(7) MIXER_SET(8) PLAY_TONE(9) LIST_STREAMS(10) SHUTDOWN(11) DESCRIBE(65535)\nbackend  : ");
        if hw.backend_kind == audio_backend::INTEL_HDA {
            w.write_str("intel-hda (48kHz S16LE stereo)");
        } else {
            w.write_str("software-mixer (headless)");
        }
        w.write_str("\niommu    : ");
        w.write_str(match hw.iommu_kind {
            iommu_kind::ARM_SMMUV3 => "ARM SMMUv3",
            iommu_kind::INTEL_VTD => "Intel VT-d",
            iommu_kind::RISCV_IOMMU => "RISC-V IOMMU",
            _ => "identity",
        });
        w.write_str("\nvolume   : ");
        w.write_u64(self.mixer.master_volume() as u64);
        w.write_str(if self.mixer.master_muted() {
            "% (muted)\n"
        } else {
            "%\n"
        });
        w.write_str("streams  : play=");
        w.write_u64(self.mixer.open_playback_count() as u64);
        w.write_str(" capture=");
        w.write_u64(self.mixer.open_capture_count() as u64);
        w.write_str("\nframes   : out=");
        w.write_u64(self.mixer.frames_mixed());
        w.write_str(" in=");
        w.write_u64(self.mixer.frames_captured());
        w.write_str("\n");
        w.written()
    }

    /// Closes all playback and capture streams owned by `owner_slot` (used on client detach).
    pub fn close_owner_streams(&mut self, owner_slot: usize) {
        self.mixer.close_streams_for_owner(owner_slot);
    }
}

/// Client handle for the out-of-process `audio-svc` (`cairn.audio.v1`) SPSC channel.
pub struct AudioServiceClient {
    rpc: RpcClient,
    endpoint: CapId,
}

impl AudioServiceClient {
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
            endpoint: CapId::INVALID,
        }
    }

    pub fn new_with_endpoint(
        ring: RingProducer,
        slab: SlabView,
        doorbell: CapId,
        endpoint: CapId,
    ) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
            endpoint,
        }
    }

    #[inline]
    pub const fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    #[inline]
    pub fn rpc_mut(&mut self) -> &mut RpcClient {
        &mut self.rpc
    }

    pub fn info(&mut self, sys: &mut SystemRing) -> Result<AudioInfo, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::INFO,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < AUDIO_INFO_WIRE_SIZE as i64 {
            return Err(if cqe.result < 0 { cqe.result } else { errno::ERR_INVAL });
        }
        let mut buf = [0u8; AUDIO_INFO_WIRE_SIZE];
        if !self.rpc.slab().read_into(AUDIO_RESP_SLOT_IDX, 0, &mut buf) {
            return Err(errno::ERR_INVAL);
        }
        AudioInfo::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Opens a playback or capture stream. Pass `rights_mask = 0` to use full channel rights,
    /// or e.g. `audio_rights::PLAY` to test attenuated capability enforcement.
    pub fn open_stream(
        &mut self,
        sys: &mut SystemRing,
        dir: AudioStreamDir,
        format: PcmFormat,
        volume: u8,
        label: &str,
        rights_mask: u32,
    ) -> Result<StreamId, i64> {
        let packed = (dir as u64)
            | ((format.sample_fmt as u64) << 8)
            | ((format.channels as u64) << 16)
            | ((volume.min(100) as u64) << 24);
        let label_bytes = label.as_bytes();
        let max_label = self.rpc.slab().slot_size() as usize;
        let len = label_bytes.len().min(max_label);
        if len > 0 && !self.rpc.slab_mut().write_from(AUDIO_REQ_SLOT_IDX, 0, &label_bytes[..len]) {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = if len > 0 {
            self.rpc.slab_sqe(
                audio_op::STREAM_OPEN,
                ud,
                AUDIO_REQ_SLOT_IDX,
                0,
                len as u32,
                [packed, format.sample_rate as u64, rights_mask as u64, 0],
            )
        } else {
            Sqe {
                opcode: audio_op::STREAM_OPEN,
                user_data: ud,
                args: [packed, format.sample_rate as u64, rights_mask as u64, 0],
                ..Sqe::default()
            }
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as StreamId)
        }
    }

    /// Streams PCM bytes to playback stream `stream_id` in slab-sized chunks.
    pub fn write_stream(
        &mut self,
        sys: &mut SystemRing,
        stream_id: StreamId,
        pcm_bytes: &[u8],
    ) -> Result<usize, i64> {
        let max_chunk = (self.rpc.slab().slot_size() as usize) & !3;
        if max_chunk == 0 {
            return Err(errno::ERR_INVAL);
        }
        let mut total = 0usize;
        for chunk in pcm_bytes.chunks(max_chunk) {
            if !self.rpc.slab_mut().write_from(AUDIO_REQ_SLOT_IDX, 0, chunk) {
                return Err(errno::ERR_INVAL);
            }
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                audio_op::STREAM_WRITE,
                ud,
                AUDIO_REQ_SLOT_IDX,
                0,
                chunk.len() as u32,
                [stream_id as u64, 0, 0, 0],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            let consumed = cqe.result as usize;
            total += consumed;
            if consumed < chunk.len() {
                break;
            }
        }
        Ok(total)
    }

    /// Reads captured PCM bytes from capture stream `stream_id` into `dst`.
    pub fn read_stream(
        &mut self,
        sys: &mut SystemRing,
        stream_id: StreamId,
        dst: &mut [u8],
    ) -> Result<usize, i64> {
        let max_len = dst.len().min(self.rpc.slab().slot_size() as usize);
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::STREAM_READ,
                user_data: ud,
                args: [stream_id as u64, max_len as u64, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let n = (cqe.result as usize).min(max_len);
        if n > 0 && !self.rpc.slab().read_into(AUDIO_RESP_SLOT_IDX, 0, &mut dst[..n]) {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    pub fn control_stream(
        &mut self,
        sys: &mut SystemRing,
        stream_id: StreamId,
        volume: Option<u8>,
        muted: Option<bool>,
        paused: Option<bool>,
    ) -> Result<(), i64> {
        let mut flags = 0u64;
        let mut packed = 0u64;
        if let Some(v) = volume {
            flags |= 1;
            packed |= v.min(100) as u64;
        }
        if let Some(m) = muted {
            flags |= 2;
            packed |= (u64::from(m)) << 8;
        }
        if let Some(p) = paused {
            flags |= 4;
            packed |= (u64::from(p)) << 16;
        }
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::STREAM_CTRL,
                user_data: ud,
                args: [stream_id as u64, flags, packed, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    pub fn close_stream(&mut self, sys: &mut SystemRing, stream_id: StreamId) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::STREAM_CLOSE,
                user_data: ud,
                args: [stream_id as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    pub fn get_mixer(&mut self, sys: &mut SystemRing) -> Result<(u8, bool), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::MIXER_GET,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok((cqe.result as u8, cqe.aux32 != 0))
        }
    }

    pub fn set_mixer(&mut self, sys: &mut SystemRing, volume: u8, muted: bool) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::MIXER_SET,
                user_data: ud,
                args: [volume.min(100) as u64, u64::from(muted), 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    pub fn play_tone(
        &mut self,
        sys: &mut SystemRing,
        freq_hz: u32,
        duration_ms: u32,
        volume: u8,
        kind: u32,
    ) -> Result<usize, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::PLAY_TONE,
                user_data: ud,
                args: [
                    freq_hz as u64,
                    duration_ms as u64,
                    volume.min(100) as u64,
                    kind as u64,
                ],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    pub fn list_streams(&mut self, sys: &mut SystemRing) -> Result<Vec<StreamInfo>, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::LIST_STREAMS,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let len = (cqe.result as usize).min(self.rpc.slab().slot_size() as usize);
        let mut buf = vec![0u8; len];
        if len > 0 && !self.rpc.slab().read_into(AUDIO_RESP_SLOT_IDX, 0, &mut buf) {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&buf);
        let count = r.read_u16().unwrap_or(0);
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            if let Some(info) = decode_stream_info(&mut r) {
                out.push(info);
            } else {
                break;
            }
        }
        Ok(out)
    }

    pub fn describe(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, AUDIO_REQ_SLOT_IDX, out)
    }

    /// Supervisor-only: transfers `client_endpoint_cap` via `OP_CAP_SEND` on `self.endpoint`
    /// and attaches it to `audio-svc` client slot `client_slot` with attenuated `rights`.
    pub fn attach_client(
        &mut self,
        sys: &mut SystemRing,
        client_slot: usize,
        client_endpoint_cap: CapId,
        rights: u32,
    ) -> Result<(), i64> {
        if client_slot >= MAX_AUDIO_CLIENTS {
            return Err(errno::ERR_INVAL);
        }
        if self.endpoint == CapId::INVALID || client_endpoint_cap == CapId::INVALID {
            return Err(errno::ERR_BADCAP);
        }
        let seq_token = self.rpc.next_user_data();
        let send_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: self.endpoint.raw(),
            user_data: SYS_CAP_SEND_UD_TAG | seq_token,
            args: [
                client_endpoint_cap.raw() as u64,
                (cap_rights::READ | cap_rights::WRITE | cap_rights::MAP | cap_rights::GRANT) as u64,
                seq_token,
                0,
            ],
            ..Sqe::default()
        })?;
        if send_cqe.result < 0 {
            return Err(send_cqe.result);
        }
        let grant_id = send_cqe.result as u32;
        if grant_id == 0 {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::ATTACH_CLIENT,
                cap_or_grant: grant_id,
                user_data: ud,
                args: [client_slot as u64, rights as u64, seq_token, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CANCEL_GRANT,
                cap_or_grant: grant_id,
                user_data: SYS_CAP_SEND_UD_TAG | self.rpc.next_user_data(),
                ..Sqe::default()
            });
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Supervisor-only: detaches direct client slot `client_slot` and closes all streams it owns.
    pub fn detach_client(&mut self, sys: &mut SystemRing, client_slot: usize) -> Result<(), i64> {
        if client_slot >= MAX_AUDIO_CLIENTS {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::DETACH_CLIENT,
                user_data: ud,
                args: [client_slot as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    pub fn shutdown_service(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: audio_op::SHUTDOWN,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_info_wire_roundtrip() {
        let info = AudioInfo {
            backend_kind: audio_backend::INTEL_HDA,
            iommu_kind: iommu_kind::ARM_SMMUV3,
            codec_vendor_id: 0x1AF4_0012,
            sample_rate: 48_000,
            channels: 2,
            master_volume: 85,
            master_muted: false,
            has_input: true,
            open_playback: 2,
            open_capture: 1,
            lpib_out: 4096,
            lpib_in: 1024,
            frames_mixed: 48_000,
            frames_captured: 12_000,
            requests_served: 99,
        };
        let wire = info.to_bytes();
        assert_eq!(AudioInfo::from_bytes(&wire), Some(info));
    }

    #[test]
    fn stream_info_wire_roundtrip() {
        let s = StreamInfo {
            id: 7,
            dir: AudioStreamDir::Playback,
            format: PcmFormat {
                sample_rate: 11_025,
                channels: 1,
                sample_fmt: SampleFormat::U8,
            },
            volume: 75,
            muted: false,
            paused: true,
            buffered_frames: 1024,
            label: String::from("doom-sfx"),
        };
        let mut buf = [0u8; 128];
        let mut w = WireWriter::new(&mut buf);
        assert!(encode_stream_info(&mut w, &s));
        let len = w.finish();
        let mut r = WireReader::new(&buf[..len]);
        assert_eq!(decode_stream_info(&mut r), Some(s));
    }

    #[test]
    fn play_only_client_capture_attempt_returns_structured_cap_missing_right() {
        use core::ptr::NonNull;
        use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer, cqe_flags};
        use crate::rpc::RpcServer;

        const RING_LEN: u32 = 8;
        let mut prod_ctrl = ProducerControl::new();
        let mut cons_ctrl = ConsumerControl::new();
        let mut sq = [Sqe::default(); RING_LEN as usize];
        let mut cq = [Cqe::default(); RING_LEN as usize];
        let mut slab_mem = [0u8; 4096 * 4];

        let peer_cons = unsafe {
            RingConsumer::new(
                NonNull::new_unchecked(&mut prod_ctrl),
                NonNull::new_unchecked(&mut cons_ctrl),
                NonNull::new_unchecked(sq.as_mut_ptr()),
                RING_LEN,
                NonNull::new_unchecked(cq.as_mut_ptr()),
                RING_LEN,
            )
        };
        let slab = unsafe { SlabView::new(slab_mem.as_mut_ptr(), 2, 1, 4096, 4) };
        let mut srv = RpcServer::new(peer_cons, slab, CapId::INVALID, 1);
        let mut router = AudioRouter::new();
        let hw = AudioHwStatus {
            backend_kind: audio_backend::INTEL_HDA,
            iommu_kind: iommu_kind::ARM_SMMUV3,
            codec_vendor_id: 0x1AF4_0012,
            has_input: true,
            lpib_out: 0,
            lpib_in: 0,
        };

        // Write stream label "mic-spy" into slab slot 0.
        let label = b"mic-spy";
        assert!(srv.slab_mut().write_from(AUDIO_REQ_SLOT_IDX, 0, label));
        let packed = (AudioStreamDir::Capture as u64)
            | ((SampleFormat::S16Le as u64) << 8)
            | (2u64 << 16)
            | (80u64 << 24);
        let sqe = Sqe {
            opcode: audio_op::STREAM_OPEN,
            user_data: 42,
            slab_slot: 2,
            slab_gen: 1,
            slot_idx: AUDIO_REQ_SLOT_IDX,
            slab_offset: 0,
            len: label.len() as u32,
            args: [packed, 48_000, 0, 0],
            ..Sqe::default()
        };
        let slab_copy = *srv.slab();
        let acq = AudioRouter::prepare_sqe(&sqe, &slab_copy, srv.inflight_mut());
        assert_eq!(acq, errno::OK);

        // Client channel has PLAY-only rights (`audio_rights::PLAY`), tries Capture!
        let act = router.handle_sqe(&mut srv, &sqe, acq, 1, audio_rights::PLAY, hw);
        let ServerAction::Reply(cqe) = act else {
            panic!("expected Reply");
        };
        assert_eq!(cqe.result, errno::ERR_PERM);
        assert_ne!(cqe.flags & cqe_flags::ERROR_DETAIL, 0);
        assert_ne!(cqe.flags & cqe_flags::SLAB, 0);

        let raw_len = cqe.slab_extra();
        let raw = srv.slab().slot_slice(cqe.slot_idx(), 0, raw_len).unwrap();
        let detail = ErrorDetail::decode(raw).expect("decode ErrorDetail");
        assert_eq!(detail.subsys, ErrorSubsys::Audio);
        assert_eq!(detail.kind, ErrorKind::CapMissingRight);
        assert_eq!(detail.errno, errno::ERR_PERM);
        assert_eq!(detail.missing_rights, audio_rights::CAPTURE);
        assert_eq!(detail.held_rights, audio_rights::PLAY);
        assert_eq!(detail.subject, "mic-spy");
        let rendered = alloc::format!("{detail}");
        assert!(rendered.contains("rights: missing CAPTURE (held: PLAY)"));
        assert!(rendered.contains("hint:"));

        // Verify MIXER_CTRL client can control a foreign client's stream while PLAY-only cannot.
        let sid = router
            .mixer_mut()
            .open_stream(
                0,
                AudioStreamDir::Playback,
                PcmFormat::NATIVE,
                80,
                "tracker",
            )
            .unwrap();
        let ctrl_sqe = Sqe {
            opcode: audio_op::STREAM_CTRL,
            user_data: 43,
            args: [sid as u64, 0b11, 45 | (1 << 8), 0],
            ..Sqe::default()
        };
        let ServerAction::Reply(denied) =
            router.handle_sqe(&mut srv, &ctrl_sqe, errno::OK, 1, audio_rights::PLAY, hw)
        else {
            panic!("expected Reply");
        };
        assert_eq!(denied.result, errno::ERR_INVAL);

        let ServerAction::Reply(allowed) = router.handle_sqe(
            &mut srv,
            &ctrl_sqe,
            errno::OK,
            1,
            audio_rights::PLAY | audio_rights::MIXER_CTRL,
            hw,
        ) else {
            panic!("expected Reply");
        };
        assert_eq!(allowed.result, errno::OK);
        let list = router.mixer().list_streams();
        assert_eq!(list[0].volume, 45);
        assert!(list[0].muted);
    }
}
