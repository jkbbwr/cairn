//! Multi-stream software audio mixer & resampler for `audio-svc`.
//!
//! Accepts arbitrary client PCM formats (`U8`, `S16LE`, `F32LE`; mono or stereo; 8 kHz..96 kHz,
//! including Doom's 11.025 kHz U8 mono and standard 44.1 kHz / 48 kHz streams), resamples them
//! to native 48 kHz stereo `S16LE`, applies per-stream & master volume/mute, soft-clips into
//! the hardware output buffer, and fans out captured microphone PCM to capture streams.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_abi::errno;

/// Native output & capture sample rate of the mixer (48 kHz).
pub const MIXER_SAMPLE_RATE: u32 = 48_000;
/// Native channel count of the mixer (stereo).
pub const MIXER_CHANNELS: u8 = 2;
/// Maximum concurrent audio streams (playback + capture combined).
pub const MAX_AUDIO_STREAMS: usize = 16;
/// Maximum buffered stereo frames per stream (~1.36 seconds at 48 kHz).
pub const MAX_STREAM_BUFFERED_FRAMES: usize = 65_536;

/// Unique handle identifying an open audio stream.
pub type StreamId = u32;

/// Stream data direction.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioStreamDir {
    Playback = 1,
    Capture = 2,
}

impl AudioStreamDir {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Playback),
            2 => Some(Self::Capture),
            _ => None,
        }
    }
}

/// Client PCM sample encoding.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleFormat {
    /// Unsigned 8-bit PCM (`0..=255`, silence = `128`; classic SoundBlaster / Doom SFX).
    U8 = 1,
    /// Signed 16-bit little-endian PCM (`-32768..=32767`).
    S16Le = 2,
    /// IEEE-754 32-bit float little-endian PCM (`-1.0..=1.0`).
    F32Le = 3,
}

impl SampleFormat {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::U8),
            2 => Some(Self::S16Le),
            3 => Some(Self::F32Le),
            _ => None,
        }
    }

    #[inline]
    pub const fn bytes_per_sample(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::S16Le => 2,
            Self::F32Le => 4,
        }
    }
}

/// Client PCM stream format descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcmFormat {
    pub sample_rate: u32,
    pub channels: u8,
    pub sample_fmt: SampleFormat,
}

impl PcmFormat {
    pub const NATIVE: Self = Self {
        sample_rate: MIXER_SAMPLE_RATE,
        channels: MIXER_CHANNELS,
        sample_fmt: SampleFormat::S16Le,
    };

    #[inline]
    pub const fn validate(&self) -> bool {
        self.sample_rate >= 8_000
            && self.sample_rate <= 96_000
            && (self.channels == 1 || self.channels == 2)
    }

    #[inline]
    pub const fn frame_bytes(&self) -> usize {
        (self.channels as usize) * self.sample_fmt.bytes_per_sample()
    }
}

/// Snapshot metadata for an open audio stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamInfo {
    pub id: StreamId,
    pub dir: AudioStreamDir,
    pub format: PcmFormat,
    pub volume: u8,
    pub muted: bool,
    pub paused: bool,
    pub buffered_frames: usize,
    pub label: String,
}

struct AudioStream {
    id: StreamId,
    owner_slot: usize,
    dir: AudioStreamDir,
    format: PcmFormat,
    volume: u8,
    muted: bool,
    paused: bool,
    label: String,
    /// Interleaved stereo 48 kHz `(left, right)` samples queued for playback or captured.
    ring: VecDeque<[i16; 2]>,
    /// Fractional resampler phase accumulator (16.16 fixed point) for push-side conversion.
    resample_frac: u32,
    last_src_frame: [i16; 2],
    has_last_frame: bool,
}

/// Multi-stream software PCM mixer & capture distributor.
pub struct AudioMixer {
    streams: Vec<AudioStream>,
    next_id: StreamId,
    master_volume: u8,
    master_muted: bool,
    frames_mixed: u64,
    frames_captured: u64,
}

impl Default for AudioMixer {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioMixer {
    pub const fn new() -> Self {
        Self {
            streams: Vec::new(),
            next_id: 1,
            master_volume: 85,
            master_muted: false,
            frames_mixed: 0,
            frames_captured: 0,
        }
    }

    #[inline]
    pub const fn master_volume(&self) -> u8 {
        self.master_volume
    }

    #[inline]
    pub const fn master_muted(&self) -> bool {
        self.master_muted
    }

    #[inline]
    pub fn set_master(&mut self, volume: u8, muted: bool) {
        self.master_volume = volume.min(100);
        self.master_muted = muted;
    }

    #[inline]
    pub const fn frames_mixed(&self) -> u64 {
        self.frames_mixed
    }

    #[inline]
    pub const fn frames_captured(&self) -> u64 {
        self.frames_captured
    }

    pub fn active_playback_count(&self) -> usize {
        self.streams
            .iter()
            .filter(|s| s.dir == AudioStreamDir::Playback && !s.paused && !s.ring.is_empty())
            .count()
    }

    /// Maximum ready native 48 kHz stereo `S16LE` byte count across active unpaused playback
    /// streams (lets `audio-svc` pace hardware DMA refills without injecting mid-stream silence).
    pub fn max_ready_playback_bytes(&self) -> usize {
        self.streams
            .iter()
            .filter(|s| s.dir == AudioStreamDir::Playback && !s.paused)
            .map(|s| s.ring.len().saturating_mul(4))
            .max()
            .unwrap_or(0)
    }

    pub fn open_playback_count(&self) -> usize {
        self.streams
            .iter()
            .filter(|s| s.dir == AudioStreamDir::Playback)
            .count()
    }

    pub fn unpaused_playback_count(&self) -> usize {
        self.streams
            .iter()
            .filter(|s| s.dir == AudioStreamDir::Playback && !s.paused)
            .count()
    }

    pub fn open_capture_count(&self) -> usize {
        self.streams
            .iter()
            .filter(|s| s.dir == AudioStreamDir::Capture)
            .count()
    }

    pub fn list_streams(&self) -> Vec<StreamInfo> {
        self.streams
            .iter()
            .map(|s| StreamInfo {
                id: s.id,
                dir: s.dir,
                format: s.format,
                volume: s.volume,
                muted: s.muted,
                paused: s.paused,
                buffered_frames: s.ring.len(),
                label: s.label.clone(),
            })
            .collect()
    }

    pub fn list_streams_for_owner(&self, owner_slot: usize) -> Vec<StreamInfo> {
        self.streams
            .iter()
            .filter(|s| s.owner_slot == owner_slot)
            .map(|s| StreamInfo {
                id: s.id,
                dir: s.dir,
                format: s.format,
                volume: s.volume,
                muted: s.muted,
                paused: s.paused,
                buffered_frames: s.ring.len(),
                label: s.label.clone(),
            })
            .collect()
    }

    /// Opens a new playback or capture stream owned by `owner_slot`.
    pub fn open_stream(
        &mut self,
        owner_slot: usize,
        dir: AudioStreamDir,
        format: PcmFormat,
        volume: u8,
        label: &str,
    ) -> Result<StreamId, i64> {
        if !format.validate() {
            return Err(errno::ERR_INVAL);
        }
        if dir == AudioStreamDir::Capture && format.sample_rate != MIXER_SAMPLE_RATE {
            return Err(errno::ERR_NOSYS);
        }
        if self.streams.len() >= MAX_AUDIO_STREAMS {
            return Err(errno::ERR_BUSY);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.streams.push(AudioStream {
            id,
            owner_slot,
            dir,
            format,
            volume: volume.min(100),
            muted: false,
            paused: false,
            label: String::from(label),
            ring: VecDeque::with_capacity(4096),
            resample_frac: 0,
            last_src_frame: [0, 0],
            has_last_frame: false,
        });
        Ok(id)
    }

    /// Closes stream `id` owned by `owner_slot`.
    pub fn close_stream(&mut self, owner_slot: usize, id: StreamId) -> Result<(), i64> {
        let pos = self
            .streams
            .iter()
            .position(|s| s.id == id && s.owner_slot == owner_slot)
            .ok_or(errno::ERR_INVAL)?;
        self.streams.remove(pos);
        Ok(())
    }

    /// Closes all streams belonging to `owner_slot` (e.g. on client detach/disconnect).
    pub fn close_streams_for_owner(&mut self, owner_slot: usize) {
        self.streams.retain(|s| s.owner_slot != owner_slot);
    }

    /// Updates volume, mute, or pause state on stream `id` owned by `owner_slot`.
    pub fn control_stream(
        &mut self,
        owner_slot: usize,
        id: StreamId,
        volume: Option<u8>,
        muted: Option<bool>,
        paused: Option<bool>,
    ) -> Result<(), i64> {
        let s = self
            .streams
            .iter_mut()
            .find(|s| s.id == id && s.owner_slot == owner_slot)
            .ok_or(errno::ERR_INVAL)?;
        apply_stream_control(s, volume, muted, paused);
        Ok(())
    }

    /// Updates volume, mute, or pause state on any active stream `id` regardless of owner
    /// (requires `audio_rights::MIXER_CTRL` at the RPC boundary).
    pub fn control_stream_any(
        &mut self,
        id: StreamId,
        volume: Option<u8>,
        muted: Option<bool>,
        paused: Option<bool>,
    ) -> Result<(), i64> {
        let s = self
            .streams
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(errno::ERR_INVAL)?;
        apply_stream_control(s, volume, muted, paused);
        Ok(())
    }

    /// Writes raw client PCM bytes (in the stream's configured [`PcmFormat`]) into playback
    /// stream `id`, converting & resampling into native 48 kHz stereo `S16LE` frames.
    /// Returns the number of input bytes consumed.
    pub fn write_playback(
        &mut self,
        owner_slot: usize,
        id: StreamId,
        pcm_bytes: &[u8],
    ) -> Result<usize, i64> {
        let s = self
            .streams
            .iter_mut()
            .find(|s| s.id == id && s.owner_slot == owner_slot && s.dir == AudioStreamDir::Playback)
            .ok_or(errno::ERR_INVAL)?;

        if s.paused {
            return Ok(0);
        }

        let frame_bytes = s.format.frame_bytes();
        let src_frames = pcm_bytes.len() / frame_bytes;
        if src_frames == 0 {
            return Ok(0);
        }

        // Fast path: native 48 kHz stereo S16LE with zero resampling overhead.
        if s.format == PcmFormat::NATIVE {
            let space = MAX_STREAM_BUFFERED_FRAMES.saturating_sub(s.ring.len());
            let take = src_frames.min(space);
            for i in 0..take {
                let off = i * 4;
                let l = i16::from_le_bytes([pcm_bytes[off], pcm_bytes[off + 1]]);
                let r = i16::from_le_bytes([pcm_bytes[off + 2], pcm_bytes[off + 3]]);
                s.ring.push_back([l, r]);
            }
            return Ok(take * 4);
        }

        // General path: decode arbitrary format + linear-interpolation resample to 48 kHz.
        // Step in source frames per output frame in 16.16 fixed point.
        let step_fp = (((s.format.sample_rate as u64) << 16) / (MIXER_SAMPLE_RATE as u64)).max(1)
            as u32;
        let mut consumed_src = 0usize;

        for i in 0..src_frames {
            if s.ring.len() >= MAX_STREAM_BUFFERED_FRAMES {
                break;
            }
            let cur = decode_frame(&pcm_bytes[i * frame_bytes..], s.format);
            if !s.has_last_frame {
                s.last_src_frame = cur;
                s.has_last_frame = true;
            }
            let prev = s.last_src_frame;
            while s.resample_frac < 0x1_0000 {
                if s.ring.len() >= MAX_STREAM_BUFFERED_FRAMES {
                    return Ok(consumed_src * frame_bytes);
                }
                let t = s.resample_frac as i64;
                let l = prev[0] as i64 + (((cur[0] as i64 - prev[0] as i64) * t) >> 16);
                let r = prev[1] as i64 + (((cur[1] as i64 - prev[1] as i64) * t) >> 16);
                s.ring.push_back([
                    l.clamp(i16::MIN as i64, i16::MAX as i64) as i16,
                    r.clamp(i16::MIN as i64, i16::MAX as i64) as i16,
                ]);
                s.resample_frac = s.resample_frac.wrapping_add(step_fp);
            }
            s.resample_frac -= 0x1_0000;
            s.last_src_frame = cur;
            consumed_src += 1;
        }

        Ok(consumed_src * frame_bytes)
    }

    /// Mixes `out_frames` native 48 kHz stereo `S16LE` frames into `out_bytes` (`out_frames * 4`
    /// bytes). Returns the number of frames that contained non-silent audio from active streams.
    pub fn mix_output(&mut self, out_bytes: &mut [u8]) -> usize {
        let frames = out_bytes.len() / 4;
        if frames == 0 {
            return 0;
        }
        let master_gain = if self.master_muted {
            0i32
        } else {
            self.master_volume as i32
        };

        let mut active_frames = 0usize;
        for f in 0..frames {
            let mut acc_l: i32 = 0;
            let mut acc_r: i32 = 0;
            let mut any_stream = false;

            for s in &mut self.streams {
                if s.dir != AudioStreamDir::Playback || s.paused {
                    continue;
                }
                let Some([sl, sr]) = s.ring.pop_front() else {
                    continue;
                };
                any_stream = true;
                if s.muted || s.volume == 0 || master_gain == 0 {
                    continue;
                }
                // Combined scale: (sample * stream_vol * master_vol) / 10_000.
                let gain = (s.volume as i32) * master_gain;
                acc_l += ((sl as i32) * gain) / 10_000;
                acc_r += ((sr as i32) * gain) / 10_000;
            }

            if any_stream {
                active_frames += 1;
            }
            let out_l = acc_l.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let out_r = acc_r.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let off = f * 4;
            out_bytes[off..off + 2].copy_from_slice(&out_l.to_le_bytes());
            out_bytes[off + 2..off + 4].copy_from_slice(&out_r.to_le_bytes());
        }

        if active_frames > 0 {
            self.frames_mixed = self.frames_mixed.saturating_add(active_frames as u64);
        }
        active_frames
    }

    /// Pushes newly captured native 48 kHz stereo `S16LE` frames from hardware into every
    /// active unpaused capture stream.
    pub fn push_captured_pcm(&mut self, pcm_bytes: &[u8]) -> usize {
        let frames = pcm_bytes.len() / 4;
        if frames == 0 {
            return 0;
        }
        let mut any_receiver = false;
        for s in &mut self.streams {
            if s.dir != AudioStreamDir::Capture || s.paused {
                continue;
            }
            any_receiver = true;
            for i in 0..frames {
                if s.ring.len() >= MAX_STREAM_BUFFERED_FRAMES {
                    s.ring.pop_front(); // Drop oldest on overrun to keep capture low-latency.
                }
                let off = i * 4;
                let l = i16::from_le_bytes([pcm_bytes[off], pcm_bytes[off + 1]]);
                let r = i16::from_le_bytes([pcm_bytes[off + 2], pcm_bytes[off + 3]]);
                s.ring.push_back([l, r]);
            }
        }
        if any_receiver {
            self.frames_captured = self.frames_captured.saturating_add(frames as u64);
        }
        frames
    }

    /// Reads captured PCM frames from capture stream `id` into `dst` (encoded in the stream's
    /// configured [`PcmFormat`]), returning bytes written.
    pub fn read_capture(
        &mut self,
        owner_slot: usize,
        id: StreamId,
        dst: &mut [u8],
    ) -> Result<usize, i64> {
        let s = self
            .streams
            .iter_mut()
            .find(|s| s.id == id && s.owner_slot == owner_slot && s.dir == AudioStreamDir::Capture)
            .ok_or(errno::ERR_INVAL)?;

        let frame_bytes = s.format.frame_bytes();
        let max_frames = dst.len() / frame_bytes;
        let take = s.ring.len().min(max_frames);
        let gain = if s.muted { 0i32 } else { s.volume as i32 };

        for i in 0..take {
            let [l, r] = s.ring.pop_front().unwrap();
            let sl = (((l as i32) * gain) / 100).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let sr = (((r as i32) * gain) / 100).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            encode_frame([sl, sr], s.format, &mut dst[i * frame_bytes..]);
        }

        Ok(take * frame_bytes)
    }
}

#[inline]
fn decode_sample(bytes: &[u8], fmt: SampleFormat) -> i16 {
    match fmt {
        SampleFormat::U8 => ((bytes[0] as i16) - 128) << 8,
        SampleFormat::S16Le => i16::from_le_bytes([bytes[0], bytes[1]]),
        SampleFormat::F32Le => {
            let f = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let clamped = if f.is_nan() {
                0.0
            } else {
                f.clamp(-1.0, 1.0)
            };
            (clamped * 32767.0) as i16
        }
    }
}

#[inline]
fn decode_frame(bytes: &[u8], fmt: PcmFormat) -> [i16; 2] {
    let bps = fmt.sample_fmt.bytes_per_sample();
    let l = decode_sample(&bytes[..bps], fmt.sample_fmt);
    let r = if fmt.channels == 2 {
        decode_sample(&bytes[bps..2 * bps], fmt.sample_fmt)
    } else {
        l
    };
    [l, r]
}

#[inline]
fn encode_sample(sample: i16, fmt: SampleFormat, dst: &mut [u8]) {
    match fmt {
        SampleFormat::U8 => {
            dst[0] = ((sample >> 8) + 128).clamp(0, 255) as u8;
        }
        SampleFormat::S16Le => {
            dst[..2].copy_from_slice(&sample.to_le_bytes());
        }
        SampleFormat::F32Le => {
            let f = (sample as f32) / 32768.0;
            dst[..4].copy_from_slice(&f.to_le_bytes());
        }
    }
}

#[inline]
fn encode_frame(frame: [i16; 2], fmt: PcmFormat, dst: &mut [u8]) {
    let bps = fmt.sample_fmt.bytes_per_sample();
    if fmt.channels == 1 {
        let mono = (((frame[0] as i32) + (frame[1] as i32)) / 2) as i16;
        encode_sample(mono, fmt.sample_fmt, &mut dst[..bps]);
    } else {
        encode_sample(frame[0], fmt.sample_fmt, &mut dst[..bps]);
        encode_sample(frame[1], fmt.sample_fmt, &mut dst[bps..2 * bps]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn mixer_combines_two_streams_and_respects_volume_and_clipping() {
        let mut mixer = AudioMixer::new();
        mixer.set_master(100, false);

        let s1 = mixer
            .open_stream(0, AudioStreamDir::Playback, PcmFormat::NATIVE, 100, "s1")
            .unwrap();
        let s2 = mixer
            .open_stream(0, AudioStreamDir::Playback, PcmFormat::NATIVE, 50, "s2")
            .unwrap();

        let mut p1 = Vec::new();
        let mut p2 = Vec::new();
        for _ in 0..4 {
            p1.extend_from_slice(&20_000i16.to_le_bytes());
            p1.extend_from_slice(&(-10_000i16).to_le_bytes());
            p2.extend_from_slice(&30_000i16.to_le_bytes());
            p2.extend_from_slice(&4_000i16.to_le_bytes());
        }
        assert_eq!(mixer.write_playback(0, s1, &p1), Ok(16));
        assert_eq!(mixer.write_playback(0, s2, &p2), Ok(16));

        let mut out = [0u8; 16];
        assert_eq!(mixer.mix_output(&mut out), 4);
        // L: 20000 + 30000*0.5 = 35000 -> clipped to 32767
        // R: -10000 + 4000*0.5 = -8000
        let l = i16::from_le_bytes([out[0], out[1]]);
        let r = i16::from_le_bytes([out[2], out[3]]);
        assert_eq!(l, i16::MAX);
        assert_eq!(r, -8000);
    }

    #[test]
    fn mixer_resamples_11025hz_u8_mono_doom_format() {
        let mut mixer = AudioMixer::new();
        mixer.set_master(100, false);

        let doom_fmt = PcmFormat {
            sample_rate: 11_025,
            channels: 1,
            sample_fmt: SampleFormat::U8,
        };
        let sid = mixer
            .open_stream(0, AudioStreamDir::Playback, doom_fmt, 100, "doom-sfx")
            .unwrap();

        // 11025 Hz -> 48000 Hz is ~4.35x upsampling. 100 input bytes -> ~435 output frames.
        let src = vec![200u8; 100];
        assert_eq!(mixer.write_playback(0, sid, &src), Ok(100));
        let info = mixer.list_streams();
        assert!(
            info[0].buffered_frames >= 420 && info[0].buffered_frames <= 450,
            "unexpected upsampled frames: {}",
            info[0].buffered_frames
        );
    }

    #[test]
    fn mixer_capture_fanout_and_read() {
        let mut mixer = AudioMixer::new();
        let cap = mixer
            .open_stream(1, AudioStreamDir::Capture, PcmFormat::NATIVE, 100, "mic")
            .unwrap();

        let mut hw = Vec::new();
        for i in 0..8i16 {
            hw.extend_from_slice(&(i * 1000).to_le_bytes());
            hw.extend_from_slice(&(-i * 1000).to_le_bytes());
        }
        assert_eq!(mixer.push_captured_pcm(&hw), 8);

        let mut dst = [0u8; 32];
        assert_eq!(mixer.read_capture(1, cap, &mut dst), Ok(32));
        assert_eq!(&dst, &hw[..]);
        assert_eq!(mixer.frames_captured(), 8);
    }

    #[test]
    fn mixer_pause_flushes_ring_and_reports_ready_bytes() {
        let mut mixer = AudioMixer::new();
        let sid = mixer
            .open_stream(0, AudioStreamDir::Playback, PcmFormat::NATIVE, 100, "tracker")
            .unwrap();
        let chunk = vec![0x11u8; 3072]; // 768 frames
        assert_eq!(mixer.write_playback(0, sid, &chunk), Ok(3072));
        assert_eq!(mixer.max_ready_playback_bytes(), 3072);

        // Pausing immediately flushes queued frames so Pause/Play stays tightly in sync.
        mixer.control_stream(0, sid, None, None, Some(true)).unwrap();
        assert_eq!(mixer.max_ready_playback_bytes(), 0);
        assert_eq!(mixer.active_playback_count(), 0);
    }

    #[test]
    fn mixer_control_stream_any_adjusts_foreign_owner_while_owner_check_isolates() {
        let mut mixer = AudioMixer::new();
        let sid = mixer
            .open_stream(2, AudioStreamDir::Playback, PcmFormat::NATIVE, 90, "doom")
            .unwrap();
        assert_eq!(
            mixer.control_stream(5, sid, Some(40), None, None),
            Err(errno::ERR_INVAL)
        );
        mixer
            .control_stream_any(sid, Some(35), Some(true), None)
            .unwrap();
        let streams = mixer.list_streams();
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0].volume, 35);
        assert!(streams[0].muted);
    }
}

#[inline]
fn apply_stream_control(
    s: &mut AudioStream,
    volume: Option<u8>,
    muted: Option<bool>,
    paused: Option<bool>,
) {
    if let Some(v) = volume {
        s.volume = v.min(100);
    }
    if let Some(m) = muted {
        s.muted = m;
    }
    if let Some(p) = paused {
        s.paused = p;
        if p {
            // Immediately flush stale queued audio on pause so pause/resume stays crisp and
            // in sync with interactive UIs (tracker, games).
            s.ring.clear();
        }
    }
}
