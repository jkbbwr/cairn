//! Pure integer `#![no_std]` PCM synthesizer (sine/triangle/chime/chord/melody) at 48 kHz stereo S16LE.

use alloc::vec::Vec;

use crate::mixer::MIXER_SAMPLE_RATE;

/// 64-entry quarter-wave sine lookup table scaled to `0..=32767`.
const SIN_Q15: [i16; 65] = [
    0, 804, 1608, 2410, 3212, 4011, 4808, 5602, 6393, 7179, 7962, 8739, 9512, 10278, 11039, 11793,
    12539, 13279, 14010, 14732, 15446, 16151, 16846, 17530, 18204, 18868, 19519, 20159, 20787,
    21403, 22005, 22594, 23170, 23731, 24279, 24811, 25329, 25832, 26319, 26790, 27245, 27683,
    28105, 28510, 28898, 29268, 29621, 29956, 30273, 30571, 30852, 31113, 31356, 31580, 31785,
    31971, 32137, 32285, 32412, 32521, 32609, 32678, 32728, 32757, 32767,
];

/// Evaluates `sin(2π * phase / 2^32)` in Q15 (`-32767..=32767`) with linear interpolation.
#[inline]
pub fn fast_sin_q15(phase: u32) -> i16 {
    let quad = phase >> 30;
    let in_quad = (phase >> 24) & 0x3F;
    let frac = ((phase >> 16) & 0xFF) as i32;
    let idx = if (quad & 1) == 0 {
        in_quad as usize
    } else {
        64 - (in_quad as usize)
    };
    let a = SIN_Q15[idx] as i32;
    let b = if (quad & 1) == 0 {
        SIN_Q15[idx + 1] as i32
    } else {
        SIN_Q15[idx.saturating_sub(1)] as i32
    };
    let mag = a + (((b - a) * frac) >> 8);
    if quad < 2 {
        mag as i16
    } else {
        (-mag) as i16
    }
}

/// Generates a smooth-enveloped sine tone at `freq_hz` for `duration_ms` (48 kHz stereo S16LE).
pub fn generate_tone_s16(freq_hz: u32, duration_ms: u32, amplitude_pct: u8) -> Vec<u8> {
    let total_frames = ((MIXER_SAMPLE_RATE as u64) * (duration_ms.min(5000) as u64) / 1000) as usize;
    let amp = (amplitude_pct.min(100) as i32) * 280; // ~28000 peak at 100%
    let step = (((freq_hz.clamp(20, 20_000) as u64) << 32) / (MIXER_SAMPLE_RATE as u64)) as u32;
    let fade_frames = (total_frames / 10).clamp(1, 480);

    let mut out = Vec::with_capacity(total_frames * 4);
    let mut phase = 0u32;
    for i in 0..total_frames {
        let env = if i < fade_frames {
            (i as i32 * 256) / (fade_frames as i32)
        } else if i + fade_frames > total_frames {
            ((total_frames - i) as i32 * 256) / (fade_frames as i32)
        } else {
            256
        };
        let raw = fast_sin_q15(phase) as i32;
        let sample = ((raw * amp) >> 15) * env / 256;
        let s = sample.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let le = s.to_le_bytes();
        out.extend_from_slice(&le);
        out.extend_from_slice(&le);
        phase = phase.wrapping_add(step);
    }
    out
}

/// Generates a warm C-major triad chord (C4 + E4 + G4) at 48 kHz stereo S16LE.
pub fn generate_chord_s16(duration_ms: u32, amplitude_pct: u8) -> Vec<u8> {
    let total_frames = ((MIXER_SAMPLE_RATE as u64) * (duration_ms.min(5000) as u64) / 1000) as usize;
    let amp = (amplitude_pct.min(100) as i32) * 240;
    let freqs = [262u32, 330, 392];
    let steps: [u32; 3] = freqs.map(|f| (((f as u64) << 32) / (MIXER_SAMPLE_RATE as u64)) as u32);
    let mut phases = [0u32; 3];
    let fade = (total_frames / 8).clamp(1, 960);

    let mut out = Vec::with_capacity(total_frames * 4);
    for i in 0..total_frames {
        let env = if i < fade {
            (i as i32 * 256) / (fade as i32)
        } else if i + fade > total_frames {
            ((total_frames - i) as i32 * 256) / (fade as i32)
        } else {
            256
        };
        let mut sum = 0i32;
        for v in 0..3 {
            sum += fast_sin_q15(phases[v]) as i32;
            phases[v] = phases[v].wrapping_add(steps[v]);
        }
        let sample = ((sum / 3) * amp >> 15) * env / 256;
        let s = sample.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let le = s.to_le_bytes();
        out.extend_from_slice(&le);
        out.extend_from_slice(&le);
    }
    out
}

/// Generates a crisp two-note startup/timer chime (A5 -> E6) at 48 kHz stereo S16LE.
pub fn generate_chime_s16(amplitude_pct: u8) -> Vec<u8> {
    let mut out = generate_tone_s16(880, 140, amplitude_pct);
    out.extend_from_slice(&generate_tone_s16(1319, 220, amplitude_pct));
    out
}

/// Generates a short 4-note arpeggio melody (C5-E5-G5-C6) at 48 kHz stereo S16LE.
pub fn generate_melody_s16(amplitude_pct: u8) -> Vec<u8> {
    let mut out = Vec::new();
    for &(freq, ms) in &[(523u32, 150u32), (659, 150), (784, 150), (1047, 300)] {
        out.extend_from_slice(&generate_tone_s16(freq, ms, amplitude_pct));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synth_generates_non_silent_48khz_stereo_pcm() {
        let pcm = generate_tone_s16(440, 100, 80);
        assert_eq!(pcm.len(), 4800 * 4);
        assert!(pcm.iter().any(|&b| b != 0));
    }
}
