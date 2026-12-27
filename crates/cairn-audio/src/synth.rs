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

/// Generates Cairn OS's signature warm alpine startup boot jingle (~1.30s, 48 kHz stereo S16LE):
/// a lush low C3+G3 pad supporting a shimmering pentatonic C-add9 chime cascade
/// (`C4 -> G4 -> D5 -> E5 -> G5 + C6`) with soft stereo spread and smooth decay tail.
pub fn generate_boot_jingle_s16() -> Vec<u8> {
    let total_frames: usize = 62_400; // 1.30 s @ 48 kHz (fits inside a single 65536-frame mixer buffer)
    // (start_frame, freq_hz, amp, decay_shift, pan_l_pct, pan_r_pct)
    let voices: [(usize, u32, i32, u32, i32, i32); 8] = [
        // Warm sustained low fifth pad (C3 + G3)
        (0, 131, 4_200, 15, 95, 95),
        (2_400, 196, 3_600, 15, 90, 100),
        // Cascading crystalline chime bells (C4 -> G4 -> D5 -> E5 -> G5 -> C6)
        (0, 262, 7_500, 14, 100, 78),
        (6_200, 392, 7_200, 14, 82, 100),
        (12_800, 587, 7_000, 14, 100, 84),
        (19_600, 659, 7_400, 14, 80, 100),
        (26_400, 784, 7_800, 14, 96, 86),
        (28_800, 1_047, 5_600, 14, 86, 100),
    ];
    let steps: [u32; 8] =
        voices.map(|(_, f, _, _, _, _)| (((f as u64) << 32) / (MIXER_SAMPLE_RATE as u64)) as u32);
    let mut phases = [0u32; 8];
    let mut over_phases = [0u32; 8];

    let mut out = Vec::with_capacity(total_frames * 4);
    let tail_start = total_frames - 9_600; // smooth 200 ms master fade-out

    for i in 0..total_frames {
        let mut sum_l: i32 = 0;
        let mut sum_r: i32 = 0;

        for v in 0..8 {
            let (start, _, amp, decay_shift, pan_l, pan_r) = voices[v];
            if i < start {
                continue;
            }
            let age = i - start;
            // Soft 18 ms attack (864 frames) so bell strikes have zero click.
            let atk = if age < 864 {
                ((age as i32) * 256) / 864
            } else {
                256
            };
            // Smooth exponential-like rational decay: 256 / (1 + age / tau)
            let tau = (1usize << decay_shift).max(1);
            let dec = (256 * (tau as i64)) / ((tau + age) as i64);
            let env = (atk * (dec as i32)) >> 8;
            if env <= 0 {
                continue;
            }

            let fund = fast_sin_q15(phases[v]) as i32;
            let harm2 = fast_sin_q15(over_phases[v]) as i32;
            // Gentle crystalline 2nd-harmonic shimmer (18%) that fades faster than fundamental.
            let shimmer = (harm2 * 48) >> 8;
            let raw = (fund + shimmer).clamp(-32_767, 32_767);
            let sample = ((raw * amp) >> 15) * env / 256;

            sum_l += (sample * pan_l) / 100;
            sum_r += (sample * pan_r) / 100;

            phases[v] = phases[v].wrapping_add(steps[v]);
            over_phases[v] = over_phases[v].wrapping_add(steps[v].wrapping_mul(2));
        }

        // Master tail fade-out to guarantee zero pop at buffer end.
        if i >= tail_start {
            let rem = (total_frames - i) as i32;
            let fade = (rem * 256) / 9_600;
            sum_l = (sum_l * fade) >> 8;
            sum_r = (sum_r * fade) >> 8;
        }

        let sl = sum_l.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let sr = sum_r.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        out.extend_from_slice(&sl.to_le_bytes());
        out.extend_from_slice(&sr.to_le_bytes());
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

    #[test]
    fn boot_jingle_is_stereo_48khz_and_non_silent() {
        let pcm = generate_boot_jingle_s16();
        assert_eq!(pcm.len(), 62_400 * 4);
        assert!(pcm.iter().any(|&b| b != 0));
    }
}
