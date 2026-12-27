//! Pure `#![no_std]` integer 4-channel chiptune / MIDI pattern tracker synthesizer.
//!
//! Generates 48 kHz stereo S16LE PCM with zero floating-point dependencies:
//! - 4 polyphonic channels (`CH1` Lead, `CH2` Harmony/Arp, `CH3` Bass, `CH4` Drums)
//! - 5 selectable waveforms (`Square`, `Saw`, `Triangle`, `Sine`, `Drums`)
//! - 32-step patterns × 4 patterns (`P0..P3`) with 3 built-in demo songs
//! - Per-channel envelope decay, mute, volume, stereo pan, and live peak VU meters.

pub const NUM_CHANNELS: usize = 4;
pub const PATTERN_ROWS: usize = 32;
pub const NUM_PATTERNS: usize = 4;
pub const SAMPLE_RATE: u32 = 48_000;

/// Special cell note values.
pub const NOTE_EMPTY: u8 = 0;
pub const NOTE_OFF: u8 = 255;

/// MIDI note range supported by the frequency LUT (`C-2` = 36 .. `B-6` = 95).
pub const MIDI_MIN: u8 = 36;
pub const MIDI_MAX: u8 = 95;

/// 32-bit phase increments (`round(freq * 2^32 / 48000)`) for MIDI notes `36..=95` (C2..B6).
const MIDI_PHASE_INC: [u32; 60] = [
    // C2..B2 (36..47)
    5_852_645, 6_200_657, 6_569_363, 6_959_993, 7_373_851, 7_812_318,
    8_276_858, 8_769_020, 9_290_447, 9_842_879, 10_428_160, 11_048_244,
    // C3..B3 (48..59)
    11_705_290, 12_401_315, 13_138_726, 13_919_986, 14_747_702, 15_624_636,
    16_553_716, 17_538_040, 18_580_895, 19_685_758, 20_856_320, 22_096_488,
    // C4..B4 (60..71) — Middle C = 60 (~261.63 Hz), A4 = 69 (440.00 Hz)
    23_410_580, 24_802_630, 26_277_452, 27_839_972, 29_495_404, 31_249_272,
    33_107_432, 35_076_080, 37_161_790, 39_371_516, 41_712_640, 44_192_976,
    // C5..B5 (72..83)
    46_821_160, 49_605_260, 52_554_904, 55_679_944, 58_990_808, 62_498_544,
    66_214_864, 70_152_160, 74_323_580, 78_743_032, 83_425_280, 88_385_952,
    // C6..B6 (84..95)
    93_642_320, 99_210_520, 105_109_808, 111_359_888, 117_981_616, 124_997_088,
    132_429_728, 140_304_320, 148_647_160, 157_486_064, 166_850_560, 176_771_904,
];

/// Quarter-wave sine table (`0..=64`, values `0..=32767`).
const SIN_Q64: [i16; 65] = [
    0, 804, 1608, 2410, 3212, 4011, 4808, 5602,
    6393, 7179, 7962, 8739, 9512, 10278, 11039, 11793,
    12539, 13279, 14010, 14732, 15446, 16151, 16846, 17530,
    18204, 18868, 19519, 20159, 20787, 21403, 22005, 22594,
    23170, 23731, 24279, 24811, 25329, 25832, 26319, 26790,
    27245, 27683, 28105, 28510, 28898, 29268, 29621, 29956,
    30273, 30571, 30852, 31113, 31356, 31580, 31785, 31971,
    32137, 32285, 32412, 32521, 32609, 32678, 32728, 32757,
    32767,
];

#[inline]
fn sin_from_phase(phase: u32) -> i32 {
    let idx = (phase >> 24) as usize; // 0..255
    match idx {
        0..=63 => SIN_Q64[idx] as i32,
        64..=127 => SIN_Q64[128 - idx] as i32,
        128..=191 => -(SIN_Q64[idx - 128] as i32),
        _ => -(SIN_Q64[256 - idx] as i32),
    }
}

/// Synthesizer oscillator / instrument waveform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waveform {
    Square,
    Saw,
    Triangle,
    Sine,
    Drums,
}

impl Waveform {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Square => "SQR",
            Self::Saw => "SAW",
            Self::Triangle => "TRI",
            Self::Sine => "SIN",
            Self::Drums => "DRM",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Square => Self::Saw,
            Self::Saw => Self::Triangle,
            Self::Triangle => Self::Sine,
            Self::Sine => Self::Drums,
            Self::Drums => Self::Square,
        }
    }
}

/// Single tracker grid cell (note + velocity).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrackerCell {
    /// `0` = empty, `36..=95` = MIDI note, `255` = note-off (`===`).
    pub note: u8,
    /// Velocity `0..=100` (default 85 when set).
    pub vol: u8,
}

impl TrackerCell {
    pub const EMPTY: Self = Self { note: NOTE_EMPTY, vol: 0 };

    pub const fn note(midi: u8, vol: u8) -> Self {
        Self { note: midi, vol }
    }

    pub const fn off() -> Self {
        Self { note: NOTE_OFF, vol: 0 }
    }
}

/// Formats a MIDI note number (`36..=95`) or drum trigger as a 3-char tracker label (`"C-4"`, `"F#3"`, `"KCK"`, `"==="`, `"---"`).
pub fn format_note_label(note: u8, wave: Waveform) -> [u8; 3] {
    if note == NOTE_EMPTY {
        return *b"---";
    }
    if note == NOTE_OFF {
        return *b"===";
    }
    if wave == Waveform::Drums {
        return match note % 4 {
            0 => *b"KCK",
            1 => *b"SNR",
            2 => *b"HAT",
            _ => *b"CLV",
        };
    }
    const NAMES: [[u8; 2]; 12] = [
        *b"C-", *b"C#", *b"D-", *b"D#", *b"E-", *b"F-",
        *b"F#", *b"G-", *b"G#", *b"A-", *b"A#", *b"B-",
    ];
    let semi = (note % 12) as usize;
    let oct = (note / 12).saturating_sub(1).min(9);
    [NAMES[semi][0], NAMES[semi][1], b'0' + oct]
}

/// Runtime voice state for one tracker channel.
#[derive(Clone, Copy, Debug)]
struct Voice {
    phase: u32,
    phase_inc: u32,
    env: u32,         // 0..=65535
    decay_step: u32,  // envelope decrement per sample
    active_note: u8,
    drum_kind: u8,
    drum_age: u32,
    vol: u8,
}

impl Default for Voice {
    fn default() -> Self {
        Self {
            phase: 0,
            phase_inc: 0,
            env: 0,
            decay_step: 4,
            active_note: NOTE_EMPTY,
            drum_kind: 0,
            drum_age: 0,
            vol: 85,
        }
    }
}

/// Built-in demo song presets.
pub const DEMO_SONG_NAMES: [&str; 3] = ["Cairn Pulse", "Alpine Arp", "Acid Bass"];

/// Complete 4-channel pattern tracker state + real-time synth engine.
pub struct TrackerEngine {
    pub patterns: [[[TrackerCell; NUM_CHANNELS]; PATTERN_ROWS]; NUM_PATTERNS],
    pub pattern_idx: usize,
    pub waveforms: [Waveform; NUM_CHANNELS],
    pub muted: [bool; NUM_CHANNELS],
    pub channel_vol: [u8; NUM_CHANNELS],
    pub bpm: u16,
    pub playing: bool,
    pub play_row: usize,
    pub song_preset: usize,
    pub vu_level: [u8; NUM_CHANNELS], // 0..=100 peak meter per channel
    voices: [Voice; NUM_CHANNELS],
    sample_accum: u32,
    lfsr: u32,
}

impl TrackerEngine {
    pub fn new() -> Self {
        let mut eng = Self {
            patterns: [[[TrackerCell::EMPTY; NUM_CHANNELS]; PATTERN_ROWS]; NUM_PATTERNS],
            pattern_idx: 0,
            waveforms: [
                Waveform::Square,
                Waveform::Saw,
                Waveform::Triangle,
                Waveform::Drums,
            ],
            muted: [false; NUM_CHANNELS],
            channel_vol: [82, 68, 92, 85],
            bpm: 126,
            playing: false,
            play_row: 0,
            song_preset: 0,
            vu_level: [0; NUM_CHANNELS],
            voices: [Voice::default(); NUM_CHANNELS],
            sample_accum: 0,
            lfsr: 0xACE1_1337,
        };
        eng.load_demo_song(0);
        eng
    }

    pub fn current_pattern(&self) -> &[[TrackerCell; NUM_CHANNELS]; PATTERN_ROWS] {
        &self.patterns[self.pattern_idx]
    }

    pub fn set_cell(&mut self, row: usize, ch: usize, cell: TrackerCell) {
        if row < PATTERN_ROWS && ch < NUM_CHANNELS {
            self.patterns[self.pattern_idx][row][ch] = cell;
        }
    }

    pub fn clear_current_pattern(&mut self) {
        self.patterns[self.pattern_idx] = [[TrackerCell::EMPTY; NUM_CHANNELS]; PATTERN_ROWS];
    }

    pub fn toggle_play(&mut self) {
        self.playing = !self.playing;
        if self.playing {
            self.play_row = 0;
            self.sample_accum = 0;
            self.trigger_row(0);
        } else {
            for v in &mut self.voices {
                v.env = 0;
            }
            self.vu_level = [0; NUM_CHANNELS];
        }
    }

    /// Triggers a single note immediately for interactive live piano auditioning.
    pub fn audition_note(&mut self, ch: usize, midi: u8) {
        if ch >= NUM_CHANNELS {
            return;
        }
        self.trigger_voice(ch, TrackerCell::note(midi, 90));
    }

    /// Returns `true` when either the sequencer is playing or any auditioned voice is still ringing.
    pub fn is_audible(&self) -> bool {
        self.playing || self.voices.iter().any(|v| v.env > 64)
    }

    pub fn samples_per_step(&self) -> u32 {
        // 16th note = 1/4 beat = 60 / (bpm * 4) seconds = 15 * SAMPLE_RATE / bpm
        (15 * SAMPLE_RATE) / (self.bpm.clamp(60, 220) as u32)
    }

    fn trigger_row(&mut self, row: usize) {
        let cells = self.patterns[self.pattern_idx][row % PATTERN_ROWS];
        for ch in 0..NUM_CHANNELS {
            if cells[ch].note != NOTE_EMPTY {
                self.trigger_voice(ch, cells[ch]);
            }
        }
    }

    fn trigger_voice(&mut self, ch: usize, cell: TrackerCell) {
        let v = &mut self.voices[ch];
        if cell.note == NOTE_OFF {
            v.decay_step = 48;
            return;
        }
        let wave = self.waveforms[ch];
        v.active_note = cell.note;
        v.vol = if cell.vol == 0 { 85 } else { cell.vol.min(100) };
        v.env = 65_535;
        v.drum_age = 0;

        if wave == Waveform::Drums {
            v.drum_kind = cell.note % 4;
            v.phase = 0;
            v.decay_step = match v.drum_kind {
                0 => 10, // Kick (~135 ms punchy sweep)
                1 => 14, // Snare (~95 ms snappy noise + body)
                2 => 36, // Closed hi-hat (~38 ms crisp tick)
                _ => 22, // Clave / rimshot
            };
        } else {
            let clamped = cell.note.clamp(MIDI_MIN, MIDI_MAX);
            v.phase_inc = MIDI_PHASE_INC[(clamped - MIDI_MIN) as usize];
            v.decay_step = match wave {
                Waveform::Triangle => 4, // Long warm bass sustain
                Waveform::Sine => 5,
                Waveform::Saw => 7,
                Waveform::Square => 6,
                Waveform::Drums => 14,
            };
        }
    }

    /// Loads one of the 3 built-in multi-channel demo songs into pattern 0.
    pub fn load_demo_song(&mut self, preset: usize) {
        self.song_preset = preset % DEMO_SONG_NAMES.len();
        self.clear_current_pattern();
        self.play_row = 0;
        self.sample_accum = 0;

        let p = &mut self.patterns[self.pattern_idx];
        match self.song_preset {
            0 => {
                // "Cairn Pulse" — upbeat C-minor chiptune groove (126 BPM)
                self.bpm = 126;
                self.waveforms = [Waveform::Square, Waveform::Saw, Waveform::Triangle, Waveform::Drums];
                // CH1 Lead melody (C5, Eb5, G5, Bb5, F5...)
                let lead: [(usize, u8); 16] = [
                    (0, 72), (2, 75), (4, 79), (6, 75),
                    (8, 82), (10, 79), (12, 77), (14, 75),
                    (16, 72), (18, 75), (20, 80), (22, 79),
                    (24, 77), (26, 75), (28, 74), (30, 79),
                ];
                for (r, n) in lead {
                    p[r][0] = TrackerCell::note(n, 88);
                }
                // CH2 Harmony arpeggio
                let arp: [u8; 8] = [60, 63, 67, 72, 65, 68, 72, 77];
                for r in 0..PATTERN_ROWS {
                    if r % 2 == 0 {
                        let base = if r < 16 { 0 } else { 4 };
                        p[r][1] = TrackerCell::note(arp[base + ((r / 2) % 4)], 64);
                    }
                }
                // CH3 Driving synth bass (C3 -> Ab2 -> Bb2 -> G2)
                let bass_seq = [48u8, 48, 48, 48, 44, 44, 46, 43];
                for r in 0..PATTERN_ROWS {
                    if r % 4 == 0 || r % 4 == 2 {
                        let n = bass_seq[r / 4] + if r % 4 == 2 { 12 } else { 0 };
                        p[r][2] = TrackerCell::note(n, 92);
                    }
                }
                // CH4 Kick (0) / Snare (1) / Hi-hat (2)
                for r in 0..PATTERN_ROWS {
                    if r % 8 == 0 || r % 8 == 6 {
                        p[r][3] = TrackerCell::note(36, 95); // KCK (36 % 4 == 0)
                    } else if r % 8 == 4 {
                        p[r][3] = TrackerCell::note(37, 90); // SNR (37 % 4 == 1)
                    } else if r % 2 == 0 {
                        p[r][3] = TrackerCell::note(38, 65); // HAT (38 % 4 == 2)
                    }
                }
            }
            1 => {
                // "Alpine Arp" — lush D-major synthwave arpeggio (112 BPM)
                self.bpm = 112;
                self.waveforms = [Waveform::Sine, Waveform::Triangle, Waveform::Saw, Waveform::Drums];
                let lead: [(usize, u8); 10] = [
                    (0, 74), (4, 78), (8, 81), (12, 78), (14, 76),
                    (16, 74), (20, 71), (24, 73), (28, 76), (30, 81),
                ];
                for (r, n) in lead {
                    p[r][0] = TrackerCell::note(n, 85);
                }
                let arp_notes = [62u8, 66, 69, 74, 59, 62, 66, 71];
                for r in 0..PATTERN_ROWS {
                    let grp = if r < 16 { 0 } else { 4 };
                    p[r][1] = TrackerCell::note(arp_notes[grp + (r % 4)], 60);
                }
                let bass = [50u8, 50, 47, 45];
                for r in (0..PATTERN_ROWS).step_by(4) {
                    p[r][2] = TrackerCell::note(bass[r / 8], 84);
                }
                for r in 0..PATTERN_ROWS {
                    if r % 8 == 0 {
                        p[r][3] = TrackerCell::note(36, 85);
                    } else if r % 8 == 4 {
                        p[r][3] = TrackerCell::note(37, 75);
                    } else if r % 4 == 2 {
                        p[r][3] = TrackerCell::note(38, 55);
                    }
                }
            }
            _ => {
                // "Acid Bass" — punchy 138 BPM electro bassline + 4-on-the-floor kick
                self.bpm = 138;
                self.waveforms = [Waveform::Saw, Waveform::Square, Waveform::Saw, Waveform::Drums];
                let acid: [u8; 16] = [
                    45, 45, 57, 45, 48, 45, 52, 55,
                    45, 45, 57, 55, 52, 48, 50, 43,
                ];
                for r in 0..PATTERN_ROWS {
                    p[r][2] = TrackerCell::note(acid[r % 16], 94);
                    if r % 4 == 0 {
                        p[r][3] = TrackerCell::note(36, 98); // 4-on-the-floor KCK
                    } else if r % 4 == 2 {
                        p[r][3] = TrackerCell::note(38, 70); // offbeat HAT
                    } else if r % 8 == 5 {
                        p[r][3] = TrackerCell::note(37, 86); // syncopated SNR
                    }
                    if r % 8 == 0 {
                        p[r][0] = TrackerCell::note(69 + ((r / 8) as u8 * 3) % 7, 78);
                    }
                    if r % 4 == 1 {
                        p[r][1] = TrackerCell::note(57, 58);
                    }
                }
            }
        }
    }

    #[inline]
    fn next_noise(&mut self) -> i32 {
        let bit = ((self.lfsr >> 0) ^ (self.lfsr >> 2) ^ (self.lfsr >> 3) ^ (self.lfsr >> 5)) & 1;
        self.lfsr = (self.lfsr >> 1) | (bit << 31);
        ((self.lfsr & 0xFFFF) as i16) as i32
    }

    /// Renders stereo S16LE PCM frames into `out_bytes` (length truncated to 4-byte frame multiple).
    pub fn render_pcm(&mut self, out_bytes: &mut [u8]) -> usize {
        let frames = out_bytes.len() / 4;
        if frames == 0 {
            return 0;
        }
        let step_samples = self.samples_per_step().max(256);
        let mut peaks = [0i32; NUM_CHANNELS];

        // Subtle stereo panning per channel (L%, R%) for rich wide sound.
        const PAN_L: [i32; NUM_CHANNELS] = [85, 100, 95, 90];
        const PAN_R: [i32; NUM_CHANNELS] = [100, 75, 95, 100];

        for f in 0..frames {
            if self.playing {
                self.sample_accum += 1;
                if self.sample_accum >= step_samples {
                    self.sample_accum = 0;
                    self.play_row = (self.play_row + 1) % PATTERN_ROWS;
                    self.trigger_row(self.play_row);
                }
            }

            let noise = self.next_noise();
            let mut mix_l: i32 = 0;
            let mut mix_r: i32 = 0;

            for ch in 0..NUM_CHANNELS {
                let v = &mut self.voices[ch];
                if v.env == 0 {
                    continue;
                }
                let raw = if self.waveforms[ch] == Waveform::Drums {
                    v.drum_age = v.drum_age.saturating_add(1);
                    match v.drum_kind {
                        0 => {
                            // Kick: exponential-like pitch sweep from ~150 Hz down to ~48 Hz
                            let freq_inc = 13_500_000u32
                                .saturating_sub(v.drum_age.saturating_mul(2_200))
                                .max(4_200_000);
                            v.phase = v.phase.wrapping_add(freq_inc);
                            sin_from_phase(v.phase)
                        }
                        1 => {
                            // Snare: crispy filtered noise + 190 Hz body tone
                            v.phase = v.phase.wrapping_add(17_000_000);
                            let body = sin_from_phase(v.phase) / 2;
                            body + (noise * 2) / 3
                        }
                        2 => {
                            // Hi-hat: metallic high-passed noise
                            (noise * 3) / 4
                        }
                        _ => {
                            // Clave / rimshot: 880 Hz woody ping
                            v.phase = v.phase.wrapping_add(78_743_032);
                            sin_from_phase(v.phase)
                        }
                    }
                } else {
                    v.phase = v.phase.wrapping_add(v.phase_inc);
                    match self.waveforms[ch] {
                        Waveform::Square => {
                            // 35% pulse wave (warm NES/GameBoy chiptune timbre)
                            if (v.phase >> 24) < 90 { 22_000 } else { -22_000 }
                        }
                        Waveform::Saw => {
                            let s = ((v.phase >> 16) as i32) - 32_768;
                            (s * 2) / 3
                        }
                        Waveform::Triangle => {
                            let top = (v.phase >> 16) as i32;
                            let tri = if top < 32_768 {
                                (top * 2) - 32_768
                            } else {
                                ((65_535 - top) * 2) - 32_768
                            };
                            (tri * 4) / 5
                        }
                        Waveform::Sine => sin_from_phase(v.phase),
                        Waveform::Drums => 0,
                    }
                };

                let env_gain = (v.env >> 8) as i32; // 0..255
                v.env = v.env.saturating_sub(v.decay_step);

                if !self.muted[ch] {
                    let gain = (env_gain * (v.vol as i32) * (self.channel_vol[ch] as i32))
                        / (255 * 100 * 4);
                    let sample = (raw * gain) / 100;
                    let abs_s = sample.abs();
                    if abs_s > peaks[ch] {
                        peaks[ch] = abs_s;
                    }
                    mix_l += (sample * PAN_L[ch]) / 100;
                    mix_r += (sample * PAN_R[ch]) / 100;
                }
            }

            let out_l = mix_l.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let out_r = mix_r.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let off = f * 4;
            out_bytes[off..off + 2].copy_from_slice(&out_l.to_le_bytes());
            out_bytes[off + 2..off + 4].copy_from_slice(&out_r.to_le_bytes());
        }

        for ch in 0..NUM_CHANNELS {
            let target = ((peaks[ch].min(12_000) * 100) / 12_000) as u8;
            // Smooth VU peak falloff
            self.vu_level[ch] = if target >= self.vu_level[ch] {
                target
            } else {
                self.vu_level[ch].saturating_sub(6)
            };
        }

        frames * 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_songs_render_non_silent_pcm_and_advance_rows() {
        let mut eng = TrackerEngine::new();
        eng.toggle_play();
        assert!(eng.playing);
        let mut pcm = [0u8; 4096];
        let mut non_zero = 0usize;
        for _ in 0..10 {
            let n = eng.render_pcm(&mut pcm);
            assert_eq!(n, 4096);
            non_zero += pcm.iter().filter(|&&b| b != 0).count();
        }
        assert!(non_zero > 500, "tracker synth rendered silent audio");
        assert!(eng.play_row > 0, "tracker sequencer did not advance row");
    }

    #[test]
    fn note_labels_format_cleanly_for_melodic_and_drums() {
        assert_eq!(&format_note_label(60, Waveform::Square), b"C-4");
        assert_eq!(&format_note_label(69, Waveform::Saw), b"A-4");
        assert_eq!(&format_note_label(61, Waveform::Sine), b"C#4");
        assert_eq!(&format_note_label(NOTE_EMPTY, Waveform::Square), b"---");
        assert_eq!(&format_note_label(NOTE_OFF, Waveform::Square), b"===");
        assert_eq!(&format_note_label(36, Waveform::Drums), b"KCK");
        assert_eq!(&format_note_label(37, Waveform::Drums), b"SNR");
        assert_eq!(&format_note_label(38, Waveform::Drums), b"HAT");
    }
}
