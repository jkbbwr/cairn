#![no_std]

//! Cairn OS zero-dependency `#![no_std]` audio stack (`cairn-audio`).
//!
//! Provides:
//! - [`hda`]: Intel High Definition Audio (`ich9-intel-hda` / `8086:293e`, PCI class `04:03`)
//!   register map, CORB/RIRB codec command rings, widget graph discovery, and 64-bit BDL DMA
//!   stream descriptors for full-duplex 48 kHz stereo S16LE playback (`OSD0`) and capture (`ISD0`).
//! - [`mixer`]: Multi-stream software DSP mixer with arbitrary-rate linear resampling
//!   (supporting 8 kHz..96 kHz including 11.025 kHz U8 mono, 22.05 kHz, 44.1 kHz, and 48 kHz
//!   S16LE/F32LE), per-stream & master gain/mute, saturating mix, and capture fan-out.
//! - [`wav`]: Zero-dependency RIFF/WAVE PCM parser & writer (`U8`, `S16LE`, `F32LE`).
//! - [`synth`]: Fixed-point integer tone, chord, melody, and chime PCM generator.

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod hda;
pub mod mixer;
pub mod synth;
pub mod wav;

pub use hda::{
    HDA_DMA_LEN, HDA_PCM_BUF_BYTES, HDA_PCM_PERIOD_BYTES, HDA_PCM_PERIODS, HdaBdlEntry,
    HdaCodecInfo, HdaController, HdaStreamFormat, is_hda_pci_class,
};
pub use mixer::{
    AudioMixer, AudioStreamDir, MAX_AUDIO_STREAMS, MIXER_CHANNELS, MIXER_SAMPLE_RATE, PcmFormat,
    SampleFormat, StreamId, StreamInfo,
};
pub use synth::{
    generate_boot_jingle_s16, generate_chime_s16, generate_chord_s16, generate_melody_s16,
    generate_tone_s16,
};
pub use wav::{WavData, encode_wav_s16, parse_wav};
