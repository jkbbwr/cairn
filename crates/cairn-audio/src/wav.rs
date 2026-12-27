//! Zero-dependency `#![no_std]` RIFF/WAVE PCM parser & writer.

use alloc::vec::Vec;
use cairn_abi::errno;

use crate::mixer::{PcmFormat, SampleFormat};

/// Decoded RIFF/WAVE PCM audio payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WavData<'a> {
    pub format: PcmFormat,
    pub pcm_bytes: &'a [u8],
}

/// Parses a standard uncompressed RIFF/WAVE file (`WAVE_FORMAT_PCM = 1` or `IEEE_FLOAT = 3`).
pub fn parse_wav(bytes: &[u8]) -> Result<WavData<'_>, i64> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(errno::ERR_INVAL);
    }
    let mut pos = 12usize;
    let mut format: Option<PcmFormat> = None;
    let mut data_slice: Option<&[u8]> = None;

    while pos + 8 <= bytes.len() {
        let chunk_id = &bytes[pos..pos + 4];
        let chunk_len = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        pos += 8;
        if pos + chunk_len > bytes.len() {
            return Err(errno::ERR_INVAL);
        }
        let body = &bytes[pos..pos + chunk_len];
        if chunk_id == b"fmt " {
            if body.len() < 16 {
                return Err(errno::ERR_INVAL);
            }
            let audio_fmt = u16::from_le_bytes([body[0], body[1]]);
            let channels = u16::from_le_bytes([body[2], body[3]]);
            let sample_rate = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
            let bits = u16::from_le_bytes([body[14], body[15]]);
            let sample_fmt = match (audio_fmt, bits) {
                (1, 8) => SampleFormat::U8,
                (1, 16) => SampleFormat::S16Le,
                (3, 32) => SampleFormat::F32Le,
                _ => return Err(errno::ERR_NOSYS),
            };
            let fmt = PcmFormat {
                sample_rate,
                channels: u8::try_from(channels).map_err(|_| errno::ERR_INVAL)?,
                sample_fmt,
            };
            if !fmt.validate() {
                return Err(errno::ERR_INVAL);
            }
            format = Some(fmt);
        } else if chunk_id == b"data" {
            data_slice = Some(body);
        }
        // Chunks are word-aligned (pad byte if chunk_len is odd).
        pos += chunk_len + (chunk_len & 1);
    }

    match (format, data_slice) {
        (Some(fmt), Some(pcm)) => Ok(WavData {
            format: fmt,
            pcm_bytes: pcm,
        }),
        _ => Err(errno::ERR_INVAL),
    }
}

/// Encodes interleaved signed 16-bit little-endian PCM bytes into a standard RIFF/WAVE file.
pub fn encode_wav_s16(sample_rate: u32, channels: u8, pcm_bytes: &[u8]) -> Vec<u8> {
    let data_len = pcm_bytes.len() as u32;
    let riff_len = 36u32.saturating_add(data_len);
    let block_align = (channels as u16) * 2;
    let byte_rate = sample_rate.saturating_mul(block_align as u32);

    let mut out = Vec::with_capacity(44 + pcm_bytes.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_len.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&(channels as u16).to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes()); // 16-bit
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(pcm_bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wav_roundtrip_48khz_stereo_s16() {
        let pcm = [0x01u8, 0x02, 0xFE, 0xFF, 0x10, 0x20, 0x30, 0x40];
        let wav = encode_wav_s16(48_000, 2, &pcm);
        let parsed = parse_wav(&wav).expect("parse_wav");
        assert_eq!(parsed.format, PcmFormat::NATIVE);
        assert_eq!(parsed.pcm_bytes, &pcm);
    }
}
