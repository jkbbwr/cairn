#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

//! Cairn OS audio utility (`play`): WAV info/generation & synth PCM tool.
//!
//! Works standalone on `/ext4` / `cairn-store` WAV files (`play --gen-wav <path>` / `play <path>`)
//! while live playback/mixing/capture in `cairn-sh` routes directly to `audio-svc` (`cairn.audio.v1`).

use cairn::prelude::*;
use cairn::std::refs::ResolvedRef;
use cairn::std::{env, fs, refs, store};
use cairn_audio::{encode_wav_s16, generate_chime_s16, generate_chord_s16, generate_melody_s16, generate_tone_s16, parse_wav};

const USAGE: &str = "usage: play [--tone <hz> [ms] | --chord | --melody | --chime | --gen-wav <target> | <name|#id|/path>]";

#[cfg(not(test))]
#[cairn::main(heap = "4M")]
fn main() -> Result<()> {
    let args = env::args();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!("{USAGE}");
        return Ok(());
    }

    match args[0].as_str() {
        "--gen-wav" => {
            let Some(path) = args.get(1) else {
                println!("usage: play --gen-wav <path> [--tone <hz> | --chord | --melody | --chime]");
                return Ok(());
            };
            let pcm = match args.get(2).map(String::as_str) {
                Some("--chord") => generate_chord_s16(600, 80),
                Some("--chime") => generate_chime_s16(80),
                Some("--tone") => {
                    let hz = args.get(3).and_then(|s| s.parse::<u32>().ok()).unwrap_or(440);
                    generate_tone_s16(hz, 400, 80)
                }
                _ => generate_melody_s16(80),
            };
            let wav = encode_wav_s16(48_000, 2, &pcm);
            match refs::resolve_write_target(path)? {
                ResolvedRef::FsPath(fs_path) => fs::write(&fs_path, &wav)?,
                ResolvedRef::StoreName(name) => store::put(&name, &wav)?,
                ResolvedRef::StoreId(_) => store::put(path, &wav)?,
            }
            println!(
                "wrote WAV '{}' ({} B, 48000 Hz stereo S16LE, {} ms)",
                path,
                wav.len(),
                (pcm.len() / 4) * 1000 / 48_000
            );
        }
        "--tone" | "--chord" | "--melody" | "--chime" => {
            println!("tip: run 'audio tone [hz] [ms]', 'audio chord', 'audio melody', or 'audio play <wav>' in cairn-sh for live HDA output.");
        }
        target => {
            let bytes = refs::read_bytes(target)?;
            let wav = parse_wav(&bytes).map_err(Error::Errno)?;
            let frames = wav.pcm_bytes.len() / wav.format.frame_bytes().max(1);
            let ms = (frames as u64 * 1000) / (wav.format.sample_rate.max(1) as u64);
            println!(
                "WAV '{}': {} Hz, {} ch, {:?}, {} frames ({} ms, {} B PCM)",
                target,
                wav.format.sample_rate,
                wav.format.channels,
                wav.format.sample_fmt,
                frames,
                ms,
                wav.pcm_bytes.len()
            );
        }
    }
    Ok(())
}
