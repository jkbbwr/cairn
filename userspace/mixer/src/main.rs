#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Cairn OS CLI Volume Mixer (`mixer`) over `cairn.audio.v1`.
//!
//! Controls master volume, mute state, and per-stream volume/mute/pause directly through
//! `audio-svc` using an attenuated `audio_rights::PLAY | MIXER_CTRL` capability grant.
//! For the graphical Volume Mixer, launch `gmixer`.

extern crate alloc;

#[cfg(not(test))]
use core::ptr::NonNull;

use cairn::prelude::*;
#[cfg(not(test))]
use cairn::std::env;
#[cfg(not(test))]
use cairn_abi::{iommu_kind, opcode};
#[cfg(not(test))]
use cairn_audio::{AudioStreamDir, StreamId};
#[cfg(not(test))]
use cairn_rt::{CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, SlabView, Sqe};
#[cfg(not(test))]
use cairn_svc::audio::{AudioServiceClient, audio_backend, audio_tone_kind};

#[cfg(not(test))]
const DEFAULT_SLAB_SLOTS: u32 = 16;
/// Dedicated virtual address for the direct `audio-svc` SPSC ring mapping.
#[cfg(not(test))]
const AUDIO_RING_VA: u64 = 0x0000_0000_0E80_0000;

const USAGE: &str = "\
usage: mixer [command]

Cairn OS CLI Volume Mixer (cairn.audio.v1).
For the graphical Volume Mixer, run `gmixer`.

Commands:
  status | info                   Show master volume, hardware backend & active streams (default)
  vol <0..100 | +N | -N>          Set or nudge master volume
  mute | unmute | toggle          Mute, unmute, or toggle master output
  streams                         List active playback & capture streams
  stream <id> vol <0..100|+N|-N>  Set or nudge a stream's volume
  stream <id> mute|unmute         Mute or unmute a stream
  stream <id> pause|resume        Pause or resume a stream
  chime                           Play a test chime
  -h | --help                     Show this help message";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VolumeArg {
    Absolute(u8),
    Delta(i32),
}

impl VolumeArg {
    fn parse(s: &str) -> Option<Self> {
        let trimmed = s.trim().trim_end_matches('%');
        if let Some(rest) = trimmed.strip_prefix('+') {
            let n: i32 = rest.parse().ok()?;
            Some(Self::Delta(n))
        } else if let Some(rest) = trimmed.strip_prefix('-') {
            let n: i32 = rest.parse().ok()?;
            Some(Self::Delta(-n))
        } else {
            let n: u8 = trimmed.parse().ok()?;
            Some(Self::Absolute(n.min(100)))
        }
    }

    fn apply(self, current: u8) -> u8 {
        match self {
            Self::Absolute(v) => v.min(100),
            Self::Delta(d) => (current as i32 + d).clamp(0, 100) as u8,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamAction {
    Vol(VolumeArg),
    Mute(bool),
    Pause(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MixerCmd {
    Help,
    Status,
    MasterVol(VolumeArg),
    MasterMute(bool),
    MasterToggle,
    Streams,
    Stream(u32, StreamAction),
    Chime,
}

fn parse_cmd(args: &[&str]) -> core::result::Result<MixerCmd, &'static str> {
    if args.is_empty() {
        return Ok(MixerCmd::Status);
    }
    match args[0] {
        "-h" | "--help" | "help" => Ok(MixerCmd::Help),
        "status" | "info" => Ok(MixerCmd::Status),
        "vol" | "volume" => {
            let raw = args.get(1).copied().ok_or("missing volume (expected 0..100, +N, or -N)")?;
            let vol = VolumeArg::parse(raw).ok_or("invalid volume (expected 0..100, +N, or -N)")?;
            Ok(MixerCmd::MasterVol(vol))
        }
        "mute" => Ok(MixerCmd::MasterMute(true)),
        "unmute" => Ok(MixerCmd::MasterMute(false)),
        "toggle" => Ok(MixerCmd::MasterToggle),
        "streams" => Ok(MixerCmd::Streams),
        "stream" => {
            let id_raw = args.get(1).copied().ok_or("usage: mixer stream <id> <vol|mute|unmute|pause|resume>")?;
            let id_clean = id_raw.strip_prefix('#').unwrap_or(id_raw);
            let id: u32 = id_clean.parse().map_err(|_| "invalid stream id")?;
            let op = args.get(2).copied().ok_or("missing stream action (vol|mute|unmute|pause|resume)")?;
            let action = match op {
                "vol" | "volume" => {
                    let raw = args.get(3).copied().ok_or("missing stream volume")?;
                    let v = VolumeArg::parse(raw).ok_or("invalid stream volume")?;
                    StreamAction::Vol(v)
                }
                "mute" => StreamAction::Mute(true),
                "unmute" => StreamAction::Mute(false),
                "pause" => StreamAction::Pause(true),
                "resume" | "unpause" => StreamAction::Pause(false),
                _ => return Err("unknown stream action (expected vol|mute|unmute|pause|resume)"),
            };
            Ok(MixerCmd::Stream(id, action))
        }
        "chime" | "test" => Ok(MixerCmd::Chime),
        _ => Err("unknown command (run `mixer --help`)"),
    }
}

#[cfg(not(test))]
fn connect_audio() -> Option<AudioServiceClient> {
    let grant_id = env::var::<u64>("AUDIO_GRANT_ID").unwrap_or(0);
    let seq_tok = env::var::<u64>("AUDIO_SEQ_TOKEN").unwrap_or(0);
    if grant_id == 0 {
        return None;
    }

    cairn::__rt::with_runtime(|rt| {
        let ud_recv = rt.alloc_ud();
        let recv = rt
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_CAP_RECV,
                cap_or_grant: CapId::BOOTSTRAP_ENDPOINT.raw(),
                user_data: ud_recv,
                args: [grant_id, seq_tok, 0, 0],
                ..Sqe::default()
            })
            .ok()?;
        if recv.result < 0 {
            return None;
        }
        let audio_ep_cap = CapId(recv.result as u32);
        let ud_ring = rt.alloc_ud();
        let ring = rt
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_RING_CREATE,
                flags: 0,
                cap_or_grant: audio_ep_cap.raw(),
                user_data: ud_ring,
                // role=1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
                args: [AUDIO_RING_VA, 1, 0, 0],
                ..Sqe::default()
            })
            .ok()?;
        if ring.result < 0 {
            return None;
        }
        let db_cap = CapId(ring.result as u32);
        let slab_slot = (ring.aux32 & 0xFFFF) as u16;
        let slab_gen = (ring.aux32 >> 16) as u16;
        let ring_len = (ring.aux64 & 0xFFFF_FFFF) as u32;
        let slot_size = (ring.aux64 >> 32) as u32;
        if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
            return None;
        }
        let prod = unsafe {
            RingProducer::new(
                NonNull::new(AUDIO_RING_VA as *mut ProducerControl)?,
                NonNull::new((AUDIO_RING_VA + PAGE_SIZE as u64) as *mut ConsumerControl)?,
                NonNull::new((AUDIO_RING_VA + 64) as *mut Sqe)?,
                ring_len,
                NonNull::new((AUDIO_RING_VA + PAGE_SIZE as u64 + 64) as *mut Cqe)?,
                ring_len,
            )
        };
        let slab = unsafe {
            SlabView::new(
                (AUDIO_RING_VA + (2 * PAGE_SIZE) as u64) as *mut u8,
                slab_slot,
                slab_gen,
                slot_size,
                DEFAULT_SLAB_SLOTS,
            )
        };
        Some(AudioServiceClient::new(prod, slab, db_cap))
    })
    .flatten()
}

#[cfg(not(test))]
fn print_streams(client: &mut AudioServiceClient) {
    let streams = cairn::__rt::with_runtime(|rt| client.list_streams(rt.sys).ok())
        .flatten()
        .unwrap_or_default();
    if streams.is_empty() {
        println!("(no active audio streams)");
        return;
    }
    println!("ID   DIR      RATE    CH  FMT    VOL   STATE   BUFFERED  LABEL");
    for s in streams {
        let dir = match s.dir {
            AudioStreamDir::Playback => "play",
            AudioStreamDir::Capture => "capture",
        };
        let state = if s.muted && s.paused {
            "MUTE+P"
        } else if s.muted {
            "MUTED"
        } else if s.paused {
            "PAUSED"
        } else {
            "ACTIVE"
        };
        println!(
            "#{:<3} {:<8} {:<7} {:<3} {:?}  {:>3}%  {:<6}  {:>8}  {}",
            s.id,
            dir,
            s.format.sample_rate,
            s.format.channels,
            s.format.sample_fmt,
            s.volume,
            state,
            s.buffered_frames,
            s.label,
        );
    }
}

#[cfg(not(test))]
#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let cmd = match parse_cmd(&arg_refs) {
        Ok(c) => c,
        Err(msg) => {
            println!("mixer: {msg}");
            return Ok(());
        }
    };

    if cmd == MixerCmd::Help {
        println!("{USAGE}");
        return Ok(());
    }

    let Some(mut client) = connect_audio() else {
        println!("mixer: audio-svc unavailable (run `audio info` in shell or launch `gmixer` on desktop)");
        return Ok(());
    };

    match cmd {
        MixerCmd::Help => {}
        MixerCmd::Status => {
            let info_opt = cairn::__rt::with_runtime(|rt| client.info(rt.sys).ok()).flatten();
            if let Some(info) = info_opt {
                let backend = if info.backend_kind == audio_backend::INTEL_HDA {
                    "intel-hda (48kHz S16LE stereo)"
                } else {
                    "software-mixer"
                };
                let iommu = match info.iommu_kind {
                    iommu_kind::ARM_SMMUV3 => "ARM SMMUv3",
                    iommu_kind::INTEL_VTD => "Intel VT-d",
                    iommu_kind::RISCV_IOMMU => "RISC-V IOMMU",
                    _ => "identity",
                };
                println!(
                    "master : {}%{} | backend: {backend} | iommu: {iommu} | streams: play={} capture={}",
                    info.master_volume,
                    if info.master_muted { " (muted)" } else { "" },
                    info.open_playback,
                    info.open_capture,
                );
            }
            print_streams(&mut client);
        }
        MixerCmd::MasterVol(v) => {
            let cur = cairn::__rt::with_runtime(|rt| client.get_mixer(rt.sys).ok()).flatten();
            let (cur_vol, muted) = cur.unwrap_or((80, false));
            let next = v.apply(cur_vol);
            let res = cairn::__rt::with_runtime(|rt| client.set_mixer(rt.sys, next, muted));
            if matches!(res, Some(Ok(()))) {
                println!(
                    "master volume: {next}%{}",
                    if muted { " (muted)" } else { "" }
                );
            } else {
                println!("mixer: failed to set master volume");
            }
        }
        MixerCmd::MasterMute(mute) => {
            let (vol, _) = cairn::__rt::with_runtime(|rt| client.get_mixer(rt.sys).ok())
                .flatten()
                .unwrap_or((80, false));
            let res = cairn::__rt::with_runtime(|rt| client.set_mixer(rt.sys, vol, mute));
            if matches!(res, Some(Ok(()))) {
                println!(
                    "master output {} (volume={vol}%)",
                    if mute { "muted" } else { "unmuted" }
                );
            } else {
                println!("mixer: failed to update mute state");
            }
        }
        MixerCmd::MasterToggle => {
            let (vol, muted) = cairn::__rt::with_runtime(|rt| client.get_mixer(rt.sys).ok())
                .flatten()
                .unwrap_or((80, false));
            let next_muted = !muted;
            let res = cairn::__rt::with_runtime(|rt| client.set_mixer(rt.sys, vol, next_muted));
            if matches!(res, Some(Ok(()))) {
                println!(
                    "master output {} (volume={vol}%)",
                    if next_muted { "muted" } else { "unmuted" }
                );
            } else {
                println!("mixer: failed to toggle mute state");
            }
        }
        MixerCmd::Streams => {
            print_streams(&mut client);
        }
        MixerCmd::Stream(sid, action) => {
            let sid: StreamId = sid;
            let (vol_opt, mute_opt, pause_opt) = match action {
                StreamAction::Vol(v) => {
                    let cur = cairn::__rt::with_runtime(|rt| client.list_streams(rt.sys).ok())
                        .flatten()
                        .and_then(|list| list.into_iter().find(|s| s.id == sid).map(|s| s.volume))
                        .unwrap_or(100);
                    (Some(v.apply(cur)), None, None)
                }
                StreamAction::Mute(m) => (None, Some(m), None),
                StreamAction::Pause(p) => (None, None, Some(p)),
            };
            let res = cairn::__rt::with_runtime(|rt| {
                client.control_stream(rt.sys, sid, vol_opt, mute_opt, pause_opt)
            });
            if matches!(res, Some(Ok(()))) {
                println!("stream #{sid} updated");
            } else {
                println!("mixer: failed to update stream #{sid}");
            }
        }
        MixerCmd::Chime => {
            let res = cairn::__rt::with_runtime(|rt| {
                client.play_tone(rt.sys, 523, 350, 85, audio_tone_kind::CHIME)
            });
            match res {
                Some(Ok(frames)) => println!("playing test chime ({frames} frames queued)"),
                _ => println!("mixer: failed to play chime"),
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_arg_parses_absolute_percent_and_deltas() {
        assert_eq!(VolumeArg::parse("75"), Some(VolumeArg::Absolute(75)));
        assert_eq!(VolumeArg::parse("120%"), Some(VolumeArg::Absolute(100)));
        assert_eq!(VolumeArg::parse("+10"), Some(VolumeArg::Delta(10)));
        assert_eq!(VolumeArg::parse("-15%"), Some(VolumeArg::Delta(-15)));
        assert_eq!(VolumeArg::parse("abc"), None);

        assert_eq!(VolumeArg::Delta(25).apply(90), 100);
        assert_eq!(VolumeArg::Delta(-50).apply(20), 0);
        assert_eq!(VolumeArg::Absolute(42).apply(80), 42);
    }

    #[test]
    fn cli_command_parser_handles_all_subcommands() {
        assert_eq!(parse_cmd(&[]), Ok(MixerCmd::Status));
        assert_eq!(parse_cmd(&["--help"]), Ok(MixerCmd::Help));
        assert_eq!(
            parse_cmd(&["vol", "85"]),
            Ok(MixerCmd::MasterVol(VolumeArg::Absolute(85)))
        );
        assert_eq!(
            parse_cmd(&["vol", "-5"]),
            Ok(MixerCmd::MasterVol(VolumeArg::Delta(-5)))
        );
        assert_eq!(parse_cmd(&["mute"]), Ok(MixerCmd::MasterMute(true)));
        assert_eq!(parse_cmd(&["unmute"]), Ok(MixerCmd::MasterMute(false)));
        assert_eq!(parse_cmd(&["toggle"]), Ok(MixerCmd::MasterToggle));
        assert_eq!(parse_cmd(&["streams"]), Ok(MixerCmd::Streams));
        assert_eq!(parse_cmd(&["chime"]), Ok(MixerCmd::Chime));
        assert_eq!(
            parse_cmd(&["stream", "#2", "vol", "+10"]),
            Ok(MixerCmd::Stream(2, StreamAction::Vol(VolumeArg::Delta(10))))
        );
        assert_eq!(
            parse_cmd(&["stream", "3", "pause"]),
            Ok(MixerCmd::Stream(3, StreamAction::Pause(true)))
        );
        assert!(parse_cmd(&["bogus"]).is_err());
    }
}
