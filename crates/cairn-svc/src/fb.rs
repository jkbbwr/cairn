//! Out-of-process VirtIO-GPU framebuffer & Capability Compositor SPSC service protocol
//! (`cairn.fb.v1`).
//!
//! Connects a client domain to an isolated out-of-process display compositor (`fb-svc`)
//! over a direct SPSC `RingProducer`/`RingConsumer` pair, shared `BufferSlab`,
//! `CapEndpoint` escrow channel (for zero-copy read-only `MemoryObject` surfaces), and
//! Dekker `Doorbell`/`ActiveBitmap` wakeup channel.

use cairn_abi::{CapId, RingProducer, Sqe, TrustTier, cap_rights, errno, opcode};
use cairn_rt::{SlabView, SystemRing, UserBootstrap, extract_grant_id};

use crate::rpc::RpcClient;
use crate::wire::{WireReader, WireWriter};

/// Protocol identifier registered with `broker-svc` and returned in `SVC_OP_DESCRIBE`.
pub const FB_SVC_PROTOCOL: &str = "cairn.fb.v1";

/// Completion marker emitted via `OP_NOP` by `fb-svc` after cleanly shutting down
/// its display backend and unmapping any IOMMU DMA regions on [`fb_op::SHUTDOWN`].
pub const FB_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_000C;

/// Default shared `BufferSlab` slot index used by synchronous [`FbServiceClient`] RPCs.
pub const DEFAULT_IO_SLOT_IDX: u32 = 0;

/// Shared `BufferSlab` slot index reserved for [`fb_op::POLL_INPUT`] packed event delivery.
pub const INPUT_IO_SLOT_IDX: u32 = 1;

/// Default byte offset within the shared `BufferSlab` slot for framebuffer transfers.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Wire size in bytes of an encoded [`FbInfo`] record (4 × `u32`).
pub const FB_INFO_SIZE: usize = 16;

/// Minimum wire header size in bytes of [`FbSurfaceCreateReq`]
/// (`width: u32`, `height: u32`, `trust_tier: u8`, `title_len: u16`).
pub const FB_SURFACE_CREATE_HDR_SIZE: usize = 11;

/// Maximum UTF-8 byte length of a window title in [`FbSurfaceCreateReq`].
pub const MAX_SURFACE_TITLE_LEN: usize = 64;

/// Maximum byte capacity of the compositor-owned capability clipboard (`4 KiB`).
pub const MAX_CLIPBOARD_BYTES: usize = 4096;

/// Maximum number of concurrent independent GUI client domains connected to `fb-svc`.
pub const MAX_FB_CLIENTS: usize = 32;

/// Wire size in bytes of a packed [`FbDomainRecord`] entry (`64` bytes).
pub const FB_DOMAIN_RECORD_SIZE: usize = 64;

/// Maximum UTF-8 byte length of a domain alias inside [`FbDomainRecord`].
pub const FB_DOMAIN_ALIAS_MAX: usize = 16;

/// Wire size in bytes of a packed [`FbInputEvent`] record returned by [`fb_op::POLL_INPUT`].
pub const FB_INPUT_EVENT_SIZE: usize = 16;

/// Pixel format identifier matching `VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM` (`2`).
pub const FB_FORMAT_BGRX8888: u32 = 2;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0xFB00_0000_0000_0000;

/// High-bit tag applied to internal `OP_CAP_SEND` `user_data` values submitted on the
/// client's `SystemRing` when attaching zero-copy `MemoryObject` surfaces.
const SYS_CAP_SEND_UD_TAG: u64 = 0xFB01_0000_0000_0000;

/// Wire opcodes for the Cairn out-of-process framebuffer & compositor service (`fb-svc`, `cairn.fb.v1`).
pub mod fb_op {
    /// Query display dimensions, stride, and pixel format.
    ///
    /// Server writes a 16-byte [`FbInfo`](super::FbInfo) into shared `BufferSlab`
    /// `(slab_slot, slab_gen, slot_idx, slab_offset)` and replies
    /// `Cqe::slab(ud, FB_INFO_SIZE as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const INFO: u16 = 1;

    /// Present accumulated dirty regions to the display backend (`TRANSFER_TO_HOST_2D` +
    /// `RESOURCE_FLUSH` on VirtIO-GPU, or no-op commit on software fallback).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const FLUSH: u16 = 5;

    /// Cleanly detach/unmap the display backend, reply `OK`, emit
    /// [`FB_SVC_SHUTDOWN_MARKER`](super::FB_SVC_SHUTDOWN_MARKER), and park cleanly.
    pub const SHUTDOWN: u16 = 6;

    /// Create a tiled compositor surface from [`FbSurfaceCreateReq`](super::FbSurfaceCreateReq)
    /// encoded in shared `BufferSlab` slot 0 (`(width, height, trust_tier, title: str16)`).
    ///
    /// Completion: `Cqe::slab(ud, surface_id as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const SURFACE_CREATE: u16 = 7;

    /// Attach a zero-copy read-only (`READ | MAP`) `MemoryObject` capability transferred
    /// via `OP_CAP_SEND` escrow:
    /// - `cap_or_grant`: escrow `grant_id` (`u32`) returned by `OP_CAP_SEND`
    /// - `args[0]`: `surface_id as u64`
    /// - `args[1]`: `pack_u32_pair(width, height)`
    /// - `args[2]`: `escrow_seq_token: u64`
    ///
    /// Compositor claims via `OP_CAP_RECV` and maps read-only via `OP_MEM_MAP(va=0)`.
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const SURFACE_ATTACH_MEM: u16 = 8;

    /// Present a dirty rectangle `(dirty_x, dirty_y, dirty_w, dirty_h)` from the surface's
    /// shared read-only `MemoryObject` inside its unspoofable `TrustTier` window frame and
    /// flush to the display backend:
    /// - `args[0]`: `surface_id as u64`
    /// - `args[1]`: `pack_u32_pair(dirty_x, dirty_y)`
    /// - `args[2]`: `pack_u32_pair(dirty_w, dirty_h)`
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const SURFACE_PRESENT: u16 = 9;

    /// Unmap the surface's `MemoryObject`, close its capability slot, and re-tile remaining
    /// surfaces:
    /// - `args[0]`: `surface_id as u64`
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const SURFACE_DESTROY: u16 = 10;

    /// Poll packed 16-byte [`FbInputEvent`](super::FbInputEvent) records into shared
    /// `BufferSlab` slot [`INPUT_IO_SLOT_IDX`](super::INPUT_IO_SLOT_IDX) (`1`), strictly
    /// gated to the currently focused surface:
    /// - `args[0]`: `surface_id as u64` (returns `0` bytes if `surface_id` is not focused)
    ///
    /// Completion: `Cqe::slab(ud, bytes_written as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const POLL_INPUT: u16 = 11;

    /// Switch compositor input focus to `args[0] as u32` (`surface_id`) and redraw chrome:
    /// - `args[0]`: `surface_id as u64`
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const SET_FOCUS: u16 = 12;

    /// Write up to [`MAX_CLIPBOARD_BYTES`](super::MAX_CLIPBOARD_BYTES) (`4096`) bytes from
    /// shared `BufferSlab` slot 0 into the compositor-owned capability clipboard:
    /// - `args[0]`: `surface_id as u64` (must be the currently focused surface)
    /// - `len`: payload byte length (`0..=4096`)
    ///
    /// Completion: `Cqe::slab(ud, OK, 0, slab_slot, slab_gen, slot_idx, 0)` or `ERR_PERM`.
    pub const CLIPBOARD_SET: u16 = 13;

    /// Read the compositor-owned capability clipboard into shared `BufferSlab` slot 0,
    /// strictly gated to the currently focused surface:
    /// - `args[0]`: `surface_id as u64` (returns `ERR_PERM` if not focused)
    /// - `len`: maximum destination capacity in bytes
    ///
    /// Completion: `Cqe::slab(ud, bytes_written as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const CLIPBOARD_GET: u16 = 14;

    /// Query the current compositor tile content dimensions `(content_w, content_h)` for
    /// `args[0] as u32` (`surface_id`):
    /// - `args[0]`: `surface_id as u64`
    ///
    /// Completion: `Cqe { result: OK, aux64: pack_u32_pair(content_w, content_h), .. }`.
    pub const SURFACE_RESIZE_INFO: u16 = 15;

    /// Toggle (or explicitly set) the compositor's right-hand live widget dashboard drawer:
    /// - `args[0]`: `0` = toggle, `1` = show, `2` = hide
    ///
    /// Completion: `Cqe::simple(ud, is_open as i64, 0)` (`1` = open, `0` = closed).
    pub const TOGGLE_DASHBOARD: u16 = 16;

    /// Supervisor-only: attach an independent GUI client SPSC channel (`OP_RING_CREATE`
    /// consumer end on a capability `CapEndpoint` transferred via `OP_CAP_SEND` escrow) into
    /// `fb-svc` client slot `args[0]` (`0..MAX_FB_CLIENTS`):
    /// - `cap_or_grant`: escrow `grant_id` (`u32`, non-zero) transferring the client `CapEndpoint`
    /// - `args[0]`: `client_slot` (`0..8`)
    /// - `args[1]`: `max_trust_tier` (`TrustTier as u8`, e.g. `User` or `System`)
    /// - `args[2]`: `escrow_seq_token: u64`
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` or `ERR_PERM`/`ERR_INVAL`/`ERR_BUSY`.
    pub const ATTACH_CLIENT: u16 = 17;

    /// Supervisor-only: detach GUI client slot `args[0]` (`0..MAX_FB_CLIENTS`), destroying
    /// any surfaces owned by that slot, re-tiling remaining windows, and unmapping its ring:
    /// - `args[0]`: `client_slot` (`0..8`)
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const DETACH_CLIENT: u16 = 18;

    /// Supervisor-only: pop the next pending GUI app launch request (`fb_spawn_app::*`)
    /// triggered by hotkeys (`Super+Enter`, `Super+T`, `Super+M`, `Super+C`), top-bar/drawer
    /// launcher pills (`[+ Term]`, `[+ Monitor]`, `[+ Clock]`), or client [`SPAWN_APP`] RPCs,
    /// and retrieve a bitmask of client slots whose windows were closed by compositor chrome
    /// (`[x]` / `Super+Q`):
    ///
    /// Completion: `Cqe { result: app_kind as i64, aux32: closed_client_mask, aux64: active_client_mask }`.
    pub const POLL_SPAWN_REQ: u16 = 19;

    /// Request the supervisor to spawn a new isolated native GUI application domain:
    /// - `args[0]`: `app_kind` (`fb_spawn_app::TERM`, `fb_spawn_app::MONITOR`, or `fb_spawn_app::CLOCK`)
    ///
    /// Blocked during `Ctrl+]` SAK mode (`ERR_PERM`).
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const SPAWN_APP: u16 = 20;

    /// Supervisor-only: publish packed [`FbDomainRecord`](super::FbDomainRecord) telemetry
    /// snapshots in shared `BufferSlab` slot 0 for authorized `System`-tier GUI monitors
    /// (`gtop`).
    ///
    /// Completion: `Cqe::slab(ud, OK, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const PUBLISH_DOMAINS: u16 = 21;

    /// Query the latest supervisor-published [`FbDomainRecord`](super::FbDomainRecord)
    /// telemetry records into shared `BufferSlab` slot 0. Strictly gated to channels with
    /// `max_trust_tier <= TrustTier::System` (`ERR_PERM` for `User`/`Untrusted` clients).
    ///
    /// Completion: `Cqe::slab(ud, bytes_written as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const QUERY_DOMAINS: u16 = 22;

    /// System-gated: inject a batch of packed 16-byte [`FbInputEvent`](super::FbInputEvent)
    /// records from an isolated input driver (`hid-svc`) in shared `BufferSlab` slot 0:
    /// - `args[0]`: `count: u32` (number of packed 16-byte events in the slab slice)
    /// - `len`: `count * FB_INPUT_EVENT_SIZE`
    ///
    /// Strictly gated to `TrustTier::System` / bootstrap supervisor channels (`ERR_PERM` for
    /// `User`/`Untrusted` clients). Every decoded event is fed directly into the compositor's
    /// input pipeline (cursor update, focus click, SAK `Ctrl+]` toggle, focused delivery).
    ///
    /// Completion: `Cqe::slab(ud, accepted_count as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const INJECT_INPUT: u16 = 23;

    /// Supervisor-only: publish the dynamic Start Menu / App Launcher catalog discovered from
    /// `cairn-store` (`ui=gui` binaries plus Dashboard toggle) in shared `BufferSlab` slot 0:
    /// - Wire format: `[count: u16][FbLauncherEntry...]` encoded via [`encode_fb_launcher_entries`](super::encode_fb_launcher_entries).
    ///
    /// Completion: `Cqe::slab(ud, count as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const PUBLISH_LAUNCHER: u16 = 24;

    /// Supervisor-only: paint a full-screen graphical **CAIRN TOPPLED** fatal diagnostic screen
    /// directly onto the active framebuffer, flush immediately to VirtIO-GPU, and freeze
    /// compositor redraws so the panic screen remains visible on screen.
    /// - Payload in shared `BufferSlab` slot 0: UTF-8 diagnostic lines separated by `\n`.
    ///
    /// Completion: `Cqe::slab(ud, OK, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const SHOW_TOPPLE: u16 = 25;

    /// Update the title bar text of an existing surface owned by the calling client:
    /// - `args[0]`: `surface_id`
    /// - Payload in shared `BufferSlab` slot 0: UTF-8 title bytes (truncated to 64 bytes).
    ///
    /// Completion: `Cqe::slab(ud, OK, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const SURFACE_SET_TITLE: u16 = 26;

    /// Supervisor-only: publish the current count of pending SAK Inbox permission requests
    /// (`args[0] = pending_count as u64`) so the compositor top bar lights up an amber
    /// `[SAK: N]` badge (clickable to enter SAK).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const PUBLISH_SAK_INBOX_COUNT: u16 = 27;

    /// Supervisor-only: post a transient desktop toast notification (`args[0] = accent_rgb`,
    /// slot 0 payload = `title: str16, body: str16`).
    ///
    /// Completion: `Cqe::slab(ud, OK, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const POST_TOAST: u16 = 28;

    /// Supervisor-only: read a chunk of the pending PNG screenshot captured by `Super+Shift+S`:
    /// - `args[0] = byte_offset`, `args[1] = max_len` (writes into slot 0).
    ///
    /// Completion: `Cqe::slab(ud, bytes_written as i64, 0, slab_slot, slab_gen, slot_idx, total_bytes)`.
    pub const READ_SCREENSHOT: u16 = 29;
}

/// Action discriminants for dynamic Start Menu entries published via [`fb_op::PUBLISH_LAUNCHER`].
pub mod fb_launcher_action {
    /// Spawn a GUI binary dynamically by UTF-8 name (`fb_spawn_app::BY_NAME`).
    pub const SPAWN_NAME: u8 = 1;
    /// Toggle the compositor's right-hand live System Dashboard drawer.
    pub const TOGGLE_DASHBOARD: u8 = 2;
}

/// Dynamic Start Menu / App Launcher entry published by `init` from `cairn-store` metadata.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FbLauncherEntry {
    /// Action discriminant (`fb_launcher_action::*`).
    pub action: u8,
    /// Optional RGB accent color (`0x00RRGGBB`); `0` lets the compositor pick a crisp default.
    pub accent_rgb: u32,
    /// Binary name to spawn (e.g. `"term"`, `"tracker"`), or empty for `TOGGLE_DASHBOARD`.
    pub name: alloc::string::String,
    /// User-visible title (e.g. `"MIDI Tracker"`).
    pub label: alloc::string::String,
    /// Short subtitle (e.g. `"4-ch synth & sequencer"`).
    pub desc: alloc::string::String,
    /// Compact 1-2 glyph badge (e.g. `">_"`, `"♪"`).
    pub icon: alloc::string::String,
}

/// Encodes a slice of [`FbLauncherEntry`] records into `dst`, returning the encoded byte length.
#[cfg(feature = "alloc")]
pub fn encode_fb_launcher_entries(entries: &[FbLauncherEntry], dst: &mut [u8]) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    let count = u16::try_from(entries.len()).ok()?;
    if !w.write_u16(count) {
        return None;
    }
    for e in entries {
        if !w.write_u8(e.action)
            || !w.write_u32(e.accent_rgb)
            || !w.write_str16(&e.name)
            || !w.write_str16(&e.label)
            || !w.write_str16(&e.desc)
            || !w.write_str16(&e.icon)
        {
            return None;
        }
    }
    Some(w.pos())
}

/// Decodes a packed [`fb_op::PUBLISH_LAUNCHER`] payload produced by [`encode_fb_launcher_entries`].
#[cfg(feature = "alloc")]
pub fn decode_fb_launcher_entries(src: &[u8]) -> Option<alloc::vec::Vec<FbLauncherEntry>> {
    if src.is_empty() {
        return Some(alloc::vec::Vec::new());
    }
    let mut r = WireReader::new(src);
    let count = r.read_u16()? as usize;
    let mut out = alloc::vec::Vec::with_capacity(count.min(32));
    for _ in 0..count {
        let action = r.read_u8()?;
        let accent_rgb = r.read_u32()?;
        let name = alloc::string::String::from(r.read_str16()?);
        let label = alloc::string::String::from(r.read_str16()?);
        let desc = alloc::string::String::from(r.read_str16()?);
        let icon = alloc::string::String::from(r.read_str16()?);
        out.push(FbLauncherEntry {
            action,
            accent_rgb,
            name,
            label,
            desc,
            icon,
        });
    }
    Some(out)
}

/// Application identifiers for [`fb_op::SPAWN_APP`] and [`fb_op::POLL_SPAWN_REQ`].
pub mod fb_spawn_app {
    /// No pending application spawn request.
    pub const NONE: u32 = 0;
    /// Spawn an independent graphical terminal emulator (`term`).
    pub const TERM: u32 = 1;
    /// Spawn an independent graphical live system monitor (`gtop`).
    pub const MONITOR: u32 = 2;
    /// Spawn an independent graphical analog/digital clock & stopwatch widget (`gclock`).
    pub const CLOCK: u32 = 3;
    /// Spawn an independent graphical 4-channel MIDI/chiptune tracker (`tracker`).
    pub const TRACKER: u32 = 4;
    /// Supervisor-only trusted-path SAK Admin Terminal (`term --sak` at `TrustTier::System`).
    pub const SAK_ADMIN: u32 = 5;
    /// Notification to `init` that `fb-svc` captured a PNG screenshot (`fb_op::READ_SCREENSHOT`).
    pub const SCREENSHOT: u32 = 6;
    /// Spawn a GUI application resolved dynamically by UTF-8 name in slab slot 0.
    pub const BY_NAME: u32 = 0xFFFF;
}

/// Event kind discriminants carried in [`FbInputEvent::kind`].
pub mod fb_input_kind {
    /// Keyboard event (`code` = evdev keycode, `ascii_or_btn` = ASCII byte or 0).
    pub const KEY: u8 = 1;
    /// Pointer motion event (`x`/`y` = window-local or relative coordinates, `fb_input_mod::ABS`).
    pub const POINTER_MOVE: u8 = 2;
    /// Pointer button event (`ascii_or_btn` = button index 0/1/2, `fb_input_mod::PRESSED`).
    pub const POINTER_BUTTON: u8 = 3;
    /// Trusted-path SAK toggle notification (`Ctrl+]`).
    pub const SAK_TOGGLE: u8 = 4;
    /// Compositor tile resize notification (`x` = `new_w`, `y` = `new_h` in pixels).
    pub const RESIZE: u8 = 5;
    /// Pointer scroll wheel event (`y` = vertical scroll delta; `y > 0` up, `y < 0` down).
    pub const POINTER_SCROLL: u8 = 6;
}

/// Alias for [`fb_input_kind::RESIZE`] (`kind = 5`, `x = new_w`, `y = new_h`).
pub const INPUT_EVENT_RESIZE: u8 = fb_input_kind::RESIZE;

/// Modifier and state bitflags carried in [`FbInputEvent::flags`].
pub mod fb_input_mod {
    pub const PRESSED: u8 = 1 << 0;
    pub const CTRL: u8 = 1 << 1;
    pub const SHIFT: u8 = 1 << 2;
    pub const ALT: u8 = 1 << 3;
    pub const ABS: u8 = 1 << 4;
}

/// Packs two `u32` values into a single `u64` SQE argument (`(hi << 32) | lo`).
#[inline]
pub const fn pack_u32_pair(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | (lo as u64)
}

/// Unpacks a `u64` SQE argument produced by [`pack_u32_pair`] into `(hi, lo)`.
#[inline]
pub const fn unpack_u32_pair(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, packed as u32)
}

/// Converts a raw wire byte (`0..=3`) into a [`TrustTier`], clamping unknown values to
/// [`TrustTier::Untrusted`] (fail-safe least privilege).
#[inline]
pub const fn trust_tier_from_u8(raw: u8) -> TrustTier {
    match raw {
        0 => TrustTier::Kernel,
        1 => TrustTier::System,
        2 => TrustTier::User,
        _ => TrustTier::Untrusted,
    }
}

/// Clamps a client-requested [`TrustTier`] so unprivileged clients can never spoof
/// [`TrustTier::Kernel`] or [`TrustTier::System`] chrome unless `allow_privileged` is
/// explicitly authorized by the compositor's trusted channel policy.
#[inline]
pub const fn clamp_client_trust_tier(requested: TrustTier, allow_privileged: bool) -> TrustTier {
    if allow_privileged {
        return requested;
    }
    match requested {
        TrustTier::Kernel | TrustTier::System => TrustTier::User,
        TrustTier::User => TrustTier::User,
        TrustTier::Untrusted => TrustTier::Untrusted,
    }
}

/// Display geometry and pixel format metadata returned by [`fb_op::INFO`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FbInfo {
    /// Visible width in pixels.
    pub width: u32,
    /// Visible height in pixels.
    pub height: u32,
    /// Row stride in pixels (`>= width`).
    pub stride: u32,
    /// Pixel format code (e.g. [`FB_FORMAT_BGRX8888`]).
    pub format: u32,
}

/// Wire payload for [`fb_op::SURFACE_CREATE`] requests stored in shared `BufferSlab` slot 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FbSurfaceCreateReq<'a> {
    pub width: u32,
    pub height: u32,
    pub trust_tier: u8,
    pub title: &'a str,
}

/// Fixed 16-byte packed input event returned in shared `BufferSlab` slot 1 by [`fb_op::POLL_INPUT`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FbInputEvent {
    /// Event kind (`fb_input_kind::*`).
    pub kind: u8,
    /// Modifier / button / coordinate flags (`fb_input_mod::*`).
    pub flags: u8,
    /// Translated ASCII byte (`0` if none) for `KEY`, or button index (`0`/`1`/`2`) for `POINTER_BUTTON`.
    pub ascii_or_btn: u8,
    /// Reserved for alignment/future flags.
    pub reserved: u8,
    /// Raw Linux evdev keycode for `KEY` events, or `0`.
    pub code: u32,
    /// Pointer X coordinate or relative delta for `POINTER_MOVE`, or `0`.
    pub x: i32,
    /// Pointer Y coordinate or relative delta for `POINTER_MOVE`, or `0`.
    pub y: i32,
}

impl FbInputEvent {
    /// Constructs a [`fb_input_kind::KEY`] wire event.
    #[inline]
    pub const fn key(
        code: u16,
        ascii: Option<u8>,
        pressed: bool,
        ctrl: bool,
        shift: bool,
        alt: bool,
    ) -> Self {
        let mut flags = 0u8;
        if pressed {
            flags |= fb_input_mod::PRESSED;
        }
        if ctrl {
            flags |= fb_input_mod::CTRL;
        }
        if shift {
            flags |= fb_input_mod::SHIFT;
        }
        if alt {
            flags |= fb_input_mod::ALT;
        }
        Self {
            kind: fb_input_kind::KEY,
            flags,
            ascii_or_btn: match ascii {
                Some(b) => b,
                None => 0,
            },
            reserved: 0,
            code: code as u32,
            x: 0,
            y: 0,
        }
    }

    /// Constructs a [`fb_input_kind::POINTER_MOVE`] wire event.
    #[inline]
    pub const fn pointer_move(x: i32, y: i32, abs: bool) -> Self {
        Self {
            kind: fb_input_kind::POINTER_MOVE,
            flags: if abs { fb_input_mod::ABS } else { 0 },
            ascii_or_btn: 0,
            reserved: 0,
            code: 0,
            x,
            y,
        }
    }

    /// Constructs a [`fb_input_kind::POINTER_BUTTON`] wire event.
    #[inline]
    pub const fn pointer_button(button: u8, pressed: bool) -> Self {
        Self::pointer_button_at(button, pressed, 0, 0)
    }

    /// Constructs a [`fb_input_kind::POINTER_BUTTON`] wire event carrying surface-local `(x, y)`.
    #[inline]
    pub const fn pointer_button_at(button: u8, pressed: bool, x: i32, y: i32) -> Self {
        Self {
            kind: fb_input_kind::POINTER_BUTTON,
            flags: if pressed { fb_input_mod::PRESSED } else { 0 },
            ascii_or_btn: button,
            reserved: 0,
            code: 0,
            x,
            y,
        }
    }

    /// Constructs a [`fb_input_kind::SAK_TOGGLE`] wire event.
    #[inline]
    pub const fn sak_toggle() -> Self {
        Self {
            kind: fb_input_kind::SAK_TOGGLE,
            flags: 0,
            ascii_or_btn: 0,
            reserved: 0,
            code: 0,
            x: 0,
            y: 0,
        }
    }

    /// Constructs a [`fb_input_kind::RESIZE`] wire event (`x = new_w`, `y = new_h`).
    #[inline]
    pub const fn resize(new_w: u32, new_h: u32) -> Self {
        Self {
            kind: fb_input_kind::RESIZE,
            flags: 0,
            ascii_or_btn: 0,
            reserved: 0,
            code: 0,
            x: new_w as i32,
            y: new_h as i32,
        }
    }

    /// Constructs a [`fb_input_kind::POINTER_SCROLL`] wire event (`y = dy`).
    #[inline]
    pub const fn pointer_scroll(dy: i32) -> Self {
        Self {
            kind: fb_input_kind::POINTER_SCROLL,
            flags: 0,
            ascii_or_btn: 0,
            reserved: 0,
            code: 0,
            x: 0,
            y: dy,
        }
    }

    /// `true` if `fb_input_mod::PRESSED` is set.
    #[inline]
    pub const fn pressed(&self) -> bool {
        (self.flags & fb_input_mod::PRESSED) != 0
    }

    /// `true` if `fb_input_mod::CTRL` is set.
    #[inline]
    pub const fn ctrl(&self) -> bool {
        (self.flags & fb_input_mod::CTRL) != 0
    }

    /// `true` if `fb_input_mod::SHIFT` is set.
    #[inline]
    pub const fn shift(&self) -> bool {
        (self.flags & fb_input_mod::SHIFT) != 0
    }

    /// `true` if `fb_input_mod::ALT` is set.
    #[inline]
    pub const fn alt(&self) -> bool {
        (self.flags & fb_input_mod::ALT) != 0
    }

    /// `true` if `fb_input_mod::ABS` is set.
    #[inline]
    pub const fn is_abs(&self) -> bool {
        (self.flags & fb_input_mod::ABS) != 0
    }

    /// Returns the translated ASCII byte if non-zero.
    #[inline]
    pub const fn ascii(&self) -> Option<u8> {
        if self.ascii_or_btn != 0 {
            Some(self.ascii_or_btn)
        } else {
            None
        }
    }
}

/// Encodes [`FbInfo`] into `dst` using [`WireWriter`], returning bytes written (`16`).
pub fn encode_fb_info(info: &FbInfo, dst: &mut [u8]) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u32(info.width)
        || !w.write_u32(info.height)
        || !w.write_u32(info.stride)
        || !w.write_u32(info.format)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes [`FbInfo`] from `src` using [`WireReader`].
pub fn decode_fb_info(src: &[u8]) -> Option<FbInfo> {
    let mut r = WireReader::new(src);
    Some(FbInfo {
        width: r.read_u32()?,
        height: r.read_u32()?,
        stride: r.read_u32()?,
        format: r.read_u32()?,
    })
}

/// Encodes [`FbSurfaceCreateReq`] into `dst` using [`WireWriter`], returning total bytes written.
pub fn encode_surface_create_req(req: &FbSurfaceCreateReq<'_>, dst: &mut [u8]) -> Option<usize> {
    if req.title.len() > MAX_SURFACE_TITLE_LEN {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_u32(req.width)
        || !w.write_u32(req.height)
        || !w.write_u8(req.trust_tier)
        || !w.write_str16(req.title)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes [`FbSurfaceCreateReq`] from `src` using [`WireReader`].
pub fn decode_surface_create_req(src: &[u8]) -> Option<FbSurfaceCreateReq<'_>> {
    let mut r = WireReader::new(src);
    let width = r.read_u32()?;
    let height = r.read_u32()?;
    let trust_tier = r.read_u8()?;
    let title = r.read_str16()?;
    if title.len() > MAX_SURFACE_TITLE_LEN {
        return None;
    }
    Some(FbSurfaceCreateReq {
        width,
        height,
        trust_tier,
        title,
    })
}

/// Encodes a single [`FbInputEvent`] into `dst` (16 bytes).
pub fn encode_fb_input_event(ev: &FbInputEvent, dst: &mut [u8]) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u8(ev.kind)
        || !w.write_u8(ev.flags)
        || !w.write_u8(ev.ascii_or_btn)
        || !w.write_u8(ev.reserved)
        || !w.write_u32(ev.code)
        || !w.write_u32(ev.x as u32)
        || !w.write_u32(ev.y as u32)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes a single 16-byte [`FbInputEvent`] from `src`.
pub fn decode_fb_input_event(src: &[u8]) -> Option<FbInputEvent> {
    let mut r = WireReader::new(src);
    Some(FbInputEvent {
        kind: r.read_u8()?,
        flags: r.read_u8()?,
        ascii_or_btn: r.read_u8()?,
        reserved: r.read_u8()?,
        code: r.read_u32()?,
        x: r.read_u32()? as i32,
        y: r.read_u32()? as i32,
    })
}

/// Encodes as many complete [`FbInputEvent`] records from `events` as fit into `dst`,
/// returning total bytes written (always a multiple of [`FB_INPUT_EVENT_SIZE`]).
pub fn encode_fb_input_events(events: &[FbInputEvent], dst: &mut [u8]) -> usize {
    let mut pos = 0usize;
    for ev in events {
        if pos + FB_INPUT_EVENT_SIZE > dst.len() {
            break;
        }
        if let Some(n) = encode_fb_input_event(ev, &mut dst[pos..pos + FB_INPUT_EVENT_SIZE]) {
            pos += n;
        } else {
            break;
        }
    }
    pos
}

/// Decodes packed 16-byte [`FbInputEvent`] records from `src` into `out`, returning the
/// number of events decoded.
pub fn decode_fb_input_events(src: &[u8], out: &mut [FbInputEvent]) -> usize {
    let max_events = (src.len() / FB_INPUT_EVENT_SIZE).min(out.len());
    let mut count = 0usize;
    while count < max_events {
        let off = count * FB_INPUT_EVENT_SIZE;
        let Some(ev) = decode_fb_input_event(&src[off..off + FB_INPUT_EVENT_SIZE]) else {
            break;
        };
        out[count] = ev;
        count += 1;
    }
    count
}

/// Result returned by [`FbServiceClient::poll_spawn_request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FbSpawnPoll {
    /// Next queued [`fb_spawn_app`] kind (`fb_spawn_app::NONE` if empty).
    pub app_kind: u32,
    /// Bitmask of client slots (`0..MAX_FB_CLIENTS`) whose windows were closed via chrome.
    pub closed_client_mask: u32,
    /// Bitmask of currently attached client slots (`0..MAX_FB_CLIENTS`).
    pub active_client_mask: u32,
    /// UTF-8 application name when `app_kind == fb_spawn_app::BY_NAME`.
    pub app_name: [u8; 48],
    pub app_name_len: u8,
}

impl Default for FbSpawnPoll {
    fn default() -> Self {
        Self {
            app_kind: 0,
            closed_client_mask: 0,
            active_client_mask: 0,
            app_name: [0u8; 48],
            app_name_len: 0,
        }
    }
}

impl FbSpawnPoll {
    #[inline]
    pub fn app_name_str(&self) -> &str {
        let n = (self.app_name_len as usize).min(self.app_name.len());
        core::str::from_utf8(&self.app_name[..n]).unwrap_or("")
    }
}

/// Fixed 64-byte supervisor-published domain telemetry snapshot carried over
/// [`fb_op::PUBLISH_DOMAINS`] and [`fb_op::QUERY_DOMAINS`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FbDomainRecord {
    pub domain_id: u32,
    pub trust_tier: u8,
    pub state: u8,
    pub alias_len: u8,
    pub flags: u8,
    pub sqes_processed: u64,
    pub faults_total: u64,
    pub quota_used: u64,
    pub quota_limit: u64,
    pub ring_enters: u64,
    pub alias: [u8; FB_DOMAIN_ALIAS_MAX],
}

impl FbDomainRecord {
    /// Creates an [`FbDomainRecord`] truncating `alias_str` to [`FB_DOMAIN_ALIAS_MAX`] bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        domain_id: u32,
        trust_tier: TrustTier,
        state: u8,
        tap_active: bool,
        sqes_processed: u64,
        faults_total: u64,
        quota_used: u64,
        quota_limit: u64,
        ring_enters: u64,
        alias_str: &str,
    ) -> Self {
        let mut alias = [0u8; FB_DOMAIN_ALIAS_MAX];
        let bytes = alias_str.as_bytes();
        let n = bytes.len().min(FB_DOMAIN_ALIAS_MAX);
        alias[..n].copy_from_slice(&bytes[..n]);
        Self {
            domain_id,
            trust_tier: trust_tier as u8,
            state,
            alias_len: n as u8,
            flags: u8::from(tap_active),
            sqes_processed,
            faults_total,
            quota_used,
            quota_limit,
            ring_enters,
            alias,
        }
    }

    /// Returns the UTF-8 alias slice.
    #[inline]
    pub fn alias_str(&self) -> &str {
        let len = (self.alias_len as usize).min(FB_DOMAIN_ALIAS_MAX);
        core::str::from_utf8(&self.alias[..len]).unwrap_or("?")
    }

    /// Returns the decoded [`TrustTier`].
    #[inline]
    pub const fn tier(&self) -> TrustTier {
        trust_tier_from_u8(self.trust_tier)
    }

    /// `true` if ring tap introspection is active on this domain.
    #[inline]
    pub const fn tap_active(&self) -> bool {
        (self.flags & 1) != 0
    }
}

/// Encodes a single [`FbDomainRecord`] into `dst` (`64` bytes).
pub fn encode_fb_domain_record(rec: &FbDomainRecord, dst: &mut [u8]) -> Option<usize> {
    if dst.len() < FB_DOMAIN_RECORD_SIZE {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_u32(rec.domain_id)
        || !w.write_u8(rec.trust_tier)
        || !w.write_u8(rec.state)
        || !w.write_u8(rec.alias_len.min(FB_DOMAIN_ALIAS_MAX as u8))
        || !w.write_u8(rec.flags)
        || !w.write_u64(rec.sqes_processed)
        || !w.write_u64(rec.faults_total)
        || !w.write_u64(rec.quota_used)
        || !w.write_u64(rec.quota_limit)
        || !w.write_u64(rec.ring_enters)
    {
        return None;
    }
    for &b in &rec.alias {
        if !w.write_u8(b) {
            return None;
        }
    }
    Some(w.finish())
}

/// Decodes a single 64-byte [`FbDomainRecord`] from `src`.
pub fn decode_fb_domain_record(src: &[u8]) -> Option<FbDomainRecord> {
    if src.len() < FB_DOMAIN_RECORD_SIZE {
        return None;
    }
    let mut r = WireReader::new(src);
    let domain_id = r.read_u32()?;
    let trust_tier = r.read_u8()?;
    let state = r.read_u8()?;
    let alias_len = r.read_u8()?.min(FB_DOMAIN_ALIAS_MAX as u8);
    let flags = r.read_u8()?;
    let sqes_processed = r.read_u64()?;
    let faults_total = r.read_u64()?;
    let quota_used = r.read_u64()?;
    let quota_limit = r.read_u64()?;
    let ring_enters = r.read_u64()?;
    let mut alias = [0u8; FB_DOMAIN_ALIAS_MAX];
    for b in &mut alias {
        *b = r.read_u8()?;
    }
    Some(FbDomainRecord {
        domain_id,
        trust_tier,
        state,
        alias_len,
        flags,
        sqes_processed,
        faults_total,
        quota_used,
        quota_limit,
        ring_enters,
        alias,
    })
}

/// Encodes as many complete [`FbDomainRecord`] entries as fit into `dst`, returning total
/// bytes written (always a multiple of [`FB_DOMAIN_RECORD_SIZE`]).
pub fn encode_fb_domain_records(records: &[FbDomainRecord], dst: &mut [u8]) -> usize {
    let mut pos = 0usize;
    for rec in records {
        if pos + FB_DOMAIN_RECORD_SIZE > dst.len() {
            break;
        }
        if let Some(n) = encode_fb_domain_record(rec, &mut dst[pos..pos + FB_DOMAIN_RECORD_SIZE]) {
            pos += n;
        } else {
            break;
        }
    }
    pos
}

/// Decodes packed 64-byte [`FbDomainRecord`] entries from `src` into `out`, returning the
/// number of records decoded.
pub fn decode_fb_domain_records(src: &[u8], out: &mut [FbDomainRecord]) -> usize {
    let max_recs = (src.len() / FB_DOMAIN_RECORD_SIZE).min(out.len());
    let mut count = 0usize;
    while count < max_recs {
        let off = count * FB_DOMAIN_RECORD_SIZE;
        let Some(rec) = decode_fb_domain_record(&src[off..off + FB_DOMAIN_RECORD_SIZE]) else {
            break;
        };
        out[count] = rec;
        count += 1;
    }
    count
}

/// Client handle for an out-of-process Cairn framebuffer & compositor daemon
/// (`fb-svc`, `cairn.fb.v1`).
pub struct FbServiceClient {
    rpc: RpcClient,
    endpoint: CapId,
}

impl FbServiceClient {
    /// Returns the shared `BufferSlab` backing this supervisor/client channel.
    #[inline]
    pub fn slab(&self) -> &SlabView {
        self.rpc.slab()
    }

    /// Creates a new [`FbServiceClient`] over an established peer SPSC ring, shared
    /// `BufferSlab`, and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
            endpoint: CapId::INVALID,
        }
    }

    /// Attaches a `CapEndpoint` capability used by [`Self::surface_attach_mem`] to transfer
    /// read-only `MemoryObject` surface capabilities to `fb-svc`.
    #[inline]
    pub const fn with_endpoint(mut self, endpoint: CapId) -> Self {
        self.endpoint = endpoint;
        self
    }

    /// Returns the configured `CapEndpoint` capability, or [`CapId::INVALID`] if unset.
    #[inline]
    pub const fn endpoint(&self) -> CapId {
        self.endpoint
    }

    /// Shared reference to the underlying [`RpcClient`].
    #[inline]
    pub const fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    /// Mutable reference to the underlying [`RpcClient`].
    #[inline]
    pub fn rpc_mut(&mut self) -> &mut RpcClient {
        &mut self.rpc
    }

    /// Constructs an [`FbServiceClient`] from a producer domain's [`UserBootstrap`] descriptor.
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and shared slab mappings in
    /// `boot` must be valid and properly aligned.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 1)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self {
            rpc,
            endpoint: CapId(boot.cap_endpoint_cap),
        })
    }

    /// Queries the display geometry, stride, and pixel format ([`fb_op::INFO`]).
    pub fn info(&mut self, sys: &mut SystemRing) -> Result<FbInfo, i64> {
        if self
            .rpc
            .slab()
            .validate_range(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                FB_INFO_SIZE as u32,
            )
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::INFO,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            FB_INFO_SIZE as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        if (cqe.result as usize) < FB_INFO_SIZE {
            return Err(errno::ERR_INVAL);
        }

        let mut buf = [0u8; FB_INFO_SIZE];
        if !self
            .rpc
            .slab()
            .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        decode_fb_info(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Flushes accumulated dirty rectangles to the display output via [`fb_op::FLUSH`].
    pub fn flush(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::FLUSH,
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

    /// Creates a new tiled compositor surface via [`fb_op::SURFACE_CREATE`], returning its
    /// compositor-assigned `surface_id`.
    pub fn surface_create(
        &mut self,
        sys: &mut SystemRing,
        width: u32,
        height: u32,
        trust_tier: TrustTier,
        title: &str,
    ) -> Result<u32, i64> {
        if title.len() > MAX_SURFACE_TITLE_LEN {
            return Err(errno::ERR_INVAL);
        }
        let needed = FB_SURFACE_CREATE_HDR_SIZE
            .checked_add(title.len())
            .ok_or(errno::ERR_INVAL)?;
        let slot_size = self.rpc.slab().slot_size() as usize;
        if needed > slot_size {
            return Err(errno::ERR_INVAL);
        }

        let req = FbSurfaceCreateReq {
            width,
            height,
            trust_tier: trust_tier as u8,
            title,
        };
        let encoded_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, needed as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_surface_create_req(&req, dst).ok_or(errno::ERR_INVAL)?
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::SURFACE_CREATE,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            encoded_len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(cqe.result as u32)
    }

    /// Sends [`fb_op::SURFACE_ATTACH_MEM`] referencing an already-escrowed `grant_id` and
    /// `escrow_seq_token`.
    pub fn surface_attach_mem_grant(
        &mut self,
        sys: &mut SystemRing,
        surface_id: u32,
        width: u32,
        height: u32,
        grant_id: u32,
        escrow_seq_token: u64,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::SURFACE_ATTACH_MEM,
                cap_or_grant: grant_id,
                user_data: ud,
                args: [
                    surface_id as u64,
                    pack_u32_pair(width, height),
                    escrow_seq_token,
                    0,
                ],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Transfers `mem_cap` attenuated strictly to `READ | MAP` via `OP_CAP_SEND` on
    /// `self.endpoint` and attaches it zero-copy to `surface_id` via [`fb_op::SURFACE_ATTACH_MEM`].
    pub fn surface_attach_mem(
        &mut self,
        sys: &mut SystemRing,
        surface_id: u32,
        width: u32,
        height: u32,
        mem_cap: CapId,
        escrow_seq_token: u64,
    ) -> Result<(), i64> {
        if self.endpoint == CapId::INVALID {
            return Err(errno::ERR_BADCAP);
        }
        let send_ud = SYS_CAP_SEND_UD_TAG | self.rpc.next_user_data();
        let send_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: self.endpoint.raw(),
            user_data: send_ud,
            args: [
                mem_cap.raw() as u64,
                (cap_rights::READ | cap_rights::MAP) as u64,
                escrow_seq_token,
                0,
            ],
            ..Sqe::default()
        })?;
        let grant_id = extract_grant_id(&send_cqe)?;
        self.surface_attach_mem_grant(
            sys,
            surface_id,
            width,
            height,
            grant_id,
            escrow_seq_token,
        )
    }

    /// Presents a dirty rectangle `(dirty_x, dirty_y, dirty_w, dirty_h)` from the surface's
    /// attached read-only `MemoryObject` via [`fb_op::SURFACE_PRESENT`].
    pub fn surface_present(
        &mut self,
        sys: &mut SystemRing,
        surface_id: u32,
        dirty_x: u32,
        dirty_y: u32,
        dirty_w: u32,
        dirty_h: u32,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::SURFACE_PRESENT,
                user_data: ud,
                args: [
                    surface_id as u64,
                    pack_u32_pair(dirty_x, dirty_y),
                    pack_u32_pair(dirty_w, dirty_h),
                    0,
                ],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Destroys `surface_id`, instructing `fb-svc` to unmap and close its `MemoryObject` cap
    /// via [`fb_op::SURFACE_DESTROY`].
    pub fn surface_destroy(&mut self, sys: &mut SystemRing, surface_id: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::SURFACE_DESTROY,
                user_data: ud,
                args: [surface_id as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Polls pending input events for `surface_id` into `out` via [`fb_op::POLL_INPUT`] over
    /// shared `BufferSlab` slot [`INPUT_IO_SLOT_IDX`] (`1`).
    ///
    /// Returns the number of decoded [`FbInputEvent`] records (`0` when `surface_id` is not
    /// focused or no events are queued).
    pub fn poll_input(
        &mut self,
        sys: &mut SystemRing,
        surface_id: u32,
        out: &mut [FbInputEvent],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let slot_size = self.rpc.slab().slot_size() as usize;
        let max_bytes = (out.len().saturating_mul(FB_INPUT_EVENT_SIZE)).min(slot_size);
        let req_bytes = (max_bytes / FB_INPUT_EVENT_SIZE) * FB_INPUT_EVENT_SIZE;
        if req_bytes == 0
            || self
                .rpc
                .slab()
                .validate_range(INPUT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_bytes as u32)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::POLL_INPUT,
            ud,
            INPUT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_bytes as u32,
            [surface_id as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, INPUT_IO_SLOT_IDX)?;

        let written = (cqe.result as usize).min(req_bytes);
        if written == 0 {
            return Ok(0);
        }
        let src = self
            .rpc
            .slab()
            .slot_slice(INPUT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, written as u32)
            .ok_or(errno::ERR_INVAL)?;
        Ok(decode_fb_input_events(src, out))
    }

    /// Switches compositor focus to `surface_id` via [`fb_op::SET_FOCUS`].
    pub fn set_focus(&mut self, sys: &mut SystemRing, surface_id: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::SET_FOCUS,
                user_data: ud,
                args: [surface_id as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Writes `data` (up to [`MAX_CLIPBOARD_BYTES`]) to the compositor-owned capability
    /// clipboard via [`fb_op::CLIPBOARD_SET`]. Only permitted when `surface_id` is focused.
    pub fn clipboard_set(
        &mut self,
        sys: &mut SystemRing,
        surface_id: u32,
        data: &[u8],
    ) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        if data.len() > MAX_CLIPBOARD_BYTES || data.len() > slot_size {
            return Err(errno::ERR_INVAL);
        }
        if !data.is_empty() {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, data.len() as u32)
                .ok_or(errno::ERR_INVAL)?;
            dst.copy_from_slice(data);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::CLIPBOARD_SET,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            data.len() as u32,
            [surface_id as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(())
    }

    /// Reads the compositor-owned capability clipboard into `out` via [`fb_op::CLIPBOARD_GET`],
    /// returning the number of bytes read. Strictly gated to the focused `surface_id`.
    pub fn clipboard_get(
        &mut self,
        sys: &mut SystemRing,
        surface_id: u32,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let slot_size = self.rpc.slab().slot_size() as usize;
        let req_len = out.len().min(MAX_CLIPBOARD_BYTES).min(slot_size);
        if req_len == 0
            || self
                .rpc
                .slab()
                .validate_range(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len as u32)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::CLIPBOARD_GET,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len as u32,
            [surface_id as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        let n = (cqe.result as usize).min(req_len);
        if n > 0
            && !self
                .rpc
                .slab()
                .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Queries the current compositor tile content dimensions `(content_w, content_h)` for
    /// `surface_id` via [`fb_op::SURFACE_RESIZE_INFO`].
    pub fn surface_resize_info(
        &mut self,
        sys: &mut SystemRing,
        surface_id: u32,
    ) -> Result<(u32, u32), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::SURFACE_RESIZE_INFO,
                user_data: ud,
                args: [surface_id as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(unpack_u32_pair(cqe.aux64))
        }
    }

    /// Toggles the compositor's right-hand live widget dashboard drawer via
    /// [`fb_op::TOGGLE_DASHBOARD`], returning `true` if the drawer is now open.
    pub fn toggle_dashboard(&mut self, sys: &mut SystemRing) -> Result<bool, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::TOGGLE_DASHBOARD,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result != 0)
        }
    }

    /// Supervisor-only: attaches an independent GUI client `CapEndpoint` already staged via
    /// `OP_CAP_SEND` (`grant_id`, `escrow_seq_token`) into `fb-svc` client slot `client_slot`
    /// (`0..MAX_FB_CLIENTS`) with ceiling `max_trust_tier`.
    pub fn attach_client_grant(
        &mut self,
        sys: &mut SystemRing,
        client_slot: usize,
        grant_id: u32,
        escrow_seq_token: u64,
        max_trust_tier: TrustTier,
    ) -> Result<(), i64> {
        if client_slot >= MAX_FB_CLIENTS || grant_id == 0 {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::ATTACH_CLIENT,
                cap_or_grant: grant_id,
                user_data: ud,
                args: [
                    client_slot as u64,
                    max_trust_tier as u64,
                    escrow_seq_token,
                    0,
                ],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Supervisor-only: transfers `client_endpoint_cap` via `OP_CAP_SEND` on `self.endpoint`
    /// and attaches it to `fb-svc` client slot `client_slot` (`0..MAX_FB_CLIENTS`) with ceiling
    /// `max_trust_tier`.
    pub fn attach_client(
        &mut self,
        sys: &mut SystemRing,
        client_slot: usize,
        client_endpoint_cap: CapId,
        max_trust_tier: TrustTier,
    ) -> Result<(), i64> {
        if client_slot >= MAX_FB_CLIENTS {
            return Err(errno::ERR_INVAL);
        }
        if self.endpoint == CapId::INVALID || client_endpoint_cap == CapId::INVALID {
            return Err(errno::ERR_BADCAP);
        }
        let seq_token = self.rpc.next_user_data();
        let send_ud = SYS_CAP_SEND_UD_TAG | seq_token;
        let send_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: self.endpoint.raw(),
            user_data: send_ud,
            args: [
                client_endpoint_cap.raw() as u64,
                (cap_rights::READ | cap_rights::WRITE | cap_rights::MAP | cap_rights::GRANT) as u64,
                seq_token,
                0,
            ],
            ..Sqe::default()
        })?;
        let grant_id = extract_grant_id(&send_cqe)?;
        let res = self.attach_client_grant(sys, client_slot, grant_id, seq_token, max_trust_tier);
        if res.is_err() {
            let cancel_ud = SYS_CAP_SEND_UD_TAG | self.rpc.next_user_data();
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CANCEL_GRANT,
                cap_or_grant: grant_id,
                user_data: cancel_ud,
                ..Sqe::default()
            });
        }
        res
    }

    /// Supervisor-only: detaches GUI client slot `client_slot` (`0..MAX_FB_CLIENTS`),
    /// destroying any surfaces owned by that slot and freeing its ring mapping.
    pub fn detach_client(
        &mut self,
        sys: &mut SystemRing,
        client_slot: usize,
    ) -> Result<(), i64> {
        if client_slot >= MAX_FB_CLIENTS {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::DETACH_CLIENT,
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

    /// Supervisor-only: polls the next queued GUI application launch request and bitmask of
    /// compositor-closed client slots via [`fb_op::POLL_SPAWN_REQ`].
    pub fn poll_spawn_request(&mut self, sys: &mut SystemRing) -> Result<FbSpawnPoll, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::POLL_SPAWN_REQ,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            let app_kind = cqe.result as u32;
            let name_len = ((cqe.aux64 >> 32) as usize).min(48);
            let mut app_name = [0u8; 48];
            let mut actual_len = 0u8;
            if app_kind == fb_spawn_app::BY_NAME && name_len > 0 {
                if self
                    .rpc
                    .slab()
                    .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut app_name[..name_len])
                {
                    actual_len = name_len as u8;
                }
            }
            Ok(FbSpawnPoll {
                app_kind,
                closed_client_mask: cqe.aux32,
                active_client_mask: (cqe.aux64 & 0xFFFF_FFFF) as u32,
                app_name,
                app_name_len: actual_len,
            })
        }
    }

    /// Requests the supervisor to launch a new isolated GUI application domain
    /// (`fb_spawn_app::TERM` or `fb_spawn_app::MONITOR`) via [`fb_op::SPAWN_APP`].
    pub fn request_spawn_app(&mut self, sys: &mut SystemRing, app_kind: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::SPAWN_APP,
                user_data: ud,
                args: [app_kind as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Requests the supervisor to launch any GUI application by UTF-8 name (`fb_spawn_app::BY_NAME`),
    /// resolved dynamically by `init` against `cairn-store` / initrd metadata.
    pub fn request_spawn_named(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 48 {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, bytes)
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::SPAWN_APP,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            bytes.len() as u32,
            [fb_spawn_app::BY_NAME as u64, bytes.len() as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Supervisor-only: publishes dynamic Start Menu / App Launcher entries discovered from
    /// `cairn-store` (`ui=gui`) via [`fb_op::PUBLISH_LAUNCHER`].
    #[cfg(feature = "alloc")]
    pub fn publish_launcher(
        &mut self,
        sys: &mut SystemRing,
        entries: &[FbLauncherEntry],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let encoded_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_fb_launcher_entries(entries, dst).ok_or(errno::ERR_OVERFLOW)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::PUBLISH_LAUNCHER,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            encoded_len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(cqe.result as usize)
    }

    /// Supervisor-only: renders a full-screen graphical **CAIRN TOPPLED** diagnostic screen
    /// directly onto the live display and freezes further compositor updates.
    pub fn show_topple(&mut self, sys: &mut SystemRing, message: &str) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let bytes = message.as_bytes();
        let send_len = bytes.len().min(slot_size);
        if send_len > 0
            && !self
                .rpc
                .slab_mut()
                .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &bytes[..send_len])
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::SHOW_TOPPLE,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            send_len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(())
    }

    /// Updates the title bar text of surface `surface_id` via [`fb_op::SURFACE_SET_TITLE`].
    pub fn surface_set_title(
        &mut self,
        sys: &mut SystemRing,
        surface_id: u32,
        title: &str,
    ) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let max_len = MAX_SURFACE_TITLE_LEN.min(slot_size);
        let bytes = title.as_bytes();
        let mut send_len = bytes.len().min(max_len);
        while send_len > 0 && !title.is_char_boundary(send_len) {
            send_len -= 1;
        }
        if send_len > 0
            && !self.rpc.slab_mut().write_from(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                &bytes[..send_len],
            )
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::SURFACE_SET_TITLE,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            send_len as u32,
            [surface_id as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(())
    }

    /// Supervisor-only: publishes the current pending SAK Inbox count so the top bar
    /// displays an unspoofable amber `[SAK: N]` pill (`fb_op::PUBLISH_SAK_INBOX_COUNT`).
    pub fn publish_sak_inbox_count(
        &mut self,
        sys: &mut SystemRing,
        pending_count: u32,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::PUBLISH_SAK_INBOX_COUNT,
                user_data: ud,
                args: [pending_count as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Supervisor-only: pushes a transient desktop toast notification (`fb_op::POST_TOAST`).
    #[cfg(feature = "alloc")]
    pub fn post_toast(
        &mut self,
        sys: &mut SystemRing,
        title: &str,
        body: &str,
        accent_rgb: u32,
    ) -> Result<(), i64> {
        let mut buf = [0u8; 512];
        let mut w = WireWriter::new(&mut buf);
        if !w.write_str16(title) || !w.write_str16(body) {
            return Err(errno::ERR_INVAL);
        }
        let len = w.finish();
        if !self.rpc.slab_mut().write_from(
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            &buf[..len],
        ) {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::POST_TOAST,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [accent_rgb as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(())
    }

    /// Supervisor-only: drains the pending PNG screenshot captured by `Super+Shift+S`
    /// in slab-sized chunks via [`fb_op::READ_SCREENSHOT`].
    #[cfg(feature = "alloc")]
    pub fn read_screenshot(&mut self, sys: &mut SystemRing) -> Result<alloc::vec::Vec<u8>, i64> {
        let chunk_max = self.rpc.slab().slot_size() as usize;
        if chunk_max == 0 {
            return Err(errno::ERR_INVAL);
        }
        let mut out = alloc::vec::Vec::new();
        let mut offset: usize = 0;
        let mut tmp = alloc::vec![0u8; chunk_max];
        loop {
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                fb_op::READ_SCREENSHOT,
                ud,
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                chunk_max as u32,
                [offset as u64, chunk_max as u64, 0, 0],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
            let got = (cqe.result as usize).min(chunk_max);
            let total = cqe.slab_extra() as usize;
            if total == 0 {
                return Err(errno::ERR_INVAL);
            }
            if out.capacity() < total {
                out.reserve(total - out.len());
            }
            if got > 0 {
                if !self.rpc.slab().read_into(
                    DEFAULT_IO_SLOT_IDX,
                    DEFAULT_IO_SLAB_OFFSET,
                    &mut tmp[..got],
                ) {
                    return Err(errno::ERR_INVAL);
                }
                out.extend_from_slice(&tmp[..got]);
                offset += got;
            }
            if offset >= total || got == 0 {
                break;
            }
        }
        Ok(out)
    }

    /// Supervisor-only: publishes domain telemetry snapshots in shared `BufferSlab` slot 0
    /// via [`fb_op::PUBLISH_DOMAINS`].
    pub fn publish_domains(
        &mut self,
        sys: &mut SystemRing,
        records: &[FbDomainRecord],
    ) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let encoded_len = if records.is_empty() {
            0
        } else {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_fb_domain_records(records, dst)
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::PUBLISH_DOMAINS,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            encoded_len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(())
    }

    /// Queries the latest supervisor-published domain telemetry records into `out` via
    /// [`fb_op::QUERY_DOMAINS`], returning the number of decoded records.
    pub fn query_domains(
        &mut self,
        sys: &mut SystemRing,
        out: &mut [FbDomainRecord],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let slot_size = self.rpc.slab().slot_size() as usize;
        let max_bytes = (out.len().saturating_mul(FB_DOMAIN_RECORD_SIZE)).min(slot_size);
        let req_bytes = (max_bytes / FB_DOMAIN_RECORD_SIZE) * FB_DOMAIN_RECORD_SIZE;
        if req_bytes == 0
            || self
                .rpc
                .slab()
                .validate_range(
                    DEFAULT_IO_SLOT_IDX,
                    DEFAULT_IO_SLAB_OFFSET,
                    req_bytes as u32,
                )
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::QUERY_DOMAINS,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_bytes as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        let written = (cqe.result as usize).min(req_bytes);
        if written == 0 {
            return Ok(0);
        }
        let src = self
            .rpc
            .slab()
            .slot_slice(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, written as u32)
            .ok_or(errno::ERR_INVAL)?;
        Ok(decode_fb_domain_records(src, out))
    }

    /// System-gated: injects a batch of packed 16-byte [`FbInputEvent`] records into
    /// `fb-svc`'s live compositor input pipeline via [`fb_op::INJECT_INPUT`] over shared
    /// `BufferSlab` slot 0, chunking automatically if `events` exceeds one slab slot.
    ///
    /// Returns the total number of events accepted by `fb-svc`.
    pub fn inject_input(
        &mut self,
        sys: &mut SystemRing,
        events: &[FbInputEvent],
    ) -> Result<u32, i64> {
        if events.is_empty() {
            return Ok(0);
        }
        let slot_size = self.rpc.slab().slot_size() as usize;
        let max_per_batch = slot_size / FB_INPUT_EVENT_SIZE;
        if max_per_batch == 0 {
            return Err(errno::ERR_INVAL);
        }

        let mut total_accepted: u32 = 0;
        for chunk in events.chunks(max_per_batch) {
            let chunk_bytes = chunk.len() * FB_INPUT_EVENT_SIZE;
            let encoded_len = {
                let dst = self
                    .rpc
                    .slab_mut()
                    .slot_slice_mut(
                        DEFAULT_IO_SLOT_IDX,
                        DEFAULT_IO_SLAB_OFFSET,
                        chunk_bytes as u32,
                    )
                    .ok_or(errno::ERR_INVAL)?;
                encode_fb_input_events(chunk, dst)
            };
            let count = (encoded_len / FB_INPUT_EVENT_SIZE) as u32;
            if count == 0 {
                return Err(errno::ERR_INVAL);
            }

            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                fb_op::INJECT_INPUT,
                ud,
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                encoded_len as u32,
                [count as u64, 0, 0, 0],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
            total_accepted = total_accepted.saturating_add(cqe.result as u32);
        }
        Ok(total_accepted)
    }

    /// Queries the service's universal self-description (`SVC_OP_DESCRIBE`) into `out`,
    /// returning the number of UTF-8 bytes written.
    pub fn describe(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, DEFAULT_IO_SLOT_IDX, out)
    }

    /// Cleanly shuts down `fb-svc`, unmapping any VirtIO-GPU IOMMU regions.
    pub fn shutdown_service(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::SHUTDOWN,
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
    use crate::rpc::{DEFAULT_MAX_BATCH, RpcServer, ServerAction};
    use cairn_abi::{ActiveBitmap, ConsumerControl, Cqe, ProducerControl, RingConsumer};
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::string::String;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 5;
    const SLAB_GEN: u16 = 3;
    const SLAB_SLOT_SIZE: u32 = 512;
    const SLAB_SLOT_COUNT: u32 = 4;

    struct RingBacking {
        prod: *mut ProducerControl,
        cons: *mut ConsumerControl,
        sq: Box<[Sqe]>,
        cq: Box<[Cqe]>,
    }

    impl RingBacking {
        fn new() -> Self {
            Self {
                prod: Box::into_raw(Box::new(ProducerControl::new())),
                cons: Box::into_raw(Box::new(ConsumerControl::new())),
                sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
                cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            let prod_nn = NonNull::new(self.prod).unwrap();
            let cons_nn = NonNull::new(self.cons).unwrap();
            let sq_nn = NonNull::new(self.sq.as_mut_ptr()).unwrap();
            let cq_nn = NonNull::new(self.cq.as_mut_ptr()).unwrap();
            unsafe {
                (
                    RingProducer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                    RingConsumer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                )
            }
        }
    }

    impl Drop for RingBacking {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.prod));
                drop(Box::from_raw(self.cons));
            }
        }
    }

    #[test]
    fn fb_wire_codecs_roundtrip_and_bounds() {
        let info = FbInfo {
            width: 1280,
            height: 800,
            stride: 1280,
            format: FB_FORMAT_BGRX8888,
        };
        let mut buf = [0u8; 128];
        assert_eq!(encode_fb_info(&info, &mut buf[..15]), None);
        assert_eq!(encode_fb_info(&info, &mut buf), Some(FB_INFO_SIZE));
        assert_eq!(decode_fb_info(&buf[..FB_INFO_SIZE]), Some(info));
        assert_eq!(decode_fb_info(&buf[..8]), None);
        assert_eq!(unpack_u32_pair(pack_u32_pair(10, 20)), (10, 20));

        // SurfaceCreateReq codec.
        let create = FbSurfaceCreateReq {
            width: 640,
            height: 400,
            trust_tier: TrustTier::User as u8,
            title: "term-0",
        };
        let cn = encode_surface_create_req(&create, &mut buf).expect("encode surface_create");
        assert_eq!(cn, FB_SURFACE_CREATE_HDR_SIZE + create.title.len());
        assert_eq!(decode_surface_create_req(&buf[..cn]), Some(create));
        assert_eq!(decode_surface_create_req(&buf[..cn - 1]), None);
        assert_eq!(trust_tier_from_u8(0), TrustTier::Kernel);
        assert_eq!(trust_tier_from_u8(1), TrustTier::System);
        assert_eq!(trust_tier_from_u8(2), TrustTier::User);
        assert_eq!(trust_tier_from_u8(3), TrustTier::Untrusted);
        assert_eq!(trust_tier_from_u8(99), TrustTier::Untrusted);
        assert_eq!(clamp_client_trust_tier(TrustTier::Kernel, false), TrustTier::User);
        assert_eq!(clamp_client_trust_tier(TrustTier::System, false), TrustTier::User);
        assert_eq!(clamp_client_trust_tier(TrustTier::User, false), TrustTier::User);
        assert_eq!(
            clamp_client_trust_tier(TrustTier::Untrusted, false),
            TrustTier::Untrusted
        );
        assert_eq!(clamp_client_trust_tier(TrustTier::Kernel, true), TrustTier::Kernel);
        assert_eq!(clamp_client_trust_tier(TrustTier::System, true), TrustTier::System);

        // FbInputEvent single & packed batch codecs (including RESIZE).
        let events = [
            FbInputEvent::key(30, Some(b'A'), true, false, true, false),
            FbInputEvent::pointer_move(-12, 34, false),
            FbInputEvent::pointer_button(0, true),
            FbInputEvent::sak_toggle(),
            FbInputEvent::resize(800, 480),
        ];
        assert!(events[0].pressed());
        assert!(events[0].shift());
        assert!(!events[0].ctrl());
        assert_eq!(events[0].ascii(), Some(b'A'));
        assert!(!events[1].is_abs());
        assert_eq!(events[4].kind, INPUT_EVENT_RESIZE);
        assert_eq!((events[4].x, events[4].y), (800, 480));

        let written = encode_fb_input_events(&events, &mut buf);
        assert_eq!(written, events.len() * FB_INPUT_EVENT_SIZE);
        let mut decoded = [FbInputEvent::default(); 5];
        assert_eq!(decode_fb_input_events(&buf[..written], &mut decoded), 5);
        assert_eq!(decoded, events);
        assert_eq!(encode_fb_input_event(&events[0], &mut buf[..15]), None);
        assert_eq!(decode_fb_input_event(&buf[..15]), None);
    }

    #[test]
    fn fb_service_client_server_roundtrip() {
        let mut client_sys_backing = RingBacking::new();
        let (client_sys_prod, mut _client_sys_cons) = client_sys_backing.split();
        let mut client_sys = SystemRing::new(client_sys_prod);

        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, mut _srv_sys_cons) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        #[derive(Default)]
        struct MockFbLog {
            flushes: u32,
            surfaces: Vec<(u32, u32, u32, u8, String)>,
            attaches: Vec<(u32, u32, u32, u32, u64)>,
            presents: Vec<(u32, u32, u32, u32, u32)>,
            destroys: Vec<u32>,
            focus_changes: Vec<u32>,
        }

        struct MockServerState {
            info: FbInfo,
            next_surface_id: u32,
            focused_surface: u32,
            queued_input: Vec<FbInputEvent>,
            clipboard: Vec<u8>,
            dashboard_open: bool,
        }

        let log = Arc::new(Mutex::new(MockFbLog::default()));
        let log_srv = Arc::clone(&log);

        let server_thread = thread::spawn(move || {
            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let bitmap = ActiveBitmap::new();
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId::INVALID, 1);
            let mut st = MockServerState {
                info: FbInfo {
                    width: 800,
                    height: 600,
                    stride: 800,
                    format: FB_FORMAT_BGRX8888,
                },
                next_surface_id: 1,
                focused_surface: 0,
                queued_input: vec![
                    FbInputEvent::key(16, Some(b'q'), true, false, false, false),
                    FbInputEvent::pointer_move(40, 20, true),
                ],
                clipboard: Vec::new(),
                dashboard_open: false,
            };

            server.run_loop::<DEFAULT_MAX_BATCH, MockServerState>(
                &mut srv_sys,
                &bitmap,
                &mut st,
                |_st, _idx| {},
                |_st, _sys| {},
                |sqe, slab, inflight| match sqe.opcode {
                    fb_op::INFO => {
                        if (sqe.len as usize) < FB_INFO_SIZE {
                            errno::ERR_INVAL
                        } else {
                            RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                        }
                    }
                    fb_op::SURFACE_CREATE | fb_op::POLL_INPUT | fb_op::CLIPBOARD_GET => {
                        RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                    }
                    fb_op::CLIPBOARD_SET => {
                        RpcServer::acquire_slab_range(slab, inflight, sqe, false)
                    }
                    _ => errno::OK,
                },
                |op| op == fb_op::SHUTDOWN,
                |st, srv, _sys, sqe, err| match sqe.opcode {
                    fb_op::INFO => {
                        let res = if err != errno::OK {
                            err
                        } else {
                            let r = match srv.slab_mut().slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                FB_INFO_SIZE as u32,
                            ) {
                                Some(dst) => match encode_fb_info(&st.info, dst) {
                                    Some(n) => n as i64,
                                    None => errno::ERR_INVAL,
                                },
                                None => errno::ERR_INVAL,
                            };
                            let _ = srv.release_slot(sqe.slot_idx);
                            r
                        };
                        ServerAction::Reply(Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        ))
                    }
                    fb_op::FLUSH => {
                        log_srv.lock().unwrap().flushes += 1;
                        ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    fb_op::SURFACE_CREATE => {
                        let res = if err != errno::OK {
                            err
                        } else {
                            let r = match srv.slab().slot_slice(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                sqe.len,
                            ) {
                                Some(src) => match decode_surface_create_req(src) {
                                    Some(req) => {
                                        let sid = st.next_surface_id;
                                        st.next_surface_id += 1;
                                        st.focused_surface = sid;
                                        log_srv.lock().unwrap().surfaces.push((
                                            sid,
                                            req.width,
                                            req.height,
                                            req.trust_tier,
                                            String::from(req.title),
                                        ));
                                        sid as i64
                                    }
                                    None => errno::ERR_INVAL,
                                },
                                None => errno::ERR_INVAL,
                            };
                            let _ = srv.release_slot(sqe.slot_idx);
                            r
                        };
                        ServerAction::Reply(Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        ))
                    }
                    fb_op::SURFACE_ATTACH_MEM => {
                        let sid = sqe.args[0] as u32;
                        let (w, h) = unpack_u32_pair(sqe.args[1]);
                        let token = sqe.args[2];
                        log_srv
                            .lock()
                            .unwrap()
                            .attaches
                            .push((sid, w, h, sqe.cap_or_grant, token));
                        ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    fb_op::SURFACE_PRESENT => {
                        let sid = sqe.args[0] as u32;
                        let (dx, dy) = unpack_u32_pair(sqe.args[1]);
                        let (dw, dh) = unpack_u32_pair(sqe.args[2]);
                        log_srv
                            .lock()
                            .unwrap()
                            .presents
                            .push((sid, dx, dy, dw, dh));
                        ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    fb_op::SURFACE_DESTROY => {
                        let sid = sqe.args[0] as u32;
                        log_srv.lock().unwrap().destroys.push(sid);
                        ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    fb_op::POLL_INPUT => {
                        let res = if err != errno::OK {
                            err
                        } else {
                            let sid = sqe.args[0] as u32;
                            let r = if sid != st.focused_surface || st.queued_input.is_empty() {
                                0
                            } else {
                                match srv.slab_mut().slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    sqe.len,
                                ) {
                                    Some(dst) => {
                                        let bytes = encode_fb_input_events(&st.queued_input, dst);
                                        let drained = bytes / FB_INPUT_EVENT_SIZE;
                                        st.queued_input.drain(..drained);
                                        bytes as i64
                                    }
                                    None => errno::ERR_INVAL,
                                }
                            };
                            let _ = srv.release_slot(sqe.slot_idx);
                            r
                        };
                        ServerAction::Reply(Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        ))
                    }
                    fb_op::SET_FOCUS => {
                        let sid = sqe.args[0] as u32;
                        st.focused_surface = sid;
                        log_srv.lock().unwrap().focus_changes.push(sid);
                        ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    fb_op::CLIPBOARD_SET => {
                        let res = if err != errno::OK {
                            err
                        } else {
                            let sid = sqe.args[0] as u32;
                            let r = if sid != st.focused_surface {
                                errno::ERR_PERM
                            } else if sqe.len == 0 {
                                st.clipboard.clear();
                                errno::OK
                            } else {
                                match srv.slab().slot_slice(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    sqe.len,
                                ) {
                                    Some(src) => {
                                        st.clipboard.clear();
                                        st.clipboard.extend_from_slice(src);
                                        errno::OK
                                    }
                                    None => errno::ERR_INVAL,
                                }
                            };
                            let _ = srv.release_slot(sqe.slot_idx);
                            r
                        };
                        ServerAction::Reply(Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        ))
                    }
                    fb_op::CLIPBOARD_GET => {
                        let res = if err != errno::OK {
                            err
                        } else {
                            let sid = sqe.args[0] as u32;
                            let r = if sid != st.focused_surface {
                                errno::ERR_PERM
                            } else {
                                match srv.slab_mut().slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    sqe.len,
                                ) {
                                    Some(dst) => {
                                        let n = st.clipboard.len().min(dst.len());
                                        dst[..n].copy_from_slice(&st.clipboard[..n]);
                                        n as i64
                                    }
                                    None => errno::ERR_INVAL,
                                }
                            };
                            let _ = srv.release_slot(sqe.slot_idx);
                            r
                        };
                        ServerAction::Reply(Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        ))
                    }
                    fb_op::SURFACE_RESIZE_INFO => {
                        let sid = sqe.args[0] as u32;
                        let reply = if sid == 1 {
                            Cqe {
                                user_data: sqe.user_data,
                                result: errno::OK,
                                flags: 0,
                                aux32: 0,
                                aux64: pack_u32_pair(640, 400),
                            }
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        };
                        ServerAction::Reply(reply)
                    }
                    fb_op::TOGGLE_DASHBOARD => {
                        st.dashboard_open = !st.dashboard_open;
                        ServerAction::Reply(Cqe::simple(
                            sqe.user_data,
                            if st.dashboard_open { 1 } else { 0 },
                            0,
                        ))
                    }
                    crate::SVC_OP_DESCRIBE => ServerAction::Reply(
                        srv.handle_describe_static(
                            &sqe,
                            err,
                            b"service: fb-svc\nprotocol: cairn.fb.v1\n",
                        ),
                    ),
                    fb_op::SHUTDOWN => {
                        ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
                },
            );
        });

        let mut client = FbServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        let info = client.info(&mut client_sys).expect("fb info");
        assert_eq!(
            info,
            FbInfo {
                width: 800,
                height: 600,
                stride: 800,
                format: FB_FORMAT_BGRX8888,
            }
        );

        client.flush(&mut client_sys).expect("flush");

        // Exercise capability compositor surface lifecycle + focus-gated POLL_INPUT.
        let s1 = client
            .surface_create(&mut client_sys, 640, 400, TrustTier::User, "term")
            .expect("surface_create 1");
        let s2 = client
            .surface_create(&mut client_sys, 320, 240, TrustTier::Untrusted, "sandbox")
            .expect("surface_create 2");
        assert_eq!(s1, 1);
        assert_eq!(s2, 2);

        client
            .surface_attach_mem_grant(&mut client_sys, s1, 640, 400, 77, 0xA1B2_C3D4)
            .expect("surface_attach_mem_grant");
        client
            .surface_present(&mut client_sys, s1, 8, 16, 120, 32)
            .expect("surface_present");

        // Surface 2 is currently focused; polling input as unfocused surface 1 must return 0.
        let mut ev_buf = [FbInputEvent::default(); 4];
        assert_eq!(
            client.poll_input(&mut client_sys, s1, &mut ev_buf).expect("poll unfocused"),
            0
        );

        // Switch focus to surface 1 and poll input -> receives both queued events in slot 1.
        client.set_focus(&mut client_sys, s1).expect("set_focus");
        let n_ev = client
            .poll_input(&mut client_sys, s1, &mut ev_buf)
            .expect("poll focused");
        assert_eq!(n_ev, 2);
        assert_eq!(ev_buf[0].kind, fb_input_kind::KEY);
        assert_eq!(ev_buf[0].ascii(), Some(b'q'));
        assert_eq!(ev_buf[1].kind, fb_input_kind::POINTER_MOVE);
        assert_eq!((ev_buf[1].x, ev_buf[1].y), (40, 20));
        assert!(ev_buf[1].is_abs());

        // Capability clipboard: focused surface 1 can write & read; unfocused surface 2 denied.
        client
            .clipboard_set(&mut client_sys, s1, b"cairn-clip")
            .expect("clipboard_set focused");
        let mut clip_buf = [0u8; 64];
        assert_eq!(
            client.clipboard_get(&mut client_sys, s2, &mut clip_buf),
            Err(errno::ERR_PERM)
        );
        let clip_n = client
            .clipboard_get(&mut client_sys, s1, &mut clip_buf)
            .expect("clipboard_get focused");
        assert_eq!(&clip_buf[..clip_n], b"cairn-clip");

        // Resize info & dashboard toggle.
        assert_eq!(
            client
                .surface_resize_info(&mut client_sys, s1)
                .expect("surface_resize_info"),
            (640, 400)
        );
        assert!(client.toggle_dashboard(&mut client_sys).expect("toggle on"));
        assert!(!client.toggle_dashboard(&mut client_sys).expect("toggle off"));

        client
            .surface_destroy(&mut client_sys, s2)
            .expect("surface_destroy 2");
        client
            .surface_destroy(&mut client_sys, s1)
            .expect("surface_destroy 1");

        let mut desc_buf = [0u8; 128];
        let desc_len = client
            .describe(&mut client_sys, &mut desc_buf)
            .expect("describe");
        assert_eq!(
            core::str::from_utf8(&desc_buf[..desc_len]).unwrap(),
            "service: fb-svc\nprotocol: cairn.fb.v1\n"
        );

        client
            .shutdown_service(&mut client_sys)
            .expect("shutdown_service");
        server_thread.join().unwrap();

        let recorded = log.lock().unwrap();
        assert_eq!(recorded.flushes, 1);
        assert_eq!(
            recorded.surfaces,
            vec![
                (1, 640, 400, TrustTier::User as u8, String::from("term")),
                (2, 320, 240, TrustTier::Untrusted as u8, String::from("sandbox")),
            ]
        );
        assert_eq!(recorded.attaches, vec![(1, 640, 400, 77, 0xA1B2_C3D4)]);
        assert_eq!(recorded.presents, vec![(1, 8, 16, 120, 32)]);
        assert_eq!(recorded.focus_changes, vec![1]);
        assert_eq!(recorded.destroys, vec![2, 1]);
    }

    #[test]
    fn fb_multi_client_and_domain_snapshot_wire_roundtrip() {
        // Test FbDomainRecord packing/unpacking and truncation.
        let recs = [
            FbDomainRecord::new(
                1,
                TrustTier::System,
                1,
                false,
                4200,
                12,
                1_048_576,
                16_777_216,
                900,
                "init",
            ),
            FbDomainRecord::new(
                7,
                TrustTier::User,
                2,
                true,
                888,
                3,
                524_288,
                8_388_608,
                150,
                "cairn-terminal-long-name",
            ),
        ];
        assert_eq!(recs[0].alias_str(), "init");
        assert_eq!(recs[0].tier(), TrustTier::System);
        assert!(!recs[0].tap_active());
        assert_eq!(recs[1].alias_str(), "cairn-terminal-l");
        assert_eq!(recs[1].tier(), TrustTier::User);
        assert!(recs[1].tap_active());

        let mut buf = [0u8; 256];
        assert_eq!(
            encode_fb_domain_record(&recs[0], &mut buf[..FB_DOMAIN_RECORD_SIZE - 1]),
            None
        );
        let written = encode_fb_domain_records(&recs, &mut buf);
        assert_eq!(written, 2 * FB_DOMAIN_RECORD_SIZE);
        let mut decoded = [FbDomainRecord::default(); 4];
        assert_eq!(decode_fb_domain_records(&buf[..written], &mut decoded), 2);
        assert_eq!(decoded[0], recs[0]);
        assert_eq!(decoded[1], recs[1]);

        // Pointer button with local coordinates round-trips cleanly.
        let click = FbInputEvent::pointer_button_at(0, true, 123, 45);
        assert_eq!(click.kind, fb_input_kind::POINTER_BUTTON);
        assert!(click.pressed());
        assert_eq!((click.x, click.y), (123, 45));
        let mut ev_buf = [0u8; FB_INPUT_EVENT_SIZE];
        assert_eq!(encode_fb_input_event(&click, &mut ev_buf), Some(FB_INPUT_EVENT_SIZE));
        assert_eq!(decode_fb_input_event(&ev_buf), Some(click));

        // End-to-end client/server roundtrip for ATTACH_CLIENT / DETACH_CLIENT /
        // SPAWN_APP / POLL_SPAWN_REQ / PUBLISH_DOMAINS / QUERY_DOMAINS.
        let mut client_sys_backing = RingBacking::new();
        let (client_sys_prod, _) = client_sys_backing.split();
        let mut client_sys = SystemRing::new(client_sys_prod);

        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, _) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        struct MultiClientMock {
            attached_mask: u32,
            closed_mask: u32,
            spawns: Vec<u32>,
            domains: Vec<u8>,
        }

        let server_thread = thread::spawn(move || {
            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let bitmap = ActiveBitmap::new();
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId::INVALID, 1);
            let mut st = MultiClientMock {
                attached_mask: 0,
                closed_mask: 0b0010,
                spawns: Vec::new(),
                domains: Vec::new(),
            };
            server.run_loop::<DEFAULT_MAX_BATCH, MultiClientMock>(
                &mut srv_sys,
                &bitmap,
                &mut st,
                |_, _| {},
                |_, _| {},
                |sqe, slab, inflight| match sqe.opcode {
                    fb_op::PUBLISH_DOMAINS => {
                        RpcServer::acquire_slab_range(slab, inflight, sqe, false)
                    }
                    fb_op::QUERY_DOMAINS => {
                        RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                    }
                    _ => errno::OK,
                },
                |op| op == fb_op::SHUTDOWN,
                |st, srv, _, sqe, err| match sqe.opcode {
                    fb_op::ATTACH_CLIENT => {
                        let slot = sqe.args[0] as usize;
                        let bit = 1u32 << slot;
                        let res = if slot >= MAX_FB_CLIENTS {
                            errno::ERR_INVAL
                        } else if (st.attached_mask & bit) != 0 {
                            errno::ERR_BUSY
                        } else {
                            st.attached_mask |= bit;
                            errno::OK
                        };
                        ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
                    }
                    fb_op::DETACH_CLIENT => {
                        let slot = sqe.args[0] as usize;
                        if slot < MAX_FB_CLIENTS {
                            st.attached_mask &= !(1u32 << slot);
                            ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
                        } else {
                            ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0))
                        }
                    }
                    fb_op::SPAWN_APP => {
                        st.spawns.push(sqe.args[0] as u32);
                        ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    fb_op::POLL_SPAWN_REQ => {
                        let next = if st.spawns.is_empty() {
                            fb_spawn_app::NONE
                        } else {
                            st.spawns.remove(0)
                        };
                        let closed = st.closed_mask;
                        st.closed_mask = 0;
                        ServerAction::Reply(Cqe {
                            user_data: sqe.user_data,
                            result: next as i64,
                            flags: 0,
                            aux32: closed,
                            aux64: st.attached_mask as u64,
                        })
                    }
                    fb_op::PUBLISH_DOMAINS => {
                        let res = if err != errno::OK {
                            err
                        } else {
                            let r = if sqe.len == 0 {
                                st.domains.clear();
                                errno::OK
                            } else if let Some(src) = srv.slab().slot_slice(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                sqe.len,
                            ) {
                                st.domains.clear();
                                st.domains.extend_from_slice(src);
                                errno::OK
                            } else {
                                errno::ERR_INVAL
                            };
                            let _ = srv.release_slot(sqe.slot_idx);
                            r
                        };
                        ServerAction::Reply(Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        ))
                    }
                    fb_op::QUERY_DOMAINS => {
                        let res = if err != errno::OK {
                            err
                        } else {
                            let r = match srv.slab_mut().slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                sqe.len,
                            ) {
                                Some(dst) => {
                                    let n = st.domains.len().min(dst.len());
                                    dst[..n].copy_from_slice(&st.domains[..n]);
                                    n as i64
                                }
                                None => errno::ERR_INVAL,
                            };
                            let _ = srv.release_slot(sqe.slot_idx);
                            r
                        };
                        ServerAction::Reply(Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        ))
                    }
                    fb_op::SHUTDOWN => {
                        ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
                },
            );
        });

        let mut client = FbServiceClient::new(peer_prod, client_slab, CapId::INVALID);
        client
            .attach_client_grant(&mut client_sys, 0, 30, 0xA1, TrustTier::User)
            .expect("attach slot 0");
        client
            .attach_client_grant(&mut client_sys, 1, 31, 0xA2, TrustTier::System)
            .expect("attach slot 1");
        assert_eq!(
            client.attach_client_grant(&mut client_sys, 0, 30, 0xA3, TrustTier::User),
            Err(errno::ERR_BUSY)
        );
        assert_eq!(
            client.attach_client_grant(&mut client_sys, MAX_FB_CLIENTS, 38, 0xA4, TrustTier::User),
            Err(errno::ERR_INVAL)
        );

        client
            .request_spawn_app(&mut client_sys, fb_spawn_app::TERM)
            .expect("spawn term");
        client
            .request_spawn_app(&mut client_sys, fb_spawn_app::MONITOR)
            .expect("spawn monitor");
        client
            .request_spawn_app(&mut client_sys, fb_spawn_app::CLOCK)
            .expect("spawn clock");
        let p1 = client.poll_spawn_request(&mut client_sys).expect("poll 1");
        assert_eq!(p1.app_kind, fb_spawn_app::TERM);
        assert_eq!(p1.closed_client_mask, 0b0010);
        assert_eq!(p1.active_client_mask, 0b0011);
        let p2 = client.poll_spawn_request(&mut client_sys).expect("poll 2");
        assert_eq!(p2.app_kind, fb_spawn_app::MONITOR);
        assert_eq!(p2.closed_client_mask, 0);
        let p3 = client.poll_spawn_request(&mut client_sys).expect("poll 3");
        assert_eq!(p3.app_kind, fb_spawn_app::CLOCK);
        assert_eq!(p3.closed_client_mask, 0);

        client
            .publish_domains(&mut client_sys, &recs)
            .expect("publish domains");
        let mut queried = [FbDomainRecord::default(); 4];
        let qn = client
            .query_domains(&mut client_sys, &mut queried)
            .expect("query domains");
        assert_eq!(qn, 2);
        assert_eq!(queried[0], recs[0]);
        assert_eq!(queried[1], recs[1]);

        client.detach_client(&mut client_sys, 1).expect("detach 1");
        client.detach_client(&mut client_sys, 0).expect("detach 0");
        client.shutdown_service(&mut client_sys).expect("shutdown");
        server_thread.join().unwrap();
    }

    #[test]
    fn fb_inject_input_batch_roundtrip() {
        let mut client_sys_backing = RingBacking::new();
        let (client_sys_prod, _) = client_sys_backing.split();
        let mut client_sys = SystemRing::new(client_sys_prod);

        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, _) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();

        // Small 64-byte slots (4 events per slot) to exercise multi-chunk batching too.
        const SMALL_SLOT_SIZE: u32 = 64;
        let mut slab_mem =
            vec![0u8; (SMALL_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SMALL_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        let received = Arc::new(Mutex::new(Vec::<FbInputEvent>::new()));
        let recv_srv = Arc::clone(&received);
        let batch_counts = Arc::new(Mutex::new(Vec::<u32>::new()));
        let counts_srv = Arc::clone(&batch_counts);

        let server_thread = thread::spawn(move || {
            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SMALL_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let bitmap = ActiveBitmap::new();
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId::INVALID, 1);
            let mut st = ();

            server.run_loop::<DEFAULT_MAX_BATCH, ()>(
                &mut srv_sys,
                &bitmap,
                &mut st,
                |_, _| {},
                |_, _| {},
                |sqe, slab, inflight| match sqe.opcode {
                    fb_op::INJECT_INPUT => RpcServer::acquire_slab_range(slab, inflight, sqe, false),
                    _ => errno::OK,
                },
                |op| op == fb_op::SHUTDOWN,
                |_, srv, _sys, sqe, err| match sqe.opcode {
                    fb_op::INJECT_INPUT => {
                        let res = if err != errno::OK {
                            err
                        } else {
                            let declared_count = sqe.args[0] as usize;
                            let r = match srv
                                .slab()
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            {
                                Some(src)
                                    if src.len() == declared_count * FB_INPUT_EVENT_SIZE =>
                                {
                                    let mut tmp = vec![FbInputEvent::default(); declared_count];
                                    let n = decode_fb_input_events(src, &mut tmp);
                                    recv_srv.lock().unwrap().extend_from_slice(&tmp[..n]);
                                    counts_srv.lock().unwrap().push(n as u32);
                                    n as i64
                                }
                                _ => errno::ERR_INVAL,
                            };
                            let _ = srv.release_slot(sqe.slot_idx);
                            r
                        };
                        ServerAction::Reply(Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        ))
                    }
                    fb_op::SHUTDOWN => {
                        ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
                },
            );
        });

        let mut client = FbServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        // Empty slice is a zero-RPC no-op.
        assert_eq!(client.inject_input(&mut client_sys, &[]), Ok(0));

        // 6 events across 64-byte slots -> 2 RPC batches (4 + 2).
        let batch = [
            FbInputEvent::key(30, Some(b'a'), true, false, false, false),
            FbInputEvent::key(30, Some(b'a'), false, false, false, false),
            FbInputEvent::pointer_move(12345, 23456, true),
            FbInputEvent::pointer_button(0, true),
            FbInputEvent::pointer_scroll(-3),
            FbInputEvent::sak_toggle(),
        ];
        let accepted = client
            .inject_input(&mut client_sys, &batch)
            .expect("inject_input batch");
        assert_eq!(accepted, 6);

        client.shutdown_service(&mut client_sys).expect("shutdown");
        server_thread.join().unwrap();

        assert_eq!(batch_counts.lock().unwrap().as_slice(), &[4, 2]);
        assert_eq!(received.lock().unwrap().as_slice(), &batch);
    }
}
