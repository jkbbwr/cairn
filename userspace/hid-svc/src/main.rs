#![no_std]
#![no_main]

//! Cairn OS isolated USB HID Class Driver service (`hid-svc`, protocol `cairn.hid.v1`).
//!
//! Runs with **zero hardware capabilities** (no PCI, MMIO, IOMMU, or IRQ caps).
//! Connects to `usb-svc` (`cairn.usb.v1`) as a class-`0x03` client, discovers and
//! exclusively claims USB HID keyboards, mice, and tablets (`qemu-xhci` `usb-kbd`
//! and `usb-tablet`), translates raw Interrupt IN reports via `cairn_usb::hid` into
//! canonical `cairn_input::InputEvent` and `cairn_svc::fb::FbInputEvent` streams
//! (preserving `Ctrl+]` SAK detection and synthesizing all key/button releases on
//! hot-plug disconnect).

use core::panic::PanicInfo;
use core::ptr::NonNull;

use cairn_abi::{
    CLOCK_VDSO_MAGIC, CapId, ClockVdsoPage, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl,
    RingProducer,
};
use cairn_input::InputEvent;
use cairn_input::proto::{
    KEY_DELETE, KEY_DOWN, KEY_END, KEY_HOME, KEY_INSERT, KEY_LEFT, KEY_PAGEDOWN, KEY_PAGEUP,
    KEY_RIGHT, KEY_UP,
};
use cairn_rt::{SlabView, Sqe, SystemRing, UserBootstrap, errno, opcode, sqe_clock_vdso_map};
use cairn_std::DemandZeroHeap;
use cairn_svc::fb::{FbInputEvent, FbServiceClient};
use cairn_svc::proc::{LAUNCH_SLAB_SLOT_IDX, LaunchPropValue, LaunchView};
use cairn_svc::tty::TtyServiceClient;
use cairn_svc::usb::{UsbInterfaceInfo, UsbServiceClient};
use cairn_svc::RpcServer;
use cairn_usb::{
    BootKeyboardParser, BootMouseParser, HID_PROTOCOL_KEYBOARD, HID_PROTOCOL_MOUSE,
    HID_SUBCLASS_BOOT, HidReportParser, desc_type, usb_class, usb_req,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 512 * 1024;

/// Maximum simultaneous claimed USB HID interfaces managed by `hid-svc`.
const MAX_HID_DEVICES: usize = 8;

/// Maximum HID Report Descriptor size fetched from a device.
const MAX_HID_REPORT_DESC_LEN: usize = 512;

/// Maximum Interrupt IN report payload size.
const MAX_HID_REPORT_BYTES: usize = 64;

/// Software key-repeat initial delay (`400 ms`) and repeat interval (`33 ms`).
const KEY_REPEAT_DELAY_MS: u64 = 400;
const KEY_REPEAT_INTERVAL_MS: u64 = 33;

/// Periodic USB topology re-scan interval (`500 ms`) for hot-plugged HID devices.
const RESCAN_INTERVAL_MS: u64 = 500;

/// Output ring capacity for translated `FbInputEvent` records.
const EVENT_QUEUE_CAP: usize = 64;

/// Output ring capacity for headless UTF-8 / VT100 CSI / SAK (`0x1D`) console bytes.
const CONSOLE_QUEUE_CAP: usize = 256;

/// Well-known optional CSpace slot where `init`/supervisor may pre-grant an `fb-svc`
/// (`cairn.fb.v1`) `CapEndpoint` capability for live `INJECT_INPUT` delivery.
const FB_SINK_EP_CAP: CapId = CapId(8);

/// Well-known optional CSpace slot where `init`/supervisor may pre-grant a `tty-svc`
/// (`cairn.tty.v1`) `CapEndpoint` capability for headless console byte injection.
const TTY_SINK_EP_CAP: CapId = CapId(9);

/// Dedicated virtual address window for attaching the optional `fb-svc` sink SPSC ring.
const FB_SINK_RING_VA: u64 = 0x0000_0000_0C00_0000;

/// Dedicated virtual address window for attaching the optional `tty-svc` sink SPSC ring.
const TTY_SINK_RING_VA: u64 = 0x0000_0000_0C40_0000;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

/// Reads monotonic milliseconds from the read-only Clock vDSO page, falling back to `OP_SYS_INFO(3)`.
fn monotonic_ms(vdso_va: usize, sys: &mut SystemRing, next_ud: &mut u64) -> u64 {
    if vdso_va != 0 {
        let page = unsafe { &*(vdso_va as *const ClockVdsoPage) };
        if let Some(ns) = page.read_mono_ns() {
            return ns / 1_000_000;
        }
    }
    sys.submit_sync(Sqe {
        opcode: opcode::OP_SYS_INFO,
        user_data: bump_ud(next_ud),
        args: [3, 0, 0, 0],
        ..Sqe::default()
    })
    .ok()
    .filter(|c| c.result >= 0)
    .map(|c| c.aux64 / 1_000_000)
    .unwrap_or(0)
}

/// Converts a canonical [`cairn_input::InputEvent`] into a packed 16-byte [`FbInputEvent`].
#[inline]
pub const fn input_event_to_fb_event(ev: InputEvent) -> FbInputEvent {
    match ev {
        InputEvent::Key {
            code,
            ascii,
            pressed,
            ctrl,
            shift,
            alt,
        } => FbInputEvent::key(code, ascii, pressed, ctrl, shift, alt),
        InputEvent::PointerMove { x, y, abs } => FbInputEvent::pointer_move(x, y, abs),
        InputEvent::PointerButton { button, pressed } => {
            FbInputEvent::pointer_button(button, pressed)
        }
        InputEvent::PointerScroll { dy } => FbInputEvent::pointer_scroll(dy),
        InputEvent::SakToggle => FbInputEvent::sak_toggle(),
    }
}

/// Converts keyboard / SAK [`InputEvent`]s into UTF-8 / VT100 CSI escape bytes for
/// headless console delivery (`tty-svc`), preserving `0x1D` (`Ctrl+]`) for SAK.
pub fn input_event_to_console_bytes(ev: InputEvent, out: &mut [u8; 8]) -> usize {
    match ev {
        InputEvent::SakToggle => {
            out[0] = 0x1D;
            1
        }
        InputEvent::Key {
            code,
            ascii,
            pressed: true,
            ..
        } => {
            if let Some(ch) = ascii {
                out[0] = ch;
                return 1;
            }
            let seq: &[u8] = match code {
                KEY_UP => b"\x1b[A",
                KEY_DOWN => b"\x1b[B",
                KEY_RIGHT => b"\x1b[C",
                KEY_LEFT => b"\x1b[D",
                KEY_HOME => b"\x1b[H",
                KEY_END => b"\x1b[F",
                KEY_INSERT => b"\x1b[2~",
                KEY_DELETE => b"\x1b[3~",
                KEY_PAGEUP => b"\x1b[5~",
                KEY_PAGEDOWN => b"\x1b[6~",
                _ => return 0,
            };
            let n = seq.len().min(out.len());
            out[..n].copy_from_slice(&seq[..n]);
            n
        }
        _ => 0,
    }
}

/// Active HID parser backend for a claimed USB HID interface.
enum HidParserKind {
    BootKeyboard(BootKeyboardParser),
    BootMouse(BootMouseParser),
    ReportPointer(HidReportParser),
}

impl HidParserKind {
    fn parse_report(&mut self, report: &[u8], out: &mut [InputEvent]) -> usize {
        match self {
            Self::BootKeyboard(p) => p.parse_report(report, out),
            Self::BootMouse(p) => p.parse_report(report, out),
            Self::ReportPointer(p) => p.parse_report(report, out),
        }
    }

    fn release_all(&mut self, out: &mut [InputEvent]) -> usize {
        match self {
            Self::BootKeyboard(p) => p.release_all(out),
            Self::BootMouse(p) => p.release_all(out),
            Self::ReportPointer(p) => p.release_all(out),
        }
    }
}

/// Claimed USB HID device state tracked by `hid-svc`.
struct ClaimedHidDevice {
    slot_id: u8,
    iface_num: u8,
    ep_in: u8,
    ep_in_mps: u16,
    claim_token: u64,
    parser: HidParserKind,
    repeat_key_code: u16,
    repeat_deadline_ms: u64,
}

/// Bounded ring queue of translated [`FbInputEvent`] records ready for compositor delivery.
struct FbEventQueue {
    buf: [FbInputEvent; EVENT_QUEUE_CAP],
    head: usize,
    tail: usize,
    len: usize,
    total_events: u64,
    sak_toggles: u64,
}

impl FbEventQueue {
    const fn new() -> Self {
        Self {
            buf: [FbInputEvent {
                kind: 0,
                flags: 0,
                ascii_or_btn: 0,
                reserved: 0,
                code: 0,
                x: 0,
                y: 0,
            }; EVENT_QUEUE_CAP],
            head: 0,
            tail: 0,
            len: 0,
            total_events: 0,
            sak_toggles: 0,
        }
    }

    fn push_input_event(&mut self, ev: InputEvent) {
        if matches!(ev, InputEvent::SakToggle) {
            self.sak_toggles = self.sak_toggles.saturating_add(1);
        }
        let fb_ev = input_event_to_fb_event(ev);
        if self.len >= EVENT_QUEUE_CAP {
            self.head = (self.head + 1) % EVENT_QUEUE_CAP;
            self.len -= 1;
        }
        self.buf[self.tail] = fb_ev;
        self.tail = (self.tail + 1) % EVENT_QUEUE_CAP;
        self.len += 1;
        self.total_events = self.total_events.saturating_add(1);
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn peek_batch(&self, out: &mut [FbInputEvent]) -> usize {
        let count = self.len.min(out.len());
        for (i, dst) in out[..count].iter_mut().enumerate() {
            *dst = self.buf[(self.head + i) % EVENT_QUEUE_CAP];
        }
        count
    }

    fn consume(&mut self, count: usize) {
        let n = count.min(self.len);
        self.head = (self.head + n) % EVENT_QUEUE_CAP;
        self.len -= n;
    }
}

/// Bounded ring queue of UTF-8 / VT100 CSI / SAK (`0x1D`) bytes for headless `tty-svc` output.
struct ConsoleByteQueue {
    buf: [u8; CONSOLE_QUEUE_CAP],
    head: usize,
    tail: usize,
    len: usize,
}

impl ConsoleByteQueue {
    const fn new() -> Self {
        Self {
            buf: [0u8; CONSOLE_QUEUE_CAP],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.len >= CONSOLE_QUEUE_CAP {
                self.head = (self.head + 1) % CONSOLE_QUEUE_CAP;
                self.len -= 1;
            }
            self.buf[self.tail] = b;
            self.tail = (self.tail + 1) % CONSOLE_QUEUE_CAP;
            self.len += 1;
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn peek_bytes(&self, out: &mut [u8]) -> usize {
        let count = self.len.min(out.len());
        for (i, dst) in out[..count].iter_mut().enumerate() {
            *dst = self.buf[(self.head + i) % CONSOLE_QUEUE_CAP];
        }
        count
    }

    fn consume(&mut self, count: usize) {
        let n = count.min(self.len);
        self.head = (self.head + n) % CONSOLE_QUEUE_CAP;
        self.len -= n;
    }

    fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }
}

struct HidServiceState {
    devices: [Option<ClaimedHidDevice>; MAX_HID_DEVICES],
    events: FbEventQueue,
    console_bytes: ConsoleByteQueue,
    fb_sink: Option<FbServiceClient>,
    tty_sink: Option<TtyServiceClient>,
}

impl HidServiceState {
    const fn new() -> Self {
        Self {
            devices: [const { None }; MAX_HID_DEVICES],
            events: FbEventQueue::new(),
            console_bytes: ConsoleByteQueue::new(),
            fb_sink: None,
            tty_sink: None,
        }
    }

    fn attach_fb_sink(&mut self, sink: FbServiceClient) {
        self.fb_sink = Some(sink);
        self.console_bytes.clear();
    }

    fn attach_tty_sink(&mut self, sink: TtyServiceClient) {
        self.tty_sink = Some(sink);
    }

    fn enqueue_translated(&mut self, ev: InputEvent) {
        self.events.push_input_event(ev);
        if self.fb_sink.is_none() {
            let mut console_buf = [0u8; 8];
            let n = input_event_to_console_bytes(ev, &mut console_buf);
            if n > 0 {
                self.console_bytes.push_bytes(&console_buf[..n]);
            }
        }
    }

    /// Flushes queued `FbInputEvent`s to `fb-svc` via [`FbServiceClient::inject_input`]
    /// when a graphical sink is attached, or UTF-8/CSI/SAK bytes to `tty-svc` when headless.
    /// If no sink is attached yet (or on transient backpressure), events remain buffered locally.
    fn flush_sinks(&mut self, sys: &mut SystemRing) {
        if let Some(fb) = self.fb_sink.as_mut() {
            if !self.events.is_empty() {
                let mut batch = [FbInputEvent::default(); 32];
                let n = self.events.peek_batch(&mut batch);
                if n > 0 {
                    match fb.inject_input(sys, &batch[..n]) {
                        Ok(accepted) => {
                            let consumed = (accepted as usize).max(1).min(n);
                            self.events.consume(consumed);
                        }
                        Err(errno::ERR_REVOKED) | Err(errno::ERR_BADCAP) => {
                            self.fb_sink = None;
                        }
                        Err(_) => {}
                    }
                }
            }
            return;
        }

        if let Some(tty) = self.tty_sink.as_mut() {
            if !self.console_bytes.is_empty() {
                let mut chunk = [0u8; 64];
                let n = self.console_bytes.peek_bytes(&mut chunk);
                if n > 0 {
                    match tty.write(sys, &chunk[..n]) {
                        Ok(written) if written > 0 => {
                            self.console_bytes.consume(written.min(n));
                        }
                        Err(errno::ERR_REVOKED) | Err(errno::ERR_BADCAP) => {
                            self.tty_sink = None;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn already_claimed(&self, slot_id: u8, iface_num: u8) -> bool {
        self.devices
            .iter()
            .flatten()
            .any(|d| d.slot_id == slot_id && d.iface_num == iface_num)
    }

    /// Discovers and claims ONLY USB HID (`class == 0x03`) interfaces from `usb-svc`.
    fn discover_and_claim(&mut self, usb: &mut UsbServiceClient, sys: &mut SystemRing) {
        let mut discovered = [UsbInterfaceInfo::default(); 16];
        let Ok(count) = usb.enum_interfaces(sys, usb_class::HID, &mut discovered) else {
            return;
        };

        for info in &discovered[..count] {
            // Least-privilege check: only ever claim USB HID class 0x03 interfaces.
            if info.class != usb_class::HID
                || info.ep_in == 0
                || info.claimed != 0
                || self.already_claimed(info.slot_id, info.iface_num)
            {
                continue;
            }
            let Some(free_slot) = self.devices.iter().position(Option::is_none) else {
                break;
            };

            let Ok(claim_token) = usb.claim_interface(sys, info.slot_id, info.iface_num) else {
                continue;
            };

            let Some(parser) = configure_hid_interface(usb, sys, claim_token, *info) else {
                let _ = usb.release_interface(sys, claim_token);
                continue;
            };

            self.devices[free_slot] = Some(ClaimedHidDevice {
                slot_id: info.slot_id,
                iface_num: info.iface_num,
                ep_in: info.ep_in,
                ep_in_mps: info.ep_in_mps.clamp(1, MAX_HID_REPORT_BYTES as u16),
                claim_token,
                parser,
                repeat_key_code: 0,
                repeat_deadline_ms: 0,
            });
        }
    }

    /// Polls all claimed HID interfaces for Interrupt IN reports, handles hot-plug
    /// disconnects (synthesizing releases for every held key/button), and services
    /// software key-repeat timers.
    fn poll_devices(
        &mut self,
        usb: &mut UsbServiceClient,
        sys: &mut SystemRing,
        now_ms: u64,
    ) -> bool {
        let mut any_activity = false;
        let mut report_buf = [0u8; MAX_HID_REPORT_BYTES];
        let mut parsed_events = [InputEvent::SakToggle; 16];

        for idx in 0..MAX_HID_DEVICES {
            let mut disconnected = false;
            let mut produced_count = 0usize;
            if let Some(dev) = self.devices[idx].as_mut() {
                let req_len = (dev.ep_in_mps as usize).min(MAX_HID_REPORT_BYTES);
                match usb.intr_recv(sys, dev.claim_token, dev.ep_in, &mut report_buf[..req_len]) {
                    Ok(n) if n > 0 => {
                        any_activity = true;
                        produced_count =
                            dev.parser.parse_report(&report_buf[..n], &mut parsed_events);
                        // Update software key-repeat state for keyboards.
                        if let HidParserKind::BootKeyboard(kbd) = &dev.parser {
                            match kbd.repeat_candidate() {
                                Some(code) if code != dev.repeat_key_code => {
                                    dev.repeat_key_code = code;
                                    dev.repeat_deadline_ms =
                                        now_ms.saturating_add(KEY_REPEAT_DELAY_MS);
                                }
                                None => {
                                    dev.repeat_key_code = 0;
                                    dev.repeat_deadline_ms = 0;
                                }
                                _ => {}
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(errno::ERR_REVOKED) | Err(errno::ERR_BADCAP) => {
                        disconnected = true;
                    }
                    Err(_) => {}
                }

                // Software key-repeat tick (never double-toggles Ctrl+] SAK).
                if !disconnected && dev.repeat_key_code != 0 && now_ms >= dev.repeat_deadline_ms {
                    if let HidParserKind::BootKeyboard(kbd) = &mut dev.parser {
                        if let Some(ev) = kbd.repeat_key(dev.repeat_key_code) {
                            any_activity = true;
                            if produced_count < parsed_events.len() {
                                parsed_events[produced_count] = ev;
                                produced_count += 1;
                            }
                        }
                        dev.repeat_deadline_ms = now_ms.saturating_add(KEY_REPEAT_INTERVAL_MS);
                    }
                }
            }

            for &ev in &parsed_events[..produced_count] {
                self.enqueue_translated(ev);
            }

            if disconnected {
                if let Some(mut dev) = self.devices[idx].take() {
                    // Guarantee zero stuck keys or mouse buttons on hot-plug disconnect.
                    let n = dev.parser.release_all(&mut parsed_events);
                    for &ev in &parsed_events[..n] {
                        self.enqueue_translated(ev);
                    }
                    let _ = usb.release_interface(sys, dev.claim_token);
                    any_activity = true;
                }
            }
        }

        self.flush_sinks(sys);
        any_activity
    }

    fn next_timeout_ns(&self, now_ms: u64, next_rescan_ms: u64) -> u64 {
        let mut target_ms = next_rescan_ms;
        for dev in self.devices.iter().flatten() {
            if dev.repeat_key_code != 0 && dev.repeat_deadline_ms < target_ms {
                target_ms = dev.repeat_deadline_ms;
            }
        }
        let delta_ms = target_ms.saturating_sub(now_ms).clamp(5, 50);
        now_ms.saturating_add(delta_ms).saturating_mul(1_000_000)
    }
}

/// Configures a claimed USB HID interface, selecting Boot Keyboard, HID Report Descriptor
/// (for QEMU `usb-tablet` and scroll-wheel mice), or Boot Mouse fallback.
fn configure_hid_interface(
    usb: &mut UsbServiceClient,
    sys: &mut SystemRing,
    claim_token: u64,
    info: UsbInterfaceInfo,
) -> Option<HidParserKind> {
    let iface = info.iface_num as u16;

    // 1. Boot Protocol Keyboard (`subclass == 0x01, protocol == 0x01`).
    if info.subclass == HID_SUBCLASS_BOOT && info.protocol == HID_PROTOCOL_KEYBOARD {
        let _ = usb.control_xfer(
            sys,
            claim_token,
            0x21,
            usb_req::HID_SET_PROTOCOL,
            0, // Boot Protocol
            iface,
            &mut [],
            false,
        );
        let _ = usb.control_xfer(
            sys,
            claim_token,
            0x21,
            usb_req::HID_SET_IDLE,
            0,
            iface,
            &mut [],
            false,
        );
        return Some(HidParserKind::BootKeyboard(BootKeyboardParser::new()));
    }

    // 2. Fetch HID Report Descriptor for tablets (`usb-tablet`) and report-protocol mice.
    if info.hid_report_len > 0 {
        let fetch_len = (info.hid_report_len as usize).min(MAX_HID_REPORT_DESC_LEN);
        let mut desc_buf = [0u8; MAX_HID_REPORT_DESC_LEN];
        if let Ok(got) = usb.control_xfer(
            sys,
            claim_token,
            0x81,
            usb_req::GET_DESCRIPTOR,
            (desc_type::HID_REPORT as u16) << 8,
            iface,
            &mut desc_buf[..fetch_len],
            true,
        ) {
            if got > 0 {
                if let Some(report_parser) = HidReportParser::parse_descriptor(&desc_buf[..got]) {
                    if info.subclass == HID_SUBCLASS_BOOT {
                        let _ = usb.control_xfer(
                            sys,
                            claim_token,
                            0x21,
                            usb_req::HID_SET_PROTOCOL,
                            1, // Report Protocol
                            iface,
                            &mut [],
                            false,
                        );
                    }
                    let _ = usb.control_xfer(
                        sys,
                        claim_token,
                        0x21,
                        usb_req::HID_SET_IDLE,
                        0,
                        iface,
                        &mut [],
                        false,
                    );
                    return Some(HidParserKind::ReportPointer(report_parser));
                }
            }
        }
    }

    // 3. Boot Protocol Mouse fallback (`subclass == 0x01, protocol == 0x02`).
    if info.subclass == HID_SUBCLASS_BOOT && info.protocol == HID_PROTOCOL_MOUSE {
        let _ = usb.control_xfer(
            sys,
            claim_token,
            0x21,
            usb_req::HID_SET_PROTOCOL,
            0, // Boot Protocol
            iface,
            &mut [],
            false,
        );
        let _ = usb.control_xfer(
            sys,
            claim_token,
            0x21,
            usb_req::HID_SET_IDLE,
            0,
            iface,
            &mut [],
            false,
        );
        return Some(HidParserKind::BootMouse(BootMouseParser::new()));
    }

    None
}

/// Attaches an optional producer SPSC ring over a supervisor-granted `CapEndpoint`
/// via `OP_RING_CREATE`. Returns `None` cleanly if the slot is empty (`ERR_BADCAP`).
fn attach_sink_endpoint(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    ep_cap: CapId,
    ring_va: u64,
) -> Option<(RingProducer, SlabView, CapId)> {
    if ep_cap == CapId::INVALID {
        return None;
    }
    let cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: 0,
            cap_or_grant: ep_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [ring_va, 0, 0, 0],
            ..Sqe::default()
        })
        .ok()?;
    if cqe.result < 0 {
        return None;
    }
    let db_cap = CapId(cqe.result as u32);
    let slab_slot = (cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (cqe.aux32 >> 16) as u16;
    let ring_len = (cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (cqe.aux64 >> 32) as u32;
    if ring_len < 2 || !ring_len.is_power_of_two() || slot_size < PAGE_SIZE as u32 {
        return None;
    }
    let slot_count = if slot_size <= PAGE_SIZE as u32 { 16 } else { 8 };
    let base = ring_va as usize;
    let ring = unsafe {
        RingProducer::new(
            NonNull::new(base as *mut ProducerControl)?,
            NonNull::new((base + PAGE_SIZE) as *mut ConsumerControl)?,
            NonNull::new((base + 64) as *mut Sqe)?,
            ring_len,
            NonNull::new((base + PAGE_SIZE + 64) as *mut Cqe)?,
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (base + 2 * PAGE_SIZE) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            slot_count,
        )
    };
    Some((ring, slab, db_cap))
}

/// Inspects an optional `LaunchBlock` staged in slab slot 15 for pre-mapped sink channels
/// (`FB_PROD_VA`.. / `TTY_PROD_VA`..) or `CapEndpoint` slots (`FB_SINK_EP_CAP` / `TTY_SINK_EP_CAP`).
fn probe_launch_sink_channel(
    view: &LaunchView<'_>,
    k_prod: &str,
    k_cons: &str,
    k_sq: &str,
    k_cq: &str,
    k_ring_len: &str,
    k_slab_va: &str,
    k_slab_slot: &str,
    k_slab_gen: &str,
    k_slot_size: &str,
    k_slot_count: &str,
    k_db: &str,
) -> Option<(RingProducer, SlabView, CapId)> {
    let prop_u64 = |k: &str| match view.prop_by_key(k) {
        Some(LaunchPropValue::Int(v)) if v > 0 => Some(v as u64),
        _ => None,
    };
    let prod_va = prop_u64(k_prod)? as usize;
    let cons_va = prop_u64(k_cons)? as usize;
    let sq_va = prop_u64(k_sq)? as usize;
    let cq_va = prop_u64(k_cq)? as usize;
    let ring_len = prop_u64(k_ring_len)? as u32;
    let slab_va = prop_u64(k_slab_va)? as usize;
    let slab_slot = prop_u64(k_slab_slot)? as u16;
    let slab_gen = prop_u64(k_slab_gen)? as u16;
    let slot_size = prop_u64(k_slot_size)? as u32;
    let slot_count = prop_u64(k_slot_count)? as u32;
    if ring_len < 2 || !ring_len.is_power_of_two() || slot_size == 0 || slot_count == 0 {
        return None;
    }
    let db_cap = match view.prop_by_key(k_db) {
        Some(LaunchPropValue::Cap(c)) => c,
        Some(LaunchPropValue::Int(v)) if v > 0 => CapId(v as u32),
        _ => CapId::INVALID,
    };
    let ring = unsafe {
        RingProducer::new(
            NonNull::new(prod_va as *mut ProducerControl)?,
            NonNull::new(cons_va as *mut ConsumerControl)?,
            NonNull::new(sq_va as *mut Sqe)?,
            ring_len,
            NonNull::new(cq_va as *mut Cqe)?,
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            slab_va as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            slot_count,
        )
    };
    Some((ring, slab, db_cap))
}

/// Discovers and attaches optional `fb-svc` and `tty-svc` sink endpoints granted at launch
/// via `LaunchBlock` properties or well-known `CapId` slots (`FB_SINK_EP_CAP` / `TTY_SINK_EP_CAP`).
fn discover_sinks(
    boot: &UserBootstrap,
    sys: &mut SystemRing,
    next_ud: &mut u64,
    state: &mut HidServiceState,
) {
    let mut fb_ep_cap = FB_SINK_EP_CAP;
    let mut tty_ep_cap = TTY_SINK_EP_CAP;

    if boot.slab_va != 0 && boot.slab_slot_count > LAUNCH_SLAB_SLOT_IDX && boot.slab_slot_size >= 64
    {
        let slab = unsafe { boot.slab_view() };
        if let Some(slot15) = slab.slot_slice(LAUNCH_SLAB_SLOT_IDX, 0, boot.slab_slot_size)
            && let Some(view) = LaunchView::parse(slot15)
        {
            if let Some((ring, slab, db)) = probe_launch_sink_channel(
                &view,
                "FB_PROD_VA",
                "FB_CONS_VA",
                "FB_SQ_VA",
                "FB_CQ_VA",
                "FB_RING_LEN",
                "FB_SLAB_VA",
                "FB_SLAB_SLOT",
                "FB_SLAB_GEN",
                "FB_SLAB_SLOT_SIZE",
                "FB_SLAB_SLOT_COUNT",
                "FB_DOORBELL_CAP",
            ) {
                let ep = match view.prop_by_key("FB_ENDPOINT_CAP") {
                    Some(LaunchPropValue::Cap(c)) => c,
                    _ => CapId::INVALID,
                };
                state.attach_fb_sink(FbServiceClient::new(ring, slab, db).with_endpoint(ep));
            } else if let Some(LaunchPropValue::Cap(c)) = view.prop_by_key("FB_ENDPOINT_CAP") {
                fb_ep_cap = c;
            }

            if let Some((ring, slab, db)) = probe_launch_sink_channel(
                &view,
                "TTY_PROD_VA",
                "TTY_CONS_VA",
                "TTY_SQ_VA",
                "TTY_CQ_VA",
                "TTY_RING_LEN",
                "TTY_SLAB_VA",
                "TTY_SLAB_SLOT",
                "TTY_SLAB_GEN",
                "TTY_SLAB_SLOT_SIZE",
                "TTY_SLAB_SLOT_COUNT",
                "TTY_DOORBELL_CAP",
            ) {
                state.attach_tty_sink(TtyServiceClient::new(ring, slab, db));
            } else if let Some(LaunchPropValue::Cap(c)) = view.prop_by_key("TTY_ENDPOINT_CAP") {
                tty_ep_cap = c;
            }
        }
    }

    if state.fb_sink.is_none()
        && let Some((ring, slab, db)) = attach_sink_endpoint(sys, next_ud, fb_ep_cap, FB_SINK_RING_VA)
    {
        state.attach_fb_sink(FbServiceClient::new(ring, slab, db).with_endpoint(fb_ep_cap));
    }

    if state.tty_sink.is_none()
        && let Some((ring, slab, db)) =
            attach_sink_endpoint(sys, next_ud, tty_ep_cap, TTY_SINK_RING_VA)
    {
        state.attach_tty_sink(TtyServiceClient::new(ring, slab, db));
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let mut next_ud = 1u64;

    if HEAP
        .init_via_system_ring(
            &mut sys,
            HEAP_BASE_VA,
            HEAP_SIZE_BYTES,
            bump_ud(&mut next_ud),
        )
        .is_err()
    {
        RpcServer::park_forever();
    }

    // Map Clock vDSO page for zero-syscall software key-repeat & topology rescan timing.
    let vdso_va = match sys.submit_sync(sqe_clock_vdso_map(0, bump_ud(&mut next_ud))) {
        Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => {
            let va = cqe.aux64 as usize;
            let page = unsafe { &*(va as *const ClockVdsoPage) };
            if page.magic == CLOCK_VDSO_MAGIC {
                va
            } else {
                0
            }
        }
        _ => 0,
    };

    let Some(mut usb) = (unsafe { UsbServiceClient::from_bootstrap(&boot) }) else {
        RpcServer::park_forever();
    };

    let mut state = HidServiceState::new();
    discover_sinks(&boot, &mut sys, &mut next_ud, &mut state);
    state.discover_and_claim(&mut usb, &mut sys);
    let mut next_rescan_ms =
        monotonic_ms(vdso_va, &mut sys, &mut next_ud).saturating_add(RESCAN_INTERVAL_MS);

    loop {
        let now_ms = monotonic_ms(vdso_va, &mut sys, &mut next_ud);
        let activity = state.poll_devices(&mut usb, &mut sys, now_ms);

        if now_ms >= next_rescan_ms {
            state.discover_and_claim(&mut usb, &mut sys);
            next_rescan_ms = now_ms.saturating_add(RESCAN_INTERVAL_MS);
        }

        if !activity {
            let deadline_ns = state.next_timeout_ns(now_ms, next_rescan_ms);
            let _ = sys.wait(1, deadline_ns);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
