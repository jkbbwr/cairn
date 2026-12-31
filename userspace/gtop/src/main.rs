#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Native graphical Live System Monitor (`gtop`) over `cairn.fb.v1` + `cairn-gpu`.
//!
//! Renders crisp BGRX8888 pixel UI into a zero-copy `MemoryObject` surface:
//! - Header bar with architecture, uptime, online CPU count, IOMMU backend & SQPOLL status.
//! - Live per-CPU horizontal usage bar charts + rolling 60-sample CPU history sparkline graph.
//! - Live RAM usage bar + domain / VCore / trap / QSBR counters.
//! - Interactive scrollable domain telemetry table (domain ID, alias, `TrustTier` badge,
//!   state, activity %, SQEs, faults, memory quota) with keyboard (`j`/`k`/Up/Down, `s` sort,
//!   `r` reverse sort, `Enter`/`i` domain inspector, `K` safe domain revoke, `q` quit) and
//!   mouse click/scroll support.
//! - Zero busy-spinning: parks in `OP_WAIT_ANY` between input polls and 250 ms telemetry ticks.

extern crate alloc;

use alloc::format;
use alloc::string::String;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;

use cairn::gui::{Canvas, FbInputEvent, GuiWindow, GuiWindowConfig, fb_input_kind};
use cairn::prelude::*;
use cairn::std::{env, sys, time};
use cairn_abi::{CapId, TrustTier};
use cairn_svc::fb::{FbDomainRecord, FbServiceClient};

const USAGE: &str = "\
usage: gtop [--help]

Cairn OS graphical Live System Monitor (cairn.fb.v1 + cairn-gpu).
Launch from the CAIRN Start Menu, Super+M, or type `gtop` inside a SAK/System GUI terminal.
For the terminal TUI system monitor, run `top`.";

// Evdev keycodes for table navigation, inspector, sort/reverse, revoke, and quit shortcuts.
const KEY_ESC: u32 = 1;
const KEY_Q: u32 = 16;
const KEY_R: u32 = 19;
const KEY_Y: u32 = 21;
const KEY_I: u32 = 23;
const KEY_ENTER: u32 = 28;
const KEY_S: u32 = 31;
const KEY_J: u32 = 36;
const KEY_K: u32 = 37;
const KEY_N: u32 = 49;
const KEY_UP: u32 = 103;
const KEY_PAGEUP: u32 = 104;
const KEY_DOWN: u32 = 108;
const KEY_PAGEDOWN: u32 = 109;

/// Duration (5 seconds) that status/toast banners remain visible.
const STATUS_BANNER_TTL_NS: u64 = 5_000_000_000;

const DEFAULT_GUI_W: u32 = 720;
const DEFAULT_GUI_H: u32 = 520;
const MIN_GUI_W: u32 = 320;
const MIN_GUI_H: u32 = 240;
const MAX_GUI_W: u32 = 1920;
const MAX_GUI_H: u32 = 1200;

/// Number of historical aggregate CPU samples shown in the sparkline graph.
pub(crate) const SPARKLINE_SAMPLES: usize = 60;

/// Telemetry refresh cadence (`250 ms`).
const TELEMETRY_INTERVAL_NS: u64 = 250_000_000;
/// Maximum `OP_WAIT_ANY` sleep slice (`40 ms`) for crisp input responsiveness.
const INPUT_WAIT_SLICE_NS: u64 = 40_000_000;

// Dark observability theme palette (`0x00RRGGBB`).
const BG_ROOT: u32 = 0x000B_1120;
const BG_CARD: u32 = 0x0011_1C33;
const BG_WELL: u32 = 0x0009_0F1D;
const BG_ROW_ALT: u32 = 0x0014_213D;
const BORDER_CARD: u32 = 0x001E_293B;
const BORDER_ACCENT: u32 = 0x0038_BDF8;
const ACCENT_CYAN: u32 = 0x0038_BDF8;
const ACCENT_TEAL: u32 = 0x0014_B8A6;
const COLOR_GREEN: u32 = 0x0022_C55E;
const COLOR_AMBER: u32 = 0x00F5_9E0B;
const COLOR_RED: u32 = 0x00EF_4444;
const COLOR_CRIMSON_BG: u32 = 0x006B_1520;
const COLOR_AMBER_BG: u32 = 0x0045_2B07;
const COLOR_TEAL_BG: u32 = 0x000F_3A3E;
const COLOR_BTN_BG: u32 = 0x001B_2A47;
const COLOR_BTN_ACTIVE_BG: u32 = 0x0016_4E63;
const COLOR_BLUE: u32 = 0x003B_82F6;
const COLOR_PURPLE: u32 = 0x00A8_55F7;
const TEXT_PRIMARY: u32 = 0x00F8_FAFC;
const TEXT_MUTED: u32 = 0x0094_A3B8;
const TEXT_DIM: u32 = 0x0064_748B;
const METER_BG: u32 = 0x001E_293B;

#[inline]
const fn arch_label() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
    #[cfg(target_arch = "riscv64")]
    {
        "riscv64"
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    {
        "host"
    }
}

#[inline]
const fn meter_color(pct: u8) -> u32 {
    if pct >= 80 {
        COLOR_RED
    } else if pct >= 50 {
        COLOR_AMBER
    } else {
        COLOR_GREEN
    }
}

#[inline]
const fn tier_badge(tier: TrustTier) -> (&'static str, u32) {
    match tier {
        TrustTier::Kernel => ("KRN", COLOR_RED),
        TrustTier::System => ("SYS", COLOR_AMBER),
        TrustTier::User => ("USR", COLOR_BLUE),
        TrustTier::Untrusted => ("UNTR", COLOR_PURPLE),
    }
}

// Kernel `OP_INSPECT` domain execution state discriminants.
const DOM_STATE_RUNNING: u8 = 0;
const DOM_STATE_PARKED: u8 = 1;
const DOM_STATE_FAULTED: u8 = 2;
const DOM_STATE_EXITED: u8 = 3;

#[inline]
const fn state_label(state: u8) -> (&'static str, u32) {
    match state {
        DOM_STATE_RUNNING => ("RUN ", COLOR_GREEN),
        DOM_STATE_PARKED => ("PARK", TEXT_MUTED),
        DOM_STATE_FAULTED => ("FLT ", COLOR_RED),
        DOM_STATE_EXITED => ("DEAD", TEXT_DIM),
        _ => ("UNK ", TEXT_DIM),
    }
}

#[inline]
const fn inspector_state_label(state: u8) -> (&'static str, u32) {
    match state {
        DOM_STATE_RUNNING => ("RUN", COLOR_GREEN),
        DOM_STATE_PARKED => ("PARK", TEXT_MUTED),
        DOM_STATE_FAULTED => ("FAULT", COLOR_RED),
        DOM_STATE_EXITED => ("DEAD", TEXT_DIM),
        _ => ("UNK", TEXT_DIM),
    }
}

/// Sort order cycled by pressing `s` in `gtop`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SortMode {
    #[default]
    DomainId,
    ActivityDesc,
    MemoryDesc,
    FaultsDesc,
}

impl SortMode {
    pub(crate) const fn next(self) -> Self {
        match self {
            Self::DomainId => Self::ActivityDesc,
            Self::ActivityDesc => Self::MemoryDesc,
            Self::MemoryDesc => Self::FaultsDesc,
            Self::FaultsDesc => Self::DomainId,
        }
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::DomainId => "ID",
            Self::ActivityDesc => "CPU/SQE",
            Self::MemoryDesc => "MEM",
            Self::FaultsDesc => "FAULTS",
        }
    }

    pub(crate) const fn default_ascending(self) -> bool {
        matches!(self, Self::DomainId)
    }
}

/// Surface-local clickable UI bounding box cached during rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UiRect {
    pub(crate) x: u32,
    pub(crate) y: u32,
    pub(crate) w: u32,
    pub(crate) h: u32,
}

impl UiRect {
    #[inline]
    pub(crate) const fn contains(&self, px: i32, py: i32) -> bool {
        px >= 0
            && py >= 0
            && (px as u32) >= self.x
            && (px as u32) < self.x.saturating_add(self.w)
            && (py as u32) >= self.y
            && (py as u32) < self.y.saturating_add(self.h)
    }
}

/// Pending domain revocation awaiting `[y]` confirmation or `[n]`/`Esc` cancellation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingRevoke {
    pub(crate) domain_id: u32,
    pub(crate) cap_id: u32,
    pub(crate) alias: String,
}

impl PendingRevoke {
    pub(crate) fn banner_text(&self) -> String {
        format!(
            "Revoke '{}' (#{}, @{})? [y] Confirm  [n/Esc] Cancel",
            self.alias, self.domain_id, self.cap_id
        )
    }
}

/// Visual severity for transient status/toast banners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BannerKind {
    Info,
    Warning,
    Error,
}

/// Transient toast/status notification rendered in the bottom status strip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StatusBanner {
    pub(crate) kind: BannerKind,
    pub(crate) message: String,
    pub(crate) expires_ns: u64,
}

/// Result of handling a single keyboard press in [`GuiMonitorState::handle_key_event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyAction {
    None,
    Redraw,
    RequestRevoke,
    ConfirmRevoke,
    Exit,
}

/// Result of handling a pointer click in [`GuiMonitorState::handle_click_action`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClickAction {
    None,
    Redraw,
    RequestRevoke,
}

/// Single domain row rendered in the GUI telemetry table and Live Domain Inspector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DomainRow {
    pub(crate) domain_id: u32,
    pub(crate) cap_id: Option<u32>,
    pub(crate) alias: String,
    pub(crate) trust_tier: TrustTier,
    pub(crate) state: u8,
    pub(crate) tap_active: bool,
    pub(crate) cpu_pct: u8,
    pub(crate) sqes_processed: u64,
    pub(crate) ring_enters: u64,
    pub(crate) faults_inline: u64,
    pub(crate) faults_pager: u64,
    pub(crate) faults_total: u64,
    pub(crate) quota_used: u64,
    pub(crate) quota_limit: u64,
}

/// Snapshot of system-wide metrics displayed in `gtop`.
#[derive(Clone, Debug, Default)]
pub(crate) struct MonitorSnapshot {
    pub(crate) online_cpus: u32,
    pub(crate) iommu_kind: u32,
    pub(crate) iommu_domains: u32,
    pub(crate) active_rings: u32,
    pub(crate) active_domains: u32,
    pub(crate) active_vcores: u32,
    pub(crate) running_vcores: u32,
    pub(crate) total_frames: u64,
    pub(crate) free_frames: u64,
    pub(crate) slab_frames: u64,
    pub(crate) qsbr_epoch: u64,
    pub(crate) sqpoll_total_ops: u64,
    pub(crate) trap_total_count: u64,
    pub(crate) uptime_ns: u64,
    pub(crate) cpu_pcts: Vec<u8>,
}

/// Stateful model for the graphical System Monitor (`gtop`).
pub(crate) struct GuiMonitorState {
    pub(crate) snap: MonitorSnapshot,
    pub(crate) history: [u8; SPARKLINE_SAMPLES],
    pub(crate) history_len: usize,
    pub(crate) history_head: usize,
    prev_cpu_busy: Vec<u64>,
    prev_cpu_total: Vec<u64>,
    prev_dom_sqes: Vec<(u32, u64)>,
    pub(crate) rows: Vec<DomainRow>,
    pub(crate) selected: usize,
    pub(crate) scroll_offset: usize,
    pub(crate) sort_mode: SortMode,
    pub(crate) sort_ascending: bool,
    pub(crate) inspector_open: bool,
    pub(crate) self_domain_id: Option<u32>,
    pub(crate) pending_revoke: Option<PendingRevoke>,
    pub(crate) status_banner: Option<StatusBanner>,
    /// Geometry cached during the last render for mouse hit-testing.
    table_body_y: u32,
    table_row_h: u32,
    table_visible_rows: usize,
    inspect_btn_rect: Option<UiRect>,
    revoke_btn_rect: Option<UiRect>,
    sort_pill_rect: Option<UiRect>,
}

impl GuiMonitorState {
    pub(crate) fn new() -> Self {
        Self {
            snap: MonitorSnapshot::default(),
            history: [0; SPARKLINE_SAMPLES],
            history_len: 0,
            history_head: 0,
            prev_cpu_busy: Vec::new(),
            prev_cpu_total: Vec::new(),
            prev_dom_sqes: Vec::new(),
            rows: Vec::new(),
            selected: 0,
            scroll_offset: 0,
            sort_mode: SortMode::DomainId,
            sort_ascending: SortMode::DomainId.default_ascending(),
            inspector_open: false,
            self_domain_id: None,
            pending_revoke: None,
            status_banner: None,
            table_body_y: 0,
            table_row_h: 16,
            table_visible_rows: 1,
            inspect_btn_rect: None,
            revoke_btn_rect: None,
            sort_pill_rect: None,
        }
    }

    pub(crate) fn push_cpu_sample(&mut self, agg_pct: u8) {
        self.history[self.history_head] = agg_pct.min(100);
        self.history_head = (self.history_head + 1) % SPARKLINE_SAMPLES;
        if self.history_len < SPARKLINE_SAMPLES {
            self.history_len += 1;
        }
    }

    /// Returns the `i`-th oldest sample (`0..self.history_len`) in the rolling sparkline.
    pub(crate) fn history_sample(&self, idx: usize) -> u8 {
        if idx >= self.history_len {
            return 0;
        }
        let start = if self.history_len < SPARKLINE_SAMPLES {
            0
        } else {
            self.history_head
        };
        self.history[(start + idx) % SPARKLINE_SAMPLES]
    }

    /// Updates CPU percentages and rolling 60-sample sparkline from a Ring-0 `SystemTelemetry` snapshot.
    pub(crate) fn update_telemetry(&mut self, t: &sys::SystemTelemetry) {
        let n = t.cpus.len().max(1);
        if self.prev_cpu_busy.len() < n {
            self.prev_cpu_busy.resize(n, 0);
            self.prev_cpu_total.resize(n, 0);
        }
        let mut cpu_pcts = Vec::with_capacity(n);
        let mut agg_sum = 0u32;
        for (i, c) in t.cpus.iter().enumerate() {
            let busy = c
                .user_ticks
                .saturating_add(c.kernel_ticks)
                .saturating_add(c.sqpoll_ticks);
            let total = busy.saturating_add(c.idle_ticks);
            let d_busy = busy.saturating_sub(self.prev_cpu_busy[i]);
            let d_total = total.saturating_sub(self.prev_cpu_total[i]);
            self.prev_cpu_busy[i] = busy;
            self.prev_cpu_total[i] = total;

            let pct = if d_total > 0 {
                ((d_busy.saturating_mul(100)) / d_total).min(100) as u8
            } else if total > 0 {
                ((busy.saturating_mul(100)) / total).min(100) as u8
            } else {
                0
            };
            cpu_pcts.push(pct);
            agg_sum += pct as u32;
        }
        let agg = (agg_sum / (cpu_pcts.len().max(1) as u32)).min(100) as u8;
        self.push_cpu_sample(agg);

        self.snap = MonitorSnapshot {
            online_cpus: t.online_cpus.max(1),
            iommu_kind: t.iommu_kind,
            iommu_domains: t.iommu_domains,
            active_rings: t.active_rings,
            active_domains: t.active_domains,
            active_vcores: t.active_vcores,
            running_vcores: t.running_vcores,
            total_frames: t.total_frames,
            free_frames: t.free_frames,
            slab_frames: t.slab_frames,
            qsbr_epoch: t.qsbr_epoch,
            sqpoll_total_ops: t.sqpoll_total_ops,
            trap_total_count: t.trap_total_count,
            uptime_ns: t.uptime_ns,
            cpu_pcts,
        };
    }

    /// Updates the domain telemetry rows from `FbDomainRecord` entries, computing per-domain
    /// activity shares and applying the active [`SortMode`] and sort direction.
    pub(crate) fn update_domains(&mut self, records: &[FbDomainRecord]) {
        let mut deltas: Vec<(u32, u64)> = Vec::with_capacity(records.len());
        let mut total_delta = 0u64;
        for r in records {
            let prev = self
                .prev_dom_sqes
                .iter()
                .find(|&&(id, _)| id == r.domain_id)
                .map(|&(_, s)| s)
                .unwrap_or(r.sqes_processed);
            let d = r.sqes_processed.saturating_sub(prev);
            deltas.push((r.domain_id, d));
            total_delta = total_delta.saturating_add(d);
        }
        self.prev_dom_sqes = records
            .iter()
            .map(|r| (r.domain_id, r.sqes_processed))
            .collect();

        let agg_cpu = self
            .history_sample(self.history_len.saturating_sub(1))
            .max(1) as u64;

        let mut rows = Vec::with_capacity(records.len());
        for (idx, r) in records.iter().enumerate() {
            let d = deltas[idx].1;
            let cpu_pct = if total_delta > 0 {
                ((d.saturating_mul(agg_cpu)) / total_delta).min(100) as u8
            } else if r.state == DOM_STATE_RUNNING {
                (agg_cpu / (records.len().max(1) as u64)).min(100) as u8
            } else {
                0
            };
            rows.push(DomainRow {
                domain_id: r.domain_id,
                cap_id: None,
                alias: String::from(r.alias_str()),
                trust_tier: r.tier(),
                state: r.state,
                tap_active: r.tap_active(),
                cpu_pct,
                sqes_processed: r.sqes_processed,
                ring_enters: r.ring_enters,
                faults_inline: r.faults_total,
                faults_pager: 0,
                faults_total: r.faults_total,
                quota_used: r.quota_used,
                quota_limit: r.quota_limit,
            });
        }
        self.rows = rows;
        self.sort_rows();
        self.clamp_selection();
    }

    /// Updates the domain telemetry rows from rich `sys::DomainInfo` snapshots (populating
    /// exact `@cap_id`, `faults_inline`, `faults_pager`, `ring_enters`, and `tap_active`).
    pub(crate) fn update_domain_infos(&mut self, infos: &[sys::DomainInfo]) {
        let mut deltas: Vec<(u32, u64)> = Vec::with_capacity(infos.len());
        let mut total_delta = 0u64;
        for d in infos {
            let prev = self
                .prev_dom_sqes
                .iter()
                .find(|&&(id, _)| id == d.domain_id)
                .map(|&(_, s)| s)
                .unwrap_or(d.sqes_processed);
            let delta = d.sqes_processed.saturating_sub(prev);
            deltas.push((d.domain_id, delta));
            total_delta = total_delta.saturating_add(delta);
        }
        self.prev_dom_sqes = infos
            .iter()
            .map(|d| (d.domain_id, d.sqes_processed))
            .collect();

        let agg_cpu = self
            .history_sample(self.history_len.saturating_sub(1))
            .max(1) as u64;

        let mut rows = Vec::with_capacity(infos.len());
        for (idx, d) in infos.iter().enumerate() {
            let delta = deltas[idx].1;
            let state = d.state.clamp(0, 255) as u8;
            let cpu_pct = if total_delta > 0 {
                ((delta.saturating_mul(agg_cpu)) / total_delta).min(100) as u8
            } else if state == DOM_STATE_RUNNING {
                (agg_cpu / (infos.len().max(1) as u64)).min(100) as u8
            } else {
                0
            };
            rows.push(DomainRow {
                domain_id: d.domain_id,
                cap_id: Some(d.cap_id.raw()),
                alias: d.alias.clone(),
                trust_tier: d.trust_tier,
                state,
                tap_active: d.tap_active,
                cpu_pct,
                sqes_processed: d.sqes_processed,
                ring_enters: d.ring_enters,
                faults_inline: d.faults_inline,
                faults_pager: d.faults_pager,
                faults_total: d.faults_inline.saturating_add(d.faults_pager),
                quota_used: d.quota_used,
                quota_limit: d.quota_limit,
            });
        }
        self.rows = rows;
        self.sort_rows();
        self.clamp_selection();
    }

    pub(crate) const fn sort_arrow(&self) -> char {
        if self.sort_ascending { '▲' } else { '▼' }
    }

    pub(crate) fn sort_rows(&mut self) {
        let asc = self.sort_ascending;
        match self.sort_mode {
            SortMode::DomainId => self.rows.sort_by(|a, b| {
                let ord = a.domain_id.cmp(&b.domain_id);
                if asc { ord } else { ord.reverse() }
            }),
            SortMode::ActivityDesc => self.rows.sort_by(|a, b| {
                let ord = a
                    .cpu_pct
                    .cmp(&b.cpu_pct)
                    .then_with(|| a.sqes_processed.cmp(&b.sqes_processed));
                let directed = if asc { ord } else { ord.reverse() };
                directed.then_with(|| a.domain_id.cmp(&b.domain_id))
            }),
            SortMode::MemoryDesc => self.rows.sort_by(|a, b| {
                let ord = a.quota_used.cmp(&b.quota_used);
                let directed = if asc { ord } else { ord.reverse() };
                directed.then_with(|| a.domain_id.cmp(&b.domain_id))
            }),
            SortMode::FaultsDesc => self.rows.sort_by(|a, b| {
                let ord = a.faults_total.cmp(&b.faults_total);
                let directed = if asc { ord } else { ord.reverse() };
                directed.then_with(|| a.domain_id.cmp(&b.domain_id))
            }),
        }
    }

    fn clamp_selection(&mut self) {
        if self.rows.is_empty() {
            self.selected = 0;
            self.scroll_offset = 0;
            return;
        }
        if self.selected >= self.rows.len() {
            self.selected = self.rows.len() - 1;
        }
        let vis = self.table_visible_rows.max(1);
        if self.selected < self.scroll_offset {
            self.scroll_offset = self.selected;
        } else if self.selected >= self.scroll_offset + vis {
            self.scroll_offset = self.selected + 1 - vis;
        }
    }

    pub(crate) fn selected_row(&self) -> Option<&DomainRow> {
        self.rows.get(self.selected)
    }

    pub(crate) fn select_next(&mut self, step: usize) {
        if !self.rows.is_empty() {
            self.selected = (self.selected + step).min(self.rows.len() - 1);
            self.clamp_selection();
        }
    }

    pub(crate) fn select_prev(&mut self, step: usize) {
        self.selected = self.selected.saturating_sub(step);
        self.clamp_selection();
    }

    pub(crate) fn cycle_sort(&mut self) {
        self.sort_mode = self.sort_mode.next();
        self.sort_ascending = self.sort_mode.default_ascending();
        self.sort_rows();
        self.clamp_selection();
    }

    pub(crate) fn toggle_sort_direction(&mut self) {
        self.sort_ascending = !self.sort_ascending;
        self.sort_rows();
        self.clamp_selection();
    }

    pub(crate) fn toggle_inspector(&mut self) {
        self.inspector_open = !self.inspector_open;
    }

    pub(crate) fn set_banner(&mut self, kind: BannerKind, message: String, now_ns: u64) {
        self.status_banner = Some(StatusBanner {
            kind,
            message,
            expires_ns: now_ns.saturating_add(STATUS_BANNER_TTL_NS),
        });
    }

    pub(crate) fn clear_expired_banner(&mut self, now_ns: u64) -> bool {
        if now_ns == 0 {
            return false;
        }
        if let Some(ref b) = self.status_banner
            && now_ns >= b.expires_ns
        {
            self.status_banner = None;
            return true;
        }
        false
    }

    /// Returns `true` if `row` is protected from live revocation (`init` / `#1` or `gtop` itself).
    pub(crate) fn is_protected_domain(&self, row: &DomainRow) -> bool {
        if row.domain_id == 1 || row.alias == "init" {
            return true;
        }
        if let Some(self_id) = self.self_domain_id {
            if row.domain_id == self_id {
                return true;
            }
        } else if row.alias == "gtop" {
            return true;
        }
        false
    }

    /// Initiates a safe revocation confirmation prompt for the currently selected domain,
    /// using `cap_resolver` if the row does not yet have a cached `CapId`.
    pub(crate) fn request_revoke_with<F>(&mut self, now_ns: u64, cap_resolver: F) -> bool
    where
        F: FnOnce(u32) -> Option<u32>,
    {
        let Some(row) = self.selected_row().cloned() else {
            self.set_banner(
                BannerKind::Warning,
                String::from("No domain selected to revoke"),
                now_ns,
            );
            return false;
        };

        if row.domain_id == 1 || row.alias == "init" {
            self.pending_revoke = None;
            self.set_banner(
                BannerKind::Warning,
                String::from("Protected: cannot revoke root supervisor 'init' (#1)"),
                now_ns,
            );
            return false;
        }

        if self.is_protected_domain(&row) {
            self.pending_revoke = None;
            self.set_banner(
                BannerKind::Warning,
                format!(
                    "Protected: cannot revoke gtop's own domain '{}' (#{})",
                    row.alias, row.domain_id
                ),
                now_ns,
            );
            return false;
        }

        let cap_id = row.cap_id.or_else(|| cap_resolver(row.domain_id));
        let Some(cap_id) = cap_id else {
            self.pending_revoke = None;
            self.set_banner(
                BannerKind::Warning,
                format!(
                    "Cannot resolve capability slot for '{}' (#{})",
                    row.alias, row.domain_id
                ),
                now_ns,
            );
            return false;
        };

        self.status_banner = None;
        self.pending_revoke = Some(PendingRevoke {
            domain_id: row.domain_id,
            cap_id,
            alias: row.alias,
        });
        true
    }

    /// Cancels an active revoke confirmation prompt.
    pub(crate) fn cancel_revoke(&mut self) -> bool {
        self.pending_revoke.take().is_some()
    }

    /// Executes the pending revocation via `revoker`, recording a status toast banner.
    /// Returns `true` when revocation succeeded (so the caller can refresh immediately).
    pub(crate) fn confirm_revoke_with<F>(&mut self, now_ns: u64, revoker: F) -> bool
    where
        F: FnOnce(CapId) -> core::result::Result<u64, String>,
    {
        let Some(pending) = self.pending_revoke.take() else {
            return false;
        };
        match revoker(CapId(pending.cap_id)) {
            Ok(nodes) => {
                self.set_banner(
                    BannerKind::Info,
                    format!(
                        "Revoked '{}' — {} CDT node(s) torn down",
                        pending.alias, nodes
                    ),
                    now_ns,
                );
                true
            }
            Err(err) => {
                self.set_banner(
                    BannerKind::Error,
                    format!("Revoke '{}' failed: {err}", pending.alias),
                    now_ns,
                );
                false
            }
        }
    }

    /// Processes a single pressed keyboard event, returning the [`KeyAction`] for the event loop.
    pub(crate) fn handle_key_event(&mut self, ev: &FbInputEvent) -> KeyAction {
        let ascii = ev.ascii();
        if ascii == Some(0x03) {
            return KeyAction::Exit;
        }

        // Modal confirmation state: only [y] confirms and [n]/[Esc] cancels.
        if self.pending_revoke.is_some() {
            if ev.code == KEY_Y || ascii == Some(b'y') || ascii == Some(b'Y') {
                return KeyAction::ConfirmRevoke;
            }
            if ev.code == KEY_N
                || ev.code == KEY_ESC
                || ascii == Some(b'n')
                || ascii == Some(b'N')
            {
                self.cancel_revoke();
                return KeyAction::Redraw;
            }
            return KeyAction::None;
        }

        if ev.code == KEY_Q || ascii == Some(b'q') || ascii == Some(b'Q') {
            return KeyAction::Exit;
        }
        if ev.code == KEY_ESC {
            if self.inspector_open {
                self.inspector_open = false;
                return KeyAction::Redraw;
            }
            return KeyAction::Exit;
        }
        if ev.code == KEY_ENTER
            || ev.code == KEY_I
            || ascii == Some(b'i')
            || ascii == Some(b'I')
            || ascii == Some(b'\r')
            || ascii == Some(b'\n')
        {
            self.toggle_inspector();
            return KeyAction::Redraw;
        }
        if ev.code == KEY_R || ascii == Some(b'r') || ascii == Some(b'R') {
            self.toggle_sort_direction();
            return KeyAction::Redraw;
        }
        if ev.code == KEY_S || ascii == Some(b's') || ascii == Some(b'S') {
            self.cycle_sort();
            return KeyAction::Redraw;
        }
        if ascii == Some(b'K') || (ev.code == KEY_K && ev.shift()) {
            return KeyAction::RequestRevoke;
        }
        if ev.code == KEY_J || ev.code == KEY_DOWN || ascii == Some(b'j') {
            self.select_next(1);
            return KeyAction::Redraw;
        }
        if ev.code == KEY_K || ev.code == KEY_UP || ascii == Some(b'k') {
            self.select_prev(1);
            return KeyAction::Redraw;
        }
        if ev.code == KEY_PAGEDOWN {
            self.select_next(5);
            return KeyAction::Redraw;
        }
        if ev.code == KEY_PAGEUP {
            self.select_prev(5);
            return KeyAction::Redraw;
        }
        KeyAction::None
    }

    /// Handles a mouse click at surface-local `(x, y)` on buttons or domain table rows.
    pub(crate) fn handle_click_action(&mut self, x: i32, y: i32) -> ClickAction {
        if let Some(rect) = self.inspect_btn_rect
            && rect.contains(x, y)
        {
            self.toggle_inspector();
            return ClickAction::Redraw;
        }
        if self.inspector_open
            && let Some(rect) = self.revoke_btn_rect
            && rect.contains(x, y)
        {
            return ClickAction::RequestRevoke;
        }
        if let Some(rect) = self.sort_pill_rect
            && rect.contains(x, y)
        {
            self.cycle_sort();
            return ClickAction::Redraw;
        }

        if y < 0 || self.rows.is_empty() || self.table_row_h == 0 {
            return ClickAction::None;
        }
        let py = y as u32;
        if py < self.table_body_y {
            return ClickAction::None;
        }
        let rel_row = ((py - self.table_body_y) / self.table_row_h) as usize;
        if rel_row >= self.table_visible_rows {
            return ClickAction::None;
        }
        let idx = self.scroll_offset + rel_row;
        if idx < self.rows.len() {
            self.selected = idx;
            self.clamp_selection();
            return ClickAction::Redraw;
        }
        ClickAction::None
    }

    /// Handles a mouse click at surface-local `(x, y)` inside the domain table or buttons.
    #[cfg(test)]
    pub(crate) fn handle_click(&mut self, x: i32, y: i32) -> bool {
        !matches!(self.handle_click_action(x, y), ClickAction::None)
    }

    /// Renders the complete live system monitor frame onto `canvas`.
    pub(crate) fn render(&mut self, canvas: &mut Canvas<'_>) {
        let w = canvas.width();
        let h = canvas.height();
        canvas.clear(BG_ROOT);
        if w < 160 || h < 120 {
            return;
        }

        let pad = 10u32;
        let inner_w = w.saturating_sub(pad * 2);

        // --- 1. Header Card ---
        let hdr_h = 46u32;
        canvas.fill_rounded_rect(pad, pad, inner_w, hdr_h, 6, BG_CARD);
        canvas.draw_rect_outline(pad, pad, inner_w, hdr_h, BORDER_CARD);
        canvas.fill_rect(pad, pad + 6, 3, hdr_h - 12, BORDER_ACCENT);

        let title_x = pad + 12;
        canvas.draw_str_8x16(
            title_x,
            pad + 5,
            "CAIRN SYSTEM MONITOR",
            TEXT_PRIMARY,
            None,
        );
        // Arch pill next to title
        let arch = arch_label();
        let arch_x = title_x + 20 * 8 + 10;
        let arch_w = (arch.len() as u32) * 8 + 10;
        if arch_x + arch_w + 8 < pad + inner_w {
            canvas.fill_rounded_rect(arch_x, pad + 6, arch_w, 15, 3, 0x0016_4E63);
            canvas.draw_str(arch_x + 5, pad + 9, arch, ACCENT_CYAN, 0x0016_4E63);
        }

        let up_s = self.snap.uptime_ns / 1_000_000_000;
        let hh = up_s / 3600;
        let mm = (up_s % 3600) / 60;
        let ss = up_s % 60;
        let status_line = format!(
            "Up {:02}:{:02}:{:02} | {} CPU | {} | SQPOLL {} ops",
            hh,
            mm,
            ss,
            self.snap.online_cpus,
            sys::iommu_kind_name(self.snap.iommu_kind),
            self.snap.sqpoll_total_ops
        );
        draw_clipped_8x8(
            canvas,
            title_x,
            pad + 28,
            inner_w.saturating_sub(20),
            &status_line,
            TEXT_MUTED,
            BG_CARD,
        );

        // --- 2. Upper Telemetry Row (CPU+Sparkline Card & RAM+System Card) ---
        let row2_y = pad + hdr_h + 8;
        let row2_h = (h / 3).clamp(112, 168);
        let split_gap = 8u32;
        let left_w = ((inner_w.saturating_sub(split_gap)) * 58) / 100;
        let right_x = pad + left_w + split_gap;
        let right_w = inner_w.saturating_sub(left_w + split_gap);

        // 2a. CPU Bars + 60-sample Sparkline Card
        canvas.fill_rounded_rect(pad, row2_y, left_w, row2_h, 6, BG_CARD);
        canvas.draw_rect_outline(pad, row2_y, left_w, row2_h, BORDER_CARD);
        let cur_agg = self.history_sample(self.history_len.saturating_sub(1));
        let cpu_hdr = format!("CPU ACTIVITY ({cur_agg}%)");
        draw_clipped_8x8(
            canvas,
            pad + 10,
            row2_y + 8,
            left_w.saturating_sub(20),
            &cpu_hdr,
            ACCENT_CYAN,
            BG_CARD,
        );

        // Per-CPU horizontal bars
        let cpu_count = self.snap.cpu_pcts.len().clamp(1, 4);
        let mut cy = row2_y + 22;
        let bar_area_w = left_w.saturating_sub(20);
        for i in 0..cpu_count {
            let pct = self.snap.cpu_pcts.get(i).copied().unwrap_or(0);
            let lbl = format!("C{i}");
            canvas.draw_str(pad + 10, cy + 1, &lbl, TEXT_PRIMARY, BG_CARD);
            let bx = pad + 32;
            let bw = bar_area_w.saturating_sub(58);
            canvas.fill_rect(bx, cy + 1, bw, 8, METER_BG);
            let fw = (bw.saturating_mul(pct as u32)) / 100;
            if fw > 0 {
                canvas.fill_rect(bx, cy + 1, fw, 8, meter_color(pct));
            }
            let p_str = format!("{pct:>3}%");
            canvas.draw_str(bx + bw + 4, cy + 1, &p_str, TEXT_MUTED, BG_CARD);
            cy += 12;
        }

        // Rolling 60-sample CPU sparkline graph well
        let graph_y = cy + 4;
        let graph_bottom = row2_y + row2_h - 8;
        if graph_bottom > graph_y + 18 {
            let gx = pad + 10;
            let gw = left_w.saturating_sub(20);
            let gh = graph_bottom - graph_y;
            canvas.fill_rounded_rect(gx, graph_y, gw, gh, 4, BG_WELL);
            canvas.draw_rect_outline(gx, graph_y, gw, gh, BORDER_CARD);
            // Subtle horizontal reference gridlines (25%, 50%, 75%)
            for q in 1..=3u32 {
                let ly = graph_y + (gh * q) / 4;
                canvas.fill_rect_alpha(gx + 1, ly, gw.saturating_sub(2), 1, TEXT_DIM, 70);
            }
            let inner_gw = gw.saturating_sub(4);
            let inner_gh = gh.saturating_sub(4);
            if inner_gw > 0 && inner_gh > 0 && self.history_len > 0 {
                for s in 0..SPARKLINE_SAMPLES {
                    let x0 = gx + 2 + (s as u32 * inner_gw) / (SPARKLINE_SAMPLES as u32);
                    let x1 = gx + 2 + ((s as u32 + 1) * inner_gw) / (SPARKLINE_SAMPLES as u32);
                    let bw = x1.saturating_sub(x0).max(1);
                    let sample_idx = s.saturating_sub(SPARKLINE_SAMPLES - self.history_len);
                    let pct = if s < SPARKLINE_SAMPLES - self.history_len {
                        0
                    } else {
                        self.history_sample(sample_idx)
                    };
                    if pct > 0 {
                        let bh = ((inner_gh.saturating_mul(pct as u32)) / 100).max(2);
                        let by = graph_y + gh - 2 - bh;
                        let col = meter_color(pct);
                        canvas.fill_rect_alpha(x0, by, bw, bh, col, 165);
                        canvas.fill_rect(x0, by, bw, 2.min(bh), col);
                    }
                }
            }
        }

        // 2b. Memory & Kernel Telemetry Card
        canvas.fill_rounded_rect(right_x, row2_y, right_w, row2_h, 6, BG_CARD);
        canvas.draw_rect_outline(right_x, row2_y, right_w, row2_h, BORDER_CARD);
        let rx = right_x + 10;
        let rw = right_w.saturating_sub(20);
        canvas.draw_str(rx, row2_y + 8, "MEMORY & KERNEL", ACCENT_TEAL, BG_CARD);

        let total_f = self.snap.total_frames;
        let used_f = total_f.saturating_sub(self.snap.free_frames);
        let used_mib = used_f / 256;
        let total_mib = total_f / 256;
        let ram_pct = if total_f > 0 {
            ((used_f.saturating_mul(100)) / total_f).min(100) as u8
        } else {
            0
        };
        let mut my = row2_y + 24;
        let ram_lbl = format!("RAM {used_mib}/{total_mib} MiB ({ram_pct}%)");
        draw_clipped_8x8(canvas, rx, my, rw, &ram_lbl, TEXT_PRIMARY, BG_CARD);
        my += 12;
        canvas.fill_rect(rx, my, rw, 10, METER_BG);
        let ram_fw = (rw.saturating_mul(ram_pct as u32)) / 100;
        if ram_fw > 0 {
            canvas.fill_rect(rx, my, ram_fw, 10, meter_color(ram_pct));
        }
        my += 16;

        let stats = [
            format!(
                "Domains : {} (VCores {}/{})",
                self.snap.active_domains.max(self.rows.len() as u32),
                self.snap.running_vcores,
                self.snap.active_vcores
            ),
            format!(
                "Frames  : {} free / {} slab",
                self.snap.free_frames, self.snap.slab_frames
            ),
            format!(
                "Rings   : {} active | IOMMU {}",
                self.snap.active_rings, self.snap.iommu_domains
            ),
            format!(
                "Traps   : {} | QSBR #{}",
                self.snap.trap_total_count, self.snap.qsbr_epoch
            ),
        ];
        for line in &stats {
            if my + 10 > row2_y + row2_h - 6 {
                break;
            }
            draw_clipped_8x8(canvas, rx, my, rw, line, TEXT_MUTED, BG_CARD);
            my += 13;
        }

        // --- 3. Bottom Layout: Scrollable Domain Table + Optional Inspector + Optional Banner ---
        self.inspect_btn_rect = None;
        self.revoke_btn_rect = None;
        self.sort_pill_rect = None;

        let tbl_y = row2_y + row2_h + 8;
        let mut avail_h = h.saturating_sub(tbl_y + pad);
        if avail_h < 48 {
            self.table_visible_rows = 0;
            return;
        }

        // Reserve bottom space for revoke confirmation or transient status banner.
        let has_banner = self.pending_revoke.is_some() || self.status_banner.is_some();
        let banner_h = if has_banner && avail_h >= 78 { 24u32 } else { 0u32 };
        let banner_gap = if banner_h > 0 { 6u32 } else { 0u32 };
        avail_h = avail_h.saturating_sub(banner_h + banner_gap);

        // Smoothly reclaim table height for the Live Domain Inspector card when open.
        let insp_h = if self.inspector_open && avail_h >= 146 {
            92u32
        } else {
            0u32
        };
        let insp_gap = if insp_h > 0 { 6u32 } else { 0u32 };
        let tbl_h = avail_h.saturating_sub(insp_h + insp_gap);

        canvas.fill_rounded_rect(pad, tbl_y, inner_w, tbl_h, 6, BG_CARD);
        canvas.draw_rect_outline(pad, tbl_y, inner_w, tbl_h, BORDER_CARD);

        let tx = pad + 10;
        let tw = inner_w.saturating_sub(20);

        // Table header: title + clickable [Sort: ... ▲/▼] pill + shortcuts + [Inspect] button
        let dom_title = format!("DOMAINS ({})", self.rows.len());
        canvas.draw_str(tx, tbl_y + 8, &dom_title, ACCENT_CYAN, BG_CARD);

        let sort_pill_text = format!("[Sort: {} {}]", self.sort_mode.label(), self.sort_arrow());
        let sort_x = tx + (dom_title.len() as u32) * 8 + 10;
        let sort_w = (sort_pill_text.chars().count() as u32) * 8 + 8;
        let insp_btn_lbl = if self.inspector_open {
            "[Inspect ON]"
        } else {
            "[Inspect]"
        };
        let insp_btn_w = (insp_btn_lbl.len() as u32) * 8 + 8;
        let insp_btn_x = (tx + tw).saturating_sub(insp_btn_w);

        if sort_x + sort_w + 6 < insp_btn_x {
            canvas.fill_rounded_rect(sort_x, tbl_y + 5, sort_w, 14, 3, COLOR_BTN_BG);
            draw_clipped_8x8(
                canvas,
                sort_x + 4,
                tbl_y + 8,
                sort_w.saturating_sub(4),
                &sort_pill_text,
                TEXT_PRIMARY,
                COLOR_BTN_BG,
            );
            self.sort_pill_rect = Some(UiRect {
                x: sort_x,
                y: tbl_y + 5,
                w: sort_w,
                h: 14,
            });
        }

        let hint_x = sort_x + sort_w + 10;
        if hint_x + 40 < insp_btn_x {
            draw_clipped_8x8(
                canvas,
                hint_x,
                tbl_y + 8,
                insp_btn_x.saturating_sub(hint_x + 6),
                "j/k:Sel s:Sort r:Rev i:Insp K:Revoke q:Quit",
                TEXT_DIM,
                BG_CARD,
            );
        }

        if insp_btn_x > tx + 80 {
            let btn_bg = if self.inspector_open {
                COLOR_BTN_ACTIVE_BG
            } else {
                COLOR_BTN_BG
            };
            let btn_fg = if self.inspector_open {
                ACCENT_CYAN
            } else {
                TEXT_PRIMARY
            };
            canvas.fill_rounded_rect(insp_btn_x, tbl_y + 5, insp_btn_w, 14, 3, btn_bg);
            canvas.draw_rect_outline(insp_btn_x, tbl_y + 5, insp_btn_w, 14, BORDER_ACCENT);
            canvas.draw_str(insp_btn_x + 4, tbl_y + 8, insp_btn_lbl, btn_fg, btn_bg);
            self.inspect_btn_rect = Some(UiRect {
                x: insp_btn_x,
                y: tbl_y + 5,
                w: insp_btn_w,
                h: 14,
            });
        }

        // Column header strip
        let col_hdr_y = tbl_y + 23;
        canvas.fill_rect(tx, col_hdr_y, tw, 14, BG_WELL);
        let col_id = tx + 4;
        let col_alias = tx + 34;
        let col_tier = tx + 150;
        let col_state = tx + 194;
        let col_cpu = tx + 236;
        let col_sqes = tx + 278;
        let col_faults = tx + 356;
        let col_quota = tx + 422;

        canvas.draw_str(col_id, col_hdr_y + 3, "ID", TEXT_MUTED, BG_WELL);
        canvas.draw_str(col_alias, col_hdr_y + 3, "ALIAS", TEXT_MUTED, BG_WELL);
        if col_tier + 32 < tx + tw {
            canvas.draw_str(col_tier, col_hdr_y + 3, "TIER", TEXT_MUTED, BG_WELL);
        }
        if col_state + 36 < tx + tw {
            canvas.draw_str(col_state, col_hdr_y + 3, "STAT", TEXT_MUTED, BG_WELL);
        }
        if col_cpu + 34 < tx + tw {
            canvas.draw_str(col_cpu, col_hdr_y + 3, "CPU%", TEXT_MUTED, BG_WELL);
        }
        if col_sqes + 48 < tx + tw {
            canvas.draw_str(col_sqes, col_hdr_y + 3, "SQES", TEXT_MUTED, BG_WELL);
        }
        if col_faults + 48 < tx + tw {
            canvas.draw_str(col_faults, col_hdr_y + 3, "FAULTS", TEXT_MUTED, BG_WELL);
        }
        if col_quota + 48 < tx + tw {
            canvas.draw_str(col_quota, col_hdr_y + 3, "QUOTA", TEXT_MUTED, BG_WELL);
        }

        let body_y = col_hdr_y + 16;
        let row_h = 16u32;
        let body_h = (tbl_y + tbl_h).saturating_sub(body_y + 4);
        let visible_rows = (body_h / row_h) as usize;
        self.table_body_y = body_y;
        self.table_row_h = row_h;
        self.table_visible_rows = visible_rows;
        self.clamp_selection();

        if self.rows.is_empty() {
            draw_clipped_8x8(
                canvas,
                tx + 4,
                body_y + 4,
                tw,
                "(awaiting supervisor domain telemetry snapshot...)",
                TEXT_DIM,
                BG_CARD,
            );
        } else {
            for vis_i in 0..visible_rows {
                let row_idx = self.scroll_offset + vis_i;
                if row_idx >= self.rows.len() {
                    break;
                }
                let r = &self.rows[row_idx];
                let ry = body_y + (vis_i as u32) * row_h;
                let is_sel = row_idx == self.selected;

                let row_bg = if vis_i % 2 == 1 { BG_ROW_ALT } else { BG_CARD };
                canvas.fill_rect(tx, ry, tw, row_h - 1, row_bg);
                if is_sel {
                    canvas.fill_rect_alpha(tx, ry, tw, row_h - 1, ACCENT_CYAN, 52);
                    canvas.fill_rect(tx, ry, 3, row_h - 1, ACCENT_CYAN);
                }
                let text_bg = if is_sel { 0x001B_354E } else { row_bg };
                let text_y = ry + 4;

                let id_s = format!("{:>2}", r.domain_id);
                canvas.draw_str(col_id, text_y, &id_s, TEXT_PRIMARY, text_bg);
                draw_clipped_8x8(
                    canvas,
                    col_alias,
                    text_y,
                    col_tier.saturating_sub(col_alias + 6),
                    &r.alias,
                    TEXT_PRIMARY,
                    text_bg,
                );

                if col_tier + 36 < tx + tw {
                    let (tag, tcol) = tier_badge(r.trust_tier);
                    let pw = (tag.len() as u32) * 8 + 4;
                    canvas.fill_rounded_rect(col_tier, ry + 2, pw, 12, 2, tcol);
                    canvas.draw_str(col_tier + 2, text_y, tag, BG_ROOT, tcol);
                }
                if col_state + 36 < tx + tw {
                    let (st_lbl, st_col) = state_label(r.state);
                    canvas.draw_str(col_state, text_y, st_lbl, st_col, text_bg);
                }
                if col_cpu + 36 < tx + tw {
                    let cp_s = format!("{:>3}%", r.cpu_pct);
                    canvas.draw_str(col_cpu, text_y, &cp_s, meter_color(r.cpu_pct), text_bg);
                }
                if col_sqes + 64 < tx + tw {
                    let sq_s = format_compact_count(r.sqes_processed);
                    canvas.draw_str(col_sqes, text_y, &sq_s, TEXT_PRIMARY, text_bg);
                }
                if col_faults + 52 < tx + tw {
                    let fl_s = format_compact_count(r.faults_total);
                    let fl_col = if r.faults_total > 0 { COLOR_AMBER } else { TEXT_MUTED };
                    canvas.draw_str(col_faults, text_y, &fl_s, fl_col, text_bg);
                }
                if col_quota + 64 < tx + tw {
                    let q_s = format!(
                        "{}/{}",
                        format_bytes(r.quota_used),
                        format_bytes(r.quota_limit)
                    );
                    draw_clipped_8x8(
                        canvas,
                        col_quota,
                        text_y,
                        (tx + tw).saturating_sub(col_quota + 2),
                        &q_s,
                        TEXT_MUTED,
                        text_bg,
                    );
                }
            }
        }

        // --- 4. Live Domain Inspector Card ---
        if insp_h > 0 {
            let iy = tbl_y + tbl_h + insp_gap;
            self.render_inspector(canvas, pad, iy, inner_w, insp_h);
        }

        // --- 5. Revoke Confirmation or Status Toast Banner ---
        if banner_h > 0 {
            let by = h.saturating_sub(pad + banner_h);
            self.render_banner(canvas, pad, by, inner_w, banner_h);
        }
    }

    fn render_inspector(
        &mut self,
        canvas: &mut Canvas<'_>,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) {
        canvas.fill_rounded_rect(x, y, w, h, 6, BG_CARD);
        canvas.draw_rect_outline(x, y, w, h, BORDER_ACCENT);
        canvas.fill_rect(x, y + 6, 3, h.saturating_sub(12), ACCENT_CYAN);

        let ix = x + 12;
        let iw = w.saturating_sub(22);

        let Some(row) = self.selected_row().cloned() else {
            draw_clipped_8x8(
                canvas,
                ix,
                y + 10,
                iw,
                "DOMAIN INSPECTOR — (no domain selected)",
                TEXT_DIM,
                BG_CARD,
            );
            return;
        };

        let protected = self.is_protected_domain(&row);

        // Header line: INSPECTOR  #<id> <alias> [TIER] [STATE] [@cap] [TAP] ... [Revoke]
        let mut cx = ix;
        let hy = y + 8;
        canvas.draw_str(cx, hy, "INSPECT", ACCENT_CYAN, BG_CARD);
        cx += 8 * 8;

        let id_alias = format!("#{} {}", row.domain_id, row.alias);
        let id_alias_w = (id_alias.len() as u32 * 8).min(152);
        draw_clipped_8x8(canvas, cx, hy, id_alias_w, &id_alias, TEXT_PRIMARY, BG_CARD);
        cx += id_alias_w + 8;

        let (tier_tag, tier_col) = tier_badge(row.trust_tier);
        let tier_pw = (tier_tag.len() as u32) * 8 + 6;
        if cx + tier_pw < ix + iw {
            canvas.fill_rounded_rect(cx, y + 6, tier_pw, 12, 2, tier_col);
            canvas.draw_str(cx + 3, hy, tier_tag, BG_ROOT, tier_col);
            cx += tier_pw + 6;
        }

        let (st_lbl, st_col) = inspector_state_label(row.state);
        let st_pw = (st_lbl.len() as u32) * 8 + 6;
        if cx + st_pw < ix + iw {
            canvas.fill_rounded_rect(cx, y + 6, st_pw, 12, 2, BG_WELL);
            canvas.draw_str(cx + 3, hy, st_lbl, st_col, BG_WELL);
            cx += st_pw + 6;
        }

        let cap_str = match row.cap_id {
            Some(c) => format!("@{c}"),
            None => String::from("@-"),
        };
        let cap_w = (cap_str.len() as u32) * 8 + 6;
        if cx + cap_w < ix + iw {
            canvas.draw_str(cx, hy, &cap_str, TEXT_MUTED, BG_CARD);
            cx += cap_w + 4;
        }

        let (tap_lbl, tap_col) = if row.tap_active {
            ("TAP:ON", COLOR_AMBER)
        } else {
            ("TAP:OFF", TEXT_DIM)
        };
        let revoke_lbl = "[Revoke]";
        let revoke_w = (revoke_lbl.len() as u32) * 8 + 10;
        let revoke_x = (ix + iw).saturating_sub(revoke_w);
        if cx + (tap_lbl.len() as u32) * 8 + 6 < revoke_x {
            canvas.draw_str(cx, hy, tap_lbl, tap_col, BG_CARD);
        }

        // Clickable [Revoke] button inside the inspector card
        if revoke_x > ix + 60 {
            let (rbg, rfg, rborder) = if protected {
                (BG_WELL, TEXT_DIM, BORDER_CARD)
            } else {
                (COLOR_CRIMSON_BG, TEXT_PRIMARY, COLOR_RED)
            };
            canvas.fill_rounded_rect(revoke_x, y + 5, revoke_w, 15, 3, rbg);
            canvas.draw_rect_outline(revoke_x, y + 5, revoke_w, 15, rborder);
            canvas.draw_str(revoke_x + 5, y + 8, revoke_lbl, rfg, rbg);
            self.revoke_btn_rect = Some(UiRect {
                x: revoke_x,
                y: y + 5,
                w: revoke_w,
                h: 15,
            });
        }

        // Metrics well: Activity %, SQEs, Ring Enters/Traps, Inline/Pager Faults
        let well_y = y + 25;
        let well_h = 34u32;
        canvas.fill_rounded_rect(ix, well_y, iw, well_h, 4, BG_WELL);
        canvas.draw_rect_outline(ix, well_y, iw, well_h, BORDER_CARD);

        let m1 = format!(
            "Activity: {:>3}%   SQEs: {}   Ring Enters/Traps: {}",
            row.cpu_pct, row.sqes_processed, row.ring_enters
        );
        draw_clipped_8x8(
            canvas,
            ix + 8,
            well_y + 5,
            iw.saturating_sub(16),
            &m1,
            TEXT_PRIMARY,
            BG_WELL,
        );

        let m2 = format!(
            "Faults: {} (inline {} / pager {})   TAP: {}   Cap: {}",
            row.faults_total,
            row.faults_inline,
            row.faults_pager,
            if row.tap_active { "ACTIVE" } else { "OFF" },
            cap_str
        );
        draw_clipped_8x8(
            canvas,
            ix + 8,
            well_y + 19,
            iw.saturating_sub(16),
            &m2,
            TEXT_MUTED,
            BG_WELL,
        );

        // Memory Quota bar (used / limit + %)
        let qy = well_y + well_h + 7;
        let quota_pct = if row.quota_limit > 0 {
            ((row.quota_used.saturating_mul(100)) / row.quota_limit).min(100) as u8
        } else {
            0
        };
        let q_lbl = format!(
            "Quota {}/{} ({quota_pct}%)",
            format_bytes(row.quota_used),
            format_bytes(row.quota_limit)
        );
        let q_lbl_w = (q_lbl.len() as u32) * 8;
        draw_clipped_8x8(canvas, ix, qy + 1, iw, &q_lbl, TEXT_PRIMARY, BG_CARD);

        let bar_x = ix + q_lbl_w + 10;
        let bar_w = (ix + iw).saturating_sub(bar_x);
        if bar_w >= 24 {
            canvas.fill_rect(bar_x, qy + 1, bar_w, 10, METER_BG);
            let fw = (bar_w.saturating_mul(quota_pct as u32)) / 100;
            if fw > 0 {
                canvas.fill_rect(bar_x, qy + 1, fw, 10, meter_color(quota_pct));
            }
        }
    }

    fn render_banner(&self, canvas: &mut Canvas<'_>, x: u32, y: u32, w: u32, h: u32) {
        if let Some(ref pending) = self.pending_revoke {
            canvas.fill_rounded_rect(x, y, w, h, 4, COLOR_CRIMSON_BG);
            canvas.draw_rect_outline(x, y, w, h, COLOR_RED);
            canvas.fill_rect(x, y + 3, 4, h.saturating_sub(6), COLOR_RED);
            let msg = pending.banner_text();
            draw_clipped_8x8(
                canvas,
                x + 12,
                y + (h.saturating_sub(8)) / 2,
                w.saturating_sub(20),
                &msg,
                TEXT_PRIMARY,
                COLOR_CRIMSON_BG,
            );
            return;
        }
        if let Some(ref banner) = self.status_banner {
            let (bg, accent, fg) = match banner.kind {
                BannerKind::Info => (COLOR_TEAL_BG, ACCENT_TEAL, TEXT_PRIMARY),
                BannerKind::Warning => (COLOR_AMBER_BG, COLOR_AMBER, TEXT_PRIMARY),
                BannerKind::Error => (COLOR_CRIMSON_BG, COLOR_RED, TEXT_PRIMARY),
            };
            canvas.fill_rounded_rect(x, y, w, h, 4, bg);
            canvas.draw_rect_outline(x, y, w, h, accent);
            canvas.fill_rect(x, y + 3, 4, h.saturating_sub(6), accent);
            draw_clipped_8x8(
                canvas,
                x + 12,
                y + (h.saturating_sub(8)) / 2,
                w.saturating_sub(20),
                &banner.message,
                fg,
                bg,
            );
        }
    }
}

fn draw_clipped_8x8(
    canvas: &mut Canvas<'_>,
    x: u32,
    y: u32,
    max_px: u32,
    text: &str,
    fg: u32,
    bg: u32,
) {
    let max_chars = (max_px / 8) as usize;
    if max_chars == 0 {
        return;
    }
    for (i, ch) in text.chars().take(max_chars).enumerate() {
        let gx = x + (i as u32) * 8;
        match ch {
            '▲' => {
                canvas.fill_rect(gx, y, 8, 8, bg);
                canvas.fill_rect(gx + 3, y + 1, 2, 1, fg);
                canvas.fill_rect(gx + 2, y + 2, 4, 1, fg);
                canvas.fill_rect(gx + 1, y + 3, 6, 2, fg);
                canvas.fill_rect(gx, y + 5, 8, 1, fg);
            }
            '▼' => {
                canvas.fill_rect(gx, y, 8, 8, bg);
                canvas.fill_rect(gx, y + 2, 8, 1, fg);
                canvas.fill_rect(gx + 1, y + 3, 6, 2, fg);
                canvas.fill_rect(gx + 2, y + 5, 4, 1, fg);
                canvas.fill_rect(gx + 3, y + 6, 2, 1, fg);
            }
            '—' => {
                canvas.fill_rect(gx, y, 8, 8, bg);
                canvas.fill_rect(gx + 1, y + 4, 6, 1, fg);
            }
            _ => canvas.draw_char(gx, y, ch, fg, bg),
        }
    }
}

fn format_compact_count(v: u64) -> String {
    if v >= 1_000_000 {
        format!("{}.{}M", v / 1_000_000, (v % 1_000_000) / 100_000)
    } else if v >= 10_000 {
        format!("{}K", v / 1_000)
    } else {
        format!("{v}")
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        String::from("0")
    } else if bytes >= 1024 * 1024 {
        format!("{}M", bytes / (1024 * 1024))
    } else if bytes >= 1024 {
        format!("{}K", bytes / 1024)
    } else {
        format!("{bytes}B")
    }
}

fn query_self_domain_id() -> Option<u32> {
    cairn::__rt::with_runtime(|rt| {
        let ud = rt.alloc_ud();
        let cqe = rt
            .sys
            .submit_sync(cairn_abi::Sqe {
                opcode: cairn_abi::opcode::OP_INSPECT,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: ud,
                ..cairn_abi::Sqe::default()
            })
            .ok()?;
        if cqe.aux32 != 0 {
            Some(cqe.aux32)
        } else {
            None
        }
    })
    .flatten()
}

fn refresh_domains(state: &mut GuiMonitorState, fb: &mut FbServiceClient) {
    if let Ok(infos) = sys::domains()
        && !infos.is_empty()
    {
        state.update_domain_infos(&infos);
        return;
    }
    let mut buf = [FbDomainRecord::default(); 32];
    if let Some(Ok(n)) = cairn::__rt::with_runtime(|rt| fb.query_domains(rt.sys, &mut buf))
        && n > 0
    {
        state.update_domains(&buf[..n]);
    }
}

fn resolve_cap_id_live(domain_id: u32) -> Option<u32> {
    sys::domains()
        .ok()?
        .into_iter()
        .find(|d| d.domain_id == domain_id)
        .map(|d| d.cap_id.raw())
}

/// Entrypoint for `gtop`: connects to `fb-svc`, creates `"Cairn System Monitor"`,
/// and runs the zero-busy-spin `OP_WAIT_ANY` live monitor loop.
fn run_gui() -> Result<()> {
    let cfg = GuiWindowConfig::new("Cairn System Monitor", DEFAULT_GUI_W, DEFAULT_GUI_H)
        .with_tier(TrustTier::System)
        .with_min_size(MIN_GUI_W, MIN_GUI_H)
        .with_max_size(MAX_GUI_W, MAX_GUI_H)
        .with_token_tag(0x544F_5047);
    let mut win = GuiWindow::open(cfg)?;

    let mut state = GuiMonitorState::new();
    state.self_domain_id = query_self_domain_id();
    let mut events = [FbInputEvent::default(); 16];
    let mut last_sample_ns = 0u64;
    let mut force_sample = true;
    let mut need_redraw = true;
    let mut tick_fallback = 0u32;

    loop {
        if win.handle_lifecycle() {
            break;
        }

        let now_ns = time::now_ns();
        if state.clear_expired_banner(now_ns) {
            need_redraw = true;
        }

        let should_sample = force_sample
            || last_sample_ns == 0
            || now_ns.saturating_sub(last_sample_ns) >= TELEMETRY_INTERVAL_NS
            || (now_ns == 0 && (tick_fallback % 6) == 0);
        if should_sample {
            force_sample = false;
            last_sample_ns = now_ns;
            if let Ok(t) = sys::telemetry() {
                state.update_telemetry(&t);
            }
            refresh_domains(&mut state, win.fb_mut());
            need_redraw = true;
        }

        if need_redraw {
            {
                let mut canvas = win.canvas();
                state.render(&mut canvas);
            }
            if !win.present() {
                break;
            }
            need_redraw = false;
        }

        // Poll compositor input events; Err indicates surface closed via [x] or Super+Q.
        let Ok(n) = win.poll_events(&mut events) else {
            break;
        };

        let mut should_exit = false;
        let ev_now_ns = time::now_ns();
        for ev in &events[..n] {
            match ev.kind {
                fb_input_kind::RESIZE => {
                    if ev.x > 0 && ev.y > 0 && win.resize(ev.x as u32, ev.y as u32) {
                        need_redraw = true;
                    }
                }
                fb_input_kind::POINTER_BUTTON if ev.pressed() && ev.ascii_or_btn == 0 => {
                    match state.handle_click_action(ev.x, ev.y) {
                        ClickAction::None => {}
                        ClickAction::Redraw => {
                            need_redraw = true;
                        }
                        ClickAction::RequestRevoke => {
                            state.request_revoke_with(ev_now_ns, resolve_cap_id_live);
                            need_redraw = true;
                        }
                    }
                }
                fb_input_kind::POINTER_SCROLL => {
                    if ev.y > 0 {
                        state.select_prev(2);
                        need_redraw = true;
                    } else if ev.y < 0 {
                        state.select_next(2);
                        need_redraw = true;
                    }
                }
                fb_input_kind::KEY if ev.pressed() => match state.handle_key_event(ev) {
                    KeyAction::None => {}
                    KeyAction::Redraw => {
                        need_redraw = true;
                    }
                    KeyAction::RequestRevoke => {
                        state.request_revoke_with(ev_now_ns, resolve_cap_id_live);
                        need_redraw = true;
                    }
                    KeyAction::ConfirmRevoke => {
                        let ok = state.confirm_revoke_with(ev_now_ns, |cap_id| {
                            sys::revoke_domain(cap_id).map_err(|e| format!("{e:?}"))
                        });
                        if ok {
                            force_sample = true;
                        }
                        need_redraw = true;
                    }
                    KeyAction::Exit => {
                        should_exit = true;
                        break;
                    }
                },
                _ => {}
            }
        }
        if should_exit {
            break;
        }

        if !need_redraw && !force_sample {
            tick_fallback = tick_fallback.wrapping_add(1);
            let elapsed = time::now_ns().saturating_sub(last_sample_ns);
            let wait_ns = TELEMETRY_INTERVAL_NS
                .saturating_sub(elapsed)
                .clamp(5_000_000, INPUT_WAIT_SLICE_NS);
            win.wait_timeout_ns(wait_ns);
        }
    }

    Ok(())
}

#[cfg(not(test))]
#[cairn::main]
fn main() -> Result<()> {
    for arg in env::args() {
        if arg == "--help" || arg == "-h" {
            println!("{USAGE}");
            return Ok(());
        }
    }
    if !GuiWindow::has_fb_env() {
        println!("gtop: requires Cairn graphical desktop (launch via [CAIRN] -> System Monitor or Super+M; use `top` for TUI)");
        return Ok(());
    }
    run_gui()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_monitor_sparkline_sorting_and_rendering() {
        let mut st = GuiMonitorState::new();
        for i in 0..75u8 {
            st.push_cpu_sample((i * 3) % 101);
        }
        assert_eq!(st.history_len, SPARKLINE_SAMPLES);
        assert_eq!(st.history_sample(0), (15 * 3) % 101);
        assert_eq!(st.history_sample(SPARKLINE_SAMPLES - 1), (74 * 3) % 101);

        let doms = [
            FbDomainRecord::new(1, TrustTier::System, 1, false, 1000, 0, 2_000_000, 16_000_000, 50, "init"),
            FbDomainRecord::new(2, TrustTier::User, 2, false, 5000, 4, 8_000_000, 16_000_000, 80, "term"),
            FbDomainRecord::new(3, TrustTier::System, 1, false, 3000, 1, 4_000_000, 48_000_000, 90, "fb"),
        ];
        st.update_domains(&doms);
        assert_eq!(st.rows.len(), 3);
        assert_eq!(st.rows[0].domain_id, 1);

        // Cycle sort -> ActivityDesc -> MemoryDesc -> FaultsDesc -> DomainId.
        st.cycle_sort();
        assert_eq!(st.sort_mode, SortMode::ActivityDesc);
        assert_eq!(st.rows[0].alias, "term");
        st.cycle_sort();
        assert_eq!(st.sort_mode, SortMode::MemoryDesc);
        assert_eq!(st.rows[0].alias, "term");
        st.cycle_sort();
        assert_eq!(st.sort_mode, SortMode::FaultsDesc);
        assert_eq!(st.rows[0].alias, "term");
        st.cycle_sort();
        assert_eq!(st.sort_mode, SortMode::DomainId);
        assert_eq!(st.rows[0].alias, "init");

        // Render full GUI frame onto a 640x480 canvas and verify click row selection.
        st.snap.online_cpus = 4;
        st.snap.cpu_pcts = vec![25, 60, 85, 10];
        st.snap.total_frames = 65_536;
        st.snap.free_frames = 40_000;
        let mut pixels = vec![0u32; 640 * 480];
        let mut canvas = Canvas::new(640, 480, 640, &mut pixels);
        st.render(&mut canvas);
        assert!(canvas.dirty_rect().is_some());
        assert!(st.table_visible_rows >= 3);

        // Clicking row 2 selects index 2.
        let click_y = (st.table_body_y + st.table_row_h * 2 + 4) as i32;
        assert!(st.handle_click(50, click_y));
        assert_eq!(st.selected, 2);
    }

    fn sample_domain_infos() -> Vec<sys::DomainInfo> {
        vec![
            sys::DomainInfo {
                alias: String::from("init"),
                cap_id: CapId(0),
                domain_id: 1,
                trust_tier: TrustTier::System,
                state: DOM_STATE_RUNNING as i64,
                ring_enters: 420,
                sqes_processed: 1000,
                faults_inline: 1,
                faults_pager: 0,
                quota_used: 2_000_000,
                quota_limit: 16_000_000,
                tap_active: false,
            },
            sys::DomainInfo {
                alias: String::from("sandbox"),
                cap_id: CapId(11),
                domain_id: 4,
                trust_tier: TrustTier::Untrusted,
                state: DOM_STATE_PARKED as i64,
                ring_enters: 95,
                sqes_processed: 5000,
                faults_inline: 3,
                faults_pager: 2,
                quota_used: 8_000_000,
                quota_limit: 16_000_000,
                tap_active: true,
            },
            sys::DomainInfo {
                alias: String::from("gtop"),
                cap_id: CapId(14),
                domain_id: 6,
                trust_tier: TrustTier::System,
                state: DOM_STATE_RUNNING as i64,
                ring_enters: 310,
                sqes_processed: 2500,
                faults_inline: 0,
                faults_pager: 0,
                quota_used: 4_000_000,
                quota_limit: 32_000_000,
                tap_active: false,
            },
        ]
    }

    fn key_press(code: u32, ascii: u8, shift: bool) -> FbInputEvent {
        let ch = if ascii == 0 { None } else { Some(ascii) };
        FbInputEvent::key(code as u16, ch, true, false, shift, false)
    }

    #[test]
    fn inspector_toggle_and_reverse_sort_direction() {
        let mut st = GuiMonitorState::new();
        st.update_domain_infos(&sample_domain_infos());

        // Default DomainId sort is ascending (▲): 1, 4, 6.
        assert_eq!(st.sort_mode, SortMode::DomainId);
        assert!(st.sort_ascending);
        assert_eq!(st.sort_arrow(), '▲');
        assert_eq!(st.rows[0].domain_id, 1);
        assert_eq!(st.rows[2].domain_id, 6);

        // Press `r` -> reverses to descending (▼): 6, 4, 1.
        assert_eq!(
            st.handle_key_event(&key_press(KEY_R, b'r', false)),
            KeyAction::Redraw
        );
        assert!(!st.sort_ascending);
        assert_eq!(st.sort_arrow(), '▼');
        assert_eq!(st.rows[0].domain_id, 6);
        assert_eq!(st.rows[2].domain_id, 1);

        // Cycle to MemoryDesc (defaults descending ▼ -> sandbox first), then reverse with `r` (-> init first).
        assert_eq!(
            st.handle_key_event(&key_press(KEY_S, b's', false)),
            KeyAction::Redraw
        );
        assert_eq!(
            st.handle_key_event(&key_press(KEY_S, b's', false)),
            KeyAction::Redraw
        );
        assert_eq!(st.sort_mode, SortMode::MemoryDesc);
        assert!(!st.sort_ascending);
        assert_eq!(st.rows[0].alias, "sandbox");
        st.toggle_sort_direction();
        assert!(st.sort_ascending);
        assert_eq!(st.rows[0].alias, "init");

        // Toggle inspector via `i`, then `Enter`, then `Esc` closes inspector without exiting.
        assert!(!st.inspector_open);
        assert_eq!(
            st.handle_key_event(&key_press(KEY_I, b'i', false)),
            KeyAction::Redraw
        );
        assert!(st.inspector_open);
        assert_eq!(
            st.handle_key_event(&key_press(KEY_ENTER, b'\r', false)),
            KeyAction::Redraw
        );
        assert!(!st.inspector_open);
        assert_eq!(
            st.handle_key_event(&key_press(KEY_ENTER, b'\r', false)),
            KeyAction::Redraw
        );
        assert!(st.inspector_open);
        assert_eq!(
            st.handle_key_event(&key_press(KEY_ESC, 0, false)),
            KeyAction::Redraw
        );
        assert!(!st.inspector_open);
        // Second Esc with inspector closed exits.
        assert_eq!(
            st.handle_key_event(&key_press(KEY_ESC, 0, false)),
            KeyAction::Exit
        );
    }

    #[test]
    fn revoke_confirmation_state_machine_and_protections() {
        let mut st = GuiMonitorState::new();
        st.self_domain_id = Some(6);
        st.update_domain_infos(&sample_domain_infos());

        // Row 0 is `init` (#1) — protected!
        st.selected = 0;
        assert_eq!(
            st.handle_key_event(&key_press(KEY_K, b'K', true)),
            KeyAction::RequestRevoke
        );
        assert!(!st.request_revoke_with(100, |_| None));
        assert!(st.pending_revoke.is_none());
        let warn = st.status_banner.as_ref().expect("warning banner for init");
        assert_eq!(warn.kind, BannerKind::Warning);
        assert!(warn.message.contains("init"));

        // Row 2 is `gtop` (#6, self_domain_id) — protected!
        st.selected = 2;
        assert!(!st.request_revoke_with(200, |_| None));
        assert!(st.pending_revoke.is_none());
        let self_warn = st.status_banner.as_ref().expect("warning banner for self");
        assert_eq!(self_warn.kind, BannerKind::Warning);
        assert!(self_warn.message.contains("gtop"));

        // Row 1 is `sandbox` (#4, @11) — allowed!
        st.selected = 1;
        assert!(st.request_revoke_with(300, |_| None));
        let pending = st.pending_revoke.as_ref().expect("pending revoke");
        assert_eq!(
            pending.banner_text(),
            "Revoke 'sandbox' (#4, @11)? [y] Confirm  [n/Esc] Cancel"
        );

        // `n` cancels without revoking.
        assert_eq!(
            st.handle_key_event(&key_press(KEY_N, b'n', false)),
            KeyAction::Redraw
        );
        assert!(st.pending_revoke.is_none());

        // `K` -> `Esc` cancels without exiting gtop.
        assert!(st.request_revoke_with(400, |_| None));
        assert_eq!(
            st.handle_key_event(&key_press(KEY_ESC, 0, false)),
            KeyAction::Redraw
        );
        assert!(st.pending_revoke.is_none());

        // `K` -> `y` confirms and produces toast with torn-down node count.
        assert!(st.request_revoke_with(500, |_| None));
        assert_eq!(
            st.handle_key_event(&key_press(KEY_Y, b'y', false)),
            KeyAction::ConfirmRevoke
        );
        let mut revoked_cap = None;
        let ok = st.confirm_revoke_with(550, |cap| {
            revoked_cap = Some(cap);
            Ok(3)
        });
        assert!(ok);
        assert_eq!(revoked_cap, Some(CapId(11)));
        assert!(st.pending_revoke.is_none());
        let toast = st.status_banner.as_ref().expect("toast banner");
        assert_eq!(toast.kind, BannerKind::Info);
        assert_eq!(toast.message, "Revoked 'sandbox' — 3 CDT node(s) torn down");
    }

    #[test]
    fn render_with_inspector_and_confirmation_banner_and_buttons() {
        let mut st = GuiMonitorState::new();
        st.self_domain_id = Some(6);
        st.snap.online_cpus = 4;
        st.snap.cpu_pcts = vec![30, 55, 15, 70];
        st.snap.total_frames = 65_536;
        st.snap.free_frames = 32_768;
        st.push_cpu_sample(42);
        st.update_domain_infos(&sample_domain_infos());
        st.selected = 1;
        st.inspector_open = true;
        assert!(st.request_revoke_with(1_000, |_| None));

        // Render at default 720x520 and compact 360x280 without panicking.
        for &(w, h) in &[(720u32, 520u32), (360, 280)] {
            let mut pixels = vec![0u32; (w * h) as usize];
            let mut canvas = Canvas::new(w, h, w, &mut pixels);
            st.render(&mut canvas);
            assert!(canvas.dirty_rect().is_some());
        }

        // Render at 720x520 and verify clicking [Revoke] and [Inspect] hit-rects.
        let mut pixels = vec![0u32; 720 * 520];
        let mut canvas = Canvas::new(720, 520, 720, &mut pixels);
        st.render(&mut canvas);
        let rev_rect = st.revoke_btn_rect.expect("revoke button rect");
        assert_eq!(
            st.handle_click_action((rev_rect.x + 4) as i32, (rev_rect.y + 4) as i32),
            ClickAction::RequestRevoke
        );
        let insp_rect = st.inspect_btn_rect.expect("inspect button rect");
        assert_eq!(
            st.handle_click_action((insp_rect.x + 4) as i32, (insp_rect.y + 4) as i32),
            ClickAction::Redraw
        );
        assert!(!st.inspector_open);
    }
}
