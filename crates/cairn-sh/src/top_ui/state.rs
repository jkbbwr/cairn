//! Interactive `btop` / `htop` dashboard state, sorting, filtering, and hotkey controller.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_abi::CapId;

use crate::{ShellDomainEntry, ShellSystemTelemetry, domain_state_name, trust_tier_name};

use super::header::compute_ops_per_sec;
use super::render::compute_avg_cpu_tenths;

/// Minimum supported terminal dimensions for responsive TUI layout.
pub(super) const MIN_TERM_COLS: usize = 48;
pub(super) const MIN_TERM_ROWS: usize = 14;

/// Allowed interactive refresh intervals in milliseconds (stepped via `-` / `+`).
const REFRESH_STEPS_MS: [u64; 5] = [100, 250, 500, 1000, 2000];

/// Sort column for the interactive `top` domain table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopSort {
    Sqes,
    Memory,
    Traps,
    Id,
    Name,
}

impl TopSort {
    /// Short display label shown in the Domains panel title.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sqes => "SQEs",
            Self::Memory => "MEM",
            Self::Traps => "TRAPS",
            Self::Id => "ID",
            Self::Name => "NAME",
        }
    }

    /// Cycle to the next sort column (`s` key).
    pub const fn next(self) -> Self {
        match self {
            Self::Sqes => Self::Memory,
            Self::Memory => Self::Traps,
            Self::Traps => Self::Id,
            Self::Id => Self::Name,
            Self::Name => Self::Sqes,
        }
    }
}

/// High-level action produced by [`TopState::handle_byte`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TopAction {
    /// Keep running; `redraw = true` requests an immediate repaint.
    Continue { redraw: bool },
    /// Exit the interactive monitor cleanly.
    Exit,
    /// User confirmed revoking a selected domain capability via `K` -> `y`.
    Revoke { cap_id: CapId, alias: String },
}

/// Stateful controller for Cairn's `btop`/`htop`-style live system monitor.
///
/// Tracks rolling CPU & SQPOLL sparkline histories, selection/scrolling, sort column
/// and direction, tree view, live substring filtering, pause state, refresh cadence,
/// domain inspector drawer, and safe revoke confirmation.
pub struct TopState {
    pub term_cols: usize,
    pub term_rows: usize,
    pub(super) prev_telem: Option<ShellSystemTelemetry>,
    pub(super) last_telem: Option<ShellSystemTelemetry>,
    pub(super) cpu_history: VecDeque<u16>,
    pub(super) sqpoll_history: VecDeque<u64>,
    pub selected_idx: usize,
    pub(super) scroll_offset: usize,
    pub sort: TopSort,
    pub sort_desc: bool,
    pub tree_mode: bool,
    pub paused: bool,
    pub show_inspector: bool,
    pub show_help: bool,
    pub filter_mode: bool,
    pub filter_text: String,
    pub confirm_revoke: Option<(CapId, String)>,
    pub status_notice: Option<String>,
    refresh_idx: usize,
    pub(super) first_frame: bool,
    esc_state: u8,
    csi_param: u8,
}

impl TopState {
    /// Create a fresh monitor state sized to `(term_cols, term_rows)`.
    pub fn new(term_cols: usize, term_rows: usize) -> Self {
        Self {
            term_cols: term_cols.clamp(MIN_TERM_COLS, 240),
            term_rows: term_rows.clamp(MIN_TERM_ROWS, 120),
            prev_telem: None,
            last_telem: None,
            cpu_history: VecDeque::with_capacity(64),
            sqpoll_history: VecDeque::with_capacity(32),
            selected_idx: 0,
            scroll_offset: 0,
            sort: TopSort::Sqes,
            sort_desc: true,
            tree_mode: false,
            paused: false,
            show_inspector: false,
            show_help: false,
            filter_mode: false,
            filter_text: String::new(),
            confirm_revoke: None,
            status_notice: None,
            refresh_idx: 2, // 500 ms default
            first_frame: true,
            esc_state: 0,
            csi_param: 0,
        }
    }

    /// Update terminal dimensions dynamically (e.g. after window resize); returns `true`
    /// if dimensions changed and a full-screen repaint was scheduled.
    pub fn resize(&mut self, term_cols: usize, term_rows: usize) -> bool {
        let nc = term_cols.clamp(MIN_TERM_COLS, 240);
        let nr = term_rows.clamp(MIN_TERM_ROWS, 120);
        if nc != self.term_cols || nr != self.term_rows {
            self.term_cols = nc;
            self.term_rows = nr;
            self.first_frame = true;
            true
        } else {
            false
        }
    }

    /// Current refresh interval in milliseconds.
    #[inline]
    pub const fn refresh_ms(&self) -> u64 {
        REFRESH_STEPS_MS[self.refresh_idx]
    }

    /// True if at least one `SystemTelemetry` snapshot has been recorded.
    #[inline]
    pub const fn has_telemetry(&self) -> bool {
        self.last_telem.is_some()
    }

    /// Record a freshly sampled telemetry snapshot (updating delta rates and sparklines).
    /// When `self.paused` is true, keeps the frozen snapshot intact.
    pub fn push_telemetry(&mut self, telem: Option<ShellSystemTelemetry>) {
        if self.paused && self.last_telem.is_some() {
            return;
        }
        let Some(cur) = telem else {
            return;
        };
        let avg_tenths = compute_avg_cpu_tenths(&cur, self.last_telem.as_ref());
        let ops_per_sec = compute_ops_per_sec(&cur, self.last_telem.as_ref());

        if self.cpu_history.len() >= 64 {
            self.cpu_history.pop_front();
        }
        self.cpu_history.push_back(avg_tenths);

        if self.sqpoll_history.len() >= 32 {
            self.sqpoll_history.pop_front();
        }
        self.sqpoll_history.push_back(ops_per_sec);

        self.prev_telem = self.last_telem.take();
        self.last_telem = Some(cur);
    }

    /// Return the filtered and sorted list of visible domains (with optional tree depth).
    pub fn visible_domains<'a>(
        &self,
        domains: &'a [ShellDomainEntry],
    ) -> Vec<(usize, &'a ShellDomainEntry)> {
        let needle = self.filter_text.to_ascii_lowercase();
        let mut items: Vec<&'a ShellDomainEntry> = domains
            .iter()
            .filter(|d| {
                if needle.is_empty() {
                    return true;
                }
                d.alias.to_ascii_lowercase().contains(&needle)
                    || trust_tier_name(d.trust_tier)
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || domain_state_name(d.state)
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();

        let cmp_domains = |a: &&ShellDomainEntry, b: &&ShellDomainEntry| {
            let ord = match self.sort {
                TopSort::Sqes => a.sqes_processed.cmp(&b.sqes_processed),
                TopSort::Memory => a.quota_used.cmp(&b.quota_used),
                TopSort::Traps => a.ring_enters.cmp(&b.ring_enters),
                TopSort::Id => a.domain_id.cmp(&b.domain_id),
                TopSort::Name => a.alias.cmp(&b.alias),
            };
            let ord = if self.sort_desc { ord.reverse() } else { ord };
            ord.then_with(|| a.domain_id.cmp(&b.domain_id))
        };

        if self.tree_mode {
            // Place root supervisor (`init` / cap 0) at depth 0, children sorted at depth 1.
            let mut roots: Vec<&'a ShellDomainEntry> = Vec::new();
            let mut children: Vec<&'a ShellDomainEntry> = Vec::new();
            for d in items {
                if d.cap_id == 0 || d.alias == "init" {
                    roots.push(d);
                } else {
                    children.push(d);
                }
            }
            children.sort_by(cmp_domains);
            let mut out = Vec::with_capacity(roots.len() + children.len());
            for r in roots {
                out.push((0usize, r));
            }
            for c in children {
                out.push((1usize, c));
            }
            out
        } else {
            items.sort_by(cmp_domains);
            items.into_iter().map(|d| (0usize, d)).collect()
        }
    }

    /// Process a single raw input byte (supporting VT100 arrows, filter typing, and hotkeys).
    pub fn handle_byte(&mut self, b: u8, domains: &[ShellDomainEntry]) -> TopAction {
        // 1. Always allow Ctrl+C to exit immediately.
        if b == 0x03 {
            return TopAction::Exit;
        }

        // 2. Active revoke confirmation prompt (`y`/`Y` confirms, anything else cancels).
        if let Some((cap_id, alias)) = self.confirm_revoke.take() {
            if matches!(b, b'y' | b'Y') {
                return TopAction::Revoke { cap_id, alias };
            }
            self.status_notice = Some(String::from("Revoke cancelled"));
            return TopAction::Continue { redraw: true };
        }

        // 3. VT100 escape sequence parser (`ESC [ A/B/H/F/5~/6~`).
        match self.esc_state {
            1 => {
                if b == b'[' {
                    self.esc_state = 2;
                    self.csi_param = 0;
                    return TopAction::Continue { redraw: false };
                }
                self.esc_state = 0;
                if self.filter_mode {
                    self.filter_mode = false;
                    return TopAction::Continue { redraw: true };
                }
            }
            2 => {
                if b.is_ascii_digit() {
                    self.csi_param = self.csi_param.saturating_mul(10).saturating_add(b - b'0');
                    return TopAction::Continue { redraw: false };
                }
                let param = self.csi_param;
                self.esc_state = 0;
                self.csi_param = 0;
                let visible_len = self.visible_domains(domains).len();
                match b {
                    b'A' => {
                        self.selected_idx = self.selected_idx.saturating_sub(1);
                        return TopAction::Continue { redraw: true };
                    }
                    b'B' => {
                        if visible_len > 0 {
                            self.selected_idx = (self.selected_idx + 1).min(visible_len - 1);
                        }
                        return TopAction::Continue { redraw: true };
                    }
                    b'H' => {
                        self.selected_idx = 0;
                        return TopAction::Continue { redraw: true };
                    }
                    b'F' => {
                        if visible_len > 0 {
                            self.selected_idx = visible_len - 1;
                        }
                        return TopAction::Continue { redraw: true };
                    }
                    b'~' => match param {
                        5 => {
                            self.selected_idx = self.selected_idx.saturating_sub(5);
                            return TopAction::Continue { redraw: true };
                        }
                        6 => {
                            if visible_len > 0 {
                                self.selected_idx = (self.selected_idx + 5).min(visible_len - 1);
                            }
                            return TopAction::Continue { redraw: true };
                        }
                        _ => return TopAction::Continue { redraw: false },
                    },
                    _ => return TopAction::Continue { redraw: false },
                }
            }
            _ => {}
        }

        if b == 0x1B {
            if self.filter_mode {
                self.filter_mode = false;
                return TopAction::Continue { redraw: true };
            }
            self.esc_state = 1;
            return TopAction::Continue { redraw: false };
        }

        // 4. Filter text-input mode.
        if self.filter_mode {
            match b {
                b'\r' | b'\n' => {
                    self.filter_mode = false;
                }
                0x7F | 0x08 => {
                    self.filter_text.pop();
                    self.selected_idx = 0;
                }
                0x15 => {
                    // Ctrl+U clears filter.
                    self.filter_text.clear();
                    self.selected_idx = 0;
                }
                0x20..=0x7E => {
                    if self.filter_text.len() < 32 {
                        self.filter_text.push(b as char);
                        self.selected_idx = 0;
                    }
                }
                _ => return TopAction::Continue { redraw: false },
            }
            return TopAction::Continue { redraw: true };
        }

        // Clear any stale transient notice on normal keypress.
        self.status_notice = None;
        let visible = self.visible_domains(domains);
        let visible_len = visible.len();

        match b {
            b'q' | b'Q' => TopAction::Exit,
            b'j' => {
                if visible_len > 0 {
                    self.selected_idx = (self.selected_idx + 1).min(visible_len - 1);
                }
                TopAction::Continue { redraw: true }
            }
            b'k' => {
                self.selected_idx = self.selected_idx.saturating_sub(1);
                TopAction::Continue { redraw: true }
            }
            b'g' => {
                self.selected_idx = 0;
                TopAction::Continue { redraw: true }
            }
            b'G' => {
                if visible_len > 0 {
                    self.selected_idx = visible_len - 1;
                }
                TopAction::Continue { redraw: true }
            }
            b'\r' | b'\n' | b'i' => {
                self.show_inspector = !self.show_inspector;
                TopAction::Continue { redraw: true }
            }
            b's' => {
                self.sort = self.sort.next();
                TopAction::Continue { redraw: true }
            }
            b'1' => {
                self.sort = TopSort::Sqes;
                TopAction::Continue { redraw: true }
            }
            b'2' => {
                self.sort = TopSort::Memory;
                TopAction::Continue { redraw: true }
            }
            b'3' => {
                self.sort = TopSort::Traps;
                TopAction::Continue { redraw: true }
            }
            b'4' => {
                self.sort = TopSort::Id;
                TopAction::Continue { redraw: true }
            }
            b'5' => {
                self.sort = TopSort::Name;
                TopAction::Continue { redraw: true }
            }
            b'r' => {
                self.sort_desc = !self.sort_desc;
                TopAction::Continue { redraw: true }
            }
            b't' => {
                self.tree_mode = !self.tree_mode;
                TopAction::Continue { redraw: true }
            }
            b'/' | b'f' => {
                self.filter_mode = true;
                TopAction::Continue { redraw: true }
            }
            b'c' => {
                if !self.filter_text.is_empty() {
                    self.filter_text.clear();
                    self.selected_idx = 0;
                }
                TopAction::Continue { redraw: true }
            }
            b'p' | b' ' => {
                self.paused = !self.paused;
                TopAction::Continue { redraw: true }
            }
            b'+' | b'=' => {
                if self.refresh_idx > 0 {
                    self.refresh_idx -= 1;
                }
                TopAction::Continue { redraw: true }
            }
            b'-' | b'_' => {
                if self.refresh_idx + 1 < REFRESH_STEPS_MS.len() {
                    self.refresh_idx += 1;
                }
                TopAction::Continue { redraw: true }
            }
            b'K' => {
                if let Some(&(_, dom)) = visible.get(self.selected_idx) {
                    if dom.cap_id == 0 || dom.alias == "init" {
                        self.status_notice = Some(String::from("Cannot revoke root supervisor 'init'"));
                    } else {
                        self.confirm_revoke = Some((CapId(dom.cap_id), dom.alias.clone()));
                    }
                }
                TopAction::Continue { redraw: true }
            }
            b'?' | b'h' => {
                self.show_help = !self.show_help;
                TopAction::Continue { redraw: true }
            }
            _ => TopAction::Continue { redraw: false },
        }
    }
}
