//! Native graphical Live System Monitor (`top --gui`) over `cairn.fb.v1` + `cairn-gpu`.
//!
//! Renders crisp BGRX8888 pixel UI into a zero-copy `MemoryObject` surface:
//! - Header bar with architecture, uptime, online CPU count, IOMMU backend & SQPOLL status.
//! - Live per-CPU horizontal usage bar charts + rolling 60-sample CPU history sparkline graph.
//! - Live RAM usage bar + domain / VCore / trap / QSBR counters.
//! - Interactive scrollable domain telemetry table (domain ID, alias, `TrustTier` badge,
//!   state, activity %, SQEs, faults, memory quota) with keyboard (`j`/`k`/Up/Down, `s` sort,
//!   `q` quit) and mouse click/scroll support.
//! - Zero busy-spinning: parks in `OP_WAIT_ANY` between input polls and 250 ms telemetry ticks.

extern crate alloc;

use alloc::format;
use alloc::string::String;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use core::ptr::NonNull;
use core::slice;

use cairn::prelude::*;
use cairn::std::{env, sys, time};
use cairn_abi::{
    ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, TrustTier, cap_rights,
    opcode,
};
use cairn_gpu::Canvas;
use cairn_rt::{SlabView, SystemRing};
use cairn_svc::fb::{FbDomainRecord, FbInputEvent, FbServiceClient, fb_input_kind};

// Evdev keycodes for table navigation and sort/quit shortcuts.
const KEY_ESC: u32 = 1;
const KEY_Q: u32 = 16;
const KEY_S: u32 = 31;
const KEY_J: u32 = 36;
const KEY_K: u32 = 37;
const KEY_UP: u32 = 103;
const KEY_PAGEUP: u32 = 104;
const KEY_DOWN: u32 = 108;
const KEY_PAGEDOWN: u32 = 109;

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
        DOM_STATE_EXITED => ("EXIT", TEXT_DIM),
        _ => ("UNK ", TEXT_DIM),
    }
}

/// Sort order cycled by pressing `s` in `top --gui`.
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
}

/// Single domain row rendered in the GUI telemetry table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DomainRow {
    pub(crate) domain_id: u32,
    pub(crate) alias: String,
    pub(crate) trust_tier: TrustTier,
    pub(crate) state: u8,
    pub(crate) cpu_pct: u8,
    pub(crate) sqes_processed: u64,
    pub(crate) faults_total: u64,
    pub(crate) quota_used: u64,
    pub(crate) quota_limit: u64,
}

/// Snapshot of system-wide metrics displayed in `top --gui`.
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

/// Stateful model for the graphical System Monitor (`top --gui`).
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
    /// Geometry cached during the last render for mouse row hit-testing.
    table_body_y: u32,
    table_row_h: u32,
    table_visible_rows: usize,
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
            table_body_y: 0,
            table_row_h: 16,
            table_visible_rows: 1,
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
    /// activity shares and applying the active [`SortMode`].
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
                alias: String::from(r.alias_str()),
                trust_tier: r.tier(),
                state: r.state,
                cpu_pct,
                sqes_processed: r.sqes_processed,
                faults_total: r.faults_total,
                quota_used: r.quota_used,
                quota_limit: r.quota_limit,
            });
        }
        self.rows = rows;
        self.sort_rows();
        self.clamp_selection();
    }

    pub(crate) fn sort_rows(&mut self) {
        match self.sort_mode {
            SortMode::DomainId => self.rows.sort_by_key(|r| r.domain_id),
            SortMode::ActivityDesc => self.rows.sort_by(|a, b| {
                b.cpu_pct
                    .cmp(&a.cpu_pct)
                    .then_with(|| b.sqes_processed.cmp(&a.sqes_processed))
                    .then_with(|| a.domain_id.cmp(&b.domain_id))
            }),
            SortMode::MemoryDesc => self.rows.sort_by(|a, b| {
                b.quota_used
                    .cmp(&a.quota_used)
                    .then_with(|| a.domain_id.cmp(&b.domain_id))
            }),
            SortMode::FaultsDesc => self.rows.sort_by(|a, b| {
                b.faults_total
                    .cmp(&a.faults_total)
                    .then_with(|| a.domain_id.cmp(&b.domain_id))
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
        self.sort_rows();
        self.clamp_selection();
    }

    /// Handles a mouse click at surface-local `(x, y)` inside the domain table.
    pub(crate) fn handle_click(&mut self, _x: i32, y: i32) -> bool {
        if y < 0 || self.rows.is_empty() || self.table_row_h == 0 {
            return false;
        }
        let py = y as u32;
        if py < self.table_body_y {
            return false;
        }
        let rel_row = ((py - self.table_body_y) / self.table_row_h) as usize;
        if rel_row >= self.table_visible_rows {
            return false;
        }
        let idx = self.scroll_offset + rel_row;
        if idx < self.rows.len() {
            self.selected = idx;
            self.clamp_selection();
            return true;
        }
        false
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

        // --- 3. Scrollable Domain Telemetry Table Card ---
        let tbl_y = row2_y + row2_h + 8;
        let tbl_h = h.saturating_sub(tbl_y + pad);
        if tbl_h < 48 {
            self.table_visible_rows = 0;
            return;
        }
        canvas.fill_rounded_rect(pad, tbl_y, inner_w, tbl_h, 6, BG_CARD);
        canvas.draw_rect_outline(pad, tbl_y, inner_w, tbl_h, BORDER_CARD);

        let tx = pad + 10;
        let tw = inner_w.saturating_sub(20);
        let tbl_hdr = format!(
            "DOMAINS ({})  [Sort: {}]   j/k:Move  s:Sort  q:Quit",
            self.rows.len(),
            self.sort_mode.label()
        );
        draw_clipped_8x8(canvas, tx, tbl_y + 8, tw, &tbl_hdr, ACCENT_CYAN, BG_CARD);

        // Column header strip
        let col_hdr_y = tbl_y + 22;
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
        let body_h = (tbl_y + tbl_h).saturating_sub(body_y + 6);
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
            return;
        }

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
        canvas.draw_char(x + (i as u32) * 8, y, ch, fg, bg);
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

/// Zero-copy `MemoryObject` pixel surface backing `top --gui`.
struct MonitorSurface {
    width: u32,
    height: u32,
    cap: CapId,
    va: u64,
    len: u64,
}

impl MonitorSurface {
    fn allocate(width: u32, height: u32) -> Option<Self> {
        let width = width.clamp(MIN_GUI_W, MAX_GUI_W);
        let height = height.clamp(MIN_GUI_H, MAX_GUI_H);
        let byte_len = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
        let pages = (byte_len as u64).div_ceil(PAGE_SIZE as u64).max(1);

        cairn::__rt::with_runtime(|rt| {
            let alloc_ud = rt.alloc_ud();
            let alloc_cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_MEM_ALLOC,
                    cap_or_grant: CapId::SELF_QUOTA.raw(),
                    user_data: alloc_ud,
                    args: [pages, 0, 0, 0],
                    ..Sqe::default()
                })
                .ok()?;
            if alloc_cqe.result < 0 {
                return None;
            }
            let cap = CapId(alloc_cqe.result as u32);
            let map_ud = rt.alloc_ud();
            let map_cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_MEM_MAP,
                    cap_or_grant: cap.raw(),
                    user_data: map_ud,
                    args: [
                        CapId::SELF_DOMAIN.raw() as u64,
                        0,
                        (cap_rights::READ | cap_rights::WRITE) as u64,
                        0,
                    ],
                    ..Sqe::default()
                })
                .ok()?;
            if map_cqe.result < (byte_len as i64) || map_cqe.aux64 == 0 {
                let close_ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_CLOSE,
                    cap_or_grant: cap.raw(),
                    user_data: close_ud,
                    ..Sqe::default()
                });
                return None;
            }
            Some(Self {
                width,
                height,
                cap,
                va: map_cqe.aux64,
                len: map_cqe.result as u64,
            })
        })
        .flatten()
    }

    fn pixels_mut(&mut self) -> &mut [u32] {
        let count = (self.width as usize) * (self.height as usize);
        unsafe { slice::from_raw_parts_mut(self.va as *mut u32, count) }
    }

    fn release(self) {
        let _ = cairn::__rt::with_runtime(|rt| {
            let unmap_ud = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: unmap_ud,
                args: [self.va, self.len, 0, 0],
                ..Sqe::default()
            });
            let close_ud = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: self.cap.raw(),
                user_data: close_ud,
                ..Sqe::default()
            });
        });
    }
}

fn connect_fb_from_env() -> Option<FbServiceClient> {
    let prod_va = env::var::<u64>("FB_PROD_VA")?;
    let cons_va = env::var::<u64>("FB_CONS_VA")?;
    let sq_va = env::var::<u64>("FB_SQ_VA")?;
    let cq_va = env::var::<u64>("FB_CQ_VA")?;
    let ring_len = env::var::<u64>("FB_RING_LEN")? as u32;
    let slab_va = env::var::<u64>("FB_SLAB_VA")?;
    let slab_slot = env::var::<u64>("FB_SLAB_SLOT")? as u16;
    let slab_gen = env::var::<u64>("FB_SLAB_GEN")? as u16;
    let slab_slot_size = env::var::<u64>("FB_SLAB_SLOT_SIZE")? as u32;
    let slab_slot_count = env::var::<u64>("FB_SLAB_SLOT_COUNT")? as u32;
    let doorbell = env::var::<CapId>("FB_DOORBELL_CAP").unwrap_or(CapId::INVALID);
    let endpoint = env::var::<CapId>("FB_ENDPOINT_CAP").unwrap_or(CapId::INVALID);

    if prod_va == 0
        || cons_va == 0
        || sq_va == 0
        || cq_va == 0
        || ring_len == 0
        || slab_va == 0
        || slab_slot_size == 0
        || slab_slot_count < 2
    {
        return None;
    }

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
            slab_slot_size,
            slab_slot_count,
        )
    };
    Some(FbServiceClient::new(ring, slab, doorbell).with_endpoint(endpoint))
}

fn reattach_surface(
    fb: &mut FbServiceClient,
    surface_id: u32,
    surface: &mut MonitorSurface,
    attach_seq: &mut u64,
    new_w: u32,
    new_h: u32,
) -> bool {
    let clamped_w = new_w.clamp(MIN_GUI_W, MAX_GUI_W);
    let clamped_h = new_h.clamp(MIN_GUI_H, MAX_GUI_H);
    if clamped_w == surface.width && clamped_h == surface.height {
        return false;
    }
    let Some(new_surf) = MonitorSurface::allocate(clamped_w, clamped_h) else {
        return false;
    };
    *attach_seq = attach_seq.wrapping_add(1);
    let token = 0x544F_5047_0000_0000u64 | (*attach_seq << 16) | (surface_id as u64);
    let ok = cairn::__rt::with_runtime(|rt| {
        fb.surface_attach_mem(
            &mut rt.sys,
            surface_id,
            new_surf.width,
            new_surf.height,
            new_surf.cap,
            token,
        )
        .is_ok()
    })
    .unwrap_or(false);
    if ok {
        let old = core::mem::replace(surface, new_surf);
        old.release();
        true
    } else {
        new_surf.release();
        false
    }
}

fn fetch_domain_records(fb: &mut FbServiceClient) -> Vec<FbDomainRecord> {
    let mut buf = [FbDomainRecord::default(); 32];
    if let Some(Ok(n)) = cairn::__rt::with_runtime(|rt| fb.query_domains(&mut rt.sys, &mut buf)) {
        if n > 0 {
            return buf[..n].to_vec();
        }
    }
    // Fallback to `cairn.proc.v1` domain query when available.
    if let Ok(doms) = sys::domains() {
        return doms
            .into_iter()
            .map(|d| {
                FbDomainRecord::new(
                    d.domain_id,
                    d.trust_tier,
                    d.state.clamp(0, 255) as u8,
                    d.tap_active,
                    d.sqes_processed,
                    d.faults_inline.saturating_add(d.faults_pager),
                    d.quota_used,
                    d.quota_limit,
                    d.ring_enters,
                    &d.alias,
                )
            })
            .collect();
    }
    Vec::new()
}

/// Entrypoint for `top --gui`: connects to `fb-svc`, creates `"Cairn System Monitor"`,
/// and runs the zero-busy-spin `OP_WAIT_ANY` live monitor loop.
pub(crate) fn run_gui() -> Result<()> {
    let mut fb = connect_fb_from_env()
        .ok_or(Error::NotAvailable("fb-svc channel (launch inside `just gui`)"))?;
    let mut surface = MonitorSurface::allocate(DEFAULT_GUI_W, DEFAULT_GUI_H)
        .ok_or(Error::NotAvailable("MemoryObject backing"))?;
    let mut attach_seq: u64 = 1;

    let surface_id = cairn::__rt::try_with_runtime(|rt| {
        let sys_ring: &mut SystemRing = &mut rt.sys;
        let sid = fb
            .surface_create(
                sys_ring,
                surface.width,
                surface.height,
                TrustTier::System,
                "Cairn System Monitor",
            )
            .map_err(Error::Errno)?;
        let token = 0x544F_5047_0000_0000u64 | (attach_seq << 16) | (sid as u64);
        fb.surface_attach_mem(
            sys_ring,
            sid,
            surface.width,
            surface.height,
            surface.cap,
            token,
        )
        .map_err(Error::Errno)?;
        Ok(sid)
    })?;

    // Match compositor-assigned tile dimensions immediately.
    if let Some(Ok((tile_w, tile_h))) =
        cairn::__rt::with_runtime(|rt| fb.surface_resize_info(&mut rt.sys, surface_id))
    {
        if tile_w >= MIN_GUI_W && tile_h >= MIN_GUI_H {
            let _ = reattach_surface(
                &mut fb,
                surface_id,
                &mut surface,
                &mut attach_seq,
                tile_w,
                tile_h,
            );
        }
    }

    let mut state = GuiMonitorState::new();
    let mut events = [FbInputEvent::default(); 16];
    let mut last_sample_ns = 0u64;
    let mut need_redraw = true;
    let mut tick_fallback = 0u32;

    loop {
        let now_ns = time::now_ns();
        let should_sample = last_sample_ns == 0
            || now_ns.saturating_sub(last_sample_ns) >= TELEMETRY_INTERVAL_NS
            || (now_ns == 0 && (tick_fallback % 6) == 0);
        if should_sample {
            last_sample_ns = now_ns;
            if let Ok(t) = sys::telemetry() {
                state.update_telemetry(&t);
            }
            let doms = fetch_domain_records(&mut fb);
            if !doms.is_empty() {
                state.update_domains(&doms);
            }
            need_redraw = true;
        }

        if need_redraw {
            let sw = surface.width;
            let sh = surface.height;
            {
                let mut canvas = Canvas::new(sw, sh, sw, surface.pixels_mut());
                state.render(&mut canvas);
            }
            let present_ok = cairn::__rt::with_runtime(|rt| {
                fb.surface_present(&mut rt.sys, surface_id, 0, 0, sw, sh)
                    .is_ok()
            })
            .unwrap_or(false);
            if !present_ok {
                break;
            }
            need_redraw = false;
        }

        // Poll compositor input events; Err indicates surface closed via [x] or Super+Q.
        let poll_res = cairn::__rt::with_runtime(|rt| {
            fb.poll_input(&mut rt.sys, surface_id, &mut events)
        });
        let n = match poll_res {
            Some(Ok(count)) => count,
            Some(Err(_)) | None => break,
        };

        let mut should_exit = false;
        for ev in &events[..n] {
            match ev.kind {
                fb_input_kind::RESIZE => {
                    if ev.x > 0
                        && ev.y > 0
                        && reattach_surface(
                            &mut fb,
                            surface_id,
                            &mut surface,
                            &mut attach_seq,
                            ev.x as u32,
                            ev.y as u32,
                        )
                    {
                        need_redraw = true;
                    }
                }
                fb_input_kind::POINTER_BUTTON if ev.pressed() && ev.ascii_or_btn == 0 => {
                    if state.handle_click(ev.x, ev.y) {
                        need_redraw = true;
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
                fb_input_kind::KEY if ev.pressed() => {
                    let ascii = ev.ascii();
                    if ev.code == KEY_Q
                        || ev.code == KEY_ESC
                        || ascii == Some(b'q')
                        || ascii == Some(b'Q')
                        || ascii == Some(0x03)
                    {
                        should_exit = true;
                        break;
                    } else if ev.code == KEY_J || ev.code == KEY_DOWN || ascii == Some(b'j') {
                        state.select_next(1);
                        need_redraw = true;
                    } else if ev.code == KEY_K || ev.code == KEY_UP || ascii == Some(b'k') {
                        state.select_prev(1);
                        need_redraw = true;
                    } else if ev.code == KEY_PAGEDOWN {
                        state.select_next(5);
                        need_redraw = true;
                    } else if ev.code == KEY_PAGEUP {
                        state.select_prev(5);
                        need_redraw = true;
                    } else if ev.code == KEY_S || ascii == Some(b's') || ascii == Some(b'S') {
                        state.cycle_sort();
                        need_redraw = true;
                    }
                }
                _ => {}
            }
        }
        if should_exit {
            break;
        }

        if !need_redraw {
            tick_fallback = tick_fallback.wrapping_add(1);
            let elapsed = time::now_ns().saturating_sub(last_sample_ns);
            let wait_ns = TELEMETRY_INTERVAL_NS
                .saturating_sub(elapsed)
                .clamp(5_000_000, INPUT_WAIT_SLICE_NS);
            let _ = cairn::__rt::with_runtime(|rt| {
                let wait_ud = rt.alloc_ud();
                let _ = rt.sys.wait_any(
                    [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                    wait_ns,
                    wait_ud,
                );
            });
        }
    }

    let _ = cairn::__rt::with_runtime(|rt| {
        let _ = fb.surface_destroy(&mut rt.sys, surface_id);
    });
    surface.release();
    Ok(())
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
            FbDomainRecord::new(3, TrustTier::System, 1, false, 3000, 1, 4_000_000, 48_000_000, 90, "fb0"),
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
}
