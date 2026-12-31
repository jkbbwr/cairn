//! `btop`-style dashboard frame renderer, box-drawing primitives, and sparklines.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::{PAGE_SIZE, TrustTier};

use crate::commands::format_human_size;
use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_MAGENTA, BOLD_RED, BOLD_WHITE, CYAN, DIM_GRAY, GREEN, MAGENTA, RED,
    RESET, YELLOW,
};
use crate::{
    ShellCpuStat, ShellDomainEntry, ShellSysInfo, ShellSystemTelemetry, cpu_role_tag,
    domain_state_name, iommu_kind_name, trust_tier_name,
};

use super::header::{
    allocate_3_bars, compute_ops_per_sec, cpu_role_color, render_slab_bar, render_two_segment_bar,
    write_bar_segment,
};
use super::state::{MIN_TERM_COLS, MIN_TERM_ROWS};
use super::{TopState, format_hms};

/// Unicode block sparkline ramp (8 levels, from flat to full height).
const SPARK_CHARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

impl TopState {
    /// Render the complete flicker-free `btop`/`htop` dashboard frame into `out`.
    pub fn render(
        &mut self,
        fallback_info: Option<&ShellSysInfo>,
        fallback_uptime_ns: u64,
        domains: &[ShellDomainEntry],
        out: &mut String,
    ) {
        out.clear();
        if self.first_frame {
            out.push_str("\x1b[?25l\x1b[2J\x1b[H");
            self.first_frame = false;
        } else {
            out.push_str("\x1b[?25l\x1b[H");
        }

        let cols = self.term_cols.clamp(MIN_TERM_COLS, 240);
        let rows = self.term_rows.clamp(MIN_TERM_ROWS, 120);
        let inner_w = cols.saturating_sub(2);
        let mut lines_emitted = 0usize;

        if let Some(cur) = self.last_telem.as_ref() {
            let prev = self.prev_telem.as_ref();
            let avg_tenths = self
                .cpu_history
                .back()
                .copied()
                .unwrap_or_else(|| compute_avg_cpu_tenths(cur, prev));
            let avg_w = avg_tenths / 10;
            let avg_f = avg_tenths % 10;

            // 1. CPU Panel with per-core meters + live sparklines.
            let pause_badge = if self.paused { " [PAUSED]" } else { "" };
            let cpu_title = format!(
                " CPU {avg_w}.{avg_f}% avg │ {} cores │ {}ms{pause_badge} ",
                cur.online_cpus,
                self.refresh_ms()
            );
            write_box_top(out, &cpu_title, BOLD_CYAN, cols);
            lines_emitted += 1;

            let online_cpus: Vec<&ShellCpuStat> = cur.cpus.iter().filter(|c| c.online).collect();
            let two_col_cpus = inner_w >= 62;

            if !online_cpus.is_empty() {
                if two_col_cpus {
                    let col_w = inner_w.saturating_sub(4) / 2;
                    let cpu_bar_w = col_w.saturating_sub(18).max(4);
                    let half = online_cpus.len().div_ceil(2);
                    for row in 0..half {
                        let mut line = String::with_capacity(cols + 96);
                        render_btop_cpu_meter(online_cpus[row], prev, cpu_bar_w, &mut line);
                        if let Some(right_cpu) = online_cpus.get(row + half) {
                            line.push_str("  ");
                            render_btop_cpu_meter(right_cpu, prev, cpu_bar_w, &mut line);
                        }
                        write_box_row(out, &line, inner_w);
                        lines_emitted += 1;
                    }
                } else {
                    let cpu_bar_w = inner_w.saturating_sub(20).max(4);
                    for cpu in &online_cpus {
                        let mut line = String::with_capacity(cols + 64);
                        render_btop_cpu_meter(cpu, prev, cpu_bar_w, &mut line);
                        write_box_row(out, &line, inner_w);
                        lines_emitted += 1;
                    }
                }
            }

            // Sparkline history row (CPU Load + SQPOLL ops/s + Uptime).
            let uptime_str = format_hms(cur.uptime_ns);
            if rows >= 18 {
                let mut spark_line = String::with_capacity(cols + 128);
                if inner_w >= 60 {
                    let sq_spark_w = if inner_w >= 96 { 18 } else { 10 };
                    let cpu_spark_w = inner_w
                        .saturating_sub(sq_spark_w + uptime_str.len() + 26)
                        .clamp(8, 48);
                    let _ = write!(spark_line, "{BOLD_CYAN}Load{RESET} ");
                    render_cpu_sparkline(&self.cpu_history, cpu_spark_w, &mut spark_line);
                    let _ = write!(spark_line, "  {CYAN}SQPOLL{RESET} ");
                    render_rate_sparkline(&self.sqpoll_history, sq_spark_w, CYAN, &mut spark_line);
                    let _ = write!(
                        spark_line,
                        "  {DIM_GRAY}Up{RESET} {BOLD_WHITE}{uptime_str}{RESET}"
                    );
                } else {
                    let cpu_spark_w = inner_w.saturating_sub(uptime_str.len() + 14).clamp(6, 28);
                    let _ = write!(spark_line, "{BOLD_CYAN}Load{RESET} ");
                    render_cpu_sparkline(&self.cpu_history, cpu_spark_w, &mut spark_line);
                    let _ = write!(
                        spark_line,
                        "  {DIM_GRAY}Up{RESET} {BOLD_WHITE}{uptime_str}{RESET}"
                    );
                }
                write_box_row(out, &spark_line, inner_w);
                lines_emitted += 1;
            }

            write_box_bottom(out, cols);
            lines_emitted += 1;

            // 2. Memory, BufferSlabs, QSBR & Kernel Telemetry Panel.
            let total_bytes = cur.total_frames.saturating_mul(PAGE_SIZE as u64);
            let used_frames = cur.total_frames.saturating_sub(cur.free_frames);
            let used_bytes = used_frames.saturating_mul(PAGE_SIZE as u64);
            let slab_frames = cur.slab_frames.min(used_frames);
            let domain_frames = used_frames.saturating_sub(slab_frames);
            let slab_bytes = cur.slab_frames.saturating_mul(PAGE_SIZE as u64);
            let quar_bytes = cur.qsbr_quarantined.saturating_mul(PAGE_SIZE as u64);
            let mem_pct = if cur.total_frames > 0 {
                ((used_frames as u128) * 100 / (cur.total_frames as u128)) as u64
            } else {
                0
            };

            let mem_title = format!(
                " Memory & Kernel ({mem_pct}% used │ {} IOMMU) ",
                iommu_kind_name(cur.iommu_kind)
            );
            write_box_top(out, &mem_title, BOLD_GREEN, cols);
            lines_emitted += 1;

            let compact_mem = cols < 94;
            let res_inner_w = if compact_mem {
                (inner_w / 2).saturating_sub(8).clamp(14, 28)
            } else {
                (inner_w / 2).saturating_sub(7).clamp(24, 52)
            };

            let mem_label = format!(
                "{}/{}",
                format_human_size(used_bytes),
                format_human_size(total_bytes)
            );
            let mut r1 = String::with_capacity(cols + 96);
            render_two_segment_bar(
                "Mem",
                BOLD_CYAN,
                domain_frames,
                GREEN,
                slab_frames,
                YELLOW,
                cur.total_frames,
                &mem_label,
                res_inner_w,
                &mut r1,
            );
            if compact_mem {
                let _ = write!(
                    r1,
                    "  {BOLD_CYAN}Doms:{RESET} {BOLD_WHITE}{}{RESET} ({BOLD_WHITE}{}{RESET} VC, {BOLD_GREEN}{}{RESET} run)",
                    domains.len(),
                    cur.active_vcores,
                    cur.running_vcores
                );
            } else {
                let _ = write!(
                    r1,
                    "  {BOLD_CYAN}Domains:{RESET} {BOLD_WHITE}{}{RESET} visible, {BOLD_WHITE}{}{RESET} VCores ({BOLD_GREEN}{}{RESET} run)",
                    domains.len(),
                    cur.active_vcores,
                    cur.running_vcores
                );
            }
            write_box_row(out, &r1, inner_w);
            lines_emitted += 1;

            let slb_label = format!(
                "{}/{}",
                format_human_size(slab_bytes),
                format_human_size(total_bytes)
            );
            let ops_per_sec = compute_ops_per_sec(cur, prev);
            let traps_per_sec = compute_traps_per_sec(cur, prev);
            let mut r2 = String::with_capacity(cols + 96);
            render_slab_bar(cur, &slb_label, res_inner_w, &mut r2);
            if compact_mem {
                let _ = write!(
                    r2,
                    "  {BOLD_CYAN}Rings:{RESET}{BOLD_WHITE}{}{RESET} {BOLD_CYAN}SQP:{RESET}{BOLD_WHITE}{}{RESET}({BOLD_GREEN}{ops_per_sec}/s{RESET}) {BOLD_CYAN}Tr:{RESET}{}",
                    cur.active_rings, cur.sqpoll_total_ops, cur.trap_total_count
                );
            } else {
                let _ = write!(
                    r2,
                    "  {BOLD_CYAN}Rings:{RESET} {BOLD_WHITE}{}{RESET} │ {BOLD_CYAN}SQPOLL:{RESET} {BOLD_WHITE}{}{RESET} ({BOLD_GREEN}{ops_per_sec}/s{RESET}) │ {BOLD_CYAN}Traps:{RESET} {BOLD_WHITE}{}{RESET} ({traps_per_sec}/s)",
                    cur.active_rings, cur.sqpoll_total_ops, cur.trap_total_count
                );
            }
            write_box_row(out, &r2, inner_w);
            lines_emitted += 1;

            let qsb_label = format!("{} ep={}", format_human_size(quar_bytes), cur.qsbr_epoch);
            let mut r3 = String::with_capacity(cols + 96);
            render_two_segment_bar(
                "Qsb",
                BOLD_MAGENTA,
                cur.qsbr_quarantined,
                MAGENTA,
                0,
                MAGENTA,
                cur.total_frames,
                &qsb_label,
                res_inner_w,
                &mut r3,
            );
            if compact_mem {
                let _ = write!(
                    r3,
                    "  {BOLD_CYAN}IOMMU:{RESET}{BOLD_GREEN}{}{RESET}({}d) {BOLD_CYAN}Up:{RESET}{BOLD_WHITE}{uptime_str}{RESET}",
                    iommu_kind_name(cur.iommu_kind),
                    cur.iommu_domains,
                );
            } else {
                let _ = write!(
                    r3,
                    "  {BOLD_CYAN}IOMMU:{RESET} {BOLD_GREEN}{}{RESET} ({} doms) │ {BOLD_CYAN}Uptime:{RESET} {BOLD_WHITE}{uptime_str}{RESET}",
                    iommu_kind_name(cur.iommu_kind),
                    cur.iommu_domains,
                );
            }
            write_box_row(out, &r3, inner_w);
            lines_emitted += 1;

            write_box_bottom(out, cols);
            lines_emitted += 1;
        } else if let Some(info) = fallback_info {
            let total_bytes = info.total_frames * PAGE_SIZE as u64;
            let free_bytes = info.free_frames * PAGE_SIZE as u64;
            let used_bytes = total_bytes.saturating_sub(free_bytes);
            let title = format!(" cairn top — {} ", info.arch_name);
            write_box_top(out, &title, BOLD_CYAN, cols);
            let line = format!(
                "{BOLD_CYAN}CPUs:{RESET} {} │ {BOLD_CYAN}RAM:{RESET} {}/{} │ {BOLD_CYAN}SQPOLL:{RESET} {} │ {BOLD_CYAN}IOMMU:{RESET} {BOLD_GREEN}{}{RESET} │ up {}",
                info.online_cpus,
                format_human_size(used_bytes),
                format_human_size(total_bytes),
                info.sqpoll_serviced,
                iommu_kind_name(info.iommu_kind),
                format_hms(fallback_uptime_ns)
            );
            write_box_row(out, &line, inner_w);
            write_box_bottom(out, cols);
            lines_emitted += 3;
        }

        // 3. Interactive Domains Panel (if domains list is provided).
        let visible = self.visible_domains(domains);
        if !visible.is_empty() && self.selected_idx >= visible.len() {
            self.selected_idx = visible.len() - 1;
        } else if visible.is_empty() {
            self.selected_idx = 0;
        }

        if !domains.is_empty() {
            let inspector_lines = if self.show_inspector && !visible.is_empty() {
                4
            } else {
                0
            };
            let help_lines = if self.show_help { 5 } else { 0 };
            let footer_lines = 1; // hotkey/status bar
            let chrome_lines = lines_emitted + 3 + inspector_lines + help_lines + footer_lines;
            let max_rows = rows.saturating_sub(chrome_lines).max(1);

            if self.selected_idx < self.scroll_offset {
                self.scroll_offset = self.selected_idx;
            } else if self.selected_idx >= self.scroll_offset + max_rows {
                self.scroll_offset = self.selected_idx + 1 - max_rows;
            }

            let arrow = if self.sort_desc { "▼" } else { "▲" };
            let tree_badge = if self.tree_mode { " │ TREE" } else { "" };
            let filter_badge = if self.filter_mode {
                format!(" │ /{}█", self.filter_text)
            } else if !self.filter_text.is_empty() {
                format!(" │ filter: {}", self.filter_text)
            } else {
                String::new()
            };
            let dom_title = format!(
                " Domains [{}/{}] (sort: {} {arrow}{tree_badge}{filter_badge}) ",
                visible.len(),
                domains.len(),
                self.sort.label()
            );
            write_box_top(out, &dom_title, BOLD_WHITE, cols);

            let wide_table = cols >= 90;
            let compact_alias_w = inner_w.saturating_sub(54).clamp(10, 18);
            let hdr = if wide_table {
                format!(
                    " {BOLD_WHITE}{:<5} {:<4} {:<14} {:<9} {:<7} {:>8} {:>7} {:>6} {:<15}{RESET}",
                    "CAP", "ID", "ALIAS", "TIER", "STATE", "SQES", "TRAPS", "FAULTS", "QUOTA"
                )
            } else {
                format!(
                    " {BOLD_WHITE}{:<4} {:<aw$} {:<4} {:<4} {:>7} {:>6} {:>4} {:<13}{RESET}",
                    "ID",
                    "ALIAS",
                    "TIER",
                    "STAT",
                    "SQES",
                    "TRAPS",
                    "FLT",
                    "QUOTA",
                    aw = compact_alias_w
                )
            };
            write_box_row(out, &hdr, inner_w);

            if visible.is_empty() {
                write_box_row(
                    out,
                    &format!("  {DIM_GRAY}(no domains match filter){RESET}"),
                    inner_w,
                );
            } else {
                let end = (self.scroll_offset + max_rows).min(visible.len());
                for (vis_idx, &(depth, d)) in visible[self.scroll_offset..end].iter().enumerate() {
                    let global_idx = self.scroll_offset + vis_idx;
                    let is_sel = global_idx == self.selected_idx;
                    let prefix = if depth > 0 {
                        if global_idx + 1 == visible.len() {
                            "└─"
                        } else {
                            "├─"
                        }
                    } else {
                        ""
                    };
                    let alias_disp = format!("{prefix}{}", d.alias);
                    let cap_s = format!("@{}", d.cap_id);
                    let id_s = format!("#{}", d.domain_id);
                    let tier_s = trust_tier_name(d.trust_tier);
                    let tier_short = match d.trust_tier {
                        TrustTier::Kernel => "KRN",
                        TrustTier::System => "SYS",
                        TrustTier::User => "USR",
                        TrustTier::Untrusted => "UNT",
                    };
                    let state_s = domain_state_name(d.state);
                    let faults = d.faults_inline.saturating_add(d.faults_pager);
                    let quota_s = format!(
                        "{}/{}",
                        format_human_size(d.quota_used),
                        format_human_size(d.quota_limit)
                    );
                    let tap_s = if d.tap_active { " [TAP]" } else { "" };

                    let state_color = match state_s {
                        "RUN" => BOLD_GREEN,
                        "PARK" => CYAN,
                        "FAULT" | "DEAD" => BOLD_RED,
                        _ => YELLOW,
                    };
                    let tier_color = match d.trust_tier {
                        TrustTier::Kernel | TrustTier::System => BOLD_CYAN,
                        TrustTier::User => GREEN,
                        TrustTier::Untrusted => YELLOW,
                    };

                    let row_str = if wide_table {
                        if is_sel {
                            format!(
                                "\x1b[7m▶{:<5} {:<4} {:<14} {:<9} {:<7} {:>8} {:>7} {:>6} {:<15}{tap_s}\x1b[0m",
                                cap_s, id_s, alias_disp, tier_s, state_s, d.sqes_processed,
                                d.ring_enters, faults, quota_s
                            )
                        } else {
                            format!(
                                " {BOLD_CYAN}{:<5}{RESET} {DIM_GRAY}{:<4}{RESET} {BOLD_WHITE}{:<14}{RESET} {tier_color}{:<9}{RESET} {state_color}{:<7}{RESET} {:>8} {:>7} {:>6} {DIM_GRAY}{:<15}{RESET}{BOLD_MAGENTA}{tap_s}{RESET}",
                                cap_s, id_s, alias_disp, tier_s, state_s, d.sqes_processed,
                                d.ring_enters, faults, quota_s
                            )
                        }
                    } else {
                        let alias_fit = truncate_chars(&alias_disp, compact_alias_w);
                        if is_sel {
                            format!(
                                "\x1b[7m▶{:<4} {:<aw$} {:<4} {:<4} {:>7} {:>6} {:>4} {:<13}{tap_s}\x1b[0m",
                                id_s,
                                alias_fit,
                                tier_short,
                                state_s,
                                d.sqes_processed,
                                d.ring_enters,
                                faults,
                                quota_s,
                                aw = compact_alias_w
                            )
                        } else {
                            format!(
                                " {DIM_GRAY}{:<4}{RESET} {BOLD_WHITE}{:<aw$}{RESET} {tier_color}{:<4}{RESET} {state_color}{:<4}{RESET} {:>7} {:>6} {:>4} {DIM_GRAY}{:<13}{RESET}{BOLD_MAGENTA}{tap_s}{RESET}",
                                id_s,
                                alias_fit,
                                tier_short,
                                state_s,
                                d.sqes_processed,
                                d.ring_enters,
                                faults,
                                quota_s,
                                aw = compact_alias_w
                            )
                        }
                    };
                    write_box_row(out, &row_str, inner_w);
                }
            }
            write_box_bottom(out, cols);

            // 4. Optional Domain Inspector Drawer (`Enter` or `i`).
            if self.show_inspector
                && let Some(&(_, d)) = visible.get(self.selected_idx)
            {
                let insp_title = format!(" Inspect: {} (@{}, #{}) ", d.alias, d.cap_id, d.domain_id);
                write_box_top(out, &insp_title, BOLD_MAGENTA, cols);
                let l1 = format!(
                    "{BOLD_CYAN}Tier:{RESET} {} │ {BOLD_CYAN}State:{RESET} {} │ {BOLD_CYAN}SQEs:{RESET} {} │ {BOLD_CYAN}RingEnters:{RESET} {} │ {BOLD_CYAN}Faults:{RESET} {} inline / {} pager │ {BOLD_CYAN}Tap:{RESET} {}",
                    trust_tier_name(d.trust_tier),
                    domain_state_name(d.state),
                    d.sqes_processed,
                    d.ring_enters,
                    d.faults_inline,
                    d.faults_pager,
                    if d.tap_active { "ACTIVE" } else { "off" }
                );
                write_box_row(out, &l1, inner_w);

                let q_pct = if d.quota_limit > 0 {
                    ((d.quota_used as u128) * 100 / (d.quota_limit as u128)).min(100) as u64
                } else {
                    0
                };
                let q_label = format!(
                    "{}/{} ({q_pct}%)",
                    format_human_size(d.quota_used),
                    format_human_size(d.quota_limit)
                );
                let mut l2 = String::with_capacity(cols + 64);
                render_two_segment_bar(
                    "Quota",
                    BOLD_CYAN,
                    d.quota_used,
                    if q_pct >= 85 {
                        RED
                    } else if q_pct >= 60 {
                        YELLOW
                    } else {
                        GREEN
                    },
                    0,
                    GREEN,
                    d.quota_limit.max(1),
                    &q_label,
                    inner_w.saturating_sub(12).clamp(24, 72),
                    &mut l2,
                );
                write_box_row(out, &l2, inner_w);
                write_box_bottom(out, cols);
            }
        }

        // 5. Optional Inline Keybindings Help Panel (`?` or `h`).
        if self.show_help {
            write_box_top(out, " Keybindings ", YELLOW, cols);
            write_box_row(
                out,
                "↑/↓ j/k: select   PgUp/PgDn g/G: jump   Enter/i: inspect domain   t: tree view",
                inner_w,
            );
            write_box_row(
                out,
                "s: cycle sort   1-5: SQEs/MEM/TRAPS/ID/NAME   r: reverse sort   /: filter (c clear)",
                inner_w,
            );
            write_box_row(
                out,
                "p/Space: pause   +/-: faster/slower refresh   K: revoke domain   ?/h: help   q: quit",
                inner_w,
            );
            write_box_bottom(out, cols);
        }

        // 6. Bottom Status / Action Bar (strictly clipped to `cols - 1` so it never wraps
        //    onto an extra row and scrolls the CPU panel off-screen).
        let footer = if let Some((cap_id, ref alias)) = self.confirm_revoke {
            format!(
                "{BOLD_RED}Revoke domain '{alias}' (@{})? Press [y] to confirm or any key to cancel{RESET}",
                cap_id.raw()
            )
        } else if self.filter_mode {
            format!(
                "{BOLD_CYAN}Filter:{RESET} {}█  {DIM_GRAY}(Enter/Esc finish, Ctrl+U clear){RESET}",
                self.filter_text
            )
        } else if let Some(ref notice) = self.status_notice {
            format!("{YELLOW}{notice}{RESET}")
        } else if domains.is_empty() {
            format!(
                "{DIM_GRAY}p Pause  ± Rate ({}ms)  ? Help  q Quit ({cols}×{rows}){RESET}",
                self.refresh_ms(),
            )
        } else if cols < 96 {
            format!(
                "{DIM_GRAY}↑↓ Sel  Enter Insp  s Sort  / Filt  p Pause  ±{}ms  K Kill  ? Help  q Quit{RESET}",
                self.refresh_ms()
            )
        } else {
            format!(
                "{DIM_GRAY}↑↓/jk Sel  Enter Insp  s Sort  r Rev  t Tree  / Filt  p Pause  ± {}ms  K Kill  ? Help  q Quit{RESET}",
                self.refresh_ms()
            )
        };
        write_truncated_ansi(out, &footer, cols.saturating_sub(1));
        out.push_str(RESET);
        out.push_str("\x1b[K\x1b[J");
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
}

fn write_box_top(out: &mut String, title: &str, color: &str, total_cols: usize) {
    let inner = total_cols.saturating_sub(2);
    let max_title = inner.saturating_sub(1);
    let title_fit = truncate_chars(title, max_title);
    let title_chars = title_fit.chars().count();
    let _ = write!(out, "{DIM_GRAY}╭─{RESET}{color}{title_fit}{RESET}{DIM_GRAY}");
    let dashes = inner.saturating_sub(title_chars + 1);
    for _ in 0..dashes {
        out.push('─');
    }
    out.push_str("╮");
    out.push_str(RESET);
    out.push_str("\x1b[K\n");
}

fn write_box_bottom(out: &mut String, total_cols: usize) {
    out.push_str(DIM_GRAY);
    out.push('╰');
    for _ in 0..total_cols.saturating_sub(2) {
        out.push('─');
    }
    out.push('╯');
    out.push_str(RESET);
    out.push_str("\x1b[K\n");
}

fn write_box_row(out: &mut String, content: &str, inner_w: usize) {
    let _ = write!(out, "{DIM_GRAY}│{RESET} ");
    let vis = visible_len_ansi(content);
    let max_vis = inner_w.saturating_sub(2);
    if vis <= max_vis {
        out.push_str(content);
        for _ in 0..(max_vis - vis) {
            out.push(' ');
        }
    } else {
        write_truncated_ansi(out, content, max_vis);
        out.push_str(RESET);
    }
    let _ = write!(out, " {DIM_GRAY}│{RESET}\x1b[K\n");
}

fn visible_len_ansi(s: &str) -> usize {
    let mut len = 0usize;
    let mut in_esc = false;
    for ch in s.chars() {
        if in_esc {
            if ch.is_ascii_alphabetic() {
                in_esc = false;
            }
        } else if ch == '\x1b' {
            in_esc = true;
        } else {
            len += 1;
        }
    }
    len
}

fn write_truncated_ansi(out: &mut String, s: &str, max_vis: usize) {
    let mut vis = 0usize;
    let mut in_esc = false;
    for ch in s.chars() {
        if in_esc {
            out.push(ch);
            if ch.is_ascii_alphabetic() {
                in_esc = false;
            }
        } else if ch == '\x1b' {
            in_esc = true;
            out.push(ch);
        } else {
            if vis >= max_vis {
                break;
            }
            out.push(ch);
            vis += 1;
        }
    }
}

pub(super) fn compute_avg_cpu_tenths(
    cur: &ShellSystemTelemetry,
    prev: Option<&ShellSystemTelemetry>,
) -> u16 {
    let mut sum: u64 = 0;
    let mut count: u64 = 0;
    for cpu in cur.cpus.iter().filter(|c| c.online) {
        let (u, k, s, idle) = match prev
            .and_then(|p| p.cpus.iter().find(|pc| pc.cpu_id == cpu.cpu_id))
        {
            Some(pc) => (
                cpu.user_ticks.saturating_sub(pc.user_ticks),
                cpu.kernel_ticks.saturating_sub(pc.kernel_ticks),
                cpu.sqpoll_ticks.saturating_sub(pc.sqpoll_ticks),
                cpu.idle_ticks.saturating_sub(pc.idle_ticks),
            ),
            None => (
                cpu.user_ticks,
                cpu.kernel_ticks,
                cpu.sqpoll_ticks,
                cpu.idle_ticks,
            ),
        };
        let busy = u.saturating_add(k).saturating_add(s);
        let total = busy.saturating_add(idle);
        let tenths = if total > 0 {
            (((busy as u128) * 1000) / (total as u128)).min(1000) as u64
        } else {
            0
        };
        sum += tenths;
        count += 1;
    }
    if count == 0 {
        0
    } else {
        (sum / count).min(1000) as u16
    }
}

fn compute_traps_per_sec(cur: &ShellSystemTelemetry, prev: Option<&ShellSystemTelemetry>) -> u64 {
    match prev {
        Some(p) => {
            let dt_ns = cur.uptime_ns.saturating_sub(p.uptime_ns);
            let dtraps = cur.trap_total_count.saturating_sub(p.trap_total_count);
            if dt_ns > 0 {
                (((dtraps as u128) * 1_000_000_000) / (dt_ns as u128)) as u64
            } else {
                0
            }
        }
        None => {
            if cur.uptime_ns > 0 {
                (((cur.trap_total_count as u128) * 1_000_000_000) / (cur.uptime_ns as u128)) as u64
            } else {
                0
            }
        }
    }
}

fn render_btop_cpu_meter(
    cpu: &ShellCpuStat,
    prev: Option<&ShellSystemTelemetry>,
    cpu_bar_w: usize,
    out: &mut String,
) {
    let (user, kern, sqpoll, idle) = match prev
        .and_then(|p| p.cpus.iter().find(|pc| pc.cpu_id == cpu.cpu_id))
    {
        Some(pc) => (
            cpu.user_ticks.saturating_sub(pc.user_ticks),
            cpu.kernel_ticks.saturating_sub(pc.kernel_ticks),
            cpu.sqpoll_ticks.saturating_sub(pc.sqpoll_ticks),
            cpu.idle_ticks.saturating_sub(pc.idle_ticks),
        ),
        None => (
            cpu.user_ticks,
            cpu.kernel_ticks,
            cpu.sqpoll_ticks,
            cpu.idle_ticks,
        ),
    };

    let busy = user.saturating_add(kern).saturating_add(sqpoll);
    let total = busy.saturating_add(idle);
    let tenths = if total > 0 {
        (((busy as u128) * 1000) / (total as u128)).min(1000) as u64
    } else {
        0
    };
    let pct_whole = tenths / 10;
    let pct_frac = tenths % 10;

    let (u_cells, k_cells, s_cells) = allocate_3_bars(user, kern, sqpoll, total, cpu_bar_w);
    let empty_cells = cpu_bar_w.saturating_sub(u_cells + k_cells + s_cells);

    let role = cpu_role_tag(cpu.role);
    let role_color = cpu_role_color(cpu.role);
    let pct_color = if pct_whole >= 80 {
        BOLD_RED
    } else if pct_whole >= 45 {
        YELLOW
    } else {
        BOLD_WHITE
    };

    let _ = write!(out, "{BOLD_CYAN}{:>2}{RESET}[", cpu.cpu_id);
    write_bar_segment(out, GREEN, '█', u_cells);
    write_bar_segment(out, RED, '█', k_cells);
    write_bar_segment(out, CYAN, '█', s_cells);
    write_bar_segment(out, DIM_GRAY, '░', empty_cells);
    let _ = write!(
        out,
        " {pct_color}{pct_whole:>3}.{pct_frac}%{RESET} {role_color}{role:<6}{RESET}]"
    );
}

fn render_cpu_sparkline(history: &VecDeque<u16>, width: usize, out: &mut String) {
    let pad = width.saturating_sub(history.len());
    if pad > 0 {
        out.push_str(DIM_GRAY);
        for _ in 0..pad {
            out.push('▁');
        }
        out.push_str(RESET);
    }
    let skip = history.len().saturating_sub(width);
    for &tenths in history.iter().skip(skip) {
        let level = (((tenths as usize) * 7) / 1000).min(7);
        let color = if tenths >= 800 {
            RED
        } else if tenths >= 450 {
            YELLOW
        } else {
            GREEN
        };
        out.push_str(color);
        out.push(SPARK_CHARS[level]);
    }
    out.push_str(RESET);
}

fn render_rate_sparkline(history: &VecDeque<u64>, width: usize, color: &str, out: &mut String) {
    let pad = width.saturating_sub(history.len());
    if pad > 0 {
        out.push_str(DIM_GRAY);
        for _ in 0..pad {
            out.push('▁');
        }
        out.push_str(RESET);
    }
    let skip = history.len().saturating_sub(width);
    let max_val = history.iter().skip(skip).copied().max().unwrap_or(1).max(1);
    out.push_str(color);
    for &v in history.iter().skip(skip) {
        let level = if v == 0 {
            0
        } else {
            (((v as u128) * 7) / (max_val as u128)).clamp(1, 7) as usize
        };
        out.push(SPARK_CHARS[level]);
    }
    out.push_str(RESET);
}
