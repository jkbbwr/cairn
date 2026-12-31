#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! 1-Click GUI SAK Approval Inbox (`sak-ui`) over `cairn.fb.v1` + `cairn.proc.v1`.
//!
//! Opens a `TrustTier::System` Trusted Path window displaying pending runtime capability
//! requests submitted by Cairn apps via `cairn::perm::request()`, with 1-click
//! `[Approve Once]`, `[Approve Run]`, and `[Deny]` buttons plus full keyboard navigation
//! (`j`/`k`/Up/Down, `o`, `a`/`Enter`, `d`, `q`/`Esc`).

extern crate alloc;

use alloc::format;
use alloc::string::String;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;

use cairn::gui::{Canvas, FbInputEvent, GuiWindow, GuiWindowConfig, fb_input_kind};
use cairn::perm::{self, SakInboxEntry, perm_cap_name, perm_scope_name};
use cairn::prelude::*;
use cairn::std::{env, time};
use cairn_abi::TrustTier;
use cairn_svc::perm::perm_scope;

const USAGE: &str = "\
usage: sak-ui [--help]

Cairn OS 1-click GUI SAK Approval Inbox (TrustTier::System Trusted Path).
Launch from the SAK top-bar badge, [CAIRN] -> SAK Inbox, or type `sak-ui` in a System terminal.";

// Evdev keycodes for keyboard navigation & quick decisions.
const KEY_ESC: u32 = 1;
const KEY_Q: u32 = 16;
const KEY_T: u32 = 20;
const KEY_O: u32 = 24;
const KEY_ENTER: u32 = 28;
const KEY_A: u32 = 30;
const KEY_D: u32 = 32;
const KEY_J: u32 = 36;
const KEY_K: u32 = 37;
const KEY_UP: u32 = 103;
const KEY_DOWN: u32 = 108;

const DEFAULT_GUI_W: u32 = 680;
const DEFAULT_GUI_H: u32 = 440;
const MIN_GUI_W: u32 = 480;
const MIN_GUI_H: u32 = 300;
const MAX_GUI_W: u32 = 1440;
const MAX_GUI_H: u32 = 960;

/// Inbox polling interval (`350 ms`, zero busy-spinning via `OP_WAIT_ANY`).
const POLL_INTERVAL_NS: u64 = 350_000_000;
/// Maximum input wait slice (`45 ms`) for crisp click/keyboard responsiveness.
const INPUT_WAIT_SLICE_NS: u64 = 45_000_000;
/// Card geometry constants.
const CARD_H: u32 = 96;
const CARD_GAP: u32 = 8;
const BTN_H: u32 = 24;

// High-contrast dark Trusted Path palette (`0x00RRGGBB`) with crimson header accent.
const BG_ROOT: u32 = 0x000A_0D16;
const BG_HEADER: u32 = 0x001A_0B12;
const BG_CARD: u32 = 0x0011_1827;
const BG_CARD_SEL: u32 = 0x0017_2034;
const BORDER_CARD: u32 = 0x0026_3247;
const ACCENT_CRIMSON: u32 = 0x00DC_2626;
const ACCENT_CRIMSON_DARK: u32 = 0x007F_1D1D;
const ACCENT_CRIMSON_LIGHT: u32 = 0x00FE_CACA;
const BTN_ONCE_BG: u32 = 0x0016_6534;
const BTN_ONCE_BORDER: u32 = 0x0022_C55E;
const BTN_ONCE_FG: u32 = 0x00DC_FCE7;
const BTN_RUN_BG: u32 = 0x0015_5E75;
const BTN_RUN_BORDER: u32 = 0x0038_BDF8;
const BTN_RUN_FG: u32 = 0x00E0_F2FE;
const BTN_DENY_BG: u32 = 0x007F_1D1D;
const BTN_DENY_BORDER: u32 = 0x00EF_4444;
const BTN_DENY_FG: u32 = 0x00FE_E2E2;
const BTN_SHELL_BG: u32 = 0x001E_293B;
const BTN_SHELL_BORDER: u32 = 0x0064_748B;
const BTN_SHELL_FG: u32 = 0x00E2_E8F0;
const BADGE_CAP_BG: u32 = 0x0045_1A03;
const BADGE_CAP_FG: u32 = 0x00FD_E68A;
const BADGE_SCOPE_BG: u32 = 0x001E_293B;
const BADGE_SCOPE_FG: u32 = 0x0093_C5FD;
const BANNER_OK_BG: u32 = 0x0014_3525;
const BANNER_OK_FG: u32 = 0x0086_EFAC;
const BANNER_ERR_BG: u32 = 0x0045_141A;
const BANNER_ERR_FG: u32 = 0x00FC_A5A5;
const TEXT_PRIMARY: u32 = 0x00F8_FAFC;
const TEXT_MUTED: u32 = 0x0094_A3B8;
const TEXT_DIM: u32 = 0x0064_748B;

/// Axis-aligned pixel rectangle used for button & card hit-testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HitRect {
    pub(crate) x: u32,
    pub(crate) y: u32,
    pub(crate) w: u32,
    pub(crate) h: u32,
}

impl HitRect {
    #[inline]
    pub(crate) const fn contains(self, px: i32, py: i32) -> bool {
        if px < 0 || py < 0 {
            return false;
        }
        let ux = px as u32;
        let uy = py as u32;
        ux >= self.x
            && ux < self.x.saturating_add(self.w)
            && uy >= self.y
            && uy < self.y.saturating_add(self.h)
    }
}

/// User decision action triggered by a button click or keyboard shortcut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecisionAction {
    ApproveOnce(u64),
    ApproveRun(u64),
    Deny(u64),
}

impl DecisionAction {
    pub(crate) const fn to_wire(self) -> (u64, bool, u8) {
        match self {
            Self::ApproveOnce(id) => (id, true, perm_scope::ONCE),
            Self::ApproveRun(id) => (id, true, perm_scope::THIS_RUN),
            Self::Deny(id) => (id, false, 0),
        }
    }
}

/// Clickable geometry cached for each rendered pending request card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CardHitZone {
    pub(crate) entry_idx: usize,
    pub(crate) req_id: u64,
    pub(crate) card_rect: HitRect,
    pub(crate) btn_once: HitRect,
    pub(crate) btn_run: HitRect,
    pub(crate) btn_deny: HitRect,
}

/// Outcome of a mouse click on the SAK Inbox surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClickOutcome {
    None,
    Selected(usize),
    Action(DecisionAction),
    OpenSakShell,
}

/// Brief status banner displayed below the Trusted Path header after each decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StatusBanner {
    pub(crate) text: String,
    pub(crate) is_error: bool,
}

/// Stateful UI model for the 1-click GUI SAK Approval Inbox.
pub(crate) struct SakInboxUiState {
    pub(crate) entries: Vec<SakInboxEntry>,
    pub(crate) selected: usize,
    pub(crate) scroll_offset: usize,
    pub(crate) status: Option<StatusBanner>,
    pub(crate) hit_zones: Vec<CardHitZone>,
    pub(crate) shell_btn_rect: HitRect,
    visible_cards: usize,
}

impl SakInboxUiState {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
            selected: 0,
            scroll_offset: 0,
            status: None,
            hit_zones: Vec::new(),
            shell_btn_rect: HitRect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            },
            visible_cards: 3,
        }
    }

    pub(crate) fn set_entries(&mut self, entries: Vec<SakInboxEntry>) {
        self.entries = entries;
        self.clamp_selection();
    }

    pub(crate) fn set_status(&mut self, text: impl Into<String>, is_error: bool) {
        self.status = Some(StatusBanner {
            text: text.into(),
            is_error,
        });
    }

    fn clamp_selection(&mut self) {
        if self.entries.is_empty() {
            self.selected = 0;
            self.scroll_offset = 0;
            return;
        }
        if self.selected >= self.entries.len() {
            self.selected = self.entries.len() - 1;
        }
        let vis = self.visible_cards.max(1);
        if self.selected < self.scroll_offset {
            self.scroll_offset = self.selected;
        } else if self.selected >= self.scroll_offset + vis {
            self.scroll_offset = self.selected + 1 - vis;
        }
    }

    pub(crate) fn select_next(&mut self) {
        if !self.entries.is_empty() {
            self.selected = (self.selected + 1).min(self.entries.len() - 1);
            self.clamp_selection();
        }
    }

    pub(crate) fn select_prev(&mut self) {
        self.selected = self.selected.saturating_sub(1);
        self.clamp_selection();
    }

    pub(crate) fn selected_req_id(&self) -> Option<u64> {
        self.entries.get(self.selected).map(|e| e.req_id)
    }

    /// Hit-tests a pointer click against header controls and all currently visible card buttons.
    pub(crate) fn hit_test_click(&mut self, x: i32, y: i32) -> ClickOutcome {
        if self.shell_btn_rect.w > 0 && self.shell_btn_rect.contains(x, y) {
            return ClickOutcome::OpenSakShell;
        }
        for i in 0..self.hit_zones.len() {
            let zone = self.hit_zones[i];
            if zone.btn_once.contains(x, y) {
                self.selected = zone.entry_idx;
                return ClickOutcome::Action(DecisionAction::ApproveOnce(zone.req_id));
            }
            if zone.btn_run.contains(x, y) {
                self.selected = zone.entry_idx;
                return ClickOutcome::Action(DecisionAction::ApproveRun(zone.req_id));
            }
            if zone.btn_deny.contains(x, y) {
                self.selected = zone.entry_idx;
                return ClickOutcome::Action(DecisionAction::Deny(zone.req_id));
            }
            if zone.card_rect.contains(x, y) {
                self.selected = zone.entry_idx;
                self.clamp_selection();
                return ClickOutcome::Selected(zone.entry_idx);
            }
        }
        ClickOutcome::None
    }

    /// Dispatches a [`DecisionAction`] through `decide_fn`, updates the status banner, and
    /// removes the decided entry from the local list immediately for instant visual feedback.
    pub(crate) fn apply_action<F>(&mut self, action: DecisionAction, mut decide_fn: F) -> bool
    where
        F: FnMut(u64, bool, u8) -> Result<()>,
    {
        let (req_id, approve, scope) = action.to_wire();
        let meta = self
            .entries
            .iter()
            .find(|e| e.req_id == req_id)
            .map(|e| (e.prog_name.clone(), perm_cap_name(e.cap_kind)));

        match decide_fn(req_id, approve, scope) {
            Ok(()) => {
                self.entries.retain(|e| e.req_id != req_id);
                self.clamp_selection();
                let summary = match (action, meta) {
                    (DecisionAction::ApproveOnce(_), Some((prog, cap))) => {
                        format!("Approved #{req_id} ({prog} -> {cap}) [once]")
                    }
                    (DecisionAction::ApproveRun(_), Some((prog, cap))) => {
                        format!("Approved #{req_id} ({prog} -> {cap}) [this-run]")
                    }
                    (DecisionAction::Deny(_), Some((prog, cap))) => {
                        format!("Denied #{req_id} ({prog} -> {cap}) [10s cooldown]")
                    }
                    (DecisionAction::ApproveOnce(_), None) => {
                        format!("Approved #{req_id} [once]")
                    }
                    (DecisionAction::ApproveRun(_), None) => {
                        format!("Approved #{req_id} [this-run]")
                    }
                    (DecisionAction::Deny(_), None) => {
                        format!("Denied #{req_id}")
                    }
                };
                self.set_status(summary, false);
                true
            }
            Err(err) => {
                self.set_status(format!("Decision #{req_id} failed: {err:?}"), true);
                false
            }
        }
    }

    /// Translates a key event into either a quit signal, selection change, or decision action.
    pub(crate) fn handle_key_event(&mut self, code: u32, ascii: Option<u8>) -> KeyOutcome {
        if code == KEY_Q
            || code == KEY_ESC
            || ascii == Some(b'q')
            || ascii == Some(b'Q')
            || ascii == Some(0x03)
        {
            return KeyOutcome::Quit;
        }
        if code == KEY_T || ascii == Some(b't') || ascii == Some(b'T') {
            return KeyOutcome::OpenSakShell;
        }
        if code == KEY_J || code == KEY_DOWN || ascii == Some(b'j') {
            self.select_next();
            return KeyOutcome::Redraw;
        }
        if code == KEY_K || code == KEY_UP || ascii == Some(b'k') {
            self.select_prev();
            return KeyOutcome::Redraw;
        }
        if let Some(req_id) = self.selected_req_id() {
            if code == KEY_O || ascii == Some(b'o') || ascii == Some(b'O') {
                return KeyOutcome::Action(DecisionAction::ApproveOnce(req_id));
            }
            if code == KEY_A
                || code == KEY_ENTER
                || ascii == Some(b'a')
                || ascii == Some(b'A')
                || ascii == Some(b'\r')
                || ascii == Some(b'\n')
            {
                return KeyOutcome::Action(DecisionAction::ApproveRun(req_id));
            }
            if code == KEY_D || ascii == Some(b'd') || ascii == Some(b'D') {
                return KeyOutcome::Action(DecisionAction::Deny(req_id));
            }
        }
        KeyOutcome::None
    }

    /// Renders the complete Trusted Path SAK Approval Inbox onto `canvas`.
    pub(crate) fn render(&mut self, canvas: &mut Canvas<'_>) {
        let w = canvas.width();
        let h = canvas.height();
        self.hit_zones.clear();
        self.shell_btn_rect = HitRect {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        };
        canvas.clear(BG_ROOT);
        if w < 200 || h < 140 {
            return;
        }

        let pad = 12u32;
        let inner_w = w.saturating_sub(pad * 2);

        // --- 1. Trusted Path Crimson Header ---
        let hdr_h = 54u32;
        canvas.fill_rounded_rect(pad, pad, inner_w, hdr_h, 6, BG_HEADER);
        canvas.draw_rect_outline(pad, pad, inner_w, hdr_h, ACCENT_CRIMSON_DARK);
        canvas.fill_rect(pad, pad, inner_w, 3, ACCENT_CRIMSON);
        canvas.fill_rect(pad, pad + 3, 4, hdr_h.saturating_sub(3), ACCENT_CRIMSON);

        let title_x = pad + 14;
        canvas.draw_str_8x16(title_x, pad + 8, "SAK APPROVAL INBOX", TEXT_PRIMARY, None);

        // "TRUSTED PATH" crimson badge
        let tp_lbl = "TRUSTED PATH";
        let tp_w = (tp_lbl.len() as u32) * 8 + 12;
        let tp_x = title_x + 18 * 8 + 12;
        if tp_x + tp_w + 10 < pad + inner_w {
            canvas.fill_rounded_rect(tp_x, pad + 9, tp_w, 16, 3, ACCENT_CRIMSON);
            canvas.draw_str(tp_x + 6, pad + 13, tp_lbl, TEXT_PRIMARY, ACCENT_CRIMSON);
        }

        // Pending count badge on top right
        let count_lbl = if self.entries.is_empty() {
            String::from("CLEAN")
        } else {
            format!("{} PENDING", self.entries.len())
        };
        let count_bg = if self.entries.is_empty() {
            BTN_ONCE_BG
        } else {
            BADGE_CAP_BG
        };
        let count_fg = if self.entries.is_empty() {
            BTN_ONCE_FG
        } else {
            BADGE_CAP_FG
        };
        let count_w = (count_lbl.len() as u32) * 8 + 14;
        let mut right_edge = pad + inner_w - 10;
        if right_edge > count_w + title_x {
            let cx = right_edge - count_w;
            canvas.fill_rounded_rect(cx, pad + 9, count_w, 18, 3, count_bg);
            canvas.draw_str(cx + 7, pad + 14, &count_lbl, count_fg, count_bg);
            right_edge = cx.saturating_sub(8);
        }

        // [SAK Shell] button in header bar (launches System `term --sak` overlay)
        let shell_lbl = "SAK Shell";
        let shell_w = (shell_lbl.len() as u32) * 8 + 16;
        if right_edge > shell_w + tp_x + tp_w + 8 {
            let sx = right_edge - shell_w;
            let rect = HitRect {
                x: sx,
                y: pad + 8,
                w: shell_w,
                h: 20,
            };
            draw_button(
                canvas,
                rect,
                shell_lbl,
                BTN_SHELL_BG,
                BTN_SHELL_BORDER,
                BTN_SHELL_FG,
            );
            self.shell_btn_rect = rect;
        }

        draw_clipped_8x8(
            canvas,
            title_x,
            pad + 34,
            inner_w.saturating_sub(24),
            "j/k:Select  o:Once  a/Enter:Run  d:Deny  t:SAK Shell  q:Quit",
            ACCENT_CRIMSON_LIGHT,
            BG_HEADER,
        );

        let mut cursor_y = pad + hdr_h + 8;

        // --- 2. Optional Decision Status Banner ---
        if let Some(banner) = &self.status {
            let bh = 24u32;
            let (bg, fg) = if banner.is_error {
                (BANNER_ERR_BG, BANNER_ERR_FG)
            } else {
                (BANNER_OK_BG, BANNER_OK_FG)
            };
            canvas.fill_rounded_rect(pad, cursor_y, inner_w, bh, 4, bg);
            canvas.draw_rect_outline(pad, cursor_y, inner_w, bh, fg);
            draw_clipped_8x8(
                canvas,
                pad + 10,
                cursor_y + 8,
                inner_w.saturating_sub(20),
                &banner.text,
                fg,
                bg,
            );
            cursor_y += bh + 8;
        }

        let body_h = h.saturating_sub(cursor_y + pad);
        if body_h < 60 {
            self.visible_cards = 0;
            return;
        }

        // --- 3. Empty State ---
        if self.entries.is_empty() {
            let box_h = body_h.min(140);
            let box_y = cursor_y + body_h.saturating_sub(box_h) / 3;
            canvas.fill_rounded_rect(pad, box_y, inner_w, box_h, 8, BG_CARD);
            canvas.draw_rect_outline(pad, box_y, inner_w, box_h, BORDER_CARD);

            let line1 = "No pending SAK capability requests -- desktop is clean.";
            let line2 = "Apps calling cairn::perm::request() appear here.";
            let l1_w = (line1.len() as u32) * 8;
            let l2_w = (line2.len() as u32) * 8;
            let l1_x = pad + inner_w.saturating_sub(l1_w) / 2;
            let l2_x = pad + inner_w.saturating_sub(l2_w) / 2;
            draw_clipped_8x8(
                canvas,
                l1_x.max(pad + 12),
                box_y + box_h / 2 - 14,
                inner_w.saturating_sub(24),
                line1,
                TEXT_PRIMARY,
                BG_CARD,
            );
            draw_clipped_8x8(
                canvas,
                l2_x.max(pad + 12),
                box_y + box_h / 2 + 8,
                inner_w.saturating_sub(24),
                line2,
                TEXT_MUTED,
                BG_CARD,
            );
            self.visible_cards = 1;
            return;
        }

        // --- 4. Scrollable Pending Request Cards ---
        let stride = CARD_H + CARD_GAP;
        let vis = ((body_h + CARD_GAP) / stride).max(1) as usize;
        self.visible_cards = vis;
        self.clamp_selection();

        for vis_i in 0..vis {
            let entry_idx = self.scroll_offset + vis_i;
            if entry_idx >= self.entries.len() {
                break;
            }
            let e = &self.entries[entry_idx];
            let cy = cursor_y + (vis_i as u32) * stride;
            if cy + CARD_H > h.saturating_sub(pad) {
                break;
            }

            let is_sel = entry_idx == self.selected;
            let bg = if is_sel { BG_CARD_SEL } else { BG_CARD };
            let border = if is_sel { ACCENT_CRIMSON } else { BORDER_CARD };
            canvas.fill_rounded_rect(pad, cy, inner_w, CARD_H, 6, bg);
            canvas.draw_rect_outline(pad, cy, inner_w, CARD_H, border);
            if is_sel {
                canvas.fill_rect(pad, cy + 6, 3, CARD_H - 12, ACCENT_CRIMSON);
            }

            // Row 1: #<id>  <prog_name> (dom <dom_id>)  [cap badge]  [scope badge]
            let rx = pad + 12;
            let row1_y = cy + 10;
            let head = format!("#{}  {} (dom {})", e.req_id, e.prog_name, e.dom_id);
            let head_max = inner_w.saturating_sub(220);
            draw_clipped_8x8(canvas, rx, row1_y + 2, head_max, &head, TEXT_PRIMARY, bg);

            // Right-aligned badges
            let scope_txt = format!("scope:{}", perm_scope_name(e.scope));
            let cap_txt = perm_cap_name(e.cap_kind);
            let scope_w = (scope_txt.len() as u32) * 8 + 10;
            let cap_w = (cap_txt.len() as u32) * 8 + 12;
            let scope_x = (pad + inner_w).saturating_sub(scope_w + 10);
            let cap_x = scope_x.saturating_sub(cap_w + 8);
            if cap_x > rx + 40 {
                canvas.fill_rounded_rect(cap_x, row1_y, cap_w, 15, 3, BADGE_CAP_BG);
                canvas.draw_str(cap_x + 6, row1_y + 4, cap_txt, BADGE_CAP_FG, BADGE_CAP_BG);
                canvas.fill_rounded_rect(scope_x, row1_y, scope_w, 15, 3, BADGE_SCOPE_BG);
                canvas.draw_str(
                    scope_x + 5,
                    row1_y + 4,
                    &scope_txt,
                    BADGE_SCOPE_FG,
                    BADGE_SCOPE_BG,
                );
            }

            // Row 2: Target
            let target_line = format!("Target: {}", e.target);
            draw_clipped_8x8(
                canvas,
                rx,
                cy + 30,
                inner_w.saturating_sub(24),
                &target_line,
                TEXT_MUTED,
                bg,
            );

            // Row 3: Reason
            let reason_line = if e.reason.is_empty() {
                String::from("Reason: (none provided)")
            } else {
                format!("Reason: {}", e.reason)
            };
            draw_clipped_8x8(
                canvas,
                rx,
                cy + 44,
                inner_w.saturating_sub(24),
                &reason_line,
                TEXT_DIM,
                bg,
            );

            // Row 4: 3 Clickable Action Buttons
            let btn_y = cy + CARD_H - BTN_H - 10;
            let b_once_w = 136u32;
            let b_run_w = 128u32;
            let b_deny_w = 88u32;
            let gap = 10u32;

            let btn_once = HitRect {
                x: rx,
                y: btn_y,
                w: b_once_w,
                h: BTN_H,
            };
            let btn_run = HitRect {
                x: rx + b_once_w + gap,
                y: btn_y,
                w: b_run_w,
                h: BTN_H,
            };
            let btn_deny = HitRect {
                x: rx + b_once_w + gap + b_run_w + gap,
                y: btn_y,
                w: b_deny_w,
                h: BTN_H,
            };

            draw_button(canvas, btn_once, "[Approve Once]", BTN_ONCE_BG, BTN_ONCE_BORDER, BTN_ONCE_FG);
            draw_button(canvas, btn_run, "[Approve Run]", BTN_RUN_BG, BTN_RUN_BORDER, BTN_RUN_FG);
            draw_button(canvas, btn_deny, "[Deny]", BTN_DENY_BG, BTN_DENY_BORDER, BTN_DENY_FG);

            self.hit_zones.push(CardHitZone {
                entry_idx,
                req_id: e.req_id,
                card_rect: HitRect {
                    x: pad,
                    y: cy,
                    w: inner_w,
                    h: CARD_H,
                },
                btn_once,
                btn_run,
                btn_deny,
            });
        }

        // Scroll indicator footer if more items exist than fit on screen
        if self.entries.len() > vis {
            let shown_end = (self.scroll_offset + vis).min(self.entries.len());
            let foot = format!(
                "Showing {}-{} of {} requests (scroll or j/k)",
                self.scroll_offset + 1,
                shown_end,
                self.entries.len()
            );
            draw_clipped_8x8(
                canvas,
                pad + 4,
                h.saturating_sub(pad),
                inner_w,
                &foot,
                TEXT_DIM,
                BG_ROOT,
            );
        }
    }
}

/// Outcome of handling a keyboard press.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyOutcome {
    None,
    Redraw,
    Action(DecisionAction),
    OpenSakShell,
    Quit,
}

fn draw_button(
    canvas: &mut Canvas<'_>,
    rect: HitRect,
    label: &str,
    bg: u32,
    border: u32,
    fg: u32,
) {
    canvas.fill_rounded_rect(rect.x, rect.y, rect.w, rect.h, 4, bg);
    canvas.draw_rect_outline(rect.x, rect.y, rect.w, rect.h, border);
    let txt_w = (label.len() as u32) * 8;
    let tx = rect.x + rect.w.saturating_sub(txt_w) / 2;
    let ty = rect.y + rect.h.saturating_sub(8) / 2;
    canvas.draw_str(tx, ty, label, fg, bg);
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

fn run_gui() -> Result<()> {
    let cfg = GuiWindowConfig::new("SAK Approval Inbox", DEFAULT_GUI_W, DEFAULT_GUI_H)
        .with_tier(TrustTier::System)
        .with_min_size(MIN_GUI_W, MIN_GUI_H)
        .with_max_size(MAX_GUI_W, MAX_GUI_H)
        .with_token_tag(0x5341_4B55);
    let mut win = GuiWindow::open(cfg)?;

    let mut state = SakInboxUiState::new();
    let mut events = [FbInputEvent::default(); 16];
    let mut last_poll_ns = 0u64;
    let mut need_redraw = true;
    let mut tick_fallback = 0u32;

    loop {
        if win.handle_lifecycle() {
            break;
        }

        let now_ns = time::now_ns();
        let should_poll = last_poll_ns == 0
            || now_ns.saturating_sub(last_poll_ns) >= POLL_INTERVAL_NS
            || (now_ns == 0 && (tick_fallback % 8) == 0);
        if should_poll {
            last_poll_ns = now_ns;
            match perm::sak_inbox_list() {
                Ok(list) => {
                    if list != state.entries {
                        state.set_entries(list);
                        need_redraw = true;
                    }
                }
                Err(err) => {
                    state.set_status(format!("SAK inbox poll error: {err:?}"), true);
                    need_redraw = true;
                }
            }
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

        let Ok(n) = win.poll_events(&mut events) else {
            break;
        };

        let mut should_exit = false;
        for ev in &events[..n] {
            match ev.kind {
                fb_input_kind::RESIZE => {
                    if ev.x > 0 && ev.y > 0 && win.resize(ev.x as u32, ev.y as u32) {
                        need_redraw = true;
                    }
                }
                fb_input_kind::POINTER_BUTTON if ev.pressed() && ev.ascii_or_btn == 0 => {
                    match state.hit_test_click(ev.x, ev.y) {
                        ClickOutcome::Action(action) => {
                            state.apply_action(action, perm::sak_inbox_decide);
                            if let Ok(list) = perm::sak_inbox_list() {
                                state.set_entries(list);
                            }
                            last_poll_ns = time::now_ns();
                            need_redraw = true;
                        }
                        ClickOutcome::Selected(_) => {
                            need_redraw = true;
                        }
                        ClickOutcome::OpenSakShell => {
                            match win.request_sak_shell() {
                                Ok(()) => {
                                    state.set_status("Opening SAK Admin Shell...", false);
                                }
                                Err(err) => {
                                    state.set_status(
                                        format!("Failed to open SAK Shell: {err:?}"),
                                        true,
                                    );
                                }
                            }
                            need_redraw = true;
                        }
                        ClickOutcome::None => {}
                    }
                }
                fb_input_kind::POINTER_SCROLL => {
                    if ev.y > 0 {
                        state.select_prev();
                        need_redraw = true;
                    } else if ev.y < 0 {
                        state.select_next();
                        need_redraw = true;
                    }
                }
                fb_input_kind::KEY if ev.pressed() => {
                    match state.handle_key_event(ev.code, ev.ascii()) {
                        KeyOutcome::Quit => {
                            should_exit = true;
                            break;
                        }
                        KeyOutcome::Redraw => {
                            need_redraw = true;
                        }
                        KeyOutcome::Action(action) => {
                            state.apply_action(action, perm::sak_inbox_decide);
                            if let Ok(list) = perm::sak_inbox_list() {
                                state.set_entries(list);
                            }
                            last_poll_ns = time::now_ns();
                            need_redraw = true;
                        }
                        KeyOutcome::OpenSakShell => {
                            match win.request_sak_shell() {
                                Ok(()) => {
                                    state.set_status("Opening SAK Admin Shell...", false);
                                }
                                Err(err) => {
                                    state.set_status(
                                        format!("Failed to open SAK Shell: {err:?}"),
                                        true,
                                    );
                                }
                            }
                            need_redraw = true;
                        }
                        KeyOutcome::None => {}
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
            let elapsed = time::now_ns().saturating_sub(last_poll_ns);
            let wait_ns = POLL_INTERVAL_NS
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
        println!("sak-ui: requires Cairn graphical desktop (launch via [SAK:N] badge or [CAIRN] -> SAK Inbox)");
        return Ok(());
    }
    run_gui()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn::mock::{MockHost, with_mock_runtime};
    use cairn_svc::perm::{perm_cap, perm_state};

    fn sample_entries() -> Vec<SakInboxEntry> {
        vec![
            SakInboxEntry {
                req_id: 10,
                dom_id: 4,
                prog_name: String::from("cairn-files"),
                cap_kind: perm_cap::FS_WRITE,
                scope: perm_scope::THIS_RUN,
                target: String::from("/ext4/etc/net.conf"),
                reason: String::from("Save edited network settings"),
            },
            SakInboxEntry {
                req_id: 11,
                dom_id: 6,
                prog_name: String::from("curl"),
                cap_kind: perm_cap::NET_OUTBOUND,
                scope: perm_scope::ONCE,
                target: String::from("https://cairn.os"),
                reason: String::from("Fetch package index"),
            },
        ]
    }

    #[test]
    fn renders_empty_state_cleanly() {
        let mut st = SakInboxUiState::new();
        let mut pixels = vec![0u32; (DEFAULT_GUI_W * DEFAULT_GUI_H) as usize];
        let mut canvas = Canvas::new(DEFAULT_GUI_W, DEFAULT_GUI_H, DEFAULT_GUI_W, &mut pixels);
        st.render(&mut canvas);
        assert!(canvas.dirty_rect().is_some());
        assert!(st.hit_zones.is_empty());
        assert!(pixels.iter().any(|&p| p != BG_ROOT));
    }

    #[test]
    fn populated_render_card_hit_testing_and_button_dispatch() {
        let mut st = SakInboxUiState::new();
        st.set_entries(sample_entries());

        let mut pixels = vec![0u32; (DEFAULT_GUI_W * DEFAULT_GUI_H) as usize];
        let mut canvas = Canvas::new(DEFAULT_GUI_W, DEFAULT_GUI_H, DEFAULT_GUI_W, &mut pixels);
        st.render(&mut canvas);

        assert_eq!(st.hit_zones.len(), 2);
        let z0 = st.hit_zones[0];
        let z1 = st.hit_zones[1];

        // Clicking card 1 body selects card 1.
        let body_x = (z1.card_rect.x + 12) as i32;
        let body_y = (z1.card_rect.y + 12) as i32;
        assert_eq!(st.hit_test_click(body_x, body_y), ClickOutcome::Selected(1));
        assert_eq!(st.selected, 1);

        // Clicking each of the 3 buttons hits the exact expected action.
        let once_click = st.hit_test_click(
            (z0.btn_once.x + z0.btn_once.w / 2) as i32,
            (z0.btn_once.y + z0.btn_once.h / 2) as i32,
        );
        assert_eq!(once_click, ClickOutcome::Action(DecisionAction::ApproveOnce(10)));

        let run_click = st.hit_test_click(
            (z0.btn_run.x + z0.btn_run.w / 2) as i32,
            (z0.btn_run.y + z0.btn_run.h / 2) as i32,
        );
        assert_eq!(run_click, ClickOutcome::Action(DecisionAction::ApproveRun(10)));

        let deny_click = st.hit_test_click(
            (z1.btn_deny.x + z1.btn_deny.w / 2) as i32,
            (z1.btn_deny.y + z1.btn_deny.h / 2) as i32,
        );
        assert_eq!(deny_click, ClickOutcome::Action(DecisionAction::Deny(11)));

        // Dispatching ApproveOnce removes #10 and sets non-error banner.
        let mut recorded = Vec::new();
        assert!(st.apply_action(DecisionAction::ApproveOnce(10), |id, approve, scope| {
            recorded.push((id, approve, scope));
            Ok(())
        }));
        assert_eq!(recorded, vec![(10, true, perm_scope::ONCE)]);
        assert_eq!(st.entries.len(), 1);
        assert_eq!(st.entries[0].req_id, 11);
        assert!(st.status.as_ref().is_some_and(|b| !b.is_error && b.text.contains("#10")));
    }

    #[test]
    fn keyboard_navigation_and_mock_runtime_decision_flow() {
        let host = MockHost::new();
        let (final_host, _) = with_mock_runtime(host, || {
            let (id1, _) = perm::request(
                perm_cap::FS_WRITE,
                perm_scope::ONCE,
                "/ext4/test.txt",
                "Write file",
                &[0u8; 32],
            )
            .expect("req 1");
            let (id2, _) = perm::request(
                perm_cap::STORE_WRITE,
                perm_scope::THIS_RUN,
                "store:user",
                "Put blob",
                &[0u8; 32],
            )
            .expect("req 2");

            let mut st = SakInboxUiState::new();
            st.set_entries(perm::sak_inbox_list().expect("list"));
            assert_eq!(st.entries.len(), 2);

            // Press 'j' -> select second entry, press 'd' -> Deny.
            assert_eq!(st.handle_key_event(KEY_J, Some(b'j')), KeyOutcome::Redraw);
            assert_eq!(st.selected, 1);
            let deny_act = match st.handle_key_event(KEY_D, Some(b'd')) {
                KeyOutcome::Action(a) => a,
                other => panic!("expected deny action, got {other:?}"),
            };
            assert_eq!(deny_act, DecisionAction::Deny(id2));
            assert!(st.apply_action(deny_act, perm::sak_inbox_decide));
            assert_eq!(perm::poll(id2).expect("poll 2"), (perm_state::DENIED, 0));

            // Remaining entry is id1; press Enter -> Approve Run.
            let run_act = match st.handle_key_event(KEY_ENTER, Some(b'\r')) {
                KeyOutcome::Action(a) => a,
                other => panic!("expected approve run action, got {other:?}"),
            };
            assert_eq!(run_act, DecisionAction::ApproveRun(id1));
            assert!(st.apply_action(run_act, perm::sak_inbox_decide));
            assert_eq!(
                perm::poll(id1).expect("poll 1"),
                (perm_state::APPROVED, perm_scope::THIS_RUN)
            );
            assert!(perm::sak_inbox_list().expect("list empty").is_empty());

            // Press 't' -> OpenSakShell.
            assert_eq!(
                st.handle_key_event(KEY_T, Some(b't')),
                KeyOutcome::OpenSakShell
            );

            // Render populates the [SAK Shell] button hit rect; clicking it triggers OpenSakShell.
            let mut pixels = vec![0u32; (DEFAULT_GUI_W * DEFAULT_GUI_H) as usize];
            {
                let mut canvas = Canvas::new(DEFAULT_GUI_W, DEFAULT_GUI_H, DEFAULT_GUI_W, &mut pixels);
                st.render(&mut canvas);
            }
            assert!(st.shell_btn_rect.w > 0 && st.shell_btn_rect.h > 0);
            let sx = (st.shell_btn_rect.x + st.shell_btn_rect.w / 2) as i32;
            let sy = (st.shell_btn_rect.y + st.shell_btn_rect.h / 2) as i32;
            assert_eq!(st.hit_test_click(sx, sy), ClickOutcome::OpenSakShell);

            // Press 'q' -> Quit.
            assert_eq!(st.handle_key_event(KEY_Q, Some(b'q')), KeyOutcome::Quit);
        });
        assert_eq!(final_host.perm_requests.len(), 2);
    }
}
