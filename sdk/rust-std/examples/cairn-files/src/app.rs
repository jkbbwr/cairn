//! Interactive `egui` UI for `cairn-files` — Cairn OS File Explorer & Inspector.

#![allow(unexpected_cfgs)]

use std::env;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use cairn_egui::egui::{
    self, Align, Color32, CornerRadius, Frame, Key, Layout, Margin, RichText, ScrollArea, Stroke,
    TextEdit, Vec2,
};

use crate::fs_model::{
    BOOKMARKS, DirEntryInfo, EntryKind, FilePreview, PreviewMode, SortColumn, SortOrder, TreeNode,
    build_dir_tree, create_new_file, delete_file, format_size, load_preview, normalize_path,
    parent_dir, path_breadcrumbs, read_directory, sort_entries,
};

/// SAK Inbox capability constants matching `cairn-svc::perm` / `cairn_app.h`.
pub mod perm_cap {
    pub const FS_WRITE: u16 = 2;
    pub const STORE_WRITE: u16 = 6;
}

/// Ephemeral SAK Inbox approval scopes matching `cairn-svc::perm`.
pub mod perm_scope {
    pub const THIS_RUN: u8 = 2;
}

/// Lifecycle states returned by `cairn_perm_poll` matching `cairn-svc::perm`.
pub mod perm_state {
    pub const PENDING: i64 = 0;
    pub const APPROVED: i64 = 1;
    pub const DENIED: i64 = 2;
    pub const EXPIRED: i64 = 3;
}

const SAK_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[cfg(target_os = "cairn")]
unsafe extern "C" {
    fn cairn_perm_request(
        cap_kind: u16,
        scope: u8,
        target: *const core::ffi::c_char,
        reason: *const core::ffi::c_char,
        binary_sha256_or_null: *const u8,
    ) -> i64;
    fn cairn_perm_poll(req_id: u64) -> i64;
}

/// Abstraction over Cairn's `cairn_perm_request` / `cairn_perm_poll` ABI so the
/// elevation state machine can be unit-tested deterministically on the host.
pub trait SakPermClient {
    fn request(&mut self, cap_kind: u16, scope: u8, target: &str, reason: &str) -> Result<u64, i64>;
    fn poll(&mut self, req_id: u64) -> Result<i64, i64>;
}

/// Live SAK client on Cairn OS (`libcairn_c_rt.a`), and a clean non-blocking mock on host.
#[derive(Default)]
pub struct SystemSakClient {
    #[cfg(not(target_os = "cairn"))]
    next_id: u64,
    #[cfg(not(target_os = "cairn"))]
    poll_count: u32,
}

impl SakPermClient for SystemSakClient {
    #[cfg(target_os = "cairn")]
    fn request(&mut self, cap_kind: u16, scope: u8, target: &str, reason: &str) -> Result<u64, i64> {
        use std::ffi::CString;

        let clean_target = target.replace('\0', "");
        let clean_reason = reason.replace('\0', "");
        let Ok(c_target) = CString::new(clean_target) else {
            return Err(-1);
        };
        let Ok(c_reason) = CString::new(clean_reason) else {
            return Err(-1);
        };
        let rc = unsafe {
            cairn_perm_request(
                cap_kind,
                scope,
                c_target.as_ptr(),
                c_reason.as_ptr(),
                core::ptr::null(),
            )
        };
        if rc > 0 { Ok(rc as u64) } else { Err(rc) }
    }

    #[cfg(target_os = "cairn")]
    fn poll(&mut self, req_id: u64) -> Result<i64, i64> {
        let rc = unsafe { cairn_perm_poll(req_id) };
        if rc >= 0 { Ok(rc) } else { Err(rc) }
    }

    #[cfg(not(target_os = "cairn"))]
    fn request(
        &mut self,
        _cap_kind: u16,
        _scope: u8,
        _target: &str,
        _reason: &str,
    ) -> Result<u64, i64> {
        self.next_id = self.next_id.saturating_add(1);
        self.poll_count = 0;
        Ok(self.next_id)
    }

    #[cfg(not(target_os = "cairn"))]
    fn poll(&mut self, _req_id: u64) -> Result<i64, i64> {
        self.poll_count = self.poll_count.saturating_add(1);
        if self.poll_count >= 2 {
            Ok(perm_state::APPROVED)
        } else {
            Ok(perm_state::PENDING)
        }
    }
}

/// Capabilities that `cairn-files` can request on-demand through the SAK Inbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SakCapChoice {
    FsWrite,
    StoreWrite,
}

impl SakCapChoice {
    pub const fn cap_kind(self) -> u16 {
        match self {
            Self::FsWrite => perm_cap::FS_WRITE,
            Self::StoreWrite => perm_cap::STORE_WRITE,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::FsWrite => "fs.write",
            Self::StoreWrite => "store.write",
        }
    }

    pub const fn reason(self) -> &'static str {
        match self {
            Self::FsWrite => "cairn-files: elevated filesystem/store access",
            Self::StoreWrite => "cairn-files: elevated filesystem/store access",
        }
    }
}

/// Live UI state of an on-demand SAK capability request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SakStatus {
    Idle,
    Pending { req_id: u64, cap: SakCapChoice },
    Approved { req_id: u64, cap: SakCapChoice },
    Denied { req_id: u64, cap: SakCapChoice },
    Expired { req_id: u64, cap: SakCapChoice },
    Error { message: String },
}

impl SakStatus {
    pub fn pill_text(&self) -> String {
        match self {
            Self::Idle => String::from("Standard user caps"),
            Self::Pending { req_id, .. } => {
                format!("Pending SAK #{req_id} — open [SAK:1] to approve")
            }
            Self::Approved { .. } => String::from("Approved (this-run)"),
            Self::Denied { .. } => String::from("Denied"),
            Self::Expired { .. } => String::from("Expired"),
            Self::Error { message } => format!("SAK error: {message}"),
        }
    }

    pub fn pill_colors(&self) -> (Color32, Color32) {
        match self {
            Self::Idle => (BG_SURFACE, TEXT_MUTED),
            Self::Pending { .. } => (ACCENT_BIN_BG, ACCENT_BIN_FG),
            Self::Approved { .. } => (TOAST_OK_BG, TOAST_OK_FG),
            Self::Denied { .. } | Self::Error { .. } => (TOAST_ERR_BG, TOAST_ERR_FG),
            Self::Expired { .. } => (BG_SURFACE, ACCENT_BIN_FG),
        }
    }
}

/// State machine driving non-blocking SAK capability elevation & polling.
#[derive(Clone, Debug)]
pub struct SakElevation {
    pub choice: SakCapChoice,
    pub status: SakStatus,
    last_poll: Option<Instant>,
    poll_interval: Duration,
}

impl SakElevation {
    pub fn new() -> Self {
        Self {
            choice: SakCapChoice::FsWrite,
            status: SakStatus::Idle,
            last_poll: None,
            poll_interval: SAK_POLL_INTERVAL,
        }
    }

    pub fn is_pending(&self) -> bool {
        matches!(self.status, SakStatus::Pending { .. })
    }

    /// Submits a `THIS_RUN` ephemeral SAK capability request for `target`.
    pub fn request_with(
        &mut self,
        client: &mut dyn SakPermClient,
        target: &str,
        now: Instant,
    ) -> &SakStatus {
        let cap = self.choice;
        match client.request(cap.cap_kind(), perm_scope::THIS_RUN, target, cap.reason()) {
            Ok(req_id) => {
                self.status = SakStatus::Pending { req_id, cap };
                self.last_poll = Some(now);
            }
            Err(errno) => {
                self.status = SakStatus::Error {
                    message: format_sak_errno(errno),
                };
                self.last_poll = None;
            }
        }
        &self.status
    }

    /// Non-blockingly polls a pending SAK request when `poll_interval` has elapsed.
    /// Returns `true` while the request remains pending so the UI can schedule another repaint.
    pub fn poll_if_due(&mut self, client: &mut dyn SakPermClient, now: Instant) -> bool {
        let SakStatus::Pending { req_id, cap } = self.status else {
            return false;
        };
        if let Some(prev) = self.last_poll
            && now.saturating_duration_since(prev) < self.poll_interval
        {
            return true;
        }
        self.last_poll = Some(now);

        match client.poll(req_id) {
            Ok(perm_state::PENDING) => true,
            Ok(perm_state::APPROVED) => {
                self.status = SakStatus::Approved { req_id, cap };
                false
            }
            Ok(perm_state::DENIED) => {
                self.status = SakStatus::Denied { req_id, cap };
                false
            }
            Ok(perm_state::EXPIRED) => {
                self.status = SakStatus::Expired { req_id, cap };
                false
            }
            Ok(other) => {
                self.status = SakStatus::Error {
                    message: format!("unexpected state {other}"),
                };
                false
            }
            Err(errno) => {
                self.status = SakStatus::Error {
                    message: format_sak_errno(errno),
                };
                false
            }
        }
    }
}

fn format_sak_errno(errno: i64) -> String {
    match errno {
        -1 => String::from("invalid request (ERR_INVAL)"),
        -2 => String::from("permission denied (ERR_PERM)"),
        -7 => String::from("cooldown active; retry shortly (ERR_AGAIN)"),
        -8 => String::from("request already pending (ERR_BUSY)"),
        -14 => String::from("SAK channel unavailable (ERR_NOSYS)"),
        other => format!("errno {other}"),
    }
}

// Palette (Slate dark theme with crisp semantic accents)
const BG_PANEL: Color32 = Color32::from_rgb(17, 24, 39);
const BG_SURFACE: Color32 = Color32::from_rgb(24, 33, 52);
const BG_ROW_ALT: Color32 = Color32::from_rgb(20, 29, 46);
const BG_SELECTED: Color32 = Color32::from_rgb(30, 58, 95);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(45, 58, 82);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(226, 232, 240);
const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184);
const ACCENT_DIR: Color32 = Color32::from_rgb(56, 189, 248);
const ACCENT_FILE: Color32 = Color32::from_rgb(203, 213, 225);
const ACCENT_LINK: Color32 = Color32::from_rgb(192, 132, 252);
const ACCENT_ELF_BG: Color32 = Color32::from_rgb(88, 28, 135);
const ACCENT_ELF_FG: Color32 = Color32::from_rgb(233, 213, 255);
const ACCENT_TXT_BG: Color32 = Color32::from_rgb(20, 83, 45);
const ACCENT_TXT_FG: Color32 = Color32::from_rgb(187, 247, 208);
const ACCENT_BIN_BG: Color32 = Color32::from_rgb(120, 53, 15);
const ACCENT_BIN_FG: Color32 = Color32::from_rgb(254, 243, 199);
const TOAST_OK_BG: Color32 = Color32::from_rgb(20, 66, 44);
const TOAST_OK_FG: Color32 = Color32::from_rgb(134, 239, 172);
const TOAST_ERR_BG: Color32 = Color32::from_rgb(92, 24, 34);
const TOAST_ERR_FG: Color32 = Color32::from_rgb(254, 202, 202);
const DANGER_BG: Color32 = Color32::from_rgb(153, 27, 27);

#[derive(Clone, Debug)]
struct Toast {
    message: String,
    is_error: bool,
}

pub struct FilesApp {
    pub current_dir: PathBuf,
    pub entries: Vec<DirEntryInfo>,
    pub dir_error: Option<String>,
    pub filter: String,
    pub sort_col: SortColumn,
    pub sort_order: SortOrder,
    pub selected_path: Option<PathBuf>,
    pub preview: Option<FilePreview>,
    pub preview_mode: PreviewMode,

    // Cached sidebar state
    bookmark_exists: Vec<bool>,
    tree_nodes: Vec<TreeNode>,

    // Create / Delete dialogs
    creating_file: bool,
    new_file_name: String,
    new_file_body: String,
    confirm_delete_path: Option<PathBuf>,

    // On-demand SAK capability elevation
    pub sak: SakElevation,
    sak_client: SystemSakClient,

    // Feedback & telemetry
    toast: Option<Toast>,
    theme_applied: bool,
    pub last_frame_ms: f64,
}

impl FilesApp {
    pub fn new(initial_dir: Option<PathBuf>) -> Self {
        let start = initial_dir.unwrap_or_else(default_start_dir);
        let mut app = Self {
            current_dir: normalize_path(&start),
            entries: Vec::new(),
            dir_error: None,
            filter: String::new(),
            sort_col: SortColumn::Name,
            sort_order: SortOrder::Asc,
            selected_path: None,
            preview: None,
            preview_mode: PreviewMode::Text,
            bookmark_exists: vec![false; BOOKMARKS.len()],
            tree_nodes: Vec::new(),
            creating_file: false,
            new_file_name: String::new(),
            new_file_body: String::new(),
            confirm_delete_path: None,
            sak: SakElevation::new(),
            sak_client: SystemSakClient::default(),
            toast: None,
            theme_applied: false,
            last_frame_ms: 0.0,
        };
        app.refresh();
        app
    }

    /// Submits an on-demand ephemeral SAK capability request (`THIS_RUN`) for the active directory/store.
    pub fn request_sak_elevation(&mut self) {
        let target = match self.sak.choice {
            SakCapChoice::FsWrite => self.current_dir.to_string_lossy().into_owned(),
            SakCapChoice::StoreWrite => String::from("store:system"),
        };
        let status = self
            .sak
            .request_with(&mut self.sak_client, &target, Instant::now())
            .clone();
        match status {
            SakStatus::Pending { req_id, cap } => {
                self.set_toast(
                    format!(
                        "SAK #{req_id} requested ({} on {target}) — open [SAK:1] to approve",
                        cap.label()
                    ),
                    false,
                );
            }
            SakStatus::Error { message } => {
                self.set_toast(format!("SAK request failed: {message}"), true);
            }
            _ => {}
        }
    }

    /// Refreshes the active directory listing, bookmark availability, and live tree.
    pub fn refresh(&mut self) {
        self.bookmark_exists = BOOKMARKS
            .iter()
            .map(|(_, path)| Path::new(path).is_dir())
            .collect();
        self.tree_nodes = build_dir_tree(&self.current_dir);

        match read_directory(&self.current_dir) {
            Ok(mut list) => {
                sort_entries(&mut list, self.sort_col, self.sort_order);
                self.entries = list;
                self.dir_error = None;
            }
            Err(err) => {
                self.entries.clear();
                self.dir_error = Some(format!("Cannot list '{}': {err}", self.current_dir.display()));
            }
        }

        // Keep selection valid if it still exists in this directory.
        if let Some(sel) = self.selected_path.clone() {
            if self.entries.iter().any(|e| e.path == sel) {
                if self.preview.as_ref().is_some_and(|p| p.path == sel) {
                    self.load_file_preview(&sel);
                }
            } else {
                self.selected_path = None;
                self.preview = None;
                self.confirm_delete_path = None;
            }
        }
    }

    /// Navigates into `dir`, resetting directory-scoped dialogs and filter.
    pub fn navigate_to(&mut self, dir: PathBuf) {
        let target = normalize_path(&dir);
        self.current_dir = target;
        self.selected_path = None;
        self.preview = None;
        self.confirm_delete_path = None;
        self.creating_file = false;
        self.filter.clear();
        self.refresh();
    }

    /// Selects an entry by path; loads preview if it is a non-directory file.
    pub fn select_entry(&mut self, entry: &DirEntryInfo) {
        self.selected_path = Some(entry.path.clone());
        self.confirm_delete_path = None;
        if entry.kind == EntryKind::Dir {
            self.preview = None;
        } else {
            self.load_file_preview(&entry.path);
        }
    }

    /// Selects the first non-directory file in the current listing (useful for smoke test).
    pub fn select_first_file(&mut self) -> Option<String> {
        let first = self
            .entries
            .iter()
            .find(|e| e.kind != EntryKind::Dir)
            .cloned();
        if let Some(entry) = first {
            let name = entry.name.clone();
            self.select_entry(&entry);
            Some(name)
        } else {
            None
        }
    }

    fn load_file_preview(&mut self, path: &Path) {
        let pv = load_preview(path);
        self.preview_mode = if pv.is_text {
            PreviewMode::Text
        } else {
            PreviewMode::Hex
        };
        self.preview = Some(pv);
    }

    fn set_toast(&mut self, message: String, is_error: bool) {
        self.toast = Some(Toast { message, is_error });
    }

    fn visible_indices(&self) -> Vec<usize> {
        let q = self.filter.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| q.is_empty() || e.name.to_ascii_lowercase().contains(&q))
            .map(|(i, _)| i)
            .collect()
    }

    fn apply_theme(ctx: &egui::Context) {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG_PANEL;
        visuals.window_fill = BG_PANEL;
        visuals.extreme_bg_color = Color32::from_rgb(12, 18, 30);
        visuals.faint_bg_color = BG_ROW_ALT;
        visuals.selection.bg_fill = BG_SELECTED;
        visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_DIR);
        visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
        visuals.widgets.inactive.bg_fill = BG_SURFACE;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(38, 52, 79);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT_DIR);
        visuals.widgets.active.bg_fill = BG_SELECTED;
        ctx.set_visuals(visuals);
    }

    /// Renders one complete frame of the Cairn Files UI.
    pub fn ui(&mut self, ctx: &egui::Context) {
        let t0 = Instant::now();
        if !self.theme_applied {
            Self::apply_theme(ctx);
            self.theme_applied = true;
        }

        if self.sak.poll_if_due(&mut self.sak_client, t0) {
            ctx.request_repaint_after(SAK_POLL_INTERVAL);
        }

        self.handle_keyboard(ctx);
        self.render_top_bar(ctx);
        self.render_status_bar(ctx);
        self.render_left_sidebar(ctx);
        self.render_right_preview(ctx);
        self.render_center_listing(ctx);

        self.last_frame_ms = t0.elapsed().as_secs_f64() * 1000.0;
    }

    fn handle_keyboard(&mut self, ctx: &egui::Context) {
        if ctx.wants_keyboard_input() {
            return;
        }

        let (up, down, enter, back, refresh, esc) = ctx.input(|i| {
            (
                i.key_pressed(Key::ArrowUp),
                i.key_pressed(Key::ArrowDown),
                i.key_pressed(Key::Enter),
                i.key_pressed(Key::Backspace),
                i.key_pressed(Key::F5),
                i.key_pressed(Key::Escape),
            )
        });

        if esc {
            self.creating_file = false;
            self.confirm_delete_path = None;
            self.toast = None;
            return;
        }
        if refresh {
            self.refresh();
            return;
        }
        if back {
            if let Some(parent) = parent_dir(&self.current_dir) {
                self.navigate_to(parent);
            }
            return;
        }

        let visible = self.visible_indices();
        if visible.is_empty() {
            return;
        }

        let cur_vis_pos = self.selected_path.as_ref().and_then(|sel| {
            visible
                .iter()
                .position(|&idx| self.entries[idx].path == *sel)
        });

        if down {
            let next_pos = match cur_vis_pos {
                Some(p) => (p + 1).min(visible.len() - 1),
                None => 0,
            };
            let entry = self.entries[visible[next_pos]].clone();
            self.select_entry(&entry);
        } else if up {
            let prev_pos = match cur_vis_pos {
                Some(p) => p.saturating_sub(1),
                None => visible.len() - 1,
            };
            let entry = self.entries[visible[prev_pos]].clone();
            self.select_entry(&entry);
        } else if enter {
            if let Some(pos) = cur_vis_pos {
                let entry = self.entries[visible[pos]].clone();
                if entry.kind == EntryKind::Dir {
                    self.navigate_to(entry.path);
                } else {
                    self.load_file_preview(&entry.path);
                }
            }
        }
    }

    fn render_top_bar(&mut self, ctx: &egui::Context) {
        let mut nav_target: Option<PathBuf> = None;
        let mut do_refresh = false;
        let mut do_sak_elevate = false;

        egui::TopBottomPanel::top("top_toolbar")
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(10, 7))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("CAIRN FILES")
                            .strong()
                            .color(ACCENT_DIR)
                            .size(14.0),
                    );
                    ui.separator();

                    let parent = parent_dir(&self.current_dir);
                    if ui
                        .add_enabled(parent.is_some(), egui::Button::new("Up (..)"))
                        .clicked()
                    {
                        nav_target = parent;
                    }
                    if ui.button("Refresh").clicked() {
                        do_refresh = true;
                    }
                    let sak_btn_label = match &self.sak.status {
                        SakStatus::Pending { req_id, .. } => format!("SAK #{req_id}..."),
                        SakStatus::Approved { .. } => String::from("SAK Approved"),
                        _ => String::from("Elevate / SAK"),
                    };
                    let (sak_bg, sak_fg) = match &self.sak.status {
                        SakStatus::Pending { .. } => (ACCENT_BIN_BG, ACCENT_BIN_FG),
                        SakStatus::Approved { .. } => (TOAST_OK_BG, TOAST_OK_FG),
                        _ => (BG_SURFACE, TEXT_PRIMARY),
                    };
                    if ui
                        .add_enabled(
                            !self.sak.is_pending(),
                            egui::Button::new(RichText::new(sak_btn_label).color(sak_fg))
                                .fill(sak_bg),
                        )
                        .clicked()
                    {
                        do_sak_elevate = true;
                    }

                    ui.separator();

                    // Clickable breadcrumb bar
                    let crumbs = path_breadcrumbs(&self.current_dir);
                    let last_idx = crumbs.len().saturating_sub(1);
                    for (idx, (label, path)) in crumbs.into_iter().enumerate() {
                        if idx > 0 {
                            ui.label(RichText::new(">").color(TEXT_MUTED).small());
                        }
                        let text = if idx == last_idx {
                            RichText::new(label).strong().color(TEXT_PRIMARY)
                        } else {
                            RichText::new(label).color(ACCENT_DIR)
                        };
                        if ui.selectable_label(idx == last_idx, text).clicked() {
                            nav_target = Some(path);
                        }
                    }

                    // Live filter search box aligned to right
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !self.filter.is_empty() && ui.small_button("x").clicked() {
                            self.filter.clear();
                        }
                        ui.add(
                            TextEdit::singleline(&mut self.filter)
                                .hint_text("Filter files...")
                                .desired_width(145.0),
                        );
                        ui.label(RichText::new("Filter:").color(TEXT_MUTED).small());
                    });
                });
            });

        if do_sak_elevate {
            self.request_sak_elevation();
        }
        if let Some(dir) = nav_target {
            self.navigate_to(dir);
        } else if do_refresh {
            self.refresh();
        }
    }

    fn render_left_sidebar(&mut self, ctx: &egui::Context) {
        let mut nav_target: Option<PathBuf> = None;

        egui::SidePanel::left("left_sidebar")
            .default_width(168.0)
            .width_range(130.0..=250.0)
            .resizable(true)
            .frame(
                Frame::new()
                    .fill(Color32::from_rgb(14, 20, 34))
                    .inner_margin(Margin::symmetric(8, 8))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("PLACES")
                        .strong()
                        .small()
                        .color(TEXT_MUTED),
                );
                ui.add_space(4.0);

                for (idx, (label, raw_path)) in BOOKMARKS.iter().enumerate() {
                    let exists = self.bookmark_exists.get(idx).copied().unwrap_or(false);
                    let path = PathBuf::from(raw_path);
                    let active = self.current_dir == path;
                    let fg = if active {
                        Color32::WHITE
                    } else if exists {
                        TEXT_PRIMARY
                    } else {
                        Color32::from_rgb(100, 116, 139)
                    };
                    let tag = format!("{label}  {raw_path}");
                    let resp = ui.add_sized(
                        Vec2::new(ui.available_width(), 22.0),
                        egui::Button::new(RichText::new(tag).color(fg).size(12.0))
                            .selected(active)
                            .frame(active),
                    );
                    if resp.clicked() {
                        nav_target = Some(path);
                    }
                }

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);

                ui.label(
                    RichText::new("DIRECTORY TREE")
                        .strong()
                        .small()
                        .color(TEXT_MUTED),
                );
                ui.add_space(4.0);

                ScrollArea::vertical()
                    .id_salt("dir_tree_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for node in &self.tree_nodes {
                            let indent = (node.depth as f32) * 10.0;
                            ui.horizontal(|ui| {
                                if indent > 0.0 {
                                    ui.add_space(indent);
                                }
                                let prefix = if node.is_active {
                                    "*"
                                } else if node.is_ancestor {
                                    "v"
                                } else {
                                    ">"
                                };
                                let color = if node.is_active {
                                    Color32::WHITE
                                } else if node.is_ancestor {
                                    ACCENT_DIR
                                } else {
                                    TEXT_MUTED
                                };
                                let label = format!("{prefix} {}", node.name);
                                if ui
                                    .selectable_label(
                                        node.is_active,
                                        RichText::new(label).color(color).size(12.0),
                                    )
                                    .clicked()
                                {
                                    nav_target = Some(node.path.clone());
                                }
                            });
                        }
                    });
            });

        if let Some(dir) = nav_target {
            self.navigate_to(dir);
        }
    }

    fn render_center_listing(&mut self, ctx: &egui::Context) {
        let mut clicked_dir: Option<PathBuf> = None;
        let mut clicked_file: Option<DirEntryInfo> = None;
        let mut new_sort: Option<SortColumn> = None;

        let visible = self.visible_indices();

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_PANEL)
                    .inner_margin(Margin::symmetric(8, 6)),
            )
            .show(ctx, |ui| {
                // Sortable column header bar
                Frame::new()
                    .fill(BG_SURFACE)
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::symmetric(8, 5))
                    .show(ui, |ui| {
                        let total_w = ui.available_width();
                        let kind_w = 58.0;
                        let size_w = 78.0;
                        let name_w = (total_w - kind_w - size_w - 16.0).max(80.0);

                        ui.horizontal(|ui| {
                            let kind_lbl = col_header("Kind", SortColumn::Kind, self.sort_col, self.sort_order);
                            if ui
                                .add_sized(
                                    Vec2::new(kind_w, 18.0),
                                    egui::Button::new(RichText::new(kind_lbl).strong().small())
                                        .selected(self.sort_col == SortColumn::Kind)
                                        .frame(self.sort_col == SortColumn::Kind),
                                )
                                .clicked()
                            {
                                new_sort = Some(SortColumn::Kind);
                            }

                            let name_lbl = col_header("Name", SortColumn::Name, self.sort_col, self.sort_order);
                            if ui
                                .add_sized(
                                    Vec2::new(name_w, 18.0),
                                    egui::Button::new(RichText::new(name_lbl).strong().small())
                                        .selected(self.sort_col == SortColumn::Name)
                                        .frame(self.sort_col == SortColumn::Name),
                                )
                                .clicked()
                            {
                                new_sort = Some(SortColumn::Name);
                            }

                            let size_lbl = col_header("Size", SortColumn::Size, self.sort_col, self.sort_order);
                            if ui
                                .add_sized(
                                    Vec2::new(size_w, 18.0),
                                    egui::Button::new(RichText::new(size_lbl).strong().small())
                                        .selected(self.sort_col == SortColumn::Size)
                                        .frame(self.sort_col == SortColumn::Size),
                                )
                                .clicked()
                            {
                                new_sort = Some(SortColumn::Size);
                            }
                        });
                    });

                ui.add_space(4.0);

                if let Some(err) = &self.dir_error {
                    Frame::new()
                        .fill(TOAST_ERR_BG)
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.label(RichText::new(err).color(TOAST_ERR_FG));
                        });
                    return;
                }

                if visible.is_empty() {
                    ui.add_space(20.0);
                    ui.centered_and_justified(|ui| {
                        let msg = if self.entries.is_empty() {
                            "(Empty directory)"
                        } else {
                            "(No entries match the current filter)"
                        };
                        ui.label(RichText::new(msg).color(TEXT_MUTED));
                    });
                    return;
                }

                let row_height = 24.0;
                let total_w = ui.available_width();
                let kind_w = 58.0;
                let size_w = 78.0;
                let name_w = (total_w - kind_w - size_w - 28.0).max(70.0);

                ScrollArea::vertical()
                    .id_salt("dir_listing_scroll")
                    .auto_shrink([false, false])
                    .show_rows(ui, row_height, visible.len(), |ui, row_range| {
                        for vis_idx in row_range {
                            let entry = &self.entries[visible[vis_idx]];
                            let is_selected = self
                                .selected_path
                                .as_ref()
                                .is_some_and(|p| *p == entry.path);
                            let bg = if is_selected {
                                BG_SELECTED
                            } else if vis_idx % 2 == 1 {
                                BG_ROW_ALT
                            } else {
                                Color32::TRANSPARENT
                            };

                            let row_resp = Frame::new()
                                .fill(bg)
                                .corner_radius(CornerRadius::same(3))
                                .inner_margin(Margin::symmetric(6, 2))
                                .show(ui, |ui| {
                                    ui.set_min_height(row_height - 4.0);
                                    ui.horizontal(|ui| {
                                        let kind_color = match entry.kind {
                                            EntryKind::Dir => ACCENT_DIR,
                                            EntryKind::Symlink => ACCENT_LINK,
                                            EntryKind::File => ACCENT_FILE,
                                            EntryKind::Other => TEXT_MUTED,
                                        };
                                        ui.add_sized(
                                            Vec2::new(kind_w, 18.0),
                                            egui::Label::new(
                                                RichText::new(entry.kind.badge())
                                                    .monospace()
                                                    .small()
                                                    .color(kind_color),
                                            ),
                                        );

                                        let name_text = if entry.kind == EntryKind::Dir {
                                            RichText::new(format!("{}/", entry.name))
                                                .strong()
                                                .color(ACCENT_DIR)
                                        } else {
                                            RichText::new(&entry.name).color(TEXT_PRIMARY)
                                        };
                                        ui.add_sized(
                                            Vec2::new(name_w, 18.0),
                                            egui::Label::new(name_text).truncate(),
                                        );

                                        let size_str = if entry.kind == EntryKind::Dir {
                                            String::from("-")
                                        } else {
                                            format_size(entry.size)
                                        };
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.label(
                                                RichText::new(size_str)
                                                    .monospace()
                                                    .small()
                                                    .color(TEXT_MUTED),
                                            );
                                        });
                                    });
                                })
                                .response
                                .interact(egui::Sense::click());

                            if row_resp.clicked() {
                                if entry.kind == EntryKind::Dir {
                                    clicked_dir = Some(entry.path.clone());
                                } else {
                                    clicked_file = Some(entry.clone());
                                }
                            }
                        }
                    });
            });

        if let Some(col) = new_sort {
            if self.sort_col == col {
                self.sort_order = self.sort_order.toggle();
            } else {
                self.sort_col = col;
                self.sort_order = SortOrder::Asc;
            }
            sort_entries(&mut self.entries, self.sort_col, self.sort_order);
        }

        if let Some(dir) = clicked_dir {
            self.navigate_to(dir);
        } else if let Some(file) = clicked_file {
            self.select_entry(&file);
        }
    }

    fn render_right_preview(&mut self, ctx: &egui::Context) {
        let mut do_create = false;
        let mut do_delete: Option<PathBuf> = None;
        let mut do_sak_elevate = false;

        egui::SidePanel::right("right_preview")
            .default_width(330.0)
            .width_range(220.0..=560.0)
            .resizable(true)
            .frame(
                Frame::new()
                    .fill(Color32::from_rgb(14, 20, 34))
                    .inner_margin(Margin::symmetric(10, 8))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                // Action bar: New File, Delete
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("INSPECTOR")
                            .strong()
                            .small()
                            .color(TEXT_MUTED),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let can_delete = self.preview.is_some();
                        if ui
                            .add_enabled(can_delete, egui::Button::new("Delete"))
                            .clicked()
                        {
                            self.confirm_delete_path = self.preview.as_ref().map(|p| p.path.clone());
                            self.creating_file = false;
                        }
                        if ui.button("+ New File").clicked() {
                            self.creating_file = !self.creating_file;
                            self.confirm_delete_path = None;
                        }
                    });
                });

                // On-demand SAK capability elevation strip
                ui.add_space(5.0);
                Frame::new()
                    .fill(BG_SURFACE)
                    .corner_radius(CornerRadius::same(4))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("SAK CAP").strong().small().color(ACCENT_DIR));
                            ui.selectable_value(
                                &mut self.sak.choice,
                                SakCapChoice::FsWrite,
                                "fs.write",
                            );
                            ui.selectable_value(
                                &mut self.sak.choice,
                                SakCapChoice::StoreWrite,
                                "store.write",
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add_enabled(
                                        !self.sak.is_pending(),
                                        egui::Button::new("Request"),
                                    )
                                    .clicked()
                                {
                                    do_sak_elevate = true;
                                }
                            });
                        });
                        ui.add_space(4.0);
                        let (pill_bg, pill_fg) = self.sak.status.pill_colors();
                        let pill_text = self.sak.status.pill_text();
                        badge_pill(ui, &pill_text, pill_bg, pill_fg);
                    });

                // Status toast
                if let Some(toast) = self.toast.clone() {
                    ui.add_space(4.0);
                    let (bg, fg) = if toast.is_error {
                        (TOAST_ERR_BG, TOAST_ERR_FG)
                    } else {
                        (TOAST_OK_BG, TOAST_OK_FG)
                    };
                    Frame::new()
                        .fill(bg)
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(Margin::symmetric(8, 5))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&toast.message).color(fg).small());
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("x").clicked() {
                                        self.toast = None;
                                    }
                                });
                            });
                        });
                }

                // Inline New File creation panel
                if self.creating_file {
                    ui.add_space(6.0);
                    Frame::new()
                        .fill(BG_SURFACE)
                        .corner_radius(CornerRadius::same(4))
                        .stroke(Stroke::new(1.0_f32, ACCENT_DIR))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Create file in {}",
                                    self.current_dir.display()
                                ))
                                .strong()
                                .small()
                                .color(ACCENT_DIR),
                            );
                            ui.add_space(4.0);
                            ui.add(
                                TextEdit::singleline(&mut self.new_file_name)
                                    .hint_text("filename.txt")
                                    .desired_width(ui.available_width()),
                            );
                            ui.add_space(4.0);
                            ui.add(
                                TextEdit::multiline(&mut self.new_file_body)
                                    .hint_text("Optional file contents...")
                                    .desired_rows(3)
                                    .desired_width(ui.available_width()),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if ui.button("Create").clicked() {
                                    do_create = true;
                                }
                                if ui.button("Cancel").clicked() {
                                    self.creating_file = false;
                                }
                            });
                        });
                }

                // Inline Delete confirmation strip
                if let Some(target) = self.confirm_delete_path.clone() {
                    ui.add_space(6.0);
                    let fname = target
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| target.display().to_string());
                    Frame::new()
                        .fill(TOAST_ERR_BG)
                        .corner_radius(CornerRadius::same(4))
                        .stroke(Stroke::new(1.0_f32, TOAST_ERR_FG))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("Delete '{fname}' permanently?"))
                                    .strong()
                                    .color(TOAST_ERR_FG),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("Confirm Delete").color(Color32::WHITE),
                                        )
                                        .fill(DANGER_BG),
                                    )
                                    .clicked()
                                {
                                    do_delete = Some(target);
                                }
                                if ui.button("Cancel").clicked() {
                                    self.confirm_delete_path = None;
                                }
                            });
                        });
                }

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);

                // Preview header + contents
                let Some(pv) = &self.preview else {
                    ui.add_space(24.0);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("No file selected").strong().color(TEXT_MUTED));
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("Click a file to inspect text, hex dump, or ELF header.")
                                .small()
                                .color(TEXT_MUTED),
                        );
                    });
                    return;
                };

                ui.label(RichText::new(&pv.name).strong().size(14.0).color(Color32::WHITE));
                ui.add_space(4.0);

                // Type / ELF / Size badges
                ui.horizontal_wrapped(|ui| {
                    if let Some(elf) = &pv.elf {
                        badge_pill(ui, &elf.badge_label(), ACCENT_ELF_BG, ACCENT_ELF_FG);
                    } else if pv.is_text {
                        badge_pill(ui, "UTF-8 TEXT", ACCENT_TXT_BG, ACCENT_TXT_FG);
                    } else {
                        badge_pill(ui, "BINARY", ACCENT_BIN_BG, ACCENT_BIN_FG);
                    }

                    let size_lbl = if pv.truncated {
                        format!(
                            "{} (first {})",
                            format_size(pv.total_size),
                            format_size(pv.loaded_bytes as u64)
                        )
                    } else {
                        format_size(pv.total_size)
                    };
                    badge_pill(ui, &size_lbl, BG_SURFACE, TEXT_MUTED);
                    if pv.readonly {
                        badge_pill(ui, "READ-ONLY", BG_SURFACE, ACCENT_BIN_FG);
                    }
                });

                ui.add_space(6.0);

                // Mode toggle (Text / Hex Dump)
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.preview_mode, PreviewMode::Text, "Text");
                    ui.selectable_value(&mut self.preview_mode, PreviewMode::Hex, "Hex Dump");
                });

                ui.add_space(6.0);

                if let Some(err) = &pv.error {
                    ui.label(RichText::new(err).color(TOAST_ERR_FG));
                    return;
                }

                let lines: &[String] = match self.preview_mode {
                    PreviewMode::Text => &pv.text_lines,
                    PreviewMode::Hex => &pv.hex_lines,
                };
                let line_h = 15.0;

                Frame::new()
                    .fill(Color32::from_rgb(10, 15, 26))
                    .corner_radius(CornerRadius::same(4))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::same(6))
                    .show(ui, |ui| {
                        ScrollArea::both()
                            .id_salt("preview_content_scroll")
                            .auto_shrink([false, false])
                            .show_rows(ui, line_h, lines.len(), |ui, range| {
                                for idx in range {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&lines[idx])
                                                .monospace()
                                                .size(11.0)
                                                .color(if self.preview_mode == PreviewMode::Hex {
                                                    Color32::from_rgb(186, 230, 253)
                                                } else {
                                                    TEXT_PRIMARY
                                                }),
                                        )
                                        .extend(),
                                    );
                                }
                            });
                    });
            });

        if do_sak_elevate {
            self.request_sak_elevation();
        }

        if do_create {
            match create_new_file(&self.current_dir, &self.new_file_name, &self.new_file_body) {
                Ok(created) => {
                    let bytes = self.new_file_body.len() as u64;
                    let msg = format!("Created {} ({})", created.display(), format_size(bytes));
                    self.creating_file = false;
                    self.new_file_name.clear();
                    self.new_file_body.clear();
                    self.selected_path = Some(created.clone());
                    self.refresh();
                    self.load_file_preview(&created);
                    self.set_toast(msg, false);
                }
                Err(err) => {
                    self.set_toast(err, true);
                }
            }
        }

        if let Some(target) = do_delete {
            self.confirm_delete_path = None;
            match delete_file(&target) {
                Ok(()) => {
                    let msg = format!("Deleted {}", target.display());
                    self.selected_path = None;
                    self.preview = None;
                    self.refresh();
                    self.set_toast(msg, false);
                }
                Err(err) => {
                    self.set_toast(err, true);
                }
            }
        }
    }

    fn render_status_bar(&self, ctx: &egui::Context) {
        let total = self.entries.len();
        let shown = self.visible_indices().len();
        let dirs = self
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::Dir)
            .count();
        let files = total.saturating_sub(dirs);

        let count_text = if self.filter.trim().is_empty() {
            format!("{total} items ({dirs} dirs, {files} files)")
        } else {
            format!("{shown} / {total} matching")
        };

        let sel_text = self
            .selected_path
            .as_ref()
            .and_then(|p| self.entries.iter().find(|e| e.path == *p))
            .map(|e| {
                if e.kind == EntryKind::Dir {
                    format!("Selected: {}/ [DIR]", e.name)
                } else if e.readonly {
                    format!("Selected: {} ({}, RO)", e.name, format_size(e.size))
                } else {
                    format!("Selected: {} ({})", e.name, format_size(e.size))
                }
            })
            .unwrap_or_else(|| String::from("Selected: none"));

        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(10, 5))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(count_text).small().color(TEXT_PRIMARY));
                    ui.separator();
                    ui.label(RichText::new(sel_text).small().color(TEXT_MUTED));
                    ui.separator();
                    ui.label(
                        RichText::new(self.current_dir.display().to_string())
                            .monospace()
                            .small()
                            .color(ACCENT_DIR),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("render: {:.1} ms", self.last_frame_ms))
                                .monospace()
                                .small()
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });
    }
}

fn col_header(label: &str, col: SortColumn, active: SortColumn, order: SortOrder) -> String {
    if col == active {
        format!("{label} {}", order.arrow())
    } else {
        label.to_string()
    }
}

fn badge_pill(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).monospace().strong().size(11.0).color(fg));
        });
}

fn default_start_dir() -> PathBuf {
    for candidate in ["/", "/boot", "/ext4"] {
        let p = Path::new(candidate);
        if read_directory(p).is_ok_and(|entries| !entries.is_empty()) {
            return p.to_path_buf();
        }
    }
    for candidate in ["/", "/boot", "/ext4"] {
        if Path::new(candidate).is_dir() {
            return PathBuf::from(candidate);
        }
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSakClient {
        next_req: Result<u64, i64>,
        poll_responses: Vec<Result<i64, i64>>,
        pub requests: Vec<(u16, u8, String, String)>,
        pub poll_calls: Vec<u64>,
    }

    impl MockSakClient {
        fn new(req_id: u64, polls: Vec<Result<i64, i64>>) -> Self {
            Self {
                next_req: Ok(req_id),
                poll_responses: polls,
                requests: Vec::new(),
                poll_calls: Vec::new(),
            }
        }
    }

    impl SakPermClient for MockSakClient {
        fn request(
            &mut self,
            cap_kind: u16,
            scope: u8,
            target: &str,
            reason: &str,
        ) -> Result<u64, i64> {
            self.requests
                .push((cap_kind, scope, target.to_string(), reason.to_string()));
            self.next_req
        }

        fn poll(&mut self, req_id: u64) -> Result<i64, i64> {
            self.poll_calls.push(req_id);
            if self.poll_responses.is_empty() {
                Ok(perm_state::PENDING)
            } else {
                self.poll_responses.remove(0)
            }
        }
    }

    #[test]
    fn sak_elevation_pending_throttle_to_approved() {
        let t0 = Instant::now();
        let mut sak = SakElevation::new();
        assert_eq!(sak.status, SakStatus::Idle);
        assert!(!sak.is_pending());

        let mut mock = MockSakClient::new(
            7,
            vec![Ok(perm_state::PENDING), Ok(perm_state::APPROVED)],
        );
        sak.request_with(&mut mock, "/ext4", t0);

        assert_eq!(
            sak.status,
            SakStatus::Pending {
                req_id: 7,
                cap: SakCapChoice::FsWrite,
            }
        );
        assert!(sak.is_pending());
        assert_eq!(
            sak.status.pill_text(),
            "Pending SAK #7 — open [SAK:1] to approve"
        );
        assert_eq!(mock.requests.len(), 1);
        assert_eq!(mock.requests[0].0, perm_cap::FS_WRITE);
        assert_eq!(mock.requests[0].1, perm_scope::THIS_RUN);
        assert_eq!(mock.requests[0].2, "/ext4");

        // Before poll interval elapses, should stay pending without calling backend.
        assert!(sak.poll_if_due(&mut mock, t0 + Duration::from_millis(100)));
        assert!(mock.poll_calls.is_empty());

        // First due poll returns PENDING -> remains Pending.
        assert!(sak.poll_if_due(&mut mock, t0 + Duration::from_millis(260)));
        assert_eq!(mock.poll_calls, vec![7]);
        assert!(sak.is_pending());

        // Second due poll returns APPROVED -> transitions to Approved and stops polling.
        assert!(!sak.poll_if_due(&mut mock, t0 + Duration::from_millis(520)));
        assert_eq!(mock.poll_calls, vec![7, 7]);
        assert_eq!(
            sak.status,
            SakStatus::Approved {
                req_id: 7,
                cap: SakCapChoice::FsWrite,
            }
        );
        assert_eq!(sak.status.pill_text(), "Approved (this-run)");

        // Subsequent polls are no-ops once terminal.
        assert!(!sak.poll_if_due(&mut mock, t0 + Duration::from_millis(900)));
        assert_eq!(mock.poll_calls.len(), 2);
    }

    #[test]
    fn sak_elevation_denied_expired_and_error_states() {
        let t0 = Instant::now();
        let mut sak = SakElevation::new();
        sak.choice = SakCapChoice::StoreWrite;

        // Denied path
        let mut mock_deny = MockSakClient::new(3, vec![Ok(perm_state::DENIED)]);
        sak.request_with(&mut mock_deny, "store:system", t0);
        assert_eq!(mock_deny.requests[0].0, perm_cap::STORE_WRITE);
        assert!(!sak.poll_if_due(&mut mock_deny, t0 + Duration::from_millis(300)));
        assert_eq!(
            sak.status,
            SakStatus::Denied {
                req_id: 3,
                cap: SakCapChoice::StoreWrite,
            }
        );
        assert_eq!(sak.status.pill_text(), "Denied");

        // Expired path
        let mut mock_exp = MockSakClient::new(4, vec![Ok(perm_state::EXPIRED)]);
        sak.request_with(&mut mock_exp, "store:system", t0);
        assert!(!sak.poll_if_due(&mut mock_exp, t0 + Duration::from_millis(300)));
        assert_eq!(sak.status.pill_text(), "Expired");

        // Error path (e.g. ERR_BUSY = -8)
        let mut mock_err = MockSakClient {
            next_req: Err(-8),
            poll_responses: Vec::new(),
            requests: Vec::new(),
            poll_calls: Vec::new(),
        };
        sak.request_with(&mut mock_err, "store:system", t0);
        assert!(matches!(sak.status, SakStatus::Error { .. }));
        assert!(sak.status.pill_text().contains("ERR_BUSY"));
    }

    #[test]
    fn sak_ui_renders_pending_and_approved_states_headlessly() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut app = FilesApp::new(Some(manifest_dir));

        app.sak.status = SakStatus::Pending {
            req_id: 1,
            cap: SakCapChoice::FsWrite,
        };
        let px_pending = cairn_egui::render_headless(760, 460, 1, |ctx| app.ui(ctx));
        assert_eq!(px_pending.len(), 760 * 460);

        app.sak.status = SakStatus::Approved {
            req_id: 1,
            cap: SakCapChoice::FsWrite,
        };
        let px_approved = cairn_egui::render_headless(760, 460, 1, |ctx| app.ui(ctx));
        assert_eq!(px_approved.len(), 760 * 460);
    }
}
