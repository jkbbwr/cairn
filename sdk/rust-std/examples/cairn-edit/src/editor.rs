//! Multi-tab native `egui` code & text editor state and UI for `cairn-edit-gui`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use cairn_egui::egui::{
    self, Align, Color32, CornerRadius, FontId, Frame, Key, Layout, Margin, RichText, ScrollArea,
    Stroke, TextEdit, Vec2,
};

use crate::syntax::{Language, build_layout_job, find_match_ranges};

// Slate dark editor palette matching `cairn-files`
const BG_PANEL: Color32 = Color32::from_rgb(17, 24, 39);
const BG_SURFACE: Color32 = Color32::from_rgb(24, 33, 52);
const BG_EDITOR: Color32 = Color32::from_rgb(13, 19, 33);
const BG_GUTTER: Color32 = Color32::from_rgb(16, 23, 38);
const BG_TAB_ACTIVE: Color32 = Color32::from_rgb(30, 58, 95);
const BG_TAB_INACTIVE: Color32 = Color32::from_rgb(22, 31, 49);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(45, 58, 82);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(226, 232, 240);
const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184);
const TEXT_DIM: Color32 = Color32::from_rgb(100, 116, 139);
const ACCENT_CYAN: Color32 = Color32::from_rgb(56, 189, 248);
const ACCENT_DIRTY: Color32 = Color32::from_rgb(251, 191, 36);
const TOAST_OK_BG: Color32 = Color32::from_rgb(20, 66, 44);
const TOAST_OK_FG: Color32 = Color32::from_rgb(134, 239, 172);
const TOAST_ERR_BG: Color32 = Color32::from_rgb(92, 24, 34);
const TOAST_ERR_FG: Color32 = Color32::from_rgb(254, 202, 202);

const EDITOR_FONT_SIZE: f32 = 13.0;

/// Sidebar file entry discovered under `/ext4` or `/tmp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidebarFile {
    pub path: PathBuf,
    pub display_name: String,
    pub is_dir: bool,
    pub size: u64,
}

/// One open document tab in the editor.
#[derive(Clone, Debug)]
pub struct DocumentTab {
    pub id: u64,
    pub title: String,
    pub path: Option<PathBuf>,
    pub content: String,
    pub saved_content: String,
    pub cursor_line: usize,
    pub cursor_col: usize,
}

impl DocumentTab {
    pub fn new_untitled(id: u64) -> Self {
        Self {
            id,
            title: format!("untitled-{id}.txt"),
            path: None,
            content: String::new(),
            saved_content: String::new(),
            cursor_line: 1,
            cursor_col: 1,
        }
    }

    pub fn from_file(id: u64, path: PathBuf, content: String) -> Self {
        let title = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(String::from)
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        Self {
            id,
            title,
            path: Some(path),
            saved_content: content.clone(),
            content,
            cursor_line: 1,
            cursor_col: 1,
        }
    }

    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.content != self.saved_content
    }

    #[inline]
    pub fn language(&self) -> Language {
        Language::from_path(self.path.as_deref())
    }

    pub fn tab_label(&self) -> String {
        if self.is_dirty() {
            format!("* {}", self.title)
        } else {
            self.title.clone()
        }
    }

    pub fn line_count(&self) -> usize {
        self.content.bytes().filter(|&b| b == b'\n').count() + 1
    }

    pub fn byte_count(&self) -> usize {
        self.content.len()
    }
}

/// Computes 1-based `(line, col)` from a character index into `text`.
pub fn line_col_from_char_idx(text: &str, char_idx: usize) -> (usize, usize) {
    let mut line = 1usize;
    let mut col = 1usize;
    for (idx, ch) in text.chars().enumerate() {
        if idx >= char_idx {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

/// Scans a directory non-recursively (sorted directories first, then files alphabetically).
pub fn list_directory_files(dir: &Path) -> Vec<SidebarFile> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "." || name == ".." {
            continue;
        }
        let path = entry.path();
        let meta = fs::metadata(&path).ok();
        let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
        let size = meta.as_ref().map_or(0, |m| m.len());
        items.push(SidebarFile {
            path,
            display_name: name,
            is_dir,
            size,
        });
    }
    items.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase()))
    });
    items
}

#[derive(Clone, Debug)]
struct Toast {
    message: String,
    is_error: bool,
}

/// Top-level native `egui` code/text editor application state.
pub struct EditorApp {
    pub tabs: Vec<DocumentTab>,
    pub active_tab: usize,
    next_tab_id: u64,

    // Quick-open sidebar
    pub sidebar_open: bool,
    pub sidebar_root: PathBuf,
    pub sidebar_entries: Vec<SidebarFile>,
    pub open_path_input: String,

    // Save As modal / inline bar
    pub save_as_open: bool,
    pub save_as_input: String,

    // Inline Ctrl+F find bar
    pub find_open: bool,
    pub find_query: String,
    pub find_active_idx: usize,
    focus_find_next: bool,

    // Status feedback
    toast: Option<Toast>,
    theme_applied: bool,
}

impl EditorApp {
    pub fn new(initial_files: &[PathBuf]) -> Self {
        let default_root = if Path::new("/ext4").is_dir() {
            PathBuf::from("/ext4")
        } else if Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            PathBuf::from("/")
        };

        let mut app = Self {
            tabs: Vec::new(),
            active_tab: 0,
            next_tab_id: 1,
            sidebar_open: true,
            sidebar_root: default_root.clone(),
            sidebar_entries: Vec::new(),
            open_path_input: String::new(),
            save_as_open: false,
            save_as_input: String::new(),
            find_open: false,
            find_query: String::new(),
            find_active_idx: 0,
            focus_find_next: false,
            toast: None,
            theme_applied: false,
        };

        app.refresh_sidebar();

        for path in initial_files {
            if let Err(err) = app.open_file(path) {
                app.set_toast(format!("Could not open {}: {err}", path.display()), true);
            }
        }
        if app.tabs.is_empty() {
            app.new_tab();
        }
        app
    }

    /// Creates a new empty untitled tab and focuses it.
    pub fn new_tab(&mut self) -> usize {
        let id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.saturating_add(1);
        self.tabs.push(DocumentTab::new_untitled(id));
        self.active_tab = self.tabs.len() - 1;
        self.active_tab
    }

    /// Opens `path` from disk into a tab (or focuses an already-open tab for `path`).
    pub fn open_file(&mut self, path: &Path) -> io::Result<usize> {
        if let Some(existing) = self
            .tabs
            .iter()
            .position(|t| t.path.as_deref() == Some(path))
        {
            self.active_tab = existing;
            return Ok(existing);
        }
        let bytes = fs::read(path)?;
        let content = String::from_utf8_lossy(&bytes).into_owned();
        let id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.saturating_add(1);

        // Replace a single pristine untitled tab when opening the first real file.
        if self.tabs.len() == 1
            && self.tabs[0].path.is_none()
            && self.tabs[0].content.is_empty()
            && !self.tabs[0].is_dirty()
        {
            self.tabs[0] = DocumentTab::from_file(id, path.to_path_buf(), content);
            self.active_tab = 0;
        } else {
            self.tabs.push(DocumentTab::from_file(id, path.to_path_buf(), content));
            self.active_tab = self.tabs.len() - 1;
        }
        self.set_toast(format!("Opened {}", path.display()), false);
        Ok(self.active_tab)
    }

    /// Closes tab `index`, ensuring at least one tab always remains open.
    pub fn close_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        self.tabs.remove(index);
        if self.tabs.is_empty() {
            self.new_tab();
        } else if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
    }

    /// Saves the active tab to its bound path, or opens the Save As prompt if untitled.
    pub fn save_active(&mut self) -> io::Result<bool> {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return Ok(false);
        };
        let Some(path) = tab.path.clone() else {
            let suggested = self.sidebar_root.join(&tab.title);
            self.save_as_input = suggested.to_string_lossy().into_owned();
            self.save_as_open = true;
            return Ok(false);
        };
        self.save_active_as(&path)?;
        Ok(true)
    }

    /// Saves the active tab to `target_path`, updating its bound path and clearing dirty state.
    pub fn save_active_as(&mut self, target_path: &Path) -> io::Result<()> {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return Ok(());
        };
        if let Some(parent) = target_path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(target_path, tab.content.as_bytes())?;
        tab.saved_content = tab.content.clone();
        tab.path = Some(target_path.to_path_buf());
        tab.title = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(String::from)
            .unwrap_or_else(|| target_path.to_string_lossy().into_owned());
        let bytes = tab.content.len();
        self.save_as_open = false;
        self.set_toast(format!("Saved {} ({bytes} B)", target_path.display()), false);
        self.refresh_sidebar();
        Ok(())
    }

    /// Counts occurrences of `self.find_query` in the active document.
    pub fn active_find_matches(&self) -> Vec<(usize, usize)> {
        self.tabs
            .get(self.active_tab)
            .map(|t| find_match_ranges(&t.content, &self.find_query))
            .unwrap_or_default()
    }

    /// Navigates the sidebar to `dir` and refreshes its entries.
    pub fn set_sidebar_root(&mut self, dir: PathBuf) {
        self.sidebar_root = dir;
        self.refresh_sidebar();
    }

    pub fn refresh_sidebar(&mut self) {
        self.sidebar_entries = list_directory_files(&self.sidebar_root);
    }

    fn set_toast(&mut self, message: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            message: message.into(),
            is_error,
        });
    }

    fn apply_theme(&mut self, ctx: &egui::Context) {
        if self.theme_applied {
            return;
        }
        self.theme_applied = true;
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG_PANEL;
        visuals.window_fill = BG_SURFACE;
        visuals.extreme_bg_color = BG_EDITOR;
        visuals.faint_bg_color = BG_SURFACE;
        visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
        visuals.widgets.inactive.bg_fill = BG_TAB_INACTIVE;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
        visuals.widgets.hovered.bg_fill = BG_TAB_ACTIVE;
        visuals.widgets.active.bg_fill = BG_TAB_ACTIVE;
        ctx.set_visuals(visuals);
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let (ctrl_s, ctrl_f, ctrl_n, ctrl_w, esc) = ctx.input(|i| {
            let cmd = i.modifiers.ctrl || i.modifiers.command;
            (
                cmd && i.key_pressed(Key::S),
                cmd && i.key_pressed(Key::F),
                cmd && i.key_pressed(Key::N),
                cmd && i.key_pressed(Key::W),
                i.key_pressed(Key::Escape),
            )
        });

        if ctrl_s {
            if let Err(err) = self.save_active() {
                self.set_toast(format!("Save failed: {err}"), true);
            }
        }
        if ctrl_f {
            self.find_open = true;
            self.focus_find_next = true;
        }
        if ctrl_n {
            self.new_tab();
        }
        if ctrl_w {
            self.close_tab(self.active_tab);
        }
        if esc {
            if self.find_open {
                self.find_open = false;
            } else if self.save_as_open {
                self.save_as_open = false;
            }
        }
    }

    /// Renders the full editor window for one `egui` frame.
    pub fn ui(&mut self, ctx: &egui::Context) {
        self.apply_theme(ctx);
        self.handle_shortcuts(ctx);

        // 1. Top Toolbar + Tab Bar
        egui::TopBottomPanel::top("editor_top")
            .frame(
                Frame::new()
                    .fill(BG_PANEL)
                    .inner_margin(Margin::symmetric(8, 6))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                // Toolbar row
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("CAIRN EDIT")
                            .strong()
                            .color(ACCENT_CYAN)
                            .size(14.0),
                    );
                    ui.separator();

                    if ui.button(if self.sidebar_open { "Hide Files" } else { "Files" }).clicked() {
                        self.sidebar_open = !self.sidebar_open;
                    }
                    if ui.button("+ New").clicked() {
                        self.new_tab();
                    }
                    if ui.button("Save (Ctrl+S)").clicked() {
                        if let Err(err) = self.save_active() {
                            self.set_toast(format!("Save failed: {err}"), true);
                        }
                    }
                    if ui.button("Save As...").clicked() {
                        if let Some(tab) = self.tabs.get(self.active_tab) {
                            let base = tab
                                .path
                                .clone()
                                .unwrap_or_else(|| self.sidebar_root.join(&tab.title));
                            self.save_as_input = base.to_string_lossy().into_owned();
                            self.save_as_open = true;
                        }
                    }
                    if ui.button("Find (Ctrl+F)").clicked() {
                        self.find_open = !self.find_open;
                        if self.find_open {
                            self.focus_find_next = true;
                        }
                    }

                    if let Some(toast) = &self.toast {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let (bg, fg) = if toast.is_error {
                                (TOAST_ERR_BG, TOAST_ERR_FG)
                            } else {
                                (TOAST_OK_BG, TOAST_OK_FG)
                            };
                            Frame::new()
                                .fill(bg)
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(8, 2))
                                .show(ui, |ui| {
                                    ui.label(RichText::new(&toast.message).color(fg).size(12.0));
                                });
                        });
                    }
                });

                ui.add_space(4.0);

                // Tab strip
                let mut switch_to: Option<usize> = None;
                let mut close_idx: Option<usize> = None;
                ScrollArea::horizontal().id_salt("tab_bar").show(ui, |ui| {
                    ui.horizontal(|ui| {
                        for (idx, tab) in self.tabs.iter().enumerate() {
                            let active = idx == self.active_tab;
                            let fill = if active { BG_TAB_ACTIVE } else { BG_TAB_INACTIVE };
                            let text_col = if tab.is_dirty() {
                                ACCENT_DIRTY
                            } else if active {
                                TEXT_PRIMARY
                            } else {
                                TEXT_MUTED
                            };

                            Frame::new()
                                .fill(fill)
                                .corner_radius(CornerRadius::same(4))
                                .stroke(Stroke::new(
                                    1.0_f32,
                                    if active { ACCENT_CYAN } else { BORDER_SUBTLE },
                                ))
                                .inner_margin(Margin::symmetric(8, 3))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new(tab.tab_label())
                                                        .color(text_col)
                                                        .size(12.5),
                                                )
                                                .frame(false),
                                            )
                                            .clicked()
                                        {
                                            switch_to = Some(idx);
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("x")
                                                        .color(TEXT_MUTED)
                                                        .size(11.0),
                                                )
                                                .frame(false),
                                            )
                                            .clicked()
                                        {
                                            close_idx = Some(idx);
                                        }
                                    });
                                });
                        }
                    });
                });

                if let Some(idx) = switch_to {
                    self.active_tab = idx;
                }
                if let Some(idx) = close_idx {
                    self.close_tab(idx);
                }

                // Inline Save As bar
                if self.save_as_open {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Save As:").color(ACCENT_CYAN));
                        let resp = ui.add(
                            TextEdit::singleline(&mut self.save_as_input)
                                .desired_width(340.0)
                                .hint_text("/ext4/notes.txt"),
                        );
                        let enter =
                            resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        if ui.button("Write").clicked() || enter {
                            let target = PathBuf::from(self.save_as_input.trim());
                            if target.as_os_str().is_empty() {
                                self.set_toast("Path cannot be empty", true);
                            } else if let Err(err) = self.save_active_as(&target) {
                                self.set_toast(format!("Save As failed: {err}"), true);
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            self.save_as_open = false;
                        }
                    });
                }

                // Inline Ctrl+F Find bar
                if self.find_open {
                    ui.add_space(4.0);
                    let matches = self.active_find_matches();
                    let match_count = matches.len();
                    if match_count == 0 {
                        self.find_active_idx = 0;
                    } else if self.find_active_idx >= match_count {
                        self.find_active_idx = 0;
                    }

                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Find:").color(ACCENT_CYAN));
                        let resp = ui.add(
                            TextEdit::singleline(&mut self.find_query)
                                .desired_width(220.0)
                                .hint_text("Search in buffer..."),
                        );
                        if self.focus_find_next {
                            resp.request_focus();
                            self.focus_find_next = false;
                        }
                        let badge = if self.find_query.is_empty() {
                            String::from("0 matches")
                        } else if match_count == 0 {
                            String::from("No matches")
                        } else {
                            format!("{}/{} matches", self.find_active_idx + 1, match_count)
                        };
                        ui.label(
                            RichText::new(badge)
                                .color(if match_count > 0 { ACCENT_DIRTY } else { TEXT_MUTED })
                                .size(12.0),
                        );
                        if ui.button("Prev").clicked() && match_count > 0 {
                            self.find_active_idx =
                                (self.find_active_idx + match_count - 1) % match_count;
                        }
                        if ui.button("Next").clicked() && match_count > 0 {
                            self.find_active_idx = (self.find_active_idx + 1) % match_count;
                        }
                        if ui.button("Close").clicked() {
                            self.find_open = false;
                        }
                    });
                }
            });

        // 2. Bottom Status Bar
        egui::TopBottomPanel::bottom("editor_status")
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(10, 4))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                if let Some(tab) = self.tabs.get(self.active_tab) {
                    ui.horizontal(|ui| {
                        let path_text = tab
                            .path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| format!("{} (unsaved)", tab.title));
                        ui.label(RichText::new(path_text).color(TEXT_PRIMARY).size(12.0));
                        if tab.is_dirty() {
                            ui.label(RichText::new("[modified]").color(ACCENT_DIRTY).size(12.0));
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} | Ln {}, Col {} | {} lines | {} B",
                                    tab.language().label(),
                                    tab.cursor_line,
                                    tab.cursor_col,
                                    tab.line_count(),
                                    tab.byte_count()
                                ))
                                .monospace()
                                .color(TEXT_MUTED)
                                .size(12.0),
                            );
                        });
                    });
                }
            });

        // 3. Quick-Open Left Sidebar (`/ext4` and `/tmp`)
        if self.sidebar_open {
            egui::SidePanel::left("quick_open_sidebar")
                .default_width(210.0)
                .min_width(150.0)
                .max_width(340.0)
                .frame(
                    Frame::new()
                        .fill(BG_PANEL)
                        .inner_margin(Margin::symmetric(8, 8))
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("QUICK OPEN").strong().color(ACCENT_CYAN).size(12.0));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Ref").clicked() {
                                self.refresh_sidebar();
                            }
                        });
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        for (label, dir) in [("/ext4", "/ext4"), ("/tmp", "/tmp")] {
                            let active = self.sidebar_root == Path::new(dir);
                            let btn = egui::Button::new(
                                RichText::new(label)
                                    .color(if active { Color32::WHITE } else { TEXT_MUTED })
                                    .size(12.0),
                            )
                            .fill(if active { BG_TAB_ACTIVE } else { BG_SURFACE });
                            if ui.add(btn).clicked() {
                                self.set_sidebar_root(PathBuf::from(dir));
                            }
                        }
                        if let Some(parent) = self.sidebar_root.parent()
                            && parent != self.sidebar_root
                            && ui.small_button("..").clicked()
                        {
                            self.set_sidebar_root(parent.to_path_buf());
                        }
                    });

                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(self.sidebar_root.display().to_string())
                            .monospace()
                            .color(TEXT_DIM)
                            .size(11.0),
                    );

                    // Direct path quick-open input
                    ui.horizontal(|ui| {
                        let resp = ui.add(
                            TextEdit::singleline(&mut self.open_path_input)
                                .desired_width(135.0)
                                .hint_text("/ext4/file.rs"),
                        );
                        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        if ui.small_button("Open").clicked() || enter {
                            let p = PathBuf::from(self.open_path_input.trim());
                            if !p.as_os_str().is_empty() {
                                match self.open_file(&p) {
                                    Ok(_) => self.open_path_input.clear(),
                                    Err(err) => {
                                        self.set_toast(
                                            format!("Open {} failed: {err}", p.display()),
                                            true,
                                        );
                                    }
                                }
                            }
                        }
                    });

                    ui.separator();

                    let entries = self.sidebar_entries.clone();
                    let mut nav_dir: Option<PathBuf> = None;
                    let mut open_target: Option<PathBuf> = None;

                    ScrollArea::vertical().id_salt("sidebar_files").show(ui, |ui| {
                        if entries.is_empty() {
                            ui.label(
                                RichText::new("(empty or unavailable)")
                                    .color(TEXT_DIM)
                                    .size(12.0),
                            );
                        }
                        for entry in &entries {
                            let label = if entry.is_dir {
                                format!("[DIR] {}", entry.display_name)
                            } else {
                                entry.display_name.clone()
                            };
                            let col = if entry.is_dir { ACCENT_CYAN } else { TEXT_PRIMARY };
                            if ui
                                .add(
                                    egui::Button::new(RichText::new(label).color(col).size(12.5))
                                        .frame(false),
                                )
                                .clicked()
                            {
                                if entry.is_dir {
                                    nav_dir = Some(entry.path.clone());
                                } else {
                                    open_target = Some(entry.path.clone());
                                }
                            }
                        }
                    });

                    if let Some(d) = nav_dir {
                        self.set_sidebar_root(d);
                    }
                    if let Some(p) = open_target {
                        if let Err(err) = self.open_file(&p) {
                            self.set_toast(format!("Open {} failed: {err}", p.display()), true);
                        }
                    }
                });
        }

        // 4. Main Monospace Code Editor with Line-Number Gutter
        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_EDITOR).inner_margin(Margin::same(6)))
            .show(ctx, |ui| {
                let find_query = if self.find_open {
                    self.find_query.clone()
                } else {
                    String::new()
                };

                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    let lang = tab.language();
                    let line_count = tab.line_count().max(1);
                    let digits = line_count.to_string().len().max(3);
                    let mut gutter = String::with_capacity(line_count * (digits + 2));
                    for n in 1..=line_count {
                        use std::fmt::Write as _;
                        let _ = writeln!(gutter, "{n:>digits$}");
                    }

                    ScrollArea::both()
                        .id_salt(("editor_scroll", tab.id))
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.horizontal_top(|ui| {
                                // Line number gutter
                                Frame::new()
                                    .fill(BG_GUTTER)
                                    .inner_margin(Margin {
                                        left: 6,
                                        right: 8,
                                        top: 4,
                                        bottom: 4,
                                    })
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(&gutter)
                                                .font(FontId::monospace(EDITOR_FONT_SIZE))
                                                .color(TEXT_DIM),
                                        );
                                    });

                                let mut layouter =
                                    |ui: &egui::Ui, text: &str, _wrap_w: f32| {
                                        let job = build_layout_job(
                                            text,
                                            lang,
                                            &find_query,
                                            EDITOR_FONT_SIZE,
                                        );
                                        ui.fonts(|f| f.layout_job(job))
                                    };

                                let min_h = ui.available_height().max(260.0);
                                let min_w = ui.available_width().max(360.0);
                                let output = TextEdit::multiline(&mut tab.content)
                                    .id_source(("editor_buf", tab.id))
                                    .font(FontId::monospace(EDITOR_FONT_SIZE))
                                    .code_editor()
                                    .lock_focus(true)
                                    .desired_width(min_w)
                                    .min_size(Vec2::new(min_w, min_h))
                                    .layouter(&mut layouter)
                                    .show(ui);

                                if let Some(range) = output.cursor_range {
                                    let (ln, col) =
                                        line_col_from_char_idx(&tab.content, range.primary.ccursor.index);
                                    tab.cursor_line = ln;
                                    tab.cursor_col = col;
                                }
                            });
                        });
                }
            });
    }
}
