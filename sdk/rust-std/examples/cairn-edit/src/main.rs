//! Native Rust `std` + `egui` Code & Text Editor for Cairn OS (`cairn-edit-gui`).
//!
//! Pure `fn main()` — zero `#![no_std]`, zero `#![no_main]`.
//! Opens an interactive multi-tab editor window on `fb-svc` via `cairn-window` + `cairn-egui`,
//! or runs a headless multi-frame rendering smoke test with `--smoke` (or when no `fb-svc`
//! display channel is attached).

mod editor;
mod syntax;

use std::env;
use std::path::PathBuf;
use std::process;
use std::time::Instant;

use editor::{DocumentTab, EditorApp};

const WINDOW_W: u32 = 960;
const WINDOW_H: u32 = 620;
const SMOKE_W: u32 = 820;
const SMOKE_H: u32 = 500;

const SAMPLE_RS: &str = "\
//! Cairn OS native egui code editor smoke sample.

fn greet(name: &str) -> usize {
    let count: usize = 3;
    // Highlight keywords, types, comments, strings, and numbers
    println!(\"Hello from Cairn, {name}!\");
    count
}
";

fn run_headless_smoke(initial_files: &[PathBuf]) {
    let mut app = EditorApp::new(initial_files);
    if initial_files.is_empty() {
        app.tabs[0] = DocumentTab::from_file(
            1,
            PathBuf::from("/tmp/smoke.rs"),
            String::from(SAMPLE_RS),
        );
        app.active_tab = 0;
        app.find_open = true;
        app.find_query = String::from("count");
    }

    let t0 = Instant::now();
    let pixels = cairn_egui::render_headless(SMOKE_W, SMOKE_H, 2, |ctx| app.ui(ctx));
    let render_ms = t0.elapsed().as_millis();

    let bg = cairn_window::pack_bgrx(15, 23, 42);
    let lit = pixels.iter().filter(|&&p| p != bg).count();
    let mut distinct = pixels;
    distinct.sort_unstable();
    distinct.dedup();
    let distinct_colors = distinct.len();

    assert!(lit > 20_000, "too few rendered pixels: {lit}");
    assert!(
        distinct_colors > 25,
        "too few distinct colors rendered: {distinct_colors} (expected > 25)"
    );

    println!(
        "[cairn-edit-gui] smoke PASS: tabs={} matches={} {}x{} x2 frames in {}ms (lit_px={} distinct_colors={})",
        app.tabs.len(),
        app.active_find_matches().len(),
        SMOKE_W,
        SMOKE_H,
        render_ms,
        lit,
        distinct_colors,
    );
}

fn main() {
    let mut force_smoke = false;
    let mut initial_files: Vec<PathBuf> = Vec::new();

    let mut raw_args: Vec<String> = env::args().collect();
    if !raw_args.is_empty()
        && (env::consts::OS != "cairn"
            || raw_args[0] == "cairn-edit"
            || raw_args[0] == "cairn-edit-gui"
            || raw_args[0].ends_with("/cairn-edit")
            || raw_args[0].ends_with("/cairn-edit-gui"))
    {
        raw_args.remove(0);
    }

    for arg in raw_args {
        match arg.as_str() {
            "--smoke" | "--headless" => force_smoke = true,
            "-h" | "--help" => {
                println!("cairn-edit-gui — Cairn OS native egui Code & Text Editor");
                println!("Usage: cairn-edit-gui [--smoke] [FILE...]");
                return;
            }
            other if !other.starts_with('-') => {
                initial_files.push(PathBuf::from(other));
            }
            other => {
                eprintln!("[cairn-edit-gui] unknown option: {other}");
                process::exit(2);
            }
        }
    }

    if force_smoke {
        run_headless_smoke(&initial_files);
        return;
    }

    let mut app = EditorApp::new(&initial_files);
    if let Err(e) = cairn_egui::run("Cairn Edit", WINDOW_W, WINDOW_H, |ctx| app.ui(ctx)) {
        println!("[cairn-edit-gui] no live fb-svc window ({e}); running headless smoke test...");
        run_headless_smoke(&initial_files);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use editor::line_col_from_char_idx;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = PathBuf::from(format!("/tmp/cairn-edit-test-{tag}-{}-{nanos}", process::id()));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn file_open_edit_save_roundtrip_in_tmp() {
        let dir = unique_tmp_dir("roundtrip");
        let file_a = dir.join("hello.rs");
        let file_b = dir.join("saved_as.toml");
        fs::write(&file_a, "fn init() {}\n").expect("seed file_a");

        let mut app = EditorApp::new(&[file_a.clone()]);
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.tabs[0].content, "fn init() {}\n");
        assert!(!app.tabs[0].is_dirty());

        // Opening the same file focuses existing tab instead of duplicating.
        let idx = app.open_file(&file_a).expect("re-open");
        assert_eq!(idx, 0);
        assert_eq!(app.tabs.len(), 1);

        // Editing marks tab dirty; Ctrl+S saves back to disk.
        app.tabs[0].content.push_str("let x: u32 = 7;\n");
        assert!(app.tabs[0].is_dirty());
        assert!(app.tabs[0].tab_label().starts_with("* "));
        assert!(app.save_active().expect("save_active"));
        assert!(!app.tabs[0].is_dirty());
        assert_eq!(
            fs::read_to_string(&file_a).expect("read back"),
            "fn init() {}\nlet x: u32 = 7;\n"
        );

        // New tab + Save As writes a second file and clears dirty state.
        app.new_tab();
        assert_eq!(app.tabs.len(), 2);
        app.tabs[1].content = String::from("[cairn]\nmode = \"gui\"\n");
        assert!(app.tabs[1].is_dirty());
        app.save_active_as(&file_b).expect("save_active_as");
        assert!(!app.tabs[1].is_dirty());
        assert_eq!(
            fs::read_to_string(&file_b).expect("read saved_as"),
            "[cairn]\nmode = \"gui\"\n"
        );

        // Close tab works and leaves remaining tab active.
        app.close_tab(1);
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.active_tab, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_match_counting_and_cursor_line_col() {
        let mut app = EditorApp::new(&[]);
        app.tabs[0].content = String::from("fn foo() {\n    let foo = FOO + 1;\n}\n");
        app.find_open = true;
        app.find_query = String::from("foo");
        assert_eq!(app.active_find_matches().len(), 3);

        app.find_query.clear();
        assert_eq!(app.active_find_matches().len(), 0);

        assert_eq!(line_col_from_char_idx("abc\ndef\nghi", 0), (1, 1));
        assert_eq!(line_col_from_char_idx("abc\ndef\nghi", 3), (1, 4));
        assert_eq!(line_col_from_char_idx("abc\ndef\nghi", 4), (2, 1));
        assert_eq!(line_col_from_char_idx("abc\ndef\nghi", 9), (3, 2));
    }

    #[test]
    fn host_headless_egui_frame_renders_tabs_gutter_and_find_bar() {
        let dir = unique_tmp_dir("render");
        let file = dir.join("sample.rs");
        fs::write(&file, SAMPLE_RS).expect("write sample");

        let mut app = EditorApp::new(&[file]);
        app.set_sidebar_root(dir.clone());
        app.new_tab();
        app.tabs[1].content = String::from("unsaved scratch note\n");
        app.active_tab = 0;
        app.find_open = true;
        app.find_query = String::from("count");

        let pixels = cairn_egui::render_headless(SMOKE_W, SMOKE_H, 2, |ctx| app.ui(ctx));
        let bg = cairn_window::pack_bgrx(15, 23, 42);
        let lit = pixels.iter().filter(|&&p| p != bg).count();
        let mut distinct = pixels;
        distinct.sort_unstable();
        distinct.dedup();
        assert!(lit > 20_000, "lit={lit}");
        assert!(distinct.len() > 25, "distinct={}", distinct.len());

        let _ = fs::remove_dir_all(&dir);
    }
}
