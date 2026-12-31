//! Native Rust `std` + `egui` File Explorer & Inspector for Cairn OS (`cairn-files`).
//!
//! Pure `fn main()` — zero `#![no_std]`, zero `#![no_main]`.
//! Opens an interactive window on `fb-svc` via `cairn-window` + `cairn-egui`, or runs a
//! headless multi-frame rendering & filesystem smoke test with `--smoke` (or when no
//! `fb-svc` display channel is attached).

mod app;
mod fs_model;

use std::env;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use app::FilesApp;

const WINDOW_W: u32 = 960;
const WINDOW_H: u32 = 600;
const SMOKE_W: u32 = 760;
const SMOKE_H: u32 = 460;

fn pick_smoke_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    for candidate in ["/", "/boot", "/ext4"] {
        let p = Path::new(candidate);
        if fs_model::read_directory(p).is_ok_and(|entries| !entries.is_empty()) {
            return p.to_path_buf();
        }
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
}

fn run_headless_smoke(initial_dir: Option<PathBuf>) {
    let dir = pick_smoke_dir(initial_dir);
    let mut state = FilesApp::new(Some(dir));

    // If root only contains subdirectories, also try selecting a file (or inspect `/boot`
    // if `/` has no regular files) so the preview/ELF pane is actively exercised.
    let mut selected = state.select_first_file();
    if selected.is_none() && state.current_dir == Path::new("/") && Path::new("/boot").is_dir() {
        let boot_entries = fs_model::read_directory(Path::new("/boot")).unwrap_or_default();
        if !boot_entries.is_empty() {
            state.navigate_to(PathBuf::from("/boot"));
            selected = state.select_first_file();
        }
    }

    let entry_count = state.entries.len();
    assert!(
        entry_count > 0,
        "smoke test expected non-empty directory entries in {}",
        state.current_dir.display()
    );

    let t0 = Instant::now();
    let pixels = cairn_egui::render_headless(SMOKE_W, SMOKE_H, 2, |ctx| state.ui(ctx));
    let render_ms = t0.elapsed().as_millis();

    let bg = cairn_window::pack_bgrx(15, 23, 42);
    let lit = pixels.iter().filter(|&&p| p != bg).count();
    let mut distinct = pixels;
    distinct.sort_unstable();
    distinct.dedup();
    let distinct_colors = distinct.len();

    assert!(lit > 20_000, "too few rendered pixels: {lit}");
    assert!(
        distinct_colors > 30,
        "too few distinct colors rendered: {distinct_colors} (expected > 30)"
    );

    let sel_desc = selected.as_deref().unwrap_or("none");
    let elf_tag = state
        .preview
        .as_ref()
        .and_then(|p| p.elf.as_ref())
        .map(|e| format!(" elf=[{}]", e.badge_label()))
        .unwrap_or_default();

    println!(
        "[cairn-files] smoke PASS: dir={} entries={} selected={}{} {}x{} x2 frames in {}ms (lit_px={} distinct_colors={})",
        state.current_dir.display(),
        entry_count,
        sel_desc,
        elf_tag,
        SMOKE_W,
        SMOKE_H,
        render_ms,
        lit,
        distinct_colors,
    );
}

fn main() {
    let mut force_smoke = false;
    let mut initial_dir: Option<PathBuf> = None;

    let mut raw_args: Vec<String> = env::args().collect();
    if !raw_args.is_empty() {
        if env::consts::OS != "cairn"
            || raw_args[0] == "cairn-files"
            || raw_args[0].ends_with("/cairn-files")
            || raw_args[0].ends_with("/cairn-files.elf")
        {
            raw_args.remove(0);
        }
    }

    for arg in raw_args {
        match arg.as_str() {
            "--smoke" | "--headless" => force_smoke = true,
            "-h" | "--help" => {
                println!("cairn-files — Cairn OS native File Explorer & Inspector");
                println!("Usage: cairn-files [--smoke] [START_DIR]");
                return;
            }
            other if !other.starts_with('-') => {
                initial_dir = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("[cairn-files] unknown option: {other}");
                process::exit(2);
            }
        }
    }

    if force_smoke {
        run_headless_smoke(initial_dir);
        return;
    }

    let mut state = FilesApp::new(initial_dir.clone());
    if let Err(e) = cairn_egui::run("Cairn Files", WINDOW_W, WINDOW_H, |ctx| state.ui(ctx)) {
        println!("[cairn-files] no live fb-svc window ({e}); running headless smoke test...");
        run_headless_smoke(initial_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_headless_smoke_renders_directory_and_preview() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut state = FilesApp::new(Some(manifest_dir));
        assert!(!state.entries.is_empty());
        let selected = state.select_first_file();
        assert!(selected.is_some());

        let pixels = cairn_egui::render_headless(SMOKE_W, SMOKE_H, 2, |ctx| state.ui(ctx));
        let bg = cairn_window::pack_bgrx(15, 23, 42);
        let lit = pixels.iter().filter(|&&p| p != bg).count();
        let mut distinct = pixels;
        distinct.sort_unstable();
        distinct.dedup();
        assert!(lit > 20_000, "lit={lit}");
        assert!(distinct.len() > 30, "distinct={}", distinct.len());
    }
}
