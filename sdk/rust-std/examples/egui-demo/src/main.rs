//! Native Rust `std` + `egui` GUI application for Cairn OS (`egui-demo`).
//!
//! Pure `fn main()` — zero `#![no_std]`, zero `#![no_main]`.
//! Opens a live interactive `egui` window on `fb-svc` when launched inside the Cairn
//! desktop, or runs a headless multi-frame rasterization self-test with `--smoke`
//! (or when no `fb-svc` display channel is attached).

use std::env;
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use cairn_egui::egui;

struct DemoState {
    clicks: u32,
    slider: f32,
    checked: bool,
    name: String,
    dark_mode: bool,
    cpus: usize,
    start: Instant,
}

impl DemoState {
    fn new() -> Self {
        Self {
            clicks: 0,
            slider: 64.0,
            checked: true,
            name: String::from("Cairn OS"),
            dark_mode: true,
            cpus: thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
            start: Instant::now(),
        }
    }

    fn ui(&mut self, ctx: &egui::Context) {
        if self.dark_mode {
            ctx.set_visuals(egui::Visuals::dark());
        } else {
            ctx.set_visuals(egui::Visuals::light());
        }

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Cairn OS — Native Rust std + egui");
                ui.separator();
                ui.label(format!(
                    "os={} | cpus={} | uptime={:.1}s",
                    env::consts::OS,
                    self.cpus,
                    self.start.elapsed().as_secs_f32()
                ));
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button(format!("Clicked {} times", self.clicks)).clicked() {
                    self.clicks += 1;
                }
                ui.checkbox(&mut self.checked, "Capability-isolated surface");
                ui.checkbox(&mut self.dark_mode, "Dark theme");
            });

            ui.add_space(8.0);
            ui.add(egui::Slider::new(&mut self.slider, 0.0..=100.0).text("Sample slider"));

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("Text input:");
                ui.text_edit_singleline(&mut self.name);
            });

            ui.add_space(10.0);
            let unix_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            ui.label(format!("Hello, {}! (unix_secs={unix_s})", self.name));
        });
    }
}

fn run_headless_smoke() {
    let mut state = DemoState::new();
    let t0 = Instant::now();
    let pixels = cairn_egui::render_headless(480, 320, 2, |ctx| state.ui(ctx));
    let render_ms = t0.elapsed().as_millis();

    let bg = cairn_egui::pack_bgrx(15, 23, 42);
    let lit = pixels.iter().filter(|&&p| p != bg).count();
    let mut distinct = pixels;
    distinct.sort_unstable();
    distinct.dedup();

    println!(
        "[egui-demo] rendered 480x320 x2 frames in {render_ms}ms (lit_px={lit} distinct_colors={})",
        distinct.len()
    );
    assert!(lit > 10_000, "too few rendered pixels: {lit}");
    assert!(distinct.len() > 16, "too few distinct colors: {}", distinct.len());
    println!("[egui-demo] HEADLESS SMOKE PASS");
}

fn main() {
    let force_smoke = env::args().any(|a| a == "--smoke");
    if force_smoke {
        run_headless_smoke();
        return;
    }

    let mut state = DemoState::new();
    if let Err(e) = cairn_egui::run("egui Demo (Rust std)", 720, 460, |ctx| state.ui(ctx)) {
        println!("[egui-demo] no live fb-svc window ({e}); running headless smoke test...");
        run_headless_smoke();
    }
}
