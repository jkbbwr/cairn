#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Cairn OS native `#![no_std]` Slint GUI Store & System Explorer (`explorer`).
//!
//! Built directly on `cairn-slint` + `slint` software renderer over `cairn.fb.v1`
//! with zero `std` PAL and zero POSIX shims.

extern crate alloc;

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use cairn::prelude::*;
use cairn::std::{env, store, sys, time};
use cairn_abi::TrustTier;
use cairn_slint::slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use cairn_slint::{CairnGuiWindow, CairnGuiWindowConfig, CairnSlintHost};

slint::include_modules!();

const USAGE: &str = "\
usage: explorer [--gui | --help]

Cairn OS native Slint GUI Store & System Explorer (pure #![no_std] L0).
Launch from the desktop Start Menu ([CAIRN]) or run `explorer --gui`.";

const TELEMETRY_INTERVAL_NS: u64 = 500_000_000;
const MAX_PREVIEW_BYTES: usize = 512;

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        let mib_tenths = (bytes * 10) / (1024 * 1024);
        format!("{}.{} MiB", mib_tenths / 10, mib_tenths % 10)
    } else if bytes >= 1024 {
        let kib_tenths = (bytes * 10) / 1024;
        format!("{}.{} KiB", kib_tenths / 10, kib_tenths % 10)
    } else {
        format!("{bytes} B")
    }
}

fn format_uptime(ns: u64) -> String {
    let total_secs = ns / 1_000_000_000;
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    if h > 0 {
        format!("{h}h {m:02}m {s:02}s")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

fn arch_name() -> &'static str {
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

fn object_kind(obj: &store::StoreObjectInfo) -> &str {
    obj.tags
        .iter()
        .find(|(k, _)| k == "kind")
        .map(|(_, v)| v.as_str())
        .unwrap_or("obj")
}

fn format_tags(obj: &store::StoreObjectInfo) -> String {
    let mut out = String::new();
    for (i, (k, v)) in obj.tags.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

fn format_preview(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::from("(empty payload)");
    }
    let slice = &bytes[..bytes.len().min(MAX_PREVIEW_BYTES)];
    let is_elf = slice.len() >= 4 && &slice[0..4] == b"\x7fELF";
    let printable = slice
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b))
        .count();

    if !is_elf && printable * 10 >= slice.len() * 8 {
        let mut s = String::from_utf8_lossy(slice).into_owned();
        if bytes.len() > MAX_PREVIEW_BYTES {
            s.push_str("\n... (truncated)");
        }
        return s;
    }

    // Compact hex + ASCII preview for binary/ELF/audio payloads.
    let mut out = String::new();
    if is_elf {
        out.push_str("ELF64 executable payload\n\n");
    }
    let hex_limit = slice.len().min(128);
    for (row_idx, chunk) in slice[..hex_limit].chunks(8).enumerate() {
        out.push_str(&format!("{:04x}: ", row_idx * 8));
        for b in chunk {
            out.push_str(&format!("{b:02x} "));
        }
        out.push(' ');
        for &b in chunk {
            let c = if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            };
            out.push(c);
        }
        out.push('\n');
    }
    if bytes.len() > hex_limit {
        out.push_str(&format!("... ({} total bytes)", bytes.len()));
    }
    out
}

fn apply_store_filter(
    all: &[store::StoreObjectInfo],
    query: &str,
    kind: &str,
) -> Vec<store::StoreObjectInfo> {
    let q = query.trim().to_ascii_lowercase();
    let k = kind.trim();
    all.iter()
        .filter(|obj| {
            if k != "all" && !k.is_empty() && object_kind(obj) != k {
                return false;
            }
            if q.is_empty() {
                return true;
            }
            if obj.name.to_ascii_lowercase().contains(&q) {
                return true;
            }
            obj.tags.iter().any(|(tk, tv)| {
                tk.to_ascii_lowercase().contains(&q) || tv.to_ascii_lowercase().contains(&q)
            })
        })
        .cloned()
        .collect()
}

fn rows_from_objects(objs: &[store::StoreObjectInfo]) -> ModelRc<StoreRow> {
    let items: Vec<StoreRow> = objs
        .iter()
        .map(|o| StoreRow {
            id: SharedString::from(format!("#{}", o.id)),
            name: SharedString::from(o.name.as_str()),
            kind: SharedString::from(object_kind(o)),
            size: SharedString::from(format_bytes(o.size)),
            sealed: o.sealed,
            tags_summary: SharedString::from(format_tags(o)),
        })
        .collect();
    ModelRc::new(VecModel::from(items))
}

struct TelemetryDelta {
    prev_busy: Vec<u64>,
    prev_total: Vec<u64>,
    last_ns: u64,
}

impl TelemetryDelta {
    fn new() -> Self {
        Self {
            prev_busy: Vec::new(),
            prev_total: Vec::new(),
            last_ns: 0,
        }
    }

    fn refresh(&mut self, ui: &ExplorerWindow, force: bool) {
        let now = time::now_ns();
        if !force && now.saturating_sub(self.last_ns) < TELEMETRY_INTERVAL_NS {
            return;
        }
        self.last_ns = now;

        let Ok(t) = sys::telemetry() else {
            return;
        };
        ui.set_sys_arch(SharedString::from(arch_name()));
        ui.set_sys_iommu(SharedString::from(sys::iommu_kind_name(t.iommu_kind)));
        ui.set_sys_uptime(SharedString::from(format_uptime(t.uptime_ns)));

        let used_frames = t.total_frames.saturating_sub(t.free_frames);
        let used_mib = (used_frames * 4096) / (1024 * 1024);
        let total_mib = (t.total_frames * 4096) / (1024 * 1024);
        let ram_pct = if t.total_frames > 0 {
            ((used_frames * 100) / t.total_frames).min(100) as i32
        } else {
            0
        };
        ui.set_sys_ram_text(SharedString::from(format!("{used_mib} / {total_mib} MiB")));
        ui.set_sys_ram_pct(ram_pct);
        ui.set_sys_domains(SharedString::from(format!("{}", t.active_domains)));
        ui.set_sys_vcores(SharedString::from(format!(
            "{} ({} run)",
            t.active_vcores, t.running_vcores
        )));
        ui.set_sys_rings(SharedString::from(format!("{}", t.active_rings)));

        if self.prev_busy.len() < t.cpus.len() {
            self.prev_busy.resize(t.cpus.len(), 0);
            self.prev_total.resize(t.cpus.len(), 0);
        }
        let mut cpu_rows = Vec::with_capacity(t.cpus.len());
        for (i, c) in t.cpus.iter().enumerate() {
            let busy = c
                .user_ticks
                .saturating_add(c.kernel_ticks)
                .saturating_add(c.sqpoll_ticks);
            let total = busy.saturating_add(c.idle_ticks);
            let db = busy.saturating_sub(self.prev_busy[i]);
            let dt = total.saturating_sub(self.prev_total[i]);
            self.prev_busy[i] = busy;
            self.prev_total[i] = total;
            let pct = if dt > 0 {
                ((db * 100) / dt).min(100) as i32
            } else {
                0
            };
            let dom = if c.current_domain_id > 0 {
                format!("dom {}", c.current_domain_id)
            } else {
                String::from("idle")
            };
            cpu_rows.push(CpuBarRow {
                label: SharedString::from(format!("CPU {}", c.cpu_id)),
                pct,
                domain: SharedString::from(dom),
            });
        }
        ui.set_cpu_rows(ModelRc::new(VecModel::from(cpu_rows)));
    }
}

fn load_store_objects(
    ui: &ExplorerWindow,
    all_objs: &Rc<RefCell<Vec<store::StoreObjectInfo>>>,
    filtered_objs: &Rc<RefCell<Vec<store::StoreObjectInfo>>>,
) {
    match store::list() {
        Ok(mut objs) => {
            objs.sort_by(|a, b| a.name.cmp(&b.name));
            let total_bytes: u64 = objs.iter().map(|o| o.size).sum();
            let q = String::from(ui.get_search_query().as_str());
            let k = String::from(ui.get_kind_filter().as_str());
            let filtered = apply_store_filter(&objs, &q, &k);
            ui.set_store_status(SharedString::from(format!(
                "{} / {} objects  ({})",
                filtered.len(),
                objs.len(),
                format_bytes(total_bytes),
            )));
            ui.set_store_rows(rows_from_objects(&filtered));
            ui.set_selected_row(-1);
            *all_objs.borrow_mut() = objs;
            *filtered_objs.borrow_mut() = filtered;
        }
        Err(_) => {
            ui.set_store_status(SharedString::from("cairn-store unavailable"));
        }
    }
}

#[cfg(not(test))]
#[cairn::main]
fn main() -> Result<()> {
    for arg in env::args().into_iter().skip(1) {
        if arg == "-h" || arg == "--help" {
            println!("{USAGE}");
            return Ok(());
        }
    }

    if !CairnGuiWindow::has_fb_env() {
        println!("explorer: requires graphical desktop (launch via `just gui` Start Menu)");
        return Ok(());
    }

    let cfg = CairnGuiWindowConfig::new("Cairn Explorer (Slint)", 880, 560)
        .with_tier(TrustTier::User)
        .with_min_size(480, 320)
        .with_token_tag(0x534C_4E54); // "SLNT"

    let mut host = CairnSlintHost::init(cfg)?;
    let ui = ExplorerWindow::new().map_err(|_| cairn::Error::NotAvailable("Slint UI init"))?;

    let all_objs: Rc<RefCell<Vec<store::StoreObjectInfo>>> = Rc::new(RefCell::new(Vec::new()));
    let filtered_objs: Rc<RefCell<Vec<store::StoreObjectInfo>>> = Rc::new(RefCell::new(Vec::new()));

    load_store_objects(&ui, &all_objs, &filtered_objs);

    let mut telem = TelemetryDelta::new();
    telem.refresh(&ui, true);

    {
        let ui_weak = ui.as_weak();
        let all_ref = all_objs.clone();
        let filt_ref = filtered_objs.clone();
        ui.on_refresh_store(move || {
            if let Some(ui) = ui_weak.upgrade() {
                load_store_objects(&ui, &all_ref, &filt_ref);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let all_ref = all_objs.clone();
        let filt_ref = filtered_objs.clone();
        ui.on_filter_changed(move |query, kind| {
            if let Some(ui) = ui_weak.upgrade() {
                let all = all_ref.borrow();
                let filtered = apply_store_filter(&all, query.as_str(), kind.as_str());
                let total_bytes: u64 = all.iter().map(|o| o.size).sum();
                ui.set_store_status(SharedString::from(format!(
                    "{} / {} objects  ({})",
                    filtered.len(),
                    all.len(),
                    format_bytes(total_bytes),
                )));
                ui.set_store_rows(rows_from_objects(&filtered));
                ui.set_selected_row(-1);
                *filt_ref.borrow_mut() = filtered;
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let filt_ref = filtered_objs.clone();
        ui.on_select_object(move |idx| {
            let Some(ui) = ui_weak.upgrade() else {
                return;
            };
            let list = filt_ref.borrow();
            let Some(obj) = usize::try_from(idx).ok().and_then(|i| list.get(i)) else {
                return;
            };
            ui.set_detail_title(SharedString::from(obj.name.as_str()));
            let seal_str = if obj.sealed { "sealed" } else { "mutable" };
            let tags_str = format_tags(obj);
            ui.set_detail_meta(SharedString::from(format!(
                "id={}  size={}  ({})\n{}",
                obj.id,
                format_bytes(obj.size),
                seal_str,
                tags_str,
            )));
            match store::get(&obj.name) {
                Ok(data) => ui.set_detail_preview(SharedString::from(format_preview(&data))),
                Err(_) => ui.set_detail_preview(SharedString::from("(failed to read object)")),
            }
        });
    }

    ui.show()
        .map_err(|_| cairn::Error::NotAvailable("Slint show"))?;

    host.run(|| {
        telem.refresh(&ui, false);
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting_and_filtering_helpers_work() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(format_uptime(65_000_000_000), "1m 05s");
        assert!(format_preview(b"\x7fELF\x02\x01\x01\x00").contains("ELF64"));
        assert_eq!(format_preview(b"hello=world\n"), "hello=world\n");
    }
}
