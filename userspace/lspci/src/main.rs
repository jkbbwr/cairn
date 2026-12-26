#![no_std]
#![no_main]

//! Cairn OS standalone PCIe & IOMMU enumeration utility (`lspci.elf`).
//!
//! Queries Ring-0's active hardware IOMMU backend and PCIe ECAM devices via `cairn::std::sys`
//! and formats a colorized table (with extended BAR / VirtIO-modern detail under `-v` / `--verbose`).

use cairn::abi::iommu_kind;
use cairn::prelude::*;
use cairn::std::{env, sys};

const RESET: &str = "\x1b[0m";
const BOLD_GREEN: &str = "\x1b[1;32m";
const YELLOW: &str = "\x1b[33m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const DIM_GRAY: &str = "\x1b[90m";
const BOLD_WHITE: &str = "\x1b[1;37m";

fn virtio_cfg_name(cfg_type: usize) -> &'static str {
    match cfg_type {
        1 => "common",
        2 => "notify",
        3 => "isr",
        4 => "device",
        _ => "cfg",
    }
}

fn format_human_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    let (unit, suffix) = if bytes >= GIB {
        (GIB, "G")
    } else if bytes >= MIB {
        (MIB, "M")
    } else if bytes >= KIB {
        (KIB, "K")
    } else {
        return format!("{bytes}B");
    };

    let whole = bytes / unit;
    let tenths = ((bytes % unit) * 10) / unit;
    if tenths == 0 {
        format!("{whole}{suffix}")
    } else {
        format!("{whole}.{tenths}{suffix}")
    }
}

#[cairn::main]
fn main() -> Result<()> {
    let verbose = env::args()
        .iter()
        .any(|a| a == "-v" || a == "--verbose");

    let active_iommu = sys::iommu_backend().unwrap_or(iommu_kind::IDENTITY_FALLBACK);
    let iommu_name = sys::iommu_kind_name(active_iommu);
    let hw_isolated = active_iommu != iommu_kind::IDENTITY_FALLBACK;
    let iommu_color = if hw_isolated { BOLD_GREEN } else { YELLOW };

    let devs = sys::pci_devices()?;

    println!(
        "{BOLD_CYAN}IOMMU:{RESET} {iommu_color}{iommu_name}{RESET} {DIM_GRAY}(kind={active_iommu}){RESET}"
    );
    println!(
        "{BOLD_WHITE}{:<4} {:<8} {:<10} {:<13} {:>3} {:<18} {:<9} {:<10}{RESET}",
        "IDX", "BDF", "VEN:DEV", "CLASS", "IRQ", "BAR0", "SIZE", "CAPS"
    );

    if devs.is_empty() {
        println!("  {DIM_GRAY}(no PCIe devices enumerated){RESET}");
        return Ok(());
    }

    for d in &devs {
        let bar0_size = format_human_size(d.bars[0].size);
        let caps = if d.has_virtio_caps {
            format!("{BOLD_GREEN}[VirtIO]{RESET}")
        } else {
            format!("{DIM_GRAY}-{RESET}")
        };
        println!(
            "{:<4} {BOLD_CYAN}{:02x}:{:02x}.{:x} {RESET} {:04x}:{:04x}  {:02x}:{:02x} {:<7} {:>3} {:#018x} {:<9} {caps}",
            d.idx,
            d.bus,
            d.dev,
            d.func,
            d.vendor_id,
            d.device_id,
            d.class,
            d.subclass,
            d.class_short(),
            d.irq_line,
            d.bars[0].base,
            bar0_size,
        );

        if verbose {
            let req_id: u16 = ((d.bus as u16) << 8)
                | (((d.dev as u16) & 0x1F) << 3)
                | ((d.func as u16) & 0x07);
            let dma = if hw_isolated { iommu_name } else { "identity" };
            println!(
                "     {DIM_GRAY}prog_if={:#04x} requester_id={:#06x} dma={dma}{RESET}",
                d.prog_if, req_id
            );

            for (bar_idx, bar) in d.bars.iter().enumerate() {
                if bar.size == 0 && bar.base == 0 {
                    continue;
                }
                let bsz = format_human_size(bar.size);
                let space = if (bar.flags & 1) != 0 { "IO" } else { "MEM" };
                let width = if (bar.flags & 2) != 0 { "64b" } else { "32b" };
                println!(
                    "     {DIM_GRAY}BAR{bar_idx}: {:#018x} size={bsz:<8} ({space}/{width}){RESET}",
                    bar.base
                );
            }

            for (i, vc) in d.virtio_caps.iter().enumerate() {
                if !vc.present {
                    continue;
                }
                let cfg_type = i + 1;
                if cfg_type == 2 {
                    println!(
                        "     {DIM_GRAY}VirtIO {:<6}: BAR{} +{:#x} (notify_mult={}){RESET}",
                        virtio_cfg_name(cfg_type),
                        vc.bar,
                        vc.offset,
                        vc.notify_mult
                    );
                } else {
                    println!(
                        "     {DIM_GRAY}VirtIO {:<6}: BAR{} +{:#x}{RESET}",
                        virtio_cfg_name(cfg_type),
                        vc.bar,
                        vc.offset
                    );
                }
            }
        }
    }

    Ok(())
}
