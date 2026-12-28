#![no_std]
#![no_main]

//! Cairn OS standalone PCIe & IOMMU enumeration utility (`lspci.elf`).
//!
//! Queries Ring-0's active hardware IOMMU backend and PCIe ECAM devices via `cairn::std::sys`
//! and formats a colorized table with human-readable vendor/device names, optional `--class`
//! and `--bdf` filtering, and extended BAR / VirtIO-modern detail under `-v` / `--verbose`.

use cairn::abi::iommu_kind;
use cairn::prelude::*;
use cairn::std::sys::PciDeviceInfo;
use cairn::std::{env, sys};

const RESET: &str = "\x1b[0m";
const BOLD_GREEN: &str = "\x1b[1;32m";
const YELLOW: &str = "\x1b[33m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const DIM_GRAY: &str = "\x1b[90m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_RED: &str = "\x1b[1;31m";

fn print_help() {
    println!("{BOLD_CYAN}lspci{RESET} — Cairn OS PCIe & IOMMU device enumeration utility");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  lspci [OPTIONS]");
    println!();
    println!("{BOLD_WHITE}OPTIONS:{RESET}");
    println!("  -h, --help                Show this help message");
    println!("  -v, --verbose             Show BARs, requester ID, DMA mode, and VirtIO capabilities");
    println!("      --class <HEX>         Filter by class (e.g. 01, 01:08, 0108, or 01:08:02)");
    println!("      --bdf <BUS:DEV.FN>    Filter by PCIe BDF address (e.g. 00:02.0)");
}

fn pci_device_name(d: &PciDeviceInfo) -> &'static str {
    match (d.vendor_id, d.device_id) {
        // VirtIO (legacy & modern PCI IDs)
        (0x1af4, 0x1000) | (0x1af4, 0x1041) => "VirtIO-Net",
        (0x1af4, 0x1001) | (0x1af4, 0x1042) => "VirtIO-Blk",
        (0x1af4, 0x1002) | (0x1af4, 0x1045) => "VirtIO-Balloon",
        (0x1af4, 0x1003) | (0x1af4, 0x1043) => "VirtIO-Console",
        (0x1af4, 0x1004) | (0x1af4, 0x1048) => "VirtIO-SCSI",
        (0x1af4, 0x1005) | (0x1af4, 0x1044) => "VirtIO-RNG",
        (0x1af4, 0x1009) | (0x1af4, 0x1049) => "VirtIO-9P",
        (0x1af4, 0x1050) => "VirtIO-GPU",
        (0x1af4, 0x1052) => "VirtIO-Input",
        (0x1af4, 0x1053) => "VirtIO-Vsock",
        (0x1af4, 0x1059) => "VirtIO-Sound",
        (0x1af4, 0x105a) => "VirtIO-FS",
        // QEMU / Red Hat PCIe devices
        (0x1b36, 0x0001) => "QEMU PCI-PCI Bridge",
        (0x1b36, 0x0008) => "QEMU PCIe Host Bridge",
        (0x1b36, 0x000c) => "QEMU PCIe Root Port",
        (0x1b36, 0x000d) => "QEMU xHCI USB",
        (0x1b36, 0x0010) => "QEMU NVMe",
        // Intel Q35 / i440FX / NICs
        (0x8086, 0x100e) => "Intel e1000",
        (0x8086, 0x10d3) => "Intel e1000e",
        (0x8086, 0x1237) => "Intel 440FX Host Bridge",
        (0x8086, 0x2415) => "Intel AC97 Audio",
        (0x8086, 0x2918) => "Intel ICH9 LPC",
        (0x8086, 0x2922) => "Intel ICH9 AHCI",
        (0x8086, 0x2930) => "Intel ICH9 SMBus",
        (0x8086, 0x29c0) => "Intel Q35 Host Bridge",
        (0x8086, 0x7000) => "Intel PIIX3 ISA",
        (0x8086, 0x7010) => "Intel PIIX3 IDE",
        (0x8086, 0x7113) => "Intel PIIX4 ACPI",
        // Display / IOMMU / Realtek
        (0x1234, 0x1111) => "QEMU Bochs VGA",
        (0x1efd, 0xedf1) => "RISC-V IOMMU",
        (0x10ec, 0x8139) => "Realtek RTL8139",
        _ => match (d.class, d.subclass, d.prog_if) {
            (0x01, 0x08, 0x02) => "NVMe Controller",
            (0x01, 0x06, 0x01) => "AHCI SATA Controller",
            (0x0c, 0x03, 0x30) => "xHCI USB Controller",
            (0x08, 0x06, _) => "PCIe IOMMU",
            (0x06, 0x00, _) => "Host Bridge",
            (0x06, 0x04, _) => "PCIe Bridge",
            (0x02, 0x00, _) => "Ethernet Controller",
            (0x03, 0x00, _) => "VGA Controller",
            _ => match d.vendor_id {
                0x1af4 => "VirtIO Device",
                0x1b36 => "QEMU Device",
                0x8086 => "Intel Device",
                _ => "-",
            },
        },
    }
}

#[derive(Clone, Copy, Debug)]
struct ClassFilter {
    class: u8,
    subclass: Option<u8>,
    prog_if: Option<u8>,
}

impl ClassFilter {
    fn parse(raw: &str) -> Option<Self> {
        let s = raw
            .strip_prefix("0x")
            .or_else(|| raw.strip_prefix("0X"))
            .unwrap_or(raw);
        if s.is_empty() || !s.is_ascii() {
            return None;
        }
        if s.contains(':') {
            let mut parts = s.split(':');
            let class = u8::from_str_radix(parts.next()?, 16).ok()?;
            let subclass = match parts.next() {
                Some(p) if !p.is_empty() => Some(u8::from_str_radix(p, 16).ok()?),
                _ => return None,
            };
            let prog_if = match parts.next() {
                Some(p) if !p.is_empty() => Some(u8::from_str_radix(p, 16).ok()?),
                Some(_) => return None,
                None => None,
            };
            if parts.next().is_some() {
                return None;
            }
            return Some(Self {
                class,
                subclass,
                prog_if,
            });
        }
        match s.len() {
            1 | 2 => Some(Self {
                class: u8::from_str_radix(s, 16).ok()?,
                subclass: None,
                prog_if: None,
            }),
            4 => Some(Self {
                class: u8::from_str_radix(&s[0..2], 16).ok()?,
                subclass: Some(u8::from_str_radix(&s[2..4], 16).ok()?),
                prog_if: None,
            }),
            6 => Some(Self {
                class: u8::from_str_radix(&s[0..2], 16).ok()?,
                subclass: Some(u8::from_str_radix(&s[2..4], 16).ok()?),
                prog_if: Some(u8::from_str_radix(&s[4..6], 16).ok()?),
            }),
            _ => None,
        }
    }

    #[inline]
    fn matches(&self, d: &PciDeviceInfo) -> bool {
        if d.class != self.class {
            return false;
        }
        if let Some(sub) = self.subclass
            && d.subclass != sub
        {
            return false;
        }
        if let Some(pif) = self.prog_if
            && d.prog_if != pif
        {
            return false;
        }
        true
    }
}

#[derive(Clone, Copy, Debug)]
struct BdfFilter {
    bus: u8,
    dev: u8,
    func: u8,
}

impl BdfFilter {
    fn parse(raw: &str) -> Option<Self> {
        // Accept `<bus>:<dev>.<fn>` and optional `<domain>:<bus>:<dev>.<fn>`.
        let (bus_str, dev_fn) = match raw.rsplit_once(':') {
            Some((prefix, rest)) => {
                let bus_part = match prefix.rsplit_once(':') {
                    Some((_, b)) => b,
                    None => prefix,
                };
                (bus_part, rest)
            }
            None => return None,
        };
        let (dev_str, func_str) = dev_fn.split_once('.')?;
        let bus = u8::from_str_radix(bus_str, 16).ok()?;
        let dev = u8::from_str_radix(dev_str, 16).ok()?;
        let func = u8::from_str_radix(func_str, 16).ok()?;
        if dev > 0x1F || func > 0x07 {
            return None;
        }
        Some(Self { bus, dev, func })
    }

    #[inline]
    fn matches(&self, d: &PciDeviceInfo) -> bool {
        d.bus == self.bus && d.dev == self.dev && d.func == self.func
    }
}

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
    let args = env::args();
    let mut verbose = false;
    let mut class_filter: Option<ClassFilter> = None;
    let mut bdf_filter: Option<BdfFilter> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--help" || arg == "-h" {
            print_help();
            return Ok(());
        } else if arg == "-v" || arg == "--verbose" {
            verbose = true;
        } else if arg == "--class" {
            i += 1;
            let val = args.get(i).map(String::as_str).ok_or_else(|| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}lspci:{RESET} --class requires a hex value (e.g. 01 or 01:08)"),
                )
            })?;
            class_filter = Some(ClassFilter::parse(val).ok_or_else(|| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}lspci:{RESET} invalid --class '{val}' (expected hex e.g. 01, 01:08, or 01:08:02)"),
                )
            })?);
        } else if let Some(val) = arg.strip_prefix("--class=") {
            class_filter = Some(ClassFilter::parse(val).ok_or_else(|| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}lspci:{RESET} invalid --class '{val}' (expected hex e.g. 01, 01:08, or 01:08:02)"),
                )
            })?);
        } else if arg == "--bdf" {
            i += 1;
            let val = args.get(i).map(String::as_str).ok_or_else(|| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}lspci:{RESET} --bdf requires <bus:dev.fn> (e.g. 00:02.0)"),
                )
            })?;
            bdf_filter = Some(BdfFilter::parse(val).ok_or_else(|| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}lspci:{RESET} invalid --bdf '{val}' (expected <bus:dev.fn> e.g. 00:02.0)"),
                )
            })?);
        } else if let Some(val) = arg.strip_prefix("--bdf=") {
            bdf_filter = Some(BdfFilter::parse(val).ok_or_else(|| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}lspci:{RESET} invalid --bdf '{val}' (expected <bus:dev.fn> e.g. 00:02.0)"),
                )
            })?);
        } else {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}lspci:{RESET} unknown option '{arg}' (run 'lspci --help')"),
            ));
        }
        i += 1;
    }

    let active_iommu = sys::iommu_backend().unwrap_or(iommu_kind::IDENTITY_FALLBACK);
    let iommu_name = sys::iommu_kind_name(active_iommu);
    let hw_isolated = active_iommu != iommu_kind::IDENTITY_FALLBACK;
    let iommu_color = if hw_isolated { BOLD_GREEN } else { YELLOW };

    let all_devs = sys::pci_devices()?;
    let devs: Vec<&PciDeviceInfo> = all_devs
        .iter()
        .filter(|d| class_filter.is_none_or(|f| f.matches(d)))
        .filter(|d| bdf_filter.is_none_or(|f| f.matches(d)))
        .collect();

    println!(
        "{BOLD_CYAN}IOMMU:{RESET} {iommu_color}{iommu_name}{RESET} {DIM_GRAY}(kind={active_iommu}){RESET}"
    );
    println!(
        "{BOLD_WHITE}{:<4} {:<8} {:<10} {:<24} {:<13} {:>3} {:<18} {:<9} {:<10}{RESET}",
        "IDX", "BDF", "VEN:DEV", "DEVICE", "CLASS", "IRQ", "BAR0", "SIZE", "CAPS"
    );

    if devs.is_empty() {
        if class_filter.is_some() || bdf_filter.is_some() {
            println!("  {DIM_GRAY}(no matching PCIe devices){RESET}");
        } else {
            println!("  {DIM_GRAY}(no PCIe devices enumerated){RESET}");
        }
        return Ok(());
    }

    for d in devs {
        let dev_name = pci_device_name(d);
        let bar0_size = format_human_size(d.bars[0].size);
        let caps = if d.has_virtio_caps {
            format!("{BOLD_GREEN}[VirtIO]{RESET}")
        } else {
            format!("{DIM_GRAY}-{RESET}")
        };
        println!(
            "{:<4} {BOLD_CYAN}{:02x}:{:02x}.{:x} {RESET} {:04x}:{:04x}  {:<24} {:02x}:{:02x} {:<7} {:>3} {:#018x} {:<9} {caps}",
            d.idx,
            d.bus,
            d.dev,
            d.func,
            d.vendor_id,
            d.device_id,
            dev_name,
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
