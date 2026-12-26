#![no_std]
#![no_main]

//! Cairn OS standalone PCIe & IOMMU enumeration utility (`lspci.elf`, protocol `cairn.proc.v1`).
//!
//! Queries `OP_SYS_INFO(3)` (`BOOT_MODE_AND_CLOCK`) for the active hardware IOMMU
//! backend, enumerates PCIe devices `0..32` via `OP_PCI_ENUM_INFO` (`IDENTITY`,
//! `BAR_INFO`, `VIRTIO_CAP`), and writes a colorized table over [`ProcStdout`]
//! (with extended BAR / VirtIO-modern / IOMMU detail when `-v` / `--verbose` is passed).

use core::fmt::{self, Write as _};
use core::panic::PanicInfo;

use cairn_abi::{iommu_kind, pci_query};
use cairn_rt::{Sqe, SystemRing, UserBootstrap, enter_flags, opcode, ring_enter};
use cairn_svc::{ProcClient, ProcStdout};

const SYS_INFO_BOOT_MODE_AND_CLOCK: u64 = 3;
const MAX_PCI_DEVICES: u32 = 32;
const PCI_BAR_COUNT: u64 = 6;

const RESET: &str = "\x1b[0m";
const BOLD_GREEN: &str = "\x1b[1;32m";
const YELLOW: &str = "\x1b[33m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const DIM_GRAY: &str = "\x1b[90m";
const BOLD_WHITE: &str = "\x1b[1;37m";

/// Fixed-capacity buffered wrapper around [`ProcStdout`] for batched zero-alloc output.
struct BufferedStdout<'a, 'b> {
    inner: ProcStdout<'a, 'b>,
    buf: [u8; 512],
    pos: usize,
}

impl<'a, 'b> BufferedStdout<'a, 'b> {
    fn new(inner: ProcStdout<'a, 'b>) -> Self {
        Self {
            inner,
            buf: [0u8; 512],
            pos: 0,
        }
    }

    fn flush(&mut self) -> fmt::Result {
        if self.pos == 0 {
            return Ok(());
        }
        let s = core::str::from_utf8(&self.buf[..self.pos]).map_err(|_| fmt::Error)?;
        self.inner.write_str(s)?;
        self.pos = 0;
        Ok(())
    }
}

impl fmt::Write for BufferedStdout<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if bytes.len() >= self.buf.len() {
            self.flush()?;
            return self.inner.write_str(s);
        }
        if self.pos + bytes.len() > self.buf.len() {
            self.flush()?;
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        Ok(())
    }
}

struct SmallBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> SmallBuf<N> {
    fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> fmt::Write for SmallBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct BarInfo {
    base: u64,
    size: u64,
    flags: u32,
}

#[derive(Clone, Copy, Default)]
struct VirtioCapInfo {
    present: bool,
    bar: u8,
    offset: u32,
    notify_mult: u64,
}

#[derive(Clone, Copy)]
struct PciDevEntry {
    idx: u32,
    bus: u8,
    dev: u8,
    func: u8,
    vendor_id: u16,
    device_id: u16,
    class: u8,
    subclass: u8,
    prog_if: u8,
    irq_line: u8,
    bars: [BarInfo; 6],
    has_virtio_caps: bool,
    virtio_caps: [VirtioCapInfo; 4], // cfg_type 1..=4
}

impl PciDevEntry {
    const fn empty() -> Self {
        Self {
            idx: 0,
            bus: 0,
            dev: 0,
            func: 0,
            vendor_id: 0,
            device_id: 0,
            class: 0,
            subclass: 0,
            prog_if: 0,
            irq_line: 0,
            bars: [BarInfo {
                base: 0,
                size: 0,
                flags: 0,
            }; 6],
            has_virtio_caps: false,
            virtio_caps: [VirtioCapInfo {
                present: false,
                bar: 0,
                offset: 0,
                notify_mult: 0,
            }; 4],
        }
    }
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

fn park_forever() -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

fn iommu_kind_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "ARM SMMUv3",
        iommu_kind::INTEL_VTD => "Intel VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V IOMMU",
        iommu_kind::IDENTITY_FALLBACK => "Identity Fallback",
        _ => "Unknown IOMMU",
    }
}

fn pci_class_short(class: u8, subclass: u8) -> &'static str {
    match (class, subclass) {
        (0x01, 0x00) => "SCSI",
        (0x01, 0x01) => "IDE",
        (0x01, 0x06) => "SATA",
        (0x01, 0x08) => "NVMe",
        (0x01, _) => "Stor",
        (0x02, 0x00) => "Eth",
        (0x02, _) => "Net",
        (0x03, _) => "Disp",
        (0x06, 0x00) => "Host",
        (0x06, 0x04) => "Brdg",
        (0x06, _) => "Brdg",
        (0x08, 0x06) => "IOMMU",
        (0x0c, 0x03) => "USB",
        _ => "Dev",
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

fn format_human_size(bytes: u64, out: &mut SmallBuf<16>) {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    if bytes >= GIB {
        let whole = bytes / GIB;
        let tenths = ((bytes % GIB) * 10) / GIB;
        if tenths == 0 {
            let _ = write!(out, "{whole}G");
        } else {
            let _ = write!(out, "{whole}.{tenths}G");
        }
    } else if bytes >= MIB {
        let whole = bytes / MIB;
        let tenths = ((bytes % MIB) * 10) / MIB;
        if tenths == 0 {
            let _ = write!(out, "{whole}M");
        } else {
            let _ = write!(out, "{whole}.{tenths}M");
        }
    } else if bytes >= KIB {
        let whole = bytes / KIB;
        let tenths = ((bytes % KIB) * 10) / KIB;
        if tenths == 0 {
            let _ = write!(out, "{whole}K");
        } else {
            let _ = write!(out, "{whole}.{tenths}K");
        }
    } else {
        let _ = write!(out, "{bytes}B");
    }
}

fn pci_enum_info(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dev_idx: u32,
    query: u64,
    sub_idx: u64,
) -> Option<cairn_rt::Cqe> {
    match sys.submit_sync(Sqe {
        opcode: opcode::OP_PCI_ENUM_INFO,
        user_data: bump_ud(next_ud),
        args: [dev_idx as u64, query, sub_idx, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => Some(cqe),
        _ => None,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let Some(mut proc) = (unsafe { ProcClient::from_bootstrap(&boot) }) else {
        park_forever();
    };
    let mut next_ud: u64 = 1;

    // Parse optional `-v` / `--verbose` CLI flag from LaunchBlock.
    let mut verbose = false;
    let argc = proc.argc();
    for i in 0..argc {
        if let Some(arg) = proc.arg(i) {
            if arg == "-v" || arg == "--verbose" {
                verbose = true;
            }
        }
    }

    // Query active hardware IOMMU backend via OP_SYS_INFO(3) (BOOT_MODE_AND_CLOCK).
    let active_iommu_kind = match sys.submit_sync(Sqe {
        opcode: opcode::OP_SYS_INFO,
        user_data: bump_ud(&mut next_ud),
        args: [SYS_INFO_BOOT_MODE_AND_CLOCK, 0, 0, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => cqe.aux32,
        _ => iommu_kind::IDENTITY_FALLBACK,
    };

    // Enumerate PCIe devices 0..32 via OP_PCI_ENUM_INFO.
    let mut devs = [PciDevEntry::empty(); MAX_PCI_DEVICES as usize];
    let mut dev_count = 0usize;

    for dev_idx in 0..MAX_PCI_DEVICES {
        let Some(id_cqe) = pci_enum_info(&mut sys, &mut next_ud, dev_idx, pci_query::IDENTITY, 0)
        else {
            break;
        };

        let packed_vd = id_cqe.result as u64;
        let vendor_id = ((packed_vd >> 16) & 0xFFFF) as u16;
        let device_id = (packed_vd & 0xFFFF) as u16;
        let bdf_irq = id_cqe.aux32;
        let bus = ((bdf_irq >> 16) & 0xFF) as u8;
        let dev = ((bdf_irq >> 11) & 0x1F) as u8;
        let func = ((bdf_irq >> 8) & 0x07) as u8;
        let irq_line = (bdf_irq & 0xFF) as u8;
        let class = ((id_cqe.aux64 >> 16) & 0xFF) as u8;
        let subclass = ((id_cqe.aux64 >> 8) & 0xFF) as u8;
        let prog_if = (id_cqe.aux64 & 0xFF) as u8;

        let mut entry = PciDevEntry {
            idx: dev_idx,
            bus,
            dev,
            func,
            vendor_id,
            device_id,
            class,
            subclass,
            prog_if,
            irq_line,
            ..PciDevEntry::empty()
        };

        let bar_limit = if verbose { PCI_BAR_COUNT } else { 1 };
        for bar_idx in 0..bar_limit {
            if let Some(bar_cqe) =
                pci_enum_info(&mut sys, &mut next_ud, dev_idx, pci_query::BAR_INFO, bar_idx)
            {
                entry.bars[bar_idx as usize] = BarInfo {
                    base: bar_cqe.aux64,
                    size: bar_cqe.result as u64,
                    flags: bar_cqe.aux32,
                };
            }
        }

        let cap_limit = if verbose { 4u64 } else { 1u64 };
        for cfg_type in 1..=cap_limit {
            if let Some(vc_cqe) = pci_enum_info(
                &mut sys,
                &mut next_ud,
                dev_idx,
                pci_query::VIRTIO_CAP,
                cfg_type,
            ) {
                if cfg_type == 1 {
                    entry.has_virtio_caps = true;
                }
                entry.virtio_caps[(cfg_type - 1) as usize] = VirtioCapInfo {
                    present: true,
                    bar: vc_cqe.result as u8,
                    offset: vc_cqe.aux32,
                    notify_mult: vc_cqe.aux64,
                };
            }
        }

        devs[dev_count] = entry;
        dev_count += 1;
    }

    let hw_isolated = active_iommu_kind != iommu_kind::IDENTITY_FALLBACK;
    let iommu_color = if hw_isolated { BOLD_GREEN } else { YELLOW };

    {
        let mut out = BufferedStdout::new(proc.stdout(&mut sys));
        let _ = write!(
            out,
            "{BOLD_CYAN}IOMMU:{RESET} {iommu_color}{}{RESET} {DIM_GRAY}(kind={}){RESET}\r\n",
            iommu_kind_name(active_iommu_kind),
            active_iommu_kind
        );
        let _ = write!(
            out,
            "{BOLD_WHITE}{:<4} {:<8} {:<10} {:<13} {:>3} {:<18} {:<9} {:<10}{RESET}\r\n",
            "IDX", "BDF", "VEN:DEV", "CLASS", "IRQ", "BAR0", "SIZE", "CAPS"
        );

        if dev_count == 0 {
            let _ = write!(out, "  {DIM_GRAY}(no PCIe devices enumerated){RESET}\r\n");
        } else {
            for d in &devs[..dev_count] {
                let mut size_buf = SmallBuf::<16>::new();
                format_human_size(d.bars[0].size, &mut size_buf);

                let cls_short = pci_class_short(d.class, d.subclass);
                let _ = write!(
                    out,
                    "{:<4} {BOLD_CYAN}{:02x}:{:02x}.{:x} {RESET} {:04x}:{:04x}  {:02x}:{:02x} {:<7} {:>3} {:#018x} {:<9} ",
                    d.idx,
                    d.bus,
                    d.dev,
                    d.func,
                    d.vendor_id,
                    d.device_id,
                    d.class,
                    d.subclass,
                    cls_short,
                    d.irq_line,
                    d.bars[0].base,
                    size_buf.as_str(),
                );
                if d.has_virtio_caps {
                    let _ = write!(out, "{BOLD_GREEN}[VirtIO]{RESET}\r\n");
                } else {
                    let _ = write!(out, "{DIM_GRAY}-{RESET}\r\n");
                }

                if verbose {
                    let req_id: u16 = ((d.bus as u16) << 8)
                        | (((d.dev as u16) & 0x1F) << 3)
                        | ((d.func as u16) & 0x07);
                    let _ = write!(
                        out,
                        "     {DIM_GRAY}prog_if={:#04x} requester_id={:#06x} dma={}{RESET}\r\n",
                        d.prog_if,
                        req_id,
                        if hw_isolated {
                            iommu_kind_name(active_iommu_kind)
                        } else {
                            "identity"
                        }
                    );

                    for (bar_idx, bar) in d.bars.iter().enumerate() {
                        if bar.size == 0 && bar.base == 0 {
                            continue;
                        }
                        let mut bsz = SmallBuf::<16>::new();
                        format_human_size(bar.size, &mut bsz);
                        let space = if (bar.flags & 1) != 0 { "IO" } else { "MEM" };
                        let width = if (bar.flags & 2) != 0 { "64b" } else { "32b" };
                        let _ = write!(
                            out,
                            "     {DIM_GRAY}BAR{bar_idx}: {:#018x} size={:<8} ({space}/{width}){RESET}\r\n",
                            bar.base,
                            bsz.as_str()
                        );
                    }

                    for (i, vc) in d.virtio_caps.iter().enumerate() {
                        if !vc.present {
                            continue;
                        }
                        let cfg_type = i + 1;
                        if cfg_type == 2 {
                            let _ = write!(
                                out,
                                "     {DIM_GRAY}VirtIO {:<6}: BAR{} +{:#x} (notify_mult={}){RESET}\r\n",
                                virtio_cfg_name(cfg_type),
                                vc.bar,
                                vc.offset,
                                vc.notify_mult
                            );
                        } else {
                            let _ = write!(
                                out,
                                "     {DIM_GRAY}VirtIO {:<6}: BAR{} +{:#x}{RESET}\r\n",
                                virtio_cfg_name(cfg_type),
                                vc.bar,
                                vc.offset
                            );
                        }
                    }
                }
            }
        }
        let _ = out.flush();
    }

    let _ = proc.exit(&mut sys, 0);
    park_forever();
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    park_forever();
}
