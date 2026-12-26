//! Idiomatic high-level Cairn OS standard library (`cairn::std::*`).
//!
//! Layers cleanly over `cairn-abi`, `cairn-rt`, `cairn-std`, and `cairn-svc` so userspace
//! applications can write safe, concise Rust without touching raw `Sqe`s, `UserBootstrap`,
//! or `unsafe` pointers.

/// Re-exported `alloc` collections and smart pointers.
pub mod alloc {
    pub use ::alloc::boxed::Box;
    pub use ::alloc::collections::VecDeque;
    pub use ::alloc::format;
    pub use ::alloc::string::{String, ToString};
    pub use ::alloc::vec;
    pub use ::alloc::vec::Vec;
}

/// Re-exported `core::fmt`.
pub mod fmt {
    pub use core::fmt::*;
}

/// Re-exported atomics.
pub mod sync {
    pub use core::sync::atomic;
}

/// Phantom-typed capabilities, rights, and escrow grant types.
pub mod cap {
    pub use cairn_abi::{CapId, TrustTier, cap_rights};
    pub use cairn_std::cap::{
        BufferSlab, Cap, CapEndpoint, Domain, Doorbell, IommuDomain, MemoryQuota, PciDevice,
        RingEndpoint,
    };
    pub use cairn_svc::LaunchGrant;
}

/// Buffered and raw console / `cairn.proc.v1` stdout and stdin I/O.
pub mod io {
    use alloc::string::String;
    use core::fmt;

    use crate::error::Result;
    use crate::rt::{try_with_runtime, with_runtime};

    /// Zero-sized `fmt::Write` handle writing into Cairn's buffered stdout.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Stdout;

    /// Returns a handle to Cairn's buffered standard output.
    #[inline]
    pub const fn stdout() -> Stdout {
        Stdout
    }

    impl fmt::Write for Stdout {
        #[inline]
        fn write_str(&mut self, s: &str) -> fmt::Result {
            write_str(s);
            Ok(())
        }
    }

    /// Append a UTF-8 string to the buffered stdout stream.
    #[inline]
    pub fn write_str(s: &str) {
        write_bytes(s.as_bytes());
    }

    /// Append raw bytes to the buffered stdout stream.
    #[inline]
    pub fn write_bytes(bytes: &[u8]) {
        let _ = with_runtime(|rt| rt.write_buffered(bytes));
    }

    /// Write formatted arguments to buffered stdout (used by `print!` / `println!`).
    #[inline]
    pub fn write_fmt(args: fmt::Arguments<'_>) {
        let mut out = Stdout;
        let _ = fmt::Write::write_fmt(&mut out, args);
    }

    /// Flush all buffered stdout bytes immediately to the supervisor or serial console.
    #[inline]
    pub fn flush() {
        let _ = with_runtime(|rt| rt.flush_stdout());
    }

    /// Flush any buffered output and transmit `bytes` directly without extra buffering
    /// (ideal for full-screen ANSI/VT100 TUI frames).
    #[inline]
    pub fn write_raw(bytes: &[u8]) -> Result<()> {
        try_with_runtime(|rt| {
            rt.flush_stdout();
            rt.write_direct(bytes)
        })
    }

    /// Non-blocking read of up to `buf.len()` bytes from stdin.
    /// Returns `Ok(0)` when no input is currently available.
    #[inline]
    pub fn read_stdin(buf: &mut [u8]) -> Result<usize> {
        try_with_runtime(|rt| rt.read_stdin(buf))
    }

    /// Non-blocking read of a single byte from stdin.
    #[inline]
    pub fn read_byte() -> Option<u8> {
        let mut b = [0u8; 1];
        match read_stdin(&mut b) {
            Ok(1) => Some(b[0]),
            _ => None,
        }
    }

    /// Convert bare `\n` line endings to `\r\n` for clean VT100/serial rendering.
    pub fn to_crlf(input: &str) -> String {
        let mut out = String::with_capacity(input.len() + 32);
        let mut prev_cr = false;
        for ch in input.chars() {
            if ch == '\n' && !prev_cr {
                out.push('\r');
            }
            out.push(ch);
            prev_cr = ch == '\r';
        }
        out
    }
}

/// Command-line arguments, launch flags, and pre-staged capability grants (`LaunchBlock`).
pub mod env {
    use alloc::string::String;
    use alloc::vec::Vec;

    use cairn_abi::CapId;
    use cairn_svc::{LAUNCH_FLAG_INTERACTIVE, LaunchGrant};

    use crate::error::{Error, Result};
    use crate::rt::{try_with_runtime, with_runtime};

    /// Number of command-line arguments passed by the supervisor.
    #[inline]
    pub fn argc() -> usize {
        with_runtime(|rt| rt.proc.as_ref().map(|p| p.argc()).unwrap_or(0)).unwrap_or(0)
    }

    /// Returns the `idx`-th command-line argument as an owned [`String`].
    pub fn arg(idx: usize) -> Option<String> {
        with_runtime(|rt| {
            rt.proc
                .as_ref()
                .and_then(|p| p.arg(idx))
                .map(String::from)
        })
        .flatten()
    }

    /// Zero-allocation access to the `idx`-th command-line argument string slice.
    pub fn with_arg<R>(idx: usize, f: impl FnOnce(&str) -> R) -> Option<R> {
        with_runtime(|rt| rt.proc.as_ref().and_then(|p| p.arg(idx)).map(f)).flatten()
    }

    /// Collect all command-line arguments into a `Vec<String>`.
    pub fn args() -> Vec<String> {
        with_runtime(|rt| {
            let Some(p) = rt.proc.as_ref() else {
                return Vec::new();
            };
            let n = p.argc();
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                if let Some(s) = p.arg(i) {
                    out.push(String::from(s));
                }
            }
            out
        })
        .unwrap_or_default()
    }

    /// Raw launch flags bitmask from the supervisor's `LaunchHeader`.
    #[inline]
    pub fn launch_flags() -> u32 {
        with_runtime(|rt| rt.proc.as_ref().map(|p| p.launch_flags()).unwrap_or(0)).unwrap_or(0)
    }

    /// True if the program was launched in an interactive terminal session.
    #[inline]
    pub fn is_interactive() -> bool {
        (launch_flags() & LAUNCH_FLAG_INTERACTIVE) != 0
    }

    /// Number of capability escrow grants pre-staged in the launch block.
    #[inline]
    pub fn grant_count() -> usize {
        with_runtime(|rt| rt.proc.as_ref().map(|p| p.grant_count()).unwrap_or(0)).unwrap_or(0)
    }

    /// Inspect the `idx`-th pre-staged [`LaunchGrant`] descriptor.
    #[inline]
    pub fn grant(idx: usize) -> Option<LaunchGrant> {
        with_runtime(|rt| rt.proc.as_ref().and_then(|p| p.grant(idx))).flatten()
    }

    /// Claim the `idx`-th pre-staged capability grant into `dst_slot` via `OP_CAP_RECV`.
    pub fn claim_grant(idx: usize, dst_slot: CapId) -> Result<()> {
        try_with_runtime(|rt| {
            let ud = rt.alloc_ud();
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let g = proc.grant(idx).ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
            proc.claim_grant(&mut rt.sys, g, dst_slot, ud)?;
            Ok(())
        })
    }
}

/// Capability-scoped filesystem access (`/ext4/...` and `/boot/...`) over `cairn.proc.v1`.
pub mod fs {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::error::{Error, Result};
    use crate::rt::{try_with_runtime, with_runtime};

    /// Maximum single-RPC payload size (shared `BufferSlab` slot capacity).
    pub fn max_transfer_size() -> usize {
        with_runtime(|rt| {
            rt.proc
                .as_ref()
                .map(|p| p.slab().slot_size() as usize)
                .unwrap_or(0)
        })
        .unwrap_or(0)
    }

    /// Read a file at `path` (e.g. `"/ext4/notes.txt"` or `"/boot/README.TXT"`).
    pub fn read(path: &str) -> Result<Vec<u8>> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let max_len = proc.slab().slot_size() as usize;
            if max_len == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            let mut buf = vec![0u8; max_len];
            let n = proc.fs_read(&mut rt.sys, path, &mut buf)?;
            buf.truncate(n.min(max_len));
            Ok(buf)
        })
    }

    /// Read a UTF-8 file at `path` into a [`String`].
    pub fn read_to_string(path: &str) -> Result<String> {
        let bytes = read(path)?;
        Ok(String::from_utf8(bytes)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    /// Write `data` to `path` (e.g. `"/ext4/notes.txt"`).
    pub fn write(path: &str, data: &[u8]) -> Result<()> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            proc.fs_write(&mut rt.sys, path, data)?;
            Ok(())
        })
    }

    /// Write `data` to `path`, clamping cleanly on a UTF-8 boundary if `data` exceeds
    /// the shared slab slot size. Returns `(bytes_written, was_capped)`.
    pub fn write_capped(path: &str, data: &[u8]) -> Result<(usize, bool)> {
        let max_len = max_transfer_size();
        if max_len == 0 {
            return Err(Error::NotAvailable("proc channel"));
        }
        let (slice, capped) = cap_utf8_slice(data, max_len);
        write(path, slice)?;
        Ok((slice.len(), capped))
    }

    pub(crate) fn cap_utf8_slice(data: &[u8], max_len: usize) -> (&[u8], bool) {
        let capped = data.len() > max_len;
        let mut len = data.len().min(max_len);
        while len > 0 && core::str::from_utf8(&data[..len]).is_err() {
            len -= 1;
        }
        (&data[..len], capped)
    }
}

/// Capability-scoped native `cairn-store` object access over `cairn.proc.v1`.
pub mod store {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::error::{Error, Result};
    use crate::rt::try_with_runtime;
    use crate::std::fs::{cap_utf8_slice, max_transfer_size};

    /// Read the bytes of a named `cairn-store` object.
    pub fn get(name: &str) -> Result<Vec<u8>> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let max_len = proc.slab().slot_size() as usize;
            if max_len == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            let mut buf = vec![0u8; max_len];
            let n = proc.store_get(&mut rt.sys, name, &mut buf)?;
            buf.truncate(n.min(max_len));
            Ok(buf)
        })
    }

    /// Read a named `cairn-store` object as UTF-8 text.
    pub fn get_string(name: &str) -> Result<String> {
        let bytes = get(name)?;
        Ok(String::from_utf8(bytes)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    /// Create or update a named `cairn-store` object.
    pub fn put(name: &str, data: &[u8]) -> Result<()> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            proc.store_put(&mut rt.sys, name, data)?;
            Ok(())
        })
    }

    /// Create or update a named `cairn-store` object, clamping cleanly on a UTF-8 boundary
    /// if `data` exceeds the shared slab slot size. Returns `(bytes_written, was_capped)`.
    pub fn put_capped(name: &str, data: &[u8]) -> Result<(usize, bool)> {
        let max_len = max_transfer_size();
        if max_len == 0 {
            return Err(Error::NotAvailable("proc channel"));
        }
        let (slice, capped) = cap_utf8_slice(data, max_len);
        put(name, slice)?;
        Ok((slice.len(), capped))
    }
}

/// Monotonic clock and tickless Ring-0 sleep helpers.
pub mod time {
    use crate::rt::with_runtime;

    /// Monotonic nanoseconds elapsed since kernel boot.
    #[inline]
    pub fn now_ns() -> u64 {
        with_runtime(|rt| rt.monotonic_ns()).unwrap_or(0)
    }

    /// Sleep for `duration_ns` nanoseconds using Ring-0's tickless timer deadline.
    #[inline]
    pub fn sleep_ns(duration_ns: u64) {
        let _ = with_runtime(|rt| rt.sleep_ns(duration_ns));
    }

    /// Sleep for `duration_ms` milliseconds.
    #[inline]
    pub fn sleep_ms(duration_ms: u64) {
        sleep_ns(duration_ms.saturating_mul(1_000_000));
    }
}

/// Process lifecycle control.
pub mod process {
    use cairn_abi::enter_flags;
    use cairn_rt::ring_enter;

    use crate::rt::with_runtime;

    /// Flush stdout, report `code` to the supervisor, and terminate cleanly.
    pub fn exit(code: i32) -> ! {
        let _ = with_runtime(|rt| rt.exit(code as i64));
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }
}

/// Safe high-level Ring-0 system introspection: kernel log (`kmsg`), live SMP telemetry,
/// hardware IOMMU backend, and PCIe ECAM device enumeration.
pub mod sys {
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;

    use cairn_abi::{
        KMSG_SLOTS, KernelLogPage, MAX_TELEMETRY_CPUS, Sqe, SystemTelemetryPage, iommu_kind,
        kmsg_level, kmsg_subsys, opcode, pci_query,
    };

    use crate::error::{Error, Result};
    use crate::rt::{KMSG_MAP_VA, TELEMETRY_MAP_VA, try_with_runtime};

    const MAX_PCI_DEVICES: u32 = 32;

    /// One decoded kernel log (`kmsg`) record.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct KmsgEntry {
        pub timestamp_ns: u64,
        pub level: u8,
        pub subsys: u8,
        pub message: String,
    }

    impl KmsgEntry {
        /// Subsystem label (e.g. `"BOOT"`, `"HW"`, `"SMP"`, `"IOMMU"`).
        #[inline]
        pub const fn subsys_name(&self) -> &'static str {
            kmsg_subsys_name(self.subsys)
        }

        /// True if this entry is a warning, error, or fault.
        #[inline]
        pub const fn is_severe(&self) -> bool {
            matches!(
                self.level,
                kmsg_level::WARN | kmsg_level::ERROR | kmsg_level::FAULT
            )
        }
    }

    /// Snapshot of Ring-0's lock-free `KernelLogPage` ring buffer.
    #[derive(Clone, Debug, Default)]
    pub struct KmsgSnapshot {
        pub entries: Vec<KmsgEntry>,
        pub dropped: u64,
    }

    /// Map a `kmsg_subsys::*` code to its short display label.
    pub const fn kmsg_subsys_name(subsys: u8) -> &'static str {
        match subsys {
            kmsg_subsys::BOOT => "BOOT",
            kmsg_subsys::HW => "HW",
            kmsg_subsys::SMP => "SMP",
            kmsg_subsys::IOMMU => "IOMMU",
            kmsg_subsys::SCHED => "SCHED",
            kmsg_subsys::FAULT => "FAULT",
            kmsg_subsys::IRQ => "IRQ",
            _ => "KERN",
        }
    }

    /// Parse a case-insensitive subsystem filter name (`BOOT`, `HW`, `SMP`, `IOMMU`, `SCHED`, `FAULT`, `IRQ`).
    pub fn parse_kmsg_subsys(name: &str) -> Option<u8> {
        if name.eq_ignore_ascii_case("BOOT") {
            Some(kmsg_subsys::BOOT)
        } else if name.eq_ignore_ascii_case("HW") {
            Some(kmsg_subsys::HW)
        } else if name.eq_ignore_ascii_case("SMP") {
            Some(kmsg_subsys::SMP)
        } else if name.eq_ignore_ascii_case("IOMMU") {
            Some(kmsg_subsys::IOMMU)
        } else if name.eq_ignore_ascii_case("SCHED") {
            Some(kmsg_subsys::SCHED)
        } else if name.eq_ignore_ascii_case("FAULT") {
            Some(kmsg_subsys::FAULT)
        } else if name.eq_ignore_ascii_case("IRQ") {
            Some(kmsg_subsys::IRQ)
        } else {
            None
        }
    }

    /// Lazily map Ring-0's read-only `KernelLogPage` and read a snapshot of all buffered entries.
    pub fn kmsg() -> Result<KmsgSnapshot> {
        try_with_runtime(|rt| {
            if !rt.kmsg_mapped {
                let ud = rt.alloc_ud();
                let cqe = rt
                    .sys
                    .submit_sync(Sqe {
                        opcode: opcode::OP_KMSG_MAP,
                        user_data: ud,
                        args: [KMSG_MAP_VA, 0, 0, 0],
                        ..Sqe::default()
                    })
                    .map_err(Error::Errno)?;
                if cqe.result < 0 {
                    return Err(Error::Errno(cqe.result));
                }
                rt.kmsg_mapped = true;
            }
            // SAFETY: `OP_KMSG_MAP` mapped a valid read-only `KernelLogPage` at `KMSG_MAP_VA`.
            let page = unsafe { &*(KMSG_MAP_VA as *const KernelLogPage) };
            let mut entries = Vec::with_capacity(KMSG_SLOTS);
            let mut dropped_total = 0u64;
            let mut cursor = 0u64;
            while let Some((item, dropped)) = page.read_next(&mut cursor) {
                dropped_total = dropped_total.saturating_add(dropped);
                entries.push(KmsgEntry {
                    timestamp_ns: item.timestamp_ns,
                    level: item.level,
                    subsys: item.subsys,
                    message: String::from(item.as_str()),
                });
            }
            Ok(KmsgSnapshot {
                entries,
                dropped: dropped_total,
            })
        })
    }

    /// Per-CPU counters from Ring-0's `SystemTelemetryPage`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct CpuStat {
        pub cpu_id: u32,
        pub online: bool,
        pub role: u32,
        pub current_domain_id: u32,
        pub user_ticks: u64,
        pub kernel_ticks: u64,
        pub sqpoll_ticks: u64,
        pub idle_ticks: u64,
    }

    /// Atomic snapshot of Ring-0's live `SystemTelemetryPage`.
    #[derive(Clone, Debug, Default)]
    pub struct SystemTelemetry {
        pub online_cpus: u32,
        pub iommu_kind: u32,
        pub iommu_domains: u32,
        pub active_rings: u32,
        pub active_domains: u32,
        pub active_vcores: u32,
        pub running_vcores: u32,
        pub total_frames: u64,
        pub free_frames: u64,
        pub slab_frames: u64,
        pub qsbr_epoch: u64,
        pub qsbr_quarantined: u64,
        pub sqpoll_total_ops: u64,
        pub trap_total_count: u64,
        pub uptime_ns: u64,
        pub cpus: Vec<CpuStat>,
    }

    /// Lazily map Ring-0's read-only `SystemTelemetryPage` and capture a live snapshot.
    pub fn telemetry() -> Result<SystemTelemetry> {
        try_with_runtime(|rt| {
            if !rt.telem_mapped {
                let ud = rt.alloc_ud();
                let cqe = rt
                    .sys
                    .submit_sync(Sqe {
                        opcode: opcode::OP_SYS_TELEMETRY_MAP,
                        user_data: ud,
                        args: [TELEMETRY_MAP_VA, 0, 0, 0],
                        ..Sqe::default()
                    })
                    .map_err(Error::Errno)?;
                if cqe.result < 0 {
                    return Err(Error::Errno(cqe.result));
                }
                rt.telem_mapped = true;
            }
            // SAFETY: `OP_SYS_TELEMETRY_MAP` mapped a valid read-only `SystemTelemetryPage`.
            let page = unsafe { &*(TELEMETRY_MAP_VA as *const SystemTelemetryPage) };
            let online_cpus = page.online_cpus.load(Ordering::Acquire);
            let cpu_count = (online_cpus as usize).clamp(1, MAX_TELEMETRY_CPUS);
            let mut cpus = Vec::with_capacity(cpu_count);
            for i in 0..cpu_count {
                let c = &page.cpus[i];
                cpus.push(CpuStat {
                    cpu_id: i as u32,
                    online: c.online.load(Ordering::Acquire) != 0,
                    role: c.role.load(Ordering::Acquire),
                    current_domain_id: c.current_domain_id.load(Ordering::Acquire),
                    user_ticks: c.user_ticks.load(Ordering::Acquire),
                    kernel_ticks: c.kernel_ticks.load(Ordering::Acquire),
                    sqpoll_ticks: c.sqpoll_ticks.load(Ordering::Acquire),
                    idle_ticks: c.idle_ticks.load(Ordering::Acquire),
                });
            }
            Ok(SystemTelemetry {
                online_cpus,
                iommu_kind: page.iommu_kind.load(Ordering::Acquire),
                iommu_domains: page.iommu_domains.load(Ordering::Acquire),
                active_rings: page.active_rings.load(Ordering::Acquire),
                active_domains: page.active_domains.load(Ordering::Acquire),
                active_vcores: page.active_vcores.load(Ordering::Acquire),
                running_vcores: page.running_vcores.load(Ordering::Acquire),
                total_frames: page.total_frames.load(Ordering::Acquire),
                free_frames: page.free_frames.load(Ordering::Acquire),
                slab_frames: page.slab_frames.load(Ordering::Acquire),
                qsbr_epoch: page.qsbr_epoch.load(Ordering::Acquire),
                qsbr_quarantined: page.qsbr_quarantined.load(Ordering::Acquire),
                sqpoll_total_ops: page.sqpoll_total_ops.load(Ordering::Acquire),
                trap_total_count: page.trap_total_count.load(Ordering::Acquire),
                uptime_ns: page.uptime_ns.load(Ordering::Acquire),
                cpus,
            })
        })
    }

    /// Return the active hardware IOMMU backend identifier (`cairn_abi::iommu_kind::*`).
    pub fn iommu_backend() -> Result<u32> {
        try_with_runtime(|rt| {
            let (_, iommu, _) = rt.sys_info_clock()?;
            Ok(iommu)
        })
    }

    /// Human-readable name for a `cairn_abi::iommu_kind::*` value.
    pub const fn iommu_kind_name(kind: u32) -> &'static str {
        match kind {
            iommu_kind::ARM_SMMUV3 => "ARM SMMUv3",
            iommu_kind::INTEL_VTD => "Intel VT-d",
            iommu_kind::RISCV_IOMMU => "RISC-V IOMMU",
            iommu_kind::IDENTITY_FALLBACK => "Identity Fallback",
            _ => "Unknown IOMMU",
        }
    }

    /// Decoded PCIe Base Address Register (BAR) entry.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PciBarInfo {
        pub base: u64,
        pub size: u64,
        pub flags: u32,
    }

    /// Decoded VirtIO modern PCI capability (`cfg_type` 1..=4).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct VirtioCapInfo {
        pub present: bool,
        pub bar: u8,
        pub offset: u32,
        pub notify_mult: u64,
    }

    /// Decoded PCIe device discovered via `OP_PCI_ENUM_INFO`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PciDeviceInfo {
        pub idx: u32,
        pub bus: u8,
        pub dev: u8,
        pub func: u8,
        pub vendor_id: u16,
        pub device_id: u16,
        pub class: u8,
        pub subclass: u8,
        pub prog_if: u8,
        pub irq_line: u8,
        pub bars: [PciBarInfo; 6],
        pub has_virtio_caps: bool,
        pub virtio_caps: [VirtioCapInfo; 4],
    }

    impl PciDeviceInfo {
        /// Short human-readable PCI class label (`Stor`, `Eth`, `IOMMU`, `Brdg`, ...).
        pub const fn class_short(&self) -> &'static str {
            pci_class_short(self.class, self.subclass)
        }
    }

    /// Short human-readable label for a `(class, subclass)` pair.
    pub const fn pci_class_short(class: u8, subclass: u8) -> &'static str {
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

    /// Enumerate all PCIe devices visible to Ring-0 (`0..32`) with BAR and VirtIO cap metadata.
    pub fn pci_devices() -> Result<Vec<PciDeviceInfo>> {
        try_with_runtime(|rt| {
            let mut devs = Vec::new();
            for dev_idx in 0..MAX_PCI_DEVICES {
                let ud = rt.alloc_ud();
                let Ok(id_cqe) = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_PCI_ENUM_INFO,
                    user_data: ud,
                    args: [dev_idx as u64, pci_query::IDENTITY, 0, 0],
                    ..Sqe::default()
                }) else {
                    break;
                };
                if id_cqe.result < 0 {
                    break;
                }
                let packed_vd = id_cqe.result as u64;
                let bdf_irq = id_cqe.aux32;
                let class_packed = id_cqe.aux64;
                let mut entry = PciDeviceInfo {
                    idx: dev_idx,
                    bus: ((bdf_irq >> 16) & 0xFF) as u8,
                    dev: ((bdf_irq >> 11) & 0x1F) as u8,
                    func: ((bdf_irq >> 8) & 0x07) as u8,
                    vendor_id: ((packed_vd >> 16) & 0xFFFF) as u16,
                    device_id: (packed_vd & 0xFFFF) as u16,
                    class: ((class_packed >> 16) & 0xFF) as u8,
                    subclass: ((class_packed >> 8) & 0xFF) as u8,
                    prog_if: (class_packed & 0xFF) as u8,
                    irq_line: (bdf_irq & 0xFF) as u8,
                    bars: [PciBarInfo::default(); 6],
                    has_virtio_caps: false,
                    virtio_caps: [VirtioCapInfo::default(); 4],
                };

                for bar_idx in 0..6u64 {
                    let ud = rt.alloc_ud();
                    if let Ok(cqe) = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_PCI_ENUM_INFO,
                        user_data: ud,
                        args: [dev_idx as u64, pci_query::BAR_INFO, bar_idx, 0],
                        ..Sqe::default()
                    }) && cqe.result >= 0
                    {
                        entry.bars[bar_idx as usize] = PciBarInfo {
                            base: cqe.aux64,
                            size: cqe.result as u64,
                            flags: cqe.aux32,
                        };
                    }
                }

                for cfg_type in 1..=4u64 {
                    let ud = rt.alloc_ud();
                    if let Ok(cqe) = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_PCI_ENUM_INFO,
                        user_data: ud,
                        args: [dev_idx as u64, pci_query::VIRTIO_CAP, cfg_type, 0],
                        ..Sqe::default()
                    }) && cqe.result >= 0
                    {
                        if cfg_type == 1 {
                            entry.has_virtio_caps = true;
                        }
                        entry.virtio_caps[(cfg_type - 1) as usize] = VirtioCapInfo {
                            present: true,
                            bar: cqe.result as u8,
                            offset: cqe.aux32,
                            notify_mult: cqe.aux64,
                        };
                    }
                }

                devs.push(entry);
            }
            Ok(devs)
        })
    }
}
