//! Live service mesh `ShellHost` operations, security audit streaming (`log-svc`),
//! and post-mortem domain crash reporting (`crash-svc`) for `InitShellHost`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use cairn_svc::crash::{
    CRASH_MAX_FLIGHT_TAIL_BYTES, CrashReport, crash_arch, crash_fault,
};
use cairn_svc::dev::{DEV_BATTERY_UNKNOWN, DeviceBus};
use cairn_svc::dns::DnsAddr;
use cairn_svc::fs::{
    FsKind, MountSpec, RIGHTS_RO, RIGHTS_RW, RIGHTS_RWX, RIGHTS_RX, format_mount_rights,
};
use cairn_svc::log_svc::{AuditKind, LogLevel, LogQuery, service_name_str};
use cairn_svc::session::{SessionTransport, proc_cap};
use cairn_sh::ShellHost;
use cairn_test::{CapId, FlightRecord, TrustTier, errno};

use super::InitShellHost;
use crate::proc_host::{
    INSPECT_QUERY_ENTRY_VA, capture_domain_fault_snapshot, compute_load_bias,
    inspect_domain_field, resolve_crash_symbols,
};

/// Maximum number of 32-byte `FlightRecord` entries packed into a `CrashReport::flight_tail`
/// (16 * 32 = 512 bytes, safely below `CRASH_MAX_FLIGHT_TAIL_BYTES` and single 4 KiB slab cap).
const MAX_CRASH_FLIGHT_RECORDS: usize = 16;

/// Returns the `cairn_svc::crash::crash_arch` discriminant for the compiled target ISA.
#[inline]
pub(crate) const fn current_crash_arch() -> u8 {
    #[cfg(target_arch = "aarch64")]
    {
        crash_arch::AARCH64
    }
    #[cfg(target_arch = "x86_64")]
    {
        crash_arch::X86_64
    }
    #[cfg(target_arch = "riscv64")]
    {
        crash_arch::RISCV64
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    {
        crash_arch::AARCH64
    }
}

/// Serializes the tail of a domain's lock-free `FlightRecorder` ring into a compact
/// little-endian byte buffer suitable for `CrashReport::flight_tail`.
pub(crate) fn encode_flight_tail(records: &[FlightRecord]) -> Vec<u8> {
    let take = records
        .len()
        .min(MAX_CRASH_FLIGHT_RECORDS)
        .min(CRASH_MAX_FLIGHT_TAIL_BYTES / 32);
    let start = records.len().saturating_sub(take);
    let mut out = Vec::with_capacity(take * 32);
    for rec in &records[start..] {
        out.extend_from_slice(&rec.timestamp_ns.to_le_bytes());
        out.extend_from_slice(&rec.event_kind.to_le_bytes());
        out.extend_from_slice(&rec.domain_id.to_le_bytes());
        out.extend_from_slice(&rec.aux32.to_le_bytes());
        out.extend_from_slice(&rec.arg0.to_le_bytes());
        out.extend_from_slice(&rec.arg1.to_le_bytes());
    }
    out
}

fn format_hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn parse_mount_rights(rights: &str) -> Option<cairn_fs::DirRights> {
    match rights {
        "ro" | "r" => Some(RIGHTS_RO),
        "rw" => Some(RIGHTS_RW),
        "rx" => Some(RIGHTS_RX),
        "rwx" => Some(RIGHTS_RWX),
        _ => None,
    }
}

fn format_dns_addr(addr: &DnsAddr) -> String {
    match addr {
        DnsAddr::V4(ip) => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
        DnsAddr::V6(ip) => {
            let mut s = String::new();
            for i in 0..8 {
                let seg = u16::from_be_bytes([ip[i * 2], ip[i * 2 + 1]]);
                if i > 0 {
                    s.push(':');
                }
                let _ = write!(s, "{seg:x}");
            }
            s
        }
    }
}

fn transport_name(t: SessionTransport) -> &'static str {
    match t {
        SessionTransport::Console => "console",
        SessionTransport::Ssh => "ssh",
        SessionTransport::Gui => "gui",
        SessionTransport::Service => "service",
    }
}

impl InitShellHost {
    /// Best-effort submits a tamper-evident SHA-256 hash-chained security audit event
    /// to `log-svc` whenever `self.log_svc` is live.
    pub(crate) fn record_audit_event(&mut self, kind: AuditKind, service: &str, msg: &str) {
        if self.log_svc.is_none() {
            return;
        }
        let dom_id = self.boot.domain_id;
        let wall_unix_ns = self
            .wall_clock_unix_secs()
            .map(|s| s.saturating_mul(1_000_000_000))
            .unwrap_or(0);
        if let Some((log_svc, _, _)) = self.log_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = log_svc.append_audit(sys, dom_id, wall_unix_ns, kind, service, msg);
        }
    }

    /// Inspects a faulted domain (`OP_INSPECT` PC/FAR/ESR/SP/FP/LR + backtrace + optional
    /// `FlightRecorder` ring tail), resolves ELF `.symtab` symbols when the binary is
    /// available via `load_elf_bytes`, and submits the symbolized [`CrashReport`] to `crash-svc`.
    pub(crate) fn record_domain_crash(
        &mut self,
        dom_cap: CapId,
        dom_id: u32,
        service_name: &str,
        mut load_bias: u64,
        fault_kind: u8,
    ) {
        let (fault, runtime_entry) = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let snap = capture_domain_fault_snapshot(sys, &mut self.next_ud, dom_cap);
            let entry =
                inspect_domain_field(sys, &mut self.next_ud, dom_cap, INSPECT_QUERY_ENTRY_VA);
            (snap, entry)
        };
        let flight_tail = match self.read_flight_records_impl(dom_cap) {
            Ok((records, _)) => encode_flight_tail(&records),
            Err(_) => Vec::new(),
        };
        let tracked_elf_name: Option<String> = self
            .tracked
            .iter()
            .find(|d| d.domain_id == dom_id || d.cap_id == dom_cap)
            .and_then(|d| d.elf_name.clone());
        let elf_cow = self
            .load_elf_bytes(service_name)
            .or_else(|| {
                tracked_elf_name
                    .as_deref()
                    .and_then(|n| self.load_elf_bytes(n))
            })
            .or_else(|| {
                if !service_name.ends_with("-svc") {
                    self.load_elf_bytes(&format!("{service_name}-svc"))
                } else {
                    None
                }
            });
        let symbols = if let Some(ref elf) = elf_cow {
            if load_bias == 0 && runtime_entry != 0 {
                load_bias = compute_load_bias(elf, runtime_entry);
            }
            resolve_crash_symbols(elf, load_bias, &fault)
        } else {
            cairn_svc::crash::CrashSymbols::default()
        };
        if !symbols.backtrace_syms.is_empty() && symbols.backtrace_syms.iter().any(|s| !s.is_empty())
        {
            let mut msg = format!(
                "[CRASH] domain={dom_id} ({service_name}) symbolized backtrace (base={load_bias:#x}):\r\n"
            );
            for (idx, addr) in fault.backtrace.iter().enumerate() {
                let sym = symbols
                    .backtrace_syms
                    .get(idx)
                    .map(String::as_str)
                    .unwrap_or("");
                if !sym.is_empty() {
                    let _ = core::fmt::Write::write_fmt(
                        &mut msg,
                        format_args!("[CRASH]   #{idx} {addr:#x} {sym}\r\n"),
                    );
                } else {
                    let _ = core::fmt::Write::write_fmt(
                        &mut msg,
                        format_args!("[CRASH]   #{idx} {addr:#x}\r\n"),
                    );
                }
            }
            self.write_str(&msg);
        }
        let mono_ns = self.monotonic_ns();
        let report = CrashReport {
            crash_id: 0,
            domain_id: dom_id,
            vcore_id: 0,
            arch: current_crash_arch(),
            fault_kind,
            service_name: String::from(service_name),
            mono_ns,
            load_bias,
            pc: fault.pc,
            sp: fault.sp,
            fp: fault.fp,
            lr: fault.lr,
            far: fault.far,
            esr: fault.esr,
            backtrace: fault.backtrace,
            flight_tail,
        };
        if let Some((crash_svc, _, _)) = self.crash_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = crash_svc.record_crash_with_symbols(sys, &report, &symbols);
        }
    }

    // --- Declarative Mount Management (`fs-svc`) ---

    pub(super) fn fs_list_mounts_impl(&mut self) -> Result<String, i64> {
        let (fs, _, _, _) = self.fs_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let mounts = fs.list_mounts(sys)?;
        if mounts.is_empty() {
            return Ok(String::from("(no active mounts)"));
        }
        let mut out = String::from("TARGET          SOURCE           FS      RIGHTS\n");
        for m in mounts {
            let _ = writeln!(
                out,
                "{:<15} {:<16} {:<7} {}",
                m.mount_point,
                m.source,
                m.fs.as_str(),
                format_mount_rights(m.rights),
            );
        }
        Ok(out)
    }

    pub(super) fn fs_mount_impl(
        &mut self,
        target: &str,
        source: &str,
        fs_kind: &str,
        rights: &str,
    ) -> Result<String, i64> {
        let fs = if fs_kind == "auto" {
            if source.starts_with("mem:") || source == "none" || source == "tmpfs" {
                FsKind::TmpFs
            } else if source.contains("fat") || source.contains("esp") {
                FsKind::Fat32
            } else if source.contains("9p") || source.contains("share") {
                FsKind::NineP
            } else {
                FsKind::Ext4
            }
        } else {
            FsKind::parse(fs_kind).ok_or(errno::ERR_INVAL)?
        };
        let dir_rights = parse_mount_rights(rights).ok_or(errno::ERR_INVAL)?;
        let spec = MountSpec {
            mount_point: String::from(target),
            source: String::from(source),
            fs,
            rights: dir_rights,
            optional: false,
        };
        {
            let (fs_svc, _, _, _) = self.fs_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
            let sys = self.sys.as_mut().expect("SystemRing missing");
            fs_svc.mount(sys, &spec)?;
        }
        self.record_audit_event(
            AuditKind::MountChange,
            "init",
            &format!("mount {target} from={source} fs={} rights={rights}", fs.as_str()),
        );
        Ok(format!(
            "mounted {target} from '{source}' ({}, {rights})",
            fs.as_str()
        ))
    }

    pub(super) fn fs_umount_impl(&mut self, target: &str) -> Result<(), i64> {
        {
            let (fs_svc, _, _, _) = self.fs_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
            let sys = self.sys.as_mut().expect("SystemRing missing");
            fs_svc.umount(sys, target)?;
        }
        self.record_audit_event(
            AuditKind::MountChange,
            "init",
            &format!("umount {target}"),
        );
        Ok(())
    }

    // --- Security Audit Trail (`log-svc`) ---

    pub(super) fn audit_verify_impl(&mut self) -> Result<String, i64> {
        let (log, _, _) = self.log_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let v = log.verify_audit_chain(sys)?;
        let hex = format_hex_bytes(&v.head_hash[..8]);
        Ok(format!(
            "audit chain {}: {} record(s) verified (valid={}, sha256={hex}..)",
            if v.valid { "OK" } else { "CORRUPT" },
            v.count,
            v.valid
        ))
    }

    pub(super) fn audit_tail_impl(&mut self, limit: usize) -> Result<String, i64> {
        let (log, _, _) = self.log_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let q = LogQuery {
            min_level: LogLevel::Trace,
            service: None,
            since_seq: 0,
            max_entries: limit.clamp(1, u16::MAX as usize) as u16,
            audit_only: true,
        };
        let (entries, _total) = log.query(sys, &q)?;
        if entries.is_empty() {
            return Ok(String::from("(no audit records)"));
        }
        let mut out = String::new();
        for e in entries {
            let svc = service_name_str(&e.service);
            let ms = e.mono_ns / 1_000_000;
            let _ = writeln!(
                out,
                "#{:<4} [{:>6}ms] {:<12} {:<16} {}",
                e.seq,
                ms,
                svc,
                e.event_kind.as_str(),
                e.message
            );
        }
        Ok(out)
    }

    pub(super) fn audit_rotate_impl(&mut self) -> Result<String, i64> {
        let rotated = {
            let (log, _, _) = self.log_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
            let sys = self.sys.as_mut().expect("SystemRing missing");
            log.rotate_segment(sys, true)?
        };
        if !rotated.bytes.is_empty()
            && let Some((store_svc, _, _)) = self.store_svc.as_mut()
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if store_svc
                .put_scoped(
                    sys,
                    "log",
                    &rotated.store_kind,
                    &rotated.store_name,
                    &[],
                    &rotated.bytes,
                )
                .is_ok()
                && rotated.sealed
            {
                let _ = store_svc.seal(sys, &rotated.store_name);
            }
        }
        Ok(format!(
            "audit segment rotated: {} (epoch={}, {} bytes, sealed={})",
            rotated.store_name,
            rotated.epoch,
            rotated.bytes.len(),
            rotated.sealed
        ))
    }

    // --- Clock Discipline & Timezone (`time-svc`) ---

    pub(super) fn time_status_impl(&mut self) -> Result<String, i64> {
        let (time, _, _) = self.time_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let snap = time.now(sys)?;
        let st = time.get_status(sys)?;
        let tz = time.get_tz(sys)?;
        let offset_us = snap.offset_ns / 1_000;
        Ok(format!(
            "time-svc: wall_unix_s={} mono_ms={} offset={:+}us slew={}ppb synced={} stratum={} tz={} ({:+}s) samples={}/{}",
            snap.wall_unix_ns / 1_000_000_000,
            snap.mono_ns / 1_000_000,
            offset_us,
            st.slew_ppb,
            st.synced,
            st.stratum,
            tz.tz_name_str(),
            tz.utc_offset_secs,
            st.samples_accepted,
            st.samples_rejected,
        ))
    }

    pub(super) fn time_set_tz_impl(
        &mut self,
        tz_name: &str,
        offset_secs: i32,
    ) -> Result<String, i64> {
        {
            let (time, _, _) = self.time_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
            let sys = self.sys.as_mut().expect("SystemRing missing");
            time.set_tz(sys, tz_name, offset_secs)?;
        }
        self.record_audit_event(
            AuditKind::ConfigChange,
            "time-svc",
            &format!("set_tz {tz_name} ({offset_secs:+}s)"),
        );
        Ok(format!("timezone set to {tz_name} ({offset_secs:+}s)"))
    }

    // --- Capability Sessions (`session-svc`) ---

    fn ensure_default_session(&mut self) -> Result<(u64, u64), i64> {
        if let Some(pair) = self.active_session {
            return Ok(pair);
        }
        let (sess, _, _) = self.session_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let principals = sess.list_principals(sys).unwrap_or_default();
        let pid = if let Some(p) = principals.iter().find(|p| p.active) {
            p.principal_id
        } else {
            sess.register_principal(
                sys,
                "admin",
                TrustTier::System,
                "default",
                proc_cap::ALL_SYSTEM,
                [0u8; 32],
            )?
        };
        let opened = sess.open_session(
            sys,
            pid,
            "",
            SessionTransport::Console,
            proc_cap::ALL_SYSTEM,
            0,
            "",
        )?;
        let pair = (opened.record.session_id, opened.session_token);
        self.active_session = Some(pair);
        Ok(pair)
    }

    pub(super) fn session_list_impl(&mut self) -> Result<String, i64> {
        let (sid, tok) = self.ensure_default_session()?;
        let (sess, _, _) = self.session_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let sessions = sess.list_sessions(sys, sid, tok)?;
        if sessions.is_empty() {
            return Ok(String::from("(no active sessions)"));
        }
        let mut out = String::from("SID  PRINCIPAL   TRANSPORT  SPACE       STATE\n");
        for s in sessions {
            let _ = writeln!(
                out,
                "#{:<3} {:<11} {:<10} {:<11} {}",
                s.session_id,
                s.principal_name,
                transport_name(s.transport),
                s.active_space,
                if s.locked { "LOCKED" } else { "ACTIVE" },
            );
        }
        Ok(out)
    }

    pub(super) fn session_who_impl(&mut self) -> Result<String, i64> {
        let (sid, tok) = self.ensure_default_session()?;
        let (sess, _, _) = self.session_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let rec = match sess.verify_session(sys, sid, tok) {
            Ok(r) => r,
            Err(_) => sess
                .list_sessions(sys, 0, 0)?
                .into_iter()
                .find(|s| s.session_id == sid)
                .ok_or(errno::ERR_PERM)?,
        };
        Ok(format!(
            "principal={} sid=#{} transport={} space={} caps={:#x} state={}",
            rec.principal_name,
            rec.session_id,
            transport_name(rec.transport),
            rec.active_space,
            rec.granted_caps,
            if rec.locked { "LOCKED" } else { "ACTIVE" },
        ))
    }

    pub(super) fn session_lock_impl(&mut self) -> Result<String, i64> {
        let (sid, tok) = self.ensure_default_session()?;
        let (sess, _, _) = self.session_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        sess.lock_session(sys, sid, tok)?;
        Ok(format!("session #{sid} locked"))
    }

    pub(super) fn session_set_space_impl(&mut self, space: &str) -> Result<String, i64> {
        let (sid, tok) = self.ensure_default_session()?;
        let (sess, _, _) = self.session_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        sess.set_active_space(sys, sid, tok, space)?;
        Ok(format!("session #{sid} active space set to {space}"))
    }

    // --- Caching/DoT/mDNS Resolver (`dns-svc`) ---

    pub(super) fn dns_stats_impl(&mut self) -> Result<String, i64> {
        let (dns, _, _) = self.dns_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let st = dns.cache_stats(sys)?;
        Ok(format!(
            "dns-svc: hits={} misses={} neg_hits={} evictions={} entries={} overrides={} mdns={}",
            st.hits,
            st.misses,
            st.negative_hits,
            st.evictions,
            st.entries,
            st.overrides,
            st.mdns_records,
        ))
    }

    pub(super) fn dns_hosts_impl(&mut self) -> Result<String, i64> {
        let (dns, _, _) = self.dns_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let hosts = dns.list_hosts(sys)?;
        if hosts.is_empty() {
            return Ok(String::from("(no static host overrides)"));
        }
        let mut out = String::new();
        for h in hosts {
            let _ = writeln!(out, "{:<16} {}", format_dns_addr(&h.addr), h.hostname);
        }
        Ok(out)
    }

    pub(super) fn dns_add_host_impl(
        &mut self,
        hostname: &str,
        ip: [u8; 4],
    ) -> Result<String, i64> {
        {
            let (dns, _, _) = self.dns_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
            let sys = self.sys.as_mut().expect("SystemRing missing");
            dns.add_host(sys, hostname, DnsAddr::V4(ip))?;
        }
        let ip_s = format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
        self.record_audit_event(
            AuditKind::ConfigChange,
            "dns-svc",
            &format!("add_host {hostname} -> {ip_s}"),
        );
        Ok(format!("added host {hostname} -> {ip_s}"))
    }

    pub(super) fn dns_flush_impl(&mut self) -> Result<String, i64> {
        let flushed = {
            let (dns, _, _) = self.dns_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
            let sys = self.sys.as_mut().expect("SystemRing missing");
            dns.cache_flush(sys)?
        };
        Ok(format!("dns cache flushed ({flushed} entries removed)"))
    }

    // --- Device Topology & Power (`dev-svc`) ---

    pub(super) fn dev_list_impl(&mut self) -> Result<String, i64> {
        let (dev, _, _) = self.dev_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let devices = dev.list_devices(sys, None)?;
        if devices.is_empty() {
            return Ok(String::from("(no devices registered)"));
        }
        let mut out = String::from("ID   BUS       ADDR       VID:DID    STATE         DRIVER\n");
        for d in devices {
            let addr_str = match d.bus {
                DeviceBus::Pci => {
                    let bus = (d.address >> 8) & 0xFF;
                    let slot = (d.address >> 3) & 0x1F;
                    let func = d.address & 0x07;
                    format!("{bus:02x}:{slot:02x}.{func}")
                }
                _ => format!("{:#08x}", d.address),
            };
            let drv = if d.bound_driver.is_empty() {
                "-"
            } else {
                d.bound_driver.as_str()
            };
            let _ = writeln!(
                out,
                "#{:<3} {:<9} {:<10} {:04x}:{:04x}  {:<13} {}",
                d.dev_id,
                d.bus.as_str(),
                addr_str,
                d.vendor_id,
                d.device_id,
                d.state.as_str(),
                drv,
            );
        }
        Ok(out)
    }

    pub(super) fn dev_events_impl(&mut self) -> Result<String, i64> {
        let (dev, _, _) = self.dev_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let events = dev.poll_events(sys, 0)?;
        if events.is_empty() {
            return Ok(String::from("(no hotplug events)"));
        }
        let mut out = String::new();
        for ev in events {
            let ms = ev.mono_ns / 1_000_000;
            let _ = writeln!(
                out,
                "seq={:<4} [{:>6}ms] {:?} dev=#{} {}",
                ev.seq, ms, ev.kind, ev.dev_id, ev.detail
            );
        }
        Ok(out)
    }

    pub(super) fn dev_power_impl(&mut self) -> Result<String, i64> {
        let (dev, _, _) = self.dev_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let p = dev.get_power_state(sys)?;
        let bat = if p.battery_percent == DEV_BATTERY_UNKNOWN {
            String::from("n/a")
        } else {
            format!("{}%", p.battery_percent)
        };
        let deg_whole = p.thermal_milli_c / 1_000;
        let deg_frac = (p.thermal_milli_c.abs() % 1_000) / 100;
        Ok(format!(
            "power: AC={} battery={} temp={deg_whole}.{deg_frac}C state={:?}",
            if p.ac_online { "online" } else { "offline" },
            bat,
            p.system_state,
        ))
    }

    // --- Post-Mortem Crash Dumps (`crash-svc`) ---

    pub(super) fn crash_list_impl(&mut self) -> Result<String, i64> {
        let (crash, _, _) = self.crash_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let list = crash.list_crashes(sys)?;
        if list.is_empty() {
            return Ok(String::from("(no crash reports)"));
        }
        let mut out = String::from("ID   DOM   SERVICE          FAULT            PC\n");
        for c in list {
            let _ = writeln!(
                out,
                "#{:<3} {:<5} {:<16} {:<16} {:#018x}",
                c.crash_id,
                c.domain_id,
                c.service_name,
                crash_fault::name(c.fault_kind),
                c.pc,
            );
        }
        Ok(out)
    }

    pub(super) fn crash_show_impl(&mut self, crash_id: u64) -> Result<String, i64> {
        let (crash, _, _) = self.crash_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        crash.get_crash_text(sys, crash_id)
    }

    pub(super) fn crash_clear_impl(&mut self) -> Result<String, i64> {
        let cleared = {
            let (crash, _, _) = self.crash_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
            let sys = self.sys.as_mut().expect("SystemRing missing");
            crash.clear_crashes(sys)?
        };
        Ok(format!("cleared {cleared} crash report(s)"))
    }

    // --- Intel HDA + Software Mixer Audio (`audio-svc`) ---

    pub(super) fn audio_cmd_impl(&mut self, args: &str) -> Result<String, i64> {
        use alloc::vec;
        use alloc::vec::Vec;
        use cairn_audio::{AudioStreamDir, PcmFormat, encode_wav_s16, parse_wav};
        use cairn_svc::audio::{audio_backend, audio_rights, audio_tone_kind};
        use cairn_test::{enter_flags, iommu_kind, ring_enter};

        let parts: Vec<&str> = args.split_whitespace().collect();
        let sub = parts.first().copied().unwrap_or("info");

        match sub {
            "info" | "status" => {
                let (audio, _, _) = self.audio_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let info = audio.info(sys)?;
                let backend = if info.backend_kind == audio_backend::INTEL_HDA {
                    "intel-hda (48kHz S16LE stereo)"
                } else {
                    "software-mixer"
                };
                let iommu = match info.iommu_kind {
                    iommu_kind::ARM_SMMUV3 => "ARM SMMUv3",
                    iommu_kind::INTEL_VTD => "Intel VT-d",
                    iommu_kind::RISCV_IOMMU => "RISC-V IOMMU",
                    _ => "identity",
                };
                Ok(format!(
                    "audio-svc ({backend})\n\
                     iommu    : {iommu} | codec: {:#010x} | capture: {}\n\
                     mixer    : volume={}%{} | streams: play={} capture={}\n\
                     dma      : lpib_out={} lpib_in={} | frames: out={} in={}",
                    info.codec_vendor_id,
                    if info.has_input { "duplex" } else { "output-only" },
                    info.master_volume,
                    if info.master_muted { " (muted)" } else { "" },
                    info.open_playback,
                    info.open_capture,
                    info.lpib_out,
                    info.lpib_in,
                    info.frames_mixed,
                    info.frames_captured,
                ))
            }
            "vol" | "volume" => {
                let raw = parts.get(1).copied().ok_or(errno::ERR_INVAL)?;
                let vol: u8 = raw.parse().map_err(|_| errno::ERR_INVAL)?;
                let (audio, _, _) = self.audio_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let (_, muted) = audio.get_mixer(sys)?;
                let clamped = vol.min(100);
                audio.set_mixer(sys, clamped, muted)?;
                Ok(format!(
                    "master volume set to {clamped}%{}",
                    if muted { " (muted)" } else { "" }
                ))
            }
            "mute" | "unmute" => {
                let mute = sub == "mute";
                let (audio, _, _) = self.audio_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let (vol, _) = audio.get_mixer(sys)?;
                audio.set_mixer(sys, vol, mute)?;
                Ok(format!(
                    "master output {} (volume={vol}%)",
                    if mute { "muted" } else { "unmuted" }
                ))
            }
            "tone" | "chord" | "chime" | "melody" => {
                let (freq, ms, kind) = match sub {
                    "chord" => (
                        262u32,
                        parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(600u32),
                        audio_tone_kind::CHORD,
                    ),
                    "chime" => (880u32, 360u32, audio_tone_kind::CHIME),
                    "melody" => (523u32, 750u32, audio_tone_kind::MELODY),
                    _ => (
                        parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(440u32),
                        parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(400u32),
                        audio_tone_kind::SINE,
                    ),
                };
                let (audio, _, _) = self.audio_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let frames = audio.play_tone(sys, freq, ms, 85, kind)?;
                Ok(format!("playing {sub} ({freq} Hz, {ms} ms, {frames} frames queued)"))
            }
            "streams" => {
                let (audio, _, _) = self.audio_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let streams = audio.list_streams(sys)?;
                if streams.is_empty() {
                    return Ok(String::from("(no active audio streams)"));
                }
                let mut out = String::from("ID   DIR      RATE    CH  FMT    VOL   BUFFERED  LABEL\n");
                for s in streams {
                    let dir = match s.dir {
                        AudioStreamDir::Playback => "play",
                        AudioStreamDir::Capture => "capture",
                    };
                    let _ = writeln!(
                        out,
                        "#{:<3} {:<8} {:<7} {:<3} {:?}  {:>3}%{}  {:>8}  {}",
                        s.id,
                        dir,
                        s.format.sample_rate,
                        s.format.channels,
                        s.format.sample_fmt,
                        s.volume,
                        if s.muted { "M" } else { " " },
                        s.buffered_frames,
                        s.label,
                    );
                }
                Ok(out)
            }
            "play" => {
                let target = parts.get(1).copied().ok_or(errno::ERR_INVAL)?;
                let bytes = if target.starts_with('/') {
                    self.fs_cat_impl(target, 128 * 1024 * 1024)?
                } else {
                    self.store_get(target)?
                };
                let wav = parse_wav(&bytes)?;
                let fmt = wav.format;
                let pcm_len = wav.pcm_bytes.len();
                let (audio, _, _) = self.audio_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let sid = audio.open_stream(
                    sys,
                    AudioStreamDir::Playback,
                    fmt,
                    100,
                    target,
                    audio_rights::PLAY,
                )?;
                let written = audio.write_stream(sys, sid, wav.pcm_bytes)?;
                let ms = (written / fmt.frame_bytes().max(1)) as u64 * 1000
                    / (fmt.sample_rate.max(1) as u64);
                Ok(format!(
                    "playing '{target}' ({} Hz {} ch {:?}, {written}/{pcm_len} B, ~{ms} ms, stream #{sid})",
                    fmt.sample_rate, fmt.channels, fmt.sample_fmt
                ))
            }
            "record" => {
                let ms: u64 = parts
                    .get(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(500u64)
                    .clamp(50, 3000);
                let dest = parts.get(2).copied().ok_or(errno::ERR_INVAL)?;
                let want_bytes = ((48_000u64 * ms / 1000) as usize) * 4;

                let sid = {
                    let (audio, _, _) = self.audio_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    audio.open_stream(
                        sys,
                        AudioStreamDir::Capture,
                        PcmFormat::NATIVE,
                        100,
                        dest,
                        audio_rights::CAPTURE,
                    )?
                };

                let mut captured = Vec::with_capacity(want_bytes);
                let mut tmp = vec![0u8; 4096];
                let start = self.monotonic_ns();
                let deadline = start.saturating_add((ms + 250).saturating_mul(1_000_000));
                while captured.len() < want_bytes && self.monotonic_ns() < deadline {
                    let got = {
                        let (audio, _, _) = self.audio_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        audio.read_stream(sys, sid, &mut tmp)?
                    };
                    if got > 0 {
                        let take = got.min(want_bytes - captured.len());
                        captured.extend_from_slice(&tmp[..take]);
                    } else {
                        let _ = ring_enter(enter_flags::YIELD, 0, 0);
                    }
                }
                {
                    let (audio, _, _) = self.audio_svc.as_mut().ok_or(errno::ERR_NOSYS)?;
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    let _ = audio.close_stream(sys, sid);
                }

                let wav = encode_wav_s16(48_000, 2, &captured);
                if dest.starts_with('/') {
                    self.ext4_write_impl(dest, &wav)?;
                } else {
                    self.store_put(dest, &[("kind", "audio"), ("format", "wav")], &wav)?;
                }
                Ok(format!(
                    "recorded {} frames ({} B WAV) to '{dest}'",
                    captured.len() / 4,
                    wav.len()
                ))
            }
            _ => Err(errno::ERR_INVAL),
        }
    }
}
