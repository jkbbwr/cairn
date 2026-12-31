#![no_std]
#![forbid(unsafe_code)]
//! Cairn OS fish-like interactive capability-native shell and live inspector suite.
//!
//! `cairn-sh` is `#![no_std]` + `alloc` and communicates with the surrounding runtime
//! through [`ShellHost`], making the shell, line editor, syntax highlighter, and
//! commands host-testable.

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::string::String;
use alloc::vec::Vec;

pub use cairn_abi::{
    CapId, ErrorDetail, ErrorKind, ErrorSubsys, FlightRecord, TrustTier, cap_rights, cpu_role,
    errno, flight_event, format_rights_bits, iommu_kind, kmsg_level, kmsg_subsys,
};

pub mod boottree;
pub mod commands;
pub mod editor;
pub mod highlight;
pub mod top_ui;

pub use boottree::{BootNode, NodeKind, parse_boot_tree, render_supervision_tree};
pub use commands::{
    JobStatus, KNOWN_COMMANDS, ShellJob, ShellPrivilege, ShellState, exec_command,
    exec_command_with_privilege, format_hex_dump, parse_human_size, run_admin_session,
    run_admin_shell, run_shell, run_shell_once_with_state, run_shell_with_state,
};
pub use editor::{CompletionContext, EditEvent, LineEditor, MAX_HISTORY, SAK_BYTE};
pub use highlight::{
    render_highlighted, render_highlighted_with_options, render_highlighted_with_programs,
};
pub use top_ui::{
    DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS, TerminalProbe, TopAction, TopSort, TopState,
    parse_cpr_response, probe_terminal_size, probe_terminal_size_checked, render_htop_header,
    render_htop_header_sized,
};

/// Snapshot of global hardware and kernel runtime statistics returned by [`ShellHost::sys_info`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellSysInfo {
    pub online_cpus: u32,
    pub total_frames: u64,
    pub free_frames: u64,
    pub sqpoll_serviced: u64,
    pub iommu_kind: u32,
    pub arch_name: &'static str,
}

/// Discovered PCIe ECAM device entry returned by [`ShellHost::pci_devices`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellPciDev {
    pub idx: u32,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class: u8,
    pub subclass: u8,
    pub irq_line: u8,
    pub bar0: u64,
    pub bar0_size: u64,
    pub has_virtio_caps: bool,
}

/// Capability-scoped domain entry reachable through a local handle in this shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellDomainEntry {
    pub alias: String,
    pub cap_id: u32,
    pub domain_id: u32,
    pub trust_tier: TrustTier,
    pub state: i64,
    pub ring_enters: u64,
    pub sqes_processed: u64,
    pub faults_inline: u64,
    pub faults_pager: u64,
    pub quota_used: u64,
    pub quota_limit: u64,
    pub tap_active: bool,
}

/// Single capability slot metadata returned by [`ShellHost::inspect_caps`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellCapEntry {
    pub slot: u32,
    pub kind_tag: u16,
    pub rights: u32,
    pub cdt_node: u32,
    pub object_id: u32,
    pub revoking: bool,
}

/// Snapshot of a live `OP_RING_TAP` attachment returned by [`ShellHost::tap_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellTapSnapshot {
    pub endpoint_cap: CapId,
    pub upstream_sq_tail: u32,
    pub upstream_sq_head: u32,
    pub upstream_cq_tail: u32,
    pub upstream_cq_head: u32,
    pub downstream_sq_tail: u32,
    pub downstream_sq_head: u32,
    pub downstream_cq_tail: u32,
    pub downstream_cq_head: u32,
    pub slab_preview: Vec<u8>,
}

/// Directory entry returned by [`ShellHost::fs_ls`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellFsEntry {
    pub name: String,
    pub size: u32,
    pub is_dir: bool,
}

/// Pathless `cairn-store` object metadata returned by [`ShellHost::store_query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellStoreObj {
    pub id: u64,
    pub name: String,
    pub size: u64,
    pub generation: u64,
    pub sealed: bool,
    pub tags: Vec<(String, String)>,
}

/// O(1) CoW snapshot metadata returned by [`ShellHost::store_snap_list`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellStoreSnap {
    pub name: String,
    pub txg: u64,
    pub object_count: usize,
}

/// Network interface status returned by [`ShellHost::net_info`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellNetInfo {
    pub mac: [u8; 6],
    pub ip: [u8; 4],
    pub mask: [u8; 4],
    pub gateway: [u8; 4],
    pub iommu_kind: u32,
}

/// Per-CPU telemetry snapshot used by Cairn's `htop`-style `top` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellCpuStat {
    pub cpu_id: u32,
    pub online: bool,
    pub role: u32,
    pub current_domain_id: u32,
    pub user_ticks: u64,
    pub kernel_ticks: u64,
    pub sqpoll_ticks: u64,
    pub idle_ticks: u64,
}

/// System-wide telemetry snapshot returned by [`ShellHost::system_telemetry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellSystemTelemetry {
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
    pub cpus: Vec<ShellCpuStat>,
}

/// Single kernel log ring (`kmsg`) record returned by [`ShellHost::read_kmsg`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellKmsgEntry {
    pub timestamp_ns: u64,
    pub cpu_id: u32,
    pub level: u8,
    pub subsys: u8,
    pub text: String,
}

/// Typed capability-native lifecycle event posted by shell commands (`stop`, `reload`, `upgrade`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellLifecycleEvent {
    Interrupt,
    Stop { grace_ms: u32 },
    Reload { generation: u64 },
    Upgrade { generation: u64, grace_ms: u32 },
    MemoryPressure { level: u32 },
    Shutdown { deadline_ms: u32 },
}

/// Runtime host abstraction decoupling `cairn-sh` from userspace syscalls and QEMU I/O.
///
/// `userspace/init` implements this trait over Cairn's asynchronous `ring_enter` ABI,
/// while host unit tests supply an in-memory mock implementation.
pub trait ShellHost {
    // --- Terminal I/O ---

    /// Non-blocking single-byte console input read.
    fn read_byte(&mut self) -> Option<u8>;

    /// Write a UTF-8 string (including ANSI/VT100 escape sequences) to the terminal.
    fn write_str(&mut self, s: &str);

    /// Write an error/diagnostic UTF-8 string (stderr). Defaults to [`ShellHost::write_str`].
    fn write_err(&mut self, s: &str) {
        self.write_str(s);
    }

    /// Returns `true` when stdout is attached to an interactive terminal (not piped/captured).
    fn is_interactive(&self) -> bool {
        true
    }

    /// Query the live terminal width in columns (e.g. from `pty-svc`), if available.
    fn terminal_cols(&mut self) -> Option<usize> {
        None
    }

    /// Park the calling VCore cleanly until console input arrives or `timeout_ms` elapses.
    fn wait_for_input_or_timeout(&mut self, timeout_ms: u64);

    /// Monotonic uptime clock in nanoseconds.
    fn monotonic_ns(&mut self) -> u64;

    // --- System & Hardware Queries ---

    /// Query online CPUs, physical frame counts, SQPOLL counters, IOMMU backend, and arch.
    fn sys_info(&mut self) -> ShellSysInfo;

    /// Enumerate PCIe devices visible through this shell's hardware capabilities.
    fn pci_devices(&mut self) -> Vec<ShellPciDev>;

    // --- Capability-Scoped Domain Directory (no global PIDs) ---

    /// List domains reachable via this shell's local aliases and `@cap` slots.
    fn list_domains(&mut self) -> Vec<ShellDomainEntry>;

    /// Inspect live capability slots of the domain referenced by `target_cap`.
    fn inspect_caps(&mut self, target_cap: CapId) -> Result<Vec<ShellCapEntry>, i64>;

    /// Read recent lock-free flight-recorder events and total `write_seq` for `target_cap`.
    fn read_flight_records(&mut self, target_cap: CapId) -> Result<(Vec<FlightRecord>, u64), i64>;

    /// Temporarily attach `OP_RING_TAP` to `endpoint_cap`, capture ring counters + RO slab preview,
    /// and detach cleanly.
    fn tap_snapshot(&mut self, endpoint_cap: CapId) -> Result<ShellTapSnapshot, i64>;

    // --- Initrd & Userspace ELF Spawning / Revocation ---

    /// List `(filename, size_bytes)` entries bundled in the boot `initrd.tar`.
    fn list_initrd(&mut self) -> Vec<(String, usize)>;

    /// Return the self-describing Cairn ABI compatibility layer (`"native"`, `"compat-l1"`,
    /// or `"compat-l2"`) for a bundled program by name.
    fn program_abi_layer(&mut self, name: &str) -> &'static str {
        let _ = name;
        "native"
    }

    /// Spawn an ELF binary from `initrd.tar` with an optional local alias, trust tier, and quota.
    /// Returns `(assigned_alias, cap_id, domain_id)`.
    fn spawn_from_initrd(
        &mut self,
        elf_name: &str,
        alias: Option<&str>,
        tier: TrustTier,
        quota_bytes: u64,
    ) -> Result<(String, CapId, u32), i64>;

    /// Spawn an ELF binary from `initrd.tar` with explicit `K=V` launch environment pairs.
    fn spawn_from_initrd_with_env(
        &mut self,
        elf_name: &str,
        alias: Option<&str>,
        tier: TrustTier,
        quota_bytes: u64,
        launch_env: &[(&str, &str)],
    ) -> Result<(String, CapId, u32), i64> {
        let _ = launch_env;
        self.spawn_from_initrd(elf_name, alias, tier, quota_bytes)
    }

    /// Revoke a local capability (returning the number of CDT nodes torn down).
    fn revoke_cap(&mut self, cap_id: CapId) -> Result<u64, i64>;

    /// Revoke a domain by its `domain_id` (defaults to locating its capability via
    /// [`ShellHost::list_domains`] and calling [`ShellHost::revoke_cap`]).
    fn revoke_domain(&mut self, domain_id: u32) -> Result<u64, i64> {
        let cap_id = self
            .list_domains()
            .into_iter()
            .find(|d| d.domain_id == domain_id)
            .map(|d| CapId(d.cap_id))
            .ok_or(errno::ERR_BADCAP)?;
        self.revoke_cap(cap_id)
    }

    /// Post a capability-native lifecycle event (`stop`, `reload`, `upgrade`) to a supervised
    /// domain by its capability slot ID, returning the assigned mailbox sequence number.
    fn send_lifecycle_event(
        &mut self,
        cap_id: CapId,
        event: ShellLifecycleEvent,
    ) -> Result<u32, i64> {
        let _ = (cap_id, event);
        Err(errno::ERR_NOSYS)
    }

    // --- Block & FAT Filesystem ---

    /// Query block device `(capacity_sectors, iommu_kind, fs_summary)`.
    fn blk_info(&mut self) -> Result<(u64, u32, String), i64>;

    /// Read a single 512-byte sector at `lba` from the IOMMU-isolated block device.
    fn blk_read_sector(&mut self, lba: u64) -> Result<[u8; 512], i64>;

    /// List directory entries at `path` on the mounted FAT or `/ext4` filesystem.
    fn fs_ls(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64>;

    /// Alias for [`ShellHost::fs_ls`] used by path completion and unified storage helpers.
    fn fs_list(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64> {
        self.fs_ls(path)
    }

    /// Read up to `max_bytes` from file `path` on the mounted FAT filesystem.
    fn fs_cat(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64>;

    // --- Supervision Manifest ---

    /// Optional declarative `boot.tree` supervision manifest source text.
    fn boot_tree_source(&mut self) -> Option<String> {
        None
    }

    // --- Pathless Native Storage (`cairn-store`) & RW `ext4` Interop ---

    /// Query `cairn-store` objects matching all `(key, val)` filters (empty = all objects).
    fn store_query(&mut self, filters: &[(&str, &str)]) -> Result<Vec<ShellStoreObj>, i64> {
        let _ = filters;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Create or atomically overwrite a named `cairn-store` object with extra tags.
    fn store_put(
        &mut self,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        let _ = (name, tags, data);
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Append bytes to an existing named `cairn-store` object.
    fn store_append(&mut self, name: &str, data: &[u8]) -> Result<(), i64> {
        let _ = (name, data);
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Read full CRC32C-verified payload of a named `cairn-store` object.
    fn store_get(&mut self, name: &str) -> Result<Vec<u8>, i64> {
        let _ = name;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Read full payload of a `cairn-store` object by its unique `ObjId` (used for
    /// disambiguated scoped lookups; defaults to `ERR_NOSYS` so callers fall back to `store_get`).
    fn store_get_by_id(&mut self, id: u64) -> Result<Vec<u8>, i64> {
        let _ = id;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Add/remove `(key, val)` tags on a named `cairn-store` object and return updated tags.
    fn store_tag_edit(
        &mut self,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>, i64> {
        let _ = (name, add, remove);
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Seal a named `cairn-store` object immutable.
    fn store_seal(&mut self, name: &str) -> Result<(), i64> {
        let _ = name;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Unseal a sealed `cairn-store` object (SAK Admin / `TrustTier::System` only).
    ///
    /// Revokes any cached zero-copy `MAP_SEALED` read-only mappings before allowing
    /// mutation, tag edits, or deletion. Non-admin hosts MUST return `ERR_PERM`.
    fn store_unseal(&mut self, name: &str) -> Result<(), i64> {
        let _ = name;
        Err(cairn_abi::errno::ERR_PERM)
    }

    /// Delete a named `cairn-store` object (rejected with `ERR_PERM` if sealed).
    fn store_delete(&mut self, name: &str) -> Result<(), i64> {
        let _ = name;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Create an O(1) CoW snapshot of `cairn-store`, returning its `txg`.
    fn store_snap_create(&mut self, name: &str) -> Result<u64, i64> {
        let _ = name;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// List all `cairn-store` snapshots.
    fn store_snap_list(&mut self) -> Result<Vec<ShellStoreSnap>, i64> {
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Roll back `cairn-store` atomically to a named snapshot.
    fn store_rollback(&mut self, name: &str) -> Result<(), i64> {
        let _ = name;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Create a directory on the RW `ext4` interop volume (path under `/ext4/...`).
    fn ext4_mkdir(&mut self, path: &str) -> Result<(), i64> {
        let _ = path;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Write/overwrite a file on the RW `ext4` interop volume (path under `/ext4/...`).
    fn ext4_write(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        let _ = (path, data);
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Remove a file or empty directory on the RW `ext4` interop volume (path under `/ext4/...`).
    fn ext4_rm(&mut self, path: &str) -> Result<(), i64> {
        let _ = path;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    // --- Declarative Mount Management (`fs-svc`) ---

    /// List currently mounted filesystems from `fs-svc`.
    fn fs_list_mounts(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Mount a filesystem at `target` from `source` with `fs_kind` (e.g. `ext4`, `fat32`,
    /// `9p`, `tmpfs`, `auto`) and capability `rights` (e.g. `ro`, `rw`).
    fn fs_mount(
        &mut self,
        target: &str,
        source: &str,
        fs_kind: &str,
        rights: &str,
    ) -> Result<String, i64> {
        let _ = (target, source, fs_kind, rights);
        Err(errno::ERR_NOSYS)
    }

    /// Unmount the filesystem mounted at `target`.
    fn fs_umount(&mut self, target: &str) -> Result<(), i64> {
        let _ = target;
        Err(errno::ERR_NOSYS)
    }

    // --- Core System Services (`log-svc`, `time-svc`, `session-svc`, `dns-svc`, `dev-svc`, `crash-svc`) ---

    /// Verify the SHA-256 hash-chained security audit trail in `log-svc`.
    fn audit_verify(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Read the most recent `limit` audit records from `log-svc`.
    fn audit_tail(&mut self, limit: usize) -> Result<String, i64> {
        let _ = limit;
        Err(errno::ERR_NOSYS)
    }

    /// Rotate the active audit log segment in `log-svc` (Admin-gated).
    fn audit_rotate(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Query `time-svc` wall-clock offset, slew rate, discipline status, and timezone.
    fn time_status(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Configure `time-svc` timezone name and UTC offset in seconds.
    fn time_set_tz(&mut self, tz_name: &str, offset_secs: i32) -> Result<String, i64> {
        let _ = (tz_name, offset_secs);
        Err(errno::ERR_NOSYS)
    }

    /// List active capability sessions from `session-svc`.
    fn session_list(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Describe the current principal and active session from `session-svc`.
    fn session_who(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Lock the current capability session via `session-svc`.
    fn session_lock(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Switch or report the active `session-svc` default space scope.
    fn session_set_space(&mut self, space: &str) -> Result<String, i64> {
        let _ = space;
        Err(errno::ERR_NOSYS)
    }

    /// Query `dns-svc` LRU cache statistics and upstream resolver configuration.
    fn dns_stats(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// List local static host overrides managed by `dns-svc`.
    fn dns_hosts(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Add or update a static host override (`hostname -> IPv4`) in `dns-svc`.
    fn dns_add_host(&mut self, hostname: &str, ip: [u8; 4]) -> Result<String, i64> {
        let _ = (hostname, ip);
        Err(errno::ERR_NOSYS)
    }

    /// Flush the `dns-svc` LRU resolver cache.
    fn dns_flush(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// List PCI/USB/Platform/VirtIO hardware topology from `dev-svc`.
    fn dev_list(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Read recent hotplug attach/detach/bind events from `dev-svc`.
    fn dev_events(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Query AC/battery/thermal/power state from `dev-svc`.
    fn dev_power(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// List captured post-mortem crash dumps from `crash-svc`.
    fn crash_list(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Read a detailed relative-PC crash dump by `crash_id` from `crash-svc`.
    fn crash_show(&mut self, crash_id: u64) -> Result<String, i64> {
        let _ = crash_id;
        Err(errno::ERR_NOSYS)
    }

    /// Clear captured crash dumps in `crash-svc` (Admin-gated).
    fn crash_clear(&mut self) -> Result<String, i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Execute an `audio` service command (`info|vol|mute|unmute|tone|chord|chime|melody|play|record|streams`).
    fn audio_cmd(&mut self, args: &str) -> Result<String, i64> {
        let _ = args;
        Err(errno::ERR_NOSYS)
    }

    // --- Networking (`cairn-net`) & Universal Service Self-Description (`SVC_OP_DESCRIBE`) ---

    /// Query VirtIO-PCI network interface status (MAC, IPv4, gateway, IOMMU backend).
    fn net_info(&mut self) -> Result<ShellNetInfo, i64> {
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Send an ICMP Echo Request to `dst_ip` with `seq`, returning RTT in microseconds.
    fn net_ping(&mut self, dst_ip: [u8; 4], seq: u16) -> Result<u64, i64> {
        let _ = (dst_ip, seq);
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Execute an HTTP/1.0 GET request to `dst_ip:port` for `path`.
    fn net_http_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        let _ = (dst_ip, port, host_hdr, path);
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Resolve a hostname to an IPv4 address via DNS (UDP/53).
    fn net_dns_resolve(&mut self, hostname: &str) -> Result<[u8; 4], i64> {
        let _ = hostname;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Execute a TLS 1.3 HTTPS GET request to `dst_ip:port` with SNI `host_hdr` for `path`.
    fn net_https_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        let _ = (dst_ip, port, host_hdr, path);
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Execute a TLS 1.3 HTTPS GET request with explicit certificate-verification mode.
    ///
    /// Defaults to strict verification (`insecure == false`) and delegates to
    /// [`ShellHost::net_https_get`].
    fn net_https_get_with_opts(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
        insecure: bool,
    ) -> Result<Vec<u8>, i64> {
        let _ = insecure;
        self.net_https_get(dst_ip, port, host_hdr, path)
    }

    /// Query an SNTP (UDP/123) time server at `server_ip` and synchronize wall-clock time,
    /// returning the synchronized UTC Unix timestamp in seconds.
    fn net_sntp_sync(&mut self, server_ip: [u8; 4]) -> Result<u64, i64> {
        let _ = server_ip;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    /// Invoke universal `SVC_OP_DESCRIBE` against a named service or `@cap` handle.
    fn describe_service(&mut self, target: &str) -> Result<String, i64> {
        let _ = target;
        Err(cairn_abi::errno::ERR_NOSYS)
    }

    // --- System Telemetry (`top`), Kernel Log Ring (`dmesg`), Service Logs (`logs`), Standalone ELF Exec ---

    /// Read a live snapshot of Cairn's read-only system telemetry page for `htop`-style `top`.
    fn system_telemetry(&mut self) -> Option<ShellSystemTelemetry> {
        None
    }

    /// Drain/read entries from the lock-free kernel log ring (`kmsg`), returning `(entries, dropped)`.
    fn read_kmsg(&mut self) -> Result<(Vec<ShellKmsgEntry>, u64), i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Read up to `max_lines` bounded rotated log lines from `cairn-log` for `service`.
    fn read_service_logs(&mut self, service: &str, max_lines: usize) -> Result<Vec<String>, i64> {
        let _ = (service, max_lines);
        Err(errno::ERR_NOSYS)
    }

    /// Attempt to run a standalone program matching `name` with `args` in an isolated domain.
    ///
    /// Returns `Ok(None)` when no matching program exists, or `Ok(Some(exit_code))` once it finishes.
    fn exec_program(&mut self, name: &str, args: &[&str]) -> Result<Option<i64>, i64> {
        let _ = (name, args);
        Ok(None)
    }

    /// Attempt to run a standalone program with explicit scoped launch properties
    /// (`key -> value` pairs encoded into `LaunchBlock` — zero ambient inheritance).
    fn exec_program_with_props(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
    ) -> Result<Option<i64>, i64> {
        let _ = props;
        self.exec_program(name, args)
    }

    /// Run a standalone program while capturing its stdout into `captured_out` (for pipelines
    /// and `>`/`>>` redirection). Defaults to writing normally via `exec_program_with_props`.
    fn exec_program_capture(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
        captured_out: &mut String,
    ) -> Result<Option<i64>, i64> {
        let _ = captured_out;
        self.exec_program_with_props(name, args, props)
    }

    /// Attempt to launch a standalone program asynchronously in the background, returning
    /// `Ok(Some((cap_id, domain_id)))` when supported or `Ok(None)` to fall back to synchronous execution.
    fn spawn_background(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
    ) -> Result<Option<(CapId, u32)>, i64> {
        let _ = (name, args, props);
        Ok(None)
    }

    /// Wait for the background domain referenced by `cap_id` to exit and return its exit code.
    ///
    /// Defaults to `Ok(0)` for hosts that do not implement synchronous domain waiting.
    fn wait_domain(&mut self, cap_id: CapId) -> Result<i32, i64> {
        let _ = cap_id;
        Ok(0)
    }

    /// Capability-gated inspection of another domain's launch environment (`@cap` or alias).
    ///
    /// Must verify the caller holds `cap_rights::INSPECT` on the target domain capability;
    /// returns `Err(ERR_PERM)` when lacking authority.
    fn inspect_domain_env(&mut self, target: &str) -> Result<Vec<(String, String)>, i64> {
        let _ = target;
        Err(errno::ERR_PERM)
    }

    /// Current wall-clock UTC Unix timestamp in seconds from hardware RTC, if available.
    fn wall_clock_unix_secs(&mut self) -> Option<u64> {
        None
    }

    /// Fill `dst` with cryptographic hardware entropy bytes (e.g. from `virtio-rng-pci`).
    fn random_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        let _ = dst;
        Err(errno::ERR_NOSYS)
    }

    // --- Actions ---

    /// Effective privilege tier of this shell host (`ShellPrivilege::Admin` by default).
    ///
    /// Standalone least-privilege `TrustTier::User` shell hosts (such as `userspace/sh`)
    /// override this to return [`ShellPrivilege::User`].
    fn shell_privilege(&self) -> ShellPrivilege {
        ShellPrivilege::Admin
    }

    /// Execute the on-demand integration self-test suite, returning `(passed, failed, skipped)`.
    fn run_self_tests(&mut self) -> (u32, u32, u32);

    /// Shut down the system with `exit_code`.
    fn shutdown(&mut self, exit_code: u32) -> !;

    /// Cleanly reboot the system (defaults to `shutdown(0)` on hosts without hardware reset).
    fn reboot(&mut self) -> ! {
        self.shutdown(0)
    }

    /// Intentionally trigger a **CAIRN TOPPLED** fatal error test (`mode = 0`: Ring-0 kernel
    /// panic via `OP_DEBUG_TOPPLE`, `mode = 1`: root supervisor `init` panic).
    fn trigger_topple(&mut self, _mode: u32) -> Result<(), i64> {
        Err(errno::ERR_PERM)
    }

    /// Optional structured [`ErrorDetail`] from the most recent service RPC failure.
    ///
    /// Hosts backed by out-of-process services override this so `cairn-sh` prints rich
    /// diagnostics (subsystem, capability rights diffs, hints, and causal chains), falling
    /// back cleanly to [`errno_name`] when `None`.
    fn last_error_detail(&mut self) -> Option<ErrorDetail> {
        None
    }

    // --- SAK Trusted-Path Inbox & Launch CapAttestation (Admin-only) ---

    fn sak_inbox_list(&mut self) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn sak_inbox_decide(
        &mut self,
        _req_id: u64,
        _approve: bool,
        _scope: u8,
    ) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn sak_grants_list(&mut self) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn sak_cap_list(&mut self) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn sak_cap_set(&mut self, _path: &str, _caps_spec: &str) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn sak_cap_revoke(&mut self, _target: &str) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    // --- Capability-Native Elevation (`vouch`) ---

    /// Submits a non-blocking SAK Inbox capability elevation request for `(prog, args, extra_caps)`.
    /// Returns `Ok((req_id, state, missing_caps_summary))` where `req_id == 0` means no
    /// capabilities are missing and the command can run directly without SAK approval.
    fn vouch_request(
        &mut self,
        _prog: &str,
        _args: &[&str],
        _scope: u8,
        _extra_caps: &str,
    ) -> Result<(u64, u8, String), i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Non-blocking poll for an in-flight `vouch` SAK Inbox request, returning `(perm_state, scope)`.
    fn vouch_poll(&mut self, _req_id: u64) -> Result<(u8, u8), i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Cancels a pending `vouch` SAK Inbox request (e.g. when the user presses `Ctrl+C`).
    fn vouch_cancel(&mut self, _req_id: u64) {}
}

/// Human-readable hardware IOMMU backend name.
pub fn iommu_kind_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "ARM SMMUv3",
        iommu_kind::INTEL_VTD => "Intel VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V IOMMU",
        iommu_kind::IDENTITY_FALLBACK => "Identity Fallback",
        _ => "Unknown IOMMU",
    }
}

/// Short role tag displayed per CPU in Cairn's `htop`-style `top` header.
pub fn cpu_role_tag(role: u32) -> &'static str {
    match role {
        cpu_role::SYSTEM => "Sys",
        cpu_role::USER => "User",
        cpu_role::UNTRUSTED => "Untrst",
        cpu_role::SQPOLL => "SQPOLL",
        cpu_role::KERNEL => "Kern",
        _ => "Idle",
    }
}

/// Short subsystem label for `kmsg` / `dmesg` log records.
pub fn kmsg_subsys_name(subsys: u8) -> &'static str {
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

/// Severity label for `kmsg` / `dmesg` log records.
pub fn kmsg_level_name(level: u8) -> &'static str {
    match level {
        kmsg_level::WARN => "WARN",
        kmsg_level::ERROR => "ERROR",
        kmsg_level::FAULT => "FAULT",
        _ => "INFO",
    }
}

/// Human-readable capability kind label from its compact `u16` tag.
pub fn cap_kind_name(tag: u16) -> &'static str {
    match tag {
        0 => "Empty",
        1 => "Domain",
        2 => "VCore",
        3 => "Memory",
        4 => "BufferSlab",
        5 => "RingEndpoint",
        6 => "Doorbell",
        7 => "MemoryQuota",
        8 => "IommuDomain",
        9 => "PciDevice",
        10 => "Irq",
        11 => "CapEndpoint",
        _ => "Unknown",
    }
}

/// Human-readable domain state label matching `OP_INSPECT` state codes.
pub fn domain_state_name(state: i64) -> &'static str {
    match state {
        0 => "RUNNING",
        1 => "PARKED",
        2 => "FAULTED",
        3 => "EXITED",
        _ => "UNKNOWN",
    }
}

/// Human-readable trust tier label.
pub fn trust_tier_name(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::Kernel => "kernel",
        TrustTier::System => "system",
        TrustTier::User => "user",
        TrustTier::Untrusted => "untrusted",
    }
}

/// Human-readable flight-recorder event name.
pub fn flight_event_name(kind: u16) -> &'static str {
    match kind {
        flight_event::RING_ENTER => "RING_ENTER",
        flight_event::SQE_EXEC => "SQE_EXEC",
        flight_event::FAULT_INLINE => "FAULT_INLINE",
        flight_event::FAULT_PAGER => "FAULT_PAGER",
        flight_event::DEADLOCK => "DEADLOCK",
        flight_event::RING_TAP => "RING_TAP",
        flight_event::IOMMU_OP => "IOMMU_OP",
        flight_event::CAP_REVOKE => "CAP_REVOKE",
        _ => "UNKNOWN",
    }
}

/// Formats a structured [`ErrorDetail`] with crisp ANSI styling for interactive `cairn-sh`
/// error output (subsystem badge, summary, subject, capability rights diff, hint, and
/// recursive causal chain).
pub fn format_error_detail(detail: &ErrorDetail) -> String {
    use core::fmt::Write;
    use crate::highlight::{BOLD_CYAN, BOLD_RED, DIM_GRAY, RESET, YELLOW};

    let mut out = String::new();
    let _ = write!(
        out,
        "{BOLD_RED}[{}]{RESET} {}",
        detail.subsys, detail.kind
    );
    if !detail.summary.is_empty() && detail.summary != detail.kind.as_str() {
        let _ = write!(out, ": {}", detail.summary);
    }
    if !detail.subject.is_empty() {
        let _ = write!(out, " {DIM_GRAY}({}){RESET}", detail.subject);
    }
    if detail.missing_rights != 0 || detail.held_rights != 0 {
        let _ = write!(
            out,
            "\n  {YELLOW}rights:{RESET} missing {} {DIM_GRAY}(held: {}){RESET}",
            format_rights_bits(detail.subsys, detail.missing_rights),
            format_rights_bits(detail.subsys, detail.held_rights),
        );
    }
    if !detail.hint.is_empty() {
        let _ = write!(out, "\n  {BOLD_CYAN}hint:{RESET} {}", detail.hint);
    }
    if let Some(ref cause) = detail.cause {
        let _ = write!(out, "\n  {DIM_GRAY}caused by:{RESET} {}", format_error_detail(cause));
    }
    out
}

/// Formats a service or kernel error for `cairn-sh`: prefers structured [`ErrorDetail`] from
/// [`ShellHost::last_error_detail`] when available and matching `code`, falling back to
/// `errno_name(code)` for flat kernel errnos.
pub fn format_shell_error<H: ShellHost>(host: &mut H, code: i64) -> String {
    if let Some(detail) = host.last_error_detail()
        && detail.errno == code
    {
        return format_error_detail(&detail);
    }
    alloc::format!("{} ({code})", errno_name(code))
}

/// Human-readable Cairn ABI errno label.
pub fn errno_name(code: i64) -> &'static str {
    match code {
        errno::OK => "OK",
        errno::ERR_INVAL => "ERR_INVAL",
        errno::ERR_PERM => "ERR_PERM",
        errno::ERR_BADCAP => "ERR_BADCAP",
        errno::ERR_REVOKED => "ERR_REVOKED",
        errno::ERR_NOMEM => "ERR_NOMEM",
        errno::ERR_QUOTA => "ERR_QUOTA",
        errno::ERR_AGAIN => "ERR_AGAIN",
        errno::ERR_BUSY => "ERR_BUSY",
        errno::ERR_DEADLOCK => "ERR_DEADLOCK",
        errno::ERR_GRANT_EXPIRED => "ERR_GRANT_EXPIRED",
        errno::ERR_DUP_SLOT => "ERR_DUP_SLOT",
        errno::ERR_TIMEOUT => "ERR_TIMEOUT",
        errno::ERR_OVERFLOW => "ERR_OVERFLOW",
        errno::ERR_NOSYS => "ERR_NOSYS",
        _ => "ERR_UNKNOWN",
    }
}

/// Format a 12-bit capability rights mask using `R W X M G V S T D I P Q` letters.
pub fn format_cap_rights(rights: u32) -> String {
    const BITS: [(u32, char); 12] = [
        (cap_rights::READ, 'R'),
        (cap_rights::WRITE, 'W'),
        (cap_rights::EXEC, 'X'),
        (cap_rights::MAP, 'M'),
        (cap_rights::GRANT, 'G'),
        (cap_rights::REVOKE, 'V'),
        (cap_rights::SIGNAL, 'S'),
        (cap_rights::WAIT, 'T'),
        (cap_rights::DMA, 'D'),
        (cap_rights::INSPECT, 'I'),
        (cap_rights::TAP, 'P'),
        (cap_rights::SQPOLL, 'Q'),
    ];

    let mut out = String::with_capacity(12);
    for (mask, ch) in BITS {
        if (rights & mask) != 0 {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    out
}
