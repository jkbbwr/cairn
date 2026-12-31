//! `ProcIo` trait, shared DTO types, and FAT/ext4/store helper routines.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_ext4::Ext4Volume;
use cairn_fs::{FatVolume, VirtioBlkDriver};
use cairn_store::CairnStore;
use cairn_test::{CapId, SystemRing, errno};

/// Explicit bitmask of capability grants enforced by `init` on a child `cairn.proc.v1` domain.
///
/// Gates child authority: every `FS_*`, `STORE_*`, `NET_*`, `PROC_SPAWN`, and
/// `SYS_INSPECT` opcode (as well as direct `net-svc` ring attachment and `NET_OPEN_CHANNEL`)
/// requires the corresponding bit here, returning `errno::ERR_PERM` when denied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProcCaps(u32);

impl ProcCaps {
    /// Direct `net-svc` ring attachment, `NET_OPEN_CHANNEL`, and `proc_op::NET_*`.
    pub(crate) const NET: Self = Self(1 << 0);
    /// Filesystem read/query operations (`FS_READ`, `FS_LIST_DIR`, `FS_STAT`).
    pub(crate) const FS_READ: Self = Self(1 << 1);
    /// Filesystem mutating operations (`FS_WRITE`, `FS_MKDIR`, `FS_REMOVE`).
    pub(crate) const FS_WRITE: Self = Self(1 << 2);
    /// `cairn-store` read/query operations (`STORE_GET`, `STORE_QUERY`, `STORE_SNAP_LIST`).
    pub(crate) const STORE_READ: Self = Self(1 << 3);
    /// `cairn-store` mutating operations (`STORE_PUT`, `STORE_TAG`, `STORE_SEAL`,
    /// `STORE_DELETE`, `STORE_SNAP_CREATE`, `STORE_ROLLBACK`).
    pub(crate) const STORE_WRITE: Self = Self(1 << 4);
    /// Nested child program spawning (`PROC_SPAWN`).
    pub(crate) const PROC_SPAWN: Self = Self(1 << 5);
    /// Supervisor domain inspection & lifecycle control (`LIST_DOMAINS`, `REVOKE_DOMAIN`,
    /// `LIFECYCLE_POST`; additionally requires `TrustTier::System`).
    pub(crate) const SYS_INSPECT: Self = Self(1 << 6);

    /// Empty capability set (zero ambient storage/network/spawning authority).
    pub(crate) const NONE: Self = Self(0);

    /// Default capability set for ad-hoc / untagged user binaries (excludes `PROC_SPAWN` and
    /// `SYS_INSPECT`).
    pub(crate) const DEFAULT_USER: Self = Self(
        Self::NET.0
            | Self::FS_READ.0
            | Self::FS_WRITE.0
            | Self::STORE_READ.0
            | Self::STORE_WRITE.0,
    );

    /// Convenience default for unknown user programs and self-tests (excludes `SYS_INSPECT`).
    pub(crate) const ALL_USER: Self = Self(
        Self::NET.0
            | Self::FS_READ.0
            | Self::FS_WRITE.0
            | Self::STORE_READ.0
            | Self::STORE_WRITE.0
            | Self::PROC_SPAWN.0,
    );

    /// Convenience default for `TrustTier::System` callers using `run_proc_program`.
    pub(crate) const ALL_SYSTEM: Self = Self(Self::ALL_USER.0 | Self::SYS_INSPECT.0);

    #[inline]
    pub(crate) const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub(crate) const fn from_raw(bits: u32) -> Self {
        Self(bits & Self::ALL_SYSTEM.0)
    }

    #[inline]
    pub(crate) const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    #[inline]
    pub(crate) const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[inline]
    pub(crate) const fn without(self, removed: Self) -> Self {
        Self(self.0 & !removed.0)
    }

    /// Formats a compact, deterministic capability summary for the `CAIRN_CAPS` launch property
    /// (e.g. `"net,fs:r,store:r"`, `"net,fs:r,store:rw,proc"`, `"sys"`, or `"none"`).
    pub(crate) fn format_summary(self) -> String {
        let mut parts: Vec<&'static str> = Vec::new();
        if self.contains(Self::NET) {
            parts.push("net");
        }
        match (self.contains(Self::FS_READ), self.contains(Self::FS_WRITE)) {
            (true, true) => parts.push("fs:rw"),
            (true, false) => parts.push("fs:r"),
            (false, true) => parts.push("fs:w"),
            (false, false) => {}
        }
        match (
            self.contains(Self::STORE_READ),
            self.contains(Self::STORE_WRITE),
        ) {
            (true, true) => parts.push("store:rw"),
            (true, false) => parts.push("store:r"),
            (false, true) => parts.push("store:w"),
            (false, false) => {}
        }
        if self.contains(Self::PROC_SPAWN) {
            parts.push("proc");
        }
        if self.contains(Self::SYS_INSPECT) {
            parts.push("sys");
        }
        if parts.is_empty() {
            String::from("none")
        } else {
            parts.join(",")
        }
    }
}

impl core::ops::BitOr for ProcCaps {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitAnd for ProcCaps {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

pub(crate) struct ProcFsEntry {
    pub(crate) name: String,
    pub(crate) is_dir: bool,
    pub(crate) size: u64,
}

pub(crate) struct ProcFsStat {
    pub(crate) exists: bool,
    pub(crate) is_dir: bool,
    pub(crate) size: u64,
}

pub(super) fn fs_list_dir_ext4(
    ext4: &mut Ext4Volume<VirtioBlkDriver>,
    sub: &str,
) -> Result<Vec<ProcFsEntry>, i64> {
    let raw = ext4.list_dir(sub)?;
    let mut entries = Vec::with_capacity(raw.len());
    for e in raw {
        if e.name == "." || e.name == ".." {
            continue;
        }
        let size = if e.is_dir {
            0
        } else {
            ext4.stat_ino(e.ino).map(|s| s.size).unwrap_or(0)
        };
        entries.push(ProcFsEntry {
            name: e.name,
            is_dir: e.is_dir,
            size,
        });
    }
    Ok(entries)
}

pub(super) fn fs_list_dir_fat(
    drv: &mut VirtioBlkDriver,
    vol: &FatVolume,
    path: &str,
    include_ext4_mount: bool,
) -> Result<Vec<ProcFsEntry>, i64> {
    let mut entries = Vec::new();
    vol.list_dir(drv, path, |e| {
        entries.push(ProcFsEntry {
            name: String::from(e.name_str()),
            is_dir: e.is_dir,
            size: e.size as u64,
        });
    })?;
    if (path == "/" || path.is_empty())
        && include_ext4_mount
        && !entries.iter().any(|e| e.name == "ext4")
    {
        entries.push(ProcFsEntry {
            name: String::from("ext4"),
            is_dir: true,
            size: 0,
        });
    }
    Ok(entries)
}

pub(super) fn fs_stat_ext4(
    ext4: &mut Ext4Volume<VirtioBlkDriver>,
    sub: &str,
) -> Result<ProcFsStat, i64> {
    match ext4.stat(sub) {
        Ok(st) => Ok(ProcFsStat {
            exists: true,
            is_dir: st.is_dir,
            size: st.size,
        }),
        Err(e) if e == errno::ERR_INVAL => Ok(ProcFsStat {
            exists: false,
            is_dir: false,
            size: 0,
        }),
        Err(e) => Err(e),
    }
}

pub(super) fn fs_stat_fat(
    drv: &mut VirtioBlkDriver,
    vol: &FatVolume,
    path: &str,
) -> Result<ProcFsStat, i64> {
    match vol.stat(drv, path) {
        Ok(meta) => Ok(ProcFsStat {
            exists: true,
            is_dir: meta.is_dir,
            size: meta.size as u64,
        }),
        Err(e) if e == errno::ERR_INVAL => Ok(ProcFsStat {
            exists: false,
            is_dir: false,
            size: 0,
        }),
        Err(e) => Err(e),
    }
}

#[derive(Clone, Copy)]
pub(crate) struct EscrowGrantReq {
    pub(crate) tag: u32,
    pub(crate) src_cap: CapId,
    pub(crate) rights: u32,
    pub(crate) seq_token: u64,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DomainFaultSnapshot {
    pub(crate) pc: u64,
    pub(crate) far: u64,
    pub(crate) esr: u64,
    pub(crate) sp: u64,
    pub(crate) fp: u64,
    pub(crate) lr: u64,
    pub(crate) backtrace: Vec<u64>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ProcRunResult {
    pub(crate) exit_code: i64,
    pub(crate) faulted: bool,
    pub(crate) timed_out: bool,
    pub(crate) used_proc_ipc: bool,
    pub(crate) domain_id: u32,
    pub(crate) fault_pc: u64,
    pub(crate) fault_far: u64,
    pub(crate) fault_lr: u64,
    pub(crate) load_bias: u64,
}

pub(crate) struct ProcStoreObj {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) sealed: bool,
    pub(crate) tags: Vec<(String, String)>,
}

pub(crate) struct ProcStoreSnap {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) object_count: u64,
}

pub(crate) struct ProcSakInboxEntry {
    pub(crate) req_id: u64,
    pub(crate) dom_id: u32,
    pub(crate) prog_name: String,
    pub(crate) cap_kind: u16,
    pub(crate) scope: u8,
    pub(crate) target: String,
    pub(crate) reason: String,
}

pub(super) fn store_query_objects(
    store: &CairnStore<VirtioBlkDriver>,
    filter: Option<&str>,
) -> Vec<ProcStoreObj> {
    let mut kv_filters: Vec<(&str, &str)> = Vec::new();
    let mut bare_keys: Vec<&str> = Vec::new();
    if let Some(raw) = filter {
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if !k.is_empty() {
                    kv_filters.push((k, v));
                }
            } else if !tok.is_empty() {
                bare_keys.push(tok);
            }
        }
    }
    store
        .query(&kv_filters)
        .into_iter()
        .filter(|m| {
            bare_keys
                .iter()
                .all(|bk| m.name() == Some(*bk) || m.tags.iter().any(|t| t.key == *bk))
        })
        .map(|m| {
            let name = m
                .name()
                .map(String::from)
                .unwrap_or_else(|| format!("#{}", m.id));
            let tags = m.tags.into_iter().map(|t| (t.key, t.val)).collect();
            ProcStoreObj {
                id: m.id,
                name,
                size: m.size,
                sealed: m.sealed,
                tags,
            }
        })
        .collect()
}

pub(super) fn store_tag_object(
    store: &mut CairnStore<VirtioBlkDriver>,
    name: &str,
    key: &str,
    value: Option<&str>,
) -> Result<(), i64> {
    let id = store.find_by_name(name).ok_or(errno::ERR_INVAL)?.id;
    match value {
        Some(v) => store.add_tag(id, key, v),
        None => {
            let meta = store.meta(id)?;
            let vals: Vec<String> = meta
                .tags
                .iter()
                .filter(|t| t.key == key)
                .map(|t| t.val.clone())
                .collect();
            for v in vals {
                store.remove_tag(id, key, &v)?;
            }
            Ok(())
        }
    }
}

pub(crate) trait ProcIo {
    fn write_stdout(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bytes: &[u8],
    ) -> Result<usize, i64>;
    fn read_stdin(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        out: &mut [u8],
    ) -> Result<usize, i64>;
    /// Poll console input for an asynchronous `Ctrl+C` (`0x03`) interrupt without discarding
    /// other buffered keystrokes. Returns `true` when `0x03` was observed and consumed.
    fn poll_ctrl_c(&mut self, _sys: &mut SystemRing, _next_ud: &mut u64) -> bool {
        false
    }
    /// Emit a visible `^C` interrupt notice directly to the active console (bypassing stdout capture).
    fn write_interrupt_notice(&mut self, _sys: &mut SystemRing, _next_ud: &mut u64) {}
    /// Enters/leaves a nested `PROC_SPAWN` child scope so untrusted sub-processes (e.g. build
    /// scripts or compilers invoked by `stone`) never inherit parent `stone`/system store privileges.
    fn push_nested_child_scope(&mut self) {}
    fn pop_nested_child_scope(&mut self) {}
    fn store_get(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<Vec<u8>, i64>;
    fn store_get_chunk(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        offset: usize,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        let data = self.store_get(sys, next_ud, name)?;
        if offset >= data.len() || max_len == 0 {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(max_len).min(data.len());
        Ok(data[offset..end].to_vec())
    }
    fn store_put(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64>;
    fn store_put_chunk(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        data: &[u8],
        append: bool,
    ) -> Result<(), i64> {
        if append {
            let mut cur = self.store_get(sys, next_ud, name).unwrap_or_default();
            cur.extend_from_slice(data);
            self.store_put(sys, next_ud, name, &cur)
        } else {
            self.store_put(sys, next_ud, name, data)
        }
    }
    fn flush_pending_store_put(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Result<(), i64> {
        Ok(())
    }
    fn store_query(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _filter: Option<&str>,
    ) -> Result<Vec<ProcStoreObj>, i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_tag(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
        _key: &str,
        _value: Option<&str>,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_seal(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_delete(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_snap_create(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _label: &str,
    ) -> Result<u64, i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_snap_list(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Result<Vec<ProcStoreSnap>, i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_rollback(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _label: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn fs_read(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, i64>;
    fn fs_read_chunk(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        offset: usize,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        let need = offset.saturating_add(max_len);
        let data = self.fs_read(sys, next_ud, path, need)?;
        if offset >= data.len() || max_len == 0 {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(max_len).min(data.len());
        Ok(data[offset..end].to_vec())
    }
    fn fs_write(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64>;
    fn fs_list_dir(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _path: &str,
    ) -> Result<Vec<ProcFsEntry>, i64> {
        Err(errno::ERR_NOSYS)
    }
    fn fs_mkdir(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _path: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn fs_remove(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _path: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn fs_stat(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _path: &str,
    ) -> Result<ProcFsStat, i64> {
        Err(errno::ERR_NOSYS)
    }
    fn proc_spawn(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
        _args: &[String],
        _env: &[(String, String)],
        _parent_caps: ProcCaps,
    ) -> Result<(i32, Vec<u8>), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn list_domains(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Result<Vec<cairn_svc::proc::ProcDomainRecord>, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn revoke_domain(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _cap_id: CapId,
    ) -> Result<u64, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn post_lifecycle_event(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _cap_id: CapId,
        _event: cairn_svc::LifecycleEvent,
    ) -> Result<u32, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_dns_resolve(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _hostname: &str,
    ) -> Result<[u8; 4], i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_connect(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _ip: [u8; 4],
        _port: u16,
    ) -> Result<u32, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_listen(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _port: u16,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_accept(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _port: u16,
        _max_polls: u32,
    ) -> Result<(u32, [u8; 4], u16), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_send(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _conn_id: u32,
        _data: &[u8],
    ) -> Result<usize, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_recv(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _conn_id: u32,
        _max_polls: u32,
        _out: &mut [u8],
    ) -> Result<usize, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_close(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _conn_id: u32,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_udp_send(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _dst_ip: [u8; 4],
        _dst_port: u16,
        _src_port: u16,
        _data: &[u8],
    ) -> Result<usize, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_udp_recv(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _local_port: u16,
        _out: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Optional: attach a direct 32 KiB client ring on `net-svc` for a spawned child domain.
    /// Returns `Some((client_endpoint_cap, net_client_slot))` when `net-svc` is active and a slot is free.
    fn attach_direct_net_client(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Option<(CapId, u32)> {
        None
    }

    /// Detach a direct `net-svc` client slot after child teardown.
    fn detach_direct_net_client(&mut self, _sys: &mut SystemRing, _slot: u32) {}

    /// Audit hook invoked whenever a child program is denied a `cairn.proc.v1` operation
    /// because it lacks the required [`ProcCaps`] bit.
    fn on_cap_denied(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _opcode: u16,
        _required: ProcCaps,
    ) {
    }

    /// Optional human-readable program name used to tag the child domain's kernel debug
    /// name (`OP_DOMAIN_SET_NAME`) before its primary VCore starts.
    fn prog_name(&self) -> Option<&str> {
        None
    }

    /// Post-mortem hook invoked when a running child program transitions to `FAULTED`,
    /// before its domain capability is revoked.
    #[allow(clippy::too_many_arguments)]
    fn on_domain_fault(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _dom_cap: CapId,
        _dom_id: u32,
        _fault: &DomainFaultSnapshot,
        _load_bias: u64,
        _symbols: &cairn_svc::crash::CrashSymbols,
        _flight_tail: &[u8],
    ) {
    }

    /// Privileged SAK admin hook: triggers `CAIRN TOPPLED` (`mode = 0` Ring-0, `1` init panic).
    fn debug_topple(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _mode: u32,
    ) -> Result<(), i64> {
        Err(errno::ERR_PERM)
    }

    fn perm_request(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _cap_kind: u16,
        _scope: u8,
        _target: &str,
        _reason: &str,
        _binary_sha256: &[u8; 32],
    ) -> Result<(u64, u8), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn perm_poll(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _req_id: u64,
    ) -> Result<(u8, u8), i64> {
        Err(errno::ERR_NOSYS)
    }

    /// Privileged SAK admin hook (`TrustTier::System` + `SYS_INSPECT` only): lists pending
    /// SAK Inbox capability requests.
    fn sak_inbox_list(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Result<Vec<ProcSakInboxEntry>, i64> {
        Err(errno::ERR_PERM)
    }

    /// Privileged SAK admin hook (`TrustTier::System` + `SYS_INSPECT` only): approves or denies
    /// a pending SAK Inbox capability request.
    fn sak_inbox_decide(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _req_id: u64,
        _approve: bool,
        _scope: u8,
    ) -> Result<(), i64> {
        Err(errno::ERR_PERM)
    }

    /// Privileged system power-off hook (`TrustTier::System` + `SYS_INSPECT` only).
    fn system_shutdown(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _exit_code: u32,
    ) -> Result<(), i64> {
        Err(errno::ERR_PERM)
    }
}
