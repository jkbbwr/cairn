//! Unit tests for `cairn-sh` command execution, pipelines, storage, networking, env, and privileges.

use alloc::collections::VecDeque;
use alloc::string::ToString;
use alloc::vec;

use cairn_abi::{CapId, FlightRecord, TrustTier, cap_rights, errno, flight_event, iommu_kind};

use crate::editor::LineEditor;
use crate::{
    ShellCapEntry, ShellDomainEntry, ShellFsEntry, ShellKmsgEntry, ShellNetInfo, ShellPciDev,
    ShellStoreObj, ShellStoreSnap, ShellSysInfo, ShellSystemTelemetry, ShellTapSnapshot,
};

use super::store_cmds::{TagEdit, parse_tag_edit_token};
use super::*;

#[derive(Clone)]
struct MockStoreEntry {
    id: u64,
    name: String,
    generation: u64,
    sealed: bool,
    tags: Vec<(String, String)>,
    data: Vec<u8>,
}

#[derive(Clone)]
struct MockSnap {
    name: String,
    txg: u64,
    entries: Vec<MockStoreEntry>,
}

struct MockHost {
    rx: VecDeque<u8>,
    tx: String,
    now_ns: u64,
    domains: Vec<ShellDomainEntry>,
    caps: Vec<ShellCapEntry>,
    records: Vec<FlightRecord>,
    spawned: Vec<(String, Option<String>, TrustTier, u64)>,
    spawned_env: Vec<Vec<(String, String)>>,
    revoked: Vec<CapId>,
    deny_revoke: bool,
    boot_tree: Option<String>,
    store: Vec<MockStoreEntry>,
    snaps: Vec<MockSnap>,
    next_obj_id: u64,
    txg: u64,
    ext4_dirs: Vec<String>,
    ext4_files: Vec<(String, Vec<u8>)>,
    ping_calls: Vec<([u8; 4], u16)>,
    http_calls: Vec<([u8; 4], u16, String, String)>,
    https_opts_calls: Vec<([u8; 4], u16, String, String, bool)>,
    sntp_calls: Vec<[u8; 4]>,
    sntp_result: Option<Result<u64, i64>>,
    revoke_domain_calls: Vec<u32>,
    lifecycle_calls: Vec<(CapId, crate::ShellLifecycleEvent)>,
    fail_lifecycle_nosys: bool,
    fail_ping_seq: Option<u16>,
    telemetry_frames: VecDeque<ShellSystemTelemetry>,
    auto_quit_top_after_waits: usize,
    wait_calls: usize,
    kmsg_entries: Vec<ShellKmsgEntry>,
    kmsg_dropped: u64,
    service_logs: Vec<(String, Vec<String>)>,
    log_calls: Vec<(String, usize)>,
    exec_calls: Vec<(String, Vec<String>)>,
    exec_props: Vec<Vec<(String, String)>>,
    fs_ls_calls: Vec<String>,
    wait_domain_calls: Vec<CapId>,
    wait_domain_result: Option<Result<i32, i64>>,
    mounts: Vec<(String, String, String, String)>,
    mount_perm_err: bool,
    audit_calls: Vec<String>,
    time_tz_calls: Vec<(String, i32)>,
    session_calls: Vec<String>,
    dns_hosts: Vec<(String, [u8; 4])>,
    dns_flushed: usize,
    dev_calls: Vec<String>,
    crash_calls: Vec<String>,
    vouch_reqs: Vec<(String, Vec<String>, u8, String)>,
    vouch_poll_queue: VecDeque<(u8, u8)>,
    vouch_cancels: Vec<u64>,
}

impl MockHost {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: String::new(),
            now_ns: 12_345_000_000, // 12.345s
            domains: vec![
                ShellDomainEntry {
                    alias: "init".into(),
                    cap_id: 0,
                    domain_id: 1,
                    trust_tier: TrustTier::System,
                    state: 0,
                    ring_enters: 420,
                    sqes_processed: 1337,
                    faults_inline: 4,
                    faults_pager: 1,
                    quota_used: 512 * 1024,
                    quota_limit: 16 * 1024 * 1024,
                    tap_active: false,
                },
                ShellDomainEntry {
                    alias: "blk".into(),
                    cap_id: 7,
                    domain_id: 2,
                    trust_tier: TrustTier::User,
                    state: 1,
                    ring_enters: 88,
                    sqes_processed: 256,
                    faults_inline: 2,
                    faults_pager: 0,
                    quota_used: 256 * 1024,
                    quota_limit: 4 * 1024 * 1024,
                    tap_active: true,
                },
            ],
            caps: vec![
                ShellCapEntry {
                    slot: 0,
                    kind_tag: 1, // Domain
                    rights: cap_rights::ALL,
                    cdt_node: 1,
                    object_id: 1,
                    revoking: false,
                },
                ShellCapEntry {
                    slot: 7,
                    kind_tag: 1, // Domain
                    rights: cap_rights::READ | cap_rights::INSPECT | cap_rights::REVOKE,
                    cdt_node: 9,
                    object_id: 2,
                    revoking: false,
                },
            ],
            records: vec![
                FlightRecord {
                    timestamp_ns: 1_500_000,
                    event_kind: flight_event::RING_ENTER,
                    domain_id: 1,
                    aux32: 0x03,
                    arg0: 1,
                    arg1: 0,
                },
                FlightRecord {
                    timestamp_ns: 2_250_000,
                    event_kind: flight_event::IOMMU_OP,
                    domain_id: 2,
                    aux32: 1,
                    arg0: 0x4000_0000,
                    arg1: 4096,
                },
            ],
            spawned: Vec::new(),
            spawned_env: Vec::new(),
            revoked: Vec::new(),
            deny_revoke: false,
            boot_tree: None,
            store: Vec::new(),
            snaps: Vec::new(),
            next_obj_id: 1,
            txg: 1,
            ext4_dirs: vec!["/ext4".into()],
            ext4_files: Vec::new(),
            ping_calls: Vec::new(),
            http_calls: Vec::new(),
            https_opts_calls: Vec::new(),
            sntp_calls: Vec::new(),
            sntp_result: Some(Ok(1_798_270_123)),
            revoke_domain_calls: Vec::new(),
            lifecycle_calls: Vec::new(),
            fail_lifecycle_nosys: false,
            fail_ping_seq: None,
            telemetry_frames: VecDeque::new(),
            auto_quit_top_after_waits: 0,
            wait_calls: 0,
            kmsg_entries: Vec::new(),
            kmsg_dropped: 0,
            service_logs: Vec::new(),
            log_calls: Vec::new(),
            exec_calls: Vec::new(),
            exec_props: Vec::new(),
            fs_ls_calls: Vec::new(),
            wait_domain_calls: Vec::new(),
            wait_domain_result: None,
            mounts: vec![
                ("/tmp".into(), "none".into(), "tmpfs".into(), "rw".into()),
                ("/ext4".into(), "virtio-blk0".into(), "ext4".into(), "rw".into()),
            ],
            mount_perm_err: false,
            audit_calls: Vec::new(),
            time_tz_calls: Vec::new(),
            session_calls: Vec::new(),
            dns_hosts: vec![("cairn.local".into(), [10, 0, 2, 15])],
            dns_flushed: 0,
            dev_calls: Vec::new(),
            crash_calls: Vec::new(),
            vouch_reqs: Vec::new(),
            vouch_poll_queue: VecDeque::new(),
            vouch_cancels: Vec::new(),
        }
    }

    fn take_out(&mut self) -> String {
        core::mem::take(&mut self.tx)
    }
}

impl ShellHost for MockHost {
    fn read_byte(&mut self) -> Option<u8> {
        self.rx.pop_front()
    }

    fn write_str(&mut self, s: &str) {
        const MAX_TX_BYTES: usize = 4 * 1024 * 1024;
        assert!(
            self.tx.len().saturating_add(s.len()) <= MAX_TX_BYTES,
            "MockHost tx exceeded {MAX_TX_BYTES} bytes — runaway output loop in test"
        );
        self.tx.push_str(s);
    }

    fn wait_for_input_or_timeout(&mut self, timeout_ms: u64) {
        const MAX_WAITS: usize = 10_000;
        self.wait_calls += 1;
        assert!(
            self.wait_calls <= MAX_WAITS,
            "MockHost wait_for_input_or_timeout exceeded {MAX_WAITS} calls — infinite loop in test"
        );
        self.now_ns += timeout_ms * 1_000_000;
        // Only count top's frame-refresh waits (>= 100 ms), not short VT100 probe polls.
        if timeout_ms >= 100 && self.auto_quit_top_after_waits > 0 {
            self.auto_quit_top_after_waits -= 1;
            if self.auto_quit_top_after_waits == 0 {
                self.rx.push_back(b'q');
            }
        }
    }

    fn monotonic_ns(&mut self) -> u64 {
        self.now_ns
    }

    fn sys_info(&mut self) -> ShellSysInfo {
        ShellSysInfo {
            online_cpus: 4,
            total_frames: 65_536, // 256 MiB
            free_frames: 60_000,
            sqpoll_serviced: 9001,
            iommu_kind: iommu_kind::ARM_SMMUV3,
            arch_name: "aarch64",
        }
    }

    fn pci_devices(&mut self) -> Vec<ShellPciDev> {
        vec![ShellPciDev {
            idx: 0,
            bus: 0,
            dev: 2,
            func: 0,
            vendor_id: 0x1af4,
            device_id: 0x1042,
            class: 0x01,
            subclass: 0x00,
            irq_line: 36,
            bar0: 0x1000_0000,
            bar0_size: 16 * 1024,
            has_virtio_caps: true,
        }]
    }

    fn list_domains(&mut self) -> Vec<ShellDomainEntry> {
        self.domains.clone()
    }

    fn inspect_caps(&mut self, _target_cap: CapId) -> Result<Vec<ShellCapEntry>, i64> {
        Ok(self.caps.clone())
    }

    fn read_flight_records(
        &mut self,
        _target_cap: CapId,
    ) -> Result<(Vec<FlightRecord>, u64), i64> {
        Ok((self.records.clone(), 42))
    }

    fn tap_snapshot(&mut self, endpoint_cap: CapId) -> Result<ShellTapSnapshot, i64> {
        Ok(ShellTapSnapshot {
            endpoint_cap,
            upstream_sq_tail: 10,
            upstream_sq_head: 9,
            upstream_cq_tail: 8,
            upstream_cq_head: 8,
            downstream_sq_tail: 10,
            downstream_sq_head: 10,
            downstream_cq_tail: 9,
            downstream_cq_head: 8,
            slab_preview: b"CAIRN-IPC-PING\x00\x01".to_vec(),
        })
    }

    fn list_initrd(&mut self) -> Vec<(String, usize)> {
        vec![
            ("ping.elf".into(), 32_768),
            ("virtio-blk.elf".into(), 65_536),
            ("broker-svc".into(), 49_152),
            ("tty-svc".into(), 53_248),
            ("term".into(), 81_920),
            ("linux-emu".into(), 98_304),
        ]
    }

    fn spawn_from_initrd(
        &mut self,
        elf_name: &str,
        alias: Option<&str>,
        tier: TrustTier,
        quota_bytes: u64,
    ) -> Result<(String, CapId, u32), i64> {
        self.spawn_from_initrd_with_env(elf_name, alias, tier, quota_bytes, &[])
    }

    fn spawn_from_initrd_with_env(
        &mut self,
        elf_name: &str,
        alias: Option<&str>,
        tier: TrustTier,
        quota_bytes: u64,
        launch_env: &[(&str, &str)],
    ) -> Result<(String, CapId, u32), i64> {
        let assigned = alias.unwrap_or("ping0").to_string();
        self.spawned.push((
            elf_name.to_string(),
            alias.map(str::to_string),
            tier,
            quota_bytes,
        ));
        self.spawned_env.push(
            launch_env
                .iter()
                .map(|&(k, v)| (String::from(k), String::from(v)))
                .collect(),
        );
        Ok((assigned, CapId(12), 5))
    }

    fn revoke_cap(&mut self, cap_id: CapId) -> Result<u64, i64> {
        if self.deny_revoke {
            return Err(errno::ERR_PERM);
        }
        self.revoked.push(cap_id);
        Ok(3)
    }

    fn revoke_domain(&mut self, domain_id: u32) -> Result<u64, i64> {
        self.revoke_domain_calls.push(domain_id);
        let cap_id = self
            .domains
            .iter()
            .find(|d| d.domain_id == domain_id)
            .map(|d| CapId(d.cap_id))
            .ok_or(errno::ERR_BADCAP)?;
        self.revoke_cap(cap_id)
    }

    fn send_lifecycle_event(
        &mut self,
        cap_id: CapId,
        event: crate::ShellLifecycleEvent,
    ) -> Result<u32, i64> {
        if self.fail_lifecycle_nosys {
            return Err(errno::ERR_NOSYS);
        }
        self.lifecycle_calls.push((cap_id, event));
        Ok(self.lifecycle_calls.len() as u32)
    }

    fn blk_info(&mut self) -> Result<(u64, u32, String), i64> {
        Ok((131_072, iommu_kind::ARM_SMMUV3, "FAT32 (CAIRN_BOOT)".into()))
    }

    fn blk_read_sector(&mut self, _lba: u64) -> Result<[u8; 512], i64> {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(b"CAIR");
        buf[510] = 0x55;
        buf[511] = 0xaa;
        Ok(buf)
    }

    fn fs_ls(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64> {
        self.fs_ls_calls.push(path.into());
        if path.starts_with("/ext4") {
            let norm = path.trim_end_matches('/');
            if !self.ext4_dirs.iter().any(|d| d == norm) {
                return Err(errno::ERR_INVAL);
            }
            let prefix = format!("{norm}/");
            let mut entries = Vec::new();
            for d in &self.ext4_dirs {
                if let Some(rest) = d.strip_prefix(&prefix) {
                    if !rest.is_empty() && !rest.contains('/') {
                        entries.push(ShellFsEntry {
                            name: rest.into(),
                            size: 0,
                            is_dir: true,
                        });
                    }
                }
            }
            for (f, data) in &self.ext4_files {
                if let Some(rest) = f.strip_prefix(&prefix) {
                    if !rest.is_empty() && !rest.contains('/') {
                        entries.push(ShellFsEntry {
                            name: rest.into(),
                            size: data.len() as u32,
                            is_dir: false,
                        });
                    }
                }
            }
            return Ok(entries);
        }
        Ok(vec![
            ShellFsEntry {
                name: "boot".into(),
                size: 0,
                is_dir: true,
            },
            ShellFsEntry {
                name: "README.TXT".into(),
                size: 18,
                is_dir: false,
            },
        ])
    }

    fn fs_cat(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
        if path.starts_with("/ext4") {
            if let Some((_, data)) = self.ext4_files.iter().find(|(p, _)| p == path) {
                return Ok(data[..data.len().min(max_bytes)].to_vec());
            }
            return Err(errno::ERR_INVAL);
        }
        if path == "/README.TXT" {
            let data = b"Hello from Cairn!\n";
            Ok(data[..data.len().min(max_bytes)].to_vec())
        } else {
            Err(errno::ERR_INVAL)
        }
    }

    fn boot_tree_source(&mut self) -> Option<String> {
        self.boot_tree.clone()
    }

    fn store_query(&mut self, filters: &[(&str, &str)]) -> Result<Vec<ShellStoreObj>, i64> {
        let mut out = Vec::new();
        for e in &self.store {
            let matches = filters
                .iter()
                .all(|(fk, fv)| e.tags.iter().any(|(k, v)| k == fk && v == fv));
            if matches {
                out.push(ShellStoreObj {
                    id: e.id,
                    name: e.name.clone(),
                    size: e.data.len() as u64,
                    generation: e.generation,
                    sealed: e.sealed,
                    tags: e.tags.clone(),
                });
            }
        }
        Ok(out)
    }

    fn store_put(
        &mut self,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        self.txg += 1;
        let owned_tags: Vec<(String, String)> = tags
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        if let Some(existing) = self.store.iter_mut().find(|e| e.name == name) {
            if existing.sealed {
                return Err(errno::ERR_PERM);
            }
            existing.generation += 1;
            existing.tags = owned_tags;
            existing.data = data.to_vec();
            return Ok(existing.id);
        }
        let id = self.next_obj_id;
        self.next_obj_id += 1;
        self.store.push(MockStoreEntry {
            id,
            name: name.into(),
            generation: 1,
            sealed: false,
            tags: owned_tags,
            data: data.to_vec(),
        });
        Ok(id)
    }

    fn store_append(&mut self, name: &str, data: &[u8]) -> Result<(), i64> {
        let Some(entry) = self.store.iter_mut().find(|e| e.name == name) else {
            return Err(errno::ERR_INVAL);
        };
        if entry.sealed {
            return Err(errno::ERR_PERM);
        }
        self.txg += 1;
        entry.generation += 1;
        entry.data.extend_from_slice(data);
        Ok(())
    }

    fn store_get(&mut self, name: &str) -> Result<Vec<u8>, i64> {
        self.store
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.data.clone())
            .ok_or(errno::ERR_INVAL)
    }

    fn store_get_by_id(&mut self, id: u64) -> Result<Vec<u8>, i64> {
        self.store
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.data.clone())
            .ok_or(errno::ERR_INVAL)
    }

    fn store_tag_edit(
        &mut self,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>, i64> {
        let Some(entry) = self.store.iter_mut().find(|e| e.name == name) else {
            return Err(errno::ERR_INVAL);
        };
        if entry.sealed {
            return Err(errno::ERR_PERM);
        }
        for (rk, rv) in remove {
            if rv.is_empty() {
                entry
                    .tags
                    .retain(|(k, v)| !(k == rk || (k == "tag" && v == rk)));
            } else {
                entry.tags.retain(|(k, v)| !(k == rk && v == rv));
            }
        }
        for (ak, av) in add {
            if *ak == "tag" {
                if !entry.tags.iter().any(|(k, v)| k == "tag" && v == av) {
                    entry.tags.push(((*ak).into(), (*av).into()));
                }
            } else if let Some(slot) = entry.tags.iter_mut().find(|(k, _)| k == ak) {
                slot.1 = (*av).into();
            } else {
                entry.tags.push(((*ak).into(), (*av).into()));
            }
        }
        entry.generation += 1;
        Ok(entry.tags.clone())
    }

    fn store_seal(&mut self, name: &str) -> Result<(), i64> {
        let Some(entry) = self.store.iter_mut().find(|e| e.name == name) else {
            return Err(errno::ERR_INVAL);
        };
        entry.sealed = true;
        Ok(())
    }

    fn store_unseal(&mut self, name: &str) -> Result<(), i64> {
        let Some(entry) = self.store.iter_mut().find(|e| e.name == name) else {
            return Err(errno::ERR_INVAL);
        };
        entry.sealed = false;
        entry.generation += 1;
        Ok(())
    }

    fn store_delete(&mut self, name: &str) -> Result<(), i64> {
        let Some(idx) = self.store.iter().position(|e| e.name == name) else {
            return Err(errno::ERR_INVAL);
        };
        if self.store[idx].sealed {
            return Err(errno::ERR_PERM);
        }
        self.store.remove(idx);
        self.txg += 1;
        Ok(())
    }

    fn store_snap_create(&mut self, name: &str) -> Result<u64, i64> {
        self.txg += 1;
        self.snaps.retain(|s| s.name != name);
        self.snaps.push(MockSnap {
            name: name.into(),
            txg: self.txg,
            entries: self.store.clone(),
        });
        Ok(self.txg)
    }

    fn store_snap_list(&mut self) -> Result<Vec<ShellStoreSnap>, i64> {
        Ok(self
            .snaps
            .iter()
            .map(|s| ShellStoreSnap {
                name: s.name.clone(),
                txg: s.txg,
                object_count: s.entries.len(),
            })
            .collect())
    }

    fn store_rollback(&mut self, name: &str) -> Result<(), i64> {
        let Some(snap) = self.snaps.iter().find(|s| s.name == name).cloned() else {
            return Err(errno::ERR_INVAL);
        };
        self.store = snap.entries;
        self.txg += 1;
        Ok(())
    }

    fn ext4_mkdir(&mut self, path: &str) -> Result<(), i64> {
        let norm = path.trim_end_matches('/');
        if !norm.starts_with("/ext4/") {
            return Err(errno::ERR_INVAL);
        }
        if !self.ext4_dirs.iter().any(|d| d == norm) {
            self.ext4_dirs.push(norm.into());
        }
        Ok(())
    }

    fn ext4_write(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        if !path.starts_with("/ext4/") {
            return Err(errno::ERR_INVAL);
        }
        if let Some(slot) = self.ext4_files.iter_mut().find(|(p, _)| p == path) {
            slot.1 = data.to_vec();
        } else {
            self.ext4_files.push((path.into(), data.to_vec()));
        }
        Ok(())
    }

    fn ext4_rm(&mut self, path: &str) -> Result<(), i64> {
        let norm = path.trim_end_matches('/');
        if let Some(idx) = self.ext4_files.iter().position(|(p, _)| p == norm) {
            self.ext4_files.remove(idx);
            return Ok(());
        }
        if let Some(idx) = self.ext4_dirs.iter().position(|d| d == norm && d != "/ext4") {
            self.ext4_dirs.remove(idx);
            return Ok(());
        }
        Err(errno::ERR_INVAL)
    }

    fn fs_list_mounts(&mut self) -> Result<String, i64> {
        let mut out = String::from("TARGET  SOURCE       FS     RIGHTS\n");
        for (target, source, fs_kind, rights) in &self.mounts {
            out.push_str(&format!("{target:<7} {source:<12} {fs_kind:<6} {rights}\n"));
        }
        Ok(out)
    }

    fn fs_mount(
        &mut self,
        target: &str,
        source: &str,
        fs_kind: &str,
        rights: &str,
    ) -> Result<String, i64> {
        if self.mount_perm_err {
            return Err(errno::ERR_PERM);
        }
        self.mounts.push((
            target.into(),
            source.into(),
            fs_kind.into(),
            rights.into(),
        ));
        Ok(format!("mounted {target} from {source} ({fs_kind}, {rights})"))
    }

    fn fs_umount(&mut self, target: &str) -> Result<(), i64> {
        if self.mount_perm_err {
            return Err(errno::ERR_PERM);
        }
        let before = self.mounts.len();
        self.mounts.retain(|(t, _, _, _)| t != target);
        if self.mounts.len() == before {
            return Err(errno::ERR_INVAL);
        }
        Ok(())
    }

    fn audit_verify(&mut self) -> Result<String, i64> {
        self.audit_calls.push("verify".into());
        Ok("audit chain OK: 42 records verified (sha256=deadbeef)".into())
    }

    fn audit_tail(&mut self, limit: usize) -> Result<String, i64> {
        self.audit_calls.push(format!("tail:{limit}"));
        Ok(format!("[audit] showing last {limit} record(s)"))
    }

    fn audit_rotate(&mut self) -> Result<String, i64> {
        self.audit_calls.push("rotate".into());
        Ok("audit segment rotated -> seq=2".into())
    }

    fn time_status(&mut self) -> Result<String, i64> {
        Ok("time-svc: offset=+12us slew=0.0ppm tz=UTC (0s)".into())
    }

    fn time_set_tz(&mut self, tz_name: &str, offset_secs: i32) -> Result<String, i64> {
        self.time_tz_calls.push((tz_name.into(), offset_secs));
        Ok(format!("timezone set to {tz_name} ({offset_secs:+}s)"))
    }

    fn session_list(&mut self) -> Result<String, i64> {
        self.session_calls.push("list".into());
        Ok("SID  PRINCIPAL  SPACE    STATE\n#1   alice      default  ACTIVE".into())
    }

    fn session_who(&mut self) -> Result<String, i64> {
        self.session_calls.push("who".into());
        Ok("principal=alice sid=#1 space=default state=ACTIVE".into())
    }

    fn session_lock(&mut self) -> Result<String, i64> {
        self.session_calls.push("lock".into());
        Ok("session #1 locked".into())
    }

    fn session_set_space(&mut self, space: &str) -> Result<String, i64> {
        self.session_calls.push(format!("space:{space}"));
        Ok(format!("session space set to {space}"))
    }

    fn dns_stats(&mut self) -> Result<String, i64> {
        Ok(format!(
            "dns-svc: hits=12 misses=3 cached=4 flushes={}",
            self.dns_flushed
        ))
    }

    fn dns_hosts(&mut self) -> Result<String, i64> {
        let mut out = String::new();
        for (h, ip) in &self.dns_hosts {
            out.push_str(&format!("{}.{}.{}.{}  {h}\n", ip[0], ip[1], ip[2], ip[3]));
        }
        Ok(out)
    }

    fn dns_add_host(&mut self, hostname: &str, ip: [u8; 4]) -> Result<String, i64> {
        self.dns_hosts.retain(|(h, _)| h != hostname);
        self.dns_hosts.push((hostname.into(), ip));
        Ok(format!(
            "added host {hostname} -> {}.{}.{}.{}",
            ip[0], ip[1], ip[2], ip[3]
        ))
    }

    fn dns_flush(&mut self) -> Result<String, i64> {
        self.dns_flushed += 1;
        Ok("dns cache flushed".into())
    }

    fn dev_list(&mut self) -> Result<String, i64> {
        self.dev_calls.push("list".into());
        Ok("BUS   ADDR      DRIVER      STATUS\npci   00:02.0   blk-svc     BOUND".into())
    }

    fn dev_events(&mut self) -> Result<String, i64> {
        self.dev_calls.push("events".into());
        Ok("seq=1 ATTACH pci:00:02.0 virtio-blk".into())
    }

    fn dev_power(&mut self) -> Result<String, i64> {
        self.dev_calls.push("power".into());
        Ok("power: AC online | temp=42C | state=S0".into())
    }

    fn crash_list(&mut self) -> Result<String, i64> {
        self.crash_calls.push("list".into());
        Ok("ID   DOMAIN       REL_PC      FAULT\n#3   fault-probe  +0x0012a4   PAGE_FAULT".into())
    }

    fn crash_show(&mut self, crash_id: u64) -> Result<String, i64> {
        self.crash_calls.push(format!("show:{crash_id}"));
        Ok(format!(
            "crash #{crash_id}: domain=fault-probe rel_pc=+0x0012a4 fault=PAGE_FAULT"
        ))
    }

    fn crash_clear(&mut self) -> Result<String, i64> {
        self.crash_calls.push("clear".into());
        Ok("cleared 1 crash dump(s)".into())
    }

    fn vouch_request(
        &mut self,
        prog: &str,
        args: &[&str],
        scope: u8,
        extra_caps: &str,
    ) -> Result<(u64, u8, String), i64> {
        self.vouch_reqs.push((
            prog.into(),
            args.iter().map(|s| (*s).into()).collect(),
            scope,
            extra_caps.into(),
        ));
        if prog == "no-such-binary" {
            return Err(errno::ERR_INVAL);
        }
        let caps = if extra_caps.is_empty() {
            String::from("sys")
        } else {
            String::from(extra_caps)
        };
        Ok((7, 0, caps))
    }

    fn vouch_poll(&mut self, _req_id: u64) -> Result<(u8, u8), i64> {
        Ok(self.vouch_poll_queue.pop_front().unwrap_or((1, 1)))
    }

    fn vouch_cancel(&mut self, req_id: u64) {
        self.vouch_cancels.push(req_id);
    }

    fn net_info(&mut self) -> Result<ShellNetInfo, i64> {
        Ok(ShellNetInfo {
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            ip: [10, 0, 2, 15],
            mask: [255, 255, 255, 0],
            gateway: [10, 0, 2, 2],
            iommu_kind: iommu_kind::ARM_SMMUV3,
        })
    }

    fn net_ping(&mut self, dst_ip: [u8; 4], seq: u16) -> Result<u64, i64> {
        self.ping_calls.push((dst_ip, seq));
        if self.fail_ping_seq == Some(seq) {
            return Err(errno::ERR_TIMEOUT);
        }
        Ok(250 + u64::from(seq) * 10)
    }

    fn net_http_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        self.http_calls
            .push((dst_ip, port, host_hdr.into(), path.into()));
        if path == "/missing" {
            return Err(errno::ERR_INVAL);
        }
        Ok(format!("HTTP/1.0 200 OK\r\n\r\nHello from {host_hdr}{path}").into_bytes())
    }

    fn net_dns_resolve(&mut self, hostname: &str) -> Result<[u8; 4], i64> {
        match hostname {
            "example.com" => Ok([93, 184, 216, 34]),
            "cairn.local" => Ok([10, 0, 2, 2]),
            "pool.ntp.org" => Ok([162, 159, 200, 123]),
            "time.cloudflare.com" => Ok([162, 159, 200, 1]),
            _ => Err(errno::ERR_INVAL),
        }
    }

    fn net_https_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        self.http_calls
            .push((dst_ip, port, host_hdr.into(), path.into()));
        Ok(format!("HTTP/1.1 200 OK\r\n\r\nTLS13 from {host_hdr}{path}").into_bytes())
    }

    fn net_https_get_with_opts(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
        insecure: bool,
    ) -> Result<Vec<u8>, i64> {
        self.https_opts_calls
            .push((dst_ip, port, host_hdr.into(), path.into(), insecure));
        self.net_https_get(dst_ip, port, host_hdr, path)
    }

    fn net_sntp_sync(&mut self, server_ip: [u8; 4]) -> Result<u64, i64> {
        self.sntp_calls.push(server_ip);
        self.sntp_result.unwrap_or(Err(errno::ERR_NOSYS))
    }

    fn describe_service(&mut self, target: &str) -> Result<String, i64> {
        match target {
            "blk" | "@7" => Ok(
                "service=virtio-blk v1\nops: BLK_INFO, BLK_READ, SVC_OP_DESCRIBE\n".into(),
            ),
            "init" | "@0" => Ok("service=init v1\nops: SVC_OP_DESCRIBE\n".into()),
            _ => Err(errno::ERR_BADCAP),
        }
    }

    fn system_telemetry(&mut self) -> Option<ShellSystemTelemetry> {
        self.telemetry_frames.pop_front()
    }

    fn read_kmsg(&mut self) -> Result<(Vec<ShellKmsgEntry>, u64), i64> {
        Ok((self.kmsg_entries.clone(), self.kmsg_dropped))
    }

    fn read_service_logs(&mut self, service: &str, max_lines: usize) -> Result<Vec<String>, i64> {
        self.log_calls.push((service.into(), max_lines));
        if let Some((_, lines)) = self.service_logs.iter().find(|(s, _)| s == service) {
            let start = lines.len().saturating_sub(max_lines);
            Ok(lines[start..].to_vec())
        } else {
            Err(errno::ERR_INVAL)
        }
    }

    fn exec_program(&mut self, name: &str, args: &[&str]) -> Result<Option<i64>, i64> {
        self.exec_program_with_props(name, args, &[])
    }

    fn exec_program_with_props(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
    ) -> Result<Option<i64>, i64> {
        let mut buf = String::new();
        let res = self.exec_program_capture(name, args, props, &mut buf);
        if !buf.is_empty() {
            self.write_str(&buf);
        }
        res
    }

    fn exec_program_capture(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
        captured_out: &mut String,
    ) -> Result<Option<i64>, i64> {
        self.exec_calls
            .push((name.into(), args.iter().map(|s| (*s).into()).collect()));
        self.exec_props.push(
            props
                .iter()
                .map(|&(k, v)| (String::from(k), String::from(v)))
                .collect(),
        );
        match name {
            "smp-probe" | "smp-probe.elf" => {
                captured_out.push_str("smp-probe: 4 CPUs online OK\n");
                Ok(Some(0))
            }
            "dmesg" | "dmesg.elf" => {
                captured_out.push_str(
                    "[  12.4ms] [HW   ] ecam=0x4010000000\n[  25.0ms] [IOMMU] smmuv3 active\n",
                );
                Ok(Some(0))
            }
            "lspci" | "lspci.elf" => {
                captured_out.push_str("00:02.0 1af4:1042 [VirtIO]\n");
                Ok(Some(0))
            }
            "top" | "top.elf" => {
                captured_out.push_str("cairn top: blk init\n");
                Ok(Some(0))
            }
            "fault-probe" => Ok(Some(139)),
            "broken-elf" => Err(errno::ERR_NOMEM),
            "edit" => Ok(Some(0)),
            _ => Ok(None),
        }
    }

    fn wait_domain(&mut self, cap_id: CapId) -> Result<i32, i64> {
        self.wait_domain_calls.push(cap_id);
        self.wait_domain_result.unwrap_or(Ok(0))
    }

    fn inspect_domain_env(&mut self, target: &str) -> Result<Vec<(String, String)>, i64> {
        match target {
            "blk" | "@7" => Ok(vec![("LOG".into(), "info".into())]),
            _ => Err(errno::ERR_PERM),
        }
    }

    fn wall_clock_unix_secs(&mut self) -> Option<u64> {
        Some(1_798_270_000) // 2026-12-26 07:26:40 UTC
    }

    fn random_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        for (i, b) in dst.iter_mut().enumerate() {
            *b = (0xA0u8).wrapping_add(i as u8);
        }
        Ok(dst.len())
    }

    fn run_self_tests(&mut self) -> (u32, u32, u32) {
        (19, 0, 1)
    }

    fn shutdown(&mut self, exit_code: u32) -> ! {
        panic!("mock shutdown({exit_code})")
    }
}

#[test]
fn commands_sysinfo_ps_caps_trace_tap_lspci_iommu() {
    let mut host = MockHost::new();

    exec_command(&mut host, "sysinfo");
    let out = host.take_out();
    assert!(out.contains("aarch64"));
    assert!(out.contains("ARM SMMUv3"));
    assert!(out.contains("9001"));

    exec_command(&mut host, "ps");
    let out = host.take_out();
    assert!(out.contains("init"));
    assert!(out.contains("blk"));
    assert!(out.contains("RUNNING"));
    assert!(out.contains("PARKED"));
    assert!(out.contains("[TAP]"));

    exec_command(&mut host, "caps");
    let out = host.take_out();
    assert!(out.contains("@0"));
    assert!(out.contains("Domain"));
    assert!(out.contains("RWXMGVSTDIPQ"));
    assert!(out.contains("ACTIVE"));

    exec_command(&mut host, "trace blk");
    let out = host.take_out();
    assert!(out.contains("write_seq: 42"));
    assert!(out.contains("RING_ENTER"));
    assert!(out.contains("IOMMU_OP"));
    assert!(out.contains("1.500"));

    exec_command(&mut host, "tap @3");
    let out = host.take_out();
    assert!(out.contains("Endpoint"));
    assert!(out.contains("@3"));
    assert!(out.contains("CAIRN-IPC-PING"));

    exec_command(&mut host, "lspci");
    let out = host.take_out();
    assert!(out.contains("00:02.0"));
    assert!(out.contains("1af4:1042"));
    assert!(out.contains("[VirtIO]"));

    exec_command(&mut host, "iommu");
    let out = host.take_out();
    assert!(out.contains("ARM SMMUv3"));
    assert!(out.contains("FAT32 (CAIRN_BOOT)"));
}

#[test]
fn commands_blk_fs_initrd_spawn_revoke_help_test_top() {
    let mut host = MockHost::new();

    exec_command(&mut host, "blk info");
    let out = host.take_out();
    assert!(out.contains("131072 sectors"));
    assert!(out.contains("FAT32"));

    exec_command(&mut host, "blk read 0");
    let out = host.take_out();
    assert!(out.contains("43 41 49 52"));
    assert!(out.contains("55 aa"));

    exec_command(&mut host, "ls /");
    let out = host.take_out();
    assert!(out.contains("boot/"));
    assert!(out.contains("README.TXT"));

    exec_command(&mut host, "cat /README.TXT");
    assert_eq!(host.take_out(), "Hello from Cairn!\n");

    exec_command(&mut host, "hexdump /README.TXT 16");
    let out = host.take_out();
    assert!(out.contains("48 65 6c 6c"));

    exec_command(&mut host, "initrd");
    let out = host.take_out();
    assert!(out.contains("ping.elf"));
    assert!(out.contains("virtio-blk.elf"));

    exec_command(
        &mut host,
        "spawn ping.elf --tier untrusted --quota 2M --as myping",
    );
    let out = host.take_out();
    assert!(out.contains("spawned"));
    assert!(out.contains("myping"));
    assert!(out.contains("@12"));
    assert_eq!(
        host.spawned[0],
        (
            "ping.elf".into(),
            Some("myping".into()),
            TrustTier::Untrusted,
            2 * 1024 * 1024
        )
    );

    exec_command(&mut host, "revoke blk");
    let out = host.take_out();
    assert!(out.contains("revoked"));
    assert!(out.contains("3 CDT node(s)"));
    assert_eq!(host.revoked, vec![CapId(7)]);

    host.deny_revoke = true;
    exec_command(&mut host, "revoke @0");
    let out = host.take_out();
    assert!(out.contains("ERR_PERM"));

    exec_command(&mut host, "help");
    let out = host.take_out();
    assert!(out.contains("System & Telemetry"));
    assert!(out.contains("blk read"));

    exec_command(&mut host, "test");
    let out = host.take_out();
    assert!(out.contains("19 passed"));

    // Interactive top viewer exits cleanly when 'q' arrives.
    host.rx.push_back(b'q');
    exec_command(&mut host, "top");
    let out = host.take_out();
    assert!(out.contains("cairn top"));
    assert!(out.contains("blk"));
}

#[test]
#[should_panic(expected = "mock shutdown(0)")]
fn command_shutdown_invokes_host() {
    let mut host = MockHost::new();
    exec_command(&mut host, "shutdown");
}

#[test]
fn human_size_parsing_and_misc_commands() {
    assert_eq!(parse_human_size("512"), Ok(512));
    assert_eq!(parse_human_size("0x2000"), Ok(0x2000));
    assert_eq!(parse_human_size("64K"), Ok(64 * 1024));
    assert_eq!(parse_human_size("4M"), Ok(4 * 1024 * 1024));
    assert_eq!(parse_human_size("1GiB"), Ok(1024 * 1024 * 1024));
    assert!(parse_human_size("bad").is_err());

    assert_eq!(
        parse_args("echo \"hello world\" 'single'"),
        vec!["echo", "hello world", "single"]
    );

    let mut host = MockHost::new();
    exec_command(&mut host, "echo \"hello cairn\"");
    assert_eq!(host.take_out(), "hello cairn\n");

    exec_command(&mut host, "uptime");
    assert!(host.take_out().contains("12.345s"));

    exec_command(&mut host, "clear");
    assert_eq!(host.take_out(), "\x1b[2J\x1b[H");

    exec_command(&mut host, "nonexistent");
    assert!(host.take_out().contains("unknown command 'nonexistent'"));
}

#[test]
fn command_sv_status_manifest_and_fallback() {
    let mut host = MockHost::new();

    // Fallback when boot_tree_source() returns None.
    exec_command(&mut host, "sv");
    let out = host.take_out();
    assert!(out.contains("init"));
    assert!(out.contains("RUNNING @0"));
    assert!(out.contains("blk"));

    exec_command(&mut host, "sv manifest");
    assert!(host.take_out().contains("no boot.tree manifest"));

    // With a declared boot.tree manifest + ad-hoc domain.
    host.boot_tree = Some(
        "# boot manifest\nsupervisor init tier=system {\n    service blk elf=virtio-blk.elf tier=system quota=4M restart=on-fault\n    service net elf=virtio-net.elf tier=system quota=4M optional=true\n}\n"
            .into(),
    );
    host.domains.push(ShellDomainEntry {
        alias: "ping0".into(),
        cap_id: 12,
        domain_id: 3,
        trust_tier: TrustTier::User,
        state: 0,
        ring_enters: 1,
        sqes_processed: 1,
        faults_inline: 0,
        faults_pager: 0,
        quota_used: 4096,
        quota_limit: 4 * 1024 * 1024,
        tap_active: false,
    });

    exec_command(&mut host, "sv status");
    let out = host.take_out();
    assert!(out.contains("init"));
    assert!(out.contains("blk"));
    assert!(out.contains("OPTIONAL"));
    assert!(out.contains("ping0"));
    assert!(out.contains("RUNNING @12"));

    exec_command(&mut host, "sv manifest");
    let out = host.take_out();
    assert!(out.contains("1 │"));
    assert!(out.contains("supervisor init tier=system {"));
    assert!(out.contains("virtio-blk.elf"));

    exec_command(&mut host, "sv bogus");
    assert!(host.take_out().contains("usage: sv [status|manifest]"));

    exec_command(&mut host, "help");
    assert!(host.take_out().contains("sv"));

    // Unprivileged User shell must not inspect higher-privileged System supervision tree.
    let mut user_host = MockHost::new();
    let mut state = ShellState::default();
    let outcome = exec_command_internal(&mut user_host, &mut state, ShellPrivilege::User, "sv");
    assert_eq!(outcome, ExecOutcome::Continue);
    assert_eq!(state.last_exit_code, 1);
    let user_out = user_host.take_out();
    assert!(user_out.contains("Admin") || user_out.contains("Ctrl+]"));
    assert!(!user_out.contains("stopped"));
}

#[test]
fn tag_grammar_parsing_and_formatting() {
    assert_eq!(
        parse_tag_token("#config"),
        Some(("tag".into(), "config".into()))
    );
    assert_eq!(
        parse_tag_token("app=httpd"),
        Some(("app".into(), "httpd".into()))
    );
    assert_eq!(
        parse_tag_token("env:prod"),
        Some(("env".into(), "prod".into()))
    );
    assert_eq!(parse_tag_token("#"), None);
    assert_eq!(parse_tag_token("/ext4/a:b"), None);
    assert_eq!(parse_tag_token("-foo=bar"), None);
    assert_eq!(parse_tag_token("+foo=bar"), None);
    assert_eq!(parse_tag_token("=val"), None);
    assert_eq!(parse_tag_token("key="), None);
    assert_eq!(parse_tag_token("plainword"), None);

    assert_eq!(
        parse_tag_edit_token("+#prod"),
        Ok(TagEdit::Add("tag".into(), "prod".into()))
    );
    assert_eq!(
        parse_tag_edit_token("+prod"),
        Ok(TagEdit::Add("tag".into(), "prod".into()))
    );
    assert_eq!(
        parse_tag_edit_token("+app=httpd"),
        Ok(TagEdit::Add("app".into(), "httpd".into()))
    );
    assert_eq!(
        parse_tag_edit_token("+env:staging"),
        Ok(TagEdit::Add("env".into(), "staging".into()))
    );
    assert_eq!(
        parse_tag_edit_token("-#draft"),
        Ok(TagEdit::RemoveExact("tag".into(), "draft".into()))
    );
    assert_eq!(
        parse_tag_edit_token("-env=dev"),
        Ok(TagEdit::RemoveExact("env".into(), "dev".into()))
    );
    assert_eq!(
        parse_tag_edit_token("-app"),
        Ok(TagEdit::RemoveKeyOrLabel("app".into()))
    );
    assert!(parse_tag_edit_token("bare").is_err());

    assert_eq!(format_tag_pair("tag", "config"), "#config");
    assert_eq!(format_tag_pair("app", "httpd"), "app=httpd");
}

#[test]
fn store_scope_put_ls_cat_append_tag_seal_snap_rollback_rm() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // Set working scope and verify prompt label.
    exec_command_with_state(&mut host, &mut state, "use #config app=httpd");
    let out = host.take_out();
    assert!(out.contains("#config"));
    assert!(out.contains("app"));
    assert_eq!(state.scope_label(), "#config app:httpd");

    // `put` auto-applies active scope + inline tags.
    exec_command_with_state(
        &mut host,
        &mut state,
        "put httpd.conf \"port = 8080\" env:prod",
    );
    let out = host.take_out();
    assert!(out.contains("saved"));
    assert!(out.contains("httpd.conf"));
    assert!(out.contains("11 bytes"));
    assert!(out.contains("#config"));

    // Create a second object outside the current scope by clearing scope first.
    exec_command_with_state(&mut host, &mut state, "use clear");
    assert_eq!(state.scope_label(), "");
    let _ = host.take_out();

    exec_command_with_state(&mut host, &mut state, "put notes.md \"hello cairn\" #notes");
    let _ = host.take_out();

    // Unscoped `ls` lists both objects.
    exec_command_with_state(&mut host, &mut state, "ls");
    let out = host.take_out();
    assert!(out.contains("httpd.conf"));
    assert!(out.contains("notes.md"));
    assert!(out.contains("NAME"));
    assert!(out.contains("FLAGS"));

    // Scoped `ls` auto-filters to active scope.
    exec_command_with_state(&mut host, &mut state, "use #config app=httpd");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "ls");
    let out = host.take_out();
    assert!(out.contains("httpd.conf"));
    assert!(!out.contains("notes.md"));

    // Clear scope with `use /` and verify inline filter works.
    exec_command_with_state(&mut host, &mut state, "use /");
    assert_eq!(state.scope_label(), "");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "ls #notes");
    let out = host.take_out();
    assert!(out.contains("notes.md"));
    assert!(!out.contains("httpd.conf"));

    // `cat` reads store objects (UTF-8) and falls back to hex dump for binary payloads.
    exec_command_with_state(&mut host, &mut state, "cat httpd.conf");
    assert_eq!(host.take_out(), "port = 8080\n");

    host.store_put("blob.bin", &[("tag", "bin")], &[0xde, 0xad, 0xbe, 0xef, 0x00])
        .unwrap();
    exec_command_with_state(&mut host, &mut state, "cat blob.bin");
    let out = host.take_out();
    assert!(out.contains("binary bytes"));
    assert!(out.contains("de ad be ef 00"));

    // `append` extends an object.
    exec_command_with_state(&mut host, &mut state, "append notes.md \" + more\"");
    assert!(host.take_out().contains("appended"));
    exec_command_with_state(&mut host, &mut state, "cat notes.md");
    assert_eq!(host.take_out(), "hello cairn + more\n");

    // `tag` displays and edits tags (+label, +k=v, -#label, -key).
    exec_command_with_state(&mut host, &mut state, "tag httpd.conf");
    let out = host.take_out();
    assert!(out.contains("#config"));
    assert!(out.contains("httpd"));
    assert!(out.contains("prod"));

    exec_command_with_state(
        &mut host,
        &mut state,
        "tag httpd.conf +#pinned +tier=edge -env",
    );
    let out = host.take_out();
    assert!(out.contains("#pinned"));
    assert!(out.contains("edge"));
    assert!(!out.contains("prod"));

    // `snap` creates & lists O(1) snapshots; `rollback` restores previous state.
    exec_command_with_state(&mut host, &mut state, "snap baseline");
    assert!(host.take_out().contains("snapshot"));
    exec_command_with_state(&mut host, &mut state, "snap ls");
    let out = host.take_out();
    assert!(out.contains("NAME"));
    assert!(out.contains("baseline"));

    // Mutate + delete after snapshot, then roll back.
    exec_command_with_state(&mut host, &mut state, "rm notes.md");
    assert!(host.take_out().contains("deleted"));
    exec_command_with_state(&mut host, &mut state, "cat notes.md");
    assert!(host.take_out().contains("ERR_INVAL"));

    exec_command_with_state(&mut host, &mut state, "rollback baseline");
    assert!(host.take_out().contains("rolled back"));
    exec_command_with_state(&mut host, &mut state, "cat notes.md");
    assert_eq!(host.take_out(), "hello cairn + more\n");

    // `seal` marks object immutable; `rm` reports ERR_PERM cleanly and `ls` shows SEALED.
    exec_command_with_state(&mut host, &mut state, "seal httpd.conf");
    assert!(host.take_out().contains("IMMUTABLE"));

    exec_command_with_state(&mut host, &mut state, "ls");
    assert!(host.take_out().contains("SEALED"));

    exec_command_with_state(&mut host, &mut state, "rm httpd.conf");
    assert!(host.take_out().contains("ERR_PERM"));
}

#[test]
fn ext4_rw_interop_and_live_tab_completion() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // /ext4 mkdir, write, ls, cat, rm workflow.
    exec_command_with_state(&mut host, &mut state, "mkdir /ext4/logs");
    assert!(host.take_out().contains("created"));

    exec_command_with_state(&mut host, &mut state, "write /ext4/logs/boot.txt \"cairn ok\"");
    let out = host.take_out();
    assert!(out.contains("wrote"));
    assert!(out.contains("8 bytes"));

    exec_command_with_state(&mut host, &mut state, "ls /ext4");
    assert!(host.take_out().contains("logs/"));

    exec_command_with_state(&mut host, &mut state, "ls /ext4/logs");
    assert!(host.take_out().contains("boot.txt"));

    exec_command_with_state(&mut host, &mut state, "cat /ext4/logs/boot.txt");
    assert_eq!(host.take_out(), "cairn ok\n");

    exec_command_with_state(&mut host, &mut state, "rm /ext4/logs/boot.txt");
    assert!(host.take_out().contains("removed"));

    exec_command_with_state(&mut host, &mut state, "cat /ext4/logs/boot.txt");
    assert!(host.take_out().contains("ERR_INVAL"));

    // Non-/ext4 paths are rejected cleanly by mkdir/write/rm.
    exec_command_with_state(&mut host, &mut state, "mkdir /boot/nope");
    assert!(host.take_out().contains("must be under /ext4"));
    exec_command_with_state(&mut host, &mut state, "rm /README.TXT");
    assert!(host.take_out().contains("not under /ext4"));

    // Populate store + snapshots and verify live build_completion_context + Tab completion.
    exec_command_with_state(&mut host, &mut state, "put service.cfg \"ok\" #svc app=api");
    exec_command_with_state(&mut host, &mut state, "snap release-1");
    let _ = host.take_out();

    let ctx = build_completion_context(&mut host);
    assert!(ctx.store_objects.contains(&"service.cfg".to_string()));
    assert!(ctx.store_tags.contains(&"#svc".to_string()));
    assert!(ctx.store_tags.contains(&"app=api".to_string()));
    assert!(ctx.store_snaps.contains(&"release-1".to_string()));

    let mut ed = LineEditor::new();
    let mut out = String::new();
    for &b in b"cat ser\t" {
        ed.handle_byte(b, &ctx, &mut out);
    }
    assert_eq!(ed.buffer(), "cat service.cfg ");

    let mut ed2 = LineEditor::new();
    out.clear();
    for &b in b"rollback rel\t" {
        ed2.handle_byte(b, &ctx, &mut out);
    }
    assert_eq!(ed2.buffer(), "rollback release-1 ");

    // Help groups all new storage verbs cleanly.
    exec_command_with_state(&mut host, &mut state, "help");
    let help = host.take_out();
    for verb in [
        "use", "put", "append", "tag", "seal", "rm", "snap", "rollback", "mkdir", "write",
    ] {
        assert!(help.contains(verb), "help missing verb '{verb}'");
    }
}

#[test]
fn commands_net_ping_http_describe() {
    let mut host = MockHost::new();

    // `net` displays MAC, IPv4, netmask, gateway, and IOMMU backend.
    exec_command(&mut host, "net");
    let out = host.take_out();
    assert!(out.contains("52:54:00:12:34:56"));
    assert!(out.contains("10.0.2.15"));
    assert!(out.contains("255.255.255.0"));
    assert!(out.contains("10.0.2.2"));
    assert!(out.contains("ARM SMMUv3"));

    // `ping` with defaults targets 10.0.2.2 with 3 ICMP Echo Requests.
    exec_command(&mut host, "ping");
    let out = host.take_out();
    assert!(out.contains("64 bytes from 10.0.2.2: icmp_seq=1 time=260 us"));
    assert!(out.contains("64 bytes from 10.0.2.2: icmp_seq=2 time=270 us"));
    assert!(out.contains("64 bytes from 10.0.2.2: icmp_seq=3 time=280 us"));
    assert_eq!(
        host.ping_calls,
        vec![([10, 0, 2, 2], 1), ([10, 0, 2, 2], 2), ([10, 0, 2, 2], 3)]
    );

    // `ping` with custom IP, max-clamped count (15 -> 10), and cleanly formatted timeout error.
    host.ping_calls.clear();
    host.fail_ping_seq = Some(2);
    exec_command(&mut host, "ping 192.168.1.1 15");
    let out = host.take_out();
    assert_eq!(host.ping_calls.len(), 10);
    assert!(out.contains("64 bytes from 192.168.1.1: icmp_seq=1 time=260 us"));
    assert!(out.contains("ERR_TIMEOUT"));
    assert!(out.contains("64 bytes from 192.168.1.1: icmp_seq=10 time=350 us"));

    // Unresolvable host / invalid ping count are rejected cleanly.
    exec_command(&mut host, "ping not-an-ip");
    assert!(host.take_out().contains("DNS lookup failed"));
    exec_command(&mut host, "ping 10.0.2.2 0");
    assert!(host.take_out().contains("invalid count"));

    // `http` with default port 80 and default path `/`.
    exec_command(&mut host, "http 10.0.2.2");
    let out = host.take_out();
    assert!(out.contains("HTTP/1.0 200 OK"));
    assert!(out.contains("Hello from 10.0.2.2/"));
    assert_eq!(
        host.http_calls.last().unwrap(),
        &([10, 0, 2, 2], 80, "10.0.2.2".into(), "/".into())
    );

    // `http` with explicit `:port` and custom path.
    exec_command(&mut host, "http 10.0.2.2:8080 /status");
    let out = host.take_out();
    assert!(out.contains("Hello from 10.0.2.2:8080/status"));
    assert_eq!(
        host.http_calls.last().unwrap(),
        &([10, 0, 2, 2], 8080, "10.0.2.2:8080".into(), "/status".into())
    );

    // `http` error handling and usage.
    exec_command(&mut host, "http 10.0.2.2 /missing");
    assert!(host.take_out().contains("ERR_INVAL"));
    exec_command(&mut host, "http");
    assert!(host.take_out().contains("usage: http"));
    exec_command(&mut host, "http 10.0.2.2:0 /");
    assert!(host.take_out().contains("invalid port"));

    // `describe` prints SVC_OP_DESCRIBE payload + protocol spec, lists live services, and handles errors cleanly.
    exec_command(&mut host, "describe blk");
    let out = host.take_out();
    assert!(out.contains("service=virtio-blk v1"));
    assert!(out.contains("SVC_OP_DESCRIBE"));
    assert!(out.contains("cairn.blk.v1"));
    assert!(out.contains("read_sector"));

    exec_command(&mut host, "describe @0");
    assert!(host.take_out().contains("service=init v1"));

    // Offline protocol lookup works even when service is not currently running.
    exec_command(&mut host, "describe audio");
    let audio_out = host.take_out();
    assert!(audio_out.contains("cairn.audio.v1"));
    assert!(audio_out.contains("stream_open"));

    // `man`-style opcode reference by name and by hex opcode.
    exec_command(&mut host, "describe audio stream_open");
    let op_out = host.take_out();
    assert!(op_out.contains("NAME"));
    assert!(op_out.contains("PROTOCOL & OPCODE"));
    assert!(op_out.contains("REQUIRED CAPABILITY"));
    assert!(op_out.contains("AUDIO(PLAY)"));
    assert!(op_out.contains("REQUEST (SQE / Slab)"));
    assert!(op_out.contains("RESPONSE (CQE / Slab)"));
    assert!(op_out.contains("ERRORS"));
    assert!(op_out.contains("EXAMPLE"));

    exec_command(&mut host, "describe kernel 0x0010");
    let k_out = host.take_out();
    assert!(k_out.contains("kernel.mem_alloc"));
    assert!(k_out.contains("0x0010"));

    // `describe protocol [proto]` lists all protocols or shows one spec.
    exec_command(&mut host, "describe protocol");
    let plist = host.take_out();
    assert!(plist.contains("cairn.store.v1"));
    assert!(plist.contains("cairn.fb.v1"));
    assert!(plist.contains("cairn.lifecycle.v1"));

    exec_command(&mut host, "describe protocol cairn.vault.v1");
    let vout = host.take_out();
    assert!(vout.contains("sign_ed25519"));
    assert!(vout.contains("cairn.vault.v1"));

    // `describe caps [topic]` documents capability rights and TrustTier DAG rules.
    exec_command(&mut host, "describe caps");
    let caps_out = host.take_out();
    assert!(caps_out.contains("CAIRN OS CAPABILITY & TRUST-TIER MODEL"));
    assert!(caps_out.contains("CAPABILITY: trust_tier"));
    assert!(caps_out.contains("CAPABILITY: kernel"));
    assert!(caps_out.contains("CAPABILITY: domain_priv"));

    exec_command(&mut host, "describe caps audio");
    let acaps = host.take_out();
    assert!(acaps.contains("CAPTURE"));
    assert!(acaps.contains("MIXER_CTRL"));

    exec_command(&mut host, "describe unknown");
    assert!(host.take_out().contains("ERR_BADCAP"));

    exec_command(&mut host, "describe");
    let bare = host.take_out();
    assert!(bare.contains("usage: describe"));
    assert!(bare.contains("describe caps"));

    // `help` documents the new Networking & Services section.
    exec_command(&mut host, "help");
    let help = host.take_out();
    assert!(help.contains("Networking & Services"));
    for verb in ["net", "ping", "http", "describe"] {
        assert!(help.contains(verb), "help missing verb '{verb}'");
    }

    // Declarative `net.conf` stored in cairn-store overrides default ping target/count and SNTP host.
    host.ping_calls.clear();
    host.fail_ping_seq = None;
    host.store_put(
        "net.conf",
        &[("kind", "config"), ("role", "network"), ("space", "system")],
        b"default_ping_ip=192.168.77.1\ndefault_ping_count=2\nsntp_host=192.168.77.2\n",
    )
    .expect("seed net.conf");
    exec_command(&mut host, "ping");
    let out = host.take_out();
    assert!(out.contains("64 bytes from 192.168.77.1: icmp_seq=1"));
    assert!(out.contains("64 bytes from 192.168.77.1: icmp_seq=2"));
    assert_eq!(
        host.ping_calls,
        vec![([192, 168, 77, 1], 1), ([192, 168, 77, 1], 2)]
    );

    exec_command(&mut host, "date --sync");
    let out = host.take_out();
    assert!(out.contains("192.168.77.2"));
}

#[test]
fn commands_dmesg_logs_top_htop_and_standalone_elf_exec() {
    let mut host = MockHost::new();

    // `dmesg`, `lspci`, and `top` all dispatch directly to standalone ELFs (zero built-in duplication).
    exec_command(&mut host, "dmesg");
    let out = host.take_out();
    assert!(out.contains("[HW   ]"));
    assert!(out.contains("ecam=0x4010000000"));
    assert!(out.contains("[IOMMU]"));
    assert_eq!(host.exec_calls.last().unwrap().0, "dmesg");

    // `logs` defaults to service="kmsg", max_lines=20, and supports custom service + lines.
    host.service_logs = vec![
        (
            "kmsg".into(),
            vec!["line1".into(), "line2".into(), "line3".into()],
        ),
        (
            "blk-svc".into(),
            vec!["blk init".into(), "blk ready".into(), "blk io ok".into()],
        ),
    ];

    exec_command(&mut host, "logs");
    let out = host.take_out();
    assert_eq!(out, "line1\nline2\nline3\n");
    assert_eq!(host.log_calls.last().unwrap(), &("kmsg".into(), 20));

    exec_command(&mut host, "logs blk-svc 2");
    let out = host.take_out();
    assert_eq!(out, "blk ready\nblk io ok\n");
    assert_eq!(host.log_calls.last().unwrap(), &("blk-svc".into(), 2));

    exec_command(&mut host, "logs missing-svc");
    assert!(host.take_out().contains("ERR_INVAL"));

    exec_command(&mut host, "logs kmsg 0");
    assert!(host.take_out().contains("invalid line count"));

    // `top` dispatches directly to standalone `top.elf` with optional inline env (`REFRESH_MS=250 top`).
    exec_command(&mut host, "REFRESH_MS=250 top");
    let out = host.take_out();
    assert!(out.contains("cairn top"));
    assert_eq!(host.exec_calls.last().unwrap().0, "top");
    assert!(
        host.exec_props
            .last()
            .unwrap()
            .iter()
            .any(|(k, v)| k == "REFRESH_MS" && v == "250")
    );

    // Standalone `.elf` auto-execution fallback:
    // 1. Exit code 0 -> prints program output only (no extra exit banner).
    exec_command(&mut host, "smp-probe --verbose 4");
    assert_eq!(host.take_out(), "smp-probe: 4 CPUs online OK\n");
    assert_eq!(
        host.exec_calls.last().unwrap(),
        &("smp-probe".into(), vec!["--verbose".into(), "4".into()])
    );

    // 2. Non-zero exit code -> concise exit code message.
    exec_command(&mut host, "fault-probe");
    assert!(host.take_out().contains("exited with code 139"));

    // 3. Exec error -> formatted errno.
    exec_command(&mut host, "broken-elf");
    assert!(host.take_out().contains("ERR_NOMEM"));

    // 4. Ok(None) -> unknown command hint mentioning help and initrd.
    exec_command(&mut host, "definitely-not-a-bin");
    let out = host.take_out();
    assert!(out.contains("unknown command 'definitely-not-a-bin'"));
    assert!(out.contains("try 'help' or 'initrd'"));

    // `help` lists dmesg and logs.
    exec_command(&mut host, "help");
    let help = host.take_out();
    assert!(help.contains("dmesg"));
    assert!(help.contains("logs"));

    // `programs` (alias `apps`) cleanly separates User Programs from System Services (`*-svc`).
    exec_command(&mut host, "programs");
    let progs = host.take_out();
    let user_pos = progs.find("User Programs:").expect("User Programs header");
    let svc_pos = progs
        .find("System Services:")
        .expect("System Services header");
    let builtin_pos = progs
        .find("Shell Built-ins:")
        .expect("Shell Built-ins header");
    let user_section = &progs[user_pos..svc_pos];
    let svc_section = &progs[svc_pos..builtin_pos];
    assert!(user_section.contains("virtio-blk"));
    assert!(!user_section.contains("virtio-blk.elf"));
    assert!(user_section.contains("term"));
    assert!(user_section.contains("linux-emu"));
    assert!(!user_section.contains("broker-svc"));
    assert!(!user_section.contains("tty-svc"));
    assert!(svc_section.contains("broker-svc"));
    assert!(svc_section.contains("tty-svc"));
    assert!(!svc_section.contains("virtio-blk"));
    assert!(progs.contains("initrd"));
    exec_command(&mut host, "apps");
    assert!(host.take_out().contains("Shell Built-ins:"));

    // Simple K=V env: no default inheritance, inline K=V works, `env -E` explicitly inherits,
    // `unset` removes vars, and reading another domain's env is capability-gated.
    let mut st = ShellState::default();
    exec_command_with_state(&mut host, &mut st, "set TABSTOP=2");
    exec_command_with_state(&mut host, &mut st, "SECRET=hunter2");
    let _ = host.take_out();

    exec_command_with_state(&mut host, &mut st, "env");
    let env_out = host.take_out();
    assert!(env_out.contains("TABSTOP"));
    assert!(env_out.contains("SECRET"));

    // 1. Default launch does NOT inherit session env (only shell context `CAIRN_CWD`).
    exec_command_with_state(&mut host, &mut st, "edit notes");
    let default_props = host.exec_props.last().unwrap();
    assert!(!default_props.iter().any(|(k, _)| k == "TABSTOP" || k == "SECRET"));
    assert!(default_props.iter().any(|(k, v)| k == "CAIRN_CWD" && v == "store"));

    // 2. Inline K=V passes ONLY the inline keys (and `$VAR` expands cleanly).
    exec_command_with_state(&mut host, &mut st, "TABSTOP=$TABSTOP COLOR=true edit notes");
    let inline_passed = host.exec_props.last().unwrap();
    assert!(inline_passed.iter().any(|(k, v)| k == "TABSTOP" && v == "2"));
    assert!(inline_passed.iter().any(|(k, v)| k == "COLOR" && v == "true"));
    assert!(!inline_passed.iter().any(|(k, _)| k == "SECRET"));

    // 3. Explicit `env -E` inherits session env.
    exec_command_with_state(&mut host, &mut st, "env -E edit notes");
    let inherited = host.exec_props.last().unwrap();
    assert!(inherited.iter().any(|(k, v)| k == "TABSTOP" && v == "2"));
    assert!(inherited.iter().any(|(k, v)| k == "SECRET" && v == "hunter2"));

    // 4. `unset` removes vars cleanly.
    exec_command_with_state(&mut host, &mut st, "unset SECRET");
    assert_eq!(st.env.len(), 1);

    // 5. Reading another domain's env is capability-gated (`blk` allowed, `@99` -> ERR_PERM).
    exec_command_with_state(&mut host, &mut st, "env blk");
    assert!(host.take_out().contains("LOG"));
    exec_command_with_state(&mut host, &mut st, "env @99");
    assert!(host.take_out().contains("ERR_PERM"));

    // Hardware RTC `date` and VirtIO-RNG `rand`.
    exec_command(&mut host, "date");
    assert!(host.take_out().contains("2026-12-26 07:26:40 UTC"));
    exec_command(&mut host, "rand 4");
    assert!(host.take_out().contains("a0a1a2a3"));

    // Pipes, filters (`grep`, `head`, `tail`, `wc`), and redirection (`>`, `>>`).
    exec_command(&mut host, "dmesg | grep IOMMU");
    let piped = host.take_out();
    assert!(piped.contains("smmuv3 active"));
    assert!(!piped.contains("ecam="));

    exec_command(&mut host, "dmesg | grep -i -n iommu | wc -l");
    assert_eq!(host.take_out().trim(), "1");

    exec_command(&mut host, "dmesg | head -n 1 > iommu.log");
    assert_eq!(host.take_out(), "");
    let stored = String::from_utf8(host.store_get("iommu.log").unwrap()).unwrap();
    assert!(stored.contains("ecam="));
    assert!(!stored.contains("smmuv3"));

    exec_command(&mut host, "echo second >> iommu.log");
    let appended = String::from_utf8(host.store_get("iommu.log").unwrap()).unwrap();
    assert!(appended.contains("ecam="));
    assert!(appended.contains("second"));

    exec_command(&mut host, "dmesg | tail -n 1 > /ext4/tail.txt");
    let ext4_tail = String::from_utf8(host.fs_cat("/ext4/tail.txt", 1024).unwrap()).unwrap();
    assert!(ext4_tail.contains("smmuv3 active"));

    // Persistent `alias` / `unalias` + expansion + inline `K=V` passed into `spawn`.
    let mut st2 = ShellState::default();
    exec_command_with_state(&mut host, &mut st2, "alias fasttop=\"REFRESH_MS=100 top\"");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut st2, "fasttop");
    assert_eq!(host.exec_calls.last().unwrap().0, "top");
    assert!(
        host.exec_props
            .last()
            .unwrap()
            .iter()
            .any(|(k, v)| k == "REFRESH_MS" && v == "100")
    );

    // Reload persisted aliases from `cairn-store` into a fresh ShellState.
    let mut st_reloaded = ShellState::default();
    load_persisted_aliases(&mut host, &mut st_reloaded);
    assert_eq!(st_reloaded.aliases, st2.aliases);

    exec_command_with_state(&mut host, &mut st2, "unalias fasttop");
    assert!(st2.aliases.is_empty());

    exec_command_with_state(&mut host, &mut st2, "LOG=debug spawn ping.elf --as dbgping");
    assert_eq!(
        host.spawned_env.last().unwrap(),
        &vec![("LOG".into(), "debug".into())]
    );

    // DNS + hostname `ping` + `https://` GET.
    exec_command(&mut host, "dns example.com");
    assert!(host.take_out().contains("93.184.216.34"));
    exec_command(&mut host, "ping cairn.local 1");
    assert!(host.take_out().contains("10.0.2.2"));
    exec_command(&mut host, "http https://example.com/status");
    assert!(host.take_out().contains("TLS13 from example.com/status"));
}

#[test]
fn run_admin_session_returns_on_back_exit_eof_and_sak() {
    // 1. Returns cleanly on `back`, rendering `[admin]` prompt and banner.
    let mut host = MockHost::new();
    for &b in b"echo hello-admin\rback\r" {
        host.rx.push_back(b);
    }
    run_admin_session(&mut host);
    let out = host.take_out();
    assert!(out.contains("Trusted Admin Console"));
    assert!(out.contains("[admin]"));
    assert!(out.contains("hello-admin"));
    assert!(out.contains("returning to User sh"));

    // 2. Returns cleanly on Ctrl+] (`0x1D` / EditEvent::Sak).
    let mut host2 = MockHost::new();
    host2.rx.push_back(0x1D);
    run_admin_session(&mut host2);
    let out2 = host2.take_out();
    assert!(out2.contains("[admin]"));
    assert!(out2.contains("returning to User sh"));

    // 3. Returns cleanly on `exit`.
    let mut host3 = MockHost::new();
    for &b in b"exit\r" {
        host3.rx.push_back(b);
    }
    run_admin_session(&mut host3);
    assert!(host3.take_out().contains("returning to User sh"));

    // 4. Returns cleanly on Ctrl+D (`0x04` / EditEvent::Eof).
    let mut host4 = MockHost::new();
    host4.rx.push_back(0x04);
    run_admin_session(&mut host4);
    assert!(host4.take_out().contains("returning to User sh"));
}

#[test]
fn user_privilege_denies_admin_commands_and_ignores_back() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // `back` is ignored in User mode (no error, no output).
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "back");
    assert_eq!(host.take_out(), "");

    // Privileged commands print a clear ERR_PERM + Trusted Admin Console hint.
    for cmd in [
        "revoke @1",
        "spawn ping.elf --tier system",
        "caps init",
        "trace init",
        "tap @11",
        "blk info",
        "blk read 0",
        "test",
    ] {
        exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, cmd);
        let out = host.take_out();
        assert!(
            out.contains("ERR_PERM"),
            "expected ERR_PERM for '{cmd}', got: {out}"
        );
        assert!(
            out.contains("requires Trusted Admin Console (press Ctrl+])"),
            "expected Trusted Admin Console hint for '{cmd}', got: {out}"
        );
    }
    assert!(host.revoked.is_empty());
    assert!(host.spawned.is_empty());

    // `shutdown` is capability-gated: missing `sys` reports the missing cap and suggests `vouch shutdown`.
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "shutdown");
    let shut_out = host.take_out();
    assert!(
        shut_out.contains("missing required capabilities") && shut_out.contains("sys"),
        "expected missing cap diag for shutdown, got: {shut_out}"
    );
    assert!(
        shut_out.contains("vouch shutdown"),
        "expected vouch hint for shutdown, got: {shut_out}"
    );

    // `help` notes Ctrl+] toggle in both User and Admin modes, and `back` in Admin mode.
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "help");
    let user_help = host.take_out();
    assert!(user_help.contains("Ctrl+]"));
    assert!(user_help.contains("Trusted Admin Console"));

    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::Admin, "help");
    let admin_help = host.take_out();
    assert!(admin_help.contains("Ctrl+]"));
    assert!(admin_help.contains("back"));
}

#[test]
fn unified_storage_dispatch_and_compat_aliases() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // Populate both cairn-store and /ext4.
    exec_command_with_state(&mut host, &mut state, "put app.cfg \"port=80\" app=web");
    exec_command_with_state(&mut host, &mut state, "mkdir /ext4/data");
    exec_command_with_state(
        &mut host,
        &mut state,
        "write /ext4/data/info.txt \"ext4 payload\"",
    );
    let _ = host.take_out();

    // Unified `ls /ext4`, `ls /ext4/data`, and `ls -a /ext4/data` dispatch to /ext4 listing.
    exec_command_with_state(&mut host, &mut state, "ls /ext4");
    let out = host.take_out();
    assert!(out.contains("Directory"));
    assert!(out.contains("data/"));

    exec_command_with_state(&mut host, &mut state, "ls -a /ext4/data");
    let out = host.take_out();
    assert!(out.contains("info.txt"));

    // Plain `ls` and `ls app=web` still query cairn-store.
    exec_command_with_state(&mut host, &mut state, "ls app=web");
    let out = host.take_out();
    assert!(out.contains("app.cfg"));
    assert!(!out.contains("info.txt"));

    // Backwards-compatible aliases `fs_ls` and `ext4_rm` continue to work.
    exec_command_with_state(&mut host, &mut state, "fs_ls /ext4/data");
    assert!(host.take_out().contains("info.txt"));

    exec_command_with_state(&mut host, &mut state, "ext4_rm /ext4/data/info.txt");
    assert!(host.take_out().contains("removed"));

    // Unified `rm` dispatches `/ext4/...` to ext4_rm and bare names to store_delete.
    exec_command_with_state(&mut host, &mut state, "write /ext4/data/b.txt \"two\"");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "rm /ext4/data/b.txt");
    assert!(host.take_out().contains("removed"));
    assert!(host.fs_cat("/ext4/data/b.txt", 64).is_err());

    exec_command_with_state(&mut host, &mut state, "rm app.cfg");
    assert!(host.take_out().contains("deleted"));
    assert!(host.store_get("app.cfg").is_err());

    // `help` highlights unified storage verbs.
    exec_command_with_state(&mut host, &mut state, "help");
    let help = host.take_out();
    assert!(help.contains("Unified Storage"));
    assert!(help.contains("fs_ls"));
    assert!(help.contains("ext4_rm"));
}

#[test]
fn job_control_background_jobs_fg_kill_and_ampersand_parsing() {
    // Ampersand parsing respects quotes, escapes, and `&&`.
    assert_eq!(
        strip_background_ampersand("httpd 8080 &"),
        ("httpd 8080", true)
    );
    assert_eq!(
        strip_background_ampersand("spawn ping.elf &  "),
        ("spawn ping.elf", true)
    );
    assert_eq!(
        strip_background_ampersand("echo \"a & b\""),
        ("echo \"a & b\"", false)
    );
    assert_eq!(
        strip_background_ampersand("echo a \\&"),
        ("echo a \\&", false)
    );
    assert_eq!(
        strip_background_ampersand("echo a &&"),
        ("echo a &&", false)
    );

    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // Empty jobs list.
    exec_command_with_state(&mut host, &mut state, "jobs");
    assert!(host.take_out().contains("no jobs"));

    // Trailing `&` on `spawn` creates a Running job with domain_id and cap_id.
    exec_command_with_state(&mut host, &mut state, "spawn ping.elf --as bgping &");
    let out = host.take_out();
    assert!(out.contains("[1]"));
    assert!(out.contains("spawn ping.elf --as bgping"));
    assert_eq!(state.jobs.len(), 1);
    assert_eq!(state.jobs[0].id, 1);
    assert_eq!(state.jobs[0].domain_id, Some(5));
    assert_eq!(state.jobs[0].cap_id, Some(12));
    assert_eq!(state.jobs[0].status, JobStatus::Running);

    // Trailing `&` on synchronous standalone command prints `[2] smp-probe` and records Done(0).
    exec_command_with_state(&mut host, &mut state, "smp-probe &");
    let out = host.take_out();
    assert!(out.contains("[2]"));
    assert!(out.contains("smp-probe"));
    assert!(out.contains("4 CPUs online OK"));
    assert_eq!(state.jobs.len(), 2);
    assert_eq!(state.jobs[1].status, JobStatus::Done(0));

    // `jobs` lists both tracked jobs.
    exec_command_with_state(&mut host, &mut state, "jobs");
    let out = host.take_out();
    assert!(out.contains("[1]"));
    assert!(out.contains("Running"));
    assert!(out.contains("dom=5"));
    assert!(out.contains("[2]"));
    assert!(out.contains("Done(0)"));

    // `fg` waits on running job [1] via `wait_domain`, transitioning it to Done(code).
    host.wait_domain_result = Some(Ok(0));
    exec_command_with_state(&mut host, &mut state, "fg");
    let out = host.take_out();
    assert!(out.contains("[1]"));
    assert!(out.contains("bgping"));
    assert_eq!(host.wait_domain_calls.last().copied(), Some(CapId(12)));
    assert_eq!(state.jobs[0].status, JobStatus::Done(0));

    exec_command_with_state(&mut host, &mut state, "fg %2");
    assert!(host.take_out().contains("already finished"));

    // Spawn another background job [3] and verify `kill %3` calls revoke_domain(5) (falling back to revoke_cap(@12)).
    exec_command_with_state(&mut host, &mut state, "spawn ping.elf --as bgping2 &");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "kill %3");
    let out = host.take_out();
    assert!(out.contains("killed"));
    assert!(out.contains("[3]"));
    assert!(host.revoke_domain_calls.contains(&5));
    assert!(host.revoked.contains(&CapId(12)));
    assert_eq!(state.jobs[2].status, JobStatus::Killed);

    // `kill 2` (numeric domain_id for `blk`) calls host.revoke_domain(2) -> revokes @7.
    exec_command_with_state(&mut host, &mut state, "kill 2");
    let out = host.take_out();
    assert!(out.contains("killed"));
    assert!(out.contains("domain"));
    assert!(host.revoke_domain_calls.contains(&2));
    assert!(host.revoked.contains(&CapId(7)));

    // Quoted `&` does not create a job.
    let before_jobs = state.jobs.len();
    exec_command_with_state(&mut host, &mut state, "echo \"hello & world\"");
    assert_eq!(host.take_out(), "hello & world\n");
    assert_eq!(state.jobs.len(), before_jobs);
}

#[test]
fn live_completion_context_with_state_and_host_ext4_lookup() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    exec_command_with_state(&mut host, &mut state, "alias ll=\"ls -a\"");
    exec_command_with_state(&mut host, &mut state, "set EDITOR=vi");
    exec_command_with_state(&mut host, &mut state, "mkdir /ext4/sub");
    exec_command_with_state(&mut host, &mut state, "write /ext4/sub/hello.txt \"hi\"");
    exec_command_with_state(&mut host, &mut state, "spawn ping.elf &");
    host.store_put("synthlab", &[("kind", "bin")], b"\x7fELF")
        .expect("put kind=bin object");
    let _ = host.take_out();

    let ctx = build_completion_context_with_state(&mut host, &state);
    assert!(ctx.shell_aliases.contains(&"ll".to_string()));
    assert!(ctx.env_vars.contains(&"EDITOR".to_string()));
    assert!(ctx.ext4_paths.contains(&"/ext4/sub/".to_string()));
    assert!(ctx.ext4_paths.contains(&"/ext4/sub/hello.txt".to_string()));
    assert!(ctx.job_ids.contains(&"%1".to_string()));
    assert!(
        ctx.initrd_bins.contains(&"synthlab".to_string()),
        "store kind=bin binaries must dynamically populate completion/highlight programs"
    );
    assert!(
        ctx.mount_paths.contains(&"/ext4".to_string()),
        "live fs_list_mounts() must populate mount_paths"
    );

    // Verify dynamic host `fs_list` completion works even with an empty `ext4_paths`.
    let empty_ctx = CompletionContext::default();
    let mut ed = LineEditor::new();
    let mut out = String::new();
    for &b in b"cat /ext4/sub/he" {
        ed.handle_byte(b, &empty_ctx, &mut out);
    }
    let (_, matches) = ed.complete_candidates_with_host(&empty_ctx, &mut host);
    assert_eq!(matches, vec!["/ext4/sub/hello.txt".to_string()]);
}

#[test]
fn date_sync_and_https_strict_vs_insecure() {
    let mut host = MockHost::new();

    // `date --sync` defaults to pool.ntp.org -> DNS -> SNTP sync.
    exec_command(&mut host, "date --sync");
    let out = host.take_out();
    assert!(out.contains("synced"));
    assert!(out.contains("pool.ntp.org"));
    assert!(out.contains("162.159.200.123"));
    assert!(out.contains("unix=1798270123"));
    assert_eq!(host.sntp_calls.last().copied(), Some([162, 159, 200, 123]));

    // `date --sync time.cloudflare.com` resolves custom NTP host.
    exec_command(&mut host, "date --sync time.cloudflare.com");
    let out = host.take_out();
    assert!(out.contains("time.cloudflare.com"));
    assert_eq!(host.sntp_calls.last().copied(), Some([162, 159, 200, 1]));

    // `date --sync 10.0.2.2` accepts an IPv4 literal directly.
    exec_command(&mut host, "date --sync 10.0.2.2");
    assert!(host.take_out().contains("10.0.2.2"));
    assert_eq!(host.sntp_calls.last().copied(), Some([10, 0, 2, 2]));

    // DNS failure & SNTP ERR_NOSYS failure are reported cleanly.
    exec_command(&mut host, "date --sync bad.invalid");
    assert!(host.take_out().contains("DNS lookup failed"));

    host.sntp_result = Some(Err(errno::ERR_NOSYS));
    exec_command(&mut host, "date --sync 10.0.2.2");
    assert!(host.take_out().contains("ERR_NOSYS"));

    exec_command(&mut host, "date --unknown");
    assert!(host.take_out().contains("usage: date [--sync [ntp_host]]"));

    // `https` defaults to strict verified TLS mode (insecure=false).
    exec_command(&mut host, "https https://example.com/api");
    let out = host.take_out();
    assert!(out.contains("strict/verified"));
    assert!(out.contains("TLS13 from example.com/api"));
    assert_eq!(
        host.https_opts_calls.last().unwrap(),
        &([93, 184, 216, 34], 443, "example.com".into(), "/api".into(), false)
    );

    // `https --insecure` prints a clear warning and sets insecure=true.
    exec_command(&mut host, "https --insecure example.com:8443/debug");
    let out = host.take_out();
    assert!(out.contains("warning:"));
    assert!(out.contains("TLS certificate verification disabled (--insecure)"));
    assert!(!out.contains("strict/verified"));
    assert!(out.contains("TLS13 from example.com/debug"));
    assert_eq!(
        host.https_opts_calls.last().unwrap(),
        &([93, 184, 216, 34], 8443, "example.com".into(), "/debug".into(), true)
    );

    // `-k` shorthand also enables `--insecure`.
    exec_command(&mut host, "https -k https://example.com/health");
    let out = host.take_out();
    assert!(out.contains("TLS certificate verification disabled (--insecure)"));
    assert_eq!(host.https_opts_calls.last().unwrap().4, true);

    // Plaintext http:// URL rejected by `https`, unknown flags rejected cleanly.
    exec_command(&mut host, "https http://example.com/");
    assert!(host.take_out().contains("refusing plaintext"));
    exec_command(&mut host, "https --bogus example.com");
    assert!(host.take_out().contains("unknown flag"));
    exec_command(&mut host, "https");
    assert!(host.take_out().contains("usage: https"));
}

#[test]
fn quoting_var_expansion_defaults_and_exit_status() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    exec_command_with_state(&mut host, &mut state, "set NAME=cairn");
    exec_command_with_state(&mut host, &mut state, "EMPTY=");
    let _ = host.take_out();

    // Single quotes preserve `$VAR` literally; double quotes and unquoted expand.
    exec_command_with_state(&mut host, &mut state, "echo 'literal $NAME ${NAME}'");
    assert_eq!(host.take_out(), "literal $NAME ${NAME}\n");

    exec_command_with_state(&mut host, &mut state, "echo \"hello $NAME\" $NAME");
    assert_eq!(host.take_out(), "hello cairn cairn\n");

    // `${VAR}`, `${VAR:-default}` (unset, empty, and set), and UTF-8 preservation.
    exec_command_with_state(
        &mut host,
        &mut state,
        "echo ${NAME} ${MISSING:-fallback} ${EMPTY:-empty_default} ${NAME:-unused} café",
    );
    assert_eq!(
        host.take_out(),
        "cairn fallback empty_default cairn café\n"
    );

    // `$?` tracks last command exit status.
    exec_command_with_state(&mut host, &mut state, "echo ok");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "echo $?");
    assert_eq!(host.take_out(), "0\n");

    exec_command_with_state(&mut host, &mut state, "nonexistent_cmd_xyz");
    let _ = host.take_out();
    assert_eq!(state.last_exit_code, 127);
    exec_command_with_state(&mut host, &mut state, "echo prev=$?");
    assert_eq!(host.take_out(), "prev=127\n");
}

#[test]
fn command_chaining_semicolon_and_or_respecting_quotes() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // Semicolon always executes both commands.
    exec_command_with_state(&mut host, &mut state, "echo first; echo second");
    assert_eq!(host.take_out(), "first\nsecond\n");

    // `&&` runs next only when prev exit == 0.
    exec_command_with_state(&mut host, &mut state, "echo ok && echo ran");
    assert_eq!(host.take_out(), "ok\nran\n");

    exec_command_with_state(&mut host, &mut state, "cat /missing_file && echo should_not_run");
    let out = host.take_out();
    assert!(!out.contains("should_not_run"));

    // `||` runs next only when prev exit != 0.
    exec_command_with_state(&mut host, &mut state, "cat /missing_file || echo recovered");
    let out = host.take_out();
    assert!(out.contains("recovered"));
    assert_eq!(state.last_exit_code, 0);

    exec_command_with_state(&mut host, &mut state, "echo good || echo skipped");
    assert_eq!(host.take_out(), "good\n");

    // Quoted `;`, `&&`, `||` stay literal inside strings.
    exec_command_with_state(&mut host, &mut state, "echo 'a; b && c || d'");
    assert_eq!(host.take_out(), "a; b && c || d\n");
}

#[test]
fn cwd_cd_pwd_and_relative_path_resolution() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    exec_command_with_state(&mut host, &mut state, "pwd");
    assert_eq!(host.take_out(), "store\n");

    exec_command_with_state(&mut host, &mut state, "mkdir /ext4/work");
    exec_command_with_state(&mut host, &mut state, "cd /ext4/work");
    assert_eq!(state.cwd, "/ext4/work");
    let _ = host.take_out();

    exec_command_with_state(&mut host, &mut state, "pwd");
    assert_eq!(host.take_out(), "/ext4/work\n");

    // Relative write, cat, ls, mkdir, cd sub, cd ..
    exec_command_with_state(&mut host, &mut state, "write note.txt hello relative");
    assert_eq!(state.last_exit_code, 0);
    let _ = host.take_out();

    exec_command_with_state(&mut host, &mut state, "cat note.txt");
    assert_eq!(host.take_out(), "hello relative\n");

    exec_command_with_state(&mut host, &mut state, "ls");
    assert!(host.take_out().contains("note.txt"));

    exec_command_with_state(&mut host, &mut state, "mkdir sub");
    exec_command_with_state(&mut host, &mut state, "cd sub");
    assert_eq!(state.cwd, "/ext4/work/sub");

    exec_command_with_state(&mut host, &mut state, "cd ..");
    assert_eq!(state.cwd, "/ext4/work");

    exec_command_with_state(&mut host, &mut state, "cd /");
    assert_eq!(state.cwd, "");
    let _ = host.take_out();

    // Nonexistent directory fails cleanly with exit code 1.
    exec_command_with_state(&mut host, &mut state, "cd /ext4/does_not_exist");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("cd:"));
}

#[test]
fn glob_expansion_ext4_and_store_respecting_quotes() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    exec_command_with_state(&mut host, &mut state, "write /ext4/a.txt alpha");
    exec_command_with_state(&mut host, &mut state, "write /ext4/b.txt beta");
    exec_command_with_state(&mut host, &mut state, "write /ext4/c.log gamma");
    exec_command_with_state(&mut host, &mut state, "put doc1.md one");
    exec_command_with_state(&mut host, &mut state, "put doc2.md two");
    exec_command_with_state(&mut host, &mut state, "put other.txt three");
    let _ = host.take_out();

    // Glob over `/ext4/*.txt`.
    exec_command_with_state(&mut host, &mut state, "echo /ext4/*.txt");
    assert_eq!(host.take_out(), "/ext4/a.txt /ext4/b.txt\n");

    // Single-char `?` glob over `cairn-store`.
    exec_command_with_state(&mut host, &mut state, "echo doc?.md");
    assert_eq!(host.take_out(), "doc1.md doc2.md\n");

    // Quoted globs are NOT expanded.
    exec_command_with_state(&mut host, &mut state, "echo '/ext4/*.txt' \"doc?.md\"");
    assert_eq!(host.take_out(), "/ext4/*.txt doc?.md\n");
}

#[test]
fn redirections_stdin_stderr_and_merge() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    exec_command_with_state(
        &mut host,
        &mut state,
        "write /ext4/lines.txt \"banana\napple\ncherry\napple\n\"",
    );
    let _ = host.take_out();

    // `< path` stdin redirect into built-in pipeline.
    exec_command_with_state(&mut host, &mut state, "sort -u < /ext4/lines.txt | wc -l");
    assert_eq!(host.take_out().trim(), "3");

    // `2> path` captures stderr to file/store while keeping stdout clean.
    exec_command_with_state(&mut host, &mut state, "cat /ext4/no_such_file 2> /ext4/err.log");
    assert_eq!(host.take_out(), "");
    let err_saved = String::from_utf8(host.fs_cat("/ext4/err.log", 1024).unwrap()).unwrap();
    assert!(err_saved.contains("failed"));

    // `2>&1` merges stderr into stdout so pipelines like `grep` can filter errors.
    exec_command_with_state(
        &mut host,
        &mut state,
        "cat /ext4/no_such_file 2>&1 | grep -c failed",
    );
    assert_eq!(host.take_out().trim(), "1");
}

#[test]
fn new_unix_utilities_standalone_and_piped() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // Populate test files.
    exec_command_with_state(&mut host, &mut state, "mkdir /ext4/dir");
    exec_command_with_state(
        &mut host,
        &mut state,
        "write /ext4/nums.txt \"10\n2\n30\n2\n\"",
    );
    exec_command_with_state(
        &mut host,
        &mut state,
        "write /ext4/csv.txt \"alice,admin,100\nbob,user,200\n\"",
    );
    exec_command_with_state(&mut host, &mut state, "write /ext4/dir/sub.txt \"hello\nworld\n\"");
    exec_command_with_state(&mut host, &mut state, "write /ext4/v1.txt \"a\nb\nc\n\"");
    exec_command_with_state(&mut host, &mut state, "write /ext4/v2.txt \"a\nB\nc\nd\n\"");
    let _ = host.take_out();

    // `sort -n -r -u`
    exec_command_with_state(&mut host, &mut state, "sort -nru /ext4/nums.txt");
    assert_eq!(host.take_out(), "30\n10\n2\n");

    // `sort | uniq -c`
    exec_command_with_state(&mut host, &mut state, "sort /ext4/nums.txt | uniq -c");
    let uniq_out = host.take_out();
    assert!(uniq_out.contains("2 2"));
    assert!(uniq_out.contains("1 10"));

    // `cut -d , -f 1,3`
    exec_command_with_state(&mut host, &mut state, "cut -d , -f 1,3 /ext4/csv.txt");
    assert_eq!(host.take_out(), "alice,100\nbob,200\n");

    // `tr` (case conversion & pipeline)
    exec_command_with_state(&mut host, &mut state, "echo hello world | tr a-z A-Z");
    assert_eq!(host.take_out(), "HELLO WORLD\n");

    // `tee` and `tee -a`
    exec_command_with_state(&mut host, &mut state, "echo line1 | tee /ext4/tee.txt");
    assert_eq!(host.take_out(), "line1\n");
    exec_command_with_state(&mut host, &mut state, "echo line2 | tee -a /ext4/tee.txt");
    assert_eq!(host.take_out(), "line2\n");
    assert_eq!(
        String::from_utf8(host.fs_cat("/ext4/tee.txt", 1024).unwrap()).unwrap(),
        "line1\nline2\n"
    );

    // `grep -c`, `-i`, `-v`, `-n`
    exec_command_with_state(&mut host, &mut state, "grep -ic ALICE /ext4/csv.txt");
    assert_eq!(host.take_out().trim(), "1");
    assert_eq!(state.last_exit_code, 0);

    exec_command_with_state(&mut host, &mut state, "grep -v alice /ext4/csv.txt");
    assert_eq!(host.take_out(), "bob,user,200\n");

    exec_command_with_state(&mut host, &mut state, "grep nonexistent /ext4/csv.txt");
    assert_eq!(state.last_exit_code, 1);
    let _ = host.take_out();

    // `find [dir] [-name <pat>]`
    exec_command_with_state(&mut host, &mut state, "find /ext4 -name 'sub*'");
    assert_eq!(host.take_out(), "/ext4/dir/sub.txt\n");

    // `cp` and `mv` (ext4 -> ext4, ext4 -> store, into dir)
    exec_command_with_state(&mut host, &mut state, "cp /ext4/v1.txt /ext4/v1_copy.txt");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(
        host.fs_cat("/ext4/v1_copy.txt", 128).unwrap(),
        host.fs_cat("/ext4/v1.txt", 128).unwrap()
    );
    exec_command_with_state(&mut host, &mut state, "mv /ext4/v1_copy.txt /ext4/v1_moved.txt");
    assert_eq!(state.last_exit_code, 0);
    assert!(host.fs_cat("/ext4/v1_copy.txt", 128).is_err());
    assert!(host.fs_cat("/ext4/v1_moved.txt", 128).is_ok());
    let _ = host.take_out();

    // `stat` on ext4 file, ext4 dir, and store object
    exec_command_with_state(&mut host, &mut state, "stat /ext4/v1.txt");
    let stat_file = host.take_out();
    assert!(stat_file.contains("Type:"));
    assert!(stat_file.contains("file"));

    exec_command_with_state(&mut host, &mut state, "stat /ext4/dir");
    assert!(host.take_out().contains("directory"));

    exec_command_with_state(&mut host, &mut state, "put meta.obj \"abc\" #test");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "stat meta.obj");
    let stat_obj = host.take_out();
    assert!(stat_obj.contains("cairn-store object"));
    assert!(stat_obj.contains("#test"));

    // `diff` identical (exit 0, empty) vs different (exit 1, unified markers)
    exec_command_with_state(&mut host, &mut state, "diff /ext4/v1.txt /ext4/v1_moved.txt");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "");

    exec_command_with_state(&mut host, &mut state, "diff /ext4/v1.txt /ext4/v2.txt");
    assert_eq!(state.last_exit_code, 1);
    let diff_out = host.take_out();
    assert!(diff_out.contains("--- /ext4/v1.txt"));
    assert!(diff_out.contains("+++ /ext4/v2.txt"));
    assert!(diff_out.contains("-b"));
    assert!(diff_out.contains("+B"));
    assert!(diff_out.contains("+d"));

    // `less` piped (non-interactive) prints cleanly without blocking.
    exec_command_with_state(&mut host, &mut state, "less /ext4/v1.txt | wc -l");
    assert_eq!(host.take_out().trim(), "3");

    // `less` interactive responds to j/k/Space/g/G/q cleanly.
    let mut big = String::new();
    for i in 1..=40 {
        let _ = core::fmt::Write::write_fmt(&mut big, format_args!("row {i}\n"));
    }
    host.ext4_write("/ext4/big.txt", big.as_bytes()).unwrap();
    for &b in b" jGgkq" {
        host.rx.push_back(b);
    }
    exec_command_with_state(&mut host, &mut state, "less /ext4/big.txt");
    let less_out = host.take_out();
    assert!(less_out.contains("row 1"));
    assert!(less_out.contains("row 40"));
    assert!(less_out.contains("less: /ext4/big.txt"));
}

#[test]
fn history_builtin_help_topics_typo_suggestion_rc_and_lightweight_prompt() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // `history`, `history N`, `history -c`
    exec_command_with_state(&mut host, &mut state, "echo one");
    exec_command_with_state(&mut host, &mut state, "echo two");
    exec_command_with_state(&mut host, &mut state, "echo one"); // non-adjacent dedup
    let _ = host.take_out();

    exec_command_with_state(&mut host, &mut state, "history 2");
    let hist_out = host.take_out();
    assert!(hist_out.contains("echo one"));
    assert!(hist_out.contains("history 2"));

    exec_command_with_state(&mut host, &mut state, "history -c");
    assert!(state.history.is_empty());

    // `help <cmd>` per-command usage & unknown topic suggestion
    exec_command_with_state(&mut host, &mut state, "help grep");
    let help_grep = host.take_out();
    assert!(help_grep.contains("grep [-i] [-v] [-n] [-c]"));

    exec_command_with_state(&mut host, &mut state, "help grpe");
    let help_typo = host.take_out();
    assert!(help_typo.contains("did you mean"));
    assert!(help_typo.contains("grep"));
    assert_eq!(state.last_exit_code, 1);

    // Unknown command triggers Levenshtein "did you mean" suggestion
    exec_command_with_state(&mut host, &mut state, "sysnfo");
    let typo_out = host.take_out();
    assert!(typo_out.contains("unknown command 'sysnfo'"));
    assert!(typo_out.contains("did you mean"));
    assert!(typo_out.contains("sysinfo"));
    assert_eq!(state.last_exit_code, 127);

    // `sh-rc` startup loading (`load_rc`)
    host.store_put(
        "sh-rc",
        &[],
        b"# Cairn startup script\n\nset GREETING=welcome\nalias ll=\"ls -a\"\nNO_COLOR=1\n",
    )
    .unwrap();
    let mut rc_state = ShellState::default();
    let ran = rc_state.load_rc(&mut host);
    assert_eq!(ran, 3);
    assert!(rc_state.no_color());
    assert!(rc_state.env.iter().any(|(k, v)| k == "GREETING" && v == "welcome"));
    assert!(rc_state.aliases.iter().any(|(k, v)| k == "ll" && v == "ls -a"));
    // RC lines do not pollute interactive command history.
    assert!(rc_state.history.is_empty());

    // Lightweight prompt completion context does not scan `/ext4` recursively on every prompt tick.
    host.ext4_mkdir("/ext4/deep").unwrap();
    host.ext4_write("/ext4/deep/file.txt", b"data").unwrap();
    host.fs_ls_calls.clear();
    let prompt_ctx = build_prompt_completion_context(&mut host, &rc_state);
    assert!(host.fs_ls_calls.is_empty());
    assert!(prompt_ctx.no_color);
}

#[test]
fn unseal_requires_admin_privilege_and_unlocks_sealed_object() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    exec_command(&mut host, "put doc hello");
    exec_command(&mut host, "seal doc");
    host.take_out();

    // User tier MUST be denied with a Ctrl+] Admin Console hint.
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "unseal doc");
    let user_out = host.take_out();
    assert!(user_out.contains("Ctrl+]"), "expected SAK hint, got: {user_out}");
    assert!(host.store[0].sealed);

    // Admin tier succeeds and unlocks mutation + deletion.
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::Admin, "unseal doc");
    let admin_out = host.take_out();
    assert!(admin_out.contains("unsealed"), "got: {admin_out}");
    assert!(!host.store[0].sealed);

    exec_command(&mut host, "append doc -edited");
    assert_eq!(host.store[0].data, b"hello-edited");
    exec_command(&mut host, "rm doc");
    assert!(host.store.is_empty());
}

#[test]
fn lifecycle_commands_stop_reload_upgrade_and_privilege_gate() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // User tier is denied with a Ctrl+] Admin Console hint.
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "stop blk");
    let user_out = host.take_out();
    assert!(user_out.contains("Ctrl+]"), "got: {user_out}");
    assert!(host.lifecycle_calls.is_empty());

    // Spawn a background job [1] (@12, dom=5) and test `%1`, alias, and numeric domain_id targets.
    exec_command_with_state(&mut host, &mut state, "spawn ping.elf --as bgapp &");
    let _ = host.take_out();

    exec_command_with_state(&mut host, &mut state, "reload %1 4");
    let out = host.take_out();
    assert!(out.contains("Reload (gen=4)"), "got: {out}");
    assert_eq!(
        host.lifecycle_calls.last(),
        Some(&(CapId(12), crate::ShellLifecycleEvent::Reload { generation: 4 }))
    );

    exec_command_with_state(&mut host, &mut state, "upgrade blk 7 6000");
    let out = host.take_out();
    assert!(out.contains("Upgrade (gen=7, grace=6000ms)"), "got: {out}");
    assert_eq!(
        host.lifecycle_calls.last(),
        Some(&(
            CapId(7),
            crate::ShellLifecycleEvent::Upgrade {
                generation: 7,
                grace_ms: 6000,
            }
        ))
    );

    exec_command_with_state(&mut host, &mut state, "stop 2 1500");
    let out = host.take_out();
    assert!(out.contains("Stop (grace=1500ms)"), "got: {out}");
    assert_eq!(
        host.lifecycle_calls.last(),
        Some(&(CapId(7), crate::ShellLifecycleEvent::Stop { grace_ms: 1500 }))
    );

    // ERR_NOSYS reports missing mailbox and points to `kill`.
    host.fail_lifecycle_nosys = true;
    exec_command_with_state(&mut host, &mut state, "stop blk");
    let nosys_out = host.take_out();
    assert!(nosys_out.contains("no lifecycle mailbox"), "got: {nosys_out}");
    assert!(nosys_out.contains("kill"), "got: {nosys_out}");
}

#[test]
fn use_multitag_scope_prompt_and_store_auto_injection() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // Bare `scope` with empty scope prints `(no active scope)`.
    exec_command_with_state(&mut host, &mut state, "scope");
    assert!(host.take_out().contains("(no active scope)"));
    assert_eq!(state.last_exit_code, 0);

    // `scope space=myproject` sets active scope and renders prompt badge `[space:myproject]`.
    exec_command_with_state(&mut host, &mut state, "scope space=myproject");
    let out = host.take_out();
    assert!(out.contains("space"));
    assert!(out.contains("myproject"));
    assert_eq!(
        state.active_scope(),
        &[("space".to_string(), "myproject".to_string())]
    );
    assert_eq!(state.scope_label(), "space:myproject");

    let mut ed = LineEditor::new();
    ed.set_scope_label(state.scope_label());
    let mut prompt = String::new();
    ed.render_prompt(&mut prompt);
    assert!(prompt.contains("[space:myproject] "), "prompt={prompt}");

    // Colon syntax (`scope space:myproject`) works identically.
    exec_command_with_state(&mut host, &mut state, "scope space:myproject");
    let _ = host.take_out();
    assert_eq!(state.scope_label(), "space:myproject");

    // Multi-tag scope: `scope space=myproject kind=video` + `scope +format=mp4` + `scope -format`.
    exec_command_with_state(&mut host, &mut state, "scope space=myproject kind=video");
    let _ = host.take_out();
    assert_eq!(state.scope_label(), "space:myproject kind:video");

    ed.set_scope_label(state.scope_label());
    prompt.clear();
    ed.render_prompt(&mut prompt);
    assert!(
        prompt.contains("[space:myproject kind:video] "),
        "prompt={prompt}"
    );

    // Incremental additive `+format=mp4` and `+owner=sshd` keep existing scope tags.
    exec_command_with_state(&mut host, &mut state, "scope +format=mp4");
    let _ = host.take_out();
    assert_eq!(state.scope_label(), "space:myproject kind:video format:mp4");

    exec_command_with_state(&mut host, &mut state, "scope +owner=sshd");
    let _ = host.take_out();
    assert_eq!(
        state.scope_label(),
        "space:myproject kind:video format:mp4 owner:sshd"
    );

    // Incremental removal `-format` and `scope unset owner` drop only the targeted keys.
    exec_command_with_state(&mut host, &mut state, "scope -format");
    let _ = host.take_out();
    assert_eq!(
        state.scope_label(),
        "space:myproject kind:video owner:sshd"
    );

    exec_command_with_state(&mut host, &mut state, "scope unset owner");
    let _ = host.take_out();
    assert_eq!(state.scope_label(), "space:myproject kind:video");

    // Bare `scope` prints the active scope without clearing it.
    exec_command_with_state(&mut host, &mut state, "scope");
    let out = host.take_out();
    assert!(out.contains("myproject"));
    assert!(out.contains("video"));
    assert_eq!(state.scope_label(), "space:myproject kind:video");

    // Invalid `space` and `kind` identifiers are rejected without altering current scope.
    exec_command_with_state(&mut host, &mut state, "scope space=../escape");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("invalid space identifier"));
    assert_eq!(state.scope_label(), "space:myproject kind:video");

    exec_command_with_state(&mut host, &mut state, "scope kind=BadKind");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("invalid kind identifier"));
    assert_eq!(state.scope_label(), "space:myproject kind:video");

    // Automatic tag injection into `store put` (and explicit override + `--global` / `--raw` bypass).
    exec_command_with_state(&mut host, &mut state, "store put clip1 \"raw-video\"");
    let _ = host.take_out();
    let clip1 = host.store.iter().find(|e| e.name == "clip1").unwrap();
    assert!(clip1.tags.contains(&("space".into(), "myproject".into())));
    assert!(clip1.tags.contains(&("kind".into(), "video".into())));

    // Explicit arg overrides matching key while retaining other active scope tags.
    exec_command_with_state(&mut host, &mut state, "store put clip2 \"doc-text\" kind=doc");
    let _ = host.take_out();
    let clip2 = host.store.iter().find(|e| e.name == "clip2").unwrap();
    assert!(clip2.tags.contains(&("space".into(), "myproject".into())));
    assert!(clip2.tags.contains(&("kind".into(), "doc".into())));
    assert!(!clip2.tags.contains(&("kind".into(), "video".into())));

    // `--global` and `--raw` bypass active scope stamping.
    exec_command_with_state(
        &mut host,
        &mut state,
        "store put --global global.txt \"unscoped\" kind=note",
    );
    let _ = host.take_out();
    let global_obj = host.store.iter().find(|e| e.name == "global.txt").unwrap();
    assert!(!global_obj.tags.iter().any(|(k, _)| k == "space"));
    assert!(global_obj.tags.contains(&("kind".into(), "note".into())));

    exec_command_with_state(&mut host, &mut state, "store put raw.txt \"plain\" --raw");
    let _ = host.take_out();
    let raw_obj = host.store.iter().find(|e| e.name == "raw.txt").unwrap();
    assert!(raw_obj.tags.is_empty());

    // `store find` automatically prepends active scope tags (`space:myproject kind:video`).
    exec_command_with_state(&mut host, &mut state, "store find");
    let out = host.take_out();
    assert!(out.contains("clip1"), "got: {out}");
    assert!(!out.contains("clip2"), "got: {out}");
    assert!(!out.contains("global.txt"), "got: {out}");

    // `store find kind=doc` overrides `kind` while keeping `space:myproject`.
    exec_command_with_state(&mut host, &mut state, "store find kind=doc");
    let out = host.take_out();
    assert!(out.contains("clip2"), "got: {out}");
    assert!(!out.contains("clip1"), "got: {out}");

    // `store ls` respects active scope, and `store find --global` ignores scope.
    exec_command_with_state(&mut host, &mut state, "store ls");
    let out = host.take_out();
    assert!(out.contains("clip1"));
    assert!(!out.contains("global.txt"));

    exec_command_with_state(&mut host, &mut state, "store find --global");
    let out = host.take_out();
    assert!(out.contains("clip1"));
    assert!(out.contains("clip2"));
    assert!(out.contains("global.txt"));
    assert!(out.contains("raw.txt"));

    // Ambiguity listing on `store get` when multiple objects share an unqualified name.
    host.store.push(MockStoreEntry {
        id: 101,
        name: "shared.md".into(),
        generation: 1,
        sealed: false,
        tags: vec![
            ("owner".into(), "alice".into()),
            ("kind".into(), "doc".into()),
            ("space".into(), "work".into()),
        ],
        data: b"alice-version".to_vec(),
    });
    host.store.push(MockStoreEntry {
        id: 102,
        name: "shared.md".into(),
        generation: 1,
        sealed: false,
        tags: vec![
            ("owner".into(), "bob".into()),
            ("kind".into(), "doc".into()),
            ("space".into(), "work".into()),
        ],
        data: b"bob-version".to_vec(),
    });

    exec_command_with_state(&mut host, &mut state, "scope space=work kind=doc");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "store get shared.md");
    let amb = host.take_out();
    assert_eq!(state.last_exit_code, 1);
    assert!(amb.contains("ambiguous"), "got: {amb}");
    assert!(amb.contains("#101"), "got: {amb}");
    assert!(amb.contains("alice"), "got: {amb}");
    assert!(amb.contains("#102"), "got: {amb}");
    assert!(amb.contains("bob"), "got: {amb}");
    assert!(amb.contains("doc"), "got: {amb}");
    assert!(amb.contains("work"), "got: {amb}");
    assert!(amb.contains("shared.md"), "got: {amb}");

    // Narrowing scope with `scope +owner=bob` disambiguates `store get shared.md` via `store_get_by_id`.
    exec_command_with_state(&mut host, &mut state, "scope +owner=bob");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "store get shared.md");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "bob-version\n");

    // `scope clear` and `scope -` wipe the active scope cleanly.
    exec_command_with_state(&mut host, &mut state, "scope clear");
    assert!(state.active_scope().is_empty());
    let _ = host.take_out();

    exec_command_with_state(&mut host, &mut state, "scope space=temp");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "scope -");
    assert!(state.active_scope().is_empty());
    let _ = host.take_out();

    // Compatibility alias `use` prints a gentle 1-line hint and forwards cleanly to `scope`.
    exec_command_with_state(&mut host, &mut state, "use space=legacy");
    let use_out = host.take_out();
    assert!(use_out.contains("hint: 'use' is now 'scope'"), "got: {use_out}");
    assert_eq!(state.scope_label(), "space:legacy");
    exec_command_with_state(&mut host, &mut state, "scope clear");
    let _ = host.take_out();

    // `--help` outputs on `scope` and `store`.
    exec_command_with_state(&mut host, &mut state, "scope --help");
    assert!(host.take_out().contains("scope space=<name>"));
    exec_command_with_state(&mut host, &mut state, "store --help");
    assert!(host.take_out().contains("store find"));
}

#[test]
fn mount_umount_mounts_commands_and_privilege_hints() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // `--help` output works in both Admin and User privileges.
    for cmd in ["mounts --help", "mount --help", "umount --help"] {
        exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, cmd);
        assert_eq!(state.last_exit_code, 0);
        let out = host.take_out();
        assert!(out.contains("Usage:"), "cmd={cmd} out={out}");
    }

    // `mounts` and bare `mount` list current mounts.
    exec_command_with_state(&mut host, &mut state, "mounts");
    let out = host.take_out();
    assert_eq!(state.last_exit_code, 0);
    assert!(out.contains("/tmp"));
    assert!(out.contains("/ext4"));

    // Piping `mounts | grep ext4` works through `CaptureHost`.
    exec_command_with_state(&mut host, &mut state, "mounts | grep ext4");
    let piped = host.take_out();
    assert!(piped.contains("/ext4"));
    assert!(!piped.contains("/tmp"));

    // `mount` attaches a new filesystem with explicit fs and rights, or defaults (`auto`, `rw`).
    exec_command_with_state(&mut host, &mut state, "mount /mnt/share host0 9p ro");
    let out = host.take_out();
    assert_eq!(state.last_exit_code, 0);
    assert!(out.contains("mounted /mnt/share"), "got: {out}");

    exec_command_with_state(&mut host, &mut state, "mount /mnt/auto blk1");
    let out = host.take_out();
    assert_eq!(state.last_exit_code, 0);
    assert!(out.contains("(auto, rw)"), "got: {out}");

    // Validation catches relative targets and invalid rights.
    exec_command_with_state(&mut host, &mut state, "mount relative/path blk0 ext4 rw");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("must be an absolute path"));

    exec_command_with_state(&mut host, &mut state, "mount /mnt/bad blk0 ext4 badrights");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("invalid rights"));

    // `umount` detaches the mount.
    exec_command_with_state(&mut host, &mut state, "umount /mnt/share");
    assert_eq!(state.last_exit_code, 0);
    assert!(host.take_out().contains("unmounted"));

    // User privilege & host `ERR_PERM` both emit clear SAK Admin hints (`Ctrl+]`).
    exec_command_with_privilege(
        &mut host,
        &mut state,
        ShellPrivilege::User,
        "mount /mnt/x blk0 ext4 rw",
    );
    assert_eq!(state.last_exit_code, 1);
    let user_out = host.take_out();
    assert!(user_out.contains("ERR_PERM"), "got: {user_out}");
    assert!(user_out.contains("Ctrl+]"), "got: {user_out}");

    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "umount /tmp");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("Ctrl+]"));

    host.mount_perm_err = true;
    exec_command_with_privilege(
        &mut host,
        &mut state,
        ShellPrivilege::Admin,
        "mount /mnt/y blk0 ext4 rw",
    );
    assert_eq!(state.last_exit_code, 1);
    let perm_out = host.take_out();
    assert!(perm_out.contains("ERR_PERM"), "got: {perm_out}");
    assert!(perm_out.contains("Ctrl+]"), "got: {perm_out}");
}

#[test]
fn core_service_commands_audit_time_session_dns_dev_crash() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // Every service command supports `--help`.
    for cmd in [
        "audit --help",
        "time --help",
        "session --help",
        "dns --help",
        "dev --help",
        "crash --help",
    ] {
        exec_command_with_state(&mut host, &mut state, cmd);
        assert_eq!(state.last_exit_code, 0, "cmd={cmd}");
        let out = host.take_out();
        assert!(out.contains("Usage:"), "cmd={cmd} out={out}");
    }

    // `audit [verify|tail|rotate]`
    exec_command_with_state(&mut host, &mut state, "audit");
    assert!(host.take_out().contains("audit chain OK"));
    exec_command_with_state(&mut host, &mut state, "audit tail 15");
    assert!(host.take_out().contains("last 15 record(s)"));
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "audit rotate");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("Ctrl+]"));
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::Admin, "audit rotate");
    assert_eq!(state.last_exit_code, 0);
    assert!(host.take_out().contains("rotated"));
    assert_eq!(host.audit_calls, vec!["verify", "tail:15", "rotate"]);

    // `time [status|tz <name> <offset_secs>]`
    exec_command_with_state(&mut host, &mut state, "time");
    assert!(host.take_out().contains("offset=+12us"));
    exec_command_with_state(&mut host, &mut state, "time status");
    assert!(host.take_out().contains("tz=UTC"));
    exec_command_with_state(&mut host, &mut state, "time tz PST -28800");
    assert_eq!(state.last_exit_code, 0);
    assert!(host.take_out().contains("PST (-28800s)"));
    assert_eq!(host.time_tz_calls, vec![("PST".into(), -28800)]);
    exec_command_with_state(&mut host, &mut state, "time tz BAD 99999");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("invalid UTC offset"));

    // `session [list|who|lock|space <name>]`
    exec_command_with_state(&mut host, &mut state, "session");
    assert!(host.take_out().contains("principal=alice"));
    exec_command_with_state(&mut host, &mut state, "session list");
    assert!(host.take_out().contains("SID"));
    exec_command_with_state(&mut host, &mut state, "session lock");
    assert!(host.take_out().contains("locked"));
    exec_command_with_state(&mut host, &mut state, "session space work");
    assert_eq!(state.last_exit_code, 0);
    assert!(host.take_out().contains("work"));
    assert_eq!(state.scope_label(), "space:work");
    exec_command_with_state(&mut host, &mut state, "session space ../bad");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("invalid space identifier"));

    // `dns [stats|hosts|add-host <host> <ip>|flush|<hostname>]`
    exec_command_with_state(&mut host, &mut state, "dns stats");
    assert!(host.take_out().contains("hits=12"));
    exec_command_with_state(&mut host, &mut state, "dns hosts");
    assert!(host.take_out().contains("cairn.local"));
    exec_command_with_privilege(
        &mut host,
        &mut state,
        ShellPrivilege::User,
        "dns add-host db.local 10.0.2.50",
    );
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("Ctrl+]"));
    exec_command_with_privilege(
        &mut host,
        &mut state,
        ShellPrivilege::Admin,
        "dns add-host db.local 10.0.2.50",
    );
    assert_eq!(state.last_exit_code, 0);
    assert!(host.take_out().contains("db.local -> 10.0.2.50"));
    exec_command_with_state(&mut host, &mut state, "dns hosts");
    assert!(host.take_out().contains("10.0.2.50  db.local"));
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "dns flush");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("Ctrl+]"));
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::Admin, "dns flush");
    assert_eq!(state.last_exit_code, 0);
    assert!(host.take_out().contains("flushed"));
    // `dns <hostname>` resolution works.
    exec_command_with_state(&mut host, &mut state, "dns example.com");
    assert_eq!(state.last_exit_code, 0);
    assert!(host.take_out().contains("93.184.216.34"));

    // `dev [list|events|power]`
    exec_command_with_state(&mut host, &mut state, "dev");
    assert!(host.take_out().contains("00:02.0"));
    exec_command_with_state(&mut host, &mut state, "dev events");
    assert!(host.take_out().contains("ATTACH"));
    exec_command_with_state(&mut host, &mut state, "dev power");
    assert!(host.take_out().contains("temp=42C"));
    assert_eq!(host.dev_calls, vec!["list", "events", "power"]);

    // `crash [list|show <id>|clear]`
    exec_command_with_state(&mut host, &mut state, "crash");
    assert!(host.take_out().contains("PAGE_FAULT"));
    exec_command_with_state(&mut host, &mut state, "crash show #3");
    assert_eq!(state.last_exit_code, 0);
    assert!(host.take_out().contains("crash #3"));
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "crash clear");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("Ctrl+]"));
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::Admin, "crash clear");
    assert_eq!(state.last_exit_code, 0);
    assert!(host.take_out().contains("cleared"));
    assert_eq!(host.crash_calls, vec!["list", "show:3", "clear"]);

    // `help` documents all new built-ins and external programs.
    exec_command_with_state(&mut host, &mut state, "help");
    let help = host.take_out();
    for verb in [
        "scope", "which", "ref", "store", "mounts", "mount", "umount", "audit", "time", "session",
        "dns", "dev", "crash", "ssh", "curl", "nc", "dig", "tar", "hexdump",
    ] {
        assert!(help.contains(verb), "help missing '{verb}'");
    }
}

#[test]
fn store_first_context_cd_pwd_ls_footer_id_refs_and_child_env() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // Seed store objects with explicit IDs and tags.
    host.store.push(MockStoreEntry {
        id: 39,
        name: "net.conf".into(),
        generation: 2,
        sealed: false,
        tags: vec![("kind".into(), "config".into()), ("space".into(), "net".into())],
        data: b"ip=10.0.2.15\n".to_vec(),
    });
    host.store.push(MockStoreEntry {
        id: 40,
        name: "hello-linux".into(),
        generation: 1,
        sealed: true,
        tags: vec![("kind".into(), "bin".into()), ("space".into(), "system".into())],
        data: b"\x7fELFdemo".to_vec(),
    });
    host.mounts.push(("/host".into(), "share0".into(), "9p".into(), "ro".into()));

    // Default context is `store`.
    exec_command_with_state(&mut host, &mut state, "pwd");
    assert_eq!(host.take_out(), "store\n");

    // Scoped `pwd` renders `store [space=net]`.
    exec_command_with_state(&mut host, &mut state, "scope space=net");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "pwd");
    assert_eq!(host.take_out(), "store [space=net]\n");

    // `ls` in store context shows `#id`, `name`, `size`, `mut`/`SEALED`, tags, and mounts footer.
    exec_command_with_state(&mut host, &mut state, "scope clear");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "ls");
    let ls_out = host.take_out();
    assert!(ls_out.contains("#39"), "ls_out={ls_out}");
    assert!(ls_out.contains("net.conf"), "ls_out={ls_out}");
    assert!(ls_out.contains("mut"), "ls_out={ls_out}");
    assert!(ls_out.contains("#40"), "ls_out={ls_out}");
    assert!(ls_out.contains("SEALED"), "ls_out={ls_out}");
    assert!(ls_out.contains("mounts:"), "ls_out={ls_out}");
    assert!(ls_out.contains("/host"), "ls_out={ls_out}");
    assert!(ls_out.contains("/ext4"), "ls_out={ls_out}");

    // `cat`, `stat`, `hexdump` work on `#<id>`, `store:<name>`, and bare names in store context.
    exec_command_with_state(&mut host, &mut state, "cat #39");
    assert_eq!(host.take_out(), "ip=10.0.2.15\n");

    exec_command_with_state(&mut host, &mut state, "cat store:net.conf");
    assert_eq!(host.take_out(), "ip=10.0.2.15\n");

    exec_command_with_state(&mut host, &mut state, "cat net.conf");
    assert_eq!(host.take_out(), "ip=10.0.2.15\n");

    exec_command_with_state(&mut host, &mut state, "stat #40");
    let stat_out = host.take_out();
    assert!(stat_out.contains("hello-linux"), "stat_out={stat_out}");
    assert!(stat_out.contains("id=#40"), "stat_out={stat_out}");
    assert!(stat_out.contains("Sealed:  yes") || stat_out.contains("yes"), "stat_out={stat_out}");

    exec_command_with_state(&mut host, &mut state, "hexdump #40 8");
    let hex_out = host.take_out();
    assert!(hex_out.contains("7f 45 4c 46"), "hex_out={hex_out}");

    // `cd /ext4` switches to mounted FS context; `cd store` and bare `cd` return to `store`.
    exec_command_with_state(&mut host, &mut state, "write /ext4/local.txt \"from-ext4\"");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "cd /ext4");
    assert_eq!(state.last_exit_code, 0);
    exec_command_with_state(&mut host, &mut state, "pwd");
    assert_eq!(host.take_out(), "/ext4\n");

    // In `/ext4` context, bare name reads `/ext4/local.txt`, while `#39` and `store:net.conf` still hit store.
    exec_command_with_state(&mut host, &mut state, "cat local.txt");
    assert_eq!(host.take_out(), "from-ext4\n");
    exec_command_with_state(&mut host, &mut state, "cat #39");
    assert_eq!(host.take_out(), "ip=10.0.2.15\n");
    exec_command_with_state(&mut host, &mut state, "cat store:net.conf");
    assert_eq!(host.take_out(), "ip=10.0.2.15\n");

    // Spawned CLI programs receive `CAIRN_CWD` and `CAIRN_SCOPE`.
    exec_command_with_state(&mut host, &mut state, "scope space=net kind=config");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "edit local.txt");
    let props = host.exec_props.last().unwrap();
    assert!(props.iter().any(|(k, v)| k == "CAIRN_CWD" && v == "/ext4"));
    assert!(
        props
            .iter()
            .any(|(k, v)| k == "CAIRN_SCOPE" && v == "space=net,kind=config")
    );

    // `cd store` returns to store context; `cd /ext4` then bare `cd` also returns to store.
    exec_command_with_state(&mut host, &mut state, "cd store");
    assert_eq!(state.cwd, "");
    exec_command_with_state(&mut host, &mut state, "pwd");
    assert_eq!(host.take_out(), "store [space=net kind=config]\n");

    exec_command_with_state(&mut host, &mut state, "cd /ext4");
    exec_command_with_state(&mut host, &mut state, "cd");
    assert_eq!(state.cwd, "");

    // `rm #39` deletes by numeric store handle.
    exec_command_with_state(&mut host, &mut state, "rm #39");
    assert_eq!(state.last_exit_code, 0);
    assert!(host.take_out().contains("deleted"));
    assert!(host.store_get("net.conf").is_err());
}

#[test]
fn which_and_ref_resolution_and_ambiguity_reporting() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    host.store.push(MockStoreEntry {
        id: 14,
        name: "doom".into(),
        generation: 1,
        sealed: true,
        tags: vec![
            ("kind".into(), "bin".into()),
            ("space".into(), "games".into()),
            ("ui".into(), "gui".into()),
        ],
        data: b"\x7fELFdoom".to_vec(),
    });
    host.store.push(MockStoreEntry {
        id: 51,
        name: "dup.conf".into(),
        generation: 1,
        sealed: false,
        tags: vec![("space".into(), "dev".into()), ("kind".into(), "config".into())],
        data: b"dev".to_vec(),
    });
    host.store.push(MockStoreEntry {
        id: 52,
        name: "dup.conf".into(),
        generation: 1,
        sealed: false,
        tags: vec![("space".into(), "prod".into()), ("kind".into(), "config".into())],
        data: b"prod".to_vec(),
    });
    exec_command_with_state(&mut host, &mut state, "mkdir /ext4/bin");
    exec_command_with_state(&mut host, &mut state, "write /ext4/bin/custom-cli \"#!/bin/sh\"");
    let _ = host.take_out();

    // `which`: built-in, store `kind=bin`, initrd binary, mounted FS executable, and missing.
    exec_command_with_state(&mut host, &mut state, "which ls");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "builtin:ls\n");

    exec_command_with_state(&mut host, &mut state, "which scope");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "builtin:scope\n");

    exec_command_with_state(&mut host, &mut state, "which doom");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(
        host.take_out(),
        "store:#14 (name=doom space=games ui=gui sealed)\n"
    );

    exec_command_with_state(&mut host, &mut state, "which ping.elf");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "initrd:ping.elf\n");

    exec_command_with_state(&mut host, &mut state, "which custom-cli");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "/ext4/bin/custom-cli\n");

    exec_command_with_state(&mut host, &mut state, "which /ext4/bin/custom-cli");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "/ext4/bin/custom-cli\n");

    exec_command_with_state(&mut host, &mut state, "which nonexistent-bin");
    assert_eq!(state.last_exit_code, 1);
    assert_eq!(host.take_out(), "which: nonexistent-bin: not found\n");

    // `ref`: name, `#id`, `store:<name>`, `key=val`, `/path`, and ambiguity listing.
    exec_command_with_state(&mut host, &mut state, "ref doom");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "#14\n");

    exec_command_with_state(&mut host, &mut state, "ref #14");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "#14\n");

    exec_command_with_state(&mut host, &mut state, "ref store:doom");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "#14\n");

    exec_command_with_state(&mut host, &mut state, "ref kind=bin space=games");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "#14\n");

    exec_command_with_state(&mut host, &mut state, "ref /ext4/bin/custom-cli");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "/ext4/bin/custom-cli\n");

    // Ambiguous bare name prints `#51` and `#52` and exits non-zero.
    exec_command_with_state(&mut host, &mut state, "ref dup.conf");
    assert_eq!(state.last_exit_code, 1);
    let amb = host.take_out();
    assert!(amb.contains("ambiguous"), "amb={amb}");
    assert!(amb.contains("#51"), "amb={amb}");
    assert!(amb.contains("#52"), "amb={amb}");

    // Active `scope space=prod` disambiguates `ref dup.conf` to `#52`.
    exec_command_with_state(&mut host, &mut state, "scope space=prod");
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "ref dup.conf");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "#52\n");

    // `ref` in mounted FS context resolves relative file paths to `/abs/path`.
    exec_command_with_state(&mut host, &mut state, "cd /ext4/bin");
    exec_command_with_state(&mut host, &mut state, "ref custom-cli");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.take_out(), "/ext4/bin/custom-cli\n");

    // Missing ref returns non-zero cleanly.
    exec_command_with_state(&mut host, &mut state, "ref #9999");
    assert_eq!(state.last_exit_code, 1);
    assert!(host.take_out().contains("not found"));
}

#[test]
fn structured_error_detail_rendering_and_raw_errno_fallback() {
    let mut host = MockHost::new();
    // Raw errno fallback when host has no structured ErrorDetail.
    assert_eq!(
        crate::format_shell_error(&mut host, errno::ERR_PERM),
        "ERR_PERM (-2)"
    );

    // Rich structured ErrorDetail formatting with rights diff, hint, and causal chain.
    let detail = crate::ErrorDetail::new(
        crate::ErrorSubsys::Audio,
        crate::ErrorKind::CapMissingRight,
        errno::ERR_PERM,
        "capture stream denied on PLAY-only channel",
    )
    .with_subject("mic0")
    .with_rights(1 << 1, 1 << 0)
    .with_hint("attach with audio_rights::CAPTURE")
    .with_cause(crate::ErrorDetail::new(
        crate::ErrorSubsys::Cdt,
        crate::ErrorKind::CapDenied,
        errno::ERR_PERM,
        "endpoint attenuated",
    ));
    let rendered = crate::format_error_detail(&detail);
    assert!(rendered.contains("[audio]"));
    assert!(rendered.contains("missing capability right"));
    assert!(rendered.contains("mic0"));
    assert!(rendered.contains("missing CAPTURE"));
    assert!(rendered.contains("held: PLAY"));
    assert!(rendered.contains("hint:"));
    assert!(rendered.contains("caused by:"));
    assert!(rendered.contains("[cdt]"));
}

#[test]
fn admin_session_does_not_load_user_rc_aliases_or_history() {
    let mut host = MockHost::new();
    host.store_put("sh-rc", &[], b"echo PWNED_RC\n").unwrap();
    host.store_put("sh-aliases", &[], b"echo=echo HIJACKED\n")
        .unwrap();
    host.store_put("sh-history", &[], b"secret-user-cmd\n")
        .unwrap();

    for &b in b"echo ok\rhistory\rback\r" {
        host.rx.push_back(b);
    }
    run_admin_session(&mut host);
    let out = host.take_out();
    assert!(!out.contains("PWNED_RC"), "sh-rc must not run in admin session: {out}");
    assert!(!out.contains("HIJACKED"), "sh-aliases must not load in admin session: {out}");
    assert!(
        !out.contains("secret-user-cmd"),
        "sh-history must not load in admin session: {out}"
    );
    assert!(out.contains("ok"));
    // User's sh-history object must remain untouched by admin session commands.
    assert_eq!(host.store_get("sh-history").unwrap(), b"secret-user-cmd\n");
}

#[test]
fn redirect_trailing_backslash_terminates_cleanly() {
    let state = ShellState::default();
    let (cleaned1, redir1) = pipeline::extract_stage_redirects("echo hi > out\\", &state);
    assert_eq!(cleaned1.trim(), "echo hi");
    assert_eq!(
        redir1.stdout,
        Some(pipeline::Redirect::Overwrite("out\\".into()))
    );

    let (cleaned2, redir2) = pipeline::extract_stage_redirects("echo hi > \"out\\", &state);
    assert_eq!(cleaned2.trim(), "echo hi");
    assert_eq!(
        redir2.stdout,
        Some(pipeline::Redirect::Overwrite("out\\".into()))
    );
}

#[test]
fn kill_and_time_tz_user_gate_and_kill_exit_codes() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "kill 2");
    assert_eq!(state.last_exit_code, 1);
    let out = host.take_out();
    assert!(out.contains("ERR_PERM"), "out={out}");
    assert!(host.revoke_domain_calls.is_empty());

    exec_command_with_privilege(
        &mut host,
        &mut state,
        ShellPrivilege::User,
        "time tz UTC 0",
    );
    assert_eq!(state.last_exit_code, 1);
    let out = host.take_out();
    assert!(out.contains("ERR_PERM"), "out={out}");
    assert!(host.time_tz_calls.is_empty());

    // Admin `kill` returns non-zero on error.
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::Admin, "kill");
    assert_eq!(state.last_exit_code, 1);
    let _ = host.take_out();

    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::Admin, "kill %99");
    assert_eq!(state.last_exit_code, 1);
    let _ = host.take_out();
}

#[test]
fn mv_resolves_store_id_and_store_prefix_and_capture_host_unseal_and_ping_clamp() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    let id = host.store_put("alpha.txt", &[], b"payload-a").unwrap();
    // Move `#<id>` to `store:beta.txt` while cwd is `/ext4`.
    exec_command_with_state(&mut host, &mut state, "cd /ext4");
    let _ = host.take_out();

    exec_command_with_state(
        &mut host,
        &mut state,
        &alloc::format!("mv #{id} store:beta.txt"),
    );
    assert_eq!(state.last_exit_code, 0, "out={}", host.take_out());
    let _ = host.take_out();
    assert!(host.store_get("alpha.txt").is_err());
    assert_eq!(host.store_get("beta.txt").unwrap(), b"payload-a");

    // Moving `store:beta.txt` onto itself is a no-op and preserves the object.
    exec_command_with_state(&mut host, &mut state, "mv store:beta.txt store:beta.txt");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.store_get("beta.txt").unwrap(), b"payload-a");

    // CaptureHost forwards `store_unseal` under a pipeline.
    host.store_seal("beta.txt").unwrap();
    exec_command_with_privilege(
        &mut host,
        &mut state,
        ShellPrivilege::Admin,
        "unseal beta.txt | cat",
    );
    assert_eq!(state.last_exit_code, 0, "out={}", host.take_out());
    let _ = host.take_out();
    assert!(!host.store.iter().find(|e| e.name == "beta.txt").unwrap().sealed);

    // `ping` clamps u64 count BEFORE casting to u16 (65536 -> 10, not 0).
    host.ping_calls.clear();
    exec_command_with_state(&mut host, &mut state, "ping 10.0.2.2 65536");
    assert_eq!(host.ping_calls.len(), 10);
}

#[test]
fn sak_inbox_and_capset_commands_admin_gated_and_reject_always() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // User-tier shell must deny all SAK Inbox & CapAttestation commands.
    for cmd in [
        "inbox",
        "approve 1 --once",
        "deny 1",
        "grants",
        "caplist",
        "capset /ext4/bin/httpd +net",
        "caprevoke /ext4/bin/httpd",
    ] {
        exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, cmd);
        let out = host.take_out();
        assert_eq!(state.last_exit_code, 1, "cmd '{cmd}' should fail in User mode");
        assert!(
            out.contains("Trusted Admin Console") || out.contains("Admin"),
            "cmd '{cmd}' missing admin gate message: {out}"
        );
    }

    // Even in Admin mode, `--always` is rejected by design (only ephemeral `--once`/`--this-run`).
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::Admin, "approve 1 --always");
    let out = host.take_out();
    assert_eq!(state.last_exit_code, 1);
    assert!(out.contains("--always is disabled by design"), "out={out}");
}

#[test]
fn store_ls_hides_noisy_metadata_by_default_and_shows_on_verbose() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();
    host.store.push(MockStoreEntry {
        id: 24,
        name: String::from("mixer"),
        generation: 29,
        sealed: true,
        tags: vec![
            (String::from("name"), String::from("mixer")),
            (String::from("owner"), String::from("sys")),
            (String::from("kind"), String::from("bin")),
            (String::from("format"), String::from("elf")),
            (String::from("created_ns"), String::from("1798436800251616000")),
            (String::from("updated_ns"), String::from("1798668500421075000")),
            (String::from("sha256"), String::from("9bf70523b2659f7f")),
            (String::from("tier"), String::from("admin")),
            (String::from("caps"), String::from("none")),
            (String::from("audio"), String::from("mixer")),
            (String::from("sealed"), String::from("true")),
        ],
        data: vec![0u8; 1024],
    });

    exec_command_with_state(&mut host, &mut state, "scope kind=bin");
    let _ = host.take_out();

    // Default `ls` keeps one clean row without redundant/noisy metadata or active scope tags.
    exec_command_with_state(&mut host, &mut state, "ls");
    let compact = host.take_out();
    assert!(compact.contains("#24"), "compact={compact}");
    assert!(compact.contains("mixer"), "compact={compact}");
    assert!(compact.contains("owner"), "compact={compact}");
    assert!(compact.contains("tier"), "compact={compact}");
    assert!(compact.contains("audio"), "compact={compact}");
    assert!(!compact.contains("1798436800251616000"), "compact={compact}");
    assert!(!compact.contains("9bf70523b2659f7f"), "compact={compact}");
    assert!(!compact.contains("kind=bin"), "compact={compact}");
    assert!(compact.contains("ls -v"), "compact={compact}");

    // `ls -v` displays the hidden metadata cleanly on an indented `meta:` line.
    exec_command_with_state(&mut host, &mut state, "ls -v");
    let verbose = host.take_out();
    assert!(verbose.contains("meta:"), "verbose={verbose}");
    assert!(verbose.contains("9bf70523b2659f7f"), "verbose={verbose}");
    assert!(verbose.contains("1798436800251616000"), "verbose={verbose}");
}

#[test]
fn run_sandbox_parses_flags_and_passes_attenuating_props() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // Full sandbox flags + program args (including flags meant for the target program).
    exec_command_with_privilege(
        &mut host,
        &mut state,
        ShellPrivilege::User,
        "run --untrusted --ro --no-net smp-probe --verbose arg2",
    );
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.exec_calls.len(), 1);
    assert_eq!(host.exec_calls[0].0, "smp-probe");
    assert_eq!(host.exec_calls[0].1, vec!["--verbose", "arg2"]);

    let props = &host.exec_props[0];
    assert!(
        props
            .iter()
            .any(|(k, v)| k == "LAUNCH_TIER" && v == "untrusted"),
        "props={props:?}"
    );
    assert!(
        props.iter().any(|(k, v)| k == "LAUNCH_FS_RO" && v == "1"),
        "props={props:?}"
    );
    assert!(
        props.iter().any(|(k, v)| k == "LAUNCH_NO_NET" && v == "1"),
        "props={props:?}"
    );

    // Partial flags: only `--untrusted` sets LAUNCH_TIER, without setting RO/NO_NET.
    host.exec_calls.clear();
    host.exec_props.clear();
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "run --untrusted -- smp-probe --help");
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.exec_calls.len(), 1);
    assert_eq!(host.exec_calls[0].0, "smp-probe");
    assert_eq!(host.exec_calls[0].1, vec!["--help"]);
    let p2 = &host.exec_props[0];
    assert!(p2.iter().any(|(k, v)| k == "LAUNCH_TIER" && v == "untrusted"));
    assert!(!p2.iter().any(|(k, _)| k == "LAUNCH_FS_RO"));
    assert!(!p2.iter().any(|(k, _)| k == "LAUNCH_NO_NET"));

    // `--help` prints usage and exits 0 without invoking exec_program_with_props.
    host.exec_calls.clear();
    let _ = host.take_out();
    exec_command_with_state(&mut host, &mut state, "run --help");
    let help_out = host.take_out();
    assert_eq!(state.last_exit_code, 0);
    assert!(host.exec_calls.is_empty());
    assert!(help_out.contains("usage: run [--untrusted] [--ro] [--no-net]"), "help_out={help_out}");
    assert!(help_out.contains("--untrusted"), "help_out={help_out}");
    assert!(help_out.contains("--ro"), "help_out={help_out}");
    assert!(help_out.contains("--no-net"), "help_out={help_out}");

    // Missing program prints usage error and exits non-zero.
    exec_command_with_state(&mut host, &mut state, "run --untrusted --ro");
    let missing_out = host.take_out();
    assert_eq!(state.last_exit_code, 1);
    assert!(host.exec_calls.is_empty());
    assert!(missing_out.contains("missing <program>"), "missing_out={missing_out}");
    assert!(missing_out.contains("usage: run"), "missing_out={missing_out}");

    // Unknown flag before program is rejected cleanly.
    exec_command_with_state(&mut host, &mut state, "run --escalate smp-probe");
    let bad_flag_out = host.take_out();
    assert_eq!(state.last_exit_code, 1);
    assert!(host.exec_calls.is_empty());
    assert!(bad_flag_out.contains("unknown flag '--escalate'"), "bad_flag_out={bad_flag_out}");

    // Unknown program returns 127.
    exec_command_with_state(&mut host, &mut state, "run --untrusted no-such-binary");
    let not_found_out = host.take_out();
    assert_eq!(state.last_exit_code, 127);
    assert!(not_found_out.contains("not found"), "not_found_out={not_found_out}");

    // Registered in KNOWN_COMMANDS and `help run` works.
    assert!(KNOWN_COMMANDS.contains(&"run"));
    exec_command_with_state(&mut host, &mut state, "help run");
    let topic_out = host.take_out();
    assert_eq!(state.last_exit_code, 0);
    assert!(topic_out.contains("--untrusted"), "topic_out={topic_out}");
}

#[test]
fn vouch_requests_missing_caps_polls_approves_cancels_and_denies() {
    let mut host = MockHost::new();
    let mut state = ShellState::default();

    // 1. User shell: `vouch smp-probe --flag` submits request, polls PENDING -> APPROVED,
    //    and runs the binary with `LAUNCH_VOUCH_REQ=7`.
    host.vouch_poll_queue.push_back((0, 0)); // PENDING
    host.vouch_poll_queue.push_back((1, 1)); // APPROVED (ONCE)
    exec_command_with_privilege(
        &mut host,
        &mut state,
        ShellPrivilege::User,
        "vouch smp-probe --flag",
    );
    let out = host.take_out();
    assert_eq!(state.last_exit_code, 0);
    assert!(out.contains("requesting [") && out.contains("sys") && out.contains("SAK #7"));
    assert!(out.contains("approved #7"));
    assert_eq!(host.vouch_reqs.len(), 1);
    assert_eq!(host.vouch_reqs[0].0, "smp-probe");
    assert_eq!(host.vouch_reqs[0].1, vec!["--flag"]);
    assert_eq!(host.vouch_reqs[0].2, 1); // ONCE
    assert_eq!(host.exec_calls.len(), 1);
    assert!(
        host.exec_props[0]
            .iter()
            .any(|(k, v)| k == "LAUNCH_VOUCH_REQ" && v == "7")
    );

    // 2. `--this-run --cap net,fs:w` forwards scope=2 and extra_caps cleanly.
    host.vouch_reqs.clear();
    host.exec_calls.clear();
    host.exec_props.clear();
    host.vouch_poll_queue.push_back((1, 2)); // APPROVED (THIS_RUN)
    exec_command_with_privilege(
        &mut host,
        &mut state,
        ShellPrivilege::User,
        "vouch --this-run --cap net,fs:w smp-probe",
    );
    let _ = host.take_out();
    assert_eq!(state.last_exit_code, 0);
    assert_eq!(host.vouch_reqs[0].2, 2);
    assert_eq!(host.vouch_reqs[0].3, "net,fs:w");

    // 3. SAK denial exits 1 and does NOT execute the binary.
    host.exec_calls.clear();
    host.vouch_poll_queue.push_back((2, 0)); // DENIED
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "vouch smp-probe");
    let deny_out = host.take_out();
    assert_eq!(state.last_exit_code, 1);
    assert!(deny_out.contains("denied by SAK"), "deny_out={deny_out}");
    assert!(host.exec_calls.is_empty());

    // 4. Ctrl+C while pending cancels request #7 cleanly and exits 130.
    host.vouch_cancels.clear();
    host.vouch_poll_queue.push_back((0, 0));
    host.rx.push_back(0x03);
    exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "vouch smp-probe");
    let cancel_out = host.take_out();
    assert_eq!(state.last_exit_code, 130);
    assert_eq!(host.vouch_cancels, vec![7]);
    assert!(cancel_out.contains("cancelled"), "cancel_out={cancel_out}");
    assert!(host.exec_calls.is_empty());

    // 5. Registered in KNOWN_COMMANDS and `help vouch` works.
    assert!(KNOWN_COMMANDS.contains(&"vouch"));
    exec_command_with_state(&mut host, &mut state, "help vouch");
    let help_out = host.take_out();
    assert_eq!(state.last_exit_code, 0);
    assert!(help_out.contains("vouch shutdown"), "help_out={help_out}");
}
