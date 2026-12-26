//! Interactive `cairn-sh` host implementation, `cairn.sh.v1` User-tier RPC
//! dispatcher, and Secure Attention Key (SAK) trusted-path console multiplexer.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::ptr;
use core::sync::atomic::Ordering;

use cairn_abi::kmsg::MAX_TELEMETRY_CPUS;
use cairn_ext4::Ext4Volume;
use cairn_fs::fat::SECTOR_SIZE;
use cairn_fs::{FatVolume, VirtioBlkDriver, VirtioRngDriver};
use cairn_log::RotatingLogger;
use cairn_net::{
    Ipv4Addr, NTP_UNIX_EPOCH_DELTA, NetStack, SNTP_PORT, VirtioNetDriver, encode_sntp_request,
    parse_sntp_response,
};
use cairn_sh::{
    ShellCapEntry, ShellCpuStat, ShellDomainEntry, ShellFsEntry, ShellHost, ShellKmsgEntry,
    ShellNetInfo, ShellPciDev, ShellStoreObj, ShellStoreSnap, ShellSysInfo, ShellSystemTelemetry,
    ShellTapSnapshot, domain_state_name,
};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, TarArchive, spawn_elf_from_bytes};
use cairn_store::CairnStore;
use cairn_svc::store_svc::{
    StoreServiceClient, decode_kv_pair, decode_obj_record_header, decode_snap_record,
};
use cairn_svc::{
    BrokerClient, LaunchProp, LaunchPropValue, NetServiceClient, TtyServiceClient, WireReader,
};
use cairn_test::{
    CapId, Console, ConsumerControl, Cqe, DomainTelemetry, FLIGHT_RECORDER_SLOTS, FlightRecord,
    FlightRecorderPage, PAGE_SIZE, ProducerControl, SlabView, Sqe, SystemRing, TestSuite,
    TrustTier, UserBootstrap, cap_rights, cqe_flags, domain_state, enter_flags, errno, iommu_kind,
    opcode, pci_query, ring_enter, spawn_role, sqe_cap_inspect, sqe_cap_revoke,
    sqe_console_read_inline, sqe_flight_recorder_map, sqe_flags, sqe_inspect_domain,
    sqe_pci_enum_info, sqe_quota_split, sqe_ring_tap_attach, sqe_ring_tap_detach, sqe_sys_info,
    sqe_system_shutdown, sqe_telemetry_map, sys_info_query,
};

use crate::proc_host::{ShellProcIo, push_proc_cqe, run_proc_program_with_props};
use crate::supervisor::{
    DEFAULT_MAX_SUPERVISED_RESTARTS, RestartPolicy, TrackedDomain, arch_name,
    attach_consumer_ring, ensure_kmsg_mapped, ensure_sys_telemetry_mapped, ext4_subpath,
    fat_kind_name, strip_ext4_prefix, unmap_peer_ring,
};
use crate::tests::run_all_tests;
use crate::{
    BROKER_RING_VA, CAP_SH_ENDPOINT, CAP_SHELL_STORE_ENDPOINT, CAP_SHELL_USER_QUOTA,
    INPUT_POLL_SLICE_NS, MAX_PCI_DEVICES, NET_SVC_RING_VA, RING_TAP_BASE_VA, SH_IPC_GROUP,
    SH_RING_VA, SHELL_FLIGHT_SCRATCH_VA, SHELL_QUOTA_SLOT_END, SHELL_QUOTA_SLOT_START,
    SHELL_TELEMETRY_SCRATCH_VA, STORE_SVC_RING_VA, TTY_SVC_RING_VA, bump_ud,
    proportional_child_quota,
};

pub(crate) struct InitShellHost {
    pub(crate) boot: UserBootstrap,
    pub(crate) sys: Option<SystemRing>,
    pub(crate) slab: SlabView,
    pub(crate) next_ud: u64,
    pub(crate) archive: TarArchive<'static>,
    pub(crate) rx_buf: [u8; 64],
    pub(crate) rx_head: usize,
    pub(crate) rx_len: usize,
    pub(crate) tracked: Vec<TrackedDomain>,
    pub(crate) broker: Option<(BrokerClient, CapId, CapId)>,
    pub(crate) tty: Option<(TtyServiceClient, CapId, CapId)>,
    pub(crate) store_svc: Option<(StoreServiceClient, CapId, CapId)>,
    pub(crate) net_svc: Option<(NetServiceClient, CapId, CapId)>,
    pub(crate) blk: Option<(VirtioBlkDriver, FatVolume)>,
    pub(crate) ext4: Option<Ext4Volume<VirtioBlkDriver>>,
    pub(crate) store: Option<CairnStore<VirtioBlkDriver>>,
    pub(crate) net: Option<NetStack<VirtioNetDriver>>,
    pub(crate) rng: Option<VirtioRngDriver>,
    pub(crate) kmsg_log_cursor: u64,
    pub(crate) sntp_sync_anchor: Option<(u64, u64)>,
    pub(crate) supervise_poll_ticks: u32,
}

impl InitShellHost {
    pub(crate) fn new(
        boot: UserBootstrap,
        sys: SystemRing,
        slab: SlabView,
        next_ud: u64,
        archive: TarArchive<'static>,
    ) -> Self {
        let mut tracked = Vec::new();
        tracked.push(TrackedDomain {
            alias: String::from("init"),
            cap_id: CapId::SELF_DOMAIN,
            domain_id: boot.domain_id,
            trust_tier: TrustTier::System,
            quota_cap: None,
            launch_env: Vec::new(),
            elf_name: None,
            quota_bytes: 0,
            restart_policy: RestartPolicy::Never,
            restarts: 0,
            max_restarts: 0,
        });
        Self {
            boot,
            sys: Some(sys),
            slab,
            next_ud,
            archive,
            rx_buf: [0; 64],
            rx_head: 0,
            rx_len: 0,
            tracked,
            broker: None,
            tty: None,
            store_svc: None,
            net_svc: None,
            blk: None,
            ext4: None,
            store: None,
            net: None,
            rng: None,
            kmsg_log_cursor: 0,
            sntp_sync_anchor: None,
            supervise_poll_ticks: 0,
        }
    }

    #[inline]
    pub(crate) fn sys_mut(&mut self) -> &mut SystemRing {
        self.sys.as_mut().expect("SystemRing missing")
    }

    #[inline]
    pub(crate) fn alloc_ud(&mut self) -> u64 {
        bump_ud(&mut self.next_ud)
    }

    pub(crate) fn submit(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
        let cqe = self.sys_mut().submit_sync(sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe)
        }
    }

    fn unmap_self_page(&mut self, va: u64) {
        let ud = self.alloc_ud();
        let _ = self.sys_mut().submit_sync(cairn_std::elf::sqe_mem_unmap(
            CapId::SELF_DOMAIN,
            va,
            PAGE_SIZE as u64,
            ud,
        ));
    }

    fn poll_console_rx(&mut self) -> usize {
        if self.rx_head < self.rx_len {
            return self.rx_len - self.rx_head;
        }
        if let Some((tty, _, _)) = self.tty.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if let Ok(n) = tty.read(sys, &mut self.rx_buf) {
                if n > 0 {
                    self.rx_head = 0;
                    self.rx_len = n;
                }
                return n;
            }
        }
        let ud = self.alloc_ud();
        match self.submit(sqe_console_read_inline(ud)) {
            Ok(cqe) if cqe.result > 0 => {
                let count = (cqe.result as usize).min(8);
                let raw = cqe.aux64.to_le_bytes();
                self.rx_buf[..count].copy_from_slice(&raw[..count]);
                self.rx_head = 0;
                self.rx_len = count;
                count
            }
            _ => 0,
        }
    }

    fn resolve_store_obj_id(&self, name: &str) -> Result<u64, i64> {
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        if let Some(meta) = store.find_by_name(name) {
            return Ok(meta.id);
        }
        if let Some(id_str) = name.strip_prefix('#')
            && let Ok(id) = id_str.parse::<u64>()
            && store.meta(id).is_ok()
        {
            return Ok(id);
        }
        Err(errno::ERR_INVAL)
    }

    pub(crate) fn alloc_shell_quota_slot(&mut self) -> Result<CapId, i64> {
        for slot in SHELL_QUOTA_SLOT_START..SHELL_QUOTA_SLOT_END {
            let ud = self.alloc_ud();
            let cqe = self.submit(sqe_cap_inspect(CapId::SELF_DOMAIN, slot, ud))?;
            if cqe.result == 0 {
                return Ok(CapId(slot));
            }
        }
        Err(errno::ERR_NOMEM)
    }

    fn unique_alias(&self, requested: Option<&str>, elf_name: &str, dom_id: u32) -> String {
        let base = if let Some(a) = requested {
            String::from(a)
        } else {
            let stem = elf_name
                .rsplit('/')
                .next()
                .unwrap_or(elf_name)
                .strip_suffix(".elf")
                .unwrap_or(elf_name);
            String::from(stem)
        };
        if !self.tracked.iter().any(|d| d.alias == base) {
            base
        } else {
            format!("{base}-{dom_id}")
        }
    }

    fn exec_program_inner(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        capture_stdout: Option<&mut String>,
    ) -> Result<Option<i64>, i64> {
        let elf_candidate = if name.ends_with(".elf") {
            String::from(name)
        } else {
            format!("{name}.elf")
        };

        let owned_elf: Vec<u8>;
        let elf_slice: &[u8] = if let Some(bytes) = self
            .archive
            .find(name)
            .or_else(|| self.archive.find(&elf_candidate))
        {
            bytes
        } else {
            let stem = name.strip_suffix(".elf").unwrap_or(name);
            let bins = self.store_query(&[("tag", "bin")]).unwrap_or_default();
            let matched_name = bins
                .into_iter()
                .find(|m| {
                    m.name == name || m.name == stem || m.name == elf_candidate.as_str()
                })
                .map(|m| m.name);
            let Some(obj_name) = matched_name else {
                return Ok(None);
            };
            owned_elf = self.store_get(&obj_name)?;
            &owned_elf
        };

        let stem = name.strip_suffix(".elf").unwrap_or(name);
        let tier = match stem {
            "dmesg" | "lspci" | "top" => TrustTier::System,
            _ => TrustTier::User,
        };

        let typed_props: Vec<LaunchProp<'_>> = raw_props
            .iter()
            .map(|&(k, v)| {
                let value = if v == "true" {
                    LaunchPropValue::Bool(true)
                } else if v == "false" {
                    LaunchPropValue::Bool(false)
                } else if let Ok(n) = v.parse::<i64>() {
                    LaunchPropValue::Int(n)
                } else {
                    LaunchPropValue::Str(v)
                };
                LaunchProp { key: k, value }
            })
            .collect();

        let quota_slot = self.alloc_shell_quota_slot()?;
        let interactive = capture_stdout.is_none();
        let res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let mut io = ShellProcIo {
                slab: self.slab,
                tty: &mut self.tty,
                rx_buf: &mut self.rx_buf,
                rx_head: &mut self.rx_head,
                rx_len: &mut self.rx_len,
                blk: &mut self.blk,
                ext4: &mut self.ext4,
                store: &mut self.store,
                store_svc: &mut self.store_svc,
                net: &mut self.net,
                net_svc: &mut self.net_svc,
                tracked: &mut self.tracked,
                allow_sys_ops: tier == TrustTier::System,
                capture_stdout,
            };
            run_proc_program_with_props(
                sys,
                &mut self.next_ud,
                elf_slice,
                args,
                &typed_props,
                &[],
                quota_slot,
                tier,
                interactive,
                &mut io,
            )?
        };

        if res.faulted {
            let msg = format!(
                "\x1b[31m{name}\x1b[0m (domain {}) faulted\r\n",
                res.domain_id
            );
            self.write_str(&msg);
        } else if !res.used_proc_ipc && res.exit_code == 0 {
            let msg = format!(
                "\x1b[32m{name}\x1b[0m (domain {}) completed OK\r\n",
                res.domain_id
            );
            self.write_str(&msg);
        }

        Ok(Some(res.exit_code))
    }

    /// Execute a program strictly at `TrustTier::User` on behalf of the least-privilege `sh` domain.
    /// Rejects `System`-only inspection tools (`dmesg`, `lspci`, `top`) with `ERR_PERM`.
    fn exec_user_only_program(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        capture_stdout: Option<&mut String>,
    ) -> Result<Option<i64>, i64> {
        let stem = name.strip_suffix(".elf").unwrap_or(name);
        if matches!(stem, "dmesg" | "lspci" | "top") {
            return Err(errno::ERR_PERM);
        }
        self.exec_program_inner(name, args, raw_props, capture_stdout)
    }

    /// Read available console bytes upstream of `User sh`, intercepting `SAK_BYTE` (`Ctrl+]` / `0x1D`)
    /// so `sh` can never observe, forge, or suppress the Secure Attention Key.
    fn read_console_filtered(&mut self, max_bytes: usize, out: &mut [u8]) -> (usize, bool) {
        let limit = max_bytes.min(out.len());
        let mut copied = 0usize;
        let mut saw_sak = false;
        while copied < limit {
            let Some(b) = self.read_byte() else {
                break;
            };
            if b == cairn_sh::SAK_BYTE {
                saw_sak = true;
                break;
            }
            out[copied] = b;
            copied += 1;
        }
        (copied, saw_sak)
    }

    /// Handle one `cairn.sh.v1` User-tier RPC SQE from the isolated `sh` domain.
    /// Returns `(reply_cqe, sak_triggered)`.
    fn handle_sh_rpc_sqe(&mut self, sqe: Sqe, mut slab: SlabView) -> (Cqe, bool) {
        use cairn_svc::sh_rpc::{
            SH_EXEC_FLAG_CAPTURE_STDOUT, SH_HTTP_FLAG_TLS, SH_REQ_SLOT_IDX, SH_RESP_SLOT_IDX,
            ShNetInfo, ShSysInfo, WireReader, WireWriter, encode_exec_response, encode_fs_entry,
            encode_initrd_entry, encode_snap_entry, encode_store_obj_record, sh_op,
        };

        let slot_size = slab.slot_size() as usize;
        let req_bytes: Vec<u8> = if sqe.len > 0
            && sqe.slab_slot == slab.slab_slot()
            && sqe.slab_gen == slab.slab_gen()
            && let Some(slice) = slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
        {
            slice.to_vec()
        } else {
            Vec::new()
        };

        let mut reply_slab = |bytes: &[u8]| -> Cqe {
            let n = bytes.len().min(slot_size);
            if n == 0 || slab.write_from(SH_RESP_SLOT_IDX, 0, &bytes[..n]) {
                Cqe::slab(
                    sqe.user_data,
                    n as i64,
                    0,
                    slab.slab_slot(),
                    slab.slab_gen(),
                    SH_RESP_SLOT_IDX,
                    0,
                )
            } else {
                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
            }
        };

        match sqe.opcode {
            sh_op::CONSOLE_WRITE => {
                if let Ok(s) = core::str::from_utf8(&req_bytes) {
                    self.write_str(s);
                }
                (
                    Cqe::slab(
                        sqe.user_data,
                        req_bytes.len() as i64,
                        0,
                        slab.slab_slot(),
                        slab.slab_gen(),
                        SH_REQ_SLOT_IDX,
                        0,
                    ),
                    false,
                )
            }
            sh_op::CONSOLE_READ => {
                let want = (sqe.len as usize).min(slot_size);
                let mut buf = vec![0u8; want];
                let (n, sak) = self.read_console_filtered(want, &mut buf);
                (reply_slab(&buf[..n]), sak)
            }
            sh_op::CONSOLE_WAIT => {
                let timeout_ms = sqe.args[0].min(100);
                let want = (sqe.len as usize).min(slot_size);
                let mut buf = vec![0u8; want];
                let (mut n, mut sak) = self.read_console_filtered(want, &mut buf);
                if n == 0 && !sak && timeout_ms > 0 {
                    self.wait_for_input_or_timeout(timeout_ms);
                    let (n2, sak2) = self.read_console_filtered(want, &mut buf);
                    n = n2;
                    sak = sak2;
                }
                (reply_slab(&buf[..n]), sak)
            }
            sh_op::MONOTONIC_NS => (
                Cqe {
                    user_data: sqe.user_data,
                    result: errno::OK,
                    flags: 0,
                    aux32: 0,
                    aux64: self.monotonic_ns(),
                },
                false,
            ),
            sh_op::SYS_INFO => {
                let info = self.sys_info();
                let wire = ShSysInfo {
                    online_cpus: info.online_cpus,
                    iommu_kind: info.iommu_kind,
                    total_frames: info.total_frames,
                    free_frames: info.free_frames,
                    sqpoll_serviced: info.sqpoll_serviced,
                };
                (reply_slab(&wire.to_bytes()), false)
            }
            sh_op::WALL_CLOCK => match self.wall_clock_unix_secs() {
                Some(secs) => (
                    Cqe {
                        user_data: sqe.user_data,
                        result: 1,
                        flags: 0,
                        aux32: 0,
                        aux64: secs,
                    },
                    false,
                ),
                None => (Cqe::simple(sqe.user_data, 0, 0), false),
            },
            sh_op::RANDOM_BYTES => {
                let want = (sqe.len as usize).min(slot_size);
                let mut buf = vec![0u8; want];
                match self.random_bytes(&mut buf) {
                    Ok(n) => (reply_slab(&buf[..n]), false),
                    Err(e) => (Cqe::simple(sqe.user_data, e, 0), false),
                }
            }
            sh_op::LIST_INITRD => {
                let list = self.list_initrd();
                let mut out = vec![0u8; slot_size];
                let mut w = WireWriter::new(&mut out);
                let _ = w.write_u16(0);
                let mut count = 0u16;
                for (name, size) in list {
                    if !encode_initrd_entry(&mut w, &name, size as u32) {
                        break;
                    }
                    count = count.saturating_add(1);
                }
                let _ = w.patch_u16(0, count);
                let len = w.finish();
                (reply_slab(&out[..len]), false)
            }
            sh_op::FS_LS => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_str16() {
                    Some(path) => match self.fs_ls(path) {
                        Ok(entries) => {
                            let max_resp = (sqe.args[0] as usize).clamp(4, slot_size);
                            let mut out = vec![0u8; max_resp];
                            let mut w = WireWriter::new(&mut out);
                            let _ = w.write_u16(0);
                            let mut count = 0u16;
                            for e in entries {
                                if !encode_fs_entry(&mut w, &e.name, e.size, e.is_dir) {
                                    break;
                                }
                                count = count.saturating_add(1);
                            }
                            let _ = w.patch_u16(0, count);
                            let len = w.finish();
                            reply_slab(&out[..len])
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::FS_CAT => {
                let mut r = WireReader::new(&req_bytes);
                let max_resp = (sqe.args[0] as usize).min(slot_size);
                let cqe = match r.read_str16() {
                    Some(path) => match self.fs_cat(path, max_resp) {
                        Ok(data) => reply_slab(&data[..data.len().min(max_resp)]),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::EXT4_MKDIR => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(p) => self.ext4_mkdir(p).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::EXT4_WRITE => {
                let mut r = WireReader::new(&req_bytes);
                let res = match (r.read_str16(), r.read_bytes16()) {
                    (Some(p), Some(d)) => self.ext4_write(p, d).err().unwrap_or(errno::OK),
                    _ => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::EXT4_RM => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(p) => self.ext4_rm(p).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_QUERY => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_u16() {
                    Some(fc) => {
                        let mut filters: Vec<(&str, &str)> = Vec::new();
                        let mut ok = true;
                        for _ in 0..fc {
                            if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                filters.push((k, v));
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        if !ok {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        } else {
                            match self.store_query(&filters) {
                                Ok(objs) => {
                                    let max_resp = (sqe.args[0] as usize).clamp(4, slot_size);
                                    let mut out = vec![0u8; max_resp];
                                    let mut w = WireWriter::new(&mut out);
                                    let _ = w.write_u16(0);
                                    let mut count = 0u16;
                                    for o in &objs {
                                        let tag_refs: Vec<(&str, &str)> = o
                                            .tags
                                            .iter()
                                            .map(|(k, v)| (k.as_str(), v.as_str()))
                                            .collect();
                                        if !encode_store_obj_record(
                                            &mut w,
                                            o.id,
                                            &o.name,
                                            o.size as u64,
                                            o.generation,
                                            o.sealed,
                                            &tag_refs,
                                        ) {
                                            break;
                                        }
                                        count = count.saturating_add(1);
                                    }
                                    let _ = w.patch_u16(0, count);
                                    let len = w.finish();
                                    reply_slab(&out[..len])
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_PUT => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match (r.read_str16(), r.read_u16()) {
                    (Some(name), Some(tc)) => {
                        let mut tags: Vec<(&str, &str)> = Vec::new();
                        let mut ok = true;
                        for _ in 0..tc {
                            if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                tags.push((k, v));
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        match (ok, r.read_bytes16()) {
                            (true, Some(data)) => match self.store_put(name, &tags, data) {
                                Ok(id) => Cqe::simple(sqe.user_data, id as i64, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_APPEND => {
                let mut r = WireReader::new(&req_bytes);
                let res = match (r.read_str16(), r.read_bytes16()) {
                    (Some(n), Some(d)) => self.store_append(n, d).err().unwrap_or(errno::OK),
                    _ => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_GET => {
                let mut r = WireReader::new(&req_bytes);
                let max_resp = (sqe.args[0] as usize).min(slot_size);
                let cqe = match r.read_str16() {
                    Some(name) => match self.store_get(name) {
                        Ok(data) => reply_slab(&data[..data.len().min(max_resp)]),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_TAG_EDIT => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match (r.read_str16(), r.read_u16()) {
                    (Some(name), Some(ac)) => {
                        let mut add = Vec::new();
                        let mut ok = true;
                        for _ in 0..ac {
                            if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                add.push((k, v));
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        let mut rem = Vec::new();
                        if ok {
                            if let Some(rc) = r.read_u16() {
                                for _ in 0..rc {
                                    if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                        rem.push((k, v));
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                            } else {
                                ok = false;
                            }
                        }
                        if !ok {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        } else {
                            match self.store_tag_edit(name, &add, &rem) {
                                Ok(updated) => {
                                    let max_resp = (sqe.args[0] as usize).clamp(4, slot_size);
                                    let mut out = vec![0u8; max_resp];
                                    let mut w = WireWriter::new(&mut out);
                                    let refs: Vec<(&str, &str)> = updated
                                        .iter()
                                        .map(|(k, v)| (k.as_str(), v.as_str()))
                                        .collect();
                                    let _ = w.write_kv_list(&refs);
                                    let len = w.finish();
                                    reply_slab(&out[..len])
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_SEAL => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(n) => self.store_seal(n).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_DELETE => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(n) => self.store_delete(n).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::STORE_SNAP_CREATE => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_str16() {
                    Some(n) => match self.store_snap_create(n) {
                        Ok(txg) => Cqe::simple(sqe.user_data, txg as i64, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_SNAP_LIST => {
                let cqe = match self.store_snap_list() {
                    Ok(snaps) => {
                        let max_resp = (sqe.len as usize).clamp(4, slot_size);
                        let mut out = vec![0u8; max_resp];
                        let mut w = WireWriter::new(&mut out);
                        let _ = w.write_u16(0);
                        let mut count = 0u16;
                        for s in snaps {
                            if !encode_snap_entry(&mut w, &s.name, s.txg, s.object_count as u32) {
                                break;
                            }
                            count = count.saturating_add(1);
                        }
                        let _ = w.patch_u16(0, count);
                        let len = w.finish();
                        reply_slab(&out[..len])
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::STORE_ROLLBACK => {
                let mut r = WireReader::new(&req_bytes);
                let res = match r.read_str16() {
                    Some(n) => self.store_rollback(n).err().unwrap_or(errno::OK),
                    None => errno::ERR_INVAL,
                };
                (Cqe::simple(sqe.user_data, res, 0), false)
            }
            sh_op::NET_INFO => {
                let cqe = match self.net_info() {
                    Ok(ni) => {
                        let wire = ShNetInfo {
                            mac: ni.mac,
                            _pad: [0; 2],
                            ip: ni.ip,
                            mask: ni.mask,
                            gateway: ni.gateway,
                            iommu_kind: ni.iommu_kind,
                        };
                        reply_slab(&wire.to_bytes())
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::NET_DNS_RESOLVE => {
                let mut r = WireReader::new(&req_bytes);
                let cqe = match r.read_str16() {
                    Some(host) => match self.net_dns_resolve(host) {
                        Ok(ip) => Cqe {
                            user_data: sqe.user_data,
                            result: errno::OK,
                            flags: 0,
                            aux32: u32::from_be_bytes(ip),
                            aux64: 0,
                        },
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    },
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::NET_PING => {
                let ip = (sqe.args[0] as u32).to_be_bytes();
                let seq = sqe.args[1] as u16;
                let cqe = match self.net_ping(ip, seq) {
                    Ok(rtt_us) => Cqe::simple(sqe.user_data, rtt_us as i64, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }
            sh_op::NET_HTTP_GET => {
                let mut r = WireReader::new(&req_bytes);
                let ip = (sqe.args[0] as u32).to_be_bytes();
                let port = sqe.args[1] as u16;
                let use_tls = (sqe.args[2] & SH_HTTP_FLAG_TLS) != 0;
                let max_resp = (sqe.args[3] as usize).min(slot_size);
                let cqe = match (r.read_str16(), r.read_str16()) {
                    (Some(host_hdr), Some(path)) => {
                        let res = if use_tls {
                            self.net_https_get(ip, port, host_hdr, path)
                        } else {
                            self.net_http_get(ip, port, host_hdr, path)
                        };
                        match res {
                            Ok(bytes) => reply_slab(&bytes[..bytes.len().min(max_resp)]),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            sh_op::EXEC_USER_PROGRAM => {
                let mut r = WireReader::new(&req_bytes);
                let capture = (sqe.args[0] & SH_EXEC_FLAG_CAPTURE_STDOUT) != 0;
                let max_resp = (sqe.args[1] as usize).clamp(16, slot_size);
                let cqe = match (r.read_str16(), r.read_u16()) {
                    (Some(name), Some(argc)) => {
                        let mut arg_strs: Vec<&str> = Vec::new();
                        let mut ok = true;
                        for _ in 0..argc {
                            if let Some(a) = r.read_str16() {
                                arg_strs.push(a);
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        let mut env_pairs: Vec<(&str, &str)> = Vec::new();
                        if ok {
                            if let Some(ec) = r.read_u16() {
                                for _ in 0..ec {
                                    if let (Some(k), Some(v)) = (r.read_str16(), r.read_str16()) {
                                        env_pairs.push((k, v));
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                            } else {
                                ok = false;
                            }
                        }
                        if !ok {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        } else {
                            let mut cap_buf = String::new();
                            let exec_res = if capture {
                                self.exec_user_only_program(
                                    name,
                                    &arg_strs,
                                    &env_pairs,
                                    Some(&mut cap_buf),
                                )
                            } else {
                                self.exec_user_only_program(name, &arg_strs, &env_pairs, None)
                            };
                            match exec_res {
                                Ok(opt_code) => {
                                    let (found, code) = match opt_code {
                                        Some(c) => (true, c),
                                        None => (false, 0),
                                    };
                                    let mut out = vec![0u8; max_resp];
                                    let max_cap = max_resp.saturating_sub(16);
                                    let cap_slice = &cap_buf.as_bytes()[..cap_buf.len().min(max_cap)];
                                    match encode_exec_response(&mut out, found, code, cap_slice) {
                                        Some(len) => reply_slab(&out[..len]),
                                        None => Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0),
                                    }
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }
            _ => (Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0), false),
        }
    }

    /// Run Cairn's least-privilege standalone `TrustTier::User` shell (`sh`) supervised by `init`,
    /// intercepting `Ctrl+]` (`0x1D`, Secure Attention Key) upstream to toggle cleanly into
    /// `cairn_sh::run_admin_session` (Trusted Admin Console) and back.
    pub(crate) fn run_user_shell_with_sak(&mut self) -> ! {
        let Some(sh_elf) = self.archive.find("sh") else {
            cairn_sh::run_shell(self);
        };
        let sh_quota_bytes = proportional_child_quota(self.sys_info().total_frames);

        loop {
            let attach_res = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                attach_consumer_ring(sys, &mut self.next_ud, SH_IPC_GROUP, SH_RING_VA, CAP_SH_ENDPOINT)
            };
            let Ok((mut peer_cons, slab, db_cap)) = attach_res else {
                cairn_sh::run_shell(self);
            };

            let ud_qs = self.alloc_ud();
            if self
                .submit(sqe_quota_split(
                    CapId::SELF_QUOTA,
                    sh_quota_bytes,
                    CAP_SHELL_USER_QUOTA,
                    ud_qs,
                ))
                .is_err()
            {
                let ud_e = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(CAP_SH_ENDPOINT, sqe_flags::FORCE_CASCADE, ud_e));
                let ud_d = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_d));
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, SH_RING_VA);
                cairn_sh::run_shell(self);
            }

            let cfg = SpawnConfig {
                quota_cap: CAP_SHELL_USER_QUOTA,
                trust_tier: TrustTier::User,
                ipc_group: SH_IPC_GROUP,
                role: spawn_role::IPC_PRODUCER,
                loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
            };
            let spawn_res = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                spawn_elf_from_bytes(sys, sh_elf, cfg, &mut self.next_ud)
            };
            let Ok((sh_cap, sh_dom_id)) = spawn_res else {
                let ud_q = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(CAP_SHELL_USER_QUOTA, sqe_flags::FORCE_CASCADE, ud_q));
                let ud_e = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(CAP_SH_ENDPOINT, sqe_flags::FORCE_CASCADE, ud_e));
                let ud_d = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_d));
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, SH_RING_VA);
                cairn_sh::run_shell(self);
            };

            self.tracked.push(TrackedDomain {
                alias: String::from("sh"),
                cap_id: sh_cap,
                domain_id: sh_dom_id,
                trust_tier: TrustTier::User,
                quota_cap: Some(CAP_SHELL_USER_QUOTA),
                launch_env: Vec::new(),
                elf_name: Some(String::from("sh")),
                quota_bytes: sh_quota_bytes,
                restart_policy: RestartPolicy::Never,
                restarts: 0,
                max_restarts: 0,
            });

            let mut idle_polls = 0u32;
            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut sak_requested = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    idle_polls = 0;
                    let (reply, sak) = self.handle_sh_rpc_sqe(sqe, slab);
                    if sak {
                        sak_requested = true;
                    }
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    push_proc_cqe(&mut peer_cons, sys, reply);
                }

                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                    let ud = self.alloc_ud();
                    let _ = self.submit(Sqe {
                        opcode: opcode::OP_DOORBELL_RING,
                        cap_or_grant: db_cap.raw(),
                        user_data: ud,
                        ..Sqe::default()
                    });
                }

                if sak_requested {
                    cairn_sh::run_admin_session(self);
                    self.write_str("\x1b[32m[SAK] Returned to least-privilege User sh (press Ctrl+] anytime for Admin).\x1b[0m\r\n");
                    continue;
                }

                // Periodically verify `sh` and supervised `boot.tree` services are alive;
                // auto-restart faulted supervised services live without dropping the session.
                idle_polls = idle_polls.wrapping_add(1);
                if idle_polls % 64 == 0 {
                    let _ = self.poll_supervised_restarts();
                    let ud_ins = self.alloc_ud();
                    match self.submit(sqe_inspect_domain(sh_cap, ud_ins)) {
                        Ok(cqe)
                            if cqe.result == domain_state::FAULTED
                                || cqe.result == domain_state::EXITED =>
                        {
                            self.write_str(&format!(
                                "\r\n\x1b[33m[init] User sh (dom={sh_dom_id}) terminated (state={}); restarting...\x1b[0m\r\n",
                                domain_state_name(cqe.result)
                            ));
                            break;
                        }
                        Err(_) => break,
                        _ => {}
                    }
                }

                if !handled {
                    if idle_polls < 32 {
                        let _ = ring_enter(enter_flags::YIELD, 0, 0);
                    } else {
                        let active_bitmap = unsafe { self.boot.active_bitmap() };
                        let _ = active_bitmap.drain_range(1, |_| {});
                        if let Some(sys) = self.sys.as_mut() {
                            let _ = sys.drain_cq(|_| {});
                        }
                        let now = self.monotonic_ns();
                        let deadline = now.saturating_add(10_000_000); // 10 ms tickless park
                        let _ = ring_enter(enter_flags::WAIT, 1, deadline);
                    }
                }
            }

            self.tracked.retain(|d| d.cap_id != sh_cap);
            let ud_c = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(sh_cap, sqe_flags::FORCE_CASCADE, ud_c));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(CAP_SHELL_USER_QUOTA, sqe_flags::FORCE_CASCADE, ud_q));
            let ud_e = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(CAP_SH_ENDPOINT, sqe_flags::FORCE_CASCADE, ud_e));
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_d));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, SH_RING_VA);
        }
    }
}

impl ShellHost for InitShellHost {
    fn read_byte(&mut self) -> Option<u8> {
        if self.rx_head >= self.rx_len && self.poll_console_rx() == 0 {
            return None;
        }
        let b = self.rx_buf[self.rx_head];
        self.rx_head += 1;
        Some(b)
    }

    fn write_str(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        if let Some((tty, _, _)) = self.tty.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if tty.write(sys, s.as_bytes()).is_ok() {
                return;
            }
        }
        let slab = self.slab;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let mut console = Console::new(sys, slab, &mut self.next_ud);
        let _ = console.write_str(s);
        console.flush();
    }

    fn wait_for_input_or_timeout(&mut self, timeout_ms: u64) {
        if self.poll_console_rx() > 0 {
            return;
        }
        let start = self.monotonic_ns();
        let end = start.saturating_add(timeout_ms.saturating_mul(1_000_000));
        let active_bitmap = unsafe { self.boot.active_bitmap() };
        loop {
            if self.poll_console_rx() > 0 {
                return;
            }
            let now = self.monotonic_ns();
            if now >= end {
                return;
            }
            // Drain any already-consumed doorbell bits and System CQEs before parking so
            // Ring-0 puts Core 0 into WFI/HLT instead of returning immediately.
            let _ = active_bitmap.drain_range(1, |_| {});
            if let Some(sys) = self.sys.as_mut() {
                let _ = sys.drain_cq(|_| {});
            }
            let slice_deadline = now.saturating_add(INPUT_POLL_SLICE_NS).min(end).max(1);
            let _ = ring_enter(enter_flags::WAIT, 1, slice_deadline);
            self.supervise_poll_ticks = self.supervise_poll_ticks.wrapping_add(1);
            if self.supervise_poll_ticks % 16 == 0 {
                let _ = self.poll_supervised_restarts();
            }
        }
    }

    fn monotonic_ns(&mut self) -> u64 {
        let ud = self.alloc_ud();
        match self.submit(sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, ud)) {
            Ok(cqe) => cqe.aux64,
            Err(_) => 0,
        }
    }

    fn sys_info(&mut self) -> ShellSysInfo {
        let ud0 = self.alloc_ud();
        let (online_cpus, total_frames) =
            match self.submit(sqe_sys_info(sys_info_query::CPUS_AND_FRAMES, ud0)) {
                Ok(cqe) => (cqe.result as u32, cqe.aux64),
                Err(_) => (1, 0),
            };
        let ud1 = self.alloc_ud();
        let (free_frames, sqpoll_serviced) =
            match self.submit(sqe_sys_info(sys_info_query::FREE_AND_SQPOLL, ud1)) {
                Ok(cqe) => (cqe.result as u64, cqe.aux64),
                Err(_) => (0, 0),
            };
        let ud3 = self.alloc_ud();
        let iommu_kind = match self.submit(sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, ud3)) {
            Ok(cqe) => cqe.aux32,
            Err(_) => iommu_kind::IDENTITY_FALLBACK,
        };
        ShellSysInfo {
            online_cpus,
            total_frames,
            free_frames,
            sqpoll_serviced,
            iommu_kind,
            arch_name: arch_name(),
        }
    }

    fn pci_devices(&mut self) -> Vec<ShellPciDev> {
        let mut out = Vec::new();
        for dev_idx in 0..MAX_PCI_DEVICES {
            let ud = self.alloc_ud();
            let Ok(id_cqe) = self.submit(sqe_pci_enum_info(dev_idx, pci_query::IDENTITY, 0, ud))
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

            let ud_bar = self.alloc_ud();
            let (bar0, bar0_size) =
                match self.submit(sqe_pci_enum_info(dev_idx, pci_query::BAR_INFO, 0, ud_bar)) {
                    Ok(cqe) => (cqe.aux64, cqe.result as u64),
                    Err(_) => (0, 0),
                };

            let ud_vc = self.alloc_ud();
            let has_virtio_caps = self
                .submit(sqe_pci_enum_info(dev_idx, pci_query::VIRTIO_CAP, 1, ud_vc))
                .is_ok();

            out.push(ShellPciDev {
                idx: dev_idx,
                bus,
                dev,
                func,
                vendor_id,
                device_id,
                class,
                subclass,
                irq_line,
                bar0,
                bar0_size,
                has_virtio_caps,
            });
        }
        out
    }

    fn list_domains(&mut self) -> Vec<ShellDomainEntry> {
        let snapshot: Vec<(String, CapId, u32, TrustTier)> = self
            .tracked
            .iter()
            .map(|d| (d.alias.clone(), d.cap_id, d.domain_id, d.trust_tier))
            .collect();

        let mut out = Vec::with_capacity(snapshot.len());
        for (alias, cap_id, domain_id, trust_tier) in snapshot {
            let ud_ins = self.alloc_ud();
            let state = match self.submit(sqe_inspect_domain(cap_id, ud_ins)) {
                Ok(cqe) => cqe.result,
                Err(_) => domain_state::EXITED,
            };

            let mut ring_enters = 0u64;
            let mut sqes_processed = 0u64;
            let mut faults_inline = 0u64;
            let mut faults_pager = 0u64;
            let mut quota_used = 0u64;
            let mut quota_limit = 0u64;
            let mut tap_active = false;

            let ud_tel = self.alloc_ud();
            if self
                .submit(sqe_telemetry_map(cap_id, SHELL_TELEMETRY_SCRATCH_VA, ud_tel))
                .is_ok()
            {
                let telem = unsafe { &*(SHELL_TELEMETRY_SCRATCH_VA as *const DomainTelemetry) };
                ring_enters = telem.ring_enters.load(Ordering::Acquire);
                sqes_processed = telem.sqes_processed.load(Ordering::Acquire);
                faults_inline = telem.page_faults_inline.load(Ordering::Acquire);
                faults_pager = telem.page_faults_pager.load(Ordering::Acquire);
                quota_used = telem.quota_used_bytes.load(Ordering::Acquire);
                quota_limit = telem.quota_limit_bytes.load(Ordering::Acquire);
                tap_active = telem.tap_active.load(Ordering::Acquire) != 0;
                self.unmap_self_page(SHELL_TELEMETRY_SCRATCH_VA);
            }

            out.push(ShellDomainEntry {
                alias,
                cap_id: cap_id.raw(),
                domain_id,
                trust_tier,
                state,
                ring_enters,
                sqes_processed,
                faults_inline,
                faults_pager,
                quota_used,
                quota_limit,
                tap_active,
            });
        }
        out
    }

    fn inspect_caps(&mut self, target_cap: CapId) -> Result<Vec<ShellCapEntry>, i64> {
        let mut entries = Vec::new();
        for slot in 0..128u32 {
            let ud = self.alloc_ud();
            let cqe = self.submit(sqe_cap_inspect(target_cap, slot, ud))?;
            if cqe.result > 0 {
                entries.push(ShellCapEntry {
                    slot,
                    kind_tag: cqe.result as u16,
                    rights: cqe.aux32,
                    cdt_node: (cqe.aux64 >> 32) as u32,
                    object_id: (cqe.aux64 & 0xFFFF_FFFF) as u32,
                    revoking: (cqe.flags & cqe_flags::REVOKED) != 0,
                });
            }
        }
        Ok(entries)
    }

    fn read_flight_records(&mut self, target_cap: CapId) -> Result<(Vec<FlightRecord>, u64), i64> {
        let ud = self.alloc_ud();
        let _ = self.submit(sqe_flight_recorder_map(
            target_cap,
            SHELL_FLIGHT_SCRATCH_VA,
            ud,
        ))?;

        let flight = unsafe { &*(SHELL_FLIGHT_SCRATCH_VA as *const FlightRecorderPage) };
        let write_seq = flight.write_seq.load(Ordering::Acquire);
        let mut cursor = write_seq.saturating_sub(FLIGHT_RECORDER_SLOTS as u64);
        let mut records = Vec::new();
        while let Some((rec, _dropped)) = flight.read_next(&mut cursor) {
            if rec.event_kind != 0 {
                records.push(rec);
            }
        }

        self.unmap_self_page(SHELL_FLIGHT_SCRATCH_VA);
        Ok((records, write_seq))
    }

    fn tap_snapshot(&mut self, ipc_group: u32) -> Result<ShellTapSnapshot, i64> {
        let ud_att = self.alloc_ud();
        let _ = self.submit(sqe_ring_tap_attach(ipc_group, RING_TAP_BASE_VA, 0, ud_att))?;

        let (
            upstream_sq_tail,
            upstream_cq_head,
            upstream_sq_head,
            upstream_cq_tail,
            downstream_sq_tail,
            downstream_cq_head,
            downstream_sq_head,
            downstream_cq_tail,
            slab_preview,
        ) = unsafe {
            let up_prod = &*(RING_TAP_BASE_VA as *const ProducerControl);
            let up_cons = &*((RING_TAP_BASE_VA + 0x1000) as *const ConsumerControl);
            let dn_prod = &*((RING_TAP_BASE_VA + 0x2000) as *const ProducerControl);
            let dn_cons = &*((RING_TAP_BASE_VA + 0x3000) as *const ConsumerControl);

            let slab_ptr = (RING_TAP_BASE_VA + 0x4000) as *const u8;
            let mut preview = Vec::with_capacity(64);
            for i in 0..64usize {
                preview.push(ptr::read_volatile(slab_ptr.add(i)));
            }
            (
                up_prod.sq_tail.load(Ordering::Acquire),
                up_prod.cq_head.load(Ordering::Acquire),
                up_cons.sq_head.load(Ordering::Acquire),
                up_cons.cq_tail.load(Ordering::Acquire),
                dn_prod.sq_tail.load(Ordering::Acquire),
                dn_prod.cq_head.load(Ordering::Acquire),
                dn_cons.sq_head.load(Ordering::Acquire),
                dn_cons.cq_tail.load(Ordering::Acquire),
                preview,
            )
        };

        let ud_det = self.alloc_ud();
        let _ = self.submit(sqe_ring_tap_detach(ipc_group, ud_det));

        Ok(ShellTapSnapshot {
            ipc_group,
            upstream_sq_tail,
            upstream_sq_head,
            upstream_cq_tail,
            upstream_cq_head,
            downstream_sq_tail,
            downstream_sq_head,
            downstream_cq_tail,
            downstream_cq_head,
            slab_preview,
        })
    }

    fn list_initrd(&mut self) -> Vec<(String, usize)> {
        let mut out = Vec::new();
        for entry in self.archive.iter() {
            if !entry.is_dir {
                out.push((String::from(entry.name), entry.data.len()));
            }
        }
        out
    }

    fn program_abi_layer(&mut self, name: &str) -> &'static str {
        self.archive
            .find(name)
            .map(|b| cairn_std::elf::cairn_abi_layer(b).as_str())
            .unwrap_or("native")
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
        let elf_bytes = self.archive.find(elf_name).ok_or(errno::ERR_INVAL)?;
        let quota_slot = self.alloc_shell_quota_slot()?;

        let ud_qs = self.alloc_ud();
        let _ = self.submit(sqe_quota_split(
            CapId::SELF_QUOTA,
            quota_bytes,
            quota_slot,
            ud_qs,
        ))?;

        let cfg = SpawnConfig::standalone(quota_slot, tier);
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        let (cap_id, domain_id) = match spawn_res {
            Ok(v) => v,
            Err(e) => {
                let ud_rev = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(quota_slot, sqe_flags::FORCE_CASCADE, ud_rev));
                return Err(e);
            }
        };

        let assigned_alias = self.unique_alias(alias, elf_name, domain_id);
        self.tracked.push(TrackedDomain {
            alias: assigned_alias.clone(),
            cap_id,
            domain_id,
            trust_tier: tier,
            quota_cap: Some(quota_slot),
            launch_env: launch_env
                .iter()
                .map(|&(k, v)| (String::from(k), String::from(v)))
                .collect(),
            elf_name: Some(String::from(elf_name)),
            quota_bytes,
            restart_policy: RestartPolicy::Never,
            restarts: 0,
            max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
        });
        Ok((assigned_alias, cap_id, domain_id))
    }

    fn revoke_cap(&mut self, cap_id: CapId) -> Result<u64, i64> {
        if cap_id == CapId::SELF_DOMAIN {
            return Err(errno::ERR_PERM);
        }

        // If revoking a live autostarted service (tty0, broker-svc, store0, or net0), detach its ring cleanly.
        let mut extra_db_unmap: Option<(CapId, u64, Option<CapId>)> = None;
        if let Some((_, tty_dom, tty_db)) = &self.tty
            && *tty_dom == cap_id
        {
            let db = *tty_db;
            let (mut tty, _, _) = self.tty.take().expect("tty missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = tty.shutdown_service(sys);
            extra_db_unmap = Some((db, TTY_SVC_RING_VA, None));
        } else if let Some((_, brk_dom, brk_db)) = &self.broker
            && *brk_dom == cap_id
        {
            let db = *brk_db;
            let (mut broker, _, _) = self.broker.take().expect("broker missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = broker.shutdown_service(sys);
            extra_db_unmap = Some((db, BROKER_RING_VA, None));
        } else if let Some((_, st_dom, st_db)) = &self.store_svc
            && *st_dom == cap_id
        {
            let db = *st_db;
            let (mut store_svc, _, _) = self.store_svc.take().expect("store_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = store_svc.shutdown_service(sys);
            extra_db_unmap = Some((db, STORE_SVC_RING_VA, Some(CAP_SHELL_STORE_ENDPOINT)));
        } else if let Some((_, net_dom, net_db)) = &self.net_svc
            && *net_dom == cap_id
        {
            let db = *net_db;
            let (mut net_svc, _, _) = self.net_svc.take().expect("net_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = net_svc.shutdown_service(sys);
            extra_db_unmap = Some((db, NET_SVC_RING_VA, None));
        }

        let ud = self.alloc_ud();
        let cqe = self.submit(sqe_cap_revoke(cap_id, sqe_flags::FORCE_CASCADE, ud))?;
        let mut total = cqe.result as u64;

        if let Some((db_cap, ring_va, ep_opt)) = extra_db_unmap {
            if let Some(ep_cap) = ep_opt {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(Sqe {
                    opcode: opcode::OP_CAP_CLOSE,
                    cap_or_grant: ep_cap.raw(),
                    user_data: ud_ep,
                    ..Sqe::default()
                });
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, ring_va);
        }

        if let Some(pos) = self.tracked.iter().position(|d| d.cap_id == cap_id) {
            let removed = self.tracked.remove(pos);
            if let Some(qcap) = removed.quota_cap {
                let ud_q = self.alloc_ud();
                if let Ok(qcqe) = self.submit(sqe_cap_revoke(qcap, sqe_flags::FORCE_CASCADE, ud_q)) {
                    total = total.saturating_add(qcqe.result as u64);
                }
            }
        }
        Ok(total)
    }

    fn revoke_domain(&mut self, domain_id: u32) -> Result<u64, i64> {
        let cap_id = self
            .tracked
            .iter()
            .find(|d| d.domain_id == domain_id)
            .or_else(|| self.tracked.iter().find(|d| d.cap_id.raw() == domain_id))
            .map(|d| d.cap_id)
            .ok_or(errno::ERR_BADCAP)?;
        self.revoke_cap(cap_id)
    }

    fn blk_info(&mut self) -> Result<(u64, u32, String), i64> {
        self.ensure_blk_mounted()?;
        let (drv, vol) = self.blk.as_ref().ok_or(errno::ERR_INVAL)?;
        let label = vol.label();
        let summary = if label.is_empty() {
            format!("{} (part LBA {})", fat_kind_name(vol.kind()), vol.partition_lba())
        } else {
            format!(
                "{} (part LBA {}, label \"{}\")",
                fat_kind_name(vol.kind()),
                vol.partition_lba(),
                label
            )
        };
        Ok((drv.capacity_sectors(), drv.iommu_kind(), summary))
    }

    fn blk_read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], i64> {
        self.ensure_blk_mounted()?;
        let (drv, _vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        let mut buf = [0u8; SECTOR_SIZE];
        drv.read_sector(lba, &mut buf)?;
        Ok(buf)
    }

    fn fs_ls(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            self.ensure_ext4()?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let raw = ext4.list_dir(sub)?;
            let mut entries = Vec::new();
            for e in raw {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                let size = if e.is_dir {
                    0
                } else {
                    ext4.stat_ino(e.ino)
                        .map(|s| s.size.min(u32::MAX as u64) as u32)
                        .unwrap_or(0)
                };
                entries.push(ShellFsEntry {
                    name: e.name,
                    size,
                    is_dir: e.is_dir,
                });
            }
            return Ok(entries);
        }

        self.ensure_blk_mounted()?;
        let mut entries = Vec::new();
        {
            let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
            vol.list_dir(drv, path, |e| {
                entries.push(ShellFsEntry {
                    name: String::from(e.name_str()),
                    size: e.size,
                    is_dir: e.is_dir,
                });
            })?;
        }

        if (path == "/" || path.is_empty())
            && self.has_ext4_disk()
            && !entries.iter().any(|e| e.name == "ext4")
        {
            entries.push(ShellFsEntry {
                name: String::from("ext4"),
                size: 0,
                is_dir: true,
            });
        }
        Ok(entries)
    }

    fn fs_list(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64> {
        self.fs_ls(path)
    }

    fn fs_cat(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            self.ensure_ext4()?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let mut bytes = ext4.read_file(sub)?;
            if bytes.len() > max_bytes {
                bytes.truncate(max_bytes);
            }
            return Ok(bytes);
        }

        self.ensure_blk_mounted()?;
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = vol.stat(drv, path)?;
        if meta.is_dir {
            return Err(errno::ERR_INVAL);
        }
        let read_len = (meta.size as usize).min(max_bytes);
        let mut buf = vec![0u8; read_len];
        let n = vol.read_file(drv, path, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn boot_tree_source(&mut self) -> Option<String> {
        self.boot_tree_source_supervised()
    }

    fn store_query(&mut self, filters: &[(&str, &str)]) -> Result<Vec<ShellStoreObj>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; 4096];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let len = svc.query_raw(sys, filters, &mut buf)?;
            let mut r = WireReader::new(&buf[..len]);
            let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
            let mut out = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let hdr = decode_obj_record_header(&mut r).ok_or(errno::ERR_INVAL)?;
                let mut tags = Vec::with_capacity(hdr.tag_count as usize);
                for _ in 0..hdr.tag_count {
                    let (k, v) = decode_kv_pair(&mut r).ok_or(errno::ERR_INVAL)?;
                    tags.push((String::from(k), String::from(v)));
                }
                out.push(ShellStoreObj {
                    id: hdr.id,
                    name: String::from(hdr.name),
                    size: hdr.size,
                    generation: hdr.generation,
                    sealed: hdr.sealed,
                    tags,
                });
            }
            return Ok(out);
        }
        self.ensure_store()?;
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        let out = store
            .query(filters)
            .into_iter()
            .map(|m| {
                let name = m
                    .name()
                    .map(String::from)
                    .unwrap_or_else(|| format!("#{}", m.id));
                let tags = m.tags.into_iter().map(|t| (t.key, t.val)).collect();
                ShellStoreObj {
                    id: m.id,
                    name,
                    size: m.size,
                    generation: m.generation,
                    sealed: m.sealed,
                    tags,
                }
            })
            .collect();
        Ok(out)
    }

    fn store_put(
        &mut self,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        let has_created_at = tags.iter().any(|(k, _)| *k == "created_at");
        let ts_str = if has_created_at {
            String::new()
        } else {
            format!("{}", self.monotonic_ns() / 1_000_000)
        };
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return if has_created_at {
                svc.put(sys, name, tags, data)
            } else {
                let mut merged: Vec<(&str, &str)> = Vec::with_capacity(tags.len() + 1);
                merged.extend_from_slice(tags);
                merged.push(("created_at", ts_str.as_str()));
                svc.put(sys, name, &merged, data)
            };
        }
        self.ensure_store()?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        if has_created_at {
            store.put_named(name, tags, data)
        } else {
            let mut merged: Vec<(&str, &str)> = Vec::with_capacity(tags.len() + 1);
            merged.extend_from_slice(tags);
            merged.push(("created_at", ts_str.as_str()));
            store.put_named(name, &merged, data)
        }
    }

    fn store_append(&mut self, name: &str, data: &[u8]) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.append(sys, name, data);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.append(id, data)
    }

    fn store_get(&mut self, name: &str) -> Result<Vec<u8>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; 4096];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let n = svc.get(sys, name, &mut buf)?;
            buf.truncate(n);
            return Ok(buf);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.read_all(id)
    }

    fn store_tag_edit(
        &mut self,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; 4096];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let len = svc.tag_edit_raw(sys, name, add, remove, &mut buf)?;
            let mut r = WireReader::new(&buf[..len]);
            let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
            let mut out = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let (k, v) = decode_kv_pair(&mut r).ok_or(errno::ERR_INVAL)?;
                out.push((String::from(k), String::from(v)));
            }
            return Ok(out);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        for &(k, v) in add {
            store.add_tag(id, k, v)?;
        }
        for &(k, v) in remove {
            store.remove_tag(id, k, v)?;
        }
        let meta = store.meta(id)?;
        Ok(meta
            .tags
            .iter()
            .map(|t| (t.key.clone(), t.val.clone()))
            .collect())
    }

    fn store_seal(&mut self, name: &str) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.seal(sys, name);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.seal(id)
    }

    fn store_delete(&mut self, name: &str) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.delete(sys, name);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.delete(id)
    }

    fn store_snap_create(&mut self, name: &str) -> Result<u64, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.snap_create(sys, name);
        }
        self.ensure_store()?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.snapshot(name)
    }

    fn store_snap_list(&mut self) -> Result<Vec<ShellStoreSnap>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; 4096];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let len = svc.snap_list_raw(sys, &mut buf)?;
            let mut r = WireReader::new(&buf[..len]);
            let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
            let mut out = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let s = decode_snap_record(&mut r).ok_or(errno::ERR_INVAL)?;
                out.push(ShellStoreSnap {
                    name: String::from(s.name),
                    txg: s.txg,
                    object_count: s.object_count as usize,
                });
            }
            return Ok(out);
        }
        self.ensure_store()?;
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        Ok(store
            .list_snapshots()
            .into_iter()
            .map(|s| ShellStoreSnap {
                name: s.name,
                txg: s.txg,
                object_count: s.object_count,
            })
            .collect())
    }

    fn store_rollback(&mut self, name: &str) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.rollback(sys, name);
        }
        self.ensure_store()?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.rollback(name)
    }

    fn ext4_mkdir(&mut self, path: &str) -> Result<(), i64> {
        self.ensure_ext4()?;
        let sub = ext4_subpath(path);
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.mkdir(sub).map(|_| ())
    }

    fn ext4_write(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        self.ensure_ext4()?;
        let sub = ext4_subpath(path);
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.write_file(sub, data)
    }

    fn ext4_rm(&mut self, path: &str) -> Result<(), i64> {
        self.ensure_ext4()?;
        let sub = ext4_subpath(path);
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.unlink(sub)
    }

    fn net_info(&mut self) -> Result<ShellNetInfo, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let info = svc.info(sys)?;
            return Ok(ShellNetInfo {
                mac: info.mac,
                ip: info.ip,
                mask: info.mask,
                gateway: info.gateway,
                iommu_kind: info.iommu_kind,
            });
        }
        self.ensure_net()?;
        let stack = self.net.as_ref().ok_or(errno::ERR_INVAL)?;
        let cfg = stack.config();
        Ok(ShellNetInfo {
            mac: stack.mac(),
            ip: cfg.ip.octets(),
            mask: cfg.mask.octets(),
            gateway: cfg.gateway.octets(),
            iommu_kind: stack.device().iommu_kind(),
        })
    }

    fn net_ping(&mut self, dst_ip: [u8; 4], seq: u16) -> Result<u64, i64> {
        if self.net_svc.is_some() {
            let t0 = self.monotonic_ns();
            {
                let (svc, _, _) = self.net_svc.as_mut().expect("net_svc missing");
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = svc.ping(sys, dst_ip, seq, 200_000)?;
            }
            let t1 = self.monotonic_ns();
            return Ok(t1.saturating_sub(t0) / 1_000);
        }
        self.ensure_net()?;
        let t0 = self.monotonic_ns();
        {
            let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
            let _ = stack.ping(Ipv4Addr(dst_ip), seq, 200_000, || {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            })?;
        }
        let t1 = self.monotonic_ns();
        Ok(t1.saturating_sub(t0) / 1_000)
    }

    fn net_http_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let url = format!("http://{host_hdr}:{port}{path}");
            let mut buf = vec![0u8; 4096];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let n = svc.http_get(sys, &url, Some(dst_ip), false, &mut buf)?;
            buf.truncate(n);
            return Ok(buf);
        }
        self.ensure_net()?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.http_get(Ipv4Addr(dst_ip), port, host_hdr, path, 500_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })
    }

    fn net_dns_resolve(&mut self, hostname: &str) -> Result<[u8; 4], i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.dns_resolve(sys, hostname, None);
        }
        self.ensure_net()?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let ip = stack.dns_resolve(Ipv4Addr::QEMU_DNS, hostname, 250_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(ip.octets())
    }

    fn net_https_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        self.net_https_get_with_opts(dst_ip, port, host_hdr, path, false)
    }

    fn net_https_get_with_opts(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
        insecure: bool,
    ) -> Result<Vec<u8>, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let url = format!("https://{host_hdr}:{port}{path}");
            let mut buf = vec![0u8; 4096];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let n = svc.http_get(sys, &url, Some(dst_ip), true, &mut buf)?;
            buf.truncate(n);
            return Ok(buf);
        }
        let mut entropy = [0u8; 64];
        if self.ensure_rng().is_ok()
            && let Some(rng) = self.rng.as_mut()
            && rng.fill_bytes(&mut entropy).is_ok()
        {
            // Hardware entropy from virtio-rng-pci.
        } else {
            // Deterministic fallback mixing monotonic clock if RNG device isn't attached.
            let mut seed = self.monotonic_ns() ^ 0x9E37_79B9_7F4A_7C15;
            for chunk in entropy.chunks_exact_mut(8) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                chunk.copy_from_slice(&seed.to_le_bytes());
            }
        }
        let now_unix_secs = self.wall_clock_unix_secs().unwrap_or(0);
        self.ensure_net()?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        if insecure {
            stack.https_get_insecure(
                Ipv4Addr(dst_ip),
                port,
                host_hdr,
                path,
                entropy,
                1_000_000,
                || {
                    let _ = ring_enter(enter_flags::YIELD, 0, 0);
                },
            )
        } else {
            stack.https_get_default_strict(
                Ipv4Addr(dst_ip),
                port,
                host_hdr,
                path,
                entropy,
                now_unix_secs,
                1_000_000,
                || {
                    let _ = ring_enter(enter_flags::YIELD, 0, 0);
                },
            )
        }
    }

    fn net_sntp_sync(&mut self, server_ip: [u8; 4]) -> Result<u64, i64> {
        let mono_ns = self.monotonic_ns();
        let local_port = 49_152u16.wrapping_add(((mono_ns >> 16) as u16) & 0x3FFF);
        let tx_ntp_secs = self
            .wall_clock_unix_secs()
            .map(|u| u.saturating_add(NTP_UNIX_EPOCH_DELTA))
            .unwrap_or(0);
        let req = encode_sntp_request(tx_ntp_secs);
        let dst = Ipv4Addr(server_ip);

        if self.net_svc.is_some() {
            let synced_unix = {
                let (svc, _, _) = self.net_svc.as_mut().expect("net_svc missing");
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut found: Option<u64> = None;
                let mut resp_buf = [0u8; 64];
                for _retry in 0..4 {
                    svc.udp_send(sys, server_ip, SNTP_PORT, local_port, &req)?;
                    if let Ok(Some((src_ip, src_port, n))) =
                        svc.udp_recv(sys, local_port, 60_000, &mut resp_buf)
                        && src_ip == server_ip
                        && src_port == SNTP_PORT
                        && let Some(ts) = parse_sntp_response(&resp_buf[..n])
                    {
                        found = Some(ts.unix_secs);
                        break;
                    }
                }
                found.ok_or(errno::ERR_TIMEOUT)?
            };
            let anchor_mono = self.monotonic_ns();
            self.sntp_sync_anchor = Some((synced_unix, anchor_mono));
            return Ok(synced_unix);
        }

        self.ensure_net()?;
        let mut yield_fn = || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        };
        let synced_unix = {
            let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
            stack.udp_send(dst, SNTP_PORT, local_port, &req, &mut yield_fn)?;

            const MAX_POLLS: usize = 250_000;
            const RETRY_INTERVAL: usize = MAX_POLLS / 4;
            let mut found: Option<u64> = None;
            for attempt in 0..MAX_POLLS {
                let _ = stack.poll_once()?;
                while let Some((src_ip, src_port, payload)) = stack.udp_recv(local_port) {
                    if src_ip == dst
                        && src_port == SNTP_PORT
                        && let Some(ts) = parse_sntp_response(&payload)
                    {
                        found = Some(ts.unix_secs);
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
                if attempt > 0 && attempt % RETRY_INTERVAL == 0 {
                    let _ = stack.udp_send(dst, SNTP_PORT, local_port, &req, &mut yield_fn);
                }
                yield_fn();
            }
            found.ok_or(errno::ERR_TIMEOUT)?
        };

        let anchor_mono = self.monotonic_ns();
        self.sntp_sync_anchor = Some((synced_unix, anchor_mono));
        Ok(synced_unix)
    }

    fn describe_service(&mut self, target: &str) -> Result<String, i64> {
        self.describe_service_supervised(target)
    }

    fn system_telemetry(&mut self) -> Option<ShellSystemTelemetry> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let page = ensure_sys_telemetry_mapped(sys, &mut self.next_ud).ok()?;
        let online_cpus = page.online_cpus.load(Ordering::Acquire);
        let cpu_count = (online_cpus as usize).clamp(1, MAX_TELEMETRY_CPUS);
        let mut cpus = Vec::with_capacity(cpu_count);
        for i in 0..cpu_count {
            let c = &page.cpus[i];
            cpus.push(ShellCpuStat {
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
        Some(ShellSystemTelemetry {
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
    }

    fn read_kmsg(&mut self) -> Result<(Vec<ShellKmsgEntry>, u64), i64> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let page = ensure_kmsg_mapped(sys, &mut self.next_ud)?;
        let mut cursor = 0u64;
        let mut total_dropped = 0u64;
        let mut entries = Vec::new();
        while let Some((entry, dropped)) = page.read_next(&mut cursor) {
            total_dropped = total_dropped.saturating_add(dropped);
            entries.push(ShellKmsgEntry {
                timestamp_ns: entry.timestamp_ns,
                cpu_id: entry.cpu_id,
                level: entry.level,
                subsys: entry.subsys,
                text: String::from(entry.as_str()),
            });
        }
        Ok((entries, total_dropped))
    }

    fn read_service_logs(&mut self, service: &str, max_lines: usize) -> Result<Vec<String>, i64> {
        if self.store_svc.is_some() {
            if service == "kmsg" {
                let (entries, _) = self.read_kmsg()?;
                let skip = entries.len().saturating_sub(max_lines);
                return Ok(entries
                    .into_iter()
                    .skip(skip)
                    .map(|e| format!("[{:>10}ms] {}", e.timestamp_ns / 1_000_000, e.text))
                    .collect());
            }
            let mut objs = self.store_query(&[("tag", "log"), ("service", service)])?;
            objs.sort_by_key(|o| o.id);
            let mut lines = Vec::new();
            for obj in objs {
                if let Ok(bytes) = self.store_get(&obj.name)
                    && let Ok(text) = core::str::from_utf8(&bytes)
                {
                    for line in text.lines() {
                        if !line.is_empty() {
                            lines.push(String::from(line));
                        }
                    }
                }
            }
            if lines.len() > max_lines {
                let drain = lines.len() - max_lines;
                lines.drain(..drain);
            }
            return Ok(lines);
        }
        self.ensure_store()?;
        let mut logger = RotatingLogger::default();
        if service == "kmsg" {
            let kmsg = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                ensure_kmsg_mapped(sys, &mut self.next_ud)?
            };
            let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
            let _ = logger.ingest_kmsg(store, kmsg, &mut self.kmsg_log_cursor);
        }
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        logger.read_service_logs(store, service, max_lines)
    }

    fn exec_program(&mut self, name: &str, args: &[&str]) -> Result<Option<i64>, i64> {
        self.exec_program_with_props(name, args, &[])
    }

    fn exec_program_with_props(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
    ) -> Result<Option<i64>, i64> {
        self.exec_program_inner(name, args, raw_props, None)
    }

    fn exec_program_capture(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        captured_out: &mut String,
    ) -> Result<Option<i64>, i64> {
        self.exec_program_inner(name, args, raw_props, Some(captured_out))
    }

    fn inspect_domain_env(&mut self, target: &str) -> Result<Vec<(String, String)>, i64> {
        let cap = if let Some(raw) = target.strip_prefix('@') {
            raw.parse::<u32>()
                .map(CapId)
                .map_err(|_| errno::ERR_INVAL)?
        } else if let Ok(slot) = target.parse::<u32>() {
            CapId(slot)
        } else {
            self.tracked
                .iter()
                .find(|d| d.alias == target)
                .map(|d| d.cap_id)
                .ok_or(errno::ERR_BADCAP)?
        };
        // Enforce capability-gated inspection: caller must hold `cap_rights::INSPECT` on this domain cap.
        let ud = self.alloc_ud();
        let cqe = self.submit(sqe_cap_inspect(CapId::SELF_DOMAIN, cap.raw(), ud))?;
        if cqe.result <= 0 {
            return Err(errno::ERR_BADCAP);
        }
        let rights = cqe.aux32;
        if (rights & cap_rights::INSPECT) == 0 {
            return Err(errno::ERR_PERM);
        }
        if let Some(dom) = self.tracked.iter().find(|d| d.cap_id == cap) {
            Ok(dom.launch_env.clone())
        } else {
            Err(errno::ERR_BADCAP)
        }
    }

    fn wall_clock_unix_secs(&mut self) -> Option<u64> {
        if let Some((base_unix, base_mono_ns)) = self.sntp_sync_anchor {
            let elapsed_secs = self.monotonic_ns().saturating_sub(base_mono_ns) / 1_000_000_000;
            return Some(base_unix.saturating_add(elapsed_secs));
        }
        let ud = self.alloc_ud();
        match self.submit(sqe_sys_info(4, ud)) {
            Ok(cqe) if cqe.result >= 0 && cqe.aux64 > 0 => Some(cqe.aux64),
            _ => None,
        }
    }

    fn random_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        self.ensure_rng()?;
        let rng = self.rng.as_mut().ok_or(errno::ERR_NOSYS)?;
        rng.fill_bytes(dst)
    }

    fn run_self_tests(&mut self) -> (u32, u32, u32) {
        // Release autostarted services and mounted PCI/IOMMU drivers so all 23 tests own
        // IRQs, IPC groups, and PCI devices cleanly.
        self.shutdown_boot_tree_services();
        self.shutdown_all_devices();

        let sys = self.sys.take().expect("SystemRing missing");
        let mut suite = TestSuite::with_next_ud(self.boot, sys, self.slab, self.next_ud);
        run_all_tests(&mut suite, self.archive);
        let (counts, sys, next_ud) = suite.finish_without_shutdown();
        self.sys = Some(sys);
        self.next_ud = next_ud;
        self.autostart_boot_tree_services();
        (counts.passed, counts.failed, counts.skipped)
    }

    fn shutdown(&mut self, exit_code: u32) -> ! {
        self.shutdown_boot_tree_services();
        self.shutdown_all_devices();
        let ud = self.alloc_ud();
        let sqe = sqe_system_shutdown(exit_code, ud);
        let sys = self.sys_mut();
        let _ = sys.push_sqe(sqe);
        let _ = sys.submit();
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }
}

