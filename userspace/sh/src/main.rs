#![no_std]
#![no_main]

//! Cairn OS least-privilege standalone `TrustTier::User` interactive shell (`sh`).
//!
//! Runs in its own isolated `TrustTier::User` domain with zero hardware, PCI, raw disk,
//! IOMMU, or capability-revocation authority. All non-privileged operations (console I/O,
//! `cairn-store`, `/ext4` & `/boot`, networking, clocks, entropy, `initrd` listing, and
//! User-tier program execution) flow over the `cairn.sh.v1` SPSC RPC ring to `init`.
//!
//! Pressing `Ctrl+]` (`0x1D`, Secure Attention Key) is intercepted by `init` on the
//! Trusted Path to toggle into the privileged `Trusted Admin Console`.

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::ptr::NonNull;

use cairn_abi::{
    CapId, ConsumerControl, Cqe, FlightRecord, PAGE_SIZE, ProducerControl,
    RingProducer, Sqe, TrustTier, enter_flags, errno, iommu_kind, opcode,
};
use cairn_rt::{ClockVdso, SlabView, SystemRing, UserBootstrap, bump_ud, ring_enter};
use cairn_sh::{
    ShellCapEntry, ShellDomainEntry, ShellFsEntry, ShellHost, ShellNetInfo, ShellPciDev,
    ShellPrivilege, ShellStoreObj, ShellStoreSnap, ShellSysInfo, ShellTapSnapshot,
};
use cairn_std::DemandZeroHeap;
use cairn_svc::proc::{LaunchPropValue, ProcDomainRecord};
use cairn_svc::pty::PtyClient;
use cairn_svc::sh_rpc::{
    ShellRpcClient, WireReader, decode_fs_entry, decode_initrd_entry, decode_snap_entry,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const PTY_RING_VA: u64 = 0x0000_0000_0D40_0000;
const DEFAULT_PTY_SLAB_SLOTS: u32 = 16;
const RX_BUF_CAP: usize = 256;
/// Scratch buffer capacity for `RpcShellHost` RPC responses (256 KiB, handles paginated store listings).
const SH_SCRATCH_MIN_CAP: usize = 256 * 1024;

const ADMIN_DENIAL_MSG: &str = "ERR_PERM — requires Trusted Admin Console (press Ctrl+])\n";
const ADMIN_HINT_MSG: &str = "(requires Admin Console — press Ctrl+] to escalate)\n";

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
        "unknown"
    }
}

struct PtySlaveChannel {
    client: PtyClient,
    pty_id: u32,
    slave_token: u64,
    closed: bool,
}

fn connect_pty_slave(sys: &mut SystemRing, rpc: &ShellRpcClient) -> Option<PtySlaveChannel> {
    let view = rpc.launch_view()?;
    let prop_u64 = |k: &str| match view.prop_by_key(k)? {
        LaunchPropValue::Int(v) if v != 0 => Some(v as u64),
        _ => None,
    };
    let grant_id = prop_u64("PTY_GRANT_ID")?;
    let seq_tok = match view.prop_by_key("PTY_SEQ_TOKEN") {
        Some(LaunchPropValue::Int(v)) => v as u64,
        _ => 0,
    };
    let pty_id = prop_u64("PTY_ID")? as u32;
    let slave_token = prop_u64("PTY_SLAVE_TOKEN")?;

    let recv = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_CAP_RECV,
            cap_or_grant: CapId::BOOTSTRAP_ENDPOINT.raw(),
            user_data: 0x5348_0001,
            args: [grant_id, 0, seq_tok, 0],
            ..Sqe::default()
        })
        .ok()?;
    if recv.result <= 0 {
        return None;
    }
    let pty_ep_cap = CapId(recv.result as u32);
    let ring_cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: 0,
            cap_or_grant: pty_ep_cap.raw(),
            user_data: 0x5348_0002,
            // role=1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
            args: [PTY_RING_VA, 1, 0, 0],
            ..Sqe::default()
        })
        .ok()?;
    if ring_cqe.result < 0 {
        return None;
    }
    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 2 || !ring_len.is_power_of_two() || slot_size < PAGE_SIZE as u32 {
        return None;
    }
    let ring = unsafe {
        RingProducer::new(
            NonNull::new(PTY_RING_VA as usize as *mut ProducerControl)?,
            NonNull::new((PTY_RING_VA + PAGE_SIZE as u64) as usize as *mut ConsumerControl)?,
            NonNull::new((PTY_RING_VA + 64) as usize as *mut Sqe)?,
            ring_len,
            NonNull::new((PTY_RING_VA + PAGE_SIZE as u64 + 64) as usize as *mut Cqe)?,
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (PTY_RING_VA + (2 * PAGE_SIZE) as u64) as usize as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            DEFAULT_PTY_SLAB_SLOTS,
        )
    };
    Some(PtySlaveChannel {
        client: PtyClient::new(ring, slab, db_cap),
        pty_id,
        slave_token,
        closed: false,
    })
}

struct RpcShellHost {
    sys: SystemRing,
    clock: ClockVdso,
    next_sys_ud: u64,
    rpc: ShellRpcClient,
    pty: Option<PtySlaveChannel>,
    is_admin: bool,
    rx_buf: [u8; RX_BUF_CAP],
    rx_head: usize,
    rx_len: usize,
    scratch: Vec<u8>,
}

impl RpcShellHost {
    fn new(mut sys: SystemRing, rpc: ShellRpcClient) -> Self {
        let cap = rpc.slab_slot_size().max(SH_SCRATCH_MIN_CAP);
        let is_admin = rpc.launch_view().is_some_and(|v| {
            matches!(
                v.prop_by_key("SH_ADMIN"),
                Some(LaunchPropValue::Int(1)) | Some(LaunchPropValue::Bool(true))
            )
        });
        let mut next_sys_ud: u64 = 0x5348_1000;
        let clock = ClockVdso::map(&mut sys, &mut next_sys_ud);
        let pty = connect_pty_slave(&mut sys, &rpc);
        Self {
            sys,
            clock,
            next_sys_ud,
            rpc,
            pty,
            is_admin,
            rx_buf: [0u8; RX_BUF_CAP],
            rx_head: 0,
            rx_len: 0,
            scratch: vec![0u8; cap],
        }
    }

    /// Reads monotonic nanoseconds directly via `ClockVdso` (zero syscalls / zero RPCs) with
    /// kernel fast-path `OP_SYS_INFO(2)` fallback — never triggers a `cairn.sh.v1` doorbell
    /// round-trip to `init`.
    #[inline]
    fn local_monotonic_ns(&mut self) -> u64 {
        if let Some(ns) = self.clock.try_mono_ns() {
            return ns;
        }
        if let Ok(cqe) = self.sys.submit_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: bump_ud(&mut self.next_sys_ud),
            args: [2, 0, 0, 0],
            ..Sqe::default()
        }) && cqe.result > 0
        {
            return cqe.result as u64;
        }
        self.clock.kernel_fallback_mono_ns().unwrap_or(0)
    }

    #[inline]
    fn sleep_park_ns(&mut self, wait_ns: u64) {
        let ud = bump_ud(&mut self.next_sys_ud);
        self.sys.sleep_ns(wait_ns, ud);
    }

    fn refill_rx(&mut self) -> usize {
        if self.rx_head < self.rx_len {
            return self.rx_len - self.rx_head;
        }
        self.rx_head = 0;
        self.rx_len = 0;
        if let Some(pty) = self.pty.as_mut() {
            if pty.closed {
                return 0;
            }
            match pty
                .client
                .slave_read(&mut self.sys, pty.pty_id, pty.slave_token, &mut self.rx_buf)
            {
                Ok(n) if n > 0 => {
                    self.rx_len = n;
                    return n;
                }
                Err(e) if e == cairn_abi::errno::ERR_AGAIN => {
                    return 0;
                }
                Ok(_) | Err(_) => {
                    pty.closed = true;
                    let _ = pty.client.close(&mut self.sys, pty.pty_id, pty.slave_token);
                    // Signal clean EOF (Ctrl+D) so `cairn-sh` exits when its GUI window closes.
                    self.rx_buf[0] = 0x04;
                    self.rx_len = 1;
                    return 1;
                }
            }
        }
        match self.rpc.console_read(&mut self.sys, &mut self.rx_buf) {
            Ok(n) => {
                self.rx_len = n;
                n
            }
            Err(_) => 0,
        }
    }
}

impl ShellHost for RpcShellHost {
    fn shell_privilege(&self) -> ShellPrivilege {
        if self.is_admin {
            ShellPrivilege::Admin
        } else {
            ShellPrivilege::User
        }
    }

    // --- Terminal I/O ---

    fn read_byte(&mut self) -> Option<u8> {
        if self.rx_head >= self.rx_len && self.refill_rx() == 0 {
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
        if self.pty.is_some() {
            let bytes = s.as_bytes();
            let mut off = 0usize;
            let mut stall_iters = 0u32;
            while off < bytes.len() {
                let mut end = (off + 1024).min(bytes.len());
                while end > off && !s.is_char_boundary(end) {
                    end -= 1;
                }
                if end == off {
                    end = (off + 1024).min(bytes.len());
                }
                let chunk = &bytes[off..end];
                let res = {
                    let Some(pty) = self.pty.as_mut() else {
                        break;
                    };
                    if pty.closed {
                        break;
                    }
                    pty.client
                        .slave_write(&mut self.sys, pty.pty_id, pty.slave_token, chunk)
                };
                match res {
                    Ok(n) if n > 0 => {
                        off += n;
                        stall_iters = 0;
                    }
                    Ok(_) | Err(errno::ERR_AGAIN) => {
                        stall_iters = stall_iters.saturating_add(1);
                        let master_closed = self.pty.as_mut().is_some_and(|pty| {
                            pty.client
                                .get_state(&mut self.sys, pty.pty_id, pty.slave_token)
                                .is_ok_and(|st| st.master_closed)
                        });
                        if master_closed {
                            if let Some(pty) = self.pty.as_mut() {
                                pty.closed = true;
                            }
                            break;
                        }
                        if stall_iters >= 250 {
                            // Bound worst-case backpressure (~500 ms) so a wedged reader cannot hang sh.
                            break;
                        }
                        self.sleep_park_ns(2_000_000);
                    }
                    Err(_) => {
                        if let Some(pty) = self.pty.as_mut() {
                            pty.closed = true;
                        }
                        break;
                    }
                }
            }
            return;
        }
        let _ = self.rpc.console_write(&mut self.sys, s.as_bytes());
    }

    fn wait_for_input_or_timeout(&mut self, timeout_ms: u64) {
        if self.rx_head < self.rx_len {
            return;
        }
        if self.pty.is_some() {
            if self.refill_rx() == 0 {
                let wait_ns = timeout_ms.clamp(12, 60) * 1_000_000;
                self.sleep_park_ns(wait_ns);
                let _ = self.refill_rx();
            }
            return;
        }
        self.rx_head = 0;
        self.rx_len = 0;
        if let Ok(n) = self
            .rpc
            .console_wait(&mut self.sys, timeout_ms, &mut self.rx_buf)
        {
            self.rx_len = n;
        }
    }

    fn monotonic_ns(&mut self) -> u64 {
        self.local_monotonic_ns()
    }

    fn terminal_cols(&mut self) -> Option<usize> {
        let pty = self.pty.as_mut()?;
        if pty.closed {
            return None;
        }
        pty.client
            .get_state(&mut self.sys, pty.pty_id, pty.slave_token)
            .ok()
            .and_then(|st| (st.cols > 0).then_some(st.cols as usize))
    }

    // --- Non-Privileged System Summary ---

    fn sys_info(&mut self) -> ShellSysInfo {
        match self.rpc.sys_info(&mut self.sys) {
            Ok(si) => ShellSysInfo {
                online_cpus: si.online_cpus,
                total_frames: si.total_frames,
                free_frames: si.free_frames,
                sqpoll_serviced: si.sqpoll_serviced,
                iommu_kind: si.iommu_kind,
                arch_name: arch_name(),
            },
            Err(_) => ShellSysInfo {
                online_cpus: 1,
                total_frames: 0,
                free_frames: 0,
                sqpoll_serviced: 0,
                iommu_kind: iommu_kind::IDENTITY_FALLBACK,
                arch_name: arch_name(),
            },
        }
    }

    // --- Privileged Hardware & Capability Inspection (Explicitly Denied) ---

    fn pci_devices(&mut self) -> Vec<ShellPciDev> {
        self.write_str("lspci: ");
        self.write_str(ADMIN_HINT_MSG);
        Vec::new()
    }

    fn list_domains(&mut self) -> Vec<ShellDomainEntry> {
        if !self.is_admin {
            self.write_str("ps: ");
            self.write_str(ADMIN_HINT_MSG);
            return Vec::new();
        }
        let Ok(n) = self.rpc.list_domains_raw(&mut self.sys, &mut self.scratch) else {
            return Vec::new();
        };
        let rec_size = core::mem::size_of::<ProcDomainRecord>();
        let mut out = Vec::new();
        let mut off = 0usize;
        while off + rec_size <= n {
            // SAFETY: unaligned byte copy into `#[repr(C)]` `ProcDomainRecord`.
            let rec: ProcDomainRecord = unsafe {
                core::ptr::read_unaligned(self.scratch.as_ptr().add(off) as *const ProcDomainRecord)
            };
            off += rec_size;
            let tier = match rec.trust_tier {
                0 => TrustTier::Kernel,
                1 => TrustTier::System,
                2 => TrustTier::User,
                _ => TrustTier::Untrusted,
            };
            out.push(ShellDomainEntry {
                alias: String::from(rec.alias_str()),
                cap_id: rec.cap_id,
                domain_id: rec.domain_id,
                trust_tier: tier,
                state: rec.state as i64,
                ring_enters: rec.ring_enters,
                sqes_processed: rec.sqes_processed,
                faults_inline: rec.faults_inline,
                faults_pager: rec.faults_pager,
                quota_used: rec.quota_used,
                quota_limit: rec.quota_limit,
                tap_active: rec.tap_active != 0,
            });
        }
        out
    }

    fn trigger_topple(&mut self, mode: u32) -> Result<(), i64> {
        if !self.is_admin {
            return Err(errno::ERR_PERM);
        }
        self.rpc.debug_topple(&mut self.sys, mode)
    }

    fn inspect_caps(&mut self, _target_cap: CapId) -> Result<Vec<ShellCapEntry>, i64> {
        Err(errno::ERR_PERM)
    }

    fn read_flight_records(&mut self, _target_cap: CapId) -> Result<(Vec<FlightRecord>, u64), i64> {
        Err(errno::ERR_PERM)
    }

    fn tap_snapshot(&mut self, _endpoint_cap: CapId) -> Result<ShellTapSnapshot, i64> {
        Err(errno::ERR_PERM)
    }

    // --- Initrd Listing (User) & Privileged Spawn/Revoke (Denied) ---

    fn list_initrd(&mut self) -> Vec<(String, usize)> {
        let Ok(n) = self.rpc.list_initrd_raw(&mut self.sys, &mut self.scratch) else {
            return Vec::new();
        };
        let mut r = WireReader::new(&self.scratch[..n]);
        let Some(count) = r.read_u16() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let Some((name, size)) = decode_initrd_entry(&mut r) else {
                break;
            };
            out.push((String::from(name), size as usize));
        }
        out
    }

    fn program_abi_layer(&mut self, name: &str) -> &'static str {
        let clean = name.strip_suffix(".elf").unwrap_or(name);
        if clean == "python" {
            "compat-l1"
        } else {
            "native"
        }
    }

    fn spawn_from_initrd(
        &mut self,
        _elf_name: &str,
        _alias: Option<&str>,
        _tier: TrustTier,
        _quota_bytes: u64,
    ) -> Result<(String, CapId, u32), i64> {
        Err(errno::ERR_PERM)
    }

    fn spawn_from_initrd_with_env(
        &mut self,
        _elf_name: &str,
        _alias: Option<&str>,
        _tier: TrustTier,
        _quota_bytes: u64,
        _launch_env: &[(&str, &str)],
    ) -> Result<(String, CapId, u32), i64> {
        Err(errno::ERR_PERM)
    }

    fn revoke_cap(&mut self, _cap_id: CapId) -> Result<u64, i64> {
        Err(errno::ERR_PERM)
    }

    // --- Raw Block Device (Denied) & `/boot` + `/ext4` FS (User) ---

    fn blk_info(&mut self) -> Result<(u64, u32, String), i64> {
        Err(errno::ERR_PERM)
    }

    fn blk_read_sector(&mut self, _lba: u64) -> Result<[u8; 512], i64> {
        Err(errno::ERR_PERM)
    }

    fn fs_ls(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64> {
        let n = self.rpc.fs_ls_raw(&mut self.sys, path, &mut self.scratch)?;
        let mut r = WireReader::new(&self.scratch[..n]);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let Some((name, size, is_dir)) = decode_fs_entry(&mut r) else {
                break;
            };
            out.push(ShellFsEntry {
                name: String::from(name),
                size,
                is_dir,
            });
        }
        Ok(out)
    }

    fn fs_cat(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
        let cap = max_bytes.min(self.scratch.len());
        if cap == 0 {
            return Ok(Vec::new());
        }
        let n = self.rpc.fs_cat(&mut self.sys, path, &mut self.scratch[..cap])?;
        Ok(self.scratch[..n].to_vec())
    }

    fn ext4_mkdir(&mut self, path: &str) -> Result<(), i64> {
        self.rpc.ext4_mkdir(&mut self.sys, path)
    }

    fn ext4_write(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        self.rpc.ext4_write(&mut self.sys, path, data)
    }

    fn ext4_rm(&mut self, path: &str) -> Result<(), i64> {
        self.rpc.ext4_rm(&mut self.sys, path)
    }

    // --- Pathless Storage (`cairn-store`) ---

    fn store_query(&mut self, filters: &[(&str, &str)]) -> Result<Vec<ShellStoreObj>, i64> {
        let n = self
            .rpc
            .store_query_raw(&mut self.sys, filters, &mut self.scratch)?;
        let mut r = WireReader::new(&self.scratch[..n]);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let Some(id) = r.read_u64() else { break };
            let Some(name) = r.read_str16() else { break };
            let Some(size) = r.read_u64() else { break };
            let Some(generation) = r.read_u64() else { break };
            let Some(sealed_b) = r.read_u8() else { break };
            let Some(tag_count) = r.read_u16() else { break };
            let mut tags = Vec::with_capacity(tag_count as usize);
            let mut ok = true;
            for _ in 0..tag_count {
                match (r.read_str16(), r.read_str16()) {
                    (Some(k), Some(v)) => tags.push((String::from(k), String::from(v))),
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                break;
            }
            out.push(ShellStoreObj {
                id,
                name: String::from(name),
                size,
                generation,
                sealed: sealed_b != 0,
                tags,
            });
        }
        Ok(out)
    }

    fn store_put(&mut self, name: &str, tags: &[(&str, &str)], data: &[u8]) -> Result<u64, i64> {
        self.rpc.store_put(&mut self.sys, name, tags, data)
    }

    fn store_append(&mut self, name: &str, data: &[u8]) -> Result<(), i64> {
        self.rpc.store_append(&mut self.sys, name, data)
    }

    fn store_get(&mut self, name: &str) -> Result<Vec<u8>, i64> {
        let n = self.rpc.store_get(&mut self.sys, name, &mut self.scratch)?;
        Ok(self.scratch[..n].to_vec())
    }

    fn store_get_by_id(&mut self, id: u64) -> Result<Vec<u8>, i64> {
        let n = self
            .rpc
            .store_get_by_id(&mut self.sys, id, &mut self.scratch)?;
        Ok(self.scratch[..n].to_vec())
    }

    fn store_tag_edit(
        &mut self,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>, i64> {
        let n = self
            .rpc
            .store_tag_edit_raw(&mut self.sys, name, add, remove, &mut self.scratch)?;
        let mut r = WireReader::new(&self.scratch[..n]);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let Some(k) = r.read_str16() else { break };
            let Some(v) = r.read_str16() else { break };
            out.push((String::from(k), String::from(v)));
        }
        Ok(out)
    }

    fn store_seal(&mut self, name: &str) -> Result<(), i64> {
        self.rpc.store_seal(&mut self.sys, name)
    }

    fn store_delete(&mut self, name: &str) -> Result<(), i64> {
        self.rpc.store_delete(&mut self.sys, name)
    }

    fn store_snap_create(&mut self, name: &str) -> Result<u64, i64> {
        self.rpc.store_snap_create(&mut self.sys, name)
    }

    fn store_snap_list(&mut self) -> Result<Vec<ShellStoreSnap>, i64> {
        let n = self.rpc.store_snap_list_raw(&mut self.sys, &mut self.scratch)?;
        let mut r = WireReader::new(&self.scratch[..n]);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let Some((name, txg, object_count)) = decode_snap_entry(&mut r) else {
                break;
            };
            out.push(ShellStoreSnap {
                name: String::from(name),
                txg,
                object_count: object_count as usize,
            });
        }
        Ok(out)
    }

    fn store_rollback(&mut self, name: &str) -> Result<(), i64> {
        self.rpc.store_rollback(&mut self.sys, name)
    }

    // --- Networking (`info`, `dns`, `ping`, `http`, `https`) ---

    fn net_info(&mut self) -> Result<ShellNetInfo, i64> {
        let ni = self.rpc.net_info(&mut self.sys)?;
        Ok(ShellNetInfo {
            mac: ni.mac,
            ip: ni.ip,
            mask: ni.mask,
            gateway: ni.gateway,
            iommu_kind: ni.iommu_kind,
        })
    }

    fn net_ping(&mut self, dst_ip: [u8; 4], seq: u16) -> Result<u64, i64> {
        self.rpc.net_ping(&mut self.sys, dst_ip, seq)
    }

    fn net_http_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        let n = self.rpc.net_http_get(
            &mut self.sys,
            dst_ip,
            port,
            false,
            host_hdr,
            path,
            &mut self.scratch,
        )?;
        Ok(self.scratch[..n].to_vec())
    }

    fn net_dns_resolve(&mut self, hostname: &str) -> Result<[u8; 4], i64> {
        self.rpc.net_dns_resolve(&mut self.sys, hostname)
    }

    fn net_https_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        let n = self.rpc.net_http_get(
            &mut self.sys,
            dst_ip,
            port,
            true,
            host_hdr,
            path,
            &mut self.scratch,
        )?;
        Ok(self.scratch[..n].to_vec())
    }

    fn describe_service(&mut self, _target: &str) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    // --- Clocks, Entropy & User-Tier Standalone Program Execution ---

    fn wall_clock_unix_secs(&mut self) -> Option<u64> {
        self.rpc
            .wall_clock_unix_secs(&mut self.sys)
            .ok()
            .flatten()
    }

    fn random_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        self.rpc.random_bytes(&mut self.sys, dst)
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
        match self
            .rpc
            .exec_user_program(&mut self.sys, name, args, props, None)
        {
            Ok(opt) => Ok(opt.map(|(code, _)| code)),
            Err(e) if e == errno::ERR_PERM => {
                self.write_str(name);
                self.write_str(": ");
                self.write_str(ADMIN_HINT_MSG);
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    fn exec_program_capture(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
        captured_out: &mut String,
    ) -> Result<Option<i64>, i64> {
        match self.rpc.exec_user_program(
            &mut self.sys,
            name,
            args,
            props,
            Some(&mut self.scratch),
        ) {
            Ok(Some((code, n))) => {
                captured_out.push_str(&String::from_utf8_lossy(&self.scratch[..n]));
                Ok(Some(code))
            }
            Ok(None) => Ok(None),
            Err(e) if e == errno::ERR_PERM => {
                self.write_str(name);
                self.write_str(": ");
                self.write_str(ADMIN_HINT_MSG);
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    // --- User-Shell Parity RPCs (`date --sync`, `logs`, `sv`) ---

    fn net_sntp_sync(&mut self, server_ip: [u8; 4]) -> Result<u64, i64> {
        self.rpc.net_sntp_sync(&mut self.sys, server_ip)
    }

    fn read_service_logs(&mut self, service: &str, max_lines: usize) -> Result<Vec<String>, i64> {
        let n = self.rpc.read_service_logs_raw(
            &mut self.sys,
            service,
            max_lines,
            &mut self.scratch,
        )?;
        let mut r = WireReader::new(&self.scratch[..n]);
        let count = r.read_u16().unwrap_or(0) as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let Some(line) = r.read_str16() else {
                break;
            };
            out.push(String::from(line));
        }
        Ok(out)
    }

    fn boot_tree_source(&mut self) -> Option<String> {
        match self.rpc.boot_tree_source(&mut self.sys, &mut self.scratch) {
            Ok(Some(n)) => Some(String::from_utf8_lossy(&self.scratch[..n]).into_owned()),
            _ => None,
        }
    }

    // --- Live Service Mesh Inspection (User-Safe) & Admin-Gated Mutations (ERR_PERM) ---

    fn fs_list_mounts(&mut self) -> Result<String, i64> {
        let n = self
            .rpc
            .fs_list_mounts(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn fs_mount(
        &mut self,
        _target: &str,
        _source: &str,
        _fs_kind: &str,
        _rights: &str,
    ) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn fs_umount(&mut self, _target: &str) -> Result<(), i64> {
        Err(errno::ERR_PERM)
    }

    fn audit_verify(&mut self) -> Result<String, i64> {
        let n = self.rpc.audit_verify(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn audit_tail(&mut self, limit: usize) -> Result<String, i64> {
        let n = self
            .rpc
            .audit_tail(&mut self.sys, limit, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn audit_rotate(&mut self) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn time_status(&mut self) -> Result<String, i64> {
        let n = self.rpc.time_status(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn time_set_tz(&mut self, _tz_name: &str, _offset_secs: i32) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn session_list(&mut self) -> Result<String, i64> {
        let n = self.rpc.session_list(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn session_who(&mut self) -> Result<String, i64> {
        let n = self.rpc.session_who(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn session_lock(&mut self) -> Result<String, i64> {
        let n = self.rpc.session_lock(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn session_set_space(&mut self, space: &str) -> Result<String, i64> {
        let n = self
            .rpc
            .session_set_space(&mut self.sys, space, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn dns_stats(&mut self) -> Result<String, i64> {
        let n = self.rpc.dns_stats(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn dns_hosts(&mut self) -> Result<String, i64> {
        let n = self.rpc.dns_hosts(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn dns_add_host(&mut self, _hostname: &str, _ip: [u8; 4]) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn dns_flush(&mut self) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn dev_list(&mut self) -> Result<String, i64> {
        let n = self.rpc.dev_list(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn dev_events(&mut self) -> Result<String, i64> {
        let n = self.rpc.dev_events(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn dev_power(&mut self) -> Result<String, i64> {
        let n = self.rpc.dev_power(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn crash_list(&mut self) -> Result<String, i64> {
        let n = self.rpc.crash_list(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn crash_show(&mut self, crash_id: u64) -> Result<String, i64> {
        let n = self
            .rpc
            .crash_show(&mut self.sys, crash_id, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn crash_clear(&mut self) -> Result<String, i64> {
        Err(errno::ERR_PERM)
    }

    fn audio_cmd(&mut self, args: &str) -> Result<String, i64> {
        let n = self.rpc.audio_cmd(&mut self.sys, args, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn sak_inbox_list(&mut self) -> Result<String, i64> {
        if !self.is_admin {
            return Err(errno::ERR_PERM);
        }
        let n = self.rpc.sak_inbox_list(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn sak_inbox_decide(
        &mut self,
        req_id: u64,
        approve: bool,
        scope: u8,
    ) -> Result<String, i64> {
        if !self.is_admin {
            return Err(errno::ERR_PERM);
        }
        let n = self
            .rpc
            .sak_inbox_decide(&mut self.sys, req_id, approve, scope, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn sak_grants_list(&mut self) -> Result<String, i64> {
        if !self.is_admin {
            return Err(errno::ERR_PERM);
        }
        let n = self.rpc.sak_grants_list(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn sak_cap_list(&mut self) -> Result<String, i64> {
        if !self.is_admin {
            return Err(errno::ERR_PERM);
        }
        let n = self.rpc.sak_cap_list(&mut self.sys, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn sak_cap_set(&mut self, path: &str, caps_spec: &str) -> Result<String, i64> {
        if !self.is_admin {
            return Err(errno::ERR_PERM);
        }
        let n = self
            .rpc
            .sak_cap_set(&mut self.sys, path, caps_spec, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn sak_cap_revoke(&mut self, target: &str) -> Result<String, i64> {
        if !self.is_admin {
            return Err(errno::ERR_PERM);
        }
        let n = self
            .rpc
            .sak_cap_revoke(&mut self.sys, target, &mut self.scratch)?;
        Ok(String::from_utf8_lossy(&self.scratch[..n]).into_owned())
    }

    fn vouch_request(
        &mut self,
        prog: &str,
        args: &[&str],
        scope: u8,
        extra_caps: &str,
    ) -> Result<(u64, u8, String), i64> {
        let (req_id, state, caps_len) = self.rpc.vouch_request(
            &mut self.sys,
            prog,
            args,
            scope,
            extra_caps,
            &mut self.scratch,
        )?;
        let caps_str = String::from_utf8_lossy(&self.scratch[..caps_len]).into_owned();
        Ok((req_id, state, caps_str))
    }

    fn vouch_poll(&mut self, req_id: u64) -> Result<(u8, u8), i64> {
        self.rpc.vouch_poll(&mut self.sys, req_id)
    }

    fn vouch_cancel(&mut self, req_id: u64) {
        let _ = self.rpc.vouch_cancel(&mut self.sys, req_id);
    }

    // --- Privileged Actions (Denied) ---

    fn run_self_tests(&mut self) -> (u32, u32, u32) {
        self.write_str("test: ");
        self.write_str(ADMIN_DENIAL_MSG);
        (0, 0, 0)
    }

    fn shutdown(&mut self, exit_code: u32) -> ! {
        if self.is_admin {
            let _ = self.rpc.system_shutdown(&mut self.sys, exit_code, false);
        } else {
            self.write_str("shutdown: ");
            self.write_str(ADMIN_DENIAL_MSG);
        }
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }

    fn reboot(&mut self) -> ! {
        if self.is_admin {
            let _ = self.rpc.system_shutdown(&mut self.sys, 0, true);
        } else {
            self.write_str("reboot: ");
            self.write_str(ADMIN_DENIAL_MSG);
        }
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };

    let _ = HEAP.init_default(&mut sys);

    let Some(rpc) = (unsafe { ShellRpcClient::from_bootstrap(&boot) }) else {
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    };

    let mut host = RpcShellHost::new(sys, rpc);
    if host.is_admin {
        cairn_sh::run_admin_session(&mut host);
        if let Some(pty) = host.pty.as_mut() {
            let _ = pty.client.close(&mut host.sys, pty.pty_id, pty.slave_token);
        }
        let _ = host.sys.submit_sync(Sqe {
            opcode: opcode::OP_NOP,
            user_data: 0xCAFE_BABE_0000_0001,
            args: [0xCAFE_BABE_0000_0000, 0, 0, 0],
            ..Sqe::default()
        });
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }
    let mut state = cairn_sh::ShellState::default();
    state.load_rc(&mut host);
    if host.pty.is_some() {
        let code = cairn_sh::run_shell_once_with_state(&mut host, state);
        if let Some(pty) = host.pty.as_mut() {
            let _ = pty.client.close(&mut host.sys, pty.pty_id, pty.slave_token);
        }
        let _ = host.sys.submit_sync(Sqe {
            opcode: opcode::OP_NOP,
            user_data: 0xCAFE_BABE_0000_0001,
            args: [0xCAFE_BABE_0000_0000 | ((code as u64) & 0xFFFF), 0, 0, 0],
            ..Sqe::default()
        });
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }
    cairn_sh::run_shell_with_state(&mut host, state)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
