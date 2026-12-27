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

use cairn_abi::{CapId, FlightRecord, TrustTier, enter_flags, errno, iommu_kind};
use cairn_rt::{SystemRing, UserBootstrap, ring_enter};
use cairn_sh::{
    ShellCapEntry, ShellDomainEntry, ShellFsEntry, ShellHost, ShellNetInfo, ShellPciDev,
    ShellPrivilege, ShellStoreObj, ShellStoreSnap, ShellSysInfo, ShellTapSnapshot,
};
use cairn_std::DemandZeroHeap;
use cairn_svc::sh_rpc::{
    ShellRpcClient, WireReader, decode_fs_entry, decode_initrd_entry, decode_snap_entry,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 16 * 1024 * 1024;
const RX_BUF_CAP: usize = 256;
/// Minimum scratch buffer capacity for `RpcShellHost` RPC responses (64 KiB, well above a 4 KiB slab slot).
const SH_SCRATCH_MIN_CAP: usize = 64 * 1024;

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

struct RpcShellHost {
    sys: SystemRing,
    rpc: ShellRpcClient,
    rx_buf: [u8; RX_BUF_CAP],
    rx_head: usize,
    rx_len: usize,
    scratch: Vec<u8>,
}

impl RpcShellHost {
    fn new(sys: SystemRing, rpc: ShellRpcClient) -> Self {
        let cap = rpc.slab_slot_size().max(SH_SCRATCH_MIN_CAP);
        Self {
            sys,
            rpc,
            rx_buf: [0u8; RX_BUF_CAP],
            rx_head: 0,
            rx_len: 0,
            scratch: vec![0u8; cap],
        }
    }

    fn refill_rx(&mut self) -> usize {
        if self.rx_head < self.rx_len {
            return self.rx_len - self.rx_head;
        }
        self.rx_head = 0;
        self.rx_len = 0;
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
        ShellPrivilege::User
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
        if !s.is_empty() {
            let _ = self.rpc.console_write(&mut self.sys, s.as_bytes());
        }
    }

    fn wait_for_input_or_timeout(&mut self, timeout_ms: u64) {
        if self.rx_head < self.rx_len {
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
        self.rpc.monotonic_ns(&mut self.sys).unwrap_or(0)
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
        self.write_str("ps: ");
        self.write_str(ADMIN_HINT_MSG);
        Vec::new()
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

    // --- Privileged Actions (Denied) ---

    fn run_self_tests(&mut self) -> (u32, u32, u32) {
        self.write_str("test: ");
        self.write_str(ADMIN_DENIAL_MSG);
        (0, 0, 0)
    }

    fn shutdown(&mut self, _exit_code: u32) -> ! {
        self.write_str("shutdown: ");
        self.write_str(ADMIN_DENIAL_MSG);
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

    let _ = HEAP.init_via_system_ring(&mut sys, HEAP_BASE_VA, HEAP_SIZE_BYTES, 1);

    let Some(rpc) = (unsafe { ShellRpcClient::from_bootstrap(&boot) }) else {
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    };

    let mut host = RpcShellHost::new(sys, rpc);
    let mut state = cairn_sh::ShellState::default();
    state.load_rc(&mut host);
    cairn_sh::run_shell_with_state(&mut host, state)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
