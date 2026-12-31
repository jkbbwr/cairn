//! `ShellHost` trait implementation for `InitShellHost`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use cairn_fs::fat::SECTOR_SIZE;
use cairn_sh::{
    ShellCapEntry, ShellDomainEntry, ShellFsEntry, ShellHost, ShellKmsgEntry, ShellLifecycleEvent,
    ShellNetInfo, ShellPciDev, ShellStoreObj, ShellStoreSnap, ShellSysInfo, ShellSystemTelemetry,
    ShellTapSnapshot,
};
use cairn_svc::LifecycleEvent;
use cairn_std::{SpawnConfig, spawn_elf_from_bytes_with_hook};
use cairn_test::{
    CapId, Console, FlightRecord, TestSuite, TrustTier, enter_flags, errno, iommu_kind, ring_enter,
    sqe_cap_revoke, sqe_flags, sqe_sys_info, sqe_system_shutdown, sys_info_query,
};

use super::InitShellHost;
use crate::supervisor::{
    DEFAULT_MAX_SUPERVISED_RESTARTS, RestartPolicy, TrackedDomain, arch_name,
    detach_usb_direct_client, unmap_peer_ring,
};
use crate::tests::run_all_tests;
use crate::{
    BROKER_RING_VA, FB_SVC_RING_VA, FS_SVC_RING_VA, INPUT_POLL_SLICE_NS, NET_SVC_RING_VA,
    STORE_SVC_RING_VA, TTY_SVC_RING_VA,
};

impl InitShellHost {
    /// Gracefully notify and revoke all tracked non-`init`, non-core-service domains (user
    /// domains, `sh`, `term`, background spawned workloads) and their quota caps before tearing
    /// down core `boot.tree` services and hardware devices.
    fn stop_tracked_user_domains(&mut self) -> Vec<CapId> {
        // Post `LifecycleEvent::Shutdown` to background jobs with a mailbox and give them a
        // brief drain window before forced teardown.
        let bg_caps: Vec<CapId> = self.bg_jobs.iter().map(|j| j.dom_cap).collect();
        if !bg_caps.is_empty() {
            for cap in bg_caps {
                let _ = self.send_lifecycle_event_impl(
                    cap,
                    LifecycleEvent::Shutdown { deadline_ms: 500 },
                );
            }
            let deadline = self.monotonic_ns().saturating_add(50_000_000);
            while !self.bg_jobs.is_empty() && self.monotonic_ns() < deadline {
                if !self.poll_background_jobs() {
                    let _ = ring_enter(enter_flags::YIELD, 0, 0);
                }
            }
        }
        let bg_jobs = core::mem::take(&mut self.bg_jobs);
        for job in bg_jobs {
            self.teardown_bg_job(job, true);
        }

        let core_caps: [Option<CapId>; 17] = [
            self.broker.as_ref().map(|(_, c, _)| *c),
            self.tty.as_ref().map(|(_, c, _)| *c),
            self.store_svc.as_ref().map(|(_, c, _)| *c),
            self.fs_svc.as_ref().map(|(_, c, _, _)| *c),
            self.net_svc.as_ref().map(|(_, c, _)| *c),
            self.vault_svc.as_ref().map(|(_, c, _)| *c),
            self.pty_svc.as_ref().map(|(_, c, _)| *c),
            self.usb_svc.as_ref().map(|(_, c, _)| *c),
            self.hid_svc.as_ref().map(|(c, _, _)| *c),
            self.fb_svc.as_ref().map(|(_, c, _, _)| *c),
            self.audio_svc.as_ref().map(|(_, c, _)| *c),
            self.time_svc.as_ref().map(|(_, c, _)| *c),
            self.log_svc.as_ref().map(|(_, c, _)| *c),
            self.session_svc.as_ref().map(|(_, c, _)| *c),
            self.crash_svc.as_ref().map(|(_, c, _)| *c),
            self.dns_svc.as_ref().map(|(_, c, _)| *c),
            self.dev_svc.as_ref().map(|(_, c, _)| *c),
        ];

        let mut remaining = Vec::new();
        let mut to_stop = Vec::new();
        for dom in self.tracked.drain(..) {
            if dom.cap_id == CapId::SELF_DOMAIN || core_caps.contains(&Some(dom.cap_id)) {
                remaining.push(dom);
            } else {
                to_stop.push(dom);
            }
        }
        self.tracked = remaining;

        let mut pending_quotas = Vec::new();
        for dom in to_stop {
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom.cap_id, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some(qcap) = dom.quota_cap {
                pending_quotas.push(qcap);
            }
        }
        pending_quotas
    }

    fn revoke_pending_quotas(&mut self, quotas: Vec<CapId>) {
        for qcap in quotas {
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(qcap, sqe_flags::FORCE_CASCADE, ud_q));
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
        if let Some(buf) = self.capture_output.as_mut() {
            buf.push_str(s);
            return;
        }
        if let Some((pty_id, slave_tok)) = self.active_pty_io
            && let Some((pty, _, _)) = self.pty_svc.as_mut()
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let bytes = s.as_bytes();
            let mut off = 0usize;
            let mut retries = 0u32;
            while off < bytes.len() {
                let chunk = &bytes[off..(off + 1024).min(bytes.len())];
                match pty.slave_write(sys, pty_id, slave_tok, chunk) {
                    Ok(n) if n > 0 => {
                        off += n;
                        retries = 0;
                    }
                    Ok(_) | Err(errno::ERR_AGAIN) if retries < 64 => {
                        retries += 1;
                        let _ = ring_enter(enter_flags::YIELD, 0, 0);
                    }
                    _ => break,
                }
            }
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
        let _ = self.poll_background_jobs();
        if self.poll_console_rx() > 0 {
            return;
        }
        let start = self.monotonic_ns();
        let end = start.saturating_add(timeout_ms.saturating_mul(1_000_000));
        let active_bitmap = unsafe { self.boot.active_bitmap() };
        loop {
            let bg_worked = self.poll_background_jobs();
            if self.poll_console_rx() > 0 {
                return;
            }
            let now = self.monotonic_ns();
            if now >= end {
                return;
            }
            if bg_worked {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
                continue;
            }
            // Drain any already-consumed doorbell bits and System CQEs before parking so
            // Ring-0 puts Core 0 into WFI/HLT instead of returning immediately.
            let _ = active_bitmap.drain_range(1, |_| {});
            if let Some(sys) = self.sys.as_mut() {
                let _ = sys.drain_cq(|_| {});
            }
            let slice_ns = if self.bg_jobs.is_empty() {
                INPUT_POLL_SLICE_NS
            } else {
                2_000_000 // 2 ms slice while background jobs are active
            };
            let slice_deadline = now.saturating_add(slice_ns).min(end).max(1);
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
        self.pci_devices_impl()
    }

    fn list_domains(&mut self) -> Vec<ShellDomainEntry> {
        self.list_domains_impl()
    }

    fn inspect_caps(&mut self, target_cap: CapId) -> Result<Vec<ShellCapEntry>, i64> {
        self.inspect_caps_impl(target_cap)
    }

    fn read_flight_records(&mut self, target_cap: CapId) -> Result<(Vec<FlightRecord>, u64), i64> {
        self.read_flight_records_impl(target_cap)
    }

    fn tap_snapshot(&mut self, endpoint_cap: CapId) -> Result<ShellTapSnapshot, i64> {
        self.tap_snapshot_impl(endpoint_cap)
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
        let elf_bytes = self.load_elf_bytes(elf_name).ok_or(errno::ERR_INVAL)?;
        let quota_slot = self.split_quota_auto(quota_bytes)?;

        let debug_name = alias.unwrap_or(elf_name);
        let cfg = SpawnConfig::standalone(quota_slot, tier);
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes_with_hook(
                sys,
                &elf_bytes,
                cfg,
                &mut self.next_ud,
                |sys, next_ud, dom_cap| {
                    crate::proc_host::set_domain_debug_name(sys, next_ud, dom_cap, debug_name);
                    Ok(())
                },
            )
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
            lifecycle_mailbox_va: 0,
            doorbell_cap: None,
            is_core_service: false,
            last_ring_enters: 0,
            last_liveness_ns: 0,
        });
        Ok((assigned_alias, cap_id, domain_id))
    }

    fn revoke_cap(&mut self, cap_id: CapId) -> Result<u64, i64> {
        if cap_id == CapId::SELF_DOMAIN {
            return Err(errno::ERR_PERM);
        }
        if cap_id == CapId::INVALID {
            return Err(errno::ERR_BADCAP);
        }

        // If revoking a live autostarted core service, gracefully shut down and detach its
        // client handle, endpoint, doorbell, and ring mapping cleanly.
        let mut extra_cleanup: Option<(Option<CapId>, Option<u64>, Option<CapId>)> = None;
        if let Some((_, tty_dom, tty_db)) = &self.tty
            && *tty_dom == cap_id
        {
            let db = *tty_db;
            let ep = self.tty_ep.take().map(|(c, _)| c);
            let (mut tty, _, _) = self.tty.take().expect("tty missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = tty.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(TTY_SVC_RING_VA), ep));
        } else if let Some((_, brk_dom, brk_db)) = &self.broker
            && *brk_dom == cap_id
        {
            let db = *brk_db;
            let ep = self.broker_ep.take().map(|(c, _)| c);
            let (mut broker, _, _) = self.broker.take().expect("broker missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = broker.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(BROKER_RING_VA), ep));
        } else if let Some((_, st_dom, st_db)) = &self.store_svc
            && *st_dom == cap_id
        {
            let db = *st_db;
            let ep = self.store_ep.take().map(|(c, _)| c);
            let (mut store_svc, _, _) = self.store_svc.take().expect("store_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = store_svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(STORE_SVC_RING_VA), ep));
        } else if let Some((_, fs_dom, fs_db, _)) = &self.fs_svc
            && *fs_dom == cap_id
        {
            let db = *fs_db;
            let ep = self.fs_ep.take().map(|(c, _)| c);
            let (mut fs_svc, _, _, _) = self.fs_svc.take().expect("fs_svc missing");
            self.fs_svc_gen = self.fs_svc_gen.wrapping_add(1);
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fs_svc.sync(sys, 0);
            let _ = fs_svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(FS_SVC_RING_VA), ep));
        } else if let Some((_, net_dom, net_db)) = &self.net_svc
            && *net_dom == cap_id
        {
            let db = *net_db;
            let ep = self.net_ep.take().map(|(c, _)| c);
            let (mut net_svc, _, _) = self.net_svc.take().expect("net_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = net_svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(NET_SVC_RING_VA), ep));
        } else if let Some((_, dom, db_c)) = &self.vault_svc
            && *dom == cap_id
        {
            let db = *db_c;
            let ep = self.vault_ep.take().map(|(c, _)| c);
            let (mut svc, _, _) = self.vault_svc.take().expect("vault_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(crate::VAULT_SVC_RING_VA), ep));
        } else if let Some((_, dom, db_c)) = &self.pty_svc
            && *dom == cap_id
        {
            let db = *db_c;
            let ep = self.pty_ep.take().map(|(c, _)| c);
            let (mut svc, _, _) = self.pty_svc.take().expect("pty_svc missing");
            self.pty_client_slots = [false; cairn_svc::pty::MAX_PTY_CLIENTS];
            self.pty_svc_gen = self.pty_svc_gen.wrapping_add(1);
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(crate::PTY_SVC_RING_VA), ep));
        } else if let Some((_, dom, db_c)) = &self.usb_svc
            && *dom == cap_id
        {
            let db = *db_c;
            let ep = self.usb_ep.take().map(|(c, _)| c);
            let (mut svc, _, _) = self.usb_svc.take().expect("usb_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = svc.shutdown(sys);
            extra_cleanup = Some((Some(db), Some(crate::USB_SVC_RING_VA), ep));
        } else if let Some((dom, _, _)) = &self.hid_svc
            && *dom == cap_id
        {
            let (_, hid_ep_cap, client_slot) = self.hid_svc.take().expect("hid_svc missing");
            let _ = self.hid_ep.take();
            if let Some((usb_svc, _, _)) = self.usb_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = detach_usb_direct_client(sys, usb_svc, client_slot);
            }
            extra_cleanup = Some((None, None, Some(hid_ep_cap)));
        } else if let Some((_, fb_dom, fb_db, _)) = &self.fb_svc
            && *fb_dom == cap_id
        {
            let db = *fb_db;
            let ep = self.fb_ep.take().map(|(c, _)| c);
            let (mut fb_svc, _, _, _) = self.fb_svc.take().expect("fb_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fb_svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(FB_SVC_RING_VA), ep));
        } else if let Some((_, dom, db_c)) = &self.audio_svc
            && *dom == cap_id
        {
            let db = *db_c;
            let ep = self.audio_ep.take().map(|(c, _)| c);
            let (mut svc, _, _) = self.audio_svc.take().expect("audio_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(crate::AUDIO_SVC_RING_VA), ep));
        } else if let Some((_, dom, db_c)) = &self.time_svc
            && *dom == cap_id
        {
            let db = *db_c;
            let ep = self.time_ep.take().map(|(c, _)| c);
            let (mut svc, _, _) = self.time_svc.take().expect("time_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(crate::TIME_SVC_RING_VA), ep));
        } else if let Some((_, dom, db_c)) = &self.log_svc
            && *dom == cap_id
        {
            let db = *db_c;
            let ep = self.log_ep.take().map(|(c, _)| c);
            let (mut svc, _, _) = self.log_svc.take().expect("log_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(crate::LOG_SVC_RING_VA), ep));
        } else if let Some((_, dom, db_c)) = &self.session_svc
            && *dom == cap_id
        {
            let db = *db_c;
            let ep = self.session_ep.take().map(|(c, _)| c);
            self.active_session = None;
            let (mut svc, _, _) = self.session_svc.take().expect("session_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = svc.shutdown(sys);
            extra_cleanup = Some((Some(db), Some(crate::SESSION_SVC_RING_VA), ep));
        } else if let Some((_, dom, db_c)) = &self.crash_svc
            && *dom == cap_id
        {
            let db = *db_c;
            let ep = self.crash_ep.take().map(|(c, _)| c);
            let (mut svc, _, _) = self.crash_svc.take().expect("crash_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = svc.shutdown(sys);
            extra_cleanup = Some((Some(db), Some(crate::CRASH_SVC_RING_VA), ep));
        } else if let Some((_, dom, db_c)) = &self.dns_svc
            && *dom == cap_id
        {
            let db = *db_c;
            let ep = self.dns_ep.take().map(|(c, _)| c);
            let (mut svc, _, _) = self.dns_svc.take().expect("dns_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(crate::DNS_SVC_RING_VA), ep));
        } else if let Some((_, dom, db_c)) = &self.dev_svc
            && *dom == cap_id
        {
            let db = *db_c;
            let ep = self.dev_ep.take().map(|(c, _)| c);
            let (mut svc, _, _) = self.dev_svc.take().expect("dev_svc missing");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = svc.shutdown_service(sys);
            extra_cleanup = Some((Some(db), Some(crate::DEV_SVC_RING_VA), ep));
        }

        if let Some(pos) = self.bg_jobs.iter().position(|j| j.dom_cap == cap_id) {
            let job = self.bg_jobs.swap_remove(pos);
            self.teardown_bg_job(job, false);
        }

        let ud = self.alloc_ud();
        let cqe = self.submit(sqe_cap_revoke(cap_id, sqe_flags::FORCE_CASCADE, ud))?;
        let mut total = cqe.result as u64;

        if let Some((db_opt, ring_va_opt, ep_opt)) = extra_cleanup {
            if let Some(ep_cap) = ep_opt {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            if let Some(db_cap) = db_opt {
                let ud_db = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            }
            if let Some(ring_va) = ring_va_opt {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, ring_va);
            }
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

    fn send_lifecycle_event(
        &mut self,
        cap_id: CapId,
        event: ShellLifecycleEvent,
    ) -> Result<u32, i64> {
        let svc_event = match event {
            ShellLifecycleEvent::Interrupt => LifecycleEvent::Interrupt,
            ShellLifecycleEvent::Stop { grace_ms } => LifecycleEvent::Stop { grace_ms },
            ShellLifecycleEvent::Reload { generation } => LifecycleEvent::Reload { generation },
            ShellLifecycleEvent::Upgrade {
                generation,
                grace_ms,
            } => LifecycleEvent::Upgrade {
                generation,
                grace_ms,
            },
            ShellLifecycleEvent::MemoryPressure { level } => {
                LifecycleEvent::MemoryPressure { level }
            }
            ShellLifecycleEvent::Shutdown { deadline_ms } => {
                LifecycleEvent::Shutdown { deadline_ms }
            }
        };
        self.send_lifecycle_event_impl(cap_id, svc_event)
    }

    fn blk_info(&mut self) -> Result<(u64, u32, String), i64> {
        self.blk_info_impl()
    }

    fn blk_read_sector(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], i64> {
        self.blk_read_sector_impl(lba)
    }

    fn fs_ls(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64> {
        self.fs_ls_impl(path)
    }

    fn fs_list(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64> {
        self.fs_ls(path)
    }

    fn fs_cat(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
        self.fs_cat_impl(path, max_bytes)
    }

    fn boot_tree_source(&mut self) -> Option<String> {
        self.boot_tree_source_supervised()
    }

    fn store_query(&mut self, filters: &[(&str, &str)]) -> Result<Vec<ShellStoreObj>, i64> {
        self.store_query_impl(filters)
    }

    fn store_put(
        &mut self,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        self.store_put_impl(name, tags, data)
    }

    fn store_append(&mut self, name: &str, data: &[u8]) -> Result<(), i64> {
        self.store_append_impl(name, data)
    }

    fn store_get(&mut self, name: &str) -> Result<Vec<u8>, i64> {
        self.store_get_impl(name)
    }

    fn store_get_by_id(&mut self, id: u64) -> Result<Vec<u8>, i64> {
        self.store_get_by_id_impl(id)
    }

    fn store_tag_edit(
        &mut self,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>, i64> {
        self.store_tag_edit_impl(name, add, remove)
    }

    fn store_seal(&mut self, name: &str) -> Result<(), i64> {
        self.store_seal_impl(name)
    }

    fn store_unseal(&mut self, name: &str) -> Result<(), i64> {
        self.store_unseal_impl(name)
    }

    fn store_delete(&mut self, name: &str) -> Result<(), i64> {
        self.store_delete_impl(name)
    }

    fn store_snap_create(&mut self, name: &str) -> Result<u64, i64> {
        self.store_snap_create_impl(name)
    }

    fn store_snap_list(&mut self) -> Result<Vec<ShellStoreSnap>, i64> {
        self.store_snap_list_impl()
    }

    fn store_rollback(&mut self, name: &str) -> Result<(), i64> {
        self.store_rollback_impl(name)
    }

    fn ext4_mkdir(&mut self, path: &str) -> Result<(), i64> {
        self.ext4_mkdir_impl(path)
    }

    fn ext4_write(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        self.ext4_write_impl(path, data)
    }

    fn ext4_rm(&mut self, path: &str) -> Result<(), i64> {
        self.ext4_rm_impl(path)
    }

    fn fs_list_mounts(&mut self) -> Result<String, i64> {
        self.fs_list_mounts_impl()
    }

    fn fs_mount(
        &mut self,
        target: &str,
        source: &str,
        fs_kind: &str,
        rights: &str,
    ) -> Result<String, i64> {
        self.fs_mount_impl(target, source, fs_kind, rights)
    }

    fn fs_umount(&mut self, target: &str) -> Result<(), i64> {
        self.fs_umount_impl(target)
    }

    fn audit_verify(&mut self) -> Result<String, i64> {
        self.audit_verify_impl()
    }

    fn audit_tail(&mut self, limit: usize) -> Result<String, i64> {
        self.audit_tail_impl(limit)
    }

    fn audit_rotate(&mut self) -> Result<String, i64> {
        self.audit_rotate_impl()
    }

    fn time_status(&mut self) -> Result<String, i64> {
        self.time_status_impl()
    }

    fn time_set_tz(&mut self, tz_name: &str, offset_secs: i32) -> Result<String, i64> {
        self.time_set_tz_impl(tz_name, offset_secs)
    }

    fn session_list(&mut self) -> Result<String, i64> {
        self.session_list_impl()
    }

    fn session_who(&mut self) -> Result<String, i64> {
        self.session_who_impl()
    }

    fn session_lock(&mut self) -> Result<String, i64> {
        self.session_lock_impl()
    }

    fn session_set_space(&mut self, space: &str) -> Result<String, i64> {
        self.session_set_space_impl(space)
    }

    fn dns_stats(&mut self) -> Result<String, i64> {
        self.dns_stats_impl()
    }

    fn dns_hosts(&mut self) -> Result<String, i64> {
        self.dns_hosts_impl()
    }

    fn dns_add_host(&mut self, hostname: &str, ip: [u8; 4]) -> Result<String, i64> {
        self.dns_add_host_impl(hostname, ip)
    }

    fn dns_flush(&mut self) -> Result<String, i64> {
        self.dns_flush_impl()
    }

    fn dev_list(&mut self) -> Result<String, i64> {
        self.dev_list_impl()
    }

    fn dev_events(&mut self) -> Result<String, i64> {
        self.dev_events_impl()
    }

    fn dev_power(&mut self) -> Result<String, i64> {
        self.dev_power_impl()
    }

    fn crash_list(&mut self) -> Result<String, i64> {
        self.crash_list_impl()
    }

    fn crash_show(&mut self, crash_id: u64) -> Result<String, i64> {
        self.crash_show_impl(crash_id)
    }

    fn crash_clear(&mut self) -> Result<String, i64> {
        self.crash_clear_impl()
    }

    fn audio_cmd(&mut self, args: &str) -> Result<String, i64> {
        self.audio_cmd_impl(args)
    }

    fn sak_inbox_list(&mut self) -> Result<String, i64> {
        Ok(self.sak_inbox.format_inbox_text())
    }

    fn sak_inbox_decide(
        &mut self,
        req_id: u64,
        approve: bool,
        scope: u8,
    ) -> Result<String, i64> {
        InitShellHost::sak_inbox_decide(self, req_id, approve, scope)
    }

    fn sak_grants_list(&mut self) -> Result<String, i64> {
        Ok(self.sak_inbox.format_grants_text())
    }

    fn sak_cap_list(&mut self) -> Result<String, i64> {
        Ok(self.sak_cap_list_text())
    }

    fn sak_cap_set(&mut self, path: &str, caps_spec: &str) -> Result<String, i64> {
        InitShellHost::sak_cap_set(self, path, caps_spec)
    }

    fn sak_cap_revoke(&mut self, target: &str) -> Result<String, i64> {
        InitShellHost::sak_cap_revoke(self, target)
    }

    fn net_info(&mut self) -> Result<ShellNetInfo, i64> {
        self.net_info_impl()
    }

    fn net_ping(&mut self, dst_ip: [u8; 4], seq: u16) -> Result<u64, i64> {
        self.net_ping_impl(dst_ip, seq)
    }

    fn net_http_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        self.net_http_get_impl(dst_ip, port, host_hdr, path)
    }

    fn net_dns_resolve(&mut self, hostname: &str) -> Result<[u8; 4], i64> {
        self.net_dns_resolve_impl(hostname)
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
        self.net_https_get_with_opts_impl(dst_ip, port, host_hdr, path, insecure)
    }

    fn net_sntp_sync(&mut self, server_ip: [u8; 4]) -> Result<u64, i64> {
        self.net_sntp_sync_impl(server_ip)
    }

    fn describe_service(&mut self, target: &str) -> Result<String, i64> {
        self.describe_service_supervised(target)
    }

    fn system_telemetry(&mut self) -> Option<ShellSystemTelemetry> {
        self.system_telemetry_impl()
    }

    fn read_kmsg(&mut self) -> Result<(Vec<ShellKmsgEntry>, u64), i64> {
        self.read_kmsg_impl()
    }

    fn read_service_logs(&mut self, service: &str, max_lines: usize) -> Result<Vec<String>, i64> {
        self.read_service_logs_impl(service, max_lines)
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
        self.exec_program_inner(name, args, raw_props, None, true)
    }

    fn exec_program_capture(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        captured_out: &mut String,
    ) -> Result<Option<i64>, i64> {
        self.exec_program_inner(name, args, raw_props, Some(captured_out), true)
    }

    fn spawn_background(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
    ) -> Result<Option<(CapId, u32)>, i64> {
        self.spawn_background_impl(name, args, props)
    }

    fn wait_domain(&mut self, cap_id: CapId) -> Result<i32, i64> {
        self.wait_domain_impl(cap_id)
    }

    fn inspect_domain_env(&mut self, target: &str) -> Result<Vec<(String, String)>, i64> {
        self.inspect_domain_env_impl(target)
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
        // Release autostarted services and mounted PCI/IOMMU drivers so integration tests own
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
        // 1. Quiesce and shut down `fb-svc` FIRST (unmapping all client surface MemoryObjects
        //    while keeping `CAP_FB_SVC_QUOTA` alive so live GUI clients never fault on peer
        //    ring pages), then stop user domains, then revoke quotas and finish `fb-svc` cleanup.
        let pending_fb = self.shutdown_fb_svc_first();
        let pending_quotas = self.stop_tracked_user_domains();
        self.revoke_pending_quotas(pending_quotas);
        self.finish_fb_svc_shutdown(pending_fb);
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

    fn reboot(&mut self) -> ! {
        let pending_fb = self.shutdown_fb_svc_first();
        let pending_quotas = self.stop_tracked_user_domains();
        self.revoke_pending_quotas(pending_quotas);
        self.finish_fb_svc_shutdown(pending_fb);
        self.shutdown_boot_tree_services();
        self.shutdown_all_devices();
        let ud = self.alloc_ud();
        let mut sqe = sqe_system_shutdown(0, ud);
        sqe.flags = sqe_flags::SHUTDOWN_REBOOT;
        let sys = self.sys_mut();
        let _ = sys.push_sqe(sqe);
        let _ = sys.submit();
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }

    fn trigger_topple(&mut self, mode: u32) -> Result<(), i64> {
        let ns = self.monotonic_ns();
        let secs = ns / 1_000_000_000;
        let us = (ns % 1_000_000_000) / 1_000;
        let si = self.sys_info();
        let total_mib = (si.total_frames * 4096) / (1024 * 1024);
        let free_mib = (si.free_frames * 4096) / (1024 * 1024);

        let mut bt = [0u64; 8];
        let bt_len = crate::capture_init_backtrace(&mut bt);
        let cause = if mode == 1 {
            "Root Supervisor (init) Panic"
        } else {
            "Ring-0 Kernel Panic (OP_DEBUG_TOPPLE)"
        };
        let detail = if mode == 1 {
            "intentional init supervisor topple test triggered by admin"
        } else {
            "intentional kernel topple test triggered by admin console"
        };
        let mut diag = alloc::format!(
            "Cause  : {cause}\n\
             Detail : {detail}\n\
             Uptime : [{secs:5}.{us:06}] s  |  Arch: {}  |  CPUs: {}  |  RAM: {free_mib}/{total_mib} MiB\n\
             Domains: {} active  |  Mode: {}\n\
             Stack  : (supervisor frame-pointer trace; full Ring-0 trace on serial)\n",
            si.arch_name,
            si.online_cpus,
            self.tracked.len() + 1,
            if mode == 1 { "init" } else { "kernel" },
        );
        for (i, &pc) in bt[..bt_len].iter().enumerate() {
            let _ = core::fmt::Write::write_fmt(&mut diag, format_args!("  #{i:02}  {pc:#018x}\n"));
        }

        let has_gui_fb = if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            fb_svc.show_topple(sys, &diag).is_ok()
        } else {
            false
        };

        if mode == 1 {
            panic!("intentional init supervisor topple test triggered by admin");
        }
        let ud = self.alloc_ud();
        let sqe = cairn_abi::Sqe {
            opcode: cairn_abi::opcode::OP_DEBUG_TOPPLE,
            user_data: ud,
            // args[1] = 1 keeps the QEMU display frozen on the graphical CAIRN TOPPLED screen
            // instead of immediately powering off QEMU.
            args: [0xC41A_7099, u64::from(has_gui_fb), 0, 0],
            ..cairn_abi::Sqe::default()
        };
        let _ = self.submit(sqe)?;
        Ok(())
    }

    fn last_error_detail(&mut self) -> Option<cairn_sh::ErrorDetail> {
        if let Some((svc, _, _)) = self.store_svc.as_mut()
            && let Some(d) = svc.rpc_mut().take_last_error()
        {
            return Some(d);
        }
        if let Some((svc, _, _, _)) = self.fs_svc.as_mut()
            && let Some(d) = svc.rpc_mut().take_last_error()
        {
            return Some(d);
        }
        if let Some((svc, _, _)) = self.audio_svc.as_mut()
            && let Some(d) = svc.rpc_mut().take_last_error()
        {
            return Some(d);
        }
        if let Some((svc, _, _, _)) = self.fb_svc.as_mut()
            && let Some(d) = svc.rpc_mut().take_last_error()
        {
            return Some(d);
        }
        if let Some((svc, _, _)) = self.vault_svc.as_mut()
            && let Some(d) = svc.rpc_mut().take_last_error()
        {
            return Some(d);
        }
        None
    }
}
