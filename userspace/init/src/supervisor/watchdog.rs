//! Supervised domain watchdog and automatic fault-restart loop.

use alloc::format;
use alloc::vec::Vec;

use cairn_sh::ShellHost;
use cairn_std::{SpawnConfig, spawn_elf_from_bytes_with_hook};
use cairn_svc::crash::crash_fault;
use cairn_svc::log_svc::AuditKind;
use cairn_test::{CapId, domain_state, sqe_inspect_domain};

use super::RestartPolicy;
use super::services::detach_usb_direct_client;
use crate::proc_host::{
    INSPECT_QUERY_ENTRY_VA, INSPECT_QUERY_RING_ENTERS, compute_load_bias, inspect_domain_field,
};

/// Liveness watchdog timeout (`10 s`) before a silent `RUNNING`/`PARKED` desktop service
/// (`fb-svc`, `usb-svc`, `hid-svc`) is treated as hung and forcibly restarted.
const WATCHDOG_HANG_TIMEOUT_NS: u64 = 10_000_000_000;
use crate::sh_host::InitShellHost;
use crate::{
    AUDIO_SVC_RING_VA, BROKER_RING_VA, CAP_AUDIO_SVC_QUOTA, CAP_CRASH_SVC_QUOTA, CAP_DEV_SVC_QUOTA,
    CAP_DNS_SVC_QUOTA, CAP_FB_SVC_QUOTA, CAP_FS_SVC_QUOTA, CAP_HID_SVC_QUOTA, CAP_LOG_SVC_QUOTA,
    CAP_PTY_SVC_QUOTA, CAP_SESSION_SVC_QUOTA, CAP_SHELL_BROKER_QUOTA, CAP_SHELL_NET_QUOTA,
    CAP_SHELL_STORE_QUOTA, CAP_SHELL_TTY_QUOTA, CAP_TIME_SVC_QUOTA, CAP_USB_SVC_QUOTA,
    CAP_VAULT_SVC_QUOTA, CRASH_SVC_RING_VA, DEV_SVC_RING_VA, DNS_SVC_RING_VA, FB_SVC_RING_VA,
    FS_SVC_RING_VA, LOG_SVC_RING_VA, NET_SVC_RING_VA, PTY_SVC_RING_VA, SESSION_SVC_RING_VA,
    STORE_SVC_RING_VA, TIME_SVC_RING_VA, TTY_SVC_RING_VA, USB_SVC_RING_VA, VAULT_SVC_RING_VA,
};

impl InitShellHost {
    /// Inspects all supervised [`super::TrackedDomain`] entries whose restart policy is
    /// `always` or `on-fault`. Whenever a tracked service transitions to `FAULTED` or
    /// unexpected `EXITED` (with `restarts < max_restarts`), automatically revokes the
    /// dead capability, respawns the service from `initrd.tar`, updates `TrackedDomain`,
    /// and logs `[supervisor] restarted '<name>' (attempt N/M)`.
    pub(crate) fn poll_supervised_restarts(&mut self) -> usize {
        let mut candidates: Vec<usize> = Vec::new();
        for (idx, dom) in self.tracked.iter().enumerate() {
            if dom.cap_id == CapId::SELF_DOMAIN
                || dom.restart_policy == RestartPolicy::Never
                || dom.restarts >= dom.max_restarts
                || dom.elf_name.is_none()
            {
                continue;
            }
            candidates.push(idx);
        }

        let mut restarted_count = 0usize;
        for idx in candidates {
            let (
                alias,
                dead_cap,
                dead_dom_id,
                tier,
                old_quota_cap,
                elf_name,
                quota_bytes,
                policy,
                restarts,
                max_restarts,
            ) = {
                let Some(d) = self.tracked.get(idx) else {
                    continue;
                };
                let Some(ref elf) = d.elf_name else {
                    continue;
                };
                (
                    d.alias.clone(),
                    d.cap_id,
                    d.domain_id,
                    d.trust_tier,
                    d.quota_cap,
                    elf.clone(),
                    d.quota_bytes.max(4 * 1024 * 1024),
                    d.restart_policy,
                    d.restarts,
                    d.max_restarts,
                )
            };

            let state = if dead_cap == CapId::INVALID {
                domain_state::EXITED
            } else {
                let ud_ins = self.alloc_ud();
                match self.submit(sqe_inspect_domain(dead_cap, ud_ins)) {
                    Ok(cqe) => cqe.result,
                    Err(_) => domain_state::EXITED,
                }
            };

            // Detect hung-but-alive desktop services via zero-IPC heartbeat mailbox
            // (`fb-svc`, `usb-svc`) or kernel `ring_enters` progress (`hid-svc`).
            let mut is_hung = false;
            if !policy.should_restart_for_state(state) {
                if dead_cap != CapId::INVALID
                    && (state == domain_state::RUNNING || state == domain_state::PARKED)
                {
                    let now_ns = self.monotonic_ns();
                    if now_ns > 0 {
                        let mb_hb = match alias.as_str() {
                            "fb" | "fb-svc" => self
                                .fb_svc
                                .as_ref()
                                .and_then(|(c, ..)| cairn_svc::lifecycle_mailbox_from_slab(c.slab()))
                                .map(|m| m.heartbeat_ns())
                                .unwrap_or(0),
                            "usb" | "usb-svc" => self
                                .usb_svc
                                .as_ref()
                                .and_then(|(c, ..)| cairn_svc::lifecycle_mailbox_from_slab(c.slab()))
                                .map(|m| m.heartbeat_ns())
                                .unwrap_or(0),
                            _ => self
                                .tracked
                                .get(idx)
                                .map(|d| d.lifecycle_mailbox_va)
                                .filter(|&va| va != 0)
                                .and_then(|va| {
                                    // SAFETY: validated 64-byte-aligned `LifecycleMailbox` in slab.
                                    let mb = unsafe { &*(va as *const cairn_svc::LifecycleMailbox) };
                                    mb.is_valid().then(|| mb.heartbeat_ns())
                                })
                                .unwrap_or(0),
                        };
                        if mb_hb > 0
                            && now_ns > mb_hb
                            && now_ns.saturating_sub(mb_hb) >= WATCHDOG_HANG_TIMEOUT_NS
                        {
                            is_hung = true;
                        } else if matches!(alias.as_str(), "hid" | "hid-svc") {
                            let ring_enters = {
                                let sys = self.sys.as_mut().expect("SystemRing missing");
                                inspect_domain_field(
                                    sys,
                                    &mut self.next_ud,
                                    dead_cap,
                                    INSPECT_QUERY_RING_ENTERS,
                                )
                            };
                            if let Some(entry) = self.tracked.get_mut(idx) {
                                if entry.last_liveness_ns == 0
                                    || ring_enters != entry.last_ring_enters
                                {
                                    entry.last_ring_enters = ring_enters;
                                    entry.last_liveness_ns = now_ns;
                                } else if now_ns.saturating_sub(entry.last_liveness_ns)
                                    >= WATCHDOG_HANG_TIMEOUT_NS
                                {
                                    is_hung = true;
                                }
                            }
                        }
                    }
                }
                if !is_hung {
                    continue;
                }
                self.record_audit_event(
                    AuditKind::ServiceRestart,
                    &alias,
                    &format!("'{alias}' unresponsive (no liveness progress for >=10s); forcing restart"),
                );
                self.write_str(&format!(
                    "[supervisor] '{alias}' unresponsive (watchdog timeout) — forcing restart\r\n"
                ));
            }

            if dead_cap != CapId::INVALID
                && !is_hung
                && state == domain_state::FAULTED
                && alias != "crash"
                && alias != "crash-svc"
            {
                let runtime_entry = {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    inspect_domain_field(sys, &mut self.next_ud, dead_cap, INSPECT_QUERY_ENTRY_VA)
                };
                let load_bias = self
                    .load_elf_bytes(&elf_name)
                    .map(|bytes| compute_load_bias(&bytes, runtime_entry))
                    .unwrap_or(0);
                self.record_domain_crash(
                    dead_cap,
                    dead_dom_id,
                    &alias,
                    load_bias,
                    crash_fault::PAGE_FAULT,
                );
            }

            // Tear down the dead instance's caps/rings first, then immediately clear the stale
            // `TrackedDomain` capability slots BEFORE attempting respawn so failed retries never
            // suffer CSpace slot ABA against newly allocated live capabilities.
            match alias.as_str() {
                "broker-svc" | "broker" => {
                    let slot = self.broker.take();
                    let ep = self.broker_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_SHELL_BROKER_QUOTA,
                        BROKER_RING_VA,
                    );
                }
                "tty" | "tty-svc" => {
                    let slot = self.tty.take();
                    let ep = self.tty_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_SHELL_TTY_QUOTA,
                        TTY_SVC_RING_VA,
                    );
                }
                "store" | "store-svc" => {
                    let slot = self.store_svc.take();
                    let ep = self.store_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_SHELL_STORE_QUOTA,
                        STORE_SVC_RING_VA,
                    );
                }
                "fs" | "fs-svc" => {
                    let slot = self.fs_svc.take().map(|(c, d, db, _)| (c, d, db));
                    let ep = self.fs_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_FS_SVC_QUOTA,
                        FS_SVC_RING_VA,
                    );
                }
                "net" | "net-svc" => {
                    let slot = self.net_svc.take();
                    let ep = self.net_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_SHELL_NET_QUOTA,
                        NET_SVC_RING_VA,
                    );
                }
                "vault" | "vault-svc" => {
                    let slot = self.vault_svc.take();
                    let ep = self.vault_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_VAULT_SVC_QUOTA,
                        VAULT_SVC_RING_VA,
                    );
                }
                "pty" | "pty-svc" => {
                    let slot = self.pty_svc.take();
                    let ep = self.pty_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_PTY_SVC_QUOTA,
                        PTY_SVC_RING_VA,
                    );
                }
                "usb" | "usb-svc" => {
                    let slot = self.usb_svc.take();
                    let ep = self.usb_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_USB_SVC_QUOTA,
                        USB_SVC_RING_VA,
                    );
                }
                "hid" | "hid-svc" => {
                    if let Some((old_dom, old_ep, client_slot)) = self.hid_svc.take() {
                        self.revoke_cascade(old_dom);
                        if let Some((usb_svc, _, _)) = self.usb_svc.as_mut() {
                            let sys = self.sys.as_mut().expect("SystemRing missing");
                            let _ = detach_usb_direct_client(sys, usb_svc, client_slot);
                        }
                        let _ = self.hid_ep.take();
                        self.revoke_cascade(old_ep);
                        self.revoke_cascade(CAP_HID_SVC_QUOTA);
                    } else if dead_cap != CapId::INVALID {
                        self.revoke_cascade(dead_cap);
                    }
                }
                "fb" | "fb-svc" => {
                    let slot = self.fb_svc.take().map(|(c, d, db, _)| (c, d, db));
                    let ep = self.fb_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_FB_SVC_QUOTA,
                        FB_SVC_RING_VA,
                    );
                }
                "audio" | "audio-svc" => {
                    let slot = self.audio_svc.take();
                    let ep = self.audio_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_AUDIO_SVC_QUOTA,
                        AUDIO_SVC_RING_VA,
                    );
                }
                "time" | "time-svc" => {
                    let slot = self.time_svc.take();
                    let ep = self.time_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_TIME_SVC_QUOTA,
                        TIME_SVC_RING_VA,
                    );
                }
                "log" | "log-svc" => {
                    let slot = self.log_svc.take();
                    let ep = self.log_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_LOG_SVC_QUOTA,
                        LOG_SVC_RING_VA,
                    );
                }
                "session" | "session-svc" => {
                    self.active_session = None;
                    let slot = self.session_svc.take();
                    let ep = self.session_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_SESSION_SVC_QUOTA,
                        SESSION_SVC_RING_VA,
                    );
                }
                "crash" | "crash-svc" => {
                    let slot = self.crash_svc.take();
                    let ep = self.crash_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_CRASH_SVC_QUOTA,
                        CRASH_SVC_RING_VA,
                    );
                }
                "dns" | "dns-svc" => {
                    let slot = self.dns_svc.take();
                    let ep = self.dns_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_DNS_SVC_QUOTA,
                        DNS_SVC_RING_VA,
                    );
                }
                "dev" | "dev-svc" => {
                    let slot = self.dev_svc.take();
                    let ep = self.dev_ep.take();
                    self.teardown_dead_ring_service(
                        slot,
                        ep,
                        dead_cap,
                        CAP_DEV_SVC_QUOTA,
                        DEV_SVC_RING_VA,
                    );
                }
                _ => {
                    if dead_cap != CapId::INVALID {
                        self.revoke_cascade(dead_cap);
                    }
                    if let Some(qcap) = old_quota_cap {
                        self.revoke_cascade(qcap);
                    }
                }
            }

            if let Some(entry) = self.tracked.get_mut(idx) {
                entry.cap_id = CapId::INVALID;
                entry.domain_id = 0;
                entry.quota_cap = None;
                entry.lifecycle_mailbox_va = 0;
                entry.doorbell_cap = None;
                entry.last_ring_enters = 0;
                entry.last_liveness_ns = 0;
            }

            let attempt = restarts.saturating_add(1);
            let respawned: Option<(CapId, u32, Option<CapId>)> = match alias.as_str() {
                "broker-svc" | "broker" => self
                    .spawn_broker_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| {
                        let find_id = |name: &str| {
                            self.tracked
                                .iter()
                                .find(|d| d.alias == name)
                                .map(|d| d.domain_id)
                                .unwrap_or(0)
                        };
                        let tty_dom_id = find_id("tty");
                        let store_dom_id = find_id("store");
                        let net_dom_id = find_id("net");
                        self.register_core_broker_records(
                            dom_id,
                            tty_dom_id,
                            store_dom_id,
                            net_dom_id,
                        );
                        (cap, dom_id, Some(CAP_SHELL_BROKER_QUOTA))
                    }),
                "tty" | "tty-svc" => self
                    .spawn_tty_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SHELL_TTY_QUOTA))),
                "store" | "store-svc" => self
                    .spawn_store_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SHELL_STORE_QUOTA))),
                "fs" | "fs-svc" => self
                    .spawn_fs_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_FS_SVC_QUOTA))),
                "net" | "net-svc" => self
                    .spawn_net_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SHELL_NET_QUOTA))),
                "vault" | "vault-svc" => self
                    .spawn_vault_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_VAULT_SVC_QUOTA))),
                "pty" | "pty-svc" => self
                    .spawn_pty_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_PTY_SVC_QUOTA))),
                "usb" | "usb-svc" => self
                    .spawn_usb_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_USB_SVC_QUOTA))),
                "hid" | "hid-svc" => self
                    .spawn_hid_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_HID_SVC_QUOTA))),
                "fb" | "fb-svc" => self
                    .spawn_fb_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_FB_SVC_QUOTA))),
                "audio" | "audio-svc" => self
                    .spawn_audio_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_AUDIO_SVC_QUOTA))),
                "time" | "time-svc" => self
                    .spawn_time_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_TIME_SVC_QUOTA))),
                "log" | "log-svc" => self
                    .spawn_log_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_LOG_SVC_QUOTA))),
                "session" | "session-svc" => self
                    .spawn_session_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SESSION_SVC_QUOTA))),
                "crash" | "crash-svc" => self
                    .spawn_crash_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_CRASH_SVC_QUOTA))),
                "dns" | "dns-svc" => self
                    .spawn_dns_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_DNS_SVC_QUOTA))),
                "dev" | "dev-svc" => self
                    .spawn_dev_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_DEV_SVC_QUOTA))),
                _ => {
                    let elf_bytes = self.load_elf_bytes(&elf_name);
                    match elf_bytes {
                        Some(bytes) => {
                            if let Ok(qslot) = self.split_quota_auto(quota_bytes) {
                                let cfg = SpawnConfig::standalone(qslot, tier);
                                let spawn_res = {
                                    let sys = self.sys.as_mut().expect("SystemRing missing");
                                    let debug_name = alias.as_str();
                                    spawn_elf_from_bytes_with_hook(
                                        sys,
                                        &bytes,
                                        cfg,
                                        &mut self.next_ud,
                                        |sys, next_ud, dom_cap| {
                                            crate::proc_host::set_domain_debug_name(
                                                sys, next_ud, dom_cap, debug_name,
                                            );
                                            Ok(())
                                        },
                                    )
                                };
                                match spawn_res {
                                    Ok((cap, dom_id)) => Some((cap, dom_id, Some(qslot))),
                                    Err(_) => {
                                        self.revoke_cascade(qslot);
                                        None
                                    }
                                }
                            } else {
                                None
                            }
                        }
                        None => None,
                    }
                }
            };

            if let Some((new_cap, new_dom_id, new_quota_cap)) = respawned {
                if let Some(entry) = self.tracked.get_mut(idx) {
                    entry.cap_id = new_cap;
                    entry.domain_id = new_dom_id;
                    entry.quota_cap = new_quota_cap;
                    entry.restarts = attempt;
                }
                self.record_audit_event(
                    AuditKind::ServiceRestart,
                    &alias,
                    &format!("restarted '{alias}' (attempt {attempt}/{max_restarts}, new_dom={new_dom_id})"),
                );
                self.write_str(&format!(
                    "[supervisor] restarted '{alias}' (attempt {attempt}/{max_restarts})\r\n"
                ));
                restarted_count += 1;
            } else if let Some(entry) = self.tracked.get_mut(idx) {
                entry.restarts = attempt;
            }
        }

        restarted_count
    }
}
