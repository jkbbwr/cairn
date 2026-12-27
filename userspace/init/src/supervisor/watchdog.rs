//! Supervised domain watchdog and automatic fault-restart loop.

use alloc::format;
use alloc::vec::Vec;

use cairn_sh::ShellHost;
use cairn_std::{SpawnConfig, spawn_elf_from_bytes};
use cairn_svc::crash::crash_fault;
use cairn_svc::log_svc::AuditKind;
use cairn_test::{
    CapId, domain_state, sqe_cap_revoke, sqe_flags, sqe_inspect_domain, sqe_quota_split,
};

use super::RestartPolicy;
use super::rings::unmap_peer_ring;
use super::services::detach_usb_direct_client;
use crate::proc_host::{INSPECT_QUERY_ENTRY_VA, compute_load_bias, inspect_domain_field};
use crate::sh_host::InitShellHost;
use crate::{
    BROKER_RING_VA, CAP_CRASH_SVC_QUOTA, CAP_DEV_SVC_QUOTA, CAP_DNS_SVC_QUOTA, CAP_FB_SVC_QUOTA,
    CAP_FS_SVC_QUOTA, CAP_HID_SVC_QUOTA, CAP_LOG_SVC_QUOTA, CAP_PTY_SVC_QUOTA,
    CAP_SESSION_SVC_QUOTA, CAP_SHELL_BROKER_QUOTA, CAP_SHELL_NET_QUOTA, CAP_SHELL_STORE_QUOTA,
    CAP_SHELL_TTY_QUOTA, CAP_TIME_SVC_QUOTA, CAP_USB_SVC_QUOTA, CAP_VAULT_SVC_QUOTA,
    CRASH_SVC_RING_VA, DEV_SVC_RING_VA, DNS_SVC_RING_VA, FB_SVC_RING_VA,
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

            let ud_ins = self.alloc_ud();
            let state = match self.submit(sqe_inspect_domain(dead_cap, ud_ins)) {
                Ok(cqe) => cqe.result,
                Err(_) => domain_state::EXITED,
            };
            if !policy.should_restart_for_state(state) {
                continue;
            }

            if state == domain_state::FAULTED && alias != "crash" && alias != "crash-svc" {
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

            let attempt = restarts.saturating_add(1);
            let respawned: Option<(CapId, u32, Option<CapId>)> =
                if alias == "broker-svc" || alias == "broker" {
                    if let Some((_, old_dom, old_db)) = self.broker.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.broker_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_SHELL_BROKER_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, BROKER_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_broker_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| {
                            let tty_dom_id = self
                                .tracked
                                .iter()
                                .find(|d| d.alias == "tty")
                                .map(|d| d.domain_id)
                                .unwrap_or(0);
                            let store_dom_id = self
                                .tracked
                                .iter()
                                .find(|d| d.alias == "store")
                                .map(|d| d.domain_id)
                                .unwrap_or(0);
                            let net_dom_id = self
                                .tracked
                                .iter()
                                .find(|d| d.alias == "net")
                                .map(|d| d.domain_id)
                                .unwrap_or(0);
                            self.register_core_broker_records(
                                dom_id,
                                tty_dom_id,
                                store_dom_id,
                                net_dom_id,
                            );
                            (cap, dom_id, Some(CAP_SHELL_BROKER_QUOTA))
                        })
                } else if alias == "tty" || alias == "tty-svc" {
                    if let Some((_, old_dom, old_db)) = self.tty.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.tty_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_SHELL_TTY_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_tty_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SHELL_TTY_QUOTA)))
                } else if alias == "store" || alias == "store-svc" {
                    if let Some((_, old_dom, old_db)) = self.store_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.store_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_SHELL_STORE_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, STORE_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_store_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SHELL_STORE_QUOTA)))
                } else if alias == "fs" || alias == "fs-svc" {
                    if let Some((_, old_dom, old_db, _)) = self.fs_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.fs_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_FS_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, FS_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_fs_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_FS_SVC_QUOTA)))
                } else if alias == "net" || alias == "net-svc" {
                    if let Some((_, old_dom, old_db)) = self.net_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.net_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_SHELL_NET_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, NET_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_net_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SHELL_NET_QUOTA)))
                } else if alias == "vault" || alias == "vault-svc" {
                    if let Some((_, old_dom, old_db)) = self.vault_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.vault_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_VAULT_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, VAULT_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_vault_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_VAULT_SVC_QUOTA)))
                } else if alias == "pty" || alias == "pty-svc" {
                    if let Some((_, old_dom, old_db)) = self.pty_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.pty_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_PTY_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, PTY_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_pty_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_PTY_SVC_QUOTA)))
                } else if alias == "usb" || alias == "usb-svc" {
                    if let Some((_, old_dom, old_db)) = self.usb_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.usb_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_USB_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, USB_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_usb_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_USB_SVC_QUOTA)))
                } else if alias == "hid" || alias == "hid-svc" {
                    if let Some((old_dom, old_ep, client_slot)) = self.hid_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((usb_svc, _, _)) = self.usb_svc.as_mut() {
                            let sys = self.sys.as_mut().expect("SystemRing missing");
                            let _ = detach_usb_direct_client(sys, usb_svc, client_slot);
                        }
                        let _ = self.hid_ep.take();
                        let ud_ep = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_ep, sqe_flags::FORCE_CASCADE, ud_ep));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_HID_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_hid_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_HID_SVC_QUOTA)))
                } else if alias == "fb" || alias == "fb-svc" {
                    if let Some((_, old_dom, old_db, _)) = self.fb_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.fb_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_FB_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, FB_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_fb_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_FB_SVC_QUOTA)))
                } else if alias == "time" || alias == "time-svc" {
                    if let Some((_, old_dom, old_db)) = self.time_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.time_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_TIME_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, TIME_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_time_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_TIME_SVC_QUOTA)))
                } else if alias == "log" || alias == "log-svc" {
                    if let Some((_, old_dom, old_db)) = self.log_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.log_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_LOG_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, LOG_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_log_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_LOG_SVC_QUOTA)))
                } else if alias == "session" || alias == "session-svc" {
                    self.active_session = None;
                    if let Some((_, old_dom, old_db)) = self.session_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.session_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_SESSION_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, SESSION_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_session_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SESSION_SVC_QUOTA)))
                } else if alias == "crash" || alias == "crash-svc" {
                    if let Some((_, old_dom, old_db)) = self.crash_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.crash_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_CRASH_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, CRASH_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_crash_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_CRASH_SVC_QUOTA)))
                } else if alias == "dns" || alias == "dns-svc" {
                    if let Some((_, old_dom, old_db)) = self.dns_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.dns_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_DNS_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, DNS_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_dns_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_DNS_SVC_QUOTA)))
                } else if alias == "dev" || alias == "dev-svc" {
                    if let Some((_, old_dom, old_db)) = self.dev_svc.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        if let Some((old_ep, _)) = self.dev_ep.take() {
                            let ud_ep = self.alloc_ud();
                            let _ = self.submit(sqe_cap_revoke(
                                old_ep,
                                sqe_flags::FORCE_CASCADE,
                                ud_ep,
                            ));
                        }
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_DEV_SVC_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, DEV_SVC_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_dev_svc_instance(quota_bytes)
                        .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_DEV_SVC_QUOTA)))
                } else {
                    // Standalone supervised service: revoke dead cap + old quota, then respawn from initrd.
                    let ud_d = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    if let Some(qcap) = old_quota_cap {
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(qcap, sqe_flags::FORCE_CASCADE, ud_q));
                    }
                    let elf_bytes = self.load_elf_bytes(&elf_name);
                    let quota_slot = old_quota_cap.or_else(|| self.alloc_shell_quota_slot().ok());
                    match (elf_bytes, quota_slot) {
                        (Some(bytes), Some(qslot)) => {
                            let ud_qs = self.alloc_ud();
                            if self
                                .submit(sqe_quota_split(
                                    CapId::SELF_QUOTA,
                                    quota_bytes,
                                    qslot,
                                    ud_qs,
                                ))
                                .is_ok()
                            {
                                let cfg = SpawnConfig::standalone(qslot, tier);
                                let spawn_res = {
                                    let sys = self.sys.as_mut().expect("SystemRing missing");
                                    spawn_elf_from_bytes(sys, &bytes, cfg, &mut self.next_ud)
                                };
                                match spawn_res {
                                    Ok((cap, dom_id)) => Some((cap, dom_id, Some(qslot))),
                                    Err(_) => {
                                        let ud_rq = self.alloc_ud();
                                        let _ = self.submit(sqe_cap_revoke(
                                            qslot,
                                            sqe_flags::FORCE_CASCADE,
                                            ud_rq,
                                        ));
                                        None
                                    }
                                }
                            } else {
                                None
                            }
                        }
                        _ => None,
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
