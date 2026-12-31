//! Secure Attention Key (SAK) trusted-path multiplexer supervising the User-tier `sh` domain.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_sh::{ShellHost, domain_state_name};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes_with_hook};
use cairn_svc::log_svc::AuditKind;
use cairn_test::{
    CapId, Sqe, TrustTier, domain_state, enter_flags, opcode, ring_enter, spawn_role,
    sqe_cap_revoke, sqe_flags, sqe_inspect_domain, sqe_quota_split,
};

use super::InitShellHost;
use crate::proc_host::{MAX_PROC_SQE_BATCH, push_proc_cqe, set_domain_debug_name};
use crate::supervisor::{RestartPolicy, TrackedDomain, create_consumer_ring, unmap_peer_ring};
use crate::{CAP_SHELL_USER_QUOTA, SH_RING_VA, proportional_child_quota};

/// Minimum fallback quota (4 MiB) attempted if `proportional_child_quota` cannot be split
/// before failing closed.
const MIN_USER_SH_QUOTA_BYTES: u64 = 4 * 1024 * 1024;
/// Backoff interval (ms) between fail-closed `User sh` respawn retries while listening for SAK.
const SAK_FAIL_CLOSED_RETRY_MS: u64 = 2_000;

impl InitShellHost {
    /// Fail-closed wait loop used whenever `User sh` cannot be loaded or spawned.
    ///
    /// Never escalates to an in-process Admin shell automatically: keeps supervised services
    /// and background jobs alive, discards non-SAK console bytes, and enters
    /// `cairn_sh::run_admin_session(self)` ONLY upon receiving an explicit `SAK_BYTE` (`Ctrl+]`).
    fn wait_for_sak_or_retry(&mut self, reason: &str, retry_ms: u64) {
        self.write_str(&format!(
            "\r\n\x1b[1;31m[init] User sh unavailable ({reason}); failing closed (retrying, press Ctrl+] for Admin SAK).\x1b[0m\r\n"
        ));
        let deadline = self
            .monotonic_ns()
            .saturating_add(retry_ms.saturating_mul(1_000_000));
        loop {
            let _ = self.poll_supervised_restarts();
            let _ = self.poll_background_jobs();

            while let Some(b) = self.read_byte() {
                if b == cairn_sh::SAK_BYTE {
                    self.record_audit_event(
                        AuditKind::SakEscalation,
                        "init",
                        "SAK Ctrl+] toggled Trusted Admin Console (fail-closed recovery)",
                    );
                    cairn_sh::run_admin_session(self);
                    self.write_str(
                        "\x1b[32m[SAK] Returned from Admin Console; retrying User sh launch...\x1b[0m\r\n",
                    );
                    return;
                }
            }

            let now = self.monotonic_ns();
            if now >= deadline {
                return;
            }
            let active_bitmap = unsafe { self.boot.active_bitmap() };
            let _ = active_bitmap.drain_range(1, |_| {});
            if let Some(sys) = self.sys.as_mut() {
                let _ = sys.drain_cq(|_| {});
            }
            let slice_deadline = now.saturating_add(20_000_000).min(deadline).max(1);
            let _ = ring_enter(enter_flags::WAIT, 1, slice_deadline);
        }
    }

    /// Run Cairn's least-privilege standalone `TrustTier::User` shell (`sh`) supervised by `init`,
    /// intercepting `Ctrl+]` (`0x1D`, Secure Attention Key) upstream to toggle cleanly into
    /// `cairn_sh::run_admin_session` (Trusted Admin Console) and back.
    pub(crate) fn run_user_shell_with_sak(&mut self) -> ! {
        let mut cached_sh_elf: Option<alloc::borrow::Cow<'static, [u8]>> = None;

        loop {
            if cached_sh_elf.is_none() {
                cached_sh_elf = self.load_elf_bytes("sh");
            }
            let Some(sh_elf) = cached_sh_elf.clone() else {
                self.wait_for_sak_or_retry("sh ELF not found", SAK_FAIL_CLOSED_RETRY_MS);
                continue;
            };
            let preferred_quota = proportional_child_quota(self.sys_info().total_frames);

            let attach_res = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                create_consumer_ring(sys, &mut self.next_ud, SH_RING_VA)
            };
            let Ok((mut peer_cons, slab, db_cap, sh_ep_cap, _sh_ep_id)) = attach_res else {
                self.wait_for_sak_or_retry("ring setup failed", SAK_FAIL_CLOSED_RETRY_MS);
                continue;
            };

            let mut sh_quota_bytes = preferred_quota;
            let ud_qs = self.alloc_ud();
            let mut quota_ok = self
                .submit(sqe_quota_split(
                    CapId::SELF_QUOTA,
                    sh_quota_bytes,
                    CAP_SHELL_USER_QUOTA,
                    ud_qs,
                ))
                .is_ok();
            if !quota_ok && sh_quota_bytes > MIN_USER_SH_QUOTA_BYTES {
                sh_quota_bytes = MIN_USER_SH_QUOTA_BYTES;
                let ud_qs_min = self.alloc_ud();
                quota_ok = self
                    .submit(sqe_quota_split(
                        CapId::SELF_QUOTA,
                        sh_quota_bytes,
                        CAP_SHELL_USER_QUOTA,
                        ud_qs_min,
                    ))
                    .is_ok();
            }
            if !quota_ok {
                let ud_e = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(sh_ep_cap, sqe_flags::FORCE_CASCADE, ud_e));
                let ud_d = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_d));
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, SH_RING_VA);
                self.wait_for_sak_or_retry("quota split failed", SAK_FAIL_CLOSED_RETRY_MS);
                continue;
            }

            let cfg = SpawnConfig {
                quota_cap: CAP_SHELL_USER_QUOTA,
                trust_tier: TrustTier::User,
                endpoint_cap: sh_ep_cap,
                role: spawn_role::IPC_PRODUCER,
                loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
            };
            let spawn_res = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                spawn_elf_from_bytes_with_hook(
                    sys,
                    &sh_elf,
                    cfg,
                    &mut self.next_ud,
                    |sys, next_ud, dom_cap| {
                        set_domain_debug_name(sys, next_ud, dom_cap, "sh");
                        Ok(())
                    },
                )
            };
            let Ok((sh_cap, sh_dom_id)) = spawn_res else {
                let ud_q = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(
                    CAP_SHELL_USER_QUOTA,
                    sqe_flags::FORCE_CASCADE,
                    ud_q,
                ));
                let ud_e = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(sh_ep_cap, sqe_flags::FORCE_CASCADE, ud_e));
                let ud_d = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_d));
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, SH_RING_VA);
                self.wait_for_sak_or_retry("spawn failed", SAK_FAIL_CLOSED_RETRY_MS);
                continue;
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
                lifecycle_mailbox_va: 0,
                doorbell_cap: None,
                is_core_service: false,
                last_ring_enters: 0,
                last_liveness_ns: 0,
            });

            let mut idle_polls = 0u32;
            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut sak_requested = false;
                let mut peer_stalled = false;
                let mut batch = 0usize;

                while batch < MAX_PROC_SQE_BATCH
                    && let Some(sqe) = peer_cons.pop_sqe()
                {
                    batch += 1;
                    handled = true;
                    idle_polls = 0;
                    let (reply, sak) = self.handle_sh_rpc_sqe(sqe, slab);
                    if sak {
                        sak_requested = true;
                    }
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    if !push_proc_cqe(&mut peer_cons, sys, reply) {
                        peer_stalled = true;
                        break;
                    }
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

                if self.poll_background_jobs() {
                    handled = true;
                    idle_polls = 0;
                }

                if sak_requested {
                    self.record_audit_event(
                        AuditKind::SakEscalation,
                        "init",
                        "SAK Ctrl+] toggled Trusted Admin Console",
                    );
                    cairn_sh::run_admin_session(self);
                    self.write_str("\x1b[32m[SAK] Returned to least-privilege User sh (press Ctrl+] anytime for Admin).\x1b[0m\r\n");
                    if !peer_stalled {
                        continue;
                    }
                }

                if peer_stalled {
                    self.write_str(&format!(
                        "\r\n\x1b[33m[init] User sh (dom={sh_dom_id}) CQ stalled; revoking and restarting...\x1b[0m\r\n"
                    ));
                    break;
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
                        let park_ns = if self.bg_jobs.is_empty() {
                            10_000_000 // 10 ms tickless park
                        } else {
                            2_000_000 // 2 ms slice while background jobs are active
                        };
                        let deadline = now.saturating_add(park_ns);
                        let _ = ring_enter(enter_flags::WAIT, 1, deadline);
                    }
                }
            }

            self.tracked.retain(|d| d.cap_id != sh_cap);
            let ud_c = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(sh_cap, sqe_flags::FORCE_CASCADE, ud_c));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_SHELL_USER_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let ud_e = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(sh_ep_cap, sqe_flags::FORCE_CASCADE, ud_e));
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_d));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, SH_RING_VA);
        }
    }
}
