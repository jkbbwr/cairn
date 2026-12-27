//! Secure Attention Key (SAK) trusted-path multiplexer supervising the User-tier `sh` domain.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_sh::{ShellHost, domain_state_name};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes};
use cairn_test::{
    CapId, Sqe, TrustTier, domain_state, enter_flags, opcode, ring_enter, spawn_role,
    sqe_cap_revoke, sqe_flags, sqe_inspect_domain, sqe_quota_split,
};

use super::InitShellHost;
use crate::proc_host::push_proc_cqe;
use crate::supervisor::{RestartPolicy, TrackedDomain, attach_consumer_ring, unmap_peer_ring};
use crate::{
    CAP_SH_ENDPOINT, CAP_SHELL_USER_QUOTA, SH_IPC_GROUP, SH_RING_VA, proportional_child_quota,
};

impl InitShellHost {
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
                attach_consumer_ring(
                    sys,
                    &mut self.next_ud,
                    SH_IPC_GROUP,
                    SH_RING_VA,
                    CAP_SH_ENDPOINT,
                )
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
                let _ = self.submit(sqe_cap_revoke(
                    CAP_SH_ENDPOINT,
                    sqe_flags::FORCE_CASCADE,
                    ud_e,
                ));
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
                let _ = self.submit(sqe_cap_revoke(
                    CAP_SHELL_USER_QUOTA,
                    sqe_flags::FORCE_CASCADE,
                    ud_q,
                ));
                let ud_e = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(
                    CAP_SH_ENDPOINT,
                    sqe_flags::FORCE_CASCADE,
                    ud_e,
                ));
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
                lifecycle_mailbox_va: 0,
                doorbell_cap: None,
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

                if self.poll_background_jobs() {
                    handled = true;
                    idle_polls = 0;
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
            let _ = self.submit(sqe_cap_revoke(
                CAP_SH_ENDPOINT,
                sqe_flags::FORCE_CASCADE,
                ud_e,
            ));
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_d));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, SH_RING_VA);
        }
    }
}
