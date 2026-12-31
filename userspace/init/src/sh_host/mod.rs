//! Interactive `cairn-sh` host implementation, `cairn.sh.v1` User-tier RPC
//! dispatcher, and Secure Attention Key (SAK) trusted-path console multiplexer.

mod inspect_ops;
mod net_ops;
mod rpc_server;
mod sak;
pub(crate) mod sak_inbox;
mod service_ops;
mod shell_impl;
pub(crate) mod storage_ops;

pub(crate) use sak_inbox::SakInbox;
pub(crate) use service_ops::{current_crash_arch, encode_flight_tail};

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_ext4::Ext4Volume;
use cairn_fs::{DirRights, FatVolume, VirtioBlkDriver, VirtioRngDriver};
use cairn_net::{NetStack, VirtioNetDriver};
use cairn_rt::{InflightSlotSet, RingConsumer};
use cairn_sh::ShellHost;
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, TarArchive, spawn_elf_from_bytes_with_hook};
use cairn_store::CairnStore;
use cairn_svc::audio::AudioServiceClient;
use cairn_svc::crash::{CrashServiceClient, crash_fault};
use cairn_svc::dev::DevServiceClient;
use cairn_svc::dns::DnsServiceClient;
use cairn_svc::fb::FbServiceClient;
use cairn_svc::fs::FsServiceClient;
use cairn_svc::log_svc::LogServiceClient;
use cairn_svc::proc::EXIT_INTERRUPTED;
use cairn_svc::pty::PtyClient;
use cairn_svc::session::SessionServiceClient;
use cairn_svc::store_svc::StoreServiceClient;
use cairn_svc::time::TimeServiceClient;
use cairn_svc::usb::UsbServiceClient;
use cairn_svc::vault::VaultClient;
use cairn_svc::{
    BrokerClient, LAUNCH_SLAB_SLOT_IDX, LaunchProp, LaunchPropValue, LifecycleEvent,
    NetServiceClient, TtyServiceClient, encode_launch_block_with_props,
    lifecycle_mailbox_from_slab,
};
use cairn_test::{
    CapId, Cqe, PAGE_SIZE, SlabView, Sqe, SystemRing, TrustTier, UserBootstrap, domain_state,
    enter_flags, errno, ring_enter, spawn_role, sqe_cap_revoke,
    sqe_console_read_inline, sqe_flags, sqe_inspect_domain, sqe_quota_split,
};

use crate::proc_host::{
    INSPECT_QUERY_ENTRY_VA, INSPECT_QUERY_FAULT_FAR, INSPECT_QUERY_FAULT_LR,
    INSPECT_QUERY_FAULT_PC, MAX_PROC_SQE_BATCH, ProcCaps, ProcIo, ProcRunResult, ShellProcIo,
    compute_load_bias, dispatch_proc_sqe, effective_child_quota, format_crash_summary,
    inspect_domain_field, push_proc_cqe, run_proc_program_with_props, set_domain_debug_name,
};
use crate::supervisor::{
    DEFAULT_MAX_SUPERVISED_RESTARTS, RestartPolicy, TrackedDomain, create_consumer_ring,
    unmap_peer_ring,
};
use crate::{
    FAIL_MARKER_MASK, FAIL_MARKER_PREFIX, MAX_BG_JOBS, SUCCESS_MARKER_MASK, SUCCESS_MARKER_PREFIX,
    bump_ud, submit_checked,
};

/// Default capability profile for unsealed / ad-hoc user binaries that carry no declared
/// `caps` metadata tag (no `SYS_INSPECT`, no `PROC_SPAWN`).
pub(crate) const DEFAULT_USER_PROC_CAPS: ProcCaps = ProcCaps::DEFAULT_USER;

/// Declarative launch & capability policy resolved from `cairn-store` object tags (stamped
/// from `[package.metadata.cairn]` by `cairn-store-seed` or from `.stone` manifests by
/// `stone install`) or Stage-1 `initrd.tar` `caps.conf`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProgramPolicy {
    pub(crate) tier: TrustTier,
    pub(crate) caps: ProcCaps,
    pub(crate) direct_pty: bool,
    pub(crate) audio_rights: u32,
}

/// Parses a comma-separated capability list (e.g. `"fs,store:r,net"` or `"stdio,fs,store"`).
pub(crate) fn parse_caps_spec(spec: &str) -> ProcCaps {
    let mut caps = ProcCaps::NONE;
    for raw in spec.split(',') {
        match raw.trim() {
            "" | "none" | "stdio" | "gui" | "audio" => {}
            "fs" | "fs:rw" => caps = caps | ProcCaps::FS_READ | ProcCaps::FS_WRITE,
            "fs:r" | "fs_read" => caps = caps | ProcCaps::FS_READ,
            "fs:w" | "fs_write" => caps = caps | ProcCaps::FS_WRITE,
            "store" | "store:rw" => caps = caps | ProcCaps::STORE_READ | ProcCaps::STORE_WRITE,
            "store:r" | "store_read" => caps = caps | ProcCaps::STORE_READ,
            "store:w" | "store_write" => caps = caps | ProcCaps::STORE_WRITE,
            "net" => caps = caps | ProcCaps::NET,
            "proc" | "proc_spawn" => caps = caps | ProcCaps::PROC_SPAWN,
            "sys" | "sys_inspect" => caps = caps | ProcCaps::SYS_INSPECT,
            _ => {}
        }
    }
    caps
}

/// Evaluates declarative metadata tags into an attenuated [`ProgramPolicy`].
///
/// Only sealed `owner=sys` objects (or trusted Stage-1 `initrd.tar` `caps.conf` entries)
/// may request `TrustTier::System`, `SYS_INSPECT`, or a direct `pty-svc` channel; only
/// `owner=sys` or signed `owner=stone` packages may request `PROC_SPAWN`.
pub(crate) fn eval_program_policy(
    tags: &[(String, String)],
    trusted_sys: bool,
    trusted_pkg: bool,
    args: &[&str],
) -> ProgramPolicy {
    let tier = if trusted_sys
        && tags
            .iter()
            .any(|(k, v)| (k == "tier" || k == "launch_tier") && v == "system")
    {
        TrustTier::System
    } else {
        TrustTier::User
    };

    let mut caps = match tags.iter().rev().find(|(k, _)| k == "caps") {
        Some((_, spec)) => parse_caps_spec(spec),
        None => DEFAULT_USER_PROC_CAPS,
    };

    for (k, v) in tags {
        if k == "caps_if_flag"
            && let Some((flags_part, extra_caps)) = v.split_once(':')
            && flags_part
                .split(',')
                .any(|flag| !flag.is_empty() && args.contains(&flag.trim()))
        {
            caps = caps | parse_caps_spec(extra_caps);
        }
    }

    // Defense in depth: never grant `SYS_INSPECT` to a non-System domain, and never grant
    // `PROC_SPAWN` to unverified user-uploaded objects.
    if tier != TrustTier::System {
        caps = caps.without(ProcCaps::SYS_INSPECT);
    }
    if !(trusted_sys || trusted_pkg) {
        caps = caps.without(ProcCaps::PROC_SPAWN);
    }

    let direct_pty = trusted_sys && tags.iter().any(|(k, v)| k == "pty" && v == "direct");

    let audio_rights = match tags
        .iter()
        .rev()
        .find(|(k, _)| k == "audio")
        .map(|(_, v)| v.as_str())
    {
        Some("play") => cairn_svc::audio::audio_rights::PLAY,
        Some("mixer") if trusted_sys => {
            cairn_svc::audio::audio_rights::PLAY | cairn_svc::audio::audio_rights::MIXER_CTRL
        }
        Some("duplex") if trusted_sys => {
            cairn_svc::audio::audio_rights::PLAY | cairn_svc::audio::audio_rights::CAPTURE
        }
        Some("all") if trusted_sys => cairn_svc::audio::audio_rights::ALL,
        _ => 0,
    };

    ProgramPolicy {
        tier,
        caps,
        direct_pty,
        audio_rights,
    }
}

#[inline]
fn prop_is_truthy(val: &str) -> bool {
    val == "1" || val.eq_ignore_ascii_case("true") || val.eq_ignore_ascii_case("yes")
}

/// Returns `true` if caller launch properties explicitly request `TrustTier::Untrusted`.
#[inline]
pub(crate) fn launch_prop_requests_untrusted(raw_props: &[(&str, &str)]) -> bool {
    raw_props
        .iter()
        .any(|&(k, v)| k == "LAUNCH_TIER" && v.eq_ignore_ascii_case("untrusted"))
}

/// Returns `true` if caller launch properties include any sandbox attenuation directive
/// (`LAUNCH_TIER=untrusted`, `LAUNCH_FS_RO=1`, or `LAUNCH_NO_NET=1`).
#[inline]
pub(crate) fn has_launch_attenuation_props(raw_props: &[(&str, &str)]) -> bool {
    raw_props.iter().any(|&(k, v)| match k {
        "LAUNCH_TIER" => v.eq_ignore_ascii_case("untrusted"),
        "LAUNCH_FS_RO" | "LAUNCH_NO_NET" => prop_is_truthy(v),
        _ => false,
    })
}

/// Strictly attenuates a resolved [`ProgramPolicy`] according to caller-supplied sandbox
/// launch properties (`LAUNCH_TIER=untrusted`, `LAUNCH_FS_RO=1`, `LAUNCH_NO_NET=1`).
///
/// Monotonic attenuation invariant: launch properties can NEVER escalate trust tier
/// (e.g. `User -> System`) or add capabilities not already present in `policy`.
pub(crate) fn apply_launch_attenuation(
    raw_props: &[(&str, &str)],
    policy: &mut ProgramPolicy,
) {
    if launch_prop_requests_untrusted(raw_props) {
        policy.tier = TrustTier::Untrusted;
        policy.caps = policy.caps.without(ProcCaps::SYS_INSPECT);
        policy.direct_pty = false;
        policy.audio_rights &= cairn_svc::audio::audio_rights::PLAY;
    }
    if raw_props
        .iter()
        .any(|&(k, v)| k == "LAUNCH_NO_NET" && prop_is_truthy(v))
    {
        policy.caps = policy.caps.without(ProcCaps::NET);
    }
    if raw_props
        .iter()
        .any(|&(k, v)| k == "LAUNCH_FS_RO" && prop_is_truthy(v))
    {
        policy.caps = policy
            .caps
            .without(ProcCaps::FS_WRITE)
            .without(ProcCaps::STORE_WRITE);
    }
}

/// Looks up a binary's declarative tags from Stage-1 `initrd.tar`'s auto-generated `caps.conf`.
pub(crate) fn lookup_archive_policy_tags(
    archive: cairn_std::TarArchive<'_>,
    stem: &str,
) -> Vec<(String, String)> {
    let Some(bytes) = archive.find("caps.conf") else {
        return Vec::new();
    };
    let Ok(text) = core::str::from_utf8(bytes) else {
        return Vec::new();
    };
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split('\t');
        if fields.next() != Some(stem) {
            continue;
        }
        let mut tags = Vec::new();
        for kv in fields {
            if let Some((k, v)) = kv.split_once('=') {
                tags.push((String::from(k), String::from(v)));
            }
        }
        return tags;
    }
    Vec::new()
}

/// Active asynchronous background `&` program managed over a dedicated `cairn.proc.v1` SPSC ring.
pub(crate) struct BackgroundJob {
    pub(crate) slot_idx: usize,
    pub(crate) name: String,
    pub(crate) dom_cap: CapId,
    pub(crate) dom_id: u32,
    pub(crate) quota_cap: CapId,
    pub(crate) db_cap: CapId,
    pub(crate) endpoint_cap: CapId,
    pub(crate) ring_va: u64,
    pub(crate) peer_cons: RingConsumer,
    pub(crate) slab: SlabView,
    pub(crate) inflight: InflightSlotSet,
    pub(crate) caps: ProcCaps,
    pub(crate) trust_tier: TrustTier,
    pub(crate) fs_dir_cap: Option<(u32, u64)>,
    pub(crate) allow_sys_ops: bool,
    pub(crate) exit_code: i64,
    pub(crate) pty_client_slot: Option<(usize, CapId, u64)>,
    pub(crate) fb_client_slot: Option<(usize, CapId)>,
    pub(crate) archive_elf: Option<&'static [u8]>,
    pub(crate) elf_entry_va: u64,
    pub(crate) elf_is_pie: bool,
}

/// Peer SPSC ring/slab geometry for the active `fb-svc` (`cairn.fb.v1`) channel.
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub(crate) struct FbChannelMeta {
    pub(crate) ring_len: u32,
    pub(crate) slab_slot: u16,
    pub(crate) slab_gen: u16,
    pub(crate) slab_slot_size: u32,
    pub(crate) slab_slot_count: u32,
}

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
    pub(crate) broker_ep: Option<(CapId, u32)>,
    pub(crate) tty: Option<(TtyServiceClient, CapId, CapId)>,
    pub(crate) tty_ep: Option<(CapId, u32)>,
    pub(crate) store_svc: Option<(StoreServiceClient, CapId, CapId)>,
    pub(crate) store_ep: Option<(CapId, u32)>,
    pub(crate) fs_svc: Option<(FsServiceClient, CapId, CapId, u32)>,
    pub(crate) fs_ep: Option<(CapId, u32)>,
    pub(crate) net_svc: Option<(NetServiceClient, CapId, CapId)>,
    pub(crate) net_ep: Option<(CapId, u32)>,
    pub(crate) vault_svc: Option<(VaultClient, CapId, CapId)>,
    pub(crate) vault_ep: Option<(CapId, u32)>,
    pub(crate) pty_svc: Option<(PtyClient, CapId, CapId)>,
    pub(crate) pty_ep: Option<(CapId, u32)>,
    pub(crate) usb_svc: Option<(UsbServiceClient, CapId, CapId)>,
    pub(crate) usb_ep: Option<(CapId, u32)>,
    pub(crate) hid_svc: Option<(CapId, CapId, u32)>,
    pub(crate) hid_ep: Option<(CapId, u32)>,
    pub(crate) fb_svc: Option<(FbServiceClient, CapId, CapId, FbChannelMeta)>,
    pub(crate) fb_ep: Option<(CapId, u32)>,
    pub(crate) time_svc: Option<(TimeServiceClient, CapId, CapId)>,
    pub(crate) time_ep: Option<(CapId, u32)>,
    pub(crate) log_svc: Option<(LogServiceClient, CapId, CapId)>,
    pub(crate) log_ep: Option<(CapId, u32)>,
    pub(crate) session_svc: Option<(SessionServiceClient, CapId, CapId)>,
    pub(crate) session_ep: Option<(CapId, u32)>,
    pub(crate) crash_svc: Option<(CrashServiceClient, CapId, CapId)>,
    pub(crate) crash_ep: Option<(CapId, u32)>,
    pub(crate) dns_svc: Option<(DnsServiceClient, CapId, CapId)>,
    pub(crate) dns_ep: Option<(CapId, u32)>,
    pub(crate) dev_svc: Option<(DevServiceClient, CapId, CapId)>,
    pub(crate) dev_ep: Option<(CapId, u32)>,
    pub(crate) audio_svc: Option<(AudioServiceClient, CapId, CapId)>,
    pub(crate) audio_ep: Option<(CapId, u32)>,
    pub(crate) blk: Option<(VirtioBlkDriver, FatVolume)>,
    pub(crate) ext4: Option<Ext4Volume<VirtioBlkDriver>>,
    pub(crate) store: Option<CairnStore<VirtioBlkDriver>>,
    pub(crate) net: Option<NetStack<VirtioNetDriver>>,
    pub(crate) rng: Option<VirtioRngDriver>,
    pub(crate) kmsg_log_cursor: u64,
    pub(crate) sntp_sync_anchor: Option<(u64, u64)>,
    pub(crate) supervise_poll_ticks: u32,
    pub(crate) bg_jobs: Vec<BackgroundJob>,
    pub(crate) bg_exit_codes: Vec<(CapId, i32)>,
    pub(crate) active_session: Option<(u64, u64)>,
    pub(crate) capture_output: Option<String>,
    pub(crate) pty_client_slots: [bool; cairn_svc::pty::MAX_PTY_CLIENTS],
    pub(crate) pty_svc_gen: u64,
    pub(crate) fs_svc_gen: u64,
    pub(crate) active_pty_io: Option<(u32, u64)>,
    pub(crate) ring_va_pool: cairn_rt::RingVaPool,
    pub(crate) sak_inbox: SakInbox,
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
            lifecycle_mailbox_va: 0,
            doorbell_cap: None,
            is_core_service: false,
            last_ring_enters: 0,
            last_liveness_ns: 0,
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
            broker_ep: None,
            tty: None,
            tty_ep: None,
            store_svc: None,
            store_ep: None,
            fs_svc: None,
            fs_ep: None,
            net_svc: None,
            net_ep: None,
            vault_svc: None,
            vault_ep: None,
            pty_svc: None,
            pty_ep: None,
            usb_svc: None,
            usb_ep: None,
            hid_svc: None,
            hid_ep: None,
            fb_svc: None,
            fb_ep: None,
            time_svc: None,
            time_ep: None,
            log_svc: None,
            log_ep: None,
            session_svc: None,
            session_ep: None,
            crash_svc: None,
            crash_ep: None,
            dns_svc: None,
            dns_ep: None,
            dev_svc: None,
            dev_ep: None,
            audio_svc: None,
            audio_ep: None,
            blk: None,
            ext4: None,
            store: None,
            net: None,
            rng: None,
            kmsg_log_cursor: 0,
            sntp_sync_anchor: None,
            supervise_poll_ticks: 0,
            bg_jobs: Vec::new(),
            bg_exit_codes: Vec::new(),
            active_session: None,
            capture_output: None,
            pty_client_slots: [false; cairn_svc::pty::MAX_PTY_CLIENTS],
            pty_svc_gen: 0,
            fs_svc_gen: 0,
            active_pty_io: None,
            ring_va_pool: cairn_rt::RingVaPool::new(),
            sak_inbox: SakInbox::new(),
        }
    }

    /// Resolves declarative launch/capability metadata tags for `stem` matching
    /// `load_elf_bytes` precedence exactly:
    /// 1. If `stem` is present in Stage-1 `initrd.tar`, ALWAYS use `caps.conf` from
    ///    `initrd.tar` so an unprivileged store object can never override an archive binary's
    ///    policy.
    /// 2. Otherwise query `cairn-store` (`kind=bin, name=<stem>`), preferring sealed
    ///    `owner=sys`, then sealed `owner=stone`, then `objs.first()`.
    pub(crate) fn resolve_program_tags(&mut self, stem: &str) -> (Vec<(String, String)>, bool, bool) {
        if self.find_archive_elf(stem).is_some() {
            let arch_tags = lookup_archive_policy_tags(self.archive, stem);
            if !arch_tags.is_empty() {
                return (arch_tags, true, false);
            }
            return (Vec::new(), false, false);
        }

        let store_match = self
            .store_query_impl(&[("kind", "bin"), ("name", stem)])
            .ok()
            .and_then(|objs| {
                let has_owner = |o: &cairn_sh::ShellStoreObj, want: &str| {
                    o.tags.iter().any(|(k, v)| k == "owner" && v == want)
                };
                if let Some(o) = objs.iter().find(|o| o.sealed && has_owner(o, "sys")) {
                    Some((o.tags.clone(), true, false))
                } else if let Some(o) = objs.iter().find(|o| o.sealed && has_owner(o, "stone")) {
                    Some((o.tags.clone(), false, true))
                } else {
                    objs.first().map(|o| (o.tags.clone(), false, false))
                }
            });

        if let Some((tags, t_sys, t_pkg)) = store_match {
            return (tags, t_sys, t_pkg);
        }

        let arch_tags = lookup_archive_policy_tags(self.archive, stem);
        if !arch_tags.is_empty() {
            return (arch_tags, true, false);
        }
        (Vec::new(), false, false)
    }

    /// Evaluates the full declarative [`ProgramPolicy`] (trust tier, `ProcCaps`, direct PTY)
    /// for `stem` with `args` from store tags or Stage-1 `initrd.tar` `caps.conf`.
    pub(crate) fn resolve_program_policy(&mut self, stem: &str, args: &[&str]) -> ProgramPolicy {
        let (tags, trusted_sys, trusted_pkg) = self.resolve_program_tags(stem);
        eval_program_policy(&tags, trusted_sys, trusted_pkg, args)
    }

    /// Allocates a free direct client slot (`0..MAX_PTY_CLIENTS`) on `pty-svc`, creates an
    /// endpoint capability, attaches it to `pty-svc`, and returns `(slot, ep_cap, pty_svc_gen)`.
    pub(crate) fn attach_pty_client_slot(&mut self) -> Option<(usize, CapId, u64)> {
        if self.pty_svc.is_none() {
            return None;
        }
        let slot = self.pty_client_slots.iter().position(|&used| !used)?;
        let ep_ud = self.alloc_ud();
        let ep_cqe = self
            .submit(cairn_abi::Sqe {
                opcode: cairn_abi::opcode::OP_ENDPOINT_CREATE,
                user_data: ep_ud,
                ..cairn_abi::Sqe::default()
            })
            .ok()?;
        if ep_cqe.result < 0 {
            return None;
        }
        let ep_cap = CapId(ep_cqe.result as u32);
        let attached = if let Some((pty_svc, _, _)) = self.pty_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            pty_svc.attach_client(sys, slot, ep_cap).is_ok()
        } else {
            false
        };
        if attached {
            self.pty_client_slots[slot] = true;
            Some((slot, ep_cap, self.pty_svc_gen))
        } else {
            let ud_r = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_r));
            None
        }
    }

    /// Detaches a direct `pty-svc` client slot (if it belongs to the current `pty-svc` generation)
    /// and revokes its endpoint capability.
    pub(crate) fn detach_pty_client_slot(&mut self, slot: usize, ep_cap: CapId, pty_gen: u64) {
        if pty_gen == self.pty_svc_gen && slot < self.pty_client_slots.len() {
            if let Some((pty_svc, _, _)) = self.pty_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = pty_svc.detach_client(sys, slot);
            }
            self.pty_client_slots[slot] = false;
        }
        let ud_r = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_r));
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

    pub(super) fn unmap_self_page(&mut self, va: u64) {
        let ud = self.alloc_ud();
        let _ = self.sys_mut().submit_sync(cairn_std::elf::sqe_mem_unmap(
            CapId::SELF_DOMAIN,
            va,
            PAGE_SIZE as u64,
            ud,
        ));
    }

    pub(super) fn poll_console_rx(&mut self) -> usize {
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

    pub(super) fn resolve_store_obj_id(&self, name: &str) -> Result<u64, i64> {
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

    /// Splits `quota_bytes` from `CapId::SELF_QUOTA` using kernel CSpace auto-allocation
    /// (`dst_slot = 0`), returning a collision-free `CapId` for the child quota.
    pub(crate) fn split_quota_auto(&mut self, quota_bytes: u64) -> Result<CapId, i64> {
        let ud = self.alloc_ud();
        let cqe = self.submit(sqe_quota_split(
            CapId::SELF_QUOTA,
            quota_bytes,
            CapId::INVALID,
            ud,
        ))?;
        if cqe.result <= 0 {
            return Err(errno::ERR_BADCAP);
        }
        Ok(CapId(cqe.result as u32))
    }

    /// Derives a monotonically attenuated `DirCap` handle from `init`'s root `DirCap` in `fs-svc`
    /// matching `caps` (`FS_READ` -> `READ|LIST`, `FS_WRITE` -> `WRITE|CREATE|DELETE`),
    /// stamped with the current `fs-svc` instance generation.
    pub(crate) fn attenuate_child_fs_cap(&mut self, caps: ProcCaps) -> Option<(u32, u64)> {
        let mut rights = DirRights::NONE;
        if caps.contains(ProcCaps::FS_READ) {
            rights |= DirRights::READ | DirRights::LIST;
        }
        if caps.contains(ProcCaps::FS_WRITE) {
            rights |= DirRights::WRITE | DirRights::CREATE | DirRights::DELETE;
        }
        if rights.is_empty() {
            return None;
        }
        let fs_gen = self.fs_svc_gen;
        let (fs_svc, _, _, root_cap) = self.fs_svc.as_mut()?;
        let root_id = *root_cap;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        fs_svc
            .attenuate_dir_cap(sys, root_id, "", rights)
            .ok()
            .map(|id| (id, fs_gen))
    }

    /// Resolves a generation-tagged child `DirCap`, re-attenuating cleanly if `fs-svc` was
    /// restarted by the watchdog so pre-restart numeric IDs can never alias post-restart caps.
    pub(crate) fn resolve_child_fs_cap(
        &mut self,
        slot: &mut Option<(u32, u64)>,
        caps: ProcCaps,
    ) -> Option<u32> {
        if let Some((cap_id, cap_gen)) = *slot {
            if cap_gen == self.fs_svc_gen {
                return Some(cap_id);
            }
            *slot = None;
        }
        if self.fs_svc.is_some() {
            *slot = self.attenuate_child_fs_cap(caps);
        }
        slot.map(|(id, _)| id)
    }

    /// Revokes an attenuated child `DirCap` handle in `fs-svc` if it belongs to the
    /// currently live `fs-svc` generation.
    pub(crate) fn revoke_child_fs_cap(&mut self, child_cap: Option<(u32, u64)>) {
        if let Some((cap_id, cap_gen)) = child_cap
            && cap_gen == self.fs_svc_gen
            && let Some((fs_svc, _, _, _)) = self.fs_svc.as_mut()
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fs_svc.revoke_dir_cap(sys, cap_id);
        }
    }

    pub(super) fn unique_alias(
        &self,
        requested: Option<&str>,
        elf_name: &str,
        dom_id: u32,
    ) -> String {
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

    pub(super) fn exec_program_inner(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        capture_stdout: Option<&mut String>,
        allow_system_gui: bool,
    ) -> Result<Option<i64>, i64> {
        self.exec_program_inner_with_vouch(
            name,
            args,
            raw_props,
            capture_stdout,
            allow_system_gui,
            None,
        )
    }

    pub(super) fn exec_program_inner_with_vouch(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        capture_stdout: Option<&mut String>,
        allow_system_gui: bool,
        vouch_grant: Option<sak_inbox::VouchGrantSpec>,
    ) -> Result<Option<i64>, i64> {
        let mut resolved_target: Option<String> = None;
        let elf_cow = if let Some(elf) = self.load_elf_bytes(name) {
            elf
        } else {
            // Also resolve binaries installed under `/ext4/bin`, `/ext4/usr/bin`, or explicit
            // `/ext4/...` / `/boot/...` paths (e.g. staged Linux ELF binaries like `lua`/`jq`/`busybox`).
            let mut found: Option<(String, Vec<u8>)> = None;
            if name.starts_with("/ext4/") || name.starts_with("/boot/") {
                if let Ok(bytes) = self.fs_cat_impl(name, 32 * 1024 * 1024)
                    && bytes.starts_with(b"\x7fELF")
                {
                    found = Some((String::from(name), bytes));
                }
            } else if !name.contains('/') {
                for dir in ["/ext4/bin", "/ext4/usr/bin"] {
                    let cand = format!("{dir}/{name}");
                    if let Ok(bytes) = self.fs_cat_impl(&cand, 32 * 1024 * 1024)
                        && bytes.starts_with(b"\x7fELF")
                    {
                        found = Some((cand, bytes));
                        break;
                    }
                }
            }
            let Some((path, bytes)) = found else {
                return Ok(None);
            };
            resolved_target = Some(path);
            alloc::borrow::Cow::Owned(bytes)
        };
        let elf_slice: &[u8] = &elf_cow;

        let stem = name
            .rsplit('/')
            .next()
            .unwrap_or(name)
            .strip_suffix(".elf")
            .unwrap_or(name);

        // GUI binaries (`ui=gui`) launch via `fb-svc` when invoked bare from a desktop
        // terminal (pass `--help`/`-h` to inspect CLI usage inline). When sandbox attenuation
        // props (`LAUNCH_TIER=untrusted`, `LAUNCH_FS_RO=1`, `LAUNCH_NO_NET=1`) are supplied,
        // spawn directly with an attenuated `fb-svc` client channel so the compositor enforces
        // the downgraded `TrustTier` (e.g. purple `[UNTRUSTED]` chrome badge) and caps.
        let want_help = args.iter().any(|a| *a == "--help" || *a == "-h");
        let has_sandbox_props = has_launch_attenuation_props(raw_props);
        if self.fb_svc.is_some()
            && capture_stdout.is_none()
            && self.capture_output.is_none()
            && !want_help
            && (args.is_empty() || has_sandbox_props)
        {
            let (prog_tags, _, _) = self.resolve_program_tags(stem);
            let is_gui_app = prog_tags.iter().any(|(k, v)| k == "ui" && v == "gui");
            if is_gui_app {
                if !allow_system_gui {
                    let requests_system = stem == "gtop"
                        || stem == "monitor"
                        || prog_tags.iter().any(|(k, v)| {
                            (k == "tier" || k == "launch_tier") && v == "system"
                        });
                    if requests_system && !launch_prop_requests_untrusted(raw_props) {
                        return Err(errno::ERR_PERM);
                    }
                }
                if has_sandbox_props {
                    let Some((_, dom_id)) =
                        self.spawn_background_inner(stem, args, raw_props, true, allow_system_gui)?
                    else {
                        return Ok(None);
                    };
                    let tier_lbl = if launch_prop_requests_untrusted(raw_props) {
                        "untrusted"
                    } else {
                        "sandbox"
                    };
                    let msg = format!(
                        "\x1b[35m[gui/{tier_lbl}]\x1b[0m launching '{stem}' (dom={dom_id})\r\n"
                    );
                    if let Some((pid, stok)) = self.active_pty_io
                        && let Some((pty, _, _)) = self.pty_svc.as_mut()
                    {
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        let _ = pty.slave_write(sys, pid, stok, msg.as_bytes());
                    } else {
                        self.write_str(&msg);
                    }
                    return Ok(Some(0));
                }
                if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    fb_svc.request_spawn_named(sys, stem)?;
                }
                let msg = format!("\x1b[32m[gui]\x1b[0m launching '{stem}'\r\n");
                if let Some((pid, stok)) = self.active_pty_io
                    && let Some((pty, _, _)) = self.pty_svc.as_mut()
                {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    let _ = pty.slave_write(sys, pid, stok, msg.as_bytes());
                } else {
                    self.write_str(&msg);
                }
                return Ok(Some(0));
            }
        }

        // Transparently launch foreign Linux ELFs (static `ET_EXEC` or dynamic `PT_INTERP` PIE)
        // under Cairn's Layer-2 `linux-emu` supervisor so users can invoke `lua`, `jq`, `busybox`,
        // etc. directly from the Cairn shell.
        if stem != "linux-emu" && cairn_std::elf::is_foreign_linux_elf(elf_slice) {
            if self.load_elf_bytes("linux-emu").is_some() {
                let target_arg = resolved_target.as_deref().unwrap_or(name);
                let mut wrapped: Vec<&str> = Vec::with_capacity(args.len() + 1);
                wrapped.push(target_arg);
                wrapped.extend_from_slice(args);
                return self.exec_program_inner_with_vouch(
                    "linux-emu",
                    &wrapped,
                    raw_props,
                    capture_stdout,
                    allow_system_gui,
                    vouch_grant,
                );
            }
            let msg = format!(
                "\x1b[1;33m[abi]\x1b[0m '{name}' is a foreign Linux ELF, and 'linux-emu' is not installed.\r\n"
            );
            if let Some(buf) = capture_stdout {
                buf.push_str(&msg);
            } else if let Some(buf) = self.capture_output.as_mut() {
                buf.push_str(&msg);
            } else if let Some((pid, stok)) = self.active_pty_io
                && let Some((pty, _, _)) = self.pty_svc.as_mut()
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = pty.slave_write(sys, pid, stok, msg.as_bytes());
            } else {
                self.write_str(&msg);
            }
            return Ok(Some(126));
        }

        let mut policy = self.resolve_program_policy(stem, args);
        let attest_caller_tier = if launch_prop_requests_untrusted(raw_props) {
            TrustTier::Untrusted
        } else {
            TrustTier::User
        };
        self.verify_and_apply_launch_attestation(stem, elf_slice, attest_caller_tier, &mut policy);
        if let Some(vg) = vouch_grant {
            if vg.allow_system_tier {
                policy.tier = TrustTier::System;
            }
            policy.caps = policy.caps | vg.extra_caps;
            if policy.tier != TrustTier::System {
                policy.caps = policy.caps.without(ProcCaps::SYS_INSPECT);
            }
            if vg.allow_direct_pty {
                policy.direct_pty = true;
            }
            policy.audio_rights |= vg.extra_audio_rights;
        }
        apply_launch_attenuation(raw_props, &mut policy);
        let tier = policy.tier;
        let caps = policy.caps;

        let mut typed_props: Vec<LaunchProp<'_>> = raw_props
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

        // Provision a direct `pty-svc` capability channel for programs declaring `pty=direct`
        // (e.g. `sshd`) so sessions run on capability-isolated PTYs (`cairn.pty.v1`).
        let mut pty_slot_owned: Option<(usize, CapId, u64)> = None;
        let mut escrow_reqs: Vec<crate::proc_host::EscrowGrantReq> = Vec::new();
        if policy.direct_pty
            && let Some((pslot, pep, pgen)) = self.attach_pty_client_slot()
        {
            let pty_seq = self.alloc_ud();
            let rights = cairn_abi::cap_rights::READ
                | cairn_abi::cap_rights::WRITE
                | cairn_abi::cap_rights::MAP
                | cairn_abi::cap_rights::GRANT;
            escrow_reqs.push(crate::proc_host::EscrowGrantReq {
                tag: 0x5054_5900, // "PTY\0"
                src_cap: pep,
                rights,
                seq_token: pty_seq,
            });
            typed_props.push(LaunchProp {
                key: "PTY_SEQ_TOKEN",
                value: LaunchPropValue::Int(pty_seq as i64),
            });
            pty_slot_owned = Some((pslot, pep, pgen));
        }

        // Provision a direct attenuated `audio-svc` capability channel for CLI programs declaring
        // `audio=play|mixer|duplex|all` (e.g. `mixer`), using the reserved foreground slot.
        let mut audio_slot_owned: Option<(usize, CapId)> = None;
        if policy.audio_rights != 0 && self.audio_svc.is_some() {
            let aslot = cairn_svc::audio::MAX_AUDIO_CLIENTS - 1;
            let ep_ud = self.alloc_ud();
            if let Ok(ep_cqe) = self.submit(cairn_abi::Sqe {
                opcode: cairn_abi::opcode::OP_ENDPOINT_CREATE,
                user_data: ep_ud,
                ..cairn_abi::Sqe::default()
            }) && ep_cqe.result >= 0
            {
                let aep = CapId(ep_cqe.result as u32);
                let attached = if let Some((audio_svc, _, _)) = self.audio_svc.as_mut() {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    audio_svc
                        .attach_client(sys, aslot, aep, policy.audio_rights)
                        .is_ok()
                } else {
                    false
                };
                if attached {
                    let audio_seq = self.alloc_ud();
                    let rights = cairn_abi::cap_rights::READ
                        | cairn_abi::cap_rights::WRITE
                        | cairn_abi::cap_rights::MAP
                        | cairn_abi::cap_rights::GRANT;
                    escrow_reqs.push(crate::proc_host::EscrowGrantReq {
                        tag: 0x4155_4449, // "AUDI"
                        src_cap: aep,
                        rights,
                        seq_token: audio_seq,
                    });
                    typed_props.push(LaunchProp {
                        key: "AUDIO_SEQ_TOKEN",
                        value: LaunchPropValue::Int(audio_seq as i64),
                    });
                    audio_slot_owned = Some((aslot, aep));
                } else {
                    let ud_r = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(aep, sqe_flags::FORCE_CASCADE, ud_r));
                }
            }
        }

        let interactive = capture_stdout.is_none() && self.capture_output.is_none();
        let child_fs_cap = self.attenuate_child_fs_cap(caps);
        let init_dom_id = self.boot.domain_id;
        let active_pty_io = self.active_pty_io;
        let run_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let effective_capture = match capture_stdout {
                Some(buf) => Some(buf),
                None => self.capture_output.as_mut(),
            };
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
                fs_svc: &mut self.fs_svc,
                fs_dir_cap: child_fs_cap.map(|(id, _)| id),
                net: &mut self.net,
                net_svc: &mut self.net_svc,
                log_svc: &mut self.log_svc,
                crash_svc: &mut self.crash_svc,
                pty_svc: &mut self.pty_svc,
                pty_io: active_pty_io,
                prog_name: stem,
                init_dom_id,
                caller_dom_id: init_dom_id,
                caller_tier: tier,
                sak_inbox: &mut self.sak_inbox,
                tracked: &mut self.tracked,
                allow_sys_ops: tier == TrustTier::System && caps.contains(ProcCaps::SYS_INSPECT),
                nested_child_depth: 0,
                capture_stdout: effective_capture,
                pending_store_put: None,
                denied_caps: ProcCaps::NONE,
                shutdown_requested: None,
            };
            let res = run_proc_program_with_props(
                sys,
                &mut self.next_ud,
                elf_slice,
                args,
                &typed_props,
                &escrow_reqs,
                CapId::INVALID,
                tier,
                interactive,
                caps,
                &mut io,
            );
            (res, io.denied_caps, io.shutdown_requested)
        };
        let (run_res, runtime_denied_caps, shutdown_requested) = run_res;
        if let Ok(ref res) = run_res {
            self.sak_inbox.revoke_domain(res.domain_id);
        }
        if self.sak_inbox.take_badge_dirty() {
            self.publish_sak_inbox_badge();
        }
        if let Some((aslot, aep)) = audio_slot_owned {
            if let Some((audio_svc, _, _)) = self.audio_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = audio_svc.detach_client(sys, aslot);
            }
            let ud_r = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(aep, sqe_flags::FORCE_CASCADE, ud_r));
        }
        if let Some((pslot, pep, pgen)) = pty_slot_owned {
            self.detach_pty_client_slot(pslot, pep, pgen);
        }
        self.revoke_child_fs_cap(child_fs_cap);
        let res = run_res?;

        if let Some(code) = shutdown_requested {
            self.shutdown(code);
        }

        if res.exit_code != 0 && runtime_denied_caps != ProcCaps::NONE {
            let missing_str = runtime_denied_caps.format_summary();
            let mut cmd_str = String::from(name);
            for a in args {
                cmd_str.push(' ');
                cmd_str.push_str(a);
            }
            let msg = format!(
                "\x1b[1;31m{name}:\x1b[0m missing required capabilities: \x1b[1;33m{missing_str}\x1b[0m\r\n  run with: \x1b[1;36mvouch --cap {missing_str} {cmd_str}\x1b[0m\r\n"
            );
            self.write_exec_diag(&msg);
        }

        if res.faulted {
            let summary = format_crash_summary(name, elf_slice, &res);
            let msg = format!("\x1b[31m{summary}\x1b[0m\r\n");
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

    /// Spawn a standalone `cairn.proc.v1` program asynchronously in the background (`cmd &`),
    /// assigning it a dedicated SPSC ring/slab slot polled by [`Self::poll_background_jobs`],
    /// registering it in `self.tracked`, and returning `Ok(Some((dom_cap, dom_id)))`.
    pub(super) fn spawn_background_impl(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
    ) -> Result<Option<(CapId, u32)>, i64> {
        self.spawn_background_inner(name, args, raw_props, false, true)
    }

    fn spawn_background_inner(
        &mut self,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        attach_fb: bool,
        allow_system_tier: bool,
    ) -> Result<Option<(CapId, u32)>, i64> {
        // Reap any finished background jobs before allocating a slot.
        let _ = self.poll_background_jobs();

        let Some(elf_cow) = self.load_elf_bytes(name) else {
            return Ok(None);
        };
        let archive_elf: Option<&'static [u8]> = match &elf_cow {
            Cow::Borrowed(b) => Some(*b),
            Cow::Owned(_) => None,
        };
        let elf_slice: &[u8] = &elf_cow;
        let (elf_entry_va, elf_is_pie) = match cairn_std::elf::parse_elf64(elf_slice) {
            Ok(parsed) => (parsed.entry, parsed.is_pie()),
            Err(_) => (0, false),
        };

        let Some(slot_idx) = (0..MAX_BG_JOBS)
            .find(|&i| !self.bg_jobs.iter().any(|j| j.slot_idx == i))
        else {
            return Err(errno::ERR_BUSY);
        };

        let stem = name.strip_suffix(".elf").unwrap_or(name);
        let mut policy = self.resolve_program_policy(stem, args);
        let attest_caller_tier = if launch_prop_requests_untrusted(raw_props) {
            TrustTier::Untrusted
        } else {
            TrustTier::User
        };
        self.verify_and_apply_launch_attestation(stem, elf_slice, attest_caller_tier, &mut policy);
        apply_launch_attenuation(raw_props, &mut policy);
        if !allow_system_tier && policy.tier == TrustTier::System {
            return Err(errno::ERR_PERM);
        }
        let tier = policy.tier;
        let caps = policy.caps;
        let caps_summary = caps.format_summary();

        let ring_va = self.ring_va_pool.alloc().ok_or(errno::ERR_NOMEM)?;

        let (peer_cons, mut slab, db_cap, endpoint_cap, _ep_id) = match {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_consumer_ring(sys, &mut self.next_ud, ring_va)
        } {
            Ok(v) => v,
            Err(e) => {
                self.ring_va_pool.free(ring_va);
                return Err(e);
            }
        };

        let cleanup_channel = |host: &mut Self, db_cap: CapId, endpoint_cap: CapId| {
            let ud_ep = host.alloc_ud();
            let _ = host.submit(sqe_cap_revoke(
                endpoint_cap,
                sqe_flags::FORCE_CASCADE,
                ud_ep,
            ));
            let ud_db = host.alloc_ud();
            let _ = host.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = host.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut host.next_ud, ring_va);
            host.ring_va_pool.free(ring_va);
        };

        let mut typed_props: Vec<LaunchProp<'_>> = raw_props
            .iter()
            .filter(|&&(k, _)| k != "CAIRN_CAPS")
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
        typed_props.push(LaunchProp {
            key: "CAIRN_CAPS",
            value: LaunchPropValue::Str(caps_summary.as_str()),
        });

        // Provision a direct attenuated `fb-svc` channel when launching a sandboxed GUI app.
        let mut fb_client_slot: Option<(usize, CapId)> = None;
        if attach_fb && self.fb_svc.is_some() {
            let ep_ud = self.alloc_ud();
            if let Ok(ep_cqe) = self.submit(cairn_abi::Sqe {
                opcode: cairn_abi::opcode::OP_ENDPOINT_CREATE,
                user_data: ep_ud,
                ..cairn_abi::Sqe::default()
            }) && ep_cqe.result >= 0
            {
                let fb_ep = CapId(ep_cqe.result as u32);
                let mut attached_slot = None;
                for cand in (cairn_svc::fb::MAX_FB_CLIENTS / 2..cairn_svc::fb::MAX_FB_CLIENTS).rev()
                {
                    let ok = if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        fb_svc.attach_client(sys, cand, fb_ep, tier).is_ok()
                    } else {
                        false
                    };
                    if ok {
                        attached_slot = Some(cand);
                        break;
                    }
                }
                if let Some(fslot) = attached_slot {
                    let fb_seq = self.alloc_ud();
                    let send_ud = self.alloc_ud();
                    let rights = (cairn_abi::cap_rights::READ
                        | cairn_abi::cap_rights::WRITE
                        | cairn_abi::cap_rights::MAP
                        | cairn_abi::cap_rights::GRANT) as u64;
                    if let Ok(scqe) = self.submit(cairn_abi::Sqe {
                        opcode: cairn_abi::opcode::OP_CAP_SEND,
                        cap_or_grant: endpoint_cap.raw(),
                        user_data: send_ud,
                        args: [fb_ep.raw() as u64, rights, fb_seq, 0],
                        ..cairn_abi::Sqe::default()
                    }) && scqe.result > 0
                    {
                        typed_props.push(LaunchProp {
                            key: "FB_GRANT_ID",
                            value: LaunchPropValue::Int(scqe.result),
                        });
                        typed_props.push(LaunchProp {
                            key: "FB_SEQ_TOKEN",
                            value: LaunchPropValue::Int(fb_seq as i64),
                        });
                        fb_client_slot = Some((fslot, fb_ep));
                    } else {
                        if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
                            let sys = self.sys.as_mut().expect("SystemRing missing");
                            let _ = fb_svc.detach_client(sys, fslot);
                        }
                        let ud_r = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(fb_ep, sqe_flags::FORCE_CASCADE, ud_r));
                        cleanup_channel(self, db_cap, endpoint_cap);
                        return Err(errno::ERR_NOMEM);
                    }
                } else {
                    let ud_r = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(fb_ep, sqe_flags::FORCE_CASCADE, ud_r));
                    cleanup_channel(self, db_cap, endpoint_cap);
                    return Err(errno::ERR_BUSY);
                }
            } else {
                cleanup_channel(self, db_cap, endpoint_cap);
                return Err(errno::ERR_NOMEM);
            }
        }

        // Provision a direct `pty-svc` channel for background programs declaring `pty=direct`.
        let mut pty_client_slot: Option<(usize, CapId, u64)> = None;
        if policy.direct_pty
            && let Some((pslot, pep, pgen)) = self.attach_pty_client_slot()
        {
            let pty_seq = self.alloc_ud();
            let send_ud = self.alloc_ud();
            let rights = (cairn_abi::cap_rights::READ
                | cairn_abi::cap_rights::WRITE
                | cairn_abi::cap_rights::MAP
                | cairn_abi::cap_rights::GRANT) as u64;
            if let Ok(scqe) = self.submit(cairn_abi::Sqe {
                opcode: cairn_abi::opcode::OP_CAP_SEND,
                cap_or_grant: endpoint_cap.raw(),
                user_data: send_ud,
                args: [pep.raw() as u64, rights, pty_seq, 0],
                ..cairn_abi::Sqe::default()
            }) && scqe.result > 0
            {
                typed_props.push(LaunchProp {
                    key: "PTY_GRANT_ID",
                    value: LaunchPropValue::Int(scqe.result),
                });
                typed_props.push(LaunchProp {
                    key: "PTY_SEQ_TOKEN",
                    value: LaunchPropValue::Int(pty_seq as i64),
                });
                pty_client_slot = Some((pslot, pep, pgen));
            } else {
                self.detach_pty_client_slot(pslot, pep, pgen);
            }
        }

        let detach_fb_slot = |host: &mut Self, fb_slot: Option<(usize, CapId)>| {
            if let Some((fslot, fep)) = fb_slot {
                if let Some((fb_svc, _, _, _)) = host.fb_svc.as_mut() {
                    let sys = host.sys.as_mut().expect("SystemRing missing");
                    let _ = fb_svc.detach_client(sys, fslot);
                }
                let ud_r = host.alloc_ud();
                let _ = host.submit(sqe_cap_revoke(fep, sqe_flags::FORCE_CASCADE, ud_r));
            }
        };

        let launch_flags = if attach_fb {
            cairn_svc::LAUNCH_FLAG_INTERACTIVE
        } else {
            0
        };
        let encode_res = match slab.slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, slab.slot_size()) {
            Some(dst) => {
                encode_launch_block_with_props(dst, launch_flags, args, &[], &typed_props)
            }
            None => Err(errno::ERR_INVAL),
        };
        if let Err(e) = encode_res {
            detach_fb_slot(self, fb_client_slot);
            if let Some((pslot, pep, pgen)) = pty_client_slot {
                self.detach_pty_client_slot(pslot, pep, pgen);
            }
            cleanup_channel(self, db_cap, endpoint_cap);
            return Err(e);
        }

        let quota_bytes = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            effective_child_quota(sys, &mut self.next_ud)
        };
        let quota_cap = match self.split_quota_auto(quota_bytes) {
            Ok(q) => q,
            Err(e) => {
                detach_fb_slot(self, fb_client_slot);
                if let Some((pslot, pep, pgen)) = pty_client_slot {
                    self.detach_pty_client_slot(pslot, pep, pgen);
                }
                cleanup_channel(self, db_cap, endpoint_cap);
                return Err(e);
            }
        };

        let cfg = SpawnConfig {
            quota_cap,
            trust_tier: tier,
            endpoint_cap,
            role: spawn_role::IPC_PRODUCER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes_with_hook(
                sys,
                elf_slice,
                cfg,
                &mut self.next_ud,
                |sys, next_ud, dom_cap| {
                    set_domain_debug_name(sys, next_ud, dom_cap, name);
                    Ok(())
                },
            )
        };
        let (dom_cap, dom_id) = match spawn_res {
            Ok(v) => v,
            Err(e) => {
                detach_fb_slot(self, fb_client_slot);
                if let Some((pslot, pep, pgen)) = pty_client_slot {
                    self.detach_pty_client_slot(pslot, pep, pgen);
                }
                let ud_q = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(quota_cap, sqe_flags::FORCE_CASCADE, ud_q));
                cleanup_channel(self, db_cap, endpoint_cap);
                return Err(e);
            }
        };

        let lifecycle_mailbox_va = lifecycle_mailbox_from_slab(&slab)
            .map(|mb| (mb as *const cairn_svc::LifecycleMailbox) as usize)
            .unwrap_or(0);
        let alias = self.unique_alias(None, name, dom_id);
        self.tracked.push(TrackedDomain {
            alias,
            cap_id: dom_cap,
            domain_id: dom_id,
            trust_tier: tier,
            quota_cap: Some(quota_cap),
            launch_env: raw_props
                .iter()
                .map(|&(k, v)| (String::from(k), String::from(v)))
                .collect(),
            elf_name: Some(String::from(name)),
            quota_bytes,
            restart_policy: RestartPolicy::Never,
            restarts: 0,
            max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
            lifecycle_mailbox_va,
            doorbell_cap: Some(db_cap),
            is_core_service: false,
            last_ring_enters: 0,
            last_liveness_ns: 0,
        });
        let fs_dir_cap = self.attenuate_child_fs_cap(caps);
        self.bg_jobs.push(BackgroundJob {
            slot_idx,
            name: String::from(name),
            dom_cap,
            dom_id,
            quota_cap,
            db_cap,
            endpoint_cap,
            ring_va,
            peer_cons,
            slab,
            inflight: InflightSlotSet::new(),
            caps,
            trust_tier: tier,
            fs_dir_cap,
            allow_sys_ops: tier == TrustTier::System && caps.contains(ProcCaps::SYS_INSPECT),
            exit_code: 0,
            pty_client_slot,
            fb_client_slot,
            archive_elf,
            elf_entry_va,
            elf_is_pie,
        });

        Ok(Some((dom_cap, dom_id)))
    }

    /// Cleanly tears down a background job's ring/endpoint/doorbell (and optionally domain + quota).
    pub(super) fn teardown_bg_job(&mut self, job: BackgroundJob, revoke_dom_and_quota: bool) {
        self.sak_inbox.revoke_domain(job.dom_id);
        if self.sak_inbox.take_badge_dirty() {
            self.publish_sak_inbox_badge();
        }
        if let Some((pslot, pep, pgen)) = job.pty_client_slot {
            self.detach_pty_client_slot(pslot, pep, pgen);
        }
        if let Some((fslot, fep)) = job.fb_client_slot {
            if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = fb_svc.detach_client(sys, fslot);
            }
            let ud_f = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(fep, sqe_flags::FORCE_CASCADE, ud_f));
        }
        self.revoke_child_fs_cap(job.fs_dir_cap);
        let still_tracked = self.tracked.iter().any(|d| d.cap_id == job.dom_cap);
        // Invalidate any cached mailbox VA BEFORE unmapping `job.ring_va`.
        for dom in &mut self.tracked {
            if dom.cap_id == job.dom_cap {
                dom.lifecycle_mailbox_va = 0;
                dom.doorbell_cap = None;
            }
        }
        if revoke_dom_and_quota && still_tracked {
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(job.dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(job.db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            job.endpoint_cap,
            sqe_flags::FORCE_CASCADE,
            ud_ep,
        ));
        if revoke_dom_and_quota && still_tracked {
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                job.quota_cap,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            self.tracked.retain(|d| d.cap_id != job.dom_cap);
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, job.ring_va);
        self.ring_va_pool.free(job.ring_va);
    }

    /// Services pending `cairn.proc.v1` IPC requests from all running background jobs and
    /// reaps any jobs that have exited or faulted. Returns `true` if any work was processed.
    pub(crate) fn poll_background_jobs(&mut self) -> bool {
        if self.bg_jobs.is_empty() {
            return false;
        }
        let jobs = core::mem::take(&mut self.bg_jobs);
        let mut active = Vec::with_capacity(jobs.len());
        let mut any_work = false;
        let mut crash_notices: Vec<String> = Vec::new();

        for mut job in jobs {
            let expected_slot = job.slab.slab_slot();
            let expected_gen = job.slab.slab_gen();
            let mut handled = false;
            let mut finished = false;
            let mut faulted = false;
            let mut fault_pc = 0u64;
            let mut fault_far = 0u64;
            let mut fault_lr = 0u64;
            let mut load_bias = 0u64;

            let active_fs_dir_cap = self.resolve_child_fs_cap(&mut job.fs_dir_cap, job.caps);

            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let init_dom_id = self.boot.domain_id;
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
                    fs_svc: &mut self.fs_svc,
                    fs_dir_cap: active_fs_dir_cap,
                    net: &mut self.net,
                    net_svc: &mut self.net_svc,
                    log_svc: &mut self.log_svc,
                    crash_svc: &mut self.crash_svc,
                    pty_svc: &mut self.pty_svc,
                    pty_io: None,
                    prog_name: job.name.as_str(),
                    init_dom_id,
                    caller_dom_id: job.dom_id,
                    caller_tier: job.trust_tier,
                    sak_inbox: &mut self.sak_inbox,
                    tracked: &mut self.tracked,
                    allow_sys_ops: job.allow_sys_ops,
                    nested_child_depth: 0,
                    capture_stdout: None,
                    pending_store_put: None,
                    denied_caps: ProcCaps::NONE,
                    shutdown_requested: None,
                };

                job.peer_cons.clear_notify_on_empty();
                let mut batch = 0usize;
                let effective_caps = job.caps | io.sak_inbox.extra_caps_for_domain(job.dom_id);
                while batch < MAX_PROC_SQE_BATCH
                    && let Some(sqe) = job.peer_cons.pop_sqe()
                {
                    batch += 1;
                    handled = true;
                    let (reply, sqe_exited) = dispatch_proc_sqe(
                        sqe,
                        &mut job.slab,
                        &mut job.inflight,
                        expected_slot,
                        expected_gen,
                        false,
                        effective_caps,
                        sys,
                        &mut self.next_ud,
                        &mut io,
                        &mut job.exit_code,
                    );
                    if !push_proc_cqe(&mut job.peer_cons, sys, reply) {
                        job.exit_code = -1;
                        finished = true;
                        break;
                    }
                    if sqe_exited {
                        finished = true;
                        break;
                    }
                }
                let _ = io.flush_pending_store_put(sys, &mut self.next_ud);
                if handled {
                    any_work = true;
                    job.peer_cons.commit_sq();
                    job.peer_cons.flush_cq();
                    if job.db_cap != CapId::INVALID {
                        let db_ud = bump_ud(&mut self.next_ud);
                        if sys.push_doorbell_ring(job.db_cap, db_ud).is_ok() {
                            let _ = sys.submit();
                            let _ = sys.drain_cq(|_| {});
                        }
                    }
                }

                if !finished {
                    if let Ok(info) =
                        submit_checked(sys, sqe_inspect_domain(job.dom_cap, bump_ud(&mut self.next_ud)))
                    {
                        if info.result == domain_state::FAULTED {
                            job.exit_code = -1;
                            faulted = true;
                            finished = true;
                            fault_pc = inspect_domain_field(
                                sys,
                                &mut self.next_ud,
                                job.dom_cap,
                                INSPECT_QUERY_FAULT_PC,
                            );
                            fault_far = inspect_domain_field(
                                sys,
                                &mut self.next_ud,
                                job.dom_cap,
                                INSPECT_QUERY_FAULT_FAR,
                            );
                            fault_lr = inspect_domain_field(
                                sys,
                                &mut self.next_ud,
                                job.dom_cap,
                                INSPECT_QUERY_FAULT_LR,
                            );
                            let runtime_entry = inspect_domain_field(
                                sys,
                                &mut self.next_ud,
                                job.dom_cap,
                                INSPECT_QUERY_ENTRY_VA,
                            );
                            if let Some(elf) = job.archive_elf {
                                load_bias = compute_load_bias(elf, runtime_entry);
                            } else if job.elf_is_pie && runtime_entry >= job.elf_entry_va {
                                load_bias = runtime_entry - job.elf_entry_va;
                            }
                        } else if info.result == domain_state::EXITED {
                            finished = true;
                        } else {
                            let marker = info.aux64;
                            if (marker & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                                let code = (marker & 0xFFFF) as i64;
                                job.exit_code = if code == 0 { 1 } else { code };
                                finished = true;
                            } else if (marker & SUCCESS_MARKER_MASK) == SUCCESS_MARKER_PREFIX {
                                job.exit_code = 0;
                                finished = true;
                            }
                        }
                    } else {
                        finished = true;
                    }
                }
            }

            if finished {
                any_work = true;
                if self.bg_exit_codes.len() >= 16 {
                    self.bg_exit_codes.remove(0);
                }
                self.bg_exit_codes.push((job.dom_cap, job.exit_code as i32));
                if faulted {
                    self.record_domain_crash(
                        job.dom_cap,
                        job.dom_id,
                        &job.name,
                        load_bias,
                        crash_fault::PAGE_FAULT,
                    );
                    let res = ProcRunResult {
                        exit_code: -1,
                        faulted: true,
                        timed_out: false,
                        used_proc_ipc: true,
                        domain_id: job.dom_id,
                        fault_pc,
                        fault_far,
                        fault_lr,
                        load_bias,
                    };
                    let loaded_elf = if job.archive_elf.is_none() {
                        self.load_elf_bytes(&job.name)
                    } else {
                        None
                    };
                    let elf: &[u8] = job
                        .archive_elf
                        .or(loaded_elf.as_deref())
                        .unwrap_or(&[]);
                    crash_notices.push(format!(
                        "\x1b[31m{}\x1b[0m\r\n",
                        format_crash_summary(&job.name, elf, &res)
                    ));
                }
                self.teardown_bg_job(job, true);
            } else {
                active.push(job);
            }
        }

        self.bg_jobs = active;
        for msg in crash_notices {
            self.write_str(&msg);
        }
        any_work
    }

    /// Block until the domain referenced by `cap_id` completes (exits or faults), continuing
    /// to service all active background `cairn.proc.v1` jobs and honoring `Ctrl+C` (`0x03`, returning `EXIT_INTERRUPTED`).
    pub(crate) fn wait_domain_impl(&mut self, cap_id: CapId) -> Result<i32, i64> {
        loop {
            let worked = self.poll_background_jobs();
            if let Some(pos) = self.bg_exit_codes.iter().position(|&(c, _)| c == cap_id) {
                let (_, code) = self.bg_exit_codes.remove(pos);
                return Ok(code);
            }
            if self.poll_console_rx() > 0 {
                if let Some(pos) = self.rx_buf[self.rx_head..self.rx_len]
                    .iter()
                    .position(|&b| b == 0x03)
                {
                    self.rx_head += pos + 1;
                    self.write_str("^C\r\n");
                    let _ = self.send_lifecycle_event_impl(cap_id, LifecycleEvent::Interrupt);
                    return Ok(EXIT_INTERRUPTED as i32);
                }
            }
            if !self.tracked.iter().any(|d| d.cap_id == cap_id) {
                return Ok(0);
            }
            let ud = self.alloc_ud();
            match self.submit(sqe_inspect_domain(cap_id, ud)) {
                Ok(cqe) if cqe.result == domain_state::FAULTED => return Ok(-1),
                Ok(cqe) if cqe.result == domain_state::EXITED => return Ok(0),
                Err(_) => return Ok(0),
                _ => {}
            }
            if !worked {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            }
        }
    }

    /// Post a typed [`LifecycleEvent`] into a tracked domain's [`LifecycleMailbox`] and ring
    /// its wakeup `Doorbell`.
    pub(super) fn send_lifecycle_event_impl(
        &mut self,
        cap_id: CapId,
        event: LifecycleEvent,
    ) -> Result<u32, i64> {
        if cap_id == CapId::SELF_DOMAIN {
            return Err(errno::ERR_PERM);
        }
        let idx = self
            .tracked
            .iter()
            .position(|d| d.cap_id == cap_id)
            .ok_or(errno::ERR_BADCAP)?;
        let sys = self.sys.as_mut().expect("SystemRing missing");
        self.tracked[idx].post_lifecycle_event(sys, &mut self.next_ud, event)
    }

    /// Execute a program strictly at `TrustTier::User` on behalf of the least-privilege `sh` domain.
    /// Rejects `System`-only inspection tools (`dmesg`, `lspci`, `top`, `gtop`) with `ERR_PERM`.
    fn write_exec_diag(&mut self, msg: &str) {
        if let Some(buf) = self.capture_output.as_mut() {
            buf.push_str(msg);
        } else if let Some((pid, stok)) = self.active_pty_io
            && let Some((pty, _, _)) = self.pty_svc.as_mut()
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = pty.slave_write(sys, pid, stok, msg.as_bytes());
        } else {
            self.write_str(msg);
        }
    }

    /// Resolves ELF bytes for `name` (store, initrd, `/ext4/bin`, `/ext4/usr/bin`, or explicit path).
    fn resolve_elf_for_vouch(&mut self, name: &str) -> Option<(String, Vec<u8>)> {
        if let Some(elf) = self.load_elf_bytes(name) {
            return Some((String::from(name), elf.into_owned()));
        }
        if name.starts_with("/ext4/") || name.starts_with("/boot/") {
            if let Ok(bytes) = self.fs_cat_impl(name, 32 * 1024 * 1024)
                && bytes.starts_with(b"\x7fELF")
            {
                return Some((String::from(name), bytes));
            }
            return None;
        }
        if !name.contains('/') {
            for dir in ["/ext4/bin", "/ext4/usr/bin"] {
                let cand = format!("{dir}/{name}");
                if let Ok(bytes) = self.fs_cat_impl(&cand, 32 * 1024 * 1024)
                    && bytes.starts_with(b"\x7fELF")
                {
                    return Some((cand, bytes));
                }
            }
        }
        None
    }

    /// Computes ALL capabilities required by `(stem, args)` (+ optional `extra_caps_spec`)
    /// that an unprivileged User shell cannot grant directly, along with the exact
    /// [`sak_inbox::VouchGrantSpec`] and primary `perm_cap::*` discriminant.
    pub(super) fn compute_missing_caps_for_user(
        &mut self,
        stem: &str,
        args: &[&str],
        extra_caps_spec: &str,
    ) -> (Vec<&'static str>, sak_inbox::VouchGrantSpec, u16) {
        let policy = self.resolve_program_policy(stem, args);
        let (tags, _, _) = self.resolve_program_tags(stem);
        let mut missing: Vec<&'static str> = Vec::new();
        let mut spec = sak_inbox::VouchGrantSpec::default();
        let mut primary_cap: u16 = cairn_svc::perm::perm_cap::SYSTEM_OP;

        let wants_sys = policy.tier == TrustTier::System
            || policy.caps.contains(ProcCaps::SYS_INSPECT)
            || tags
                .iter()
                .any(|(k, v)| (k == "tier" || k == "launch_tier") && v == "system");
        if wants_sys {
            missing.push("sys");
            spec.allow_system_tier = true;
            spec.extra_caps = spec.extra_caps | ProcCaps::SYS_INSPECT;
            primary_cap = cairn_svc::perm::perm_cap::SYSTEM_OP;
        }
        if policy.direct_pty {
            missing.push("pty:direct");
            spec.allow_direct_pty = true;
        }
        if (policy.audio_rights & cairn_svc::audio::audio_rights::MIXER_CTRL) != 0 {
            missing.push("audio:mixer");
            spec.extra_audio_rights |= cairn_svc::audio::audio_rights::MIXER_CTRL;
        }
        if (policy.audio_rights & cairn_svc::audio::audio_rights::CAPTURE) != 0 {
            missing.push("audio:capture");
            spec.extra_audio_rights |= cairn_svc::audio::audio_rights::CAPTURE;
        }

        let extra_trimmed = extra_caps_spec.trim();
        if !extra_trimmed.is_empty() {
            let parsed = parse_caps_spec(extra_trimmed);
            spec.extra_caps = spec.extra_caps | parsed;
            if parsed.contains(ProcCaps::SYS_INSPECT) {
                spec.allow_system_tier = true;
                if !missing.contains(&"sys") {
                    missing.push("sys");
                }
                primary_cap = cairn_svc::perm::perm_cap::SYSTEM_OP;
            }
            if parsed.contains(ProcCaps::NET) && !missing.contains(&"net") {
                missing.push("net");
                if !wants_sys {
                    primary_cap = cairn_svc::perm::perm_cap::NET_OUTBOUND;
                }
            }
            if parsed.contains(ProcCaps::FS_WRITE) && !missing.contains(&"fs:w") {
                missing.push("fs:w");
                if !wants_sys {
                    primary_cap = cairn_svc::perm::perm_cap::FS_WRITE;
                }
            } else if parsed.contains(ProcCaps::FS_READ) && !missing.contains(&"fs:r") {
                missing.push("fs:r");
                if !wants_sys {
                    primary_cap = cairn_svc::perm::perm_cap::FS_READ;
                }
            }
            if parsed.contains(ProcCaps::STORE_WRITE) && !missing.contains(&"store:w") {
                missing.push("store:w");
                if !wants_sys {
                    primary_cap = cairn_svc::perm::perm_cap::STORE_WRITE;
                }
            } else if parsed.contains(ProcCaps::STORE_READ) && !missing.contains(&"store:r") {
                missing.push("store:r");
                if !wants_sys {
                    primary_cap = cairn_svc::perm::perm_cap::STORE_READ;
                }
            }
            if parsed.contains(ProcCaps::PROC_SPAWN) && !missing.contains(&"proc") {
                missing.push("proc");
            }
        }

        (missing, spec, primary_cap)
    }

    pub(super) fn vouch_request_impl(
        &mut self,
        caller_id: u32,
        prog: &str,
        args: &[&str],
        scope: u8,
        extra_caps: &str,
    ) -> Result<(u64, u8, String), i64> {
        let Some((_resolved, elf_bytes)) = self.resolve_elf_for_vouch(prog) else {
            return Err(errno::ERR_INVAL);
        };
        let stem = prog
            .rsplit('/')
            .next()
            .unwrap_or(prog)
            .strip_suffix(".elf")
            .unwrap_or(prog);
        let (missing, spec, primary_cap) =
            self.compute_missing_caps_for_user(stem, args, extra_caps);
        if missing.is_empty() {
            return Ok((0, cairn_svc::perm::perm_state::APPROVED, String::new()));
        }
        let caps_joined = missing.join(", ");
        let mut target = String::from(prog);
        for a in args {
            target.push(' ');
            target.push_str(a);
        }
        let reason = format!("vouch [{caps_joined}] for '{target}'");
        let hash = cairn_svc::perm::sha256(&elf_bytes);
        let now_ns = self.monotonic_ns();
        let (req_id, state) = self.sak_inbox.submit_vouch(
            caller_id,
            stem,
            primary_cap,
            scope,
            &target,
            &reason,
            hash,
            spec,
            now_ns,
        )?;
        self.publish_sak_inbox_badge();
        let audit = format!(
            "vouch #{req_id} from sh({caller_id}): '{target}' requesting [{caps_joined}]"
        );
        self.record_audit_event(
            cairn_svc::log_svc::AuditKind::SakEscalation,
            "vouch",
            &audit,
        );
        Ok((req_id, state, caps_joined))
    }

    pub(super) fn vouch_poll_impl(&self, caller_id: u32, req_id: u64) -> Result<(u8, u8), i64> {
        self.sak_inbox.poll(caller_id, req_id)
    }

    pub(super) fn vouch_cancel_impl(&mut self, caller_id: u32, req_id: u64) {
        if self.sak_inbox.cancel_vouch(caller_id, req_id) {
            self.publish_sak_inbox_badge();
        }
    }

    pub(super) fn exec_user_only_program(
        &mut self,
        caller_id: u32,
        name: &str,
        args: &[&str],
        raw_props: &[(&str, &str)],
        capture_stdout: Option<&mut String>,
    ) -> Result<Option<i64>, i64> {
        let stem = name
            .rsplit('/')
            .next()
            .unwrap_or(name)
            .strip_suffix(".elf")
            .unwrap_or(name);

        // Check for an approved `vouch` grant (`LAUNCH_VOUCH_REQ=<req_id>`).
        let vouch_req_id: Option<u64> = raw_props
            .iter()
            .find(|&&(k, _)| k == "LAUNCH_VOUCH_REQ")
            .and_then(|&(_, v)| v.parse::<u64>().ok());

        let want_help = args.iter().any(|a| *a == "--help" || *a == "-h");
        let (missing, _, _) = self.compute_missing_caps_for_user(stem, args, "");

        let approved_vouch = if let Some(req_id) = vouch_req_id {
            let Some((_, elf_bytes)) = self.resolve_elf_for_vouch(name) else {
                return Ok(None);
            };
            let hash = cairn_svc::perm::sha256(&elf_bytes);
            match self
                .sak_inbox
                .consume_approved_vouch(req_id, caller_id, stem, hash)
            {
                Some(spec) => Some(spec),
                None => return Err(errno::ERR_PERM),
            }
        } else {
            None
        };

        if approved_vouch.is_none()
            && !missing.is_empty()
            && !want_help
            && !launch_prop_requests_untrusted(raw_props)
        {
            // Verify the binary actually exists before reporting missing caps so typos still
            // return `command not found`.
            if self.resolve_elf_for_vouch(name).is_none() {
                return Ok(None);
            }
            let missing_str = missing.join(", ");
            let mut cmd_str = String::from(name);
            for a in args {
                cmd_str.push(' ');
                cmd_str.push_str(a);
            }
            let msg = format!(
                "\x1b[1;31m{name}:\x1b[0m missing required capabilities: \x1b[1;33m{missing_str}\x1b[0m\r\n  run with: \x1b[1;36mvouch {cmd_str}\x1b[0m\r\n"
            );
            if let Some(buf) = capture_stdout {
                buf.push_str(&msg);
            } else {
                self.write_exec_diag(&msg);
            }
            return Ok(Some(126));
        }

        let allow_sys = approved_vouch.is_some_and(|v| v.allow_system_tier);
        self.exec_program_inner_with_vouch(
            name,
            args,
            raw_props,
            capture_stdout,
            allow_sys,
            approved_vouch,
        )
    }
}
