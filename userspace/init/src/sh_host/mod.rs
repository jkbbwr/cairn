//! Interactive `cairn-sh` host implementation, `cairn.sh.v1` User-tier RPC
//! dispatcher, and Secure Attention Key (SAK) trusted-path console multiplexer.

mod inspect_ops;
mod net_ops;
mod rpc_server;
mod sak;
mod shell_impl;
mod storage_ops;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_ext4::Ext4Volume;
use cairn_fs::{FatVolume, VirtioBlkDriver, VirtioRngDriver};
use cairn_net::{NetStack, VirtioNetDriver};
use cairn_sh::ShellHost;
use cairn_std::TarArchive;
use cairn_store::CairnStore;
use cairn_svc::fb::FbServiceClient;
use cairn_svc::store_svc::StoreServiceClient;
use cairn_svc::{
    BrokerClient, LaunchProp, LaunchPropValue, NetServiceClient, TtyServiceClient,
};
use cairn_test::{
    CapId, Cqe, PAGE_SIZE, SlabView, Sqe, SystemRing, TrustTier, UserBootstrap, errno,
    sqe_cap_inspect, sqe_console_read_inline,
};

use crate::proc_host::{ShellProcIo, run_proc_program_with_props};
use crate::supervisor::{RestartPolicy, TrackedDomain};
use crate::{SHELL_QUOTA_SLOT_END, SHELL_QUOTA_SLOT_START, bump_ud};

/// Peer SPSC ring/slab geometry for the active `fb-svc` (`cairn.fb.v1`) channel.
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
    pub(crate) tty: Option<(TtyServiceClient, CapId, CapId)>,
    pub(crate) store_svc: Option<(StoreServiceClient, CapId, CapId)>,
    pub(crate) net_svc: Option<(NetServiceClient, CapId, CapId)>,
    pub(crate) fb_svc: Option<(FbServiceClient, CapId, CapId, FbChannelMeta)>,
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
            fb_svc: None,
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
                .find(|m| m.name == name || m.name == stem || m.name == elf_candidate.as_str())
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
    pub(super) fn exec_user_only_program(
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
}
