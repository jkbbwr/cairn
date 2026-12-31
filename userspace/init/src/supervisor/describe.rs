//! Live service introspection (`describe_service_supervised`) and `boot.tree` source lookup.

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use cairn_rt::RingProducer;
use cairn_sh::{ShellHost, domain_state_name, iommu_kind_name, trust_tier_name};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes_with_hook};
use cairn_svc::{BlkServiceClient, BrokerRecord, TtyServiceClient};
use cairn_test::{
    CapId, SlabView, SystemRing, TrustTier, domain_state, errno, spawn_role, sqe_inspect_domain,
};

use super::rings::{create_producer_ring, unmap_peer_ring};
use super::slot::{ServiceClient, describe_live_client};
use crate::sh_host::InitShellHost;
use crate::{BLK_SVC_RING_VA, CHILD_DOMAIN_QUOTA_BYTES, TTY_SVC_RING_VA};

impl InitShellHost {
    /// Spawns a temporary one-shot `TrustTier::System` service from `initrd.tar`, runs
    /// `probe_and_describe`, shuts it down, and tears down all caps & ring mappings cleanly.
    fn describe_oneshot_svc<C: ServiceClient>(
        &mut self,
        archive_elf: &str,
        ring_va: u64,
        build: impl FnOnce(RingProducer, SlabView, CapId) -> C,
        prepare: impl FnOnce(&mut C, &mut SystemRing) -> Result<(), i64>,
    ) -> Result<String, i64> {
        let elf_bytes = self.archive.find(archive_elf).ok_or(errno::ERR_INVAL)?;

        let (prod, slab, db_cap, ep_cap, ep_id) = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, ring_va)?
        };

        let quota_slot = match self.split_quota_auto(CHILD_DOMAIN_QUOTA_BYTES) {
            Ok(q) => q,
            Err(e) => {
                self.revoke_cascade(ep_cap);
                self.revoke_cascade(db_cap);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, ring_va);
                return Err(e);
            }
        };

        let cfg = SpawnConfig {
            quota_cap: quota_slot,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes_with_hook(
                sys,
                elf_bytes,
                cfg,
                &mut self.next_ud,
                |sys, next_ud, dom_cap| {
                    crate::proc_host::set_domain_debug_name(sys, next_ud, dom_cap, archive_elf);
                    Ok(())
                },
            )
        };
        let (dom_cap, dom_id) = match spawn_res {
            Ok(v) => v,
            Err(e) => {
                self.revoke_cascade(quota_slot);
                self.revoke_cascade(ep_cap);
                self.revoke_cascade(db_cap);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, ring_va);
                return Err(e);
            }
        };

        let mut client = build(prod, slab, db_cap);
        let desc_res: Result<String, i64> = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            (|| {
                prepare(&mut client, sys)?;
                let mut desc_buf = [0u8; 512];
                let desc_len = client.describe_svc(sys, &mut desc_buf)?;
                let _ = client.shutdown_svc(sys);
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{live}domain   : {dom_id} (endpoint={ep_id}, tier=system)"
                ))
            })()
        };

        self.teardown_ring_service_caps(dom_cap, Some((ep_cap, ep_id)), db_cap, quota_slot, ring_va);
        desc_res
    }

    pub(crate) fn describe_blk_svc_live(&mut self) -> Result<String, i64> {
        // Release any in-process blk0 mount so out-of-process blk-svc owns PCI blk0 cleanly.
        if let Some((drv, _vol)) = self.blk.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = drv.shutdown_and_unmap(sys, &mut self.next_ud);
        }
        self.describe_oneshot_svc(
            "blk-svc.elf",
            BLK_SVC_RING_VA,
            BlkServiceClient::new,
            |client, sys| client.attach(sys, 0).map(|_| ()),
        )
    }

    pub(crate) fn describe_tty_svc_live(&mut self) -> Result<String, i64> {
        self.describe_oneshot_svc(
            "tty-svc.elf",
            TTY_SVC_RING_VA,
            TtyServiceClient::new,
            |client, sys| client.attach_irq(sys).map(|_| ()),
        )
    }

    pub(crate) fn boot_tree_source_supervised(&mut self) -> Option<String> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = alloc::vec![0u8; 4096];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if let Ok(n) = svc.get(sys, "boot.tree", &mut buf)
                && n > 0
            {
                buf.truncate(n);
                if let Ok(text) = String::from_utf8(buf)
                    && !text.trim().is_empty()
                {
                    return Some(text);
                }
            }
        } else if self.ensure_store().is_ok()
            && let Some(store) = self.store.as_mut()
            && let Some(meta) = store.find_by_name("boot.tree")
            && let Ok(bytes) = store.read_all(meta.id)
            && !bytes.is_empty()
            && let Ok(text) = String::from_utf8(bytes)
            && !text.trim().is_empty()
        {
            return Some(text);
        }
        let bytes = self.archive.find("boot.tree")?;
        core::str::from_utf8(bytes).ok().map(String::from)
    }

    pub(crate) fn describe_service_supervised(&mut self, target: &str) -> Result<String, i64> {
        macro_rules! describe_slot {
            ($slot:expr, $ep:expr) => {{
                let ep = $ep;
                let Some((svc, dom_cap, _)) = $slot.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let sys = self.sys.as_mut().expect("SystemRing missing");
                describe_live_client(&self.tracked, sys, svc, *dom_cap, ep)
            }};
        }

        match target {
            "init" | "@0" => {
                let info = self.sys_info();
                Ok(format!(
                    "service: init (Root Supervisor)\n\
                     domain_id: {} (cap=@0, tier=system, arch={}, abi=0x{:08x})\n\
                     cpus: {} | iommu: {}\n\
                     services: broker-svc, tty, blk, fs, ext4, store, net, vault, pty, usb, hid, time, log, session, crash, dns, dev\n\
                     capabilities: ELF64 loader, CDT supervisor, SPSC ring manager, cairn-sh",
                    self.boot.domain_id,
                    info.arch_name,
                    cairn_sys::CAIRN_ABI_VERSION,
                    info.online_cpus,
                    iommu_kind_name(info.iommu_kind),
                ))
            }
            "broker-svc" | "broker" => {
                let ep = self.broker_ep;
                let Some((broker, dom_cap, _)) = self.broker.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut out = describe_live_client(&self.tracked, sys, broker, *dom_cap, ep)?;
                out.push('\n');
                let mut recs = [BrokerRecord::default(); 32];
                if let Ok(count) = broker.list(sys, &mut recs) {
                    out.push_str("registered:\n");
                    for rec in &recs[..count] {
                        let _ = writeln!(
                            out,
                            "  - {:<10} proto={:<18} ep={} dom={}",
                            rec.name_str(),
                            rec.protocol_str(),
                            rec.endpoint_id,
                            rec.domain_id
                        );
                    }
                }
                Ok(out)
            }
            "tty" | "tty-svc" => {
                if let Some((tty, dom_cap, _)) = self.tty.as_mut() {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    return describe_live_client(&self.tracked, sys, tty, *dom_cap, self.tty_ep);
                }
                self.describe_tty_svc_live()
            }
            "blk" | "blk-svc" => match self.describe_blk_svc_live() {
                Ok(desc) => Ok(desc),
                Err(_) => {
                    let (sectors, kind, summary) = self.blk_info()?;
                    Ok(format!(
                        "service: blk (in-process VirtIO-PCI fallback)\n\
                         iommu: {} (kind={kind})\n\
                         geometry: {sectors} sectors | fs: {summary}",
                        iommu_kind_name(kind),
                    ))
                }
            },
            "fs" | "fs-svc" => {
                let ep = self.fs_ep;
                let Some((svc, dom_cap, _, _)) = self.fs_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let sys = self.sys.as_mut().expect("SystemRing missing");
                describe_live_client(&self.tracked, sys, svc, *dom_cap, ep)
            }
            "ext4" => {
                if self.fs_svc.is_some() && self.ext4.is_none() {
                    return self.describe_service_supervised("fs");
                }
                self.ensure_ext4()?;
                let ext4 = self.ext4.as_ref().ok_or(errno::ERR_INVAL)?;
                Ok(format!(
                    "service: ext4 (RW interop volume on blk1)\n\
                     label: \"{}\" | mount: /ext4\n\
                     operations: mkdir, read_file, write_file, unlink, stat, list_dir, symlink",
                    ext4.label(),
                ))
            }
            "store" | "store-svc" | "cairn-store" => {
                if let Some((svc, dom_cap, _)) = self.store_svc.as_mut() {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    return describe_live_client(
                        &self.tracked,
                        sys,
                        svc,
                        *dom_cap,
                        self.store_ep,
                    );
                }
                self.ensure_store()?;
                let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
                let obj_count = store.query(&[]).len();
                let snap_count = store.list_snapshots().len();
                Ok(format!(
                    "service: store (cairn-store pathless CoW object store on blk2)\n\
                     objects: {obj_count} | snapshots: {snap_count} | integrity: CRC32C\n\
                     operations: put, get, append, tag, query, seal, delete, snapshot, rollback",
                ))
            }
            "vault" | "vault-svc" => describe_slot!(self.vault_svc, self.vault_ep),
            "pty" | "pty-svc" => describe_slot!(self.pty_svc, self.pty_ep),
            "usb" | "usb-svc" => describe_slot!(self.usb_svc, self.usb_ep),
            "fb" | "fb-svc" => {
                let ep = self.fb_ep;
                let Some((svc, dom_cap, _, _)) = self.fb_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let sys = self.sys.as_mut().expect("SystemRing missing");
                describe_live_client(&self.tracked, sys, svc, *dom_cap, ep)
            }
            "time" | "time-svc" => describe_slot!(self.time_svc, self.time_ep),
            "log" | "log-svc" => describe_slot!(self.log_svc, self.log_ep),
            "session" | "session-svc" => describe_slot!(self.session_svc, self.session_ep),
            "crash" | "crash-svc" => describe_slot!(self.crash_svc, self.crash_ep),
            "dns" | "dns-svc" => describe_slot!(self.dns_svc, self.dns_ep),
            "dev" | "dev-svc" => describe_slot!(self.dev_svc, self.dev_ep),
            "audio" | "audio-svc" => describe_slot!(self.audio_svc, self.audio_ep),
            "net" | "net-svc" => {
                if let Some((svc, dom_cap, _)) = self.net_svc.as_mut() {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    return describe_live_client(&self.tracked, sys, svc, *dom_cap, self.net_ep);
                }
                let info = self.net_info()?;
                Ok(format!(
                    "service: net (VirtIO-PCI 1.0 modern NIC + userspace TCP/IP)\n\
                     mac: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n\
                     ipv4: {}.{}.{}.{} / {}.{}.{}.{} gw {}.{}.{}.{}\n\
                     iommu: {} (kind={})\n\
                     protocols: Ethernet II, ARP, IPv4, ICMP, UDP, TCP, HTTP/1.0",
                    info.mac[0],
                    info.mac[1],
                    info.mac[2],
                    info.mac[3],
                    info.mac[4],
                    info.mac[5],
                    info.ip[0],
                    info.ip[1],
                    info.ip[2],
                    info.ip[3],
                    info.mask[0],
                    info.mask[1],
                    info.mask[2],
                    info.mask[3],
                    info.gateway[0],
                    info.gateway[1],
                    info.gateway[2],
                    info.gateway[3],
                    iommu_kind_name(info.iommu_kind),
                    info.iommu_kind,
                ))
            }
            other => {
                let found = if let Some(cap_str) = other.strip_prefix('@') {
                    let cap_num = cap_str.parse::<u32>().map_err(|_| errno::ERR_INVAL)?;
                    self.tracked
                        .iter()
                        .find(|d| d.cap_id.raw() == cap_num)
                        .map(|d| (d.alias.clone(), d.cap_id, d.domain_id, d.trust_tier))
                } else {
                    self.tracked
                        .iter()
                        .find(|d| d.alias == other)
                        .map(|d| (d.alias.clone(), d.cap_id, d.domain_id, d.trust_tier))
                };
                let (alias, cap_id, dom_id, tier) = found.ok_or(errno::ERR_INVAL)?;
                let ud = self.alloc_ud();
                let state = match self.submit(sqe_inspect_domain(cap_id, ud)) {
                    Ok(cqe) => cqe.result,
                    Err(_) => domain_state::EXITED,
                };
                Ok(format!(
                    "service: {alias}\n\
                     cap: @{} | domain_id: {dom_id} | tier: {} | state: {}",
                    cap_id.raw(),
                    trust_tier_name(tier),
                    domain_state_name(state),
                ))
            }
        }
    }
}
