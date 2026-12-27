//! Live service introspection (`describe_service_supervised`) and `boot.tree` source lookup.

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use cairn_sh::{ShellHost, domain_state_name, iommu_kind_name, trust_tier_name};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes};
use cairn_svc::{BlkServiceClient, BrokerRecord, TtyServiceClient};
use cairn_test::{
    CapId, TrustTier, domain_state, errno, spawn_role, sqe_cap_revoke, sqe_flags,
    sqe_inspect_domain, sqe_quota_split,
};

use super::rings::{create_producer_ring, unmap_blk_svc_ring, unmap_peer_ring};
use crate::sh_host::InitShellHost;
use crate::{BLK_SVC_RING_VA, CHILD_DOMAIN_QUOTA_BYTES, TTY_SVC_RING_VA};

impl InitShellHost {
    pub(crate) fn describe_blk_svc_live(&mut self) -> Result<String, i64> {
        // Release any in-process blk0 mount so out-of-process blk-svc owns PCI blk0 cleanly.
        if let Some((drv, _vol)) = self.blk.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = drv.shutdown_and_unmap(sys, &mut self.next_ud);
        }

        let elf_bytes = self.archive.find("blk-svc.elf").ok_or(errno::ERR_INVAL)?;
        let quota_slot = self.alloc_shell_quota_slot()?;

        let (prod, slab, db_cap, ep_cap, ep_id) = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, BLK_SVC_RING_VA)?
        };

        let ud_qs = self.alloc_ud();
        if let Err(e) = self.submit(sqe_quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            quota_slot,
            ud_qs,
        )) {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_blk_svc_ring(sys, &mut self.next_ud);
            return Err(e);
        }

        let cfg = SpawnConfig {
            quota_cap: quota_slot,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        let (dom_cap, dom_id) = match spawn_res {
            Ok(v) => v,
            Err(e) => {
                let ud_q = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(quota_slot, sqe_flags::FORCE_CASCADE, ud_q));
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
                let ud_db = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_blk_svc_ring(sys, &mut self.next_ud);
                return Err(e);
            }
        };

        let mut client = BlkServiceClient::new(prod, slab, db_cap);
        let desc_res: Result<String, i64> = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            (|| {
                let _ = client.attach(sys, 0)?;
                let mut desc_buf = [0u8; 512];
                let desc_len = client.describe(sys, &mut desc_buf)?;
                let _ = client.shutdown_service(sys);
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{}domain   : {dom_id} (endpoint={ep_id}, tier=system)",
                    live
                ))
            })()
        };

        let ud_dom = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_dom));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(quota_slot, sqe_flags::FORCE_CASCADE, ud_q));
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_blk_svc_ring(sys, &mut self.next_ud);
        }

        desc_res
    }

    pub(crate) fn describe_tty_svc_live(&mut self) -> Result<String, i64> {
        let elf_bytes = self.archive.find("tty-svc.elf").ok_or(errno::ERR_INVAL)?;
        let quota_slot = self.alloc_shell_quota_slot()?;

        let (prod, slab, db_cap, ep_cap, ep_id) = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA)?
        };

        let ud_qs = self.alloc_ud();
        if let Err(e) = self.submit(sqe_quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            quota_slot,
            ud_qs,
        )) {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
            return Err(e);
        }

        let cfg = SpawnConfig {
            quota_cap: quota_slot,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        let (dom_cap, dom_id) = match spawn_res {
            Ok(v) => v,
            Err(e) => {
                let ud_q = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(quota_slot, sqe_flags::FORCE_CASCADE, ud_q));
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
                let ud_db = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
                return Err(e);
            }
        };

        let mut client = TtyServiceClient::new(prod, slab, db_cap);
        let desc_res: Result<String, i64> = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            (|| {
                let _ = client.attach_irq(sys)?;
                let mut desc_buf = [0u8; 512];
                let desc_len = client.describe(sys, &mut desc_buf)?;
                let _ = client.shutdown_service(sys);
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{}domain   : {dom_id} (endpoint={ep_id}, tier=system)",
                    live
                ))
            })()
        };

        let ud_dom = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_dom));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(quota_slot, sqe_flags::FORCE_CASCADE, ud_q));
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
        }

        desc_res
    }

    pub(crate) fn boot_tree_source_supervised(&mut self) -> Option<String> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = alloc::vec![0u8; 4096];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if let Ok(n) = svc.get(sys, "boot.tree", &mut buf) {
                buf.truncate(n);
                if let Ok(text) = String::from_utf8(buf) {
                    return Some(text);
                }
            }
        } else if self.ensure_store().is_ok()
            && let Some(store) = self.store.as_mut()
            && let Some(meta) = store.find_by_name("boot.tree")
            && let Ok(bytes) = store.read_all(meta.id)
            && let Ok(text) = String::from_utf8(bytes)
        {
            return Some(text);
        }
        let bytes = self.archive.find("boot.tree")?;
        core::str::from_utf8(bytes).ok().map(String::from)
    }

    pub(crate) fn describe_service_supervised(&mut self, target: &str) -> Result<String, i64> {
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
                let ep_cap = self.broker_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((broker, dom_cap, _)) = self.broker.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = broker.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                let mut out =
                    format!("{live}domain   : {dom_id} (ep=@{ep_cap}, tier=system)\n");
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
                let ep_cap = self.tty_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                if let Some((tty, dom_cap, _)) = self.tty.as_mut() {
                    let dom_cap = *dom_cap;
                    let dom_id = self
                        .tracked
                        .iter()
                        .find(|d| d.cap_id == dom_cap)
                        .map(|d| d.domain_id)
                        .unwrap_or(0);
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    let mut desc_buf = [0u8; 512];
                    let desc_len = tty.describe(sys, &mut desc_buf)?;
                    let live = core::str::from_utf8(&desc_buf[..desc_len])
                        .map_err(|_| errno::ERR_INVAL)?;
                    return Ok(format!(
                        "{live}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                    ));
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
                let ep_cap = self.fs_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _, _)) = self.fs_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{live}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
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
                let ep_cap = self.store_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                if let Some((svc, dom_cap, _)) = self.store_svc.as_mut() {
                    let dom_cap = *dom_cap;
                    let dom_id = self
                        .tracked
                        .iter()
                        .find(|d| d.cap_id == dom_cap)
                        .map(|d| d.domain_id)
                        .unwrap_or(0);
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    let mut desc_buf = [0u8; 512];
                    let desc_len = svc.describe(sys, &mut desc_buf)?;
                    let live = core::str::from_utf8(&desc_buf[..desc_len])
                        .map_err(|_| errno::ERR_INVAL)?;
                    return Ok(format!(
                        "{live}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                    ));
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
            "vault" | "vault-svc" => {
                let ep_cap = self.vault_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _)) = self.vault_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{live}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "pty" | "pty-svc" => {
                let ep_cap = self.pty_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _)) = self.pty_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{live}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "usb" | "usb-svc" => {
                let ep_cap = self.usb_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _)) = self.usb_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{live}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "fb" | "fb-svc" => {
                let ep_cap = self.fb_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _, _)) = self.fb_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{live}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "time" | "time-svc" => {
                let ep_cap = self.time_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _)) = self.time_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                let sep = if live.ends_with('\n') { "" } else { "\n" };
                Ok(format!(
                    "{live}{sep}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "log" | "log-svc" => {
                let ep_cap = self.log_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _)) = self.log_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                let sep = if live.ends_with('\n') { "" } else { "\n" };
                Ok(format!(
                    "{live}{sep}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "session" | "session-svc" => {
                let ep_cap = self.session_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _)) = self.session_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                let sep = if live.ends_with('\n') { "" } else { "\n" };
                Ok(format!(
                    "{live}{sep}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "crash" | "crash-svc" => {
                let ep_cap = self.crash_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _)) = self.crash_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                let sep = if live.ends_with('\n') { "" } else { "\n" };
                Ok(format!(
                    "{live}{sep}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "dns" | "dns-svc" => {
                let ep_cap = self.dns_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _)) = self.dns_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                let sep = if live.ends_with('\n') { "" } else { "\n" };
                Ok(format!(
                    "{live}{sep}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "dev" | "dev-svc" => {
                let ep_cap = self.dev_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _)) = self.dev_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                let sep = if live.ends_with('\n') { "" } else { "\n" };
                Ok(format!(
                    "{live}{sep}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "audio" | "audio-svc" => {
                let ep_cap = self.audio_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                let Some((svc, dom_cap, _)) = self.audio_svc.as_mut() else {
                    return Err(errno::ERR_INVAL);
                };
                let dom_cap = *dom_cap;
                let dom_id = self
                    .tracked
                    .iter()
                    .find(|d| d.cap_id == dom_cap)
                    .map(|d| d.domain_id)
                    .unwrap_or(0);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut desc_buf = [0u8; 512];
                let desc_len = svc.describe(sys, &mut desc_buf)?;
                let live =
                    core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                let sep = if live.ends_with('\n') { "" } else { "\n" };
                Ok(format!(
                    "{live}{sep}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                ))
            }
            "net" | "net-svc" => {
                let ep_cap = self.net_ep.map(|(c, _)| c.raw()).unwrap_or(0);
                if let Some((svc, dom_cap, _)) = self.net_svc.as_mut() {
                    let dom_cap = *dom_cap;
                    let dom_id = self
                        .tracked
                        .iter()
                        .find(|d| d.cap_id == dom_cap)
                        .map(|d| d.domain_id)
                        .unwrap_or(0);
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    let mut desc_buf = [0u8; 512];
                    let desc_len = svc.describe(sys, &mut desc_buf)?;
                    let live = core::str::from_utf8(&desc_buf[..desc_len])
                        .map_err(|_| errno::ERR_INVAL)?;
                    return Ok(format!(
                        "{live}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
                    ));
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
