//! `boot.tree` service autostart, core service spawning, broker registration, and teardown.

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cairn_audio::is_hda_pci_class;
use cairn_fs::DirRights;
use cairn_sh::{BootNode, SAK_BYTE, ShellHost, parse_boot_tree};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes};
use cairn_svc::audio::{AUDIO_SVC_PROTOCOL, AudioServiceClient};
use cairn_svc::crash::{CRASH_SVC_PROTOCOL, CrashServiceClient};
use cairn_svc::dev::{DEV_SVC_PROTOCOL, DevServiceClient};
use cairn_svc::dns::{DNS_SVC_PROTOCOL, DnsServiceClient};
use cairn_svc::fb::{
    FB_SVC_PROTOCOL, FbDomainRecord, FbServiceClient, MAX_FB_CLIENTS, fb_spawn_app,
};
use cairn_svc::fs::{FS_SVC_PROTOCOL, FsServiceClient};
use cairn_svc::log_svc::{LOG_SVC_PROTOCOL, LogServiceClient};
use cairn_svc::pty::{PTY_SVC_PROTOCOL, PtyClient};
use cairn_svc::session::{SESSION_SVC_PROTOCOL, SessionServiceClient};
use cairn_svc::store_svc::StoreServiceClient;
use cairn_svc::time::{TIME_SVC_PROTOCOL, TimeServiceClient};
use cairn_svc::usb::{USB_CLASS_MASK_HID, USB_SVC_PROTOCOL, UsbServiceClient, usb_op};
use cairn_svc::vault::{VAULT_SVC_PROTOCOL, VaultClient};
use cairn_svc::{
    BrokerClient, BrokerRecord, LAUNCH_FLAG_INTERACTIVE, LAUNCH_SLAB_SLOT_IDX, LaunchProp,
    LaunchPropValue, NET_CONF_STORE_KIND, NET_CONF_STORE_NAME, NET_CONF_STORE_ROLE,
    NET_CONF_STORE_SCHEMA, NET_CONF_STORE_SPACE, NetConfig as DeclarativeNetConfig,
    NetServiceClient, TtyServiceClient, encode_launch_block_with_props,
};
use cairn_test::{
    CapId, DomainTelemetry, PAGE_SIZE, Sqe, SystemRing, TrustTier, cap_rights, domain_state,
    enter_flags, errno, opcode, pci_query, ring_enter, spawn_role, sqe_cap_revoke, sqe_flags,
    sqe_inspect_domain, sqe_pci_enum_info, sqe_quota_split, sqe_telemetry_map,
};

use super::rings::{
    create_endpoint, create_producer_ring, create_producer_ring_full, unmap_peer_ring,
};
use super::{DEFAULT_MAX_SUPERVISED_RESTARTS, RestartPolicy, TrackedDomain};
use crate::sh_host::{FbChannelMeta, InitShellHost};
use crate::{
    AUDIO_SVC_RING_VA, BROKER_RING_VA, CAP_AUDIO_SVC_QUOTA, CAP_CRASH_SVC_QUOTA,
    CAP_DEV_SVC_QUOTA, CAP_DNS_SVC_QUOTA, CAP_FB_SVC_QUOTA,
    CAP_FS_SVC_QUOTA, CAP_HID_SVC_QUOTA, CAP_LOG_SVC_QUOTA, CAP_PTY_SVC_QUOTA,
    CAP_SESSION_SVC_QUOTA, CAP_SHELL_BROKER_QUOTA, CAP_SHELL_NET_QUOTA, CAP_SHELL_STORE_QUOTA,
    CAP_SHELL_TTY_QUOTA, CAP_TIME_SVC_QUOTA, CAP_USB_SVC_QUOTA, CAP_VAULT_SVC_QUOTA,
    CHILD_DOMAIN_QUOTA_BYTES, CRASH_SVC_RING_VA, DEV_SVC_RING_VA, DNS_SVC_RING_VA,
    FAIL_MARKER_MASK, FAIL_MARKER_PREFIX, FB_CLIENT_STAGING_VA, FB_SVC_RING_VA, FS_SVC_RING_VA,
    LOG_SVC_RING_VA, MAX_PCI_DEVICES, NET_SVC_RING_VA, PTY_SVC_RING_VA, RING_CREATE_FLAG_RESET,
    SESSION_SVC_RING_VA, SHELL_TELEMETRY_SCRATCH_VA, STORE_SVC_RING_VA, SUCCESS_MARKER_MASK,
    SUCCESS_MARKER_PREFIX, TIME_SVC_RING_VA, TTY_SVC_RING_VA, USB_SVC_RING_VA, VAULT_SVC_RING_VA,
    bump_ud, proportional_child_quota, submit_checked,
};

const VIRTIO_PCI_VENDOR: u16 = 0x1AF4;
const VIRTIO_GPU_PCI_DEVICE: u16 = 0x1050;
const XHCI_PCI_PACKED_CLASS: u64 = 0x000C_0330;
const HID_SVC_PROTOCOL: &str = "cairn.hid.v1";
const FB_SVC_MIN_QUOTA_BYTES: u64 = 48 * 1024 * 1024;

/// Transfers `client_ep_cap` to `usb-svc` via `OP_CAP_SEND` escrow on `usb_ep_cap` and
/// submits `usb_op::ATTACH_CLIENT` with `allowed_class_mask`, returning the direct client slot.
pub(crate) fn attach_usb_direct_client(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    usb_client: &mut UsbServiceClient,
    usb_ep_cap: CapId,
    client_ep_cap: CapId,
    allowed_class_mask: u32,
) -> Result<u32, i64> {
    let seq_token = bump_ud(next_ud);
    let send_cqe = submit_checked(
        sys,
        Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: usb_ep_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [
                client_ep_cap.raw() as u64,
                (cap_rights::READ | cap_rights::WRITE | cap_rights::MAP | cap_rights::GRANT) as u64,
                seq_token,
                0,
            ],
            ..Sqe::default()
        },
    )?;
    if send_cqe.result <= 0 {
        return Err(errno::ERR_INVAL);
    }
    let grant_id = send_cqe.result as u32;
    let ud = usb_client.rpc_mut().next_user_data();
    let res = usb_client.rpc_mut().submit_sqe(
        sys,
        Sqe {
            opcode: usb_op::ATTACH_CLIENT,
            cap_or_grant: grant_id,
            user_data: ud,
            args: [allowed_class_mask as u64, 0, seq_token, 0],
            ..Sqe::default()
        },
    );
    match res {
        Ok(cqe) if cqe.result >= 0 => Ok(cqe.result as u32),
        other => {
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CANCEL_GRANT,
                cap_or_grant: grant_id,
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            });
            Err(match other {
                Ok(cqe) => cqe.result,
                Err(e) => e,
            })
        }
    }
}

/// Detaches a direct client slot from `usb-svc` via `usb_op::DETACH_CLIENT`.
pub(crate) fn detach_usb_direct_client(
    sys: &mut SystemRing,
    usb_client: &mut UsbServiceClient,
    client_slot: u32,
) -> Result<(), i64> {
    let ud = usb_client.rpc_mut().next_user_data();
    let cqe = usb_client.rpc_mut().submit_sqe(
        sys,
        Sqe {
            opcode: usb_op::DETACH_CLIENT,
            user_data: ud,
            args: [client_slot as u64, 0, 0, 0],
            ..Sqe::default()
        },
    )?;
    if cqe.result < 0 {
        Err(cqe.result)
    } else {
        Ok(())
    }
}

// Kernel-assigned child peer ring VAs and bootstrap CSpace slots for IPC-paired domains.
const CHILD_PEER_PROD_VA: u64 = 0x0000_0000_0200_0000;
const CHILD_PEER_CONS_VA: u64 = 0x0000_0000_0200_1000;
const CHILD_PEER_SLAB_VA: u64 = 0x0000_0000_0300_0000;
const CHILD_PEER_DOORBELL_CAP: CapId = CapId::BOOTSTRAP_DOORBELL;
const CHILD_PEER_ENDPOINT_CAP: CapId = CapId::BOOTSTRAP_ENDPOINT;

/// Active capability-isolated GUI client domain managed in `run_gui_mode`.
struct GuiClientProc {
    slot: usize,
    dom_cap: CapId,
    dom_id: u32,
    quota_cap: CapId,
    endpoint_cap: CapId,
    audio_slot: Option<usize>,
    audio_ep_cap: Option<CapId>,
    close_grace_ticks: u8,
}

fn find_boot_node<'a>(nodes: &'a [BootNode], name: &str) -> Option<&'a BootNode> {
    for node in nodes {
        if node.name == name {
            return Some(node);
        }
        if let Some(found) = find_boot_node(&node.children, name) {
            return Some(found);
        }
    }
    None
}

impl InitShellHost {
    pub(super) fn find_archive_elf(&self, name: &str) -> Option<&'static [u8]> {
        if let Some(bytes) = self.archive.find(name) {
            return Some(bytes);
        }
        let stem = name.strip_suffix(".elf").unwrap_or(name);
        if let Some(bytes) = self.archive.find(stem) {
            return Some(bytes);
        }
        let with_ext = format!("{stem}.elf");
        self.archive.find(&with_ext)
    }

    /// Stage-1 (`initrd.tar`) + Stage-2 (`store-svc` / `cairn-store`) ELF loader.
    ///
    /// 1. Checks Stage-1 `initrd.tar` first (zero-copy `Cow::Borrowed`).
    /// 2. If not present in `initrd.tar` and `store-svc` or `cairn-store` is live:
    ///    queries scoped `(kind:"bin", name:<stem>)`, preferring `(owner:"sys", sealed:true)`,
    ///    then `(owner:"stone", sealed:true)`, then any matching `kind:bin` object, streams
    ///    bytes via `store_get_by_id_impl`, and verifies `\x7fELF`.
    pub(crate) fn load_elf_bytes(&mut self, name: &str) -> Option<Cow<'static, [u8]>> {
        if let Some(bytes) = self.find_archive_elf(name) {
            return Some(Cow::Borrowed(bytes));
        }
        if self.store_svc.is_none() && self.store.is_none() {
            return None;
        }
        let stem = name.strip_suffix(".elf").unwrap_or(name);
        if stem.is_empty() {
            return None;
        }
        if let Ok(objs) = self.store_query_impl(&[("kind", "bin"), ("name", stem)]) {
            let has_owner = |o: &cairn_sh::ShellStoreObj, want: &str| {
                o.tags.iter().any(|(k, v)| k == "owner" && v == want)
            };
            let chosen = objs
                .iter()
                .find(|o| o.sealed && has_owner(o, "sys"))
                .or_else(|| objs.iter().find(|o| o.sealed && has_owner(o, "stone")))
                .or_else(|| objs.first())
                .map(|o| o.id);
            if let Some(id) = chosen
                && let Ok(bytes) = self.store_get_by_id_impl(id)
                && bytes.starts_with(b"\x7fELF")
            {
                return Some(Cow::Owned(bytes));
            }
        }
        None
    }

    fn boot_tree_service_policy(
        &self,
        names: &[&str],
        default_policy: RestartPolicy,
    ) -> (RestartPolicy, u64) {
        let Some(bytes) = self.archive.find("boot.tree") else {
            return (default_policy, CHILD_DOMAIN_QUOTA_BYTES);
        };
        let Ok(src) = core::str::from_utf8(bytes) else {
            return (default_policy, CHILD_DOMAIN_QUOTA_BYTES);
        };
        let Ok(roots) = parse_boot_tree(src) else {
            return (default_policy, CHILD_DOMAIN_QUOTA_BYTES);
        };
        for &name in names {
            if let Some(node) = find_boot_node(&roots, name) {
                return (
                    RestartPolicy::from_str(&node.restart),
                    if node.quota_bytes > 0 {
                        node.quota_bytes.max(4 * 1024 * 1024)
                    } else {
                        CHILD_DOMAIN_QUOTA_BYTES
                    },
                );
            }
        }
        (default_policy, CHILD_DOMAIN_QUOTA_BYTES)
    }

    pub(super) fn register_core_broker_records(
        &mut self,
        broker_dom_id: u32,
        tty_dom_id: u32,
        store_dom_id: u32,
        net_dom_id: u32,
    ) {
        let vault_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "vault")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        let pty_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "pty")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        let usb_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "usb")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        let hid_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "hid")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        let fs_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "fs" || d.alias == "fs-svc")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        let time_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "time" || d.alias == "time-svc")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        let log_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "log" || d.alias == "log-svc")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        let session_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "session" || d.alias == "session-svc")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        let crash_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "crash" || d.alias == "crash-svc")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        let dns_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "dns" || d.alias == "dns-svc")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        let dev_dom_id = self
            .tracked
            .iter()
            .find(|d| d.alias == "dev" || d.alias == "dev-svc")
            .map(|d| d.domain_id)
            .unwrap_or(0);
        if let Some((broker, _, _)) = self.broker.as_mut() {
            let init_dom_id = self.boot.domain_id;
            let broker_ep_id = self.broker_ep.map(|(_, id)| id).unwrap_or(0);
            let tty_ep_id = self.tty_ep.map(|(_, id)| id).unwrap_or(0);
            let store_ep_id = self.store_ep.map(|(_, id)| id).unwrap_or(0);
            let fs_ep_id = self.fs_ep.map(|(_, id)| id).unwrap_or(0);
            let net_ep_id = self.net_ep.map(|(_, id)| id).unwrap_or(0);
            let vault_ep_id = self.vault_ep.map(|(_, id)| id).unwrap_or(0);
            let pty_ep_id = self.pty_ep.map(|(_, id)| id).unwrap_or(0);
            let usb_ep_id = self.usb_ep.map(|(_, id)| id).unwrap_or(0);
            let hid_ep_id = self.hid_ep.map(|(_, id)| id).unwrap_or(0);
            let time_ep_id = self.time_ep.map(|(_, id)| id).unwrap_or(0);
            let log_ep_id = self.log_ep.map(|(_, id)| id).unwrap_or(0);
            let session_ep_id = self.session_ep.map(|(_, id)| id).unwrap_or(0);
            let crash_ep_id = self.crash_ep.map(|(_, id)| id).unwrap_or(0);
            let dns_ep_id = self.dns_ep.map(|(_, id)| id).unwrap_or(0);
            let dev_ep_id = self.dev_ep.map(|(_, id)| id).unwrap_or(0);
            let records = [
                (
                    BrokerRecord::new(
                        "broker-svc",
                        "cairn.broker.v1",
                        broker_ep_id,
                        broker_dom_id,
                        TrustTier::System as u8,
                        1,
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "tty",
                        "cairn.tty.v1",
                        tty_ep_id,
                        tty_dom_id,
                        TrustTier::System as u8,
                        if tty_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "blk",
                        "cairn.blk.v1",
                        0,
                        init_dom_id,
                        TrustTier::System as u8,
                        1,
                    ),
                    TrustTier::System,
                ),
                (
                    BrokerRecord::new(
                        "ext4",
                        "cairn.fs.ext4.v1",
                        0,
                        init_dom_id,
                        TrustTier::System as u8,
                        1,
                    ),
                    TrustTier::System,
                ),
                (
                    BrokerRecord::new(
                        "fs",
                        FS_SVC_PROTOCOL,
                        if fs_dom_id != 0 { fs_ep_id } else { 0 },
                        fs_dom_id,
                        TrustTier::System as u8,
                        if fs_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "store",
                        "cairn.store.v1",
                        if store_dom_id != 0 { store_ep_id } else { 0 },
                        if store_dom_id != 0 {
                            store_dom_id
                        } else {
                            init_dom_id
                        },
                        TrustTier::System as u8,
                        1,
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "net",
                        "cairn.net.v1",
                        if net_dom_id != 0 { net_ep_id } else { 0 },
                        if net_dom_id != 0 {
                            net_dom_id
                        } else {
                            init_dom_id
                        },
                        TrustTier::System as u8,
                        1,
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "vault",
                        VAULT_SVC_PROTOCOL,
                        if vault_dom_id != 0 { vault_ep_id } else { 0 },
                        vault_dom_id,
                        TrustTier::System as u8,
                        if vault_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "pty",
                        PTY_SVC_PROTOCOL,
                        if pty_dom_id != 0 { pty_ep_id } else { 0 },
                        pty_dom_id,
                        TrustTier::System as u8,
                        if pty_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "usb",
                        USB_SVC_PROTOCOL,
                        if usb_dom_id != 0 { usb_ep_id } else { 0 },
                        usb_dom_id,
                        TrustTier::System as u8,
                        if usb_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::System,
                ),
                (
                    BrokerRecord::new(
                        "hid",
                        HID_SVC_PROTOCOL,
                        if hid_dom_id != 0 { hid_ep_id } else { 0 },
                        hid_dom_id,
                        TrustTier::System as u8,
                        if hid_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::System,
                ),
                (
                    BrokerRecord::new(
                        "time",
                        TIME_SVC_PROTOCOL,
                        if time_dom_id != 0 { time_ep_id } else { 0 },
                        time_dom_id,
                        TrustTier::System as u8,
                        if time_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "log",
                        LOG_SVC_PROTOCOL,
                        if log_dom_id != 0 { log_ep_id } else { 0 },
                        log_dom_id,
                        TrustTier::System as u8,
                        if log_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "session",
                        SESSION_SVC_PROTOCOL,
                        if session_dom_id != 0 { session_ep_id } else { 0 },
                        session_dom_id,
                        TrustTier::System as u8,
                        if session_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::System,
                ),
                (
                    BrokerRecord::new(
                        "crash",
                        CRASH_SVC_PROTOCOL,
                        if crash_dom_id != 0 { crash_ep_id } else { 0 },
                        crash_dom_id,
                        TrustTier::System as u8,
                        if crash_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::System,
                ),
                (
                    BrokerRecord::new(
                        "dns",
                        DNS_SVC_PROTOCOL,
                        if dns_dom_id != 0 { dns_ep_id } else { 0 },
                        dns_dom_id,
                        TrustTier::System as u8,
                        if dns_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "dev",
                        DEV_SVC_PROTOCOL,
                        if dev_dom_id != 0 { dev_ep_id } else { 0 },
                        dev_dom_id,
                        TrustTier::System as u8,
                        if dev_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::System,
                ),
            ];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            for (rec, max_client_tier) in &records {
                let _ = broker.register(sys, rec, init_dom_id, *max_client_tier);
            }
        }
    }

    pub(super) fn spawn_broker_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.find_archive_elf("broker-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, BROKER_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_SHELL_BROKER_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, BROKER_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_SHELL_BROKER_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            self.broker = Some((BrokerClient::new(prod, slab, db_cap), dom_cap, db_cap));
            self.broker_ep = Some((ep_cap, ep_id));
            Some((dom_cap, dom_id))
        } else {
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_SHELL_BROKER_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, BROKER_RING_VA);
            None
        }
    }

    pub(super) fn spawn_tty_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.find_archive_elf("tty-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_SHELL_TTY_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_SHELL_TTY_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut tty_client = TtyServiceClient::new(prod, slab, db_cap);
            let irq_ok = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                tty_client.attach_irq(sys).is_ok()
            };
            if irq_ok {
                self.tty = Some((tty_client, dom_cap, db_cap));
                self.tty_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = tty_client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_SHELL_TTY_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
        None
    }

    /// Reads declarative `net.conf` text from `store-svc` (or embedded `cairn-store` /
    /// `initrd.tar`), returning `None` if absent.
    pub(crate) fn load_net_conf_text(&mut self) -> Option<String> {
        if let Some((store_svc, _, _)) = self.store_svc.as_mut() {
            let mut conf_buf = alloc::vec![0u8; 4096];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if let Ok(n) = store_svc.get(sys, NET_CONF_STORE_NAME, &mut conf_buf)
                && let Ok(s) = core::str::from_utf8(&conf_buf[..n])
            {
                return Some(String::from(s));
            }
        }
        if let Some(store) = self.store.as_mut()
            && let Some(meta) = store.find_by_name(NET_CONF_STORE_NAME).cloned()
            && let Ok(bytes) = store.read_all(meta.id)
            && let Ok(s) = core::str::from_utf8(&bytes)
        {
            return Some(String::from(s));
        }
        if let Some(bytes) = self.archive.find(NET_CONF_STORE_NAME)
            && let Ok(s) = core::str::from_utf8(bytes)
        {
            return Some(String::from(s));
        }
        None
    }

    pub(crate) fn spawn_store_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.find_archive_elf("store-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, STORE_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_SHELL_STORE_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, STORE_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_SHELL_STORE_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = StoreServiceClient::new(prod, slab, db_cap);
            let ready = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.info(sys).is_ok()
            };
            if ready {
                if let Some(default_tree) = self.archive.find("boot.tree") {
                    let mut probe = [0u8; 16];
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    if client.get(sys, "boot.tree", &mut probe).is_err() {
                        let _ = client.put(
                            sys,
                            "boot.tree",
                            &[("tag", "config"), ("tag", "system")],
                            default_tree,
                        );
                    }
                }
                {
                    let mut probe = [0u8; 16];
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    if client.get(sys, NET_CONF_STORE_NAME, &mut probe).is_err() {
                        let default_net_conf: Cow<'static, [u8]> =
                            match self.archive.find(NET_CONF_STORE_NAME) {
                                Some(bytes) => Cow::Borrowed(bytes),
                                None => Cow::Owned(
                                    DeclarativeNetConfig::default().format_conf().into_bytes(),
                                ),
                            };
                        let _ = client.put(
                            sys,
                            NET_CONF_STORE_NAME,
                            &[
                                ("kind", NET_CONF_STORE_KIND),
                                ("role", NET_CONF_STORE_ROLE),
                                ("space", NET_CONF_STORE_SPACE),
                                ("schema", NET_CONF_STORE_SCHEMA),
                            ],
                            &default_net_conf,
                        );
                    }
                }
                self.store_svc = Some((client, dom_cap, db_cap));
                self.store_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_SHELL_STORE_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, STORE_SVC_RING_VA);
        None
    }

    pub(crate) fn spawn_fs_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("fs-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, FS_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_FS_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, FS_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_FS_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = FsServiceClient::new(prod, slab, db_cap);
            let root_cap_res = {
                let mut desc = [0u8; 512];
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client
                    .describe(sys, &mut desc)
                    .and_then(|_| client.mint_dir_cap(sys, "/", DirRights::ALL))
            };
            if let Ok(root_dir_cap) = root_cap_res {
                // Optionally apply any persisted `mounts.conf` stored in `store-svc`.
                if let Some((store_svc, _, _)) = self.store_svc.as_mut() {
                    let mut conf_buf = alloc::vec![0u8; 4096];
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    if let Ok(n) = store_svc.get(sys, "mounts.conf", &mut conf_buf)
                        && let Ok(conf_str) = core::str::from_utf8(&conf_buf[..n])
                    {
                        let _ = client.load_mounts_conf(sys, conf_str);
                    }
                }
                self.fs_svc = Some((client, dom_cap, db_cap, root_dir_cap));
                self.fs_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.sync(sys, 0);
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_FS_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, FS_SVC_RING_VA);
        None
    }

    pub(super) fn spawn_net_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("net-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, NET_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_SHELL_NET_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, NET_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_SHELL_NET_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = NetServiceClient::new(prod, slab, db_cap).with_endpoint(ep_cap);
            let link_up = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.info(sys).ok().is_some_and(|i| i.link_up != 0)
            };
            if link_up {
                if let Some(conf_text) = self.load_net_conf_text() {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    let _ = client.load_net_conf(sys, &conf_text);
                }
                self.net_svc = Some((client, dom_cap, db_cap));
                self.net_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_SHELL_NET_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, NET_SVC_RING_VA);
        None
    }

    pub(super) fn spawn_vault_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("vault-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, VAULT_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_VAULT_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, VAULT_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_VAULT_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = VaultClient::new(prod, slab, db_cap);
            let ready = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.status(sys).is_ok()
            };
            if ready {
                self.vault_svc = Some((client, dom_cap, db_cap));
                self.vault_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_VAULT_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, VAULT_SVC_RING_VA);
        None
    }

    pub(super) fn spawn_pty_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("pty-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, PTY_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_PTY_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, PTY_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_PTY_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = PtyClient::new(prod, slab, db_cap);
            let ready = {
                let mut desc = [0u8; 256];
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.describe(sys, &mut desc).is_ok()
            };
            if ready {
                self.pty_svc = Some((client, dom_cap, db_cap));
                self.pty_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_PTY_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, PTY_SVC_RING_VA);
        None
    }

    pub(crate) fn spawn_time_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("time-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, TIME_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_TIME_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TIME_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_TIME_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = TimeServiceClient::new(prod, slab, db_cap);
            let ready = {
                let mut desc = [0u8; 256];
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.describe(sys, &mut desc).is_ok()
            };
            if ready {
                if let Some(conf_text) = self.load_net_conf_text()
                    && let Ok(cfg) = DeclarativeNetConfig::parse(&conf_text)
                {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    let _ = client.set_sntp_host(sys, &cfg.sntp_host);
                }
                self.time_svc = Some((client, dom_cap, db_cap));
                self.time_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_TIME_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, TIME_SVC_RING_VA);
        None
    }

    pub(crate) fn spawn_log_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("log-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, LOG_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_LOG_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, LOG_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_LOG_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = LogServiceClient::new(prod, slab, db_cap);
            let ready = {
                let mut desc = [0u8; 256];
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.describe(sys, &mut desc).is_ok()
            };
            if ready {
                self.log_svc = Some((client, dom_cap, db_cap));
                self.log_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_LOG_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, LOG_SVC_RING_VA);
        None
    }

    pub(crate) fn spawn_session_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("session-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, SESSION_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_SESSION_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, SESSION_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_SESSION_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = SessionServiceClient::new(prod, slab, db_cap);
            let ready = {
                let mut desc = [0u8; 256];
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.describe(sys, &mut desc).is_ok()
            };
            if ready {
                self.session_svc = Some((client, dom_cap, db_cap));
                self.session_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_SESSION_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, SESSION_SVC_RING_VA);
        None
    }

    pub(crate) fn spawn_crash_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("crash-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, CRASH_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_CRASH_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, CRASH_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_CRASH_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = CrashServiceClient::new(prod, slab, db_cap);
            let ready = {
                let mut desc = [0u8; 256];
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.describe(sys, &mut desc).is_ok()
            };
            if ready {
                self.crash_svc = Some((client, dom_cap, db_cap));
                self.crash_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_CRASH_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, CRASH_SVC_RING_VA);
        None
    }

    pub(crate) fn spawn_dns_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("dns-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, DNS_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_DNS_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, DNS_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_DNS_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = DnsServiceClient::new(prod, slab, db_cap);
            let ready = {
                let mut desc = [0u8; 256];
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.describe(sys, &mut desc).is_ok()
            };
            if ready {
                self.dns_svc = Some((client, dom_cap, db_cap));
                self.dns_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_DNS_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, DNS_SVC_RING_VA);
        None
    }

    pub(crate) fn spawn_dev_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("dev-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, DEV_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_DEV_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, DEV_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_DEV_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = DevServiceClient::new(prod, slab, db_cap);
            let ready = {
                let mut desc = [0u8; 256];
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.describe(sys, &mut desc).is_ok()
            };
            if ready {
                self.dev_svc = Some((client, dom_cap, db_cap));
                self.dev_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_DEV_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, DEV_SVC_RING_VA);
        None
    }

    fn has_xhci_pci(&mut self) -> bool {
        for dev_idx in 0..MAX_PCI_DEVICES {
            let ud = self.alloc_ud();
            let Ok(cqe) = self.submit(sqe_pci_enum_info(dev_idx, pci_query::IDENTITY, 0, ud))
            else {
                break;
            };
            if (cqe.aux64 & 0x00FF_FFFF) == XHCI_PCI_PACKED_CLASS {
                return true;
            }
        }
        false
    }

    pub(super) fn spawn_usb_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("usb-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, USB_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_USB_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, USB_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_USB_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = UsbServiceClient::new(prod, slab, db_cap);
            let ready = {
                let mut desc = [0u8; 512];
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.describe(sys, &mut desc).is_ok()
            };
            if ready {
                self.usb_svc = Some((client, dom_cap, db_cap));
                self.usb_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_USB_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, USB_SVC_RING_VA);
        None
    }

    pub(super) fn spawn_hid_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("hid-svc")?;
        let (usb_ep_cap, _) = self.usb_ep?;
        if self.usb_svc.is_none() {
            return None;
        }
        let (hid_ep_cap, hid_ep_id) = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_endpoint(sys, &mut self.next_ud).ok()?
        };

        let client_slot = {
            let Some((usb_client, _, _)) = self.usb_svc.as_mut() else {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(hid_ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
                return None;
            };
            let sys = self.sys.as_mut().expect("SystemRing missing");
            match attach_usb_direct_client(
                sys,
                &mut self.next_ud,
                usb_client,
                usb_ep_cap,
                hid_ep_cap,
                USB_CLASS_MASK_HID,
            ) {
                Ok(slot) => slot,
                Err(_) => {
                    let ud_ep = self.alloc_ud();
                    let _ =
                        self.submit(sqe_cap_revoke(hid_ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
                    return None;
                }
            }
        };

        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_HID_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            if let Some((usb_client, _, _)) = self.usb_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = detach_usb_direct_client(sys, usb_client, client_slot);
            }
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(hid_ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            return None;
        }

        let cfg = SpawnConfig {
            quota_cap: CAP_HID_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: hid_ep_cap,
            role: spawn_role::IPC_PRODUCER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            self.hid_svc = Some((dom_cap, hid_ep_cap, client_slot));
            self.hid_ep = Some((hid_ep_cap, hid_ep_id));
            return Some((dom_cap, dom_id));
        }

        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_HID_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        if let Some((usb_client, _, _)) = self.usb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = detach_usb_direct_client(sys, usb_client, client_slot);
        }
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(hid_ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        None
    }

    fn has_hda_pci(&mut self) -> bool {
        for dev_idx in 0..MAX_PCI_DEVICES {
            let ud = self.alloc_ud();
            let Ok(cqe) = self.submit(sqe_pci_enum_info(dev_idx, pci_query::IDENTITY, 0, ud))
            else {
                break;
            };
            let base_class = ((cqe.aux64 >> 16) & 0xFF) as u8;
            let sub_class = ((cqe.aux64 >> 8) & 0xFF) as u8;
            if is_hda_pci_class(base_class, sub_class) {
                return true;
            }
        }
        false
    }

    pub(crate) fn spawn_audio_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("audio-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring(sys, &mut self.next_ud, AUDIO_SVC_RING_VA)
        };
        let (prod, slab, db_cap, ep_cap, ep_id) = attach_res.ok()?;
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_AUDIO_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, AUDIO_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_AUDIO_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = AudioServiceClient::new_with_endpoint(prod, slab, db_cap, ep_cap);
            let ready = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.info(sys).is_ok()
            };
            if ready {
                self.audio_svc = Some((client, dom_cap, db_cap));
                self.audio_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_AUDIO_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, AUDIO_SVC_RING_VA);
        None
    }

    pub(crate) fn start_audio_svc_if_present(&mut self) -> bool {
        if self.audio_svc.is_some() {
            return true;
        }
        if !self.has_hda_pci() {
            return false;
        }
        let (policy, parsed_quota) =
            self.boot_tree_service_policy(&["audio", "audio-svc"], RestartPolicy::OnFault);
        let quota_bytes = parsed_quota.max(8 * 1024 * 1024);
        if let Some((dom_cap, dom_id)) = self.spawn_audio_svc_instance(quota_bytes) {
            self.tracked.push(TrackedDomain {
                alias: String::from("audio"),
                cap_id: dom_cap,
                domain_id: dom_id,
                trust_tier: TrustTier::System,
                quota_cap: Some(CAP_AUDIO_SVC_QUOTA),
                launch_env: Vec::new(),
                elf_name: Some(String::from("audio-svc")),
                quota_bytes,
                restart_policy: policy,
                restarts: 0,
                max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                lifecycle_mailbox_va: 0,
                doorbell_cap: None,
            });
            let audio_ep_id = self.audio_ep.map(|(_, id)| id).unwrap_or(0);
            if let Some((broker, _, _)) = self.broker.as_mut() {
                let init_dom_id = self.boot.domain_id;
                let rec = BrokerRecord::new(
                    "audio",
                    AUDIO_SVC_PROTOCOL,
                    audio_ep_id,
                    dom_id,
                    TrustTier::System as u8,
                    1,
                );
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = broker.register(sys, &rec, init_dom_id, TrustTier::User);
            }
            return true;
        }
        false
    }

    fn has_virtio_gpu_pci(&mut self) -> bool {
        for dev_idx in 0..MAX_PCI_DEVICES {
            let ud = self.alloc_ud();
            let Ok(cqe) = self.submit(sqe_pci_enum_info(dev_idx, pci_query::IDENTITY, 0, ud))
            else {
                break;
            };
            let packed_vd = cqe.result as u64;
            let vendor_id = ((packed_vd >> 16) & 0xFFFF) as u16;
            let device_id = (packed_vd & 0xFFFF) as u16;
            if vendor_id == VIRTIO_PCI_VENDOR && device_id == VIRTIO_GPU_PCI_DEVICE {
                return true;
            }
        }
        false
    }

    pub(super) fn spawn_fb_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.load_elf_bytes("fb-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring_full(
                sys,
                &mut self.next_ud,
                FB_SVC_RING_VA,
                RING_CREATE_FLAG_RESET,
            )
        };
        let (prod, slab, db_cap, ep_cap, ep_id, ring_len) = attach_res.ok()?;
        let meta = FbChannelMeta {
            ring_len,
            slab_slot: slab.slab_slot(),
            slab_gen: slab.slab_gen(),
            slab_slot_size: slab.slot_size(),
            slab_slot_count: slab.slot_count(),
        };
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                CAP_FB_SVC_QUOTA,
                ud_qs,
            ))
            .is_err()
        {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, FB_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_FB_SVC_QUOTA,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = FbServiceClient::new(prod, slab, db_cap).with_endpoint(ep_cap);
            let ready = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.info(sys).is_ok()
            };
            if ready {
                self.fb_svc = Some((client, dom_cap, db_cap, meta));
                self.fb_ep = Some((ep_cap, ep_id));
                return Some((dom_cap, dom_id));
            }
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        }
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            CAP_FB_SVC_QUOTA,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, FB_SVC_RING_VA);
        None
    }

    /// Probes PCIe ECAM for a VirtIO-GPU 2D device (`1af4:1050`) and spawns `fb-svc`
    /// (`cairn.fb.v1`) if present. Skips immediately with zero overhead on headless systems.
    pub(crate) fn start_fb_svc_if_present(&mut self) -> bool {
        if self.fb_svc.is_some() {
            return true;
        }
        if !self.has_virtio_gpu_pci() {
            return false;
        }
        let (policy, parsed_quota) =
            self.boot_tree_service_policy(&["fb", "fb-svc"], RestartPolicy::OnFault);
        let quota_bytes = parsed_quota.max(FB_SVC_MIN_QUOTA_BYTES);
        if let Some((dom_cap, dom_id)) = self.spawn_fb_svc_instance(quota_bytes) {
            self.tracked.push(TrackedDomain {
                alias: String::from("fb"),
                cap_id: dom_cap,
                domain_id: dom_id,
                trust_tier: TrustTier::System,
                quota_cap: Some(CAP_FB_SVC_QUOTA),
                launch_env: Vec::new(),
                elf_name: Some(String::from("fb-svc")),
                quota_bytes,
                restart_policy: policy,
                restarts: 0,
                max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                lifecycle_mailbox_va: 0,
                doorbell_cap: None,
            });
            let fb_ep_id = self.fb_ep.map(|(_, id)| id).unwrap_or(0);
            if let Some((broker, _, _)) = self.broker.as_mut() {
                let init_dom_id = self.boot.domain_id;
                let rec = BrokerRecord::new(
                    "fb",
                    FB_SVC_PROTOCOL,
                    fb_ep_id,
                    dom_id,
                    TrustTier::System as u8,
                    1,
                );
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = broker.register(sys, &rec, init_dom_id, TrustTier::User);
            }
            return true;
        }
        false
    }

    /// Spawns one capability-isolated GUI client domain (`term`, `top --gui`, or `clock --gui`) in
    /// multi-client slot `slot` (`0..MAX_FB_CLIENTS`) with its own `CapEndpoint`, `BufferSlab`,
    /// `Doorbell`, and `MemoryQuota`, wiring the consumer end into `fb-svc`.
    fn spawn_gui_client(
        &mut self,
        slot: usize,
        app_kind: u32,
        term_seq: &mut u32,
    ) -> Option<GuiClientProc> {
        if slot >= MAX_FB_CLIENTS {
            return None;
        }
        let (elf_name, tier, title_owned, args_vec, quota_override): (
            &str,
            TrustTier,
            String,
            Vec<String>,
            Option<u64>,
        ) = match app_kind {
            fb_spawn_app::TERM => {
                *term_seq = term_seq.wrapping_add(1);
                let title = if *term_seq == 1 {
                    String::from("Cairn Terminal")
                } else {
                    format!("Cairn Terminal #{}", *term_seq)
                };
                let args = alloc::vec![String::from("--title"), title.clone()];
                ("term", TrustTier::User, title, args, None)
            }
            fb_spawn_app::MONITOR => (
                "top",
                TrustTier::System,
                String::from("Cairn System Monitor"),
                alloc::vec![String::from("--gui")],
                None,
            ),
            fb_spawn_app::CLOCK => (
                "clock",
                TrustTier::User,
                String::from("Cairn Clock"),
                alloc::vec![String::from("--gui")],
                Some(4 * 1024 * 1024),
            ),
            fb_spawn_app::TRACKER => (
                "tracker",
                TrustTier::User,
                String::from("Cairn Tracker"),
                alloc::vec![String::from("--gui")],
                Some(8 * 1024 * 1024),
            ),
            _ => return None,
        };
        let _ = title_owned;
        let elf_bytes = self.load_elf_bytes(elf_name)?;

        // 1. Create the client's dedicated CapEndpoint + ring pair and stage LaunchBlock into slab slot 15.
        let stage_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring_full(
                sys,
                &mut self.next_ud,
                FB_CLIENT_STAGING_VA,
                RING_CREATE_FLAG_RESET,
            )
        };
        let (_, mut stage_slab, stage_db_cap, client_ep_cap, _client_ep_id, ring_len) =
            stage_res.ok()?;

        // Optional direct audio-svc channel (attenuated to PLAY-only) for audio GUI apps.
        let mut audio_slot_attached: Option<usize> = None;
        let mut audio_ep_cap_owned: Option<CapId> = None;
        let mut audio_grant_id: i64 = 0;
        let mut audio_seq_token: i64 = 0;
        if app_kind == fb_spawn_app::TRACKER && self.audio_svc.is_some() {
            let audio_slot = slot % cairn_svc::audio::MAX_AUDIO_CLIENTS;
            let ep_ud = self.alloc_ud();
            if let Ok(ep_cqe) = self.submit(cairn_abi::Sqe {
                opcode: opcode::OP_ENDPOINT_CREATE,
                user_data: ep_ud,
                ..cairn_abi::Sqe::default()
            }) && ep_cqe.result >= 0
            {
                let aep = CapId(ep_cqe.result as u32);
                let attached = if let Some((audio_svc, _, _)) = self.audio_svc.as_mut() {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    audio_svc
                        .attach_client(sys, audio_slot, aep, cairn_svc::audio::audio_rights::PLAY)
                        .is_ok()
                } else {
                    false
                };
                if attached {
                    let seq_tok = self.alloc_ud();
                    let send_ud = self.alloc_ud();
                    let rights = (cairn_abi::cap_rights::READ
                        | cairn_abi::cap_rights::WRITE
                        | cairn_abi::cap_rights::MAP
                        | cairn_abi::cap_rights::GRANT) as u64;
                    if let Ok(scqe) = self.submit(cairn_abi::Sqe {
                        opcode: opcode::OP_CAP_SEND,
                        cap_or_grant: client_ep_cap.raw(),
                        user_data: send_ud,
                        args: [aep.raw() as u64, rights, seq_tok, 0],
                        ..cairn_abi::Sqe::default()
                    }) && scqe.result > 0
                    {
                        audio_slot_attached = Some(audio_slot);
                        audio_ep_cap_owned = Some(aep);
                        audio_grant_id = scqe.result;
                        audio_seq_token = seq_tok as i64;
                    } else {
                        if let Some((audio_svc, _, _)) = self.audio_svc.as_mut() {
                            let sys = self.sys.as_mut().expect("SystemRing missing");
                            let _ = audio_svc.detach_client(sys, audio_slot);
                        }
                        let ud_r = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(aep, sqe_flags::FORCE_CASCADE, ud_r));
                    }
                } else {
                    let ud_r = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(aep, sqe_flags::FORCE_CASCADE, ud_r));
                }
            }
        }

        let props = [
            LaunchProp {
                key: "FB_PROD_VA",
                value: LaunchPropValue::Int(CHILD_PEER_PROD_VA as i64),
            },
            LaunchProp {
                key: "FB_CONS_VA",
                value: LaunchPropValue::Int(CHILD_PEER_CONS_VA as i64),
            },
            LaunchProp {
                key: "FB_SQ_VA",
                value: LaunchPropValue::Int((CHILD_PEER_PROD_VA + 64) as i64),
            },
            LaunchProp {
                key: "FB_CQ_VA",
                value: LaunchPropValue::Int((CHILD_PEER_CONS_VA + 64) as i64),
            },
            LaunchProp {
                key: "FB_RING_LEN",
                value: LaunchPropValue::Int(ring_len as i64),
            },
            LaunchProp {
                key: "FB_SLAB_VA",
                value: LaunchPropValue::Int(CHILD_PEER_SLAB_VA as i64),
            },
            LaunchProp {
                key: "FB_SLAB_SLOT",
                value: LaunchPropValue::Int(stage_slab.slab_slot() as i64),
            },
            LaunchProp {
                key: "FB_SLAB_GEN",
                value: LaunchPropValue::Int(stage_slab.slab_gen() as i64),
            },
            LaunchProp {
                key: "FB_SLAB_SLOT_SIZE",
                value: LaunchPropValue::Int(stage_slab.slot_size() as i64),
            },
            LaunchProp {
                key: "FB_SLAB_SLOT_COUNT",
                value: LaunchPropValue::Int(stage_slab.slot_count() as i64),
            },
            LaunchProp {
                key: "FB_DOORBELL_CAP",
                value: LaunchPropValue::Cap(CHILD_PEER_DOORBELL_CAP),
            },
            LaunchProp {
                key: "FB_ENDPOINT_CAP",
                value: LaunchPropValue::Cap(CHILD_PEER_ENDPOINT_CAP),
            },
            LaunchProp {
                key: "AUDIO_GRANT_ID",
                value: LaunchPropValue::Int(audio_grant_id),
            },
            LaunchProp {
                key: "AUDIO_SEQ_TOKEN",
                value: LaunchPropValue::Int(audio_seq_token),
            },
        ];

        let arg_refs: Vec<&str> = args_vec.iter().map(String::as_str).collect();
        let slab_slot_size = stage_slab.slot_size();
        let encoded_ok = stage_slab
            .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, slab_slot_size)
            .is_some_and(|dst| {
                encode_launch_block_with_props(
                    dst,
                    LAUNCH_FLAG_INTERACTIVE,
                    &arg_refs,
                    &[],
                    &props,
                )
                .is_ok()
            });

        // Release init's temporary staging mapping (PeerRingPair frames & slot 15 stay intact).
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(stage_db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, FB_CLIENT_STAGING_VA);
        }
        if !encoded_ok {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                client_ep_cap,
                sqe_flags::FORCE_CASCADE,
                ud_ep,
            ));
            return None;
        }

        // 2. Grant `client_ep_cap` to `fb-svc` and attach it as the consumer end via the supervisor control ring.
        let attached_ok = if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            fb_svc.attach_client(sys, slot, client_ep_cap, tier).is_ok()
        } else {
            false
        };
        if !attached_ok {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                client_ep_cap,
                sqe_flags::FORCE_CASCADE,
                ud_ep,
            ));
            return None;
        }

        // 3. Allocate a dedicated MemoryQuota and spawn the isolated GUI app as IPC_PRODUCER.
        let Ok(quota_cap) = self.alloc_shell_quota_slot() else {
            if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = fb_svc.detach_client(sys, slot);
            }
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                client_ep_cap,
                sqe_flags::FORCE_CASCADE,
                ud_ep,
            ));
            return None;
        };
        let quota_bytes =
            quota_override.unwrap_or_else(|| proportional_child_quota(self.sys_info().total_frames));
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                quota_cap,
                ud_qs,
            ))
            .is_err()
        {
            if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = fb_svc.detach_client(sys, slot);
            }
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                client_ep_cap,
                sqe_flags::FORCE_CASCADE,
                ud_ep,
            ));
            return None;
        }

        let cfg = SpawnConfig {
            quota_cap,
            trust_tier: tier,
            endpoint_cap: client_ep_cap,
            role: spawn_role::IPC_PRODUCER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, &elf_bytes, cfg, &mut self.next_ud)
        };
        let Ok((dom_cap, dom_id)) = spawn_res else {
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(quota_cap, sqe_flags::FORCE_CASCADE, ud_q));
            if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = fb_svc.detach_client(sys, slot);
            }
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                client_ep_cap,
                sqe_flags::FORCE_CASCADE,
                ud_ep,
            ));
            return None;
        };

        let alias = self.unique_alias(None, elf_name, dom_id);
        self.tracked.push(TrackedDomain {
            alias,
            cap_id: dom_cap,
            domain_id: dom_id,
            trust_tier: tier,
            quota_cap: Some(quota_cap),
            launch_env: Vec::new(),
            elf_name: Some(String::from(elf_name)),
            quota_bytes,
            restart_policy: RestartPolicy::Never,
            restarts: 0,
            max_restarts: 0,
            lifecycle_mailbox_va: 0,
            doorbell_cap: None,
        });

        Some(GuiClientProc {
            slot,
            dom_cap,
            dom_id,
            quota_cap,
            endpoint_cap: client_ep_cap,
            audio_slot: audio_slot_attached,
            audio_ep_cap: audio_ep_cap_owned,
            close_grace_ticks: 0,
        })
    }

    /// Resolves a generic named GUI launch request (`fb_spawn_app::BY_NAME`) dynamically from
    /// `cairn-store` / initrd so `term` never needs a hardcoded list of GUI applications.
    fn spawn_gui_client_by_name(
        &mut self,
        slot: usize,
        raw_name: &str,
        term_seq: &mut u32,
    ) -> Option<(GuiClientProc, String)> {
        let name = raw_name.trim();
        if name.is_empty() {
            return None;
        }
        // Standard shortcuts map to built-in app descriptors, while ANY other binary in
        // `cairn-store` / initrd (e.g. tagged `ui=gui`) spawns dynamically as a tiled window!
        match name {
            "term" => return self.spawn_gui_client(slot, fb_spawn_app::TERM, term_seq).map(|p| (p, String::from("term"))),
            "top" | "monitor" => {
                return self
                    .spawn_gui_client(slot, fb_spawn_app::MONITOR, term_seq)
                    .map(|p| (p, String::from("top --gui")));
            }
            "clock" => {
                return self
                    .spawn_gui_client(slot, fb_spawn_app::CLOCK, term_seq)
                    .map(|p| (p, String::from("clock --gui")));
            }
            "tracker" => {
                return self
                    .spawn_gui_client(slot, fb_spawn_app::TRACKER, term_seq)
                    .map(|p| (p, String::from("tracker")));
            }
            _ => {}
        }
        // Dynamic lookup: load any ELF from cairn-store / initrd and spawn as a User GUI window.
        let elf_bytes = self.load_elf_bytes(name)?;
        self.spawn_gui_elf_dynamic(slot, name, &elf_bytes, TrustTier::User, &["--gui"], true)
            .map(|p| (p, String::from(name)))
    }

    /// Spawns an arbitrary GUI ELF binary dynamically in `fb-svc` slot `slot`, optionally
    /// attaching a PLAY-only `audio-svc` direct channel when `want_audio` is true.
    fn spawn_gui_elf_dynamic(
        &mut self,
        slot: usize,
        elf_name: &str,
        elf_bytes: &[u8],
        tier: TrustTier,
        args: &[&str],
        want_audio: bool,
    ) -> Option<GuiClientProc> {
        if slot >= MAX_FB_CLIENTS {
            return None;
        }
        let stage_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring_full(
                sys,
                &mut self.next_ud,
                FB_CLIENT_STAGING_VA,
                RING_CREATE_FLAG_RESET,
            )
        };
        let (_, mut stage_slab, stage_db_cap, client_ep_cap, _client_ep_id, ring_len) =
            stage_res.ok()?;

        let mut audio_slot_attached: Option<usize> = None;
        let mut audio_ep_cap_owned: Option<CapId> = None;
        let mut audio_grant_id: i64 = 0;
        let mut audio_seq_token: i64 = 0;
        if want_audio && self.audio_svc.is_some() {
            let audio_slot = slot % cairn_svc::audio::MAX_AUDIO_CLIENTS;
            let ep_ud = self.alloc_ud();
            if let Ok(ep_cqe) = self.submit(cairn_abi::Sqe {
                opcode: opcode::OP_ENDPOINT_CREATE,
                user_data: ep_ud,
                ..cairn_abi::Sqe::default()
            }) && ep_cqe.result >= 0
            {
                let aep = CapId(ep_cqe.result as u32);
                let attached = if let Some((audio_svc, _, _)) = self.audio_svc.as_mut() {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    audio_svc
                        .attach_client(sys, audio_slot, aep, cairn_svc::audio::audio_rights::PLAY)
                        .is_ok()
                } else {
                    false
                };
                if attached {
                    let seq_tok = self.alloc_ud();
                    let send_ud = self.alloc_ud();
                    let rights = (cairn_abi::cap_rights::READ
                        | cairn_abi::cap_rights::WRITE
                        | cairn_abi::cap_rights::MAP
                        | cairn_abi::cap_rights::GRANT) as u64;
                    if let Ok(scqe) = self.submit(cairn_abi::Sqe {
                        opcode: opcode::OP_CAP_SEND,
                        cap_or_grant: client_ep_cap.raw(),
                        user_data: send_ud,
                        args: [aep.raw() as u64, rights, seq_tok, 0],
                        ..cairn_abi::Sqe::default()
                    }) && scqe.result > 0
                    {
                        audio_slot_attached = Some(audio_slot);
                        audio_ep_cap_owned = Some(aep);
                        audio_grant_id = scqe.result;
                        audio_seq_token = seq_tok as i64;
                    } else {
                        if let Some((audio_svc, _, _)) = self.audio_svc.as_mut() {
                            let sys = self.sys.as_mut().expect("SystemRing missing");
                            let _ = audio_svc.detach_client(sys, audio_slot);
                        }
                        let ud_r = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(aep, sqe_flags::FORCE_CASCADE, ud_r));
                    }
                } else {
                    let ud_r = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(aep, sqe_flags::FORCE_CASCADE, ud_r));
                }
            }
        }

        let props = [
            LaunchProp { key: "FB_PROD_VA", value: LaunchPropValue::Int(CHILD_PEER_PROD_VA as i64) },
            LaunchProp { key: "FB_CONS_VA", value: LaunchPropValue::Int(CHILD_PEER_CONS_VA as i64) },
            LaunchProp { key: "FB_SQ_VA", value: LaunchPropValue::Int((CHILD_PEER_PROD_VA + 64) as i64) },
            LaunchProp { key: "FB_CQ_VA", value: LaunchPropValue::Int((CHILD_PEER_CONS_VA + 64) as i64) },
            LaunchProp { key: "FB_RING_LEN", value: LaunchPropValue::Int(ring_len as i64) },
            LaunchProp { key: "FB_SLAB_VA", value: LaunchPropValue::Int(CHILD_PEER_SLAB_VA as i64) },
            LaunchProp { key: "FB_SLAB_SLOT", value: LaunchPropValue::Int(stage_slab.slab_slot() as i64) },
            LaunchProp { key: "FB_SLAB_GEN", value: LaunchPropValue::Int(stage_slab.slab_gen() as i64) },
            LaunchProp { key: "FB_SLAB_SLOT_SIZE", value: LaunchPropValue::Int(stage_slab.slot_size() as i64) },
            LaunchProp { key: "FB_SLAB_SLOT_COUNT", value: LaunchPropValue::Int(stage_slab.slot_count() as i64) },
            LaunchProp { key: "FB_DOORBELL_CAP", value: LaunchPropValue::Cap(CHILD_PEER_DOORBELL_CAP) },
            LaunchProp { key: "FB_ENDPOINT_CAP", value: LaunchPropValue::Cap(CHILD_PEER_ENDPOINT_CAP) },
            LaunchProp { key: "AUDIO_GRANT_ID", value: LaunchPropValue::Int(audio_grant_id) },
            LaunchProp { key: "AUDIO_SEQ_TOKEN", value: LaunchPropValue::Int(audio_seq_token) },
        ];
        let slab_slot_size = stage_slab.slot_size();
        let encoded_ok = stage_slab
            .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, slab_slot_size)
            .is_some_and(|dst| {
                encode_launch_block_with_props(dst, LAUNCH_FLAG_INTERACTIVE, args, &[], &props)
                    .is_ok()
            });

        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(stage_db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, FB_CLIENT_STAGING_VA);
        }
        if !encoded_ok {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(client_ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            return None;
        }
        let attached_ok = if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            fb_svc.attach_client(sys, slot, client_ep_cap, tier).is_ok()
        } else {
            false
        };
        if !attached_ok {
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(client_ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            return None;
        }
        let Ok(quota_cap) = self.alloc_shell_quota_slot() else {
            return None;
        };
        let quota_bytes = proportional_child_quota(self.sys_info().total_frames);
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(CapId::SELF_QUOTA, quota_bytes, quota_cap, ud_qs))
            .is_err()
        {
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap,
            trust_tier: tier,
            endpoint_cap: client_ep_cap,
            role: spawn_role::IPC_PRODUCER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        let Ok((dom_cap, dom_id)) = spawn_res else {
            return None;
        };
        let alias = self.unique_alias(None, elf_name, dom_id);
        self.tracked.push(TrackedDomain {
            alias,
            cap_id: dom_cap,
            domain_id: dom_id,
            trust_tier: tier,
            quota_cap: Some(quota_cap),
            launch_env: Vec::new(),
            elf_name: Some(String::from(elf_name)),
            quota_bytes,
            restart_policy: RestartPolicy::Never,
            restarts: 0,
            max_restarts: 0,
            lifecycle_mailbox_va: 0,
            doorbell_cap: None,
        });
        Some(GuiClientProc {
            slot,
            dom_cap,
            dom_id,
            quota_cap,
            endpoint_cap: client_ep_cap,
            audio_slot: audio_slot_attached,
            audio_ep_cap: audio_ep_cap_owned,
            close_grace_ticks: 0,
        })
    }

    /// Ensures the signature Cairn OS boot jingle (`cairn-boot-jingle`) exists in `cairn-store`
    /// as a standard RIFF/WAVE object (creating & persisting it on first boot so users can
    /// inspect, replay, or customize it) and plays it over `audio-svc` when the desktop loads!
    fn ensure_and_play_boot_jingle(&mut self) {
        if self.audio_svc.is_none() {
            return;
        }
        const JINGLE_NAME: &str = "cairn-boot-jingle";
        let wav_bytes = match self.store_get(JINGLE_NAME) {
            Ok(bytes) if !bytes.is_empty() => bytes,
            _ => {
                let pcm = cairn_audio::generate_boot_jingle_s16();
                let wav = cairn_audio::encode_wav_s16(48_000, 2, &pcm);
                let _ = self.store_put(
                    JINGLE_NAME,
                    &[
                        ("kind", "audio"),
                        ("format", "wav"),
                        ("role", "boot-jingle"),
                    ],
                    &wav,
                );
                wav
            }
        };
        let Ok(parsed) = cairn_audio::parse_wav(&wav_bytes) else {
            return;
        };
        if let Some((audio, _, _)) = self.audio_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if let Ok(sid) = audio.open_stream(
                sys,
                cairn_audio::AudioStreamDir::Playback,
                parsed.format,
                85,
                JINGLE_NAME,
                cairn_svc::audio::audio_rights::PLAY,
            ) {
                let _ = audio.write_stream(sys, sid, parsed.pcm_bytes);
            }
        }
    }

    /// Cleanly tears down an exited or closed GUI client domain and frees its `fb-svc` & `audio-svc` slots.
    fn teardown_gui_client(&mut self, proc: GuiClientProc) {
        if let Some(aslot) = proc.audio_slot
            && let Some((audio_svc, _, _)) = self.audio_svc.as_mut()
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = audio_svc.detach_client(sys, aslot);
        }
        if let Some(aep) = proc.audio_ep_cap {
            let ud_aep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(aep, sqe_flags::FORCE_CASCADE, ud_aep));
        }
        if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fb_svc.detach_client(sys, proc.slot);
        }
        self.tracked.retain(|d| d.cap_id != proc.dom_cap);
        let ud_d = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(proc.dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
        let ud_ep = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            proc.endpoint_cap,
            sqe_flags::FORCE_CASCADE,
            ud_ep,
        ));
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            proc.quota_cap,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
    }

    /// Snapshots Ring-0 telemetry for all supervisor-tracked domains and publishes it to
    /// `fb-svc` via [`fb_op::PUBLISH_DOMAINS`] for authorized `System`-tier monitors (`top --gui`).
    fn publish_gui_domains(&mut self) {
        if self.fb_svc.is_none() {
            return;
        }
        let mut records = Vec::with_capacity(self.tracked.len().min(48));
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            for d in self.tracked.iter().take(48) {
                let state =
                    match submit_checked(sys, sqe_inspect_domain(d.cap_id, bump_ud(&mut self.next_ud)))
                    {
                        Ok(cqe) => cqe.result.clamp(0, 255) as u8,
                        Err(_) => domain_state::EXITED as u8,
                    };
                let mut ring_enters = 0u64;
                let mut sqes_processed = 0u64;
                let mut faults_total = 0u64;
                let mut quota_used = 0u64;
                let mut quota_limit = 0u64;
                let mut tap_active = false;
                if submit_checked(
                    sys,
                    sqe_telemetry_map(
                        d.cap_id,
                        SHELL_TELEMETRY_SCRATCH_VA,
                        bump_ud(&mut self.next_ud),
                    ),
                )
                .is_ok()
                {
                    let telem =
                        unsafe { &*(SHELL_TELEMETRY_SCRATCH_VA as *const DomainTelemetry) };
                    ring_enters = telem.ring_enters.load(Ordering::Acquire);
                    sqes_processed = telem.sqes_processed.load(Ordering::Acquire);
                    faults_total = telem
                        .page_faults_inline
                        .load(Ordering::Acquire)
                        .saturating_add(telem.page_faults_pager.load(Ordering::Acquire));
                    quota_used = telem.quota_used_bytes.load(Ordering::Acquire);
                    quota_limit = telem.quota_limit_bytes.load(Ordering::Acquire);
                    tap_active = telem.tap_active.load(Ordering::Acquire) != 0;
                    let _ = submit_checked(
                        sys,
                        cairn_std::elf::sqe_mem_unmap(
                            CapId::SELF_DOMAIN,
                            SHELL_TELEMETRY_SCRATCH_VA,
                            PAGE_SIZE as u64,
                            bump_ud(&mut self.next_ud),
                        ),
                    );
                }
                records.push(FbDomainRecord::new(
                    d.domain_id,
                    d.trust_tier,
                    state,
                    tap_active,
                    sqes_processed,
                    faults_total,
                    quota_used,
                    quota_limit,
                    ring_enters,
                    &d.alias,
                ));
            }
        }
        if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fb_svc.publish_domains(sys, &records);
        }
    }

    /// Live graphical desktop mode (`boot_mode == 3`, `module_cmdline: gui`).
    ///
    /// Starts `fb-svc` on VirtIO-GPU (`1af4:1050`), keeps `init` connected on the persistent
    /// supervisor control channel, and dynamically spawns/manages up to
    /// [`MAX_FB_CLIENTS`] (`8`) independent capability-isolated GUI applications (`term`,
    /// `top --gui`) in response to `Super+Enter`, `Super+T`/`Super+M`, status-bar/drawer
    /// launcher pills (`[+ Term]`, `[+ Monitor]`), or in-terminal launch commands.
    pub(crate) fn run_gui_mode(&mut self) -> ! {
        if !self.start_fb_svc_if_present() {
            self.write_str(
                "\x1b[33m[gui] VirtIO-GPU (1af4:1050) not present; falling back to serial cairn-sh.\x1b[0m\r\n",
            );
            self.run_user_shell_with_sak();
        }

        let mut gui_clients: [Option<GuiClientProc>; MAX_FB_CLIENTS] =
            [const { None }; MAX_FB_CLIENTS];
        let mut term_seq: u32 = 0;

        // Launch the initial graphical terminal emulator in client slot 0.
        match self.spawn_gui_client(0, fb_spawn_app::TERM, &mut term_seq) {
            Some(proc) => gui_clients[0] = Some(proc),
            None => {
                self.write_str(
                    "\x1b[33m[gui] failed to spawn initial graphical term; falling back to serial cairn-sh.\x1b[0m\r\n",
                );
                self.run_user_shell_with_sak();
            }
        }

        self.publish_gui_domains();
        if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let mut desc_buf = [0u8; 512];
            let desc_len = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                fb_svc.describe(sys, &mut desc_buf).ok()
            };
            if let Some(n) = desc_len {
                if let Ok(text) = core::str::from_utf8(&desc_buf[..n]) {
                    let mut display = "unknown";
                    let mut backend = "unknown";
                    for line in text.lines() {
                        if let Some(v) = line.strip_prefix("mode     : ") {
                            display = v.trim();
                        } else if let Some(v) = line.strip_prefix("backend  : ") {
                            backend = v.trim();
                        }
                    }
                    let line = format!("[gui] display: {display} | backend: {backend}\r\n");
                    self.write_str(&line);
                }
            }
        }
        self.write_str(
            "\x1b[1;36m[gui] Multi-app capability desktop active ([CAIRN]/Alt+Space Launcher, Super+Enter Term, Super+A Tracker, Super+C Clock, Super+M Monitor, Super+Q Close, Ctrl+] SAK Admin).\x1b[0m\r\n",
        );

        // Play Cairn's boot jingle straight from `cairn-store` (`cairn-boot-jingle`) over Intel HDA!
        self.ensure_and_play_boot_jingle();

        let mut poll_ticks = 0u32;
        loop {
            // 1. Check serial input for Secure Attention Key (Ctrl+]) while GUI desktop runs.
            while let Some(b) = self.read_byte() {
                if b == SAK_BYTE {
                    cairn_sh::run_admin_session(self);
                    self.write_str(
                        "\x1b[32m[SAK] Returned from Admin Console (graphical desktop still active).\x1b[0m\r\n",
                    );
                }
            }

            // 2. Poll `fb-svc` for queued app launches and chrome-closed window notifications.
            for _ in 0..4 {
                let poll_res = if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    fb_svc.poll_spawn_request(sys).ok()
                } else {
                    None
                };
                let Some(poll) = poll_res else {
                    break;
                };
                if poll.closed_client_mask != 0 {
                    for (slot, entry) in gui_clients.iter_mut().enumerate() {
                        if (poll.closed_client_mask & (1u32 << slot)) != 0 {
                            if let Some(p) = entry.as_mut() {
                                if p.close_grace_ticks == 0 {
                                    p.close_grace_ticks = 1;
                                }
                            }
                        }
                    }
                }
                if poll.app_kind == fb_spawn_app::NONE {
                    break;
                }
                if let Some(free_slot) = gui_clients.iter().position(Option::is_none) {
                    let spawned = if poll.app_kind == fb_spawn_app::BY_NAME {
                        let req_name = String::from(poll.app_name_str());
                        self.spawn_gui_client_by_name(free_slot, &req_name, &mut term_seq)
                    } else {
                        let label = match poll.app_kind {
                            fb_spawn_app::MONITOR => "top --gui",
                            fb_spawn_app::CLOCK => "clock --gui",
                            fb_spawn_app::TRACKER => "tracker",
                            _ => "term",
                        };
                        self.spawn_gui_client(free_slot, poll.app_kind, &mut term_seq)
                            .map(|p| (p, String::from(label)))
                    };
                    if let Some((proc, label)) = spawned {
                        let msg = format!(
                            "\x1b[36m[gui]\x1b[0m spawned {label} in client slot {free_slot} (dom {})\r\n",
                            proc.dom_id
                        );
                        self.write_str(&msg);
                        gui_clients[free_slot] = Some(proc);
                        self.publish_gui_domains();
                    }
                }
            }

            // 3. Reap exited/faulted/closed GUI client domains and free their `fb-svc` slots.
            let mut reaped_any = false;
            for slot in 0..MAX_FB_CLIENTS {
                let Some(proc) = gui_clients[slot].as_mut() else {
                    continue;
                };
                let dom_cap = proc.dom_cap;
                let force_reap = proc.close_grace_ticks >= 6;
                if proc.close_grace_ticks > 0 {
                    proc.close_grace_ticks = proc.close_grace_ticks.saturating_add(1);
                }
                let ud_ins = self.alloc_ud();
                let mut fault_detail: Option<(i64, u64)> = None;
                let exited = force_reap
                    || match self.submit(sqe_inspect_domain(dom_cap, ud_ins)) {
                        Ok(info) => {
                            let marker = info.aux64;
                            let is_fault = info.result == domain_state::FAULTED
                                || (marker & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX;
                            if is_fault {
                                fault_detail = Some((info.result, marker));
                            }
                            info.result == domain_state::EXITED
                                || is_fault
                                || (marker & SUCCESS_MARKER_MASK) == SUCCESS_MARKER_PREFIX
                        }
                        Err(_) => true,
                    };
                if exited {
                    if let Some(dead) = gui_clients[slot].take() {
                        if let Some((state, marker)) = fault_detail {
                            let ns = self.monotonic_ns();
                            let secs = ns / 1_000_000_000;
                            let us = (ns % 1_000_000_000) / 1_000;
                            let alias = self
                                .tracked
                                .iter()
                                .find(|d| d.cap_id == dead.dom_cap)
                                .map(|d| d.alias.clone())
                                .unwrap_or_else(|| String::from("gui-app"));
                            let msg = format!(
                                "\x1b[1;31m[{secs:5}.{us:06}] [fault] GUI app '{alias}' (dom {}, slot {}) faulted (state={state} marker={marker:#x}) — cleaning up window & reclaiming quota\x1b[0m\r\n",
                                dead.dom_id, dead.slot
                            );
                            self.write_str(&msg);
                        }
                        self.teardown_gui_client(dead);
                        reaped_any = true;
                    }
                }
            }
            if reaped_any {
                self.publish_gui_domains();
            }

            // 4. Periodically publish live domain telemetry (~250 ms) and check service health.
            poll_ticks = poll_ticks.wrapping_add(1);
            if poll_ticks % 10 == 0 {
                self.publish_gui_domains();
            }
            if poll_ticks % 16 == 0 {
                let restarted = self.poll_supervised_restarts();
                if restarted > 0 {
                    let ns = self.monotonic_ns();
                    let secs = ns / 1_000_000_000;
                    let us = (ns % 1_000_000_000) / 1_000;
                    let msg = format!(
                        "\x1b[33m[{secs:5}.{us:06}] [init] auto-recovered {restarted} faulted system service(s)\x1b[0m\r\n"
                    );
                    self.write_str(&msg);
                }
            }
            if self.fb_svc.is_none() {
                for slot in 0..MAX_FB_CLIENTS {
                    if let Some(proc) = gui_clients[slot].take() {
                        self.teardown_gui_client(proc);
                    }
                }
                self.write_str(
                    "\x1b[33m[gui] fb-svc unavailable; starting serial cairn-sh fallback.\x1b[0m\r\n",
                );
                self.run_user_shell_with_sak();
            }

            let active_bitmap = unsafe { self.boot.active_bitmap() };
            let _ = active_bitmap.drain_range(1, |_| {});
            if let Some(sys) = self.sys.as_mut() {
                let _ = sys.drain_cq(|_| {});
            }
            let now = self.monotonic_ns();
            let deadline = now.saturating_add(25_000_000).max(1);
            let _ = ring_enter(enter_flags::WAIT, 1, deadline);
        }
    }

    pub(crate) fn autostart_boot_tree_services(&mut self) {
        let start_ns = self.monotonic_ns();
        let start_s = start_ns / 1_000_000_000;
        let start_us = (start_ns % 1_000_000_000) / 1_000;
        let mut broker_dom_id: u32 = 0;
        let mut tty_dom_id: u32 = 0;
        let mut store_dom_id: u32 = 0;
        let mut net_dom_id: u32 = 0;

        // 1. Autostart out-of-process broker-svc on its capability endpoint.
        let hdr = format!("[{start_s:5}.{start_us:06}] [boot] services:");
        self.write_str(&hdr);
        if self.broker.is_none() {
            let (policy, quota_bytes) = self.boot_tree_service_policy(
                &["broker", "broker-svc"],
                RestartPolicy::OnFault,
            );
            if let Some((dom_cap, dom_id)) = self.spawn_broker_svc_instance(quota_bytes) {
                self.write_str(" broker");
                broker_dom_id = dom_id;
                self.tracked.push(TrackedDomain {
                    alias: String::from("broker-svc"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_SHELL_BROKER_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("broker-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }

        // 2. Autostart out-of-process tty-svc on its capability endpoint and attach console IRQ.
        if self.tty.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["tty", "tty-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_tty_svc_instance(quota_bytes) {
                self.write_str(" tty");
                tty_dom_id = dom_id;
                self.tracked.push(TrackedDomain {
                    alias: String::from("tty"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_SHELL_TTY_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("tty-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }

        // 3. Autostart out-of-process store-svc (`cairn.store.v1`).
        if self.store_svc.is_none() && self.store.is_none() {
            let (policy, quota_bytes) = self.boot_tree_service_policy(
                &["store", "store-svc"],
                RestartPolicy::OnFault,
            );
            if let Some((dom_cap, dom_id)) = self.spawn_store_svc_instance(quota_bytes) {
                self.write_str(" store");
                store_dom_id = dom_id;
                self.tracked.push(TrackedDomain {
                    alias: String::from("store"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_SHELL_STORE_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("store-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }

        // 3b. Autostart out-of-process fs-svc (`cairn.fs.v1`) for capability-attenuated VFS mounts.
        if self.fs_svc.is_none() && self.ext4.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["fs", "fs-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_fs_svc_instance(quota_bytes) {
                self.write_str(" fs");
                self.tracked.push(TrackedDomain {
                    alias: String::from("fs"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_FS_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("fs-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }

        // 4. Autostart out-of-process net-svc (`cairn.net.v1`).
        if self.net_svc.is_none() && self.net.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["net", "net-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_net_svc_instance(quota_bytes) {
                self.write_str(" net");
                net_dom_id = dom_id;
                self.tracked.push(TrackedDomain {
                    alias: String::from("net"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_SHELL_NET_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("net-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }

        // 5. Autostart out-of-process vault-svc (`cairn.vault.v1`).
        if self.vault_svc.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["vault", "vault-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_vault_svc_instance(quota_bytes) {
                self.write_str(" vault");
                self.tracked.push(TrackedDomain {
                    alias: String::from("vault"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_VAULT_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("vault-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }

        // 6. Autostart out-of-process pty-svc (`cairn.pty.v1`).
        if self.pty_svc.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["pty", "pty-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_pty_svc_instance(quota_bytes) {
                self.tracked.push(TrackedDomain {
                    alias: String::from("pty"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_PTY_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("pty-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }

        // 7. Autostart out-of-process usb-svc (`cairn.usb.v1`) when a PCIe xHCI controller is present,
        //    followed by isolated class-0x03 hid-svc (`cairn.hid.v1`).
        if self.usb_svc.is_none() && self.has_xhci_pci() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["usb", "usb-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_usb_svc_instance(quota_bytes) {
                self.tracked.push(TrackedDomain {
                    alias: String::from("usb"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_USB_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("usb-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }
        if self.hid_svc.is_none() && self.usb_svc.is_some() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["hid", "hid-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_hid_svc_instance(quota_bytes) {
                self.tracked.push(TrackedDomain {
                    alias: String::from("hid"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_HID_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("hid-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }

        // 7b. Autostart Wave C system services (`time`, `log`, `session`, `crash`, `dns`, `dev`).
        if self.time_svc.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["time", "time-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_time_svc_instance(quota_bytes) {
                self.tracked.push(TrackedDomain {
                    alias: String::from("time"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_TIME_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("time-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }
        if self.log_svc.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["log", "log-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_log_svc_instance(quota_bytes) {
                self.tracked.push(TrackedDomain {
                    alias: String::from("log"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_LOG_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("log-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }
        if self.session_svc.is_none() {
            let (policy, quota_bytes) = self
                .boot_tree_service_policy(&["session", "session-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_session_svc_instance(quota_bytes) {
                self.tracked.push(TrackedDomain {
                    alias: String::from("session"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_SESSION_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("session-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }
        if self.crash_svc.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["crash", "crash-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_crash_svc_instance(quota_bytes) {
                self.tracked.push(TrackedDomain {
                    alias: String::from("crash"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_CRASH_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("crash-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }
        if self.dns_svc.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["dns", "dns-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_dns_svc_instance(quota_bytes) {
                self.tracked.push(TrackedDomain {
                    alias: String::from("dns"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_DNS_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("dns-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }
        if self.dev_svc.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["dev", "dev-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_dev_svc_instance(quota_bytes) {
                self.tracked.push(TrackedDomain {
                    alias: String::from("dev"),
                    cap_id: dom_cap,
                    domain_id: dom_id,
                    trust_tier: TrustTier::System,
                    quota_cap: Some(CAP_DEV_SVC_QUOTA),
                    launch_env: Vec::new(),
                    elf_name: Some(String::from("dev-svc")),
                    quota_bytes,
                    restart_policy: policy,
                    restarts: 0,
                    max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
                    lifecycle_mailbox_va: 0,
                    doorbell_cap: None,
                });
            }
        }

        // 8. Register core boot-tree services in broker-svc.
        self.register_core_broker_records(broker_dom_id, tty_dom_id, store_dom_id, net_dom_id);

        // 9. Autostart fb-svc (`cairn.fb.v1`) only when a VirtIO-GPU PCI device (`1af4:1050`) is present.
        if self.start_fb_svc_if_present() {
            self.write_str(" fb");
        }
        // 10. Autostart audio-svc (`cairn.audio.v1`) only when an Intel HDA PCI device (`04:03`) is present.
        if self.start_audio_svc_if_present() {
            self.write_str(" audio");
        }
        let end_ns = self.monotonic_ns();
        let end_s = end_ns / 1_000_000_000;
        let end_us = (end_ns % 1_000_000_000) / 1_000;
        let elapsed_ms = end_ns.saturating_sub(start_ns) / 1_000_000;
        let svc_count = self.tracked.len();
        let summary = format!(
            "\r\n[{end_s:5}.{end_us:06}] [init] boot.tree online ({svc_count} services ready in {elapsed_ms} ms)\r\n"
        );
        self.write_str(&summary);
    }

    pub(crate) fn shutdown_boot_tree_services(&mut self) {
        if let Some((mut audio_svc, dom_cap, db_cap)) = self.audio_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = audio_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.audio_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_AUDIO_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, AUDIO_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }
        if let Some((mut dev_svc, dom_cap, db_cap)) = self.dev_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = dev_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.dev_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_DEV_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, DEV_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut dns_svc, dom_cap, db_cap)) = self.dns_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = dns_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.dns_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_DNS_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, DNS_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut crash_svc, dom_cap, db_cap)) = self.crash_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = crash_svc.shutdown(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.crash_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_CRASH_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, CRASH_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut session_svc, dom_cap, db_cap)) = self.session_svc.take() {
            self.active_session = None;
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = session_svc.shutdown(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.session_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_SESSION_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, SESSION_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut log_svc, dom_cap, db_cap)) = self.log_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = log_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.log_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_LOG_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, LOG_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut time_svc, dom_cap, db_cap)) = self.time_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = time_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.time_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_TIME_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TIME_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((dom_cap, ep_cap, client_slot)) = self.hid_svc.take() {
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((usb_svc, _, _)) = self.usb_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = detach_usb_direct_client(sys, usb_svc, client_slot);
            }
            let _ = self.hid_ep.take();
            let ud_ep = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_HID_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut usb_svc, dom_cap, db_cap)) = self.usb_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = usb_svc.shutdown(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.usb_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_USB_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, USB_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut pty_svc, dom_cap, db_cap)) = self.pty_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = pty_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.pty_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_PTY_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, PTY_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut vault_svc, dom_cap, db_cap)) = self.vault_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = vault_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.vault_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_VAULT_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, VAULT_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut fb_svc, dom_cap, db_cap, _)) = self.fb_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = fb_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.fb_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_FB_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, FB_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut fs_svc, dom_cap, db_cap, _root_cap)) = self.fs_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = fs_svc.sync(sys, 0);
                let _ = fs_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.fs_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_FS_SVC_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, FS_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut store_svc, dom_cap, db_cap)) = self.store_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = store_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.store_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_SHELL_STORE_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, STORE_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut net_svc, dom_cap, db_cap)) = self.net_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = net_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.net_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_SHELL_NET_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, NET_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut tty, dom_cap, db_cap)) = self.tty.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = tty.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.tty_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_SHELL_TTY_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        if let Some((mut broker, dom_cap, db_cap)) = self.broker.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = broker.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            if let Some((ep_cap, _)) = self.broker_ep.take() {
                let ud_ep = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE, ud_ep));
            }
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_SHELL_BROKER_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, BROKER_RING_VA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }
    }
}
