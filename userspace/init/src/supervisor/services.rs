//! `boot.tree` service autostart, core service spawning, broker registration, and teardown.

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cairn_audio::is_hda_pci_class;
use cairn_fs::DirRights;
use cairn_sh::{BootNode, SAK_BYTE, ShellHost, parse_boot_tree};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes_with_hook};
use cairn_svc::audio::{AUDIO_SVC_PROTOCOL, AudioServiceClient};
use cairn_svc::crash::{CRASH_SVC_PROTOCOL, CrashServiceClient};
use cairn_svc::dev::{DEV_SVC_PROTOCOL, DevServiceClient};
use cairn_svc::dns::{DNS_SVC_PROTOCOL, DnsServiceClient};
use cairn_svc::fb::{
    FB_SVC_PROTOCOL, FbDomainRecord, FbLauncherEntry, FbServiceClient, MAX_FB_CLIENTS,
    fb_launcher_action, fb_spawn_app,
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
use cairn_rt::{InflightSlotSet, RingConsumer};
use cairn_test::{
    CapId, DomainTelemetry, PAGE_SIZE, SlabView, Sqe, SystemRing, TrustTier, cap_rights,
    domain_state, enter_flags, errno, opcode, pci_query, ring_enter, spawn_role,
    sqe_inspect_domain, sqe_pci_enum_info, sqe_quota_split, sqe_telemetry_map,
};

use super::rings::{create_consumer_ring, create_endpoint, unmap_peer_ring};
use super::slot::ServiceDesc;
use super::{RestartPolicy, TrackedDomain};
use crate::proc_host::{
    MAX_PROC_SQE_BATCH, PendingStorePut, ProcCaps, ShellProcIo, dispatch_proc_sqe, push_proc_cqe,
};
use crate::sh_host::{FbChannelMeta, InitShellHost};
use crate::{
    AUDIO_SVC_RING_VA, BROKER_RING_VA, CAP_AUDIO_SVC_QUOTA, CAP_CRASH_SVC_QUOTA,
    CAP_DEV_SVC_QUOTA, CAP_DNS_SVC_QUOTA, CAP_FB_SVC_QUOTA,
    CAP_FS_SVC_QUOTA, CAP_HID_SVC_QUOTA, CAP_LOG_SVC_QUOTA, CAP_PTY_SVC_QUOTA,
    CAP_SESSION_SVC_QUOTA, CAP_SHELL_BROKER_QUOTA, CAP_SHELL_NET_QUOTA, CAP_SHELL_STORE_QUOTA,
    CAP_SHELL_TTY_QUOTA, CAP_TIME_SVC_QUOTA, CAP_USB_SVC_QUOTA, CAP_VAULT_SVC_QUOTA,
    CHILD_DOMAIN_QUOTA_BYTES, CRASH_SVC_RING_VA, DEV_SVC_RING_VA, DNS_SVC_RING_VA,
    FAIL_MARKER_MASK, FAIL_MARKER_PREFIX, FB_SVC_RING_VA, FS_SVC_RING_VA,
    LOG_SVC_RING_VA, MAX_PCI_DEVICES, NET_SVC_RING_VA, PTY_SVC_RING_VA, SESSION_SVC_RING_VA,
    SHELL_TELEMETRY_SCRATCH_VA, STORE_SVC_RING_VA, SUCCESS_MARKER_MASK, SUCCESS_MARKER_PREFIX,
    TIME_SVC_RING_VA, TTY_SVC_RING_VA, USB_SVC_RING_VA, VAULT_SVC_RING_VA, bump_ud,
    proportional_child_quota, submit_checked,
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

/// Paired real `sh` (`cairn-sh`) domain running behind a GUI `term` window's `pty-svc` slave.
struct GuiShSession {
    dom_cap: CapId,
    quota_cap: CapId,
    endpoint_cap: CapId,
    db_cap: CapId,
    ring_va: u64,
    peer_cons: RingConsumer,
    slab: SlabView,
    pty_id: u32,
    slave_token: u64,
    pty_slave_slot: (usize, CapId, u64),
    is_admin: bool,
}

/// Universal `cairn.proc.v1` bootstrap SPSC channel serving `fs`/`store`/`spawn` RPCs for a GUI client.
struct GuiProcChannel {
    name: String,
    peer_cons: RingConsumer,
    slab: SlabView,
    db_cap: CapId,
    ep_cap: CapId,
    ring_va: u64,
    inflight: InflightSlotSet,
    caps: ProcCaps,
    fs_dir_cap: Option<(u32, u64)>,
    allow_sys_ops: bool,
    exit_code: i64,
    pending_store_put: Option<PendingStorePut>,
}

/// Active capability-isolated GUI client domain managed in `run_gui_mode`.
struct GuiClientProc {
    slot: usize,
    dom_cap: CapId,
    dom_id: u32,
    quota_cap: CapId,
    fb_ep_cap: CapId,
    audio_slot: Option<usize>,
    audio_ep_cap: Option<CapId>,
    pty_master: Option<(u32, u64, usize, CapId, u64)>, // (pty_id, master_token, pty_slot, pty_ep, pty_gen)
    sh_session: Option<GuiShSession>,
    proc_channel: Option<GuiProcChannel>,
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
    pub(crate) fn find_archive_elf(&self, name: &str) -> Option<&'static [u8]> {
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
        &mut self,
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
                let base_quota = if node.quota_bytes > 0 {
                    node.quota_bytes.max(4 * 1024 * 1024)
                } else {
                    CHILD_DOMAIN_QUOTA_BYTES
                };
                // Scale service physical quotas proportionally on large-RAM machines (>= 512 MiB)
                // while preserving compact boot.tree quotas on small 198 MiB CI VMs.
                let total_ram = self.sys_info().total_frames.saturating_mul(PAGE_SIZE as u64);
                let scaled = if total_ram >= 512 * 1024 * 1024 {
                    let per_svc_cap = (total_ram / 12).max(base_quota);
                    base_quota.saturating_mul(4).min(per_svc_cap)
                } else {
                    base_quota
                };
                return (RestartPolicy::from_str(&node.restart), scaled);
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
        let s = self.spawn_ring_service(
            ServiceDesc {
                elf_name: "broker-svc",
                ring_va: BROKER_RING_VA,
                quota_cap: CAP_SHELL_BROKER_QUOTA,
                archive_only: true,
            },
            quota_bytes,
            |_host, prod, slab, db_cap, _, _| Ok((BrokerClient::new(prod, slab, db_cap), ())),
        )?;
        self.broker = Some((s.client, s.dom_cap, s.db_cap));
        self.broker_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
    }

    pub(super) fn spawn_tty_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_ring_service(
            ServiceDesc {
                elf_name: "tty-svc",
                ring_va: TTY_SVC_RING_VA,
                quota_cap: CAP_SHELL_TTY_QUOTA,
                archive_only: true,
            },
            quota_bytes,
            |host, prod, slab, db_cap, _, _| {
                let mut client = TtyServiceClient::new(prod, slab, db_cap);
                let sys = host.sys.as_mut().expect("SystemRing missing");
                if client.attach_irq(sys).is_ok() {
                    Ok((client, ()))
                } else {
                    Err(client)
                }
            },
        )?;
        self.tty = Some((s.client, s.dom_cap, s.db_cap));
        self.tty_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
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
        let s = self.spawn_ring_service(
            ServiceDesc {
                elf_name: "store-svc",
                ring_va: STORE_SVC_RING_VA,
                quota_cap: CAP_SHELL_STORE_QUOTA,
                archive_only: true,
            },
            quota_bytes,
            |host, prod, slab, db_cap, _, _| {
                let mut client = StoreServiceClient::new(prod, slab, db_cap);
                let ready = {
                    let sys = host.sys.as_mut().expect("SystemRing missing");
                    client.info(sys).is_ok()
                };
                if !ready {
                    return Err(client);
                }
                if let Some(default_tree) = host.archive.find("boot.tree") {
                    let mut probe = [0u8; 16];
                    let sys = host.sys.as_mut().expect("SystemRing missing");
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
                    let sys = host.sys.as_mut().expect("SystemRing missing");
                    if client.get(sys, NET_CONF_STORE_NAME, &mut probe).is_err() {
                        let default_net_conf: Cow<'static, [u8]> =
                            match host.archive.find(NET_CONF_STORE_NAME) {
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
                Ok((client, ()))
            },
        )?;
        self.store_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.store_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
    }

    pub(crate) fn spawn_fs_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_ring_service(
            ServiceDesc {
                elf_name: "fs-svc",
                ring_va: FS_SVC_RING_VA,
                quota_cap: CAP_FS_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            |host, prod, slab, db_cap, _, _| {
                let mut client = FsServiceClient::new(prod, slab, db_cap);
                let root_cap_res = {
                    let mut desc = [0u8; 512];
                    let sys = host.sys.as_mut().expect("SystemRing missing");
                    client
                        .describe(sys, &mut desc)
                        .and_then(|_| client.mint_dir_cap(sys, "/", DirRights::ALL))
                };
                let Ok(root_dir_cap) = root_cap_res else {
                    return Err(client);
                };
                // Optionally apply any persisted `mounts.conf` stored in `store-svc`.
                if let Some((store_svc, _, _)) = host.store_svc.as_mut() {
                    let mut conf_buf = alloc::vec![0u8; 4096];
                    let sys = host.sys.as_mut().expect("SystemRing missing");
                    if let Ok(n) = store_svc.get(sys, "mounts.conf", &mut conf_buf)
                        && let Ok(conf_str) = core::str::from_utf8(&conf_buf[..n])
                    {
                        let _ = client.load_mounts_conf(sys, conf_str);
                    }
                }
                Ok((client, root_dir_cap))
            },
        )?;
        self.fs_svc = Some((s.client, s.dom_cap, s.db_cap, s.extra));
        self.fs_ep = Some((s.ep_cap, s.ep_id));
        self.fs_svc_gen = self.fs_svc_gen.wrapping_add(1);
        Some((s.dom_cap, s.dom_id))
    }

    pub(super) fn spawn_net_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_ring_service(
            ServiceDesc {
                elf_name: "net-svc",
                ring_va: NET_SVC_RING_VA,
                quota_cap: CAP_SHELL_NET_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            |host, prod, slab, db_cap, ep_cap, _| {
                let mut client = NetServiceClient::new(prod, slab, db_cap).with_endpoint(ep_cap);
                let link_up = {
                    let sys = host.sys.as_mut().expect("SystemRing missing");
                    client.info(sys).ok().is_some_and(|i| i.link_up != 0)
                };
                if !link_up {
                    return Err(client);
                }
                if let Some(conf_text) = host.load_net_conf_text() {
                    let sys = host.sys.as_mut().expect("SystemRing missing");
                    let _ = client.load_net_conf(sys, &conf_text);
                }
                Ok((client, ()))
            },
        )?;
        self.net_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.net_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
    }

    pub(super) fn spawn_vault_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_ring_service(
            ServiceDesc {
                elf_name: "vault-svc",
                ring_va: VAULT_SVC_RING_VA,
                quota_cap: CAP_VAULT_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            |host, prod, slab, db_cap, _, _| {
                let mut client = VaultClient::new(prod, slab, db_cap);
                let sys = host.sys.as_mut().expect("SystemRing missing");
                if client.status(sys).is_ok() {
                    Ok((client, ()))
                } else {
                    Err(client)
                }
            },
        )?;
        self.vault_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.vault_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
    }

    pub(super) fn spawn_pty_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_described_service(
            ServiceDesc {
                elf_name: "pty-svc",
                ring_va: PTY_SVC_RING_VA,
                quota_cap: CAP_PTY_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            PtyClient::new,
        )?;
        let client = s.client.with_endpoint(s.ep_cap);
        self.pty_svc = Some((client, s.dom_cap, s.db_cap));
        self.pty_ep = Some((s.ep_cap, s.ep_id));
        self.pty_client_slots = [false; cairn_svc::pty::MAX_PTY_CLIENTS];
        self.pty_svc_gen = self.pty_svc_gen.wrapping_add(1);
        Some((s.dom_cap, s.dom_id))
    }

    pub(crate) fn spawn_time_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_ring_service(
            ServiceDesc {
                elf_name: "time-svc",
                ring_va: TIME_SVC_RING_VA,
                quota_cap: CAP_TIME_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            |host, prod, slab, db_cap, _, _| {
                let mut client = TimeServiceClient::new(prod, slab, db_cap);
                let ready = {
                    let mut desc = [0u8; 256];
                    let sys = host.sys.as_mut().expect("SystemRing missing");
                    client.describe(sys, &mut desc).is_ok()
                };
                if !ready {
                    return Err(client);
                }
                if let Some(conf_text) = host.load_net_conf_text()
                    && let Ok(cfg) = DeclarativeNetConfig::parse(&conf_text)
                {
                    let sys = host.sys.as_mut().expect("SystemRing missing");
                    let _ = client.set_sntp_host(sys, &cfg.sntp_host);
                }
                Ok((client, ()))
            },
        )?;
        self.time_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.time_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
    }

    pub(crate) fn spawn_log_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_described_service(
            ServiceDesc {
                elf_name: "log-svc",
                ring_va: LOG_SVC_RING_VA,
                quota_cap: CAP_LOG_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            LogServiceClient::new,
        )?;
        self.log_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.log_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
    }

    pub(crate) fn spawn_session_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_described_service(
            ServiceDesc {
                elf_name: "session-svc",
                ring_va: SESSION_SVC_RING_VA,
                quota_cap: CAP_SESSION_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            SessionServiceClient::new,
        )?;
        self.session_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.session_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
    }

    pub(crate) fn spawn_crash_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_described_service(
            ServiceDesc {
                elf_name: "crash-svc",
                ring_va: CRASH_SVC_RING_VA,
                quota_cap: CAP_CRASH_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            CrashServiceClient::new,
        )?;
        self.crash_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.crash_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
    }

    pub(crate) fn spawn_dns_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_described_service(
            ServiceDesc {
                elf_name: "dns-svc",
                ring_va: DNS_SVC_RING_VA,
                quota_cap: CAP_DNS_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            DnsServiceClient::new,
        )?;
        self.dns_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.dns_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
    }

    pub(crate) fn spawn_dev_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let s = self.spawn_described_service(
            ServiceDesc {
                elf_name: "dev-svc",
                ring_va: DEV_SVC_RING_VA,
                quota_cap: CAP_DEV_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            DevServiceClient::new,
        )?;
        self.dev_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.dev_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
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
        let s = self.spawn_described_service(
            ServiceDesc {
                elf_name: "usb-svc",
                ring_va: USB_SVC_RING_VA,
                quota_cap: CAP_USB_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            UsbServiceClient::new,
        )?;
        self.usb_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.usb_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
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
                self.revoke_cascade(hid_ep_cap);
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
                    self.revoke_cascade(hid_ep_cap);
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
            self.revoke_cascade(hid_ep_cap);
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
            spawn_elf_from_bytes_with_hook(
                sys,
                &elf_bytes,
                cfg,
                &mut self.next_ud,
                |sys, next_ud, dom_cap| {
                    crate::proc_host::set_domain_debug_name(sys, next_ud, dom_cap, "hid-svc");
                    Ok(())
                },
            )
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            self.hid_svc = Some((dom_cap, hid_ep_cap, client_slot));
            self.hid_ep = Some((hid_ep_cap, hid_ep_id));
            return Some((dom_cap, dom_id));
        }

        self.revoke_cascade(CAP_HID_SVC_QUOTA);
        if let Some((usb_client, _, _)) = self.usb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = detach_usb_direct_client(sys, usb_client, client_slot);
        }
        self.revoke_cascade(hid_ep_cap);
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
        let s = self.spawn_ring_service(
            ServiceDesc {
                elf_name: "audio-svc",
                ring_va: AUDIO_SVC_RING_VA,
                quota_cap: CAP_AUDIO_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            |host, prod, slab, db_cap, ep_cap, _| {
                let mut client = AudioServiceClient::new_with_endpoint(prod, slab, db_cap, ep_cap);
                let sys = host.sys.as_mut().expect("SystemRing missing");
                if client.info(sys).is_ok() {
                    Ok((client, ()))
                } else {
                    Err(client)
                }
            },
        )?;
        self.audio_svc = Some((s.client, s.dom_cap, s.db_cap));
        self.audio_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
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
            self.track_system_service(
                "audio",
                "audio-svc",
                dom_cap,
                dom_id,
                CAP_AUDIO_SVC_QUOTA,
                quota_bytes,
                policy,
            );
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
        let s = self.spawn_ring_service(
            ServiceDesc {
                elf_name: "fb-svc",
                ring_va: FB_SVC_RING_VA,
                quota_cap: CAP_FB_SVC_QUOTA,
                archive_only: false,
            },
            quota_bytes,
            |host, prod, slab, db_cap, ep_cap, ring_len| {
                let meta = FbChannelMeta {
                    ring_len,
                    slab_slot: slab.slab_slot(),
                    slab_gen: slab.slab_gen(),
                    slab_slot_size: slab.slot_size(),
                    slab_slot_count: slab.slot_count(),
                };
                let mut client = FbServiceClient::new(prod, slab, db_cap).with_endpoint(ep_cap);
                let sys = host.sys.as_mut().expect("SystemRing missing");
                if client.info(sys).is_ok() {
                    Ok((client, meta))
                } else {
                    Err(client)
                }
            },
        )?;
        self.fb_svc = Some((s.client, s.dom_cap, s.db_cap, s.extra));
        self.fb_ep = Some((s.ep_cap, s.ep_id));
        Some((s.dom_cap, s.dom_id))
    }

    /// Probes PCIe ECAM for a VirtIO-GPU 2D device (`1af4:1050`) and spawns `fb-svc`
    /// (`cairn.fb.v1`) if present. No-op on headless systems.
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
            self.track_system_service(
                "fb",
                "fb-svc",
                dom_cap,
                dom_id,
                CAP_FB_SVC_QUOTA,
                quota_bytes,
                policy,
            );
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

    /// Spawns one capability-isolated GUI client domain in multi-client slot `slot`
    /// (`0..MAX_FB_CLIENTS`), routing hotkey IDs (`fb_spawn_app::*`) through the
    /// unified `cairn-store` metadata-driven launcher [`Self::spawn_gui_client_by_name`].
    fn spawn_gui_client(
        &mut self,
        slot: usize,
        app_kind: u32,
        term_seq: &mut u32,
    ) -> Option<GuiClientProc> {
        if app_kind == fb_spawn_app::SAK_ADMIN {
            let elf_bytes = self.load_elf_bytes("term")?;
            return self.spawn_gui_elf_dynamic(
                slot,
                "term",
                &elf_bytes,
                TrustTier::System,
                &["--title", "SAK Admin Console", "--sak"],
                0,
            );
        }
        let name = match app_kind {
            fb_spawn_app::TERM => "term",
            fb_spawn_app::MONITOR => "gtop",
            fb_spawn_app::CLOCK => "gclock",
            fb_spawn_app::TRACKER => "tracker",
            _ => return None,
        };
        self.spawn_gui_client_by_name(slot, name, term_seq)
            .map(|(proc, _)| proc)
    }

    /// Resolves a GUI launch request dynamically from `cairn-store` object metadata
    /// (`ui=gui`, `tier=system`, `audio=play|mixer`) + ELF lookup so adding new GUI apps
    /// requires zero hardcoded matches in `init` or `term`.
    fn spawn_gui_client_by_name(
        &mut self,
        slot: usize,
        raw_name: &str,
        term_seq: &mut u32,
    ) -> Option<(GuiClientProc, String)> {
        let raw = raw_name.trim();
        if raw.is_empty() {
            return None;
        }
        // Map the "monitor" alias to the `gtop` binary name.
        let name = if raw == "monitor" { "gtop" } else { raw };

        // Query declarative metadata tags from `cairn-store` (or Stage-1 `initrd.tar` `caps.conf`).
        // Only sealed `owner=sys` objects (or trusted Stage-1 archive entries) may grant
        // `TrustTier::System` or privileged audio rights (`mixer`, `duplex`, `all`); user-launched
        // GUI apps tagged `audio=play` receive unprivileged speaker playback (`audio_rights::PLAY`)
        // without requiring `--seal` on installed `stone` packages.
        let (meta_tags, is_trusted_sys_obj, _is_trusted_stone_obj) =
            self.resolve_program_tags(name);

        let tag_val = |key: &str| -> Option<&str> {
            meta_tags
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };

        let tier = if is_trusted_sys_obj
            && meta_tags
                .iter()
                .any(|(k, v)| (k == "tier" || k == "launch_tier") && v == "system")
        {
            TrustTier::System
        } else {
            TrustTier::User
        };

        let audio_rights_mask = match tag_val("audio") {
            Some("play") => cairn_svc::audio::audio_rights::PLAY,
            Some("mixer") if is_trusted_sys_obj => {
                cairn_svc::audio::audio_rights::PLAY | cairn_svc::audio::audio_rights::MIXER_CTRL
            }
            Some("duplex") if is_trusted_sys_obj => {
                cairn_svc::audio::audio_rights::PLAY | cairn_svc::audio::audio_rights::CAPTURE
            }
            Some("all") if is_trusted_sys_obj => cairn_svc::audio::audio_rights::ALL,
            _ => 0,
        };

        let mut args_owned: Vec<String> = Vec::new();
        if name == "term" {
            *term_seq = term_seq.wrapping_add(1);
            let title = if *term_seq == 1 {
                String::from("Cairn Terminal")
            } else {
                format!("Cairn Terminal #{}", *term_seq)
            };
            args_owned.push(String::from("--title"));
            args_owned.push(title);
        }

        let elf_bytes = self.load_elf_bytes(name)?;
        let arg_refs: Vec<&str> = args_owned.iter().map(String::as_str).collect();
        let display_label = String::from(name);
        self.spawn_gui_elf_dynamic(
            slot,
            name,
            &elf_bytes,
            tier,
            &arg_refs,
            audio_rights_mask,
        )
        .map(|p| (p, display_label))
    }

    /// Releases every partial resource acquired during a failed [`Self::spawn_gui_elf_dynamic`] call.
    #[allow(clippy::too_many_arguments)]
    fn rollback_gui_spawn(
        &mut self,
        fb_slot: Option<usize>,
        fb_ep_cap: Option<CapId>,
        quota_cap: Option<CapId>,
        audio_slot: Option<usize>,
        audio_ep_cap: Option<CapId>,
        pty_master: Option<(u32, u64, usize, CapId, u64)>,
        sh_session: Option<GuiShSession>,
        proc_channel: Option<GuiProcChannel>,
    ) {
        if let Some(sh) = sh_session {
            self.teardown_gui_sh_session(sh);
        }
        if let Some((pty_id, mtok, pslot, pep, pgen)) = pty_master {
            if pgen == self.pty_svc_gen
                && let Some((pty_svc, _, _)) = self.pty_svc.as_mut()
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = pty_svc.close(sys, pty_id, mtok);
            }
            self.detach_pty_client_slot(pslot, pep, pgen);
        }
        if let Some(pch) = proc_channel {
            self.teardown_gui_proc_channel(pch);
        }
        if let Some(qcap) = quota_cap {
            self.revoke_cascade(qcap);
        }
        if let Some(slot) = fb_slot
            && let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut()
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fb_svc.detach_client(sys, slot);
        }
        if let Some(fep) = fb_ep_cap {
            self.revoke_cascade(fep);
        }
        if let Some(aslot) = audio_slot
            && let Some((audio_svc, _, _)) = self.audio_svc.as_mut()
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = audio_svc.detach_client(sys, aslot);
        }
        if let Some(aep) = audio_ep_cap {
            self.revoke_cascade(aep);
        }
    }

    fn teardown_gui_proc_channel(&mut self, pch: GuiProcChannel) {
        self.revoke_child_fs_cap(pch.fs_dir_cap);
        self.revoke_cascade(pch.db_cap);
        self.revoke_cascade(pch.ep_cap);
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, pch.ring_va);
        self.ring_va_pool.free(pch.ring_va);
    }

    fn teardown_gui_sh_session(&mut self, sh: GuiShSession) {
        // Stop the `sh` domain FIRST so none of its vcores can touch its PTY or `cairn.sh.v1`
        // peer rings while we detach & unmap them.
        let still_tracked = self.tracked.iter().any(|d| d.cap_id == sh.dom_cap);
        if still_tracked {
            self.tracked.retain(|d| d.cap_id != sh.dom_cap);
            self.revoke_cascade(sh.dom_cap);
            self.revoke_cascade(sh.quota_cap);
        }
        if sh.pty_slave_slot.2 == self.pty_svc_gen
            && let Some((pty_svc, _, _)) = self.pty_svc.as_mut()
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = pty_svc.close(sys, sh.pty_id, sh.slave_token);
        }
        self.detach_pty_client_slot(sh.pty_slave_slot.0, sh.pty_slave_slot.1, sh.pty_slave_slot.2);
        self.revoke_cascade(sh.db_cap);
        self.revoke_cascade(sh.endpoint_cap);
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, sh.ring_va);
        self.ring_va_pool.free(sh.ring_va);
    }

    /// Spawns a real `sh` (`cairn-sh`) domain wired to the slave side of `(pty_id, slave_token)`
    /// for a GUI `term` window (normal `User` shell or `System` SAK Admin Console).
    fn spawn_gui_sh_session(
        &mut self,
        _slot: usize,
        pty_id: u32,
        slave_token: u64,
        is_admin: bool,
    ) -> Option<GuiShSession> {
        let sh_elf = self.load_elf_bytes("sh")?;
        let pty_slave_slot = self.attach_pty_client_slot()?;
        let Some(ring_va) = self.ring_va_pool.alloc() else {
            self.detach_pty_client_slot(
                pty_slave_slot.0,
                pty_slave_slot.1,
                pty_slave_slot.2,
            );
            return None;
        };
        let ring_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_consumer_ring(sys, &mut self.next_ud, ring_va)
        };
        let Ok((peer_cons, mut slab, db_cap, endpoint_cap, _)) = ring_res else {
            self.ring_va_pool.free(ring_va);
            self.detach_pty_client_slot(
                pty_slave_slot.0,
                pty_slave_slot.1,
                pty_slave_slot.2,
            );
            return None;
        };

        let pty_seq = self.alloc_ud();
        let send_ud = self.alloc_ud();
        let rights = (cap_rights::READ | cap_rights::WRITE | cap_rights::MAP | cap_rights::GRANT)
            as u64;
        let grant_id = match self.submit(Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: endpoint_cap.raw(),
            user_data: send_ud,
            args: [pty_slave_slot.1.raw() as u64, rights, pty_seq, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result > 0 => cqe.result,
            _ => {
                self.revoke_cascade(db_cap);
                self.revoke_cascade(endpoint_cap);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, ring_va);
                self.ring_va_pool.free(ring_va);
                self.detach_pty_client_slot(
                    pty_slave_slot.0,
                    pty_slave_slot.1,
                    pty_slave_slot.2,
                );
                return None;
            }
        };

        let props = [
            LaunchProp { key: "PTY_GRANT_ID", value: LaunchPropValue::Int(grant_id) },
            LaunchProp { key: "PTY_SEQ_TOKEN", value: LaunchPropValue::Int(pty_seq as i64) },
            LaunchProp { key: "PTY_ID", value: LaunchPropValue::Int(pty_id as i64) },
            LaunchProp { key: "PTY_SLAVE_TOKEN", value: LaunchPropValue::Int(slave_token as i64) },
            LaunchProp { key: "SH_ADMIN", value: LaunchPropValue::Int(i64::from(is_admin)) },
        ];
        let slot_size = slab.slot_size();
        let encoded_ok = slab
            .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, slot_size)
            .is_some_and(|dst| {
                encode_launch_block_with_props(dst, LAUNCH_FLAG_INTERACTIVE, &[], &[], &props)
                    .is_ok()
            });
        if !encoded_ok {
            self.revoke_cascade(db_cap);
            self.revoke_cascade(endpoint_cap);
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, ring_va);
            self.ring_va_pool.free(ring_va);
            self.detach_pty_client_slot(
                pty_slave_slot.0,
                pty_slave_slot.1,
                pty_slave_slot.2,
            );
            return None;
        }

        let quota_bytes = proportional_child_quota(self.sys_info().total_frames);
        let Ok(quota_cap) = self.split_quota_auto(quota_bytes) else {
            self.revoke_cascade(db_cap);
            self.revoke_cascade(endpoint_cap);
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, ring_va);
            self.ring_va_pool.free(ring_va);
            self.detach_pty_client_slot(
                pty_slave_slot.0,
                pty_slave_slot.1,
                pty_slave_slot.2,
            );
            return None;
        };

        let tier = if is_admin {
            TrustTier::System
        } else {
            TrustTier::User
        };
        let cfg = SpawnConfig {
            quota_cap,
            trust_tier: tier,
            endpoint_cap,
            role: spawn_role::IPC_PRODUCER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let sh_debug_name = if is_admin { "sh-sak" } else { "sh" };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes_with_hook(
                sys,
                &sh_elf,
                cfg,
                &mut self.next_ud,
                |sys, next_ud, dom_cap| {
                    crate::proc_host::set_domain_debug_name(sys, next_ud, dom_cap, sh_debug_name);
                    Ok(())
                },
            )
        };
        let Ok((dom_cap, dom_id)) = spawn_res else {
            self.revoke_cascade(quota_cap);
            self.revoke_cascade(db_cap);
            self.revoke_cascade(endpoint_cap);
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, ring_va);
            self.ring_va_pool.free(ring_va);
            self.detach_pty_client_slot(
                pty_slave_slot.0,
                pty_slave_slot.1,
                pty_slave_slot.2,
            );
            return None;
        };
        let alias = self.unique_alias(None, if is_admin { "sh-sak" } else { "sh" }, dom_id);
        self.tracked.push(TrackedDomain {
            alias,
            cap_id: dom_cap,
            domain_id: dom_id,
            trust_tier: tier,
            quota_cap: Some(quota_cap),
            launch_env: Vec::new(),
            elf_name: Some(String::from("sh")),
            quota_bytes,
            restart_policy: RestartPolicy::Never,
            restarts: 0,
            max_restarts: 0,
            lifecycle_mailbox_va: 0,
            doorbell_cap: None,
            is_core_service: false,
            last_ring_enters: 0,
            last_liveness_ns: 0,
        });
        Some(GuiShSession {
            dom_cap,
            quota_cap,
            endpoint_cap,
            db_cap,
            ring_va,
            peer_cons,
            slab,
            pty_id,
            slave_token,
            pty_slave_slot,
            is_admin,
        })
    }

    /// Unified `PROC`-first app launcher for graphical applications: every GUI binary receives
    /// `cairn.proc.v1` as its universal bootstrap ring (identical to CLI binaries) plus escrowed
    /// `FB_GRANT_ID`, optional `AUDIO_GRANT_ID` (`audio=play`), and (for `term`) a real `pty-svc`
    /// master handle paired with a live `sh` (`cairn-sh`) session on the slave side.
    #[allow(clippy::too_many_arguments)]
    fn spawn_gui_elf_dynamic(
        &mut self,
        slot: usize,
        elf_name: &str,
        elf_bytes: &[u8],
        tier: TrustTier,
        args: &[&str],
        audio_rights_mask: u32,
    ) -> Option<GuiClientProc> {
        if slot >= MAX_FB_CLIENTS {
            return None;
        }
        // 1. Universal `cairn.proc.v1` bootstrap channel (identical to every CLI binary).
        let proc_ring_va = self.ring_va_pool.alloc()?;
        let (proc_cons, mut proc_slab, proc_db_cap, proc_ep_cap, _) = match {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_consumer_ring(sys, &mut self.next_ud, proc_ring_va)
        } {
            Ok(v) => v,
            Err(_) => {
                self.ring_va_pool.free(proc_ring_va);
                return None;
            }
        };
        let mut policy = self.resolve_program_policy(elf_name, args);
        self.verify_and_apply_launch_attestation(elf_name, elf_bytes, tier, &mut policy);
        let mut caps = policy.caps;
        if tier != TrustTier::System {
            caps = caps.without(crate::proc_host::ProcCaps::SYS_INSPECT);
        }
        let grant_rights =
            (cap_rights::READ | cap_rights::WRITE | cap_rights::MAP | cap_rights::GRANT) as u64;

        // 2. Attach direct `fb-svc` client slot and escrow `FB_GRANT_ID` over `proc_ep_cap`.
        let fb_ep_ud = self.alloc_ud();
        let fb_ep_cap = match self.submit(Sqe {
            opcode: opcode::OP_ENDPOINT_CREATE,
            user_data: fb_ep_ud,
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => CapId(cqe.result as u32),
            _ => {
                self.revoke_cascade(proc_db_cap);
                self.revoke_cascade(proc_ep_cap);
                let sys = self.sys.as_mut().expect("SystemRing missing");
                unmap_peer_ring(sys, &mut self.next_ud, proc_ring_va);
                self.ring_va_pool.free(proc_ring_va);
                return None;
            }
        };
        let fb_attached = if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            fb_svc.attach_client(sys, slot, fb_ep_cap, tier).is_ok()
        } else {
            false
        };
        if !fb_attached {
            self.revoke_cascade(fb_ep_cap);
            self.revoke_cascade(proc_db_cap);
            self.revoke_cascade(proc_ep_cap);
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, proc_ring_va);
            self.ring_va_pool.free(proc_ring_va);
            return None;
        }
        let fb_seq_tok = self.alloc_ud();
        let fb_grant_ud = self.alloc_ud();
        let fb_grant_id = match self.submit(Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: proc_ep_cap.raw(),
            user_data: fb_grant_ud,
            args: [fb_ep_cap.raw() as u64, grant_rights, fb_seq_tok, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result > 0 => cqe.result,
            _ => {
                self.rollback_gui_spawn(
                    Some(slot),
                    Some(fb_ep_cap),
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(GuiProcChannel {
                        name: String::from(elf_name),
                        peer_cons: proc_cons,
                        slab: proc_slab,
                        db_cap: proc_db_cap,
                        ep_cap: proc_ep_cap,
                        ring_va: proc_ring_va,
                        inflight: InflightSlotSet::new(),
                        caps,
                        fs_dir_cap: None,
                        allow_sys_ops: tier == TrustTier::System,
                        exit_code: 0,
                        pending_store_put: None,
                    }),
                );
                return None;
            }
        };

        // 3. Optional attenuated `audio-svc` direct grant (`audio=play|mixer|duplex|all`).
        let mut audio_slot_attached: Option<usize> = None;
        let mut audio_ep_cap_owned: Option<CapId> = None;
        let mut audio_grant_id: i64 = 0;
        let mut audio_seq_token: i64 = 0;
        if audio_rights_mask != 0 && self.audio_svc.is_some() {
            let audio_slot = slot % cairn_svc::audio::MAX_AUDIO_CLIENTS;
            let ep_ud = self.alloc_ud();
            if let Ok(ep_cqe) = self.submit(Sqe {
                opcode: opcode::OP_ENDPOINT_CREATE,
                user_data: ep_ud,
                ..Sqe::default()
            }) && ep_cqe.result >= 0
            {
                let aep = CapId(ep_cqe.result as u32);
                let attached = if let Some((audio_svc, _, _)) = self.audio_svc.as_mut() {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    audio_svc
                        .attach_client(sys, audio_slot, aep, audio_rights_mask)
                        .is_ok()
                } else {
                    false
                };
                if attached {
                    let seq_tok = self.alloc_ud();
                    let send_ud = self.alloc_ud();
                    if let Ok(scqe) = self.submit(Sqe {
                        opcode: opcode::OP_CAP_SEND,
                        cap_or_grant: proc_ep_cap.raw(),
                        user_data: send_ud,
                        args: [aep.raw() as u64, grant_rights, seq_tok, 0],
                        ..Sqe::default()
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
                        self.revoke_cascade(aep);
                    }
                } else {
                    self.revoke_cascade(aep);
                }
            }
        }

        // 4. For `term`, open a real `pty-svc` pair, escrow the master channel to `term`, and
        //    spawn a paired real `sh` (`cairn-sh`) domain on the slave side.
        let mut pty_master: Option<(u32, u64, usize, CapId, u64)> = None;
        let mut sh_session: Option<GuiShSession> = None;
        let mut pty_grant_id: i64 = 0;
        let mut pty_seq_token: i64 = 0;
        let mut pty_id_prop: i64 = 0;
        let mut pty_master_tok_prop: i64 = 0;
        if elf_name == "term" && self.pty_svc.is_some() {
            let opened = if let Some((pty_svc, _, _)) = self.pty_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                pty_svc.open(sys, 80, 24).ok()
            } else {
                None
            };
            if let Some(open_res) = opened {
                if let Some((mslot, mep, pgen)) = self.attach_pty_client_slot() {
                    let pseq = self.alloc_ud();
                    let send_ud = self.alloc_ud();
                    if let Ok(scqe) = self.submit(Sqe {
                        opcode: opcode::OP_CAP_SEND,
                        cap_or_grant: proc_ep_cap.raw(),
                        user_data: send_ud,
                        args: [mep.raw() as u64, grant_rights, pseq, 0],
                        ..Sqe::default()
                    }) && scqe.result > 0
                    {
                        pty_grant_id = scqe.result;
                        pty_seq_token = pseq as i64;
                        pty_id_prop = open_res.pty_id as i64;
                        pty_master_tok_prop = open_res.master_token as i64;
                        pty_master = Some((open_res.pty_id, open_res.master_token, mslot, mep, pgen));
                        let is_admin = tier == TrustTier::System;
                        sh_session = self.spawn_gui_sh_session(
                            slot,
                            open_res.pty_id,
                            open_res.slave_token,
                            is_admin,
                        );
                    } else {
                        self.detach_pty_client_slot(mslot, mep, pgen);
                        if pgen == self.pty_svc_gen
                            && let Some((pty_svc, _, _)) = self.pty_svc.as_mut()
                        {
                            let sys = self.sys.as_mut().expect("SystemRing missing");
                            let _ = pty_svc.close(sys, open_res.pty_id, open_res.master_token);
                            let _ = pty_svc.close(sys, open_res.pty_id, open_res.slave_token);
                        }
                    }
                }
            }
        }

        // 5. Encode LaunchBlock directly in `proc_slab` slot 15.
        let props = [
            LaunchProp { key: "FB_GRANT_ID", value: LaunchPropValue::Int(fb_grant_id) },
            LaunchProp { key: "FB_SEQ_TOKEN", value: LaunchPropValue::Int(fb_seq_tok as i64) },
            LaunchProp { key: "AUDIO_GRANT_ID", value: LaunchPropValue::Int(audio_grant_id) },
            LaunchProp { key: "AUDIO_SEQ_TOKEN", value: LaunchPropValue::Int(audio_seq_token) },
            LaunchProp { key: "PTY_GRANT_ID", value: LaunchPropValue::Int(pty_grant_id) },
            LaunchProp { key: "PTY_SEQ_TOKEN", value: LaunchPropValue::Int(pty_seq_token) },
            LaunchProp { key: "PTY_ID", value: LaunchPropValue::Int(pty_id_prop) },
            LaunchProp { key: "PTY_MASTER_TOKEN", value: LaunchPropValue::Int(pty_master_tok_prop) },
        ];
        let slab_slot_size = proc_slab.slot_size();
        let encoded_ok = proc_slab
            .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, slab_slot_size)
            .is_some_and(|dst| {
                encode_launch_block_with_props(dst, LAUNCH_FLAG_INTERACTIVE, args, &[], &props)
                    .is_ok()
            });
        let fs_dir_cap = self.attenuate_child_fs_cap(caps);
        let proc_channel = Some(GuiProcChannel {
            name: String::from(elf_name),
            peer_cons: proc_cons,
            slab: proc_slab,
            db_cap: proc_db_cap,
            ep_cap: proc_ep_cap,
            ring_va: proc_ring_va,
            inflight: InflightSlotSet::new(),
            caps,
            fs_dir_cap,
            allow_sys_ops: tier == TrustTier::System,
            exit_code: 0,
            pending_store_put: None,
        });
        if !encoded_ok {
            self.rollback_gui_spawn(
                Some(slot),
                Some(fb_ep_cap),
                None,
                audio_slot_attached,
                audio_ep_cap_owned,
                pty_master,
                sh_session,
                proc_channel,
            );
            return None;
        }

        let quota_bytes = proportional_child_quota(self.sys_info().total_frames);
        let Ok(quota_cap) = self.split_quota_auto(quota_bytes) else {
            self.rollback_gui_spawn(
                Some(slot),
                Some(fb_ep_cap),
                None,
                audio_slot_attached,
                audio_ep_cap_owned,
                pty_master,
                sh_session,
                proc_channel,
            );
            return None;
        };

        let cfg = SpawnConfig {
            quota_cap,
            trust_tier: tier,
            endpoint_cap: proc_ep_cap,
            role: spawn_role::IPC_PRODUCER,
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
                    crate::proc_host::set_domain_debug_name(sys, next_ud, dom_cap, elf_name);
                    Ok(())
                },
            )
        };
        let Ok((dom_cap, dom_id)) = spawn_res else {
            self.rollback_gui_spawn(
                Some(slot),
                Some(fb_ep_cap),
                Some(quota_cap),
                audio_slot_attached,
                audio_ep_cap_owned,
                pty_master,
                sh_session,
                proc_channel,
            );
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
            is_core_service: false,
            last_ring_enters: 0,
            last_liveness_ns: 0,
        });
        Some(GuiClientProc {
            slot,
            dom_cap,
            dom_id,
            quota_cap,
            fb_ep_cap,
            audio_slot: audio_slot_attached,
            audio_ep_cap: audio_ep_cap_owned,
            pty_master,
            sh_session,
            proc_channel,
            close_grace_ticks: 0,
        })
    }

    /// Discovers all `ui=gui` binaries from `cairn-store` and publishes the live Start Menu /
    /// App Launcher catalog (plus System Dashboard toggle) to `fb-svc` via
    /// [`fb_op::PUBLISH_LAUNCHER`].
    fn publish_gui_launcher(&mut self) {
        let Ok(mut gui_objs) = self.store_query_impl(&[("kind", "bin"), ("ui", "gui")]) else {
            return;
        };
        if gui_objs.is_empty() {
            return;
        }
        // Keep `term` first for muscle memory, then sort remaining GUI apps deterministically.
        gui_objs.sort_by(|a, b| {
            let rank = |n: &str| match n {
                "term" => 0u8,
                "gmixer" => 1,
                "tracker" => 2,
                "gclock" => 3,
                "gtop" => 4,
                _ => 5,
            };
            rank(&a.name)
                .cmp(&rank(&b.name))
                .then_with(|| a.name.cmp(&b.name))
        });

        let mut entries: Vec<FbLauncherEntry> = Vec::with_capacity(gui_objs.len() + 1);
        for obj in &gui_objs {
            if entries.iter().any(|e| e.name == obj.name) {
                continue;
            }
            let tag = |key: &str| -> Option<&str> {
                obj.tags
                    .iter()
                    .rev()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.as_str())
            };
            let label = String::from(tag("label").unwrap_or(&obj.name));
            let desc = String::from(tag("desc").unwrap_or("Cairn GUI application"));
            let icon = match tag("icon") {
                Some(ic) if !ic.is_empty() => String::from(ic),
                _ => obj.name.chars().take(2).collect(),
            };
            entries.push(FbLauncherEntry {
                action: fb_launcher_action::SPAWN_NAME,
                accent_rgb: 0,
                name: obj.name.clone(),
                label,
                desc,
                icon,
            });
        }
        entries.push(FbLauncherEntry {
            action: fb_launcher_action::TOGGLE_DASHBOARD,
            accent_rgb: 0x001D_4ED8,
            name: String::new(),
            label: String::from("System Dashboard"),
            desc: String::from("Toggle telemetry drawer"),
            icon: String::from("≡ "),
        });

        if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fb_svc.publish_launcher(sys, &entries);
        }
    }

    /// Plays Cairn OS's file-backed boot jingle (`cairn-boot-jingle` in `cairn-store`)
    /// over `audio-svc` when the desktop loads, silently skipping if absent or if
    /// `audio-svc` is not running.
    fn play_boot_jingle(&mut self) {
        if self.audio_svc.is_none() {
            return;
        }
        const JINGLE_NAME: &str = "cairn-boot-jingle";
        let Ok(wav_bytes) = self.store_get(JINGLE_NAME) else {
            return;
        };
        if wav_bytes.is_empty() {
            return;
        }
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

    /// Cleanly tears down an exited or closed GUI client domain and frees all of its
    /// `fb-svc`, `audio-svc`, `pty-svc`, paired `sh`, and `proc` resources.
    fn teardown_gui_client(&mut self, proc: GuiClientProc) {
        self.sak_inbox.revoke_domain(proc.dom_id);
        if self.sak_inbox.take_badge_dirty() {
            self.publish_sak_inbox_badge();
        }
        // Stop the GUI client domain FIRST before revoking/unmapping its `proc`, `pty`, `audio`,
        // or `fb` peer rings so an active vcore cannot wake from `OP_WAIT_ANY` and page-fault on
        // a yanked `PEER_PROD_VA` (`0x0200_0000`) or `FB_RING_VA` (`0x0C40_0000`).
        let still_tracked = self.tracked.iter().any(|d| d.cap_id == proc.dom_cap);
        if still_tracked {
            self.tracked.retain(|d| d.cap_id != proc.dom_cap);
            self.revoke_cascade(proc.dom_cap);
            self.revoke_cascade(proc.quota_cap);
        }
        if let Some(sh) = proc.sh_session {
            self.teardown_gui_sh_session(sh);
        }
        if let Some((pty_id, mtok, pslot, pep, pgen)) = proc.pty_master {
            if pgen == self.pty_svc_gen
                && let Some((pty_svc, _, _)) = self.pty_svc.as_mut()
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = pty_svc.close(sys, pty_id, mtok);
            }
            self.detach_pty_client_slot(pslot, pep, pgen);
        }
        if let Some(pch) = proc.proc_channel {
            self.teardown_gui_proc_channel(pch);
        }
        if let Some(aslot) = proc.audio_slot
            && let Some((audio_svc, _, _)) = self.audio_svc.as_mut()
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = audio_svc.detach_client(sys, aslot);
        }
        if let Some(aep) = proc.audio_ep_cap {
            self.revoke_cascade(aep);
        }
        if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fb_svc.detach_client(sys, proc.slot);
        }
        self.revoke_cascade(proc.fb_ep_cap);
    }

    /// Snapshots Ring-0 telemetry for all supervisor-tracked domains and publishes it to
    /// `fb-svc` via [`fb_op::PUBLISH_DOMAINS`] for authorized `System`-tier monitors (`gtop`).
    fn publish_gui_domains(&mut self) {
        if self.fb_svc.is_none() {
            return;
        }
        let mut records = Vec::with_capacity(self.tracked.len().min(48));
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            for d in self.tracked.iter().take(48) {
                let state = if d.cap_id == CapId::INVALID {
                    domain_state::EXITED as u8
                } else {
                    match submit_checked(
                        sys,
                        sqe_inspect_domain(d.cap_id, bump_ud(&mut self.next_ud)),
                    ) {
                        Ok(cqe) => cqe.result.clamp(0, 255) as u8,
                        Err(_) => domain_state::EXITED as u8,
                    }
                };
                let mut ring_enters = 0u64;
                let mut sqes_processed = 0u64;
                let mut faults_total = 0u64;
                let mut quota_used = 0u64;
                let mut quota_limit = 0u64;
                let mut tap_active = false;
                if d.cap_id != CapId::INVALID
                    && submit_checked(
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
    /// `gtop`) in response to `Super+Enter`, `Super+T`/`Super+M`, status-bar/drawer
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

        self.publish_gui_launcher();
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

        self.play_boot_jingle();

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
                    let mut revoked_any = false;
                    for slot in 0..MAX_FB_CLIENTS {
                        if (poll.closed_client_mask & (1u32 << slot)) == 0 {
                            continue;
                        }
                        let is_admin_slot = gui_clients[slot].as_ref().is_some_and(|p| {
                            p.sh_session.as_ref().is_some_and(|s| s.is_admin)
                                || p.proc_channel.as_ref().is_some_and(|c| c.allow_sys_ops)
                        });
                        if is_admin_slot {
                            // Leaving SAK immediately revokes & tears down the System admin console.
                            if let Some(dead) = gui_clients[slot].take() {
                                self.teardown_gui_client(dead);
                                revoked_any = true;
                            }
                        } else if let Some(p) = gui_clients[slot].as_mut()
                            && p.close_grace_ticks == 0
                        {
                            p.close_grace_ticks = 1;
                        }
                    }
                    if revoked_any {
                        self.publish_gui_domains();
                    }
                }
                if poll.app_kind == fb_spawn_app::NONE {
                    break;
                }
                if poll.app_kind == fb_spawn_app::SCREENSHOT {
                    self.handle_gui_screenshot();
                    continue;
                }
                if let Some(free_slot) = gui_clients.iter().position(Option::is_none) {
                    let spawned = if poll.app_kind == fb_spawn_app::BY_NAME {
                        let req_name = String::from(poll.app_name_str());
                        self.spawn_gui_client_by_name(free_slot, &req_name, &mut term_seq)
                    } else {
                        let label = match poll.app_kind {
                            fb_spawn_app::MONITOR => "gtop",
                            fb_spawn_app::CLOCK => "gclock",
                            fb_spawn_app::TRACKER => "tracker",
                            fb_spawn_app::SAK_ADMIN => "term --sak",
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
                        self.publish_gui_launcher();
        self.publish_gui_domains();
                    }
                }
            }

            // 2b. Service active GUI clients' secondary `cairn.proc.v1` channels (`fs`, `store`, `spawn`).
            let mut any_proc_work = false;
            for slot in 0..MAX_FB_CLIENTS {
                let Some(mut pch) = gui_clients[slot]
                    .as_mut()
                    .and_then(|p| p.proc_channel.take())
                else {
                    continue;
                };
                let expected_slot = pch.slab.slab_slot();
                let expected_gen = pch.slab.slab_gen();
                let mut handled = false;
                let mut client_exited = false;
                let mut peer_stalled = false;
                let client_dom_id = gui_clients[slot].as_ref().map(|p| p.dom_id).unwrap_or(0);
                let active_fs_dir_cap = self.resolve_child_fs_cap(&mut pch.fs_dir_cap, pch.caps);
                {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    let init_dom_id = self.boot.domain_id;
                    let pending_put = pch.pending_store_put.take();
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
                        prog_name: pch.name.as_str(),
                        init_dom_id,
                        caller_dom_id: client_dom_id,
                        caller_tier: if pch.allow_sys_ops {
                            TrustTier::System
                        } else {
                            TrustTier::User
                        },
                        sak_inbox: &mut self.sak_inbox,
                        tracked: &mut self.tracked,
                        allow_sys_ops: pch.allow_sys_ops,
                        nested_child_depth: 0,
                        capture_stdout: None,
                        pending_store_put: pending_put,
                        denied_caps: ProcCaps::NONE,
                        shutdown_requested: None,
                    };
                    pch.peer_cons.clear_notify_on_empty();
                    let mut batch = 0usize;
                    let effective_caps = pch.caps | io.sak_inbox.extra_caps_for_domain(client_dom_id);
                    while batch < MAX_PROC_SQE_BATCH
                        && let Some(sqe) = pch.peer_cons.pop_sqe()
                    {
                        batch += 1;
                        handled = true;
                        let (reply, sqe_exited) = dispatch_proc_sqe(
                            sqe,
                            &mut pch.slab,
                            &mut pch.inflight,
                            expected_slot,
                            expected_gen,
                            false,
                            effective_caps,
                            sys,
                            &mut self.next_ud,
                            &mut io,
                            &mut pch.exit_code,
                        );
                        if sqe_exited {
                            client_exited = true;
                        }
                        if !push_proc_cqe(&mut pch.peer_cons, sys, reply) {
                            peer_stalled = true;
                            break;
                        }
                    }
                    let shutdown_req = io.shutdown_requested;
                    pch.pending_store_put = io.pending_store_put.take();
                    if let Some(code) = shutdown_req {
                        self.shutdown(code);
                    }
                    if handled {
                        pch.peer_cons.commit_sq();
                        let needs_notify = pch.peer_cons.flush_cq_needs_notify();
                        if needs_notify && pch.db_cap != CapId::INVALID {
                            let db_ud = bump_ud(&mut self.next_ud);
                            if sys.push_doorbell_ring(pch.db_cap, db_ud).is_ok() {
                                let _ = sys.submit();
                                let _ = sys.drain_cq(|_| {});
                            }
                        }
                    }
                }
                if handled {
                    any_proc_work = true;
                }
                if self.sak_inbox.take_badge_dirty() {
                    self.publish_sak_inbox_badge();
                }
                if let Some(p) = gui_clients[slot].as_mut() {
                    if (client_exited || peer_stalled) && p.close_grace_ticks < 6 {
                        p.close_grace_ticks = 6;
                    }
                    p.proc_channel = Some(pch);
                } else {
                    self.teardown_gui_proc_channel(pch);
                }
            }

            // 2c. Service paired real `sh` (`cairn-sh`) domains behind GUI `term` windows over `cairn.sh.v1`.
            for slot in 0..MAX_FB_CLIENTS {
                let Some(mut sh) = gui_clients[slot]
                    .as_mut()
                    .and_then(|p| p.sh_session.take())
                else {
                    continue;
                };
                sh.peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut peer_stalled = false;
                let prev_pty = self.active_pty_io;
                self.active_pty_io = Some((sh.pty_id, sh.slave_token));
                let mut batch = 0usize;
                while batch < MAX_PROC_SQE_BATCH
                    && let Some(sqe) = sh.peer_cons.pop_sqe()
                {
                    batch += 1;
                    handled = true;
                    let sh_caller_id = 0x8000_0000u32 | sh.pty_id;
                    let (reply, _) = self.handle_sh_rpc_sqe_with_priv(
                        sqe,
                        sh.slab,
                        sh.is_admin,
                        sh_caller_id,
                    );
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    if !push_proc_cqe(&mut sh.peer_cons, sys, reply) {
                        peer_stalled = true;
                        break;
                    }
                }
                self.active_pty_io = prev_pty;
                if handled {
                    any_proc_work = true;
                    sh.peer_cons.commit_sq();
                    if sh.peer_cons.flush_cq_needs_notify() {
                        let ud = self.alloc_ud();
                        let _ = self.submit(Sqe {
                            opcode: opcode::OP_DOORBELL_RING,
                            cap_or_grant: sh.db_cap.raw(),
                            user_data: ud,
                            ..Sqe::default()
                        });
                    }
                }
                if peer_stalled {
                    self.teardown_gui_sh_session(sh);
                    if let Some(p) = gui_clients[slot].as_mut()
                        && p.close_grace_ticks < 6
                    {
                        p.close_grace_ticks = 6;
                    }
                } else if let Some(p) = gui_clients[slot].as_mut() {
                    p.sh_session = Some(sh);
                } else {
                    self.teardown_gui_sh_session(sh);
                }
            }

            // 2d. Poll background jobs (`sshd &`, `httpd &`, etc.) started from GUI terminals.
            if self.poll_background_jobs() {
                any_proc_work = true;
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
                            if state == domain_state::FAULTED {
                                self.record_domain_crash(
                                    dead.dom_cap,
                                    dead.dom_id,
                                    &alias,
                                    0,
                                    cairn_svc::crash::crash_fault::PAGE_FAULT,
                                );
                            }
                            let msg = format!(
                                "\x1b[1;31m[{secs:5}.{us:06}] [fault] GUI app '{alias}' (dom {}, slot {}) faulted (state={state} marker={marker:#x}) — cleaning up window & reclaiming quota\x1b[0m\r\n",
                                dead.dom_id, dead.slot
                            );
                            self.write_str(&msg);
                            if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
                                let sys = self.sys.as_mut().expect("SystemRing missing");
                                let body = format!("'{alias}' (dom {}) faulted", dead.dom_id);
                                let _ = fb_svc.post_toast(sys, "App Crashed", &body, 0x00EF_4444);
                            }
                        }
                        self.teardown_gui_client(dead);
                        reaped_any = true;
                    }
                }
            }
            if reaped_any {
                self.publish_gui_launcher();
        self.publish_gui_domains();
            }

            // 4. Periodically publish live domain telemetry (~1 s), launcher list (~3 s),
            //    and check service health without hammering CPU 0 while idle.
            poll_ticks = poll_ticks.wrapping_add(1);
            if poll_ticks % 28 == 0 {
                self.publish_gui_domains();
            }
            if poll_ticks % 84 == 0 {
                self.publish_gui_launcher();
            }
            if poll_ticks % 28 == 14 {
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

            if any_proc_work {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
                continue;
            }
            // Wakes immediately on any client `cairn.proc.v1` / `cairn.sh.v1` doorbell via
            // `SELF_SYSTEM_RING`, or after 35 ms to poll `fb-svc` spawn/close queue cleanly.
            let wait_ud = self.alloc_ud();
            if let Some(sys) = self.sys.as_mut() {
                let _ = sys.park_until_wakeup(35_000_000, wait_ud);
            }
        }
    }

    /// Pulls a pending compositor PNG screenshot over `cairn.fb.v1`, persists it to
    /// `cairn-store` (`kind=image, format=png, role=screenshot`) and `/ext4/screenshots/`
    /// (when `/ext4` is mounted), and displays a desktop toast confirmation.
    fn handle_gui_screenshot(&mut self) {
        let png_bytes = if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            match fb_svc.read_screenshot(sys) {
                Ok(bytes) if !bytes.is_empty() => bytes,
                _ => return,
            }
        } else {
            return;
        };

        let secs = self.monotonic_ns() / 1_000_000_000;
        let name = format!("screenshot-{secs}.png");
        let tags = [
            ("kind", "image"),
            ("format", "png"),
            ("role", "screenshot"),
        ];

        let mut saved_store = false;
        if let Some((store_svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if store_svc.put_chunked(sys, &name, &tags, &png_bytes).is_ok() {
                saved_store = true;
            }
        } else if let Some(store) = self.store.as_mut()
            && store.put_named(&name, &tags, &png_bytes).is_ok()
        {
            saved_store = true;
        }

        let mut saved_ext4 = false;
        if let Some((fs_svc, _, _, root_cap)) = self.fs_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fs_svc.mkdir(sys, *root_cap, "ext4/screenshots");
            let rel_path = format!("ext4/screenshots/{name}");
            if fs_svc.write_file(sys, *root_cap, &rel_path, &png_bytes).is_ok() {
                saved_ext4 = true;
            }
        }

        let kb = png_bytes.len().div_ceil(1024);
        let (title, body, accent) = match (saved_store, saved_ext4) {
            (true, true) => (
                "Screenshot Saved",
                format!("{name} ({kb}K -> store+/ext4)"),
                0x0022_C55E,
            ),
            (true, false) => (
                "Screenshot Saved",
                format!("{name} ({kb}K -> store)"),
                0x0022_C55E,
            ),
            (false, true) => (
                "Screenshot Saved",
                format!("/ext4/screenshots/{name} ({kb}K)"),
                0x0022_C55E,
            ),
            (false, false) => (
                "Screenshot Failed",
                String::from("Could not write to store or /ext4"),
                0x00EF_4444,
            ),
        };
        let log_line = format!("\x1b[36m[gui]\x1b[0m {title}: {body}\r\n");
        self.write_str(&log_line);

        if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fb_svc.post_toast(sys, title, &body, accent);
        }
    }

    pub(crate) fn autostart_boot_tree_services(&mut self) {
        let start_ns = self.monotonic_ns();
        let start_s = start_ns / 1_000_000_000;
        let start_us = (start_ns % 1_000_000_000) / 1_000;

        macro_rules! autostart_one {
            ($cond:expr, $names:expr, $alias:expr, $elf:expr, $quota_cap:expr, $spawn:ident, $banner:expr) => {{
                let mut spawned_id = 0u32;
                if $cond {
                    let (policy, quota_bytes) =
                        self.boot_tree_service_policy($names, RestartPolicy::OnFault);
                    if let Some((dom_cap, dom_id)) = self.$spawn(quota_bytes) {
                        if let Some(label) = $banner {
                            self.write_str(label);
                        }
                        spawned_id = dom_id;
                        self.track_system_service(
                            $alias,
                            $elf,
                            dom_cap,
                            dom_id,
                            $quota_cap,
                            quota_bytes,
                            policy,
                        );
                    }
                }
                spawned_id
            }};
        }

        // 1. Autostart core services (`broker`, `tty`, `store`, `fs`, `net`, `vault`, `pty`).
        let hdr = format!("[{start_s:5}.{start_us:06}] [boot] services:");
        self.write_str(&hdr);
        let broker_dom_id = autostart_one!(
            self.broker.is_none(),
            &["broker", "broker-svc"],
            "broker-svc",
            "broker-svc",
            CAP_SHELL_BROKER_QUOTA,
            spawn_broker_svc_instance,
            Some(" broker")
        );
        let tty_dom_id = autostart_one!(
            self.tty.is_none(),
            &["tty", "tty-svc"],
            "tty",
            "tty-svc",
            CAP_SHELL_TTY_QUOTA,
            spawn_tty_svc_instance,
            Some(" tty")
        );
        let store_dom_id = autostart_one!(
            self.store_svc.is_none() && self.store.is_none(),
            &["store", "store-svc"],
            "store",
            "store-svc",
            CAP_SHELL_STORE_QUOTA,
            spawn_store_svc_instance,
            Some(" store")
        );
        let _ = autostart_one!(
            self.fs_svc.is_none() && self.ext4.is_none(),
            &["fs", "fs-svc"],
            "fs",
            "fs-svc",
            CAP_FS_SVC_QUOTA,
            spawn_fs_svc_instance,
            Some(" fs")
        );
        let net_dom_id = autostart_one!(
            self.net_svc.is_none() && self.net.is_none(),
            &["net", "net-svc"],
            "net",
            "net-svc",
            CAP_SHELL_NET_QUOTA,
            spawn_net_svc_instance,
            Some(" net")
        );
        let _ = autostart_one!(
            self.vault_svc.is_none(),
            &["vault", "vault-svc"],
            "vault",
            "vault-svc",
            CAP_VAULT_SVC_QUOTA,
            spawn_vault_svc_instance,
            Some(" vault")
        );
        let _ = autostart_one!(
            self.pty_svc.is_none(),
            &["pty", "pty-svc"],
            "pty",
            "pty-svc",
            CAP_PTY_SVC_QUOTA,
            spawn_pty_svc_instance,
            None
        );

        // 2. Autostart `usb-svc` when PCIe xHCI is present, followed by isolated `hid-svc`.
        let has_xhci = self.usb_svc.is_none() && self.has_xhci_pci();
        let _ = autostart_one!(
            has_xhci,
            &["usb", "usb-svc"],
            "usb",
            "usb-svc",
            CAP_USB_SVC_QUOTA,
            spawn_usb_svc_instance,
            None
        );
        let _ = autostart_one!(
            self.hid_svc.is_none() && self.usb_svc.is_some(),
            &["hid", "hid-svc"],
            "hid",
            "hid-svc",
            CAP_HID_SVC_QUOTA,
            spawn_hid_svc_instance,
            None
        );

        // 3. Autostart system services (`time`, `log`, `session`, `crash`, `dns`, `dev`).
        let _ = autostart_one!(
            self.time_svc.is_none(),
            &["time", "time-svc"],
            "time",
            "time-svc",
            CAP_TIME_SVC_QUOTA,
            spawn_time_svc_instance,
            None
        );
        let _ = autostart_one!(
            self.log_svc.is_none(),
            &["log", "log-svc"],
            "log",
            "log-svc",
            CAP_LOG_SVC_QUOTA,
            spawn_log_svc_instance,
            None
        );
        let _ = autostart_one!(
            self.session_svc.is_none(),
            &["session", "session-svc"],
            "session",
            "session-svc",
            CAP_SESSION_SVC_QUOTA,
            spawn_session_svc_instance,
            None
        );
        let _ = autostart_one!(
            self.crash_svc.is_none(),
            &["crash", "crash-svc"],
            "crash",
            "crash-svc",
            CAP_CRASH_SVC_QUOTA,
            spawn_crash_svc_instance,
            None
        );
        let _ = autostart_one!(
            self.dns_svc.is_none(),
            &["dns", "dns-svc"],
            "dns",
            "dns-svc",
            CAP_DNS_SVC_QUOTA,
            spawn_dns_svc_instance,
            None
        );
        let _ = autostart_one!(
            self.dev_svc.is_none(),
            &["dev", "dev-svc"],
            "dev",
            "dev-svc",
            CAP_DEV_SVC_QUOTA,
            spawn_dev_svc_instance,
            None
        );

        // 4. Register core boot-tree services in broker-svc.
        self.register_core_broker_records(broker_dom_id, tty_dom_id, store_dom_id, net_dom_id);

        // 5. Autostart fb-svc and audio-svc only when their PCI devices are present.
        if self.start_fb_svc_if_present() {
            self.write_str(" fb");
        }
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

    /// Quiesces `fb-svc` before user GUI clients are revoked so `fb-svc` unmaps all client
    /// `MemoryObject` surfaces and parks without blitting, while deferring `dom_cap` and
    /// `CAP_FB_SVC_QUOTA` revocation until after `stop_tracked_user_domains()` so live GUI
    /// clients (e.g. `term`) never fault reading revoked peer ring pages.
    pub(crate) fn shutdown_fb_svc_first(&mut self) -> Option<(CapId, Option<(CapId, u32)>, CapId)> {
        let (mut client, dom_cap, db_cap, _) = self.fb_svc.take()?;
        let ep = self.fb_ep.take();
        let ud_ins = self.alloc_ud();
        let is_live = matches!(
            self.submit(cairn_test::sqe_inspect_domain(dom_cap, ud_ins)),
            Ok(info)
                if info.result != cairn_test::domain_state::EXITED
                    && info.result != cairn_test::domain_state::FAULTED
        );
        if is_live {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_service(sys);
        }
        self.tracked.retain(|d| d.cap_id != dom_cap);
        Some((dom_cap, ep, db_cap))
    }

    pub(crate) fn finish_fb_svc_shutdown(
        &mut self,
        pending: Option<(CapId, Option<(CapId, u32)>, CapId)>,
    ) {
        if let Some((dom_cap, ep, db_cap)) = pending {
            self.teardown_ring_service_caps(dom_cap, ep, db_cap, CAP_FB_SVC_QUOTA, FB_SVC_RING_VA);
        }
    }

    pub(crate) fn shutdown_boot_tree_services(&mut self) {
        let s = self.audio_svc.take();
        let ep = self.audio_ep.take();
        self.shutdown_ring_service(s, ep, CAP_AUDIO_SVC_QUOTA, AUDIO_SVC_RING_VA);

        let s = self.dev_svc.take();
        let ep = self.dev_ep.take();
        self.shutdown_ring_service(s, ep, CAP_DEV_SVC_QUOTA, DEV_SVC_RING_VA);

        let s = self.dns_svc.take();
        let ep = self.dns_ep.take();
        self.shutdown_ring_service(s, ep, CAP_DNS_SVC_QUOTA, DNS_SVC_RING_VA);

        let s = self.crash_svc.take();
        let ep = self.crash_ep.take();
        self.shutdown_ring_service(s, ep, CAP_CRASH_SVC_QUOTA, CRASH_SVC_RING_VA);

        if self.session_svc.is_some() {
            self.active_session = None;
        }
        let s = self.session_svc.take();
        let ep = self.session_ep.take();
        self.shutdown_ring_service(s, ep, CAP_SESSION_SVC_QUOTA, SESSION_SVC_RING_VA);

        let s = self.log_svc.take();
        let ep = self.log_ep.take();
        self.shutdown_ring_service(s, ep, CAP_LOG_SVC_QUOTA, LOG_SVC_RING_VA);

        let s = self.time_svc.take();
        let ep = self.time_ep.take();
        self.shutdown_ring_service(s, ep, CAP_TIME_SVC_QUOTA, TIME_SVC_RING_VA);

        if let Some((dom_cap, ep_cap, client_slot)) = self.hid_svc.take() {
            self.revoke_cascade(dom_cap);
            if let Some((usb_svc, _, _)) = self.usb_svc.as_mut() {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = detach_usb_direct_client(sys, usb_svc, client_slot);
            }
            let _ = self.hid_ep.take();
            self.revoke_cascade(ep_cap);
            self.revoke_cascade(CAP_HID_SVC_QUOTA);
            self.tracked.retain(|d| d.cap_id != dom_cap);
        }

        let s = self.usb_svc.take();
        let ep = self.usb_ep.take();
        self.shutdown_ring_service(s, ep, CAP_USB_SVC_QUOTA, USB_SVC_RING_VA);

        let s = self.pty_svc.take();
        let ep = self.pty_ep.take();
        self.shutdown_ring_service(s, ep, CAP_PTY_SVC_QUOTA, PTY_SVC_RING_VA);

        let s = self.vault_svc.take();
        let ep = self.vault_ep.take();
        self.shutdown_ring_service(s, ep, CAP_VAULT_SVC_QUOTA, VAULT_SVC_RING_VA);

        let s = self.fb_svc.take().map(|(c, d, db, _)| (c, d, db));
        let ep = self.fb_ep.take();
        self.shutdown_ring_service(s, ep, CAP_FB_SVC_QUOTA, FB_SVC_RING_VA);

        let s = self.fs_svc.take().map(|(c, d, db, _)| (c, d, db));
        let ep = self.fs_ep.take();
        self.shutdown_ring_service(s, ep, CAP_FS_SVC_QUOTA, FS_SVC_RING_VA);

        let s = self.store_svc.take();
        let ep = self.store_ep.take();
        self.shutdown_ring_service(s, ep, CAP_SHELL_STORE_QUOTA, STORE_SVC_RING_VA);

        let s = self.net_svc.take();
        let ep = self.net_ep.take();
        self.shutdown_ring_service(s, ep, CAP_SHELL_NET_QUOTA, NET_SVC_RING_VA);

        let s = self.tty.take();
        let ep = self.tty_ep.take();
        self.shutdown_ring_service(s, ep, CAP_SHELL_TTY_QUOTA, TTY_SVC_RING_VA);

        let s = self.broker.take();
        let ep = self.broker_ep.take();
        self.shutdown_ring_service(s, ep, CAP_SHELL_BROKER_QUOTA, BROKER_RING_VA);
    }
}
