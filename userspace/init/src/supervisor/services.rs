//! `boot.tree` service autostart, core service spawning, broker registration, and teardown.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_sh::{BootNode, SAK_BYTE, ShellHost, parse_boot_tree};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes};
use cairn_svc::fb::{FB_SVC_PROTOCOL, FbServiceClient};
use cairn_svc::store_svc::StoreServiceClient;
use cairn_svc::{
    BrokerClient, BrokerRecord, LAUNCH_FLAG_INTERACTIVE, LAUNCH_SLAB_SLOT_IDX, LaunchProp,
    LaunchPropValue, NetServiceClient, TtyServiceClient, encode_launch_block_with_props,
};
use cairn_test::{
    CapId, PAGE_SIZE, SlabView, Sqe, TrustTier, domain_state, enter_flags, opcode, pci_query,
    ring_enter, spawn_role, sqe_cap_revoke, sqe_flags, sqe_inspect_domain, sqe_pci_enum_info,
    sqe_quota_split,
};

use super::rings::{
    attach_producer_ring, attach_producer_ring_full, attach_producer_ring_with_endpoint,
    unmap_peer_ring,
};
use super::{DEFAULT_MAX_SUPERVISED_RESTARTS, RestartPolicy, TrackedDomain};
use crate::sh_host::{FbChannelMeta, InitShellHost};
use crate::{
    BLK_SVC_IPC_GROUP, BROKER_IPC_GROUP, BROKER_RING_VA, CAP_FB_SVC_ENDPOINT, CAP_FB_SVC_QUOTA,
    CAP_SHELL_BROKER_QUOTA, CAP_SHELL_NET_QUOTA, CAP_SHELL_STORE_ENDPOINT, CAP_SHELL_STORE_QUOTA,
    CAP_SHELL_TTY_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, FAIL_MARKER_MASK, FAIL_MARKER_PREFIX,
    FB_SVC_IPC_GROUP, FB_SVC_RING_VA, MAX_PCI_DEVICES, NET_SVC_IPC_GROUP, NET_SVC_RING_VA,
    RING_CREATE_FLAG_RESET, STORE_SVC_IPC_GROUP, STORE_SVC_RING_VA, SUCCESS_MARKER_MASK,
    SUCCESS_MARKER_PREFIX, TTY_SVC_IPC_GROUP, TTY_SVC_RING_VA, proportional_child_quota,
};

const VIRTIO_PCI_VENDOR: u16 = 0x1AF4;
const VIRTIO_GPU_PCI_DEVICE: u16 = 0x1050;
const FB_SVC_MIN_QUOTA_BYTES: u64 = 48 * 1024 * 1024;

// Kernel-assigned child peer ring VAs and bootstrap CSpace slots for IPC-paired domains.
const CHILD_PEER_PROD_VA: u64 = 0x0000_0000_0200_0000;
const CHILD_PEER_CONS_VA: u64 = 0x0000_0000_0200_1000;
const CHILD_PEER_SLAB_VA: u64 = 0x0000_0000_0300_0000;
const CHILD_PEER_DOORBELL_CAP: CapId = CapId(10);
const CHILD_PEER_ENDPOINT_CAP: CapId = CapId(11);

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
        if let Some(bytes) = self.archive.find(&with_ext) {
            return Some(bytes);
        }
        match stem {
            "broker-svc" => self.archive.find("brokerd"),
            "brokerd" => self.archive.find("broker-svc"),
            _ => None,
        }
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
                        node.quota_bytes.max(CHILD_DOMAIN_QUOTA_BYTES)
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
        if let Some((broker, _, _)) = self.broker.as_mut() {
            let init_dom_id = self.boot.domain_id;
            let records = [
                (
                    BrokerRecord::new(
                        "broker-svc",
                        "cairn.broker.v1",
                        BROKER_IPC_GROUP,
                        broker_dom_id,
                        TrustTier::System as u8,
                        1,
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "tty0",
                        "cairn.tty.v1",
                        TTY_SVC_IPC_GROUP,
                        tty_dom_id,
                        TrustTier::System as u8,
                        if tty_dom_id != 0 { 1 } else { 0 },
                    ),
                    TrustTier::User,
                ),
                (
                    BrokerRecord::new(
                        "blk0",
                        "cairn.blk.v1",
                        BLK_SVC_IPC_GROUP,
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
                        "store0",
                        "cairn.store.v1",
                        if store_dom_id != 0 {
                            STORE_SVC_IPC_GROUP
                        } else {
                            0
                        },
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
                        "net0",
                        "cairn.net.v1",
                        if net_dom_id != 0 {
                            NET_SVC_IPC_GROUP
                        } else {
                            0
                        },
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
            ];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            for (rec, max_client_tier) in &records {
                let _ = broker.register_with_acl(sys, rec, init_dom_id, *max_client_tier);
            }
        }
    }

    pub(super) fn spawn_broker_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.find_archive_elf("broker-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            attach_producer_ring(sys, &mut self.next_ud, BROKER_IPC_GROUP, BROKER_RING_VA)
        };
        let (prod, slab, db_cap) = attach_res.ok()?;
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
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, BROKER_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_SHELL_BROKER_QUOTA,
            trust_tier: TrustTier::System,
            ipc_group: BROKER_IPC_GROUP,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            self.broker = Some((BrokerClient::new(prod, slab, db_cap), dom_cap, db_cap));
            Some((dom_cap, dom_id))
        } else {
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                CAP_SHELL_BROKER_QUOTA,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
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
            attach_producer_ring(sys, &mut self.next_ud, TTY_SVC_IPC_GROUP, TTY_SVC_RING_VA)
        };
        let (prod, slab, db_cap) = attach_res.ok()?;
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
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_SHELL_TTY_QUOTA,
            trust_tier: TrustTier::System,
            ipc_group: TTY_SVC_IPC_GROUP,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut tty_client = TtyServiceClient::new(prod, slab, db_cap);
            let irq_ok = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                tty_client.attach_irq(sys).is_ok()
            };
            if irq_ok {
                self.tty = Some((tty_client, dom_cap, db_cap));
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
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
        None
    }

    pub(super) fn spawn_store_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.find_archive_elf("store-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            attach_producer_ring_with_endpoint(
                sys,
                &mut self.next_ud,
                STORE_SVC_IPC_GROUP,
                STORE_SVC_RING_VA,
                CAP_SHELL_STORE_ENDPOINT,
            )
        };
        let (prod, slab, db_cap) = attach_res.ok()?;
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
            let _ = self.submit(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: CAP_SHELL_STORE_ENDPOINT.raw(),
                user_data: ud_ep,
                ..Sqe::default()
            });
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, STORE_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_SHELL_STORE_QUOTA,
            trust_tier: TrustTier::System,
            ipc_group: STORE_SVC_IPC_GROUP,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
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
                self.store_svc = Some((client, dom_cap, db_cap));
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
        let _ = self.submit(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: CAP_SHELL_STORE_ENDPOINT.raw(),
            user_data: ud_ep,
            ..Sqe::default()
        });
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, STORE_SVC_RING_VA);
        None
    }

    pub(super) fn spawn_net_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
        let elf_bytes = self.find_archive_elf("net-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            attach_producer_ring(sys, &mut self.next_ud, NET_SVC_IPC_GROUP, NET_SVC_RING_VA)
        };
        let (prod, slab, db_cap) = attach_res.ok()?;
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
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, NET_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_SHELL_NET_QUOTA,
            trust_tier: TrustTier::System,
            ipc_group: NET_SVC_IPC_GROUP,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client = NetServiceClient::new(prod, slab, db_cap);
            let link_up = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.info(sys).ok().is_some_and(|i| i.link_up != 0)
            };
            if link_up {
                self.net_svc = Some((client, dom_cap, db_cap));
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
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, NET_SVC_RING_VA);
        None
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
        let elf_bytes = self.find_archive_elf("fb-svc")?;
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            attach_producer_ring_full(
                sys,
                &mut self.next_ud,
                FB_SVC_IPC_GROUP,
                FB_SVC_RING_VA,
                CAP_FB_SVC_ENDPOINT,
                RING_CREATE_FLAG_RESET,
            )
        };
        let (prod, slab, db_cap, ring_len) = attach_res.ok()?;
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
            let _ = self.submit(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: CAP_FB_SVC_ENDPOINT.raw(),
                user_data: ud_ep,
                ..Sqe::default()
            });
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, FB_SVC_RING_VA);
            return None;
        }
        let cfg = SpawnConfig {
            quota_cap: CAP_FB_SVC_QUOTA,
            trust_tier: TrustTier::System,
            ipc_group: FB_SVC_IPC_GROUP,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, elf_bytes, cfg, &mut self.next_ud)
        };
        if let Ok((dom_cap, dom_id)) = spawn_res {
            let mut client =
                FbServiceClient::new(prod, slab, db_cap).with_endpoint(CAP_FB_SVC_ENDPOINT);
            let ready = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                client.info(sys).is_ok()
            };
            if ready {
                self.fb_svc = Some((client, dom_cap, db_cap, meta));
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
        let _ = self.submit(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: CAP_FB_SVC_ENDPOINT.raw(),
            user_data: ud_ep,
            ..Sqe::default()
        });
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, FB_SVC_RING_VA);
        None
    }

    /// Probes PCIe ECAM for a VirtIO-GPU 2D device (`1af4:1050`) and spawns `fb-svc`
    /// (`cairn.fb.v1`) on [`FB_SVC_IPC_GROUP`] if present. Skips immediately with zero
    /// overhead on headless systems (CI / `just shell`).
    pub(crate) fn start_fb_svc_if_present(&mut self) -> bool {
        if self.fb_svc.is_some() {
            return true;
        }
        if !self.has_virtio_gpu_pci() {
            return false;
        }
        let (policy, parsed_quota) =
            self.boot_tree_service_policy(&["fb0", "fb-svc"], RestartPolicy::OnFault);
        let quota_bytes = parsed_quota.max(FB_SVC_MIN_QUOTA_BYTES);
        if let Some((dom_cap, dom_id)) = self.spawn_fb_svc_instance(quota_bytes) {
            self.tracked.push(TrackedDomain {
                alias: String::from("fb0"),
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
            });
            if let Some((broker, _, _)) = self.broker.as_mut() {
                let init_dom_id = self.boot.domain_id;
                let rec = BrokerRecord::new(
                    "fb0",
                    FB_SVC_PROTOCOL,
                    FB_SVC_IPC_GROUP,
                    dom_id,
                    TrustTier::System as u8,
                    1,
                );
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = broker.register_with_acl(sys, &rec, init_dom_id, TrustTier::User);
            }
            return true;
        }
        false
    }

    /// Re-attaches `init` as the producer endpoint of [`FB_SVC_IPC_GROUP`] without resetting
    /// the live ring pages, resyncing `RingProducer` counters and retargeting `db_to_prod`
    /// back to `init` after a graphical client (`term`) exits.
    fn reattach_fb_svc_producer(&mut self) {
        let Some((_, dom_cap, old_db_cap, _)) = self.fb_svc.take() else {
            return;
        };
        let ud_db = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(old_db_cap, sqe_flags::FORCE_CASCADE, ud_db));
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, FB_SVC_RING_VA);
        }
        let reattach = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            attach_producer_ring_full(
                sys,
                &mut self.next_ud,
                FB_SVC_IPC_GROUP,
                FB_SVC_RING_VA,
                CAP_FB_SVC_ENDPOINT,
                0,
            )
        };
        if let Ok((prod, slab, new_db_cap, ring_len)) = reattach {
            let meta = FbChannelMeta {
                ring_len,
                slab_slot: slab.slab_slot(),
                slab_gen: slab.slab_gen(),
                slab_slot_size: slab.slot_size(),
                slab_slot_count: slab.slot_count(),
            };
            let client =
                FbServiceClient::new(prod, slab, new_db_cap).with_endpoint(CAP_FB_SVC_ENDPOINT);
            self.fb_svc = Some((client, dom_cap, new_db_cap, meta));
        }
    }

    /// Live graphical boot mode (`boot_mode == 3`, `module_cmdline: gui`).
    ///
    /// Starts `fb-svc` on VirtIO-GPU (`1af4:1050`), launches the standalone graphical
    /// terminal emulator (`term`) wired directly to `fb-svc`'s SPSC ring + shared
    /// `BufferSlab` + `Doorbell` + `CapEndpoint` via typed `LaunchProp`s in slab slot 15,
    /// and falls back seamlessly to the serial interactive `cairn-sh` shell if `term` exits
    /// or no VirtIO-GPU is present.
    pub(crate) fn run_gui_mode(&mut self) -> ! {
        if !self.start_fb_svc_if_present() {
            self.write_str(
                "\x1b[33m[gui] VirtIO-GPU (1af4:1050) not present; falling back to serial cairn-sh.\x1b[0m\r\n",
            );
            self.run_user_shell_with_sak();
        }

        let Some(term_elf) = self.find_archive_elf("term") else {
            self.write_str(
                "\x1b[33m[gui] 'term' ELF not found in initrd; falling back to serial cairn-sh.\x1b[0m\r\n",
            );
            self.run_user_shell_with_sak();
        };

        let Some((_, _, _, meta)) = self.fb_svc.as_ref().map(|(c, d, b, m)| (c as *const _, *d, *b, *m)) else {
            self.run_user_shell_with_sak();
        };

        // Stage the typed LaunchBlock in FB_SVC_IPC_GROUP's shared BufferSlab slot 15
        // matching the exact `FB_*` launch properties expected by `userspace/term/src/main.rs`.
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
                value: LaunchPropValue::Int(meta.ring_len as i64),
            },
            LaunchProp {
                key: "FB_SLAB_VA",
                value: LaunchPropValue::Int(CHILD_PEER_SLAB_VA as i64),
            },
            LaunchProp {
                key: "FB_SLAB_SLOT",
                value: LaunchPropValue::Int(meta.slab_slot as i64),
            },
            LaunchProp {
                key: "FB_SLAB_GEN",
                value: LaunchPropValue::Int(meta.slab_gen as i64),
            },
            LaunchProp {
                key: "FB_SLAB_SLOT_SIZE",
                value: LaunchPropValue::Int(meta.slab_slot_size as i64),
            },
            LaunchProp {
                key: "FB_SLAB_SLOT_COUNT",
                value: LaunchPropValue::Int(meta.slab_slot_count as i64),
            },
            LaunchProp {
                key: "FB_DOORBELL_CAP",
                value: LaunchPropValue::Cap(CHILD_PEER_DOORBELL_CAP),
            },
            LaunchProp {
                key: "FB_ENDPOINT_CAP",
                value: LaunchPropValue::Cap(CHILD_PEER_ENDPOINT_CAP),
            },
        ];

        let mut fb_slab = unsafe {
            SlabView::new(
                (FB_SVC_RING_VA + (2 * PAGE_SIZE) as u64) as *mut u8,
                meta.slab_slot,
                meta.slab_gen,
                meta.slab_slot_size,
                meta.slab_slot_count,
            )
        };
        let encoded_ok = fb_slab
            .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, meta.slab_slot_size)
            .is_some_and(|dst| {
                encode_launch_block_with_props(
                    dst,
                    LAUNCH_FLAG_INTERACTIVE,
                    &["--title", "Cairn Terminal"],
                    &[],
                    &props,
                )
                .is_ok()
            });
        if !encoded_ok {
            self.write_str(
                "\x1b[33m[gui] failed to stage term LaunchBlock; falling back to serial cairn-sh.\x1b[0m\r\n",
            );
            self.run_user_shell_with_sak();
        }

        let Ok(term_quota_slot) = self.alloc_shell_quota_slot() else {
            self.run_user_shell_with_sak();
        };
        let term_quota_bytes = proportional_child_quota(self.sys_info().total_frames);
        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                term_quota_bytes,
                term_quota_slot,
                ud_qs,
            ))
            .is_err()
        {
            self.run_user_shell_with_sak();
        }

        let cfg = SpawnConfig {
            quota_cap: term_quota_slot,
            trust_tier: TrustTier::User,
            ipc_group: FB_SVC_IPC_GROUP,
            role: spawn_role::IPC_PRODUCER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            spawn_elf_from_bytes(sys, term_elf, cfg, &mut self.next_ud)
        };
        let Ok((term_cap, term_dom_id)) = spawn_res else {
            let ud_q = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(
                term_quota_slot,
                sqe_flags::FORCE_CASCADE,
                ud_q,
            ));
            self.write_str(
                "\x1b[33m[gui] failed to spawn graphical term; falling back to serial cairn-sh.\x1b[0m\r\n",
            );
            self.run_user_shell_with_sak();
        };

        self.tracked.push(TrackedDomain {
            alias: String::from("term"),
            cap_id: term_cap,
            domain_id: term_dom_id,
            trust_tier: TrustTier::User,
            quota_cap: Some(term_quota_slot),
            launch_env: Vec::new(),
            elf_name: Some(String::from("term")),
            quota_bytes: term_quota_bytes,
            restart_policy: RestartPolicy::Never,
            restarts: 0,
            max_restarts: 0,
        });

        self.write_str(
            "\x1b[1;36m[gui] fb-svc + graphical term active on VirtIO-GPU (Esc/Ctrl+D in GUI exits to serial shell; Ctrl+] on serial opens Admin).\x1b[0m\r\n",
        );

        let mut poll_ticks = 0u32;
        loop {
            // Check serial input for Secure Attention Key (Ctrl+]) while GUI term runs.
            while let Some(b) = self.read_byte() {
                if b == SAK_BYTE {
                    cairn_sh::run_admin_session(self);
                    self.write_str(
                        "\x1b[32m[SAK] Returned from Admin Console (graphical term still active).\x1b[0m\r\n",
                    );
                }
            }

            let ud_ins = self.alloc_ud();
            match self.submit(sqe_inspect_domain(term_cap, ud_ins)) {
                Ok(info) => {
                    let marker = info.aux64;
                    let exited = info.result == domain_state::EXITED
                        || info.result == domain_state::FAULTED
                        || (marker & SUCCESS_MARKER_MASK) == SUCCESS_MARKER_PREFIX
                        || (marker & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX;
                    if exited {
                        break;
                    }
                }
                Err(_) => break,
            }

            poll_ticks = poll_ticks.wrapping_add(1);
            if poll_ticks % 16 == 0 {
                let _ = self.poll_supervised_restarts();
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

        // Cleanly tear down exited `term` domain and re-attach `init` to `fb-svc`.
        self.tracked.retain(|d| d.cap_id != term_cap);
        let ud_d = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(term_cap, sqe_flags::FORCE_CASCADE, ud_d));
        let ud_q = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(
            term_quota_slot,
            sqe_flags::FORCE_CASCADE,
            ud_q,
        ));
        self.reattach_fb_svc_producer();

        self.write_str(
            "\x1b[33m[gui] graphical term exited; starting serial cairn-sh fallback.\x1b[0m\r\n",
        );
        self.run_user_shell_with_sak()
    }

    pub(crate) fn autostart_boot_tree_services(&mut self) {
        let mut broker_dom_id: u32 = 0;
        let mut tty_dom_id: u32 = 0;
        let mut store_dom_id: u32 = 0;
        let mut net_dom_id: u32 = 0;

        // 1. Autostart out-of-process broker-svc on BROKER_IPC_GROUP.
        if self.broker.is_none() {
            let (policy, quota_bytes) = self.boot_tree_service_policy(
                &["broker", "broker-svc", "brokerd"],
                RestartPolicy::OnFault,
            );
            if let Some((dom_cap, dom_id)) = self.spawn_broker_svc_instance(quota_bytes) {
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
                });
            }
        }

        // 2. Autostart out-of-process tty-svc on TTY_SVC_IPC_GROUP and attach console IRQ.
        if self.tty.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["tty0", "tty-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_tty_svc_instance(quota_bytes) {
                tty_dom_id = dom_id;
                self.tracked.push(TrackedDomain {
                    alias: String::from("tty0"),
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
                });
            }
        }

        // 3. Autostart out-of-process store-svc (`cairn.store.v1`) on STORE_SVC_IPC_GROUP.
        if self.store_svc.is_none() && self.store.is_none() {
            let (policy, quota_bytes) = self.boot_tree_service_policy(
                &["store0", "store", "store-svc"],
                RestartPolicy::OnFault,
            );
            if let Some((dom_cap, dom_id)) = self.spawn_store_svc_instance(quota_bytes) {
                store_dom_id = dom_id;
                self.tracked.push(TrackedDomain {
                    alias: String::from("store0"),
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
                });
            }
        }

        // 4. Autostart out-of-process net-svc (`cairn.net.v1`) on NET_SVC_IPC_GROUP.
        if self.net_svc.is_none() && self.net.is_none() {
            let (policy, quota_bytes) =
                self.boot_tree_service_policy(&["net0", "net-svc"], RestartPolicy::OnFault);
            if let Some((dom_cap, dom_id)) = self.spawn_net_svc_instance(quota_bytes) {
                net_dom_id = dom_id;
                self.tracked.push(TrackedDomain {
                    alias: String::from("net0"),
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
                });
            }
        }

        // 5. Register core boot-tree services in broker-svc.
        self.register_core_broker_records(broker_dom_id, tty_dom_id, store_dom_id, net_dom_id);

        // 6. Autostart fb-svc (`cairn.fb.v1`) only when a VirtIO-GPU PCI device (`1af4:1050`) is present.
        let _ = self.start_fb_svc_if_present();
    }

    pub(crate) fn shutdown_boot_tree_services(&mut self) {
        if let Some((mut fb_svc, dom_cap, db_cap, _)) = self.fb_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = fb_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            let ud_ep = self.alloc_ud();
            let _ = self.submit(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: CAP_FB_SVC_ENDPOINT.raw(),
                user_data: ud_ep,
                ..Sqe::default()
            });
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

        if let Some((mut store_svc, dom_cap, db_cap)) = self.store_svc.take() {
            {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = store_svc.shutdown_service(sys);
            }
            let ud_d = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_d));
            let ud_ep = self.alloc_ud();
            let _ = self.submit(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: CAP_SHELL_STORE_ENDPOINT.raw(),
                user_data: ud_ep,
                ..Sqe::default()
            });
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
