//! `boot.tree` service autostart, core service spawning, broker registration, and teardown.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_sh::{BootNode, parse_boot_tree};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes};
use cairn_svc::store_svc::StoreServiceClient;
use cairn_svc::{BrokerClient, BrokerRecord, NetServiceClient, TtyServiceClient};
use cairn_test::{
    CapId, Sqe, TrustTier, opcode, spawn_role, sqe_cap_revoke, sqe_flags, sqe_quota_split,
};

use super::rings::{attach_producer_ring, attach_producer_ring_with_endpoint, unmap_peer_ring};
use super::{DEFAULT_MAX_SUPERVISED_RESTARTS, RestartPolicy, TrackedDomain};
use crate::sh_host::InitShellHost;
use crate::{
    BLK_SVC_IPC_GROUP, BROKER_IPC_GROUP, BROKER_RING_VA, CAP_SHELL_BROKER_QUOTA,
    CAP_SHELL_NET_QUOTA, CAP_SHELL_STORE_ENDPOINT, CAP_SHELL_STORE_QUOTA, CAP_SHELL_TTY_QUOTA,
    CHILD_DOMAIN_QUOTA_BYTES, NET_SVC_IPC_GROUP, NET_SVC_RING_VA, STORE_SVC_IPC_GROUP,
    STORE_SVC_RING_VA, TTY_SVC_IPC_GROUP, TTY_SVC_RING_VA,
};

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
                BrokerRecord::new(
                    "broker-svc",
                    "cairn.broker.v1",
                    BROKER_IPC_GROUP,
                    broker_dom_id,
                    TrustTier::System as u8,
                    1,
                ),
                BrokerRecord::new(
                    "tty0",
                    "cairn.tty.v1",
                    TTY_SVC_IPC_GROUP,
                    tty_dom_id,
                    TrustTier::System as u8,
                    if tty_dom_id != 0 { 1 } else { 0 },
                ),
                BrokerRecord::new(
                    "blk0",
                    "cairn.blk.v1",
                    BLK_SVC_IPC_GROUP,
                    init_dom_id,
                    TrustTier::System as u8,
                    1,
                ),
                BrokerRecord::new(
                    "ext4",
                    "cairn.fs.ext4.v1",
                    0,
                    init_dom_id,
                    TrustTier::System as u8,
                    1,
                ),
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
            ];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            for rec in &records {
                let _ = broker.register(sys, rec);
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
    }

    pub(crate) fn shutdown_boot_tree_services(&mut self) {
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
