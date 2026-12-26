//! Root supervisor lifecycle, `boot.tree` service autostart, device probing,
//! kernel read-only page mappings, and SPSC ring/slab setup helpers.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU8, Ordering};

use cairn_abi::kmsg::{KernelLogPage, SystemTelemetryPage};
use cairn_ext4::Ext4Volume;
use cairn_fs::virtio::DMA_LEN;
use cairn_fs::{FatKind, FatVolume, VirtioBlkDriver, VirtioRngDriver};
use cairn_net::{DMA_LEN as NET_DMA_LEN, NetConfig, NetStack, VirtioNetDriver};
use cairn_rt::{RingConsumer, RingProducer};
use cairn_sh::{
    BootNode, ShellHost, domain_state_name, iommu_kind_name, parse_boot_tree, trust_tier_name,
};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes};
use cairn_store::CairnStore;
use cairn_svc::store_svc::StoreServiceClient;
use cairn_svc::{BlkServiceClient, BrokerClient, BrokerRecord, NetServiceClient, TtyServiceClient};
use cairn_test::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, SlabView, Sqe, SystemRing, TrustTier,
    boot_module_id, domain_state, errno, opcode, spawn_role, sqe_anon_range_add,
    sqe_boot_module_info, sqe_boot_module_map, sqe_cap_revoke, sqe_flags, sqe_inspect_domain,
    sqe_quota_split,
};

use crate::sh_host::InitShellHost;
use crate::{
    BLK_SVC_IPC_GROUP, BLK_SVC_RING_LEN_BYTES, BLK_SVC_RING_VA, BLK_SVC_SLAB_SLOTS, BLK0_BAR_VA,
    BLK0_DMA_VA, BLK0_IOVA, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA, BLK2_BAR_VA, BLK2_DMA_VA,
    BLK2_IOVA, BROKER_IPC_GROUP, BROKER_RING_VA, CAP_SHELL_BROKER_QUOTA, CAP_SHELL_NET_QUOTA,
    CAP_SHELL_STORE_ENDPOINT, CAP_SHELL_STORE_QUOTA, CAP_SHELL_TTY_QUOTA,
    CHILD_DOMAIN_QUOTA_BYTES, INITRD_VA, KMSG_VA, MAX_BOOT_MODULES, NET_BAR_VA, NET_DMA_VA,
    NET_IOVA, NET_SVC_IPC_GROUP, NET_SVC_RING_VA, RING_CREATE_FLAG_RESET, RNG_BAR_VA, RNG_DMA_VA,
    RNG_IOVA, STORE_SVC_IPC_GROUP, STORE_SVC_RING_VA, SYS_TELEM_VA, TTY_SVC_IPC_GROUP,
    TTY_SVC_RING_VA, bump_ud, submit_checked,
};

static DMA_BUF_READY_MASK: AtomicU8 = AtomicU8::new(0);
static RO_PAGE_READY_MASK: AtomicU8 = AtomicU8::new(0);
const RO_PAGE_KMSG_BIT: u8 = 1 << 0;
const RO_PAGE_SYS_TELEM_BIT: u8 = 1 << 1;

pub(crate) fn ensure_kmsg_mapped(sys: &mut SystemRing, next_ud: &mut u64) -> Result<&'static KernelLogPage, i64> {
    if (RO_PAGE_READY_MASK.load(Ordering::Acquire) & RO_PAGE_KMSG_BIT) == 0 {
        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_KMSG_MAP,
                user_data: bump_ud(next_ud),
                args: [KMSG_VA, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        RO_PAGE_READY_MASK.fetch_or(RO_PAGE_KMSG_BIT, Ordering::Release);
    }
    Ok(unsafe { &*(KMSG_VA as *const KernelLogPage) })
}

pub(crate) fn ensure_sys_telemetry_mapped(
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<&'static SystemTelemetryPage, i64> {
    if (RO_PAGE_READY_MASK.load(Ordering::Acquire) & RO_PAGE_SYS_TELEM_BIT) == 0 {
        let _ = submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_SYS_TELEMETRY_MAP,
                user_data: bump_ud(next_ud),
                args: [SYS_TELEM_VA, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        RO_PAGE_READY_MASK.fetch_or(RO_PAGE_SYS_TELEM_BIT, Ordering::Release);
    }
    Ok(unsafe { &*(SYS_TELEM_VA as *const SystemTelemetryPage) })
}

pub(crate) fn ensure_dma_buffer_at(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dma_va: u64,
) -> Result<(), i64> {
    let (bit, len): (u8, u64) = match dma_va {
        BLK0_DMA_VA => (1 << 0, DMA_LEN),
        BLK1_DMA_VA => (1 << 1, DMA_LEN),
        BLK2_DMA_VA => (1 << 2, DMA_LEN),
        NET_DMA_VA => (1 << 3, NET_DMA_LEN),
        RNG_DMA_VA => (1 << 4, 2 * (PAGE_SIZE as u64)),
        _ => return Err(errno::ERR_INVAL),
    };
    if (DMA_BUF_READY_MASK.load(Ordering::Acquire) & bit) != 0 {
        return Ok(());
    }
    let _ = submit_checked(
        sys,
        sqe_anon_range_add(CapId::SELF_DOMAIN, dma_va, len, bump_ud(next_ud)),
    )?;
    // Touch every 4 KiB page once so demand-zero backs them with physical frames before OP_IOMMU_MAP.
    let pages = (len as usize) / PAGE_SIZE;
    for p in 0..pages {
        unsafe {
            ptr::write_volatile((dma_va + (p * PAGE_SIZE) as u64) as *mut u64, 0);
        }
    }
    DMA_BUF_READY_MASK.fetch_or(bit, Ordering::Release);
    Ok(())
}

pub(crate) fn discover_and_map_initrd(
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Option<(u32, &'static [u8])> {
    let mut initrd_idx: Option<u32> = None;
    for idx in 0..MAX_BOOT_MODULES {
        match sys.submit_sync(sqe_boot_module_info(idx, bump_ud(next_ud))) {
            Ok(cqe) if cqe.result > 0 => {
                if cqe.aux32 == boot_module_id::INITRD {
                    initrd_idx = Some(idx);
                    break;
                }
            }
            _ => break,
        }
    }
    let mod_idx = initrd_idx?;
    let map_cqe = submit_checked(
        sys,
        sqe_boot_module_map(mod_idx, INITRD_VA, bump_ud(next_ud)),
    )
    .ok()?;
    let size = map_cqe.result as usize;
    if size == 0 {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(INITRD_VA as *const u8, size) };
    Some((mod_idx, slice))
}

pub(crate) fn attach_producer_ring(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    ipc_group: u32,
    base_va: u64,
) -> Result<(RingProducer, SlabView, CapId), i64> {
    attach_producer_ring_with_endpoint(sys, next_ud, ipc_group, base_va, CapId(0))
}

pub(crate) fn attach_producer_ring_with_endpoint(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    ipc_group: u32,
    base_va: u64,
    ep_slot: CapId,
) -> Result<(RingProducer, SlabView, CapId), i64> {
    let ring_cqe = submit_checked(
        sys,
        Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: RING_CREATE_FLAG_RESET,
            cap_or_grant: ipc_group,
            user_data: bump_ud(next_ud),
            args: [base_va, 1, ep_slot.raw() as u64, 0],
            ..Sqe::default()
        },
    )?;

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        return Err(errno::ERR_INVAL);
    }

    let prod = unsafe {
        RingProducer::new(
            NonNull::new_unchecked(base_va as *mut ProducerControl),
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((base_va + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (base_va + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            BLK_SVC_SLAB_SLOTS,
        )
    };
    Ok((prod, slab, db_cap))
}

pub(crate) fn attach_consumer_ring(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    ipc_group: u32,
    base_va: u64,
    ep_slot: CapId,
) -> Result<(RingConsumer, SlabView, CapId), i64> {
    let ring_cqe = submit_checked(
        sys,
        Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: RING_CREATE_FLAG_RESET,
            cap_or_grant: ipc_group,
            user_data: bump_ud(next_ud),
            args: [base_va, 0, ep_slot.raw() as u64, 0],
            ..Sqe::default()
        },
    )?;

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        return Err(errno::ERR_INVAL);
    }

    let cons = unsafe {
        RingConsumer::new(
            NonNull::new_unchecked(base_va as *mut ProducerControl),
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((base_va + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((base_va + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (base_va + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            BLK_SVC_SLAB_SLOTS,
        )
    };
    Ok((cons, slab, db_cap))
}

pub(crate) fn unmap_peer_ring(sys: &mut SystemRing, next_ud: &mut u64, base_va: u64) {
    let _ = sys.submit_sync(cairn_std::elf::sqe_mem_unmap(
        CapId::SELF_DOMAIN,
        base_va,
        BLK_SVC_RING_LEN_BYTES,
        bump_ud(next_ud),
    ));
}

pub(crate) fn unmap_blk_svc_ring(sys: &mut SystemRing, next_ud: &mut u64) {
    unmap_peer_ring(sys, next_ud, BLK_SVC_RING_VA);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RestartPolicy {
    Never,
    OnFault,
    Always,
}

impl RestartPolicy {
    pub(crate) fn from_str(raw: &str) -> Self {
        match raw {
            "always" => Self::Always,
            "on-fault" => Self::OnFault,
            _ => Self::Never,
        }
    }

    pub(crate) fn should_restart_for_state(self, state: i64) -> bool {
        match self {
            Self::Never => false,
            Self::OnFault | Self::Always => {
                state == domain_state::FAULTED || state == domain_state::EXITED
            }
        }
    }
}

pub(crate) const DEFAULT_MAX_SUPERVISED_RESTARTS: u32 = 5;

pub(crate) struct TrackedDomain {
    pub(crate) alias: String,
    pub(crate) cap_id: CapId,
    pub(crate) domain_id: u32,
    pub(crate) trust_tier: TrustTier,
    pub(crate) quota_cap: Option<CapId>,
    pub(crate) launch_env: Vec<(String, String)>,
    pub(crate) elf_name: Option<String>,
    pub(crate) quota_bytes: u64,
    pub(crate) restart_policy: RestartPolicy,
    pub(crate) restarts: u32,
    pub(crate) max_restarts: u32,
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

pub(crate) fn ensure_blk_opt(
    blk: &mut Option<(VirtioBlkDriver, FatVolume)>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if blk.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, BLK0_DMA_VA)?;
    let mut drv =
        VirtioBlkDriver::probe_and_init(sys, next_ud, BLK0_BAR_VA, BLK0_DMA_VA, BLK0_IOVA)?;
    match FatVolume::mount(&mut drv) {
        Ok(vol) => {
            *blk = Some((drv, vol));
            Ok(())
        }
        Err(e) => {
            let _ = drv.shutdown_and_unmap(sys, next_ud);
            Err(e)
        }
    }
}

pub(crate) fn ensure_ext4_opt(
    ext4: &mut Option<Ext4Volume<VirtioBlkDriver>>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if ext4.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, BLK1_DMA_VA)?;
    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 1, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA)?;
    let vol = Ext4Volume::open_or_format(drv, "cairn-ext4")?;
    *ext4 = Some(vol);
    Ok(())
}

pub(crate) fn ensure_store_opt(
    store: &mut Option<CairnStore<VirtioBlkDriver>>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if store.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, BLK2_DMA_VA)?;
    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 2, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA)?;
    let opened = CairnStore::open_or_format(drv)?;
    *store = Some(opened);
    Ok(())
}

pub(crate) fn ensure_net_opt(
    net: &mut Option<NetStack<VirtioNetDriver>>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if net.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, NET_DMA_VA)?;
    let drv = VirtioNetDriver::probe_and_init(sys, next_ud, NET_BAR_VA, NET_DMA_VA, NET_IOVA)?;
    *net = Some(NetStack::new(drv, NetConfig::qemu_slirp()));
    Ok(())
}

pub(crate) fn arch_name() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
    #[cfg(target_arch = "riscv64")]
    {
        "riscv64"
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    {
        "unknown"
    }
}

pub(crate) fn strip_ext4_prefix(path: &str) -> Option<&str> {
    if path == "/ext4" || path == "/ext4/" {
        Some("/")
    } else if path.starts_with("/ext4/") {
        Some(&path[5..])
    } else {
        None
    }
}

pub(crate) fn ext4_subpath(path: &str) -> &str {
    strip_ext4_prefix(path).unwrap_or(path)
}

pub(crate) fn fat_kind_name(kind: FatKind) -> &'static str {
    match kind {
        FatKind::Fat12 => "FAT12",
        FatKind::Fat16 => "FAT16",
        FatKind::Fat32 => "FAT32",
    }
}

impl InitShellHost {
    fn find_archive_elf(&self, name: &str) -> Option<&'static [u8]> {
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

    fn register_core_broker_records(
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

    fn spawn_broker_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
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

    fn spawn_tty_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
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

    fn spawn_store_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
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

    fn spawn_net_svc_instance(&mut self, quota_bytes: u64) -> Option<(CapId, u32)> {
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

    /// Inspects all supervised [`TrackedDomain`] entries whose restart policy is
    /// `always` or `on-fault`. Whenever a tracked service transitions to `FAULTED` or
    /// unexpected `EXITED` (with `restarts < max_restarts`), automatically revokes the
    /// dead capability, respawns the service from `initrd.tar`, updates `TrackedDomain`,
    /// and logs `[supervisor] restarted '<name>' (attempt N/M)`.
    pub(crate) fn poll_supervised_restarts(&mut self) -> usize {
        let mut candidates: Vec<usize> = Vec::new();
        for (idx, dom) in self.tracked.iter().enumerate() {
            if dom.cap_id == CapId::SELF_DOMAIN
                || dom.restart_policy == RestartPolicy::Never
                || dom.restarts >= dom.max_restarts
                || dom.elf_name.is_none()
            {
                continue;
            }
            candidates.push(idx);
        }

        let mut restarted_count = 0usize;
        for idx in candidates {
            let (alias, dead_cap, tier, old_quota_cap, elf_name, quota_bytes, policy, restarts, max_restarts) = {
                let Some(d) = self.tracked.get(idx) else {
                    continue;
                };
                let Some(ref elf) = d.elf_name else {
                    continue;
                };
                (
                    d.alias.clone(),
                    d.cap_id,
                    d.trust_tier,
                    d.quota_cap,
                    elf.clone(),
                    d.quota_bytes.max(CHILD_DOMAIN_QUOTA_BYTES),
                    d.restart_policy,
                    d.restarts,
                    d.max_restarts,
                )
            };

            let ud_ins = self.alloc_ud();
            let state = match self.submit(sqe_inspect_domain(dead_cap, ud_ins)) {
                Ok(cqe) => cqe.result,
                Err(_) => domain_state::EXITED,
            };
            if !policy.should_restart_for_state(state) {
                continue;
            }

            let attempt = restarts.saturating_add(1);
            let respawned: Option<(CapId, u32, Option<CapId>)> =
                if alias == "broker-svc" || alias == "broker" || alias == "brokerd" {
                    if let Some((_, old_dom, old_db)) = self.broker.take() {
                        let ud_d = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                        let ud_db = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                        let ud_q = self.alloc_ud();
                        let _ = self.submit(sqe_cap_revoke(
                            CAP_SHELL_BROKER_QUOTA,
                            sqe_flags::FORCE_CASCADE,
                            ud_q,
                        ));
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        unmap_peer_ring(sys, &mut self.next_ud, BROKER_RING_VA);
                    } else {
                        let ud_d = self.alloc_ud();
                        let _ =
                            self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                    }
                    self.spawn_broker_svc_instance(quota_bytes).map(|(cap, dom_id)| {
                        let tty_dom_id = self
                            .tracked
                            .iter()
                            .find(|d| d.alias == "tty0")
                            .map(|d| d.domain_id)
                            .unwrap_or(0);
                        let store_dom_id = self
                            .tracked
                            .iter()
                            .find(|d| d.alias == "store0" || d.alias == "store")
                            .map(|d| d.domain_id)
                            .unwrap_or(0);
                        let net_dom_id = self
                            .tracked
                            .iter()
                            .find(|d| d.alias == "net0")
                            .map(|d| d.domain_id)
                            .unwrap_or(0);
                        self.register_core_broker_records(
                            dom_id,
                            tty_dom_id,
                            store_dom_id,
                            net_dom_id,
                        );
                        (cap, dom_id, Some(CAP_SHELL_BROKER_QUOTA))
                    })
                } else if alias == "tty0" {
                if let Some((_, old_dom, old_db)) = self.tty.take() {
                    let ud_d = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                    let ud_db = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                    let ud_q = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(
                        CAP_SHELL_TTY_QUOTA,
                        sqe_flags::FORCE_CASCADE,
                        ud_q,
                    ));
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
                } else {
                    let ud_d = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                }
                self.spawn_tty_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SHELL_TTY_QUOTA)))
                } else if alias == "store0" || alias == "store" {
                if let Some((_, old_dom, old_db)) = self.store_svc.take() {
                    let ud_d = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                    let ud_ep = self.alloc_ud();
                    let _ = self.submit(Sqe {
                        opcode: opcode::OP_CAP_CLOSE,
                        cap_or_grant: CAP_SHELL_STORE_ENDPOINT.raw(),
                        user_data: ud_ep,
                        ..Sqe::default()
                    });
                    let ud_db = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                    let ud_q = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(
                        CAP_SHELL_STORE_QUOTA,
                        sqe_flags::FORCE_CASCADE,
                        ud_q,
                    ));
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    unmap_peer_ring(sys, &mut self.next_ud, STORE_SVC_RING_VA);
                } else {
                    let ud_d = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                }
                self.spawn_store_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SHELL_STORE_QUOTA)))
            } else if alias == "net0" {
                if let Some((_, old_dom, old_db)) = self.net_svc.take() {
                    let ud_d = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(old_dom, sqe_flags::FORCE_CASCADE, ud_d));
                    let ud_db = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(old_db, sqe_flags::FORCE_CASCADE, ud_db));
                    let ud_q = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(
                        CAP_SHELL_NET_QUOTA,
                        sqe_flags::FORCE_CASCADE,
                        ud_q,
                    ));
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    unmap_peer_ring(sys, &mut self.next_ud, NET_SVC_RING_VA);
                } else {
                    let ud_d = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                }
                self.spawn_net_svc_instance(quota_bytes)
                    .map(|(cap, dom_id)| (cap, dom_id, Some(CAP_SHELL_NET_QUOTA)))
            } else {
                // Standalone supervised service: revoke dead cap + old quota, then respawn from initrd.
                let ud_d = self.alloc_ud();
                let _ = self.submit(sqe_cap_revoke(dead_cap, sqe_flags::FORCE_CASCADE, ud_d));
                if let Some(qcap) = old_quota_cap {
                    let ud_q = self.alloc_ud();
                    let _ = self.submit(sqe_cap_revoke(qcap, sqe_flags::FORCE_CASCADE, ud_q));
                }
                let elf_bytes = self.find_archive_elf(&elf_name);
                let quota_slot = old_quota_cap.or_else(|| self.alloc_shell_quota_slot().ok());
                match (elf_bytes, quota_slot) {
                    (Some(bytes), Some(qslot)) => {
                        let ud_qs = self.alloc_ud();
                        if self
                            .submit(sqe_quota_split(CapId::SELF_QUOTA, quota_bytes, qslot, ud_qs))
                            .is_ok()
                        {
                            let cfg = SpawnConfig::standalone(qslot, tier);
                            let spawn_res = {
                                let sys = self.sys.as_mut().expect("SystemRing missing");
                                spawn_elf_from_bytes(sys, bytes, cfg, &mut self.next_ud)
                            };
                            match spawn_res {
                                Ok((cap, dom_id)) => Some((cap, dom_id, Some(qslot))),
                                Err(_) => {
                                    let ud_rq = self.alloc_ud();
                                    let _ = self.submit(sqe_cap_revoke(
                                        qslot,
                                        sqe_flags::FORCE_CASCADE,
                                        ud_rq,
                                    ));
                                    None
                                }
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            };

            if let Some((new_cap, new_dom_id, new_quota_cap)) = respawned {
                if let Some(entry) = self.tracked.get_mut(idx) {
                    entry.cap_id = new_cap;
                    entry.domain_id = new_dom_id;
                    entry.quota_cap = new_quota_cap;
                    entry.restarts = attempt;
                }
                self.write_str(&format!(
                    "[supervisor] restarted '{alias}' (attempt {attempt}/{max_restarts})\r\n"
                ));
                restarted_count += 1;
            } else if let Some(entry) = self.tracked.get_mut(idx) {
                entry.restarts = attempt;
            }
        }

        restarted_count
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

    pub(crate) fn ensure_blk_mounted(&mut self) -> Result<(), i64> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_blk_opt(&mut self.blk, sys, &mut self.next_ud)
    }

    pub(crate) fn ensure_ext4(&mut self) -> Result<(), i64> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_ext4_opt(&mut self.ext4, sys, &mut self.next_ud)
    }

    pub(crate) fn ensure_store(&mut self) -> Result<(), i64> {
        let was_none = self.store.is_none();
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_store_opt(&mut self.store, sys, &mut self.next_ud)?;
        if was_none
            && let Some(default_tree) = self.archive.find("boot.tree")
            && let Some(store) = self.store.as_mut()
            && store.find_by_name("boot.tree").is_none()
        {
            let _ = store.put_named(
                "boot.tree",
                &[("tag", "config"), ("tag", "system")],
                default_tree,
            );
        }
        Ok(())
    }

    pub(crate) fn ensure_net(&mut self) -> Result<(), i64> {
        if self.net.is_some() {
            return Ok(());
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_dma_buffer_at(sys, &mut self.next_ud, NET_DMA_VA)?;
        let drv = VirtioNetDriver::probe_and_init(
            sys,
            &mut self.next_ud,
            NET_BAR_VA,
            NET_DMA_VA,
            NET_IOVA,
        )?;
        self.net = Some(NetStack::new(drv, NetConfig::qemu_slirp()));
        Ok(())
    }

    pub(crate) fn ensure_rng(&mut self) -> Result<(), i64> {
        if self.rng.is_some() {
            return Ok(());
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_dma_buffer_at(sys, &mut self.next_ud, RNG_DMA_VA)?;
        let drv = VirtioRngDriver::probe_and_init(
            sys,
            &mut self.next_ud,
            RNG_BAR_VA,
            RNG_DMA_VA,
            RNG_IOVA,
        )?;
        self.rng = Some(drv);
        Ok(())
    }

    pub(crate) fn shutdown_all_devices(&mut self) {
        if let Some(rng) = self.rng.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = rng.shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some((drv, _vol)) = self.blk.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = drv.shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some(vol) = self.ext4.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = vol.into_inner().shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some(store) = self.store.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = store.into_inner().shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some(net) = self.net.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = net.into_device().shutdown_and_unmap(sys, &mut self.next_ud);
        }
    }

    pub(crate) fn describe_blk_svc_live(&mut self) -> Result<String, i64> {
        // Release any in-process blk0 mount so out-of-process blk-svc owns PCI blk0 cleanly.
        if let Some((drv, _vol)) = self.blk.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = drv.shutdown_and_unmap(sys, &mut self.next_ud);
        }

        let elf_bytes = self.archive.find("blk-svc.elf").ok_or(errno::ERR_INVAL)?;
        let quota_slot = self.alloc_shell_quota_slot()?;

        let (prod, slab, db_cap) = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            attach_producer_ring(sys, &mut self.next_ud, BLK_SVC_IPC_GROUP, BLK_SVC_RING_VA)?
        };

        let ud_qs = self.alloc_ud();
        if let Err(e) = self.submit(sqe_quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            quota_slot,
            ud_qs,
        )) {
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_blk_svc_ring(sys, &mut self.next_ud);
            return Err(e);
        }

        let cfg = SpawnConfig {
            quota_cap: quota_slot,
            trust_tier: TrustTier::System,
            ipc_group: BLK_SVC_IPC_GROUP,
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
                let live = core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
                Ok(format!(
                    "{}domain   : {dom_id} (ipc_group={BLK_SVC_IPC_GROUP}, tier=system)",
                    live
                ))
            })()
        };

        let ud_dom = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_dom));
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

        let (prod, slab, db_cap) = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            attach_producer_ring(sys, &mut self.next_ud, TTY_SVC_IPC_GROUP, TTY_SVC_RING_VA)?
        };

        let ud_qs = self.alloc_ud();
        if let Err(e) = self.submit(sqe_quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            quota_slot,
            ud_qs,
        )) {
            let ud_db = self.alloc_ud();
            let _ = self.submit(sqe_cap_revoke(db_cap, sqe_flags::FORCE_CASCADE, ud_db));
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, TTY_SVC_RING_VA);
            return Err(e);
        }

        let cfg = SpawnConfig {
            quota_cap: quota_slot,
            trust_tier: TrustTier::System,
            ipc_group: TTY_SVC_IPC_GROUP,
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
                    "{}domain   : {dom_id} (ipc_group={TTY_SVC_IPC_GROUP}, tier=system)",
                    live
                ))
            })()
        };

        let ud_dom = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(dom_cap, sqe_flags::FORCE_CASCADE, ud_dom));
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

    pub(crate) fn has_ext4_disk(&mut self) -> bool {
        if self.ext4.is_some() {
            return true;
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        VirtioBlkDriver::count_blk_devices(sys, &mut self.next_ud) >= 2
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
                     services: broker-svc, tty0, blk0, ext4, store0, net0\n\
                     capabilities: ELF64 loader, CDT supervisor, SPSC ring manager, cairn-sh",
                    self.boot.domain_id,
                    info.arch_name,
                    cairn_sys::CAIRN_ABI_VERSION,
                    info.online_cpus,
                    iommu_kind_name(info.iommu_kind),
                ))
            }
            "broker-svc" | "broker" | "brokerd" => {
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
                let mut out = format!(
                    "{live}domain   : {dom_id} (ipc_group={BROKER_IPC_GROUP}, tier=system)\n"
                );
                let mut recs = [BrokerRecord::default(); 16];
                if let Ok(count) = broker.list(sys, &mut recs) {
                    out.push_str("registered:\n");
                    for rec in &recs[..count] {
                        let _ = writeln!(
                            out,
                            "  - {:<10} proto={:<18} group={} dom={}",
                            rec.name_str(),
                            rec.protocol_str(),
                            rec.ipc_group,
                            rec.domain_id
                        );
                    }
                }
                Ok(out)
            }
            "tty0" | "tty-svc" => {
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
                        "{live}domain   : {dom_id} (ipc_group={TTY_SVC_IPC_GROUP}, tier=system)"
                    ));
                }
                self.describe_tty_svc_live()
            }
            "blk0" | "blk-svc" => match self.describe_blk_svc_live() {
                Ok(desc) => Ok(desc),
                Err(_) => {
                    let (sectors, kind, summary) = self.blk_info()?;
                    Ok(format!(
                        "service: blk0 (in-process VirtIO-PCI fallback)\n\
                         iommu: {} (kind={kind})\n\
                         geometry: {sectors} sectors | fs: {summary}",
                        iommu_kind_name(kind),
                    ))
                }
            },
            "ext4" => {
                self.ensure_ext4()?;
                let ext4 = self.ext4.as_ref().ok_or(errno::ERR_INVAL)?;
                Ok(format!(
                    "service: ext4 (RW interop volume on blk1)\n\
                     label: \"{}\" | mount: /ext4\n\
                     operations: mkdir, read_file, write_file, unlink, stat, list_dir, symlink",
                    ext4.label(),
                ))
            }
            "store" | "store0" | "store-svc" | "cairn-store" => {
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
                        "{live}domain   : {dom_id} (ipc_group={STORE_SVC_IPC_GROUP}, tier=system)"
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
            "net0" | "net-svc" => {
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
                        "{live}domain   : {dom_id} (ipc_group={NET_SVC_IPC_GROUP}, tier=system)"
                    ));
                }
                let info = self.net_info()?;
                Ok(format!(
                    "service: net0 (VirtIO-PCI 1.0 modern NIC + userspace TCP/IP)\n\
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
