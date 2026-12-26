//! Root supervisor lifecycle, `boot.tree` service autostart, device probing,
//! kernel read-only page mappings, and SPSC ring/slab setup helpers.

mod describe;
mod drivers;
mod rings;
mod services;
mod watchdog;

use alloc::string::String;
use alloc::vec::Vec;
use cairn_test::{CapId, TrustTier, domain_state};

pub(crate) use drivers::{
    ensure_blk_opt, ensure_ext4_opt, ensure_net_opt, ensure_store_opt, ext4_subpath,
    fat_kind_name, strip_ext4_prefix,
};
pub(crate) use rings::{
    attach_consumer_ring, attach_producer_ring, attach_producer_ring_with_endpoint,
    discover_and_map_initrd, ensure_dma_buffer_at, ensure_kmsg_mapped, ensure_sys_telemetry_mapped,
    unmap_blk_svc_ring, unmap_peer_ring,
};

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
