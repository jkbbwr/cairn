//! Root supervisor lifecycle, `boot.tree` service autostart, device probing,
//! kernel read-only page mappings, and SPSC ring/slab setup helpers.

mod describe;
mod drivers;
mod rings;
mod services;
mod slot;
mod watchdog;

use alloc::string::String;
use alloc::vec::Vec;
use cairn_svc::{LifecycleEvent, LifecycleMailbox};
use cairn_test::{CapId, SystemRing, TrustTier, domain_state, errno};

use crate::bump_ud;

pub(crate) use drivers::{
    ensure_blk_opt, ensure_ext4_opt, ensure_net_opt, ensure_store_opt, ext4_subpath,
    fat_kind_name, strip_ext4_prefix,
};
pub(crate) use rings::{
    create_consumer_ring, create_endpoint, create_producer_ring, discover_and_map_initrd,
    ensure_dma_buffer_at, ensure_kmsg_mapped, ensure_sys_telemetry_mapped, unmap_blk_svc_ring,
    unmap_peer_ring,
};
pub(crate) use services::{attach_usb_direct_client, detach_usb_direct_client};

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
    /// Optional virtual address of the child's shared [`LifecycleMailbox`] (slot 15 tail)
    /// in `init`'s address space, valid while the domain's peer slab remains mapped.
    pub(crate) lifecycle_mailbox_va: usize,
    /// Optional peer wakeup `Doorbell` capability rung after posting to `lifecycle_mailbox_va`.
    pub(crate) doorbell_cap: Option<CapId>,
    /// `true` for core supervised `boot.tree` service domains owned by `InitShellHost` service slots.
    pub(crate) is_core_service: bool,
    /// Last observed kernel `ring_enters` counter (for liveness watchdog on services without
    /// an `init`-mapped heartbeat mailbox, such as `hid-svc`).
    pub(crate) last_ring_enters: u64,
    /// Monotonic timestamp (`ns`) when `last_ring_enters` last advanced (`0` = uninitialized).
    pub(crate) last_liveness_ns: u64,
}

impl TrackedDomain {
    /// Posts `event` into this domain's [`LifecycleMailbox`] and rings its wakeup `Doorbell`.
    /// Returns `Err(ERR_NOSYS)` if this tracked domain has no mapped lifecycle mailbox.
    pub(crate) fn post_lifecycle_event(
        &self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        event: LifecycleEvent,
    ) -> Result<u32, i64> {
        if self.lifecycle_mailbox_va == 0 {
            return Err(errno::ERR_NOSYS);
        }
        // SAFETY: `lifecycle_mailbox_va` is populated only from a validated 64-byte-aligned
        // `LifecycleMailbox` inside a slab owned by `init` and cleared before unmapping.
        let mb = unsafe { &*(self.lifecycle_mailbox_va as *const LifecycleMailbox) };
        if !mb.is_valid() {
            return Err(errno::ERR_NOSYS);
        }
        let seq = mb.post(event);
        if let Some(db_cap) = self.doorbell_cap
            && db_cap != CapId::INVALID
        {
            let db_ud = bump_ud(next_ud);
            if sys.push_doorbell_ring(db_cap, db_ud).is_ok() {
                let _ = sys.submit();
                let _ = sys.drain_cq(|_| {});
            }
        }
        Ok(seq)
    }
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
