//! Generic supervisor service client trait, declarative service descriptors, and
//! unified spawn/shutdown/teardown/describe scaffolding for `init`.

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_rt::RingProducer;
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes_with_hook};
use cairn_svc::audio::AudioServiceClient;
use cairn_svc::crash::CrashServiceClient;
use cairn_svc::dev::DevServiceClient;
use cairn_svc::dns::DnsServiceClient;
use cairn_svc::fb::FbServiceClient;
use cairn_svc::fs::FsServiceClient;
use cairn_svc::log_svc::LogServiceClient;
use cairn_svc::pty::PtyClient;
use cairn_svc::session::SessionServiceClient;
use cairn_svc::store_svc::StoreServiceClient;
use cairn_svc::time::TimeServiceClient;
use cairn_svc::usb::UsbServiceClient;
use cairn_svc::vault::VaultClient;
use cairn_svc::{BlkServiceClient, BrokerClient, NetServiceClient, TtyServiceClient};
use cairn_test::{
    CapId, SlabView, SystemRing, TrustTier, errno, spawn_role, sqe_cap_revoke, sqe_flags,
    sqe_quota_split,
};

use super::rings::{create_producer_ring_full, unmap_peer_ring};
use super::{DEFAULT_MAX_SUPERVISED_RESTARTS, RestartPolicy, TrackedDomain};
use crate::RING_CREATE_FLAG_RESET;
use crate::sh_host::InitShellHost;

/// Uniform control-plane operations supported by every supervised SPSC service client.
pub(super) trait ServiceClient {
    fn describe_svc(&mut self, sys: &mut SystemRing, out: &mut [u8; 512]) -> Result<usize, i64>;
    fn shutdown_svc(&mut self, sys: &mut SystemRing) -> Result<(), i64>;
}

macro_rules! impl_service_client {
    ($($ty:ty => $shutdown:ident),* $(,)?) => {
        $(
            impl ServiceClient for $ty {
                #[inline]
                fn describe_svc(
                    &mut self,
                    sys: &mut SystemRing,
                    out: &mut [u8; 512],
                ) -> Result<usize, i64> {
                    self.describe(sys, out)
                }

                #[inline]
                fn shutdown_svc(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
                    self.$shutdown(sys)
                }
            }
        )*
    };
}

impl_service_client!(
    AudioServiceClient => shutdown_service,
    BlkServiceClient => shutdown_service,
    BrokerClient => shutdown_service,
    CrashServiceClient => shutdown,
    DevServiceClient => shutdown_service,
    DnsServiceClient => shutdown_service,
    FbServiceClient => shutdown_service,
    LogServiceClient => shutdown_service,
    NetServiceClient => shutdown_service,
    PtyClient => shutdown_service,
    SessionServiceClient => shutdown,
    StoreServiceClient => shutdown_service,
    TimeServiceClient => shutdown_service,
    TtyServiceClient => shutdown_service,
    UsbServiceClient => shutdown,
    VaultClient => shutdown_service,
);

impl ServiceClient for FsServiceClient {
    #[inline]
    fn describe_svc(&mut self, sys: &mut SystemRing, out: &mut [u8; 512]) -> Result<usize, i64> {
        self.describe(sys, out)
    }

    #[inline]
    fn shutdown_svc(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let _ = self.sync(sys, 0);
        self.shutdown_service(sys)
    }
}

/// Static spawn/resource descriptor for a supervised SPSC service domain.
#[derive(Clone, Copy)]
pub(super) struct ServiceDesc {
    pub(super) elf_name: &'static str,
    pub(super) ring_va: u64,
    pub(super) quota_cap: CapId,
    /// If `true`, load ELF strictly from the boot `initrd.tar` archive (before store/fs exist).
    pub(super) archive_only: bool,
}

/// Owned bundle produced by [`InitShellHost::spawn_ring_service`] upon successful launch and
/// readiness verification.
pub(super) struct SpawnedService<C, E = ()> {
    pub(super) client: C,
    pub(super) dom_cap: CapId,
    pub(super) dom_id: u32,
    pub(super) db_cap: CapId,
    pub(super) ep_cap: CapId,
    pub(super) ep_id: u32,
    pub(super) extra: E,
}

/// Queries a live supervised service via `SVC_OP_DESCRIBE` and appends its domain/endpoint footer.
pub(super) fn describe_live_client<C: ServiceClient>(
    tracked: &[TrackedDomain],
    sys: &mut SystemRing,
    client: &mut C,
    dom_cap: CapId,
    ep: Option<(CapId, u32)>,
) -> Result<String, i64> {
    let ep_cap = ep.map(|(c, _)| c.raw()).unwrap_or(0);
    let dom_id = tracked
        .iter()
        .find(|d| d.cap_id == dom_cap)
        .map(|d| d.domain_id)
        .unwrap_or(0);
    let mut desc_buf = [0u8; 512];
    let desc_len = client.describe_svc(sys, &mut desc_buf)?;
    let live = core::str::from_utf8(&desc_buf[..desc_len]).map_err(|_| errno::ERR_INVAL)?;
    let sep = if live.ends_with('\n') { "" } else { "\n" };
    Ok(format!(
        "{live}{sep}domain   : {dom_id} (ep=@{ep_cap}, tier=system)"
    ))
}

impl InitShellHost {
    /// Best-effort cascading capability revocation (`OP_CAP_REVOKE` with `FORCE_CASCADE`).
    #[inline]
    pub(super) fn revoke_cascade(&mut self, cap: CapId) {
        let ud = self.alloc_ud();
        let _ = self.submit(sqe_cap_revoke(cap, sqe_flags::FORCE_CASCADE, ud));
    }

    /// Revokes a ring-backed service's domain, endpoint, doorbell, and quota caps and unmaps
    /// its peer SPSC ring mapping.
    pub(super) fn teardown_ring_service_caps(
        &mut self,
        dom_cap: CapId,
        ep: Option<(CapId, u32)>,
        db_cap: CapId,
        quota_cap: CapId,
        ring_va: u64,
    ) {
        self.revoke_cascade(dom_cap);
        if let Some((ep_cap, _)) = ep {
            self.revoke_cascade(ep_cap);
        }
        self.revoke_cascade(db_cap);
        self.revoke_cascade(quota_cap);
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, ring_va);
    }

    /// Gracefully shuts down a running ring-backed service (`shutdown_svc`), revokes all of
    /// its capabilities, unmaps its peer ring, and removes it from `self.tracked`.
    pub(super) fn shutdown_ring_service<C: ServiceClient>(
        &mut self,
        slot: Option<(C, CapId, CapId)>,
        ep: Option<(CapId, u32)>,
        quota_cap: CapId,
        ring_va: u64,
    ) {
        let Some((mut client, dom_cap, db_cap)) = slot else {
            return;
        };
        let ud_ins = self.alloc_ud();
        let is_live = matches!(
            self.submit(cairn_test::sqe_inspect_domain(dom_cap, ud_ins)),
            Ok(info)
                if info.result != cairn_test::domain_state::EXITED
                    && info.result != cairn_test::domain_state::FAULTED
        );
        if is_live {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = client.shutdown_svc(sys);
        }
        self.teardown_ring_service_caps(dom_cap, ep, db_cap, quota_cap, ring_va);
        self.tracked.retain(|d| d.cap_id != dom_cap);
    }

    /// Tears down a dead/faulted ring-backed service slot prior to watchdog respawn, falling
    /// back to revoking `dead_cap` if the service slot was already empty.
    pub(super) fn teardown_dead_ring_service<C>(
        &mut self,
        slot: Option<(C, CapId, CapId)>,
        ep: Option<(CapId, u32)>,
        dead_cap: CapId,
        quota_cap: CapId,
        ring_va: u64,
    ) {
        if let Some((_, old_dom, old_db)) = slot {
            self.teardown_ring_service_caps(old_dom, ep, old_db, quota_cap, ring_va);
        } else if dead_cap != CapId::INVALID {
            self.revoke_cascade(dead_cap);
        }
    }

    /// Appends a supervised `TrustTier::System` service domain record to `self.tracked`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn track_system_service(
        &mut self,
        alias: &str,
        elf_name: &str,
        dom_cap: CapId,
        dom_id: u32,
        quota_cap: CapId,
        quota_bytes: u64,
        policy: RestartPolicy,
    ) {
        self.tracked.push(TrackedDomain {
            alias: String::from(alias),
            cap_id: dom_cap,
            domain_id: dom_id,
            trust_tier: TrustTier::System,
            quota_cap: Some(quota_cap),
            launch_env: Vec::new(),
            elf_name: Some(String::from(elf_name)),
            quota_bytes,
            restart_policy: policy,
            restarts: 0,
            max_restarts: DEFAULT_MAX_SUPERVISED_RESTARTS,
            lifecycle_mailbox_va: 0,
            doorbell_cap: None,
            is_core_service: true,
            last_ring_enters: 0,
            last_liveness_ns: 0,
        });
    }

    /// Loads `desc.elf_name`, creates its producer SPSC ring at `desc.ring_va`, splits
    /// `quota_bytes` into `desc.quota_cap`, spawns the `TrustTier::System` consumer domain,
    /// and invokes `init_client` to construct and probe the typed client handle.
    ///
    /// Guarantees leak-free rollback of every allocated capability and ring mapping on any
    /// failure (including when `init_client` returns `Err(client)`).
    pub(super) fn spawn_ring_service<C: ServiceClient, E>(
        &mut self,
        desc: ServiceDesc,
        quota_bytes: u64,
        init_client: impl FnOnce(&mut Self, RingProducer, SlabView, CapId, CapId, u32) -> Result<(C, E), C>,
    ) -> Option<SpawnedService<C, E>> {
        let elf_bytes: Cow<'static, [u8]> = if desc.archive_only {
            Cow::Borrowed(self.find_archive_elf(desc.elf_name)?)
        } else {
            self.load_elf_bytes(desc.elf_name)?
        };
        let attach_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            create_producer_ring_full(
                sys,
                &mut self.next_ud,
                desc.ring_va,
                RING_CREATE_FLAG_RESET,
            )
        };
        let (prod, mut slab, db_cap, ep_cap, ep_id, ring_len) = attach_res.ok()?;
        let _ = cairn_svc::init_lifecycle_mailbox_in_slab(&mut slab);

        let ud_qs = self.alloc_ud();
        if self
            .submit(sqe_quota_split(
                CapId::SELF_QUOTA,
                quota_bytes,
                desc.quota_cap,
                ud_qs,
            ))
            .is_err()
        {
            self.revoke_cascade(ep_cap);
            self.revoke_cascade(db_cap);
            let sys = self.sys.as_mut().expect("SystemRing missing");
            unmap_peer_ring(sys, &mut self.next_ud, desc.ring_va);
            return None;
        }

        let cfg = SpawnConfig {
            quota_cap: desc.quota_cap,
            trust_tier: TrustTier::System,
            endpoint_cap: ep_cap,
            role: spawn_role::IPC_CONSUMER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let spawn_res = {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let svc_name = desc.elf_name;
            spawn_elf_from_bytes_with_hook(
                sys,
                &elf_bytes,
                cfg,
                &mut self.next_ud,
                |sys, next_ud, dom_cap| {
                    crate::proc_host::set_domain_debug_name(sys, next_ud, dom_cap, svc_name);
                    Ok(())
                },
            )
        };

        if let Ok((dom_cap, dom_id)) = spawn_res {
            match init_client(self, prod, slab, db_cap, ep_cap, ring_len) {
                Ok((client, extra)) => {
                    return Some(SpawnedService {
                        client,
                        dom_cap,
                        dom_id,
                        db_cap,
                        ep_cap,
                        ep_id,
                        extra,
                    });
                }
                Err(mut client) => {
                    {
                        let sys = self.sys.as_mut().expect("SystemRing missing");
                        let _ = client.shutdown_svc(sys);
                    }
                    self.revoke_cascade(dom_cap);
                }
            }
        }

        self.revoke_cascade(desc.quota_cap);
        self.revoke_cascade(ep_cap);
        self.revoke_cascade(db_cap);
        let sys = self.sys.as_mut().expect("SystemRing missing");
        unmap_peer_ring(sys, &mut self.next_ud, desc.ring_va);
        None
    }

    /// Convenience [`Self::spawn_ring_service`] wrapper for services whose readiness check is
    /// a single `SVC_OP_DESCRIBE` roundtrip.
    pub(super) fn spawn_described_service<C: ServiceClient>(
        &mut self,
        desc: ServiceDesc,
        quota_bytes: u64,
        build: impl FnOnce(RingProducer, SlabView, CapId) -> C,
    ) -> Option<SpawnedService<C>> {
        self.spawn_ring_service(desc, quota_bytes, |host, prod, slab, db_cap, _, _| {
            let mut client = build(prod, slab, db_cap);
            let mut buf = [0u8; 512];
            let sys = host.sys.as_mut().expect("SystemRing missing");
            if client.describe_svc(sys, &mut buf).is_ok() {
                Ok((client, ()))
            } else {
                Err(client)
            }
        })
    }
}
