//! CI integration test suite split into cohesive submodules:
//! - [`core`]: kernel primitives, capabilities, IPC, faults, SMP/FPU/TLS, slab/QSBR/VA hardening, IRQ/kmsg/logd
//! - [`storage`]: PCIe/IOMMU VirtIO-blk, FAT, ext4, `cairn-store`, POSIX shim, `blk-svc`, VirtIO-net
//! - [`services`]: `boot.tree` supervisor, `broker-svc`, standalone ELFs, `edit`/`store`, multi-language ELFs, MicroPython & `sh` SAK, `vault-svc`/`pty-svc`/`usb-svc`/`hid-svc` & TLS/SSH, isolated `fs-svc` (`DirCap` + `mounts.conf`), system services (`time-svc`/`log-svc`/`session-svc`/`crash-svc`/`dns-svc`/`dev-svc`), live service mesh + audit/crash streaming + Stage-2 store ELF exec, and live signed `.stone` repo dogfooding (`sqlite3`, `qjs`, `git`, `tcc`, `trace`)

mod core;
mod services;
mod storage;

use alloc::string::String;
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, TarArchive, spawn_elf_from_bytes};
use cairn_test::{CapId, TestCtx, TestSuite, TrustTier};

#[derive(Clone, Copy, Default)]
pub(super) struct DiscoveredEnv {
    pub(super) online_cpus: u64,
}

pub(super) fn spawn_elf_from_initrd(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
    elf_name: &str,
    quota_cap: CapId,
    tier: TrustTier,
    endpoint_cap: CapId,
    role: u64,
) -> Result<CapId, &'static str> {
    let elf_bytes = archive
        .find(elf_name)
        .ok_or("requested ELF missing from initrd.tar")?;
    let cfg = SpawnConfig {
        quota_cap,
        trust_tier: tier,
        endpoint_cap,
        role,
        loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
    };
    let (sys, next_ud) = ctx.sys_and_next_ud();
    let (dom_cap, _dom_id) =
        spawn_elf_from_bytes(sys, elf_bytes, cfg, next_ud).map_err(|_| "userspace ELF spawn failed")?;
    Ok(dom_cap)
}

pub(super) fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

pub(crate) fn run_all_tests(suite: &mut TestSuite, archive: TarArchive<'static>) {
    let mut env = DiscoveredEnv::default();

    suite.run("sys_info_and_boot_modules", |ctx| {
        core::test_sys_info_and_boot_modules(ctx, &mut env, archive)
    });
    suite.run("quota_split_and_oom_denial", |ctx| {
        core::test_quota_split_and_oom_denial(ctx)
    });
    suite.run("cdt_mint_attenuation_and_cascade_revoke", |ctx| {
        core::test_cdt_mint_attenuation_and_cascade_revoke(ctx)
    });
    suite.run("zero_copy_spsc_ipc_ping_pong", |ctx| {
        core::test_zero_copy_spsc_ipc_ping_pong(ctx, archive)
    });

    if env.online_cpus >= 2 {
        suite.run("sqpoll_zero_trap_batch", |ctx| {
            core::test_sqpoll_zero_trap_batch(ctx)
        });
    } else {
        suite.skip(
            "sqpoll_zero_trap_batch",
            "single-core UP (requires >= 2 CPUs)",
        );
    }

    suite.run("op_fault_demand_zero_and_pager_ring", |ctx| {
        core::test_op_fault_demand_zero_and_pager_ring(ctx, archive)
    });
    suite.run("dag_park_wait_and_deadlock_watchdog", |ctx| {
        core::test_dag_park_wait_and_deadlock_watchdog(ctx, archive)
    });
    suite.run("telemetry_flight_recorder_and_ring_tap", |ctx| {
        core::test_telemetry_flight_recorder_and_ring_tap(ctx)
    });
    suite.run("pcie_iommu_and_virtio_blk_dma", |ctx| {
        storage::test_pcie_iommu_and_virtio_blk_dma(ctx, archive)
    });
    suite.run("cairn_std_async_and_linear_slab", |ctx| {
        core::test_cairn_std_async_and_linear_slab(ctx)
    });
    suite.run("userspace_elf_loader_and_fat_fs_read", |ctx| {
        storage::test_userspace_elf_loader_and_fat_fs_read(ctx)
    });
    suite.run("ext4_rw_interop_over_hardware_iommu", |ctx| {
        storage::test_ext4_rw_interop_over_hardware_iommu(ctx)
    });
    suite.run("cairn_store_cow_tags_and_snapshots", |ctx| {
        storage::test_cairn_store_cow_tags_and_snapshots(ctx)
    });
    suite.run("posix_level1_shim_on_ext4_and_pipes", |ctx| {
        storage::test_posix_level1_shim_on_ext4_and_pipes(ctx)
    });
    suite.run("out_of_process_blk_svc_and_cairn_store_over_spsc_ring", |ctx| {
        storage::test_out_of_process_blk_svc_and_cairn_store_over_spsc_ring(ctx, archive)
    });
    suite.run("virtio_net_iommu_arp_and_icmp_ping_gateway", |ctx| {
        storage::test_virtio_net_iommu_arp_and_icmp_ping_gateway(ctx)
    });
    suite.run("fpu_simd_and_tls_isolation_and_multi_vcore_smp", |ctx| {
        core::test_fpu_simd_and_tls_isolation_and_multi_vcore_smp(ctx, archive)
    });
    suite.run("first_class_slab_qsbr_reclaim_and_va_hardening", |ctx| {
        core::test_first_class_slab_qsbr_reclaim_and_va_hardening(ctx, archive)
    });
    suite.run("irq_as_cqe_kmsg_sys_telemetry_and_logd_rotation", |ctx| {
        core::test_irq_as_cqe_kmsg_sys_telemetry_and_logd_rotation(ctx)
    });
    suite.run("boot_tree_supervisor_autostart_and_fault_restart", |ctx| {
        services::test_boot_tree_supervisor_autostart_and_fault_restart(ctx, archive)
    });
    suite.run("broker_svc_service_registry_and_escrow_cap_launch", |ctx| {
        services::test_broker_svc_service_registry_and_escrow_cap_launch(ctx, archive)
    });
    suite.run("standalone_elf_programs_dmesg_lspci_top_argv", |ctx| {
        services::test_standalone_elf_programs_dmesg_lspci_top_argv(ctx, archive)
    });
    suite.run("standalone_edit_elf_and_store_bin_execution", |ctx| {
        services::test_standalone_edit_elf_and_store_bin_execution(ctx, archive)
    });
    suite.run("multilang_c11_cpp20_zig_and_net_svc_elf_execution", |ctx| {
        services::test_multilang_c11_cpp20_zig_and_net_svc_elf_execution(ctx, archive)
    });
    suite.run("micropython_layer1_and_user_sh_sak_isolation", |ctx| {
        services::test_micropython_layer1_and_user_sh_sak_isolation(ctx, archive)
    });
    suite.run("vault_pty_usb_hid_and_tls_services", |ctx| {
        services::test_vault_pty_usb_hid_and_tls_services(ctx, archive)
    });
    suite.run("isolated_fs_svc_dircap_and_mounts_conf", |ctx| {
        services::test_isolated_fs_svc_dircap_and_mounts_conf(ctx, archive)
    });
    suite.run("system_services_time_log_session_crash_dns_dev", |ctx| {
        services::test_system_services_time_log_session_crash_dns_dev(ctx, archive)
    });
    suite.run(
        "live_service_mesh_audit_crash_and_stage2_store_exec",
        |ctx| services::test_live_service_mesh_audit_crash_and_stage2_store_exec(ctx, archive),
    );
    suite.run("stone_repo_dogfood_and_ports", |ctx| {
        services::test_stone_repo_dogfood_and_ports(ctx, archive)
    });
    suite.run("intel_hda_audio_svc_mixer_playback_and_capture", |ctx| {
        services::test_intel_hda_audio_svc_mixer_playback_and_capture(ctx, archive)
    });
    suite.run("sak_inbox_and_launch_cap_attestation", |ctx| {
        services::test_sak_inbox_and_launch_cap_attestation(ctx, archive)
    });
}

