//! System, PCI, domain, capability, flight-recorder, ring-tap, telemetry, and log inspection
//! operations for `InitShellHost`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::Ordering;

use cairn_abi::kmsg::MAX_TELEMETRY_CPUS;
use cairn_log::RotatingLogger;
use cairn_sh::{
    ShellCapEntry, ShellCpuStat, ShellDomainEntry, ShellHost, ShellKmsgEntry, ShellPciDev,
    ShellSystemTelemetry, ShellTapSnapshot,
};
use cairn_test::{
    CapId, ConsumerControl, DomainTelemetry, FLIGHT_RECORDER_SLOTS, FlightRecord,
    FlightRecorderPage, ProducerControl, TrustTier, cap_rights, cqe_flags, domain_state, errno,
    pci_query, sqe_cap_inspect, sqe_flight_recorder_map, sqe_inspect_domain, sqe_pci_enum_info,
    sqe_ring_tap_attach, sqe_ring_tap_detach, sqe_telemetry_map,
};

use super::InitShellHost;
use crate::supervisor::{ensure_kmsg_mapped, ensure_sys_telemetry_mapped};
use crate::{
    MAX_PCI_DEVICES, RING_TAP_BASE_VA, SHELL_FLIGHT_SCRATCH_VA, SHELL_TELEMETRY_SCRATCH_VA,
};

impl InitShellHost {
    pub(super) fn pci_devices_impl(&mut self) -> Vec<ShellPciDev> {
        let mut out = Vec::new();
        for dev_idx in 0..MAX_PCI_DEVICES {
            let ud = self.alloc_ud();
            let Ok(id_cqe) = self.submit(sqe_pci_enum_info(dev_idx, pci_query::IDENTITY, 0, ud))
            else {
                break;
            };
            let packed_vd = id_cqe.result as u64;
            let vendor_id = ((packed_vd >> 16) & 0xFFFF) as u16;
            let device_id = (packed_vd & 0xFFFF) as u16;
            let bdf_irq = id_cqe.aux32;
            let bus = ((bdf_irq >> 16) & 0xFF) as u8;
            let dev = ((bdf_irq >> 11) & 0x1F) as u8;
            let func = ((bdf_irq >> 8) & 0x07) as u8;
            let irq_line = (bdf_irq & 0xFF) as u8;
            let class = ((id_cqe.aux64 >> 16) & 0xFF) as u8;
            let subclass = ((id_cqe.aux64 >> 8) & 0xFF) as u8;

            let ud_bar = self.alloc_ud();
            let (bar0, bar0_size) =
                match self.submit(sqe_pci_enum_info(dev_idx, pci_query::BAR_INFO, 0, ud_bar)) {
                    Ok(cqe) => (cqe.aux64, cqe.result as u64),
                    Err(_) => (0, 0),
                };

            let ud_vc = self.alloc_ud();
            let has_virtio_caps = self
                .submit(sqe_pci_enum_info(dev_idx, pci_query::VIRTIO_CAP, 1, ud_vc))
                .is_ok();

            out.push(ShellPciDev {
                idx: dev_idx,
                bus,
                dev,
                func,
                vendor_id,
                device_id,
                class,
                subclass,
                irq_line,
                bar0,
                bar0_size,
                has_virtio_caps,
            });
        }
        out
    }

    pub(super) fn list_domains_impl(&mut self) -> Vec<ShellDomainEntry> {
        let snapshot: Vec<(String, CapId, u32, TrustTier)> = self
            .tracked
            .iter()
            .map(|d| (d.alias.clone(), d.cap_id, d.domain_id, d.trust_tier))
            .collect();

        let mut out = Vec::with_capacity(snapshot.len());
        for (alias, cap_id, domain_id, trust_tier) in snapshot {
            let state = if cap_id == CapId::INVALID {
                domain_state::EXITED
            } else {
                let ud_ins = self.alloc_ud();
                match self.submit(sqe_inspect_domain(cap_id, ud_ins)) {
                    Ok(cqe) => cqe.result,
                    Err(_) => domain_state::EXITED,
                }
            };

            let mut ring_enters = 0u64;
            let mut sqes_processed = 0u64;
            let mut faults_inline = 0u64;
            let mut faults_pager = 0u64;
            let mut quota_used = 0u64;
            let mut quota_limit = 0u64;
            let mut tap_active = false;

            if cap_id != CapId::INVALID {
                let ud_tel = self.alloc_ud();
                if self
                    .submit(sqe_telemetry_map(cap_id, SHELL_TELEMETRY_SCRATCH_VA, ud_tel))
                    .is_ok()
                {
                    let telem = unsafe { &*(SHELL_TELEMETRY_SCRATCH_VA as *const DomainTelemetry) };
                    ring_enters = telem.ring_enters.load(Ordering::Acquire);
                    sqes_processed = telem.sqes_processed.load(Ordering::Acquire);
                    faults_inline = telem.page_faults_inline.load(Ordering::Acquire);
                    faults_pager = telem.page_faults_pager.load(Ordering::Acquire);
                    quota_used = telem.quota_used_bytes.load(Ordering::Acquire);
                    quota_limit = telem.quota_limit_bytes.load(Ordering::Acquire);
                    tap_active = telem.tap_active.load(Ordering::Acquire) != 0;
                    self.unmap_self_page(SHELL_TELEMETRY_SCRATCH_VA);
                }
            }

            out.push(ShellDomainEntry {
                alias,
                cap_id: cap_id.raw(),
                domain_id,
                trust_tier,
                state,
                ring_enters,
                sqes_processed,
                faults_inline,
                faults_pager,
                quota_used,
                quota_limit,
                tap_active,
            });
        }
        out
    }

    pub(super) fn inspect_caps_impl(&mut self, target_cap: CapId) -> Result<Vec<ShellCapEntry>, i64> {
        let mut entries = Vec::new();
        for slot in 0..128u32 {
            let ud = self.alloc_ud();
            let cqe = self.submit(sqe_cap_inspect(target_cap, slot, ud))?;
            if cqe.result > 0 {
                entries.push(ShellCapEntry {
                    slot,
                    kind_tag: cqe.result as u16,
                    rights: cqe.aux32,
                    cdt_node: (cqe.aux64 >> 32) as u32,
                    object_id: (cqe.aux64 & 0xFFFF_FFFF) as u32,
                    revoking: (cqe.flags & cqe_flags::REVOKED) != 0,
                });
            }
        }
        Ok(entries)
    }

    pub(super) fn read_flight_records_impl(
        &mut self,
        target_cap: CapId,
    ) -> Result<(Vec<FlightRecord>, u64), i64> {
        let ud = self.alloc_ud();
        let _ = self.submit(sqe_flight_recorder_map(
            target_cap,
            SHELL_FLIGHT_SCRATCH_VA,
            ud,
        ))?;

        let flight = unsafe { &*(SHELL_FLIGHT_SCRATCH_VA as *const FlightRecorderPage) };
        let write_seq = flight.write_seq.load(Ordering::Acquire);
        let mut cursor = write_seq.saturating_sub(FLIGHT_RECORDER_SLOTS as u64);
        let mut records = Vec::new();
        while let Some((rec, _dropped)) = flight.read_next(&mut cursor) {
            if rec.event_kind != 0 {
                records.push(rec);
            }
        }

        self.unmap_self_page(SHELL_FLIGHT_SCRATCH_VA);
        Ok((records, write_seq))
    }

    pub(super) fn tap_snapshot_impl(&mut self, endpoint_cap: CapId) -> Result<ShellTapSnapshot, i64> {
        let ud_att = self.alloc_ud();
        let _ = self.submit(sqe_ring_tap_attach(endpoint_cap, RING_TAP_BASE_VA, 0, ud_att))?;

        let (
            upstream_sq_tail,
            upstream_cq_head,
            upstream_sq_head,
            upstream_cq_tail,
            downstream_sq_tail,
            downstream_cq_head,
            downstream_sq_head,
            downstream_cq_tail,
            slab_preview,
        ) = unsafe {
            let up_prod = &*(RING_TAP_BASE_VA as *const ProducerControl);
            let up_cons = &*((RING_TAP_BASE_VA + 0x1000) as *const ConsumerControl);
            let dn_prod = &*((RING_TAP_BASE_VA + 0x2000) as *const ProducerControl);
            let dn_cons = &*((RING_TAP_BASE_VA + 0x3000) as *const ConsumerControl);

            let slab_ptr = (RING_TAP_BASE_VA + 0x4000) as *const u8;
            let mut preview = Vec::with_capacity(64);
            for i in 0..64usize {
                preview.push(ptr::read_volatile(slab_ptr.add(i)));
            }
            (
                up_prod.sq_tail.load(Ordering::Acquire),
                up_prod.cq_head.load(Ordering::Acquire),
                up_cons.sq_head.load(Ordering::Acquire),
                up_cons.cq_tail.load(Ordering::Acquire),
                dn_prod.sq_tail.load(Ordering::Acquire),
                dn_prod.cq_head.load(Ordering::Acquire),
                dn_cons.sq_head.load(Ordering::Acquire),
                dn_cons.cq_tail.load(Ordering::Acquire),
                preview,
            )
        };

        let ud_det = self.alloc_ud();
        let _ = self.submit(sqe_ring_tap_detach(endpoint_cap, ud_det));

        Ok(ShellTapSnapshot {
            endpoint_cap,
            upstream_sq_tail,
            upstream_sq_head,
            upstream_cq_tail,
            upstream_cq_head,
            downstream_sq_tail,
            downstream_sq_head,
            downstream_cq_tail,
            downstream_cq_head,
            slab_preview,
        })
    }

    pub(super) fn system_telemetry_impl(&mut self) -> Option<ShellSystemTelemetry> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let page = ensure_sys_telemetry_mapped(sys, &mut self.next_ud).ok()?;
        let online_cpus = page.online_cpus.load(Ordering::Acquire);
        let cpu_count = (online_cpus as usize).clamp(1, MAX_TELEMETRY_CPUS);
        let mut cpus = Vec::with_capacity(cpu_count);
        for i in 0..cpu_count {
            let c = &page.cpus[i];
            cpus.push(ShellCpuStat {
                cpu_id: i as u32,
                online: c.online.load(Ordering::Acquire) != 0,
                role: c.role.load(Ordering::Acquire),
                current_domain_id: c.current_domain_id.load(Ordering::Acquire),
                user_ticks: c.user_ticks.load(Ordering::Acquire),
                kernel_ticks: c.kernel_ticks.load(Ordering::Acquire),
                sqpoll_ticks: c.sqpoll_ticks.load(Ordering::Acquire),
                idle_ticks: c.idle_ticks.load(Ordering::Acquire),
            });
        }
        Some(ShellSystemTelemetry {
            online_cpus,
            iommu_kind: page.iommu_kind.load(Ordering::Acquire),
            iommu_domains: page.iommu_domains.load(Ordering::Acquire),
            active_rings: page.active_rings.load(Ordering::Acquire),
            active_domains: page.active_domains.load(Ordering::Acquire),
            active_vcores: page.active_vcores.load(Ordering::Acquire),
            running_vcores: page.running_vcores.load(Ordering::Acquire),
            total_frames: page.total_frames.load(Ordering::Acquire),
            free_frames: page.free_frames.load(Ordering::Acquire),
            slab_frames: page.slab_frames.load(Ordering::Acquire),
            qsbr_epoch: page.qsbr_epoch.load(Ordering::Acquire),
            qsbr_quarantined: page.qsbr_quarantined.load(Ordering::Acquire),
            sqpoll_total_ops: page.sqpoll_total_ops.load(Ordering::Acquire),
            trap_total_count: page.trap_total_count.load(Ordering::Acquire),
            uptime_ns: page.uptime_ns.load(Ordering::Acquire),
            cpus,
        })
    }

    pub(super) fn read_kmsg_impl(&mut self) -> Result<(Vec<ShellKmsgEntry>, u64), i64> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        let page = ensure_kmsg_mapped(sys, &mut self.next_ud)?;
        let mut cursor = 0u64;
        let mut total_dropped = 0u64;
        let mut entries = Vec::new();
        while let Some((entry, dropped)) = page.read_next(&mut cursor) {
            total_dropped = total_dropped.saturating_add(dropped);
            entries.push(ShellKmsgEntry {
                timestamp_ns: entry.timestamp_ns,
                cpu_id: entry.cpu_id,
                level: entry.level,
                subsys: entry.subsys,
                text: String::from(entry.as_str()),
            });
        }
        Ok((entries, total_dropped))
    }

    pub(super) fn read_service_logs_impl(
        &mut self,
        service: &str,
        max_lines: usize,
    ) -> Result<Vec<String>, i64> {
        if self.store_svc.is_some() {
            if service == "kmsg" {
                let (entries, _) = self.read_kmsg()?;
                let skip = entries.len().saturating_sub(max_lines);
                return Ok(entries
                    .into_iter()
                    .skip(skip)
                    .map(|e| format!("[{:>10}ms] {}", e.timestamp_ns / 1_000_000, e.text))
                    .collect());
            }
            let mut objs = self.store_query(&[("tag", "log"), ("service", service)])?;
            objs.sort_by_key(|o| o.id);
            let mut lines = Vec::new();
            for obj in objs {
                if let Ok(bytes) = self.store_get(&obj.name)
                    && let Ok(text) = core::str::from_utf8(&bytes)
                {
                    for line in text.lines() {
                        if !line.is_empty() {
                            lines.push(String::from(line));
                        }
                    }
                }
            }
            if lines.len() > max_lines {
                let drain = lines.len() - max_lines;
                lines.drain(..drain);
            }
            return Ok(lines);
        }
        self.ensure_store()?;
        let mut logger = RotatingLogger::default();
        if service == "kmsg" {
            let kmsg = {
                let sys = self.sys.as_mut().expect("SystemRing missing");
                ensure_kmsg_mapped(sys, &mut self.next_ud)?
            };
            let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
            let _ = logger.ingest_kmsg(store, kmsg, &mut self.kmsg_log_cursor);
        }
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        logger.read_service_logs(store, service, max_lines)
    }

    pub(super) fn inspect_domain_env_impl(
        &mut self,
        target: &str,
    ) -> Result<Vec<(String, String)>, i64> {
        let cap = if let Some(raw) = target.strip_prefix('@') {
            raw.parse::<u32>()
                .map(CapId)
                .map_err(|_| errno::ERR_INVAL)?
        } else if let Ok(slot) = target.parse::<u32>() {
            CapId(slot)
        } else {
            self.tracked
                .iter()
                .find(|d| d.alias == target)
                .map(|d| d.cap_id)
                .ok_or(errno::ERR_BADCAP)?
        };
        // Enforce capability-gated inspection: caller must hold `cap_rights::INSPECT` on this domain cap.
        let ud = self.alloc_ud();
        let cqe = self.submit(sqe_cap_inspect(CapId::SELF_DOMAIN, cap.raw(), ud))?;
        if cqe.result <= 0 {
            return Err(errno::ERR_BADCAP);
        }
        let rights = cqe.aux32;
        if (rights & cap_rights::INSPECT) == 0 {
            return Err(errno::ERR_PERM);
        }
        if let Some(dom) = self.tracked.iter().find(|d| d.cap_id == cap) {
            Ok(dom.launch_env.clone())
        } else {
            Err(errno::ERR_BADCAP)
        }
    }
}
