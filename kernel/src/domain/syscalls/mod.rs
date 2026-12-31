//! System Submission Queue drain loop, opcode dispatch table, and core capability,
//! console, domain/VCore lifecycle, IRQ/timer, observability, and deadlock-watchdog
//! syscall handlers.

mod cap_ops;
mod domain_ops;
mod trap_ops;
mod wait_ops;

use core::sync::atomic::Ordering;

use cairn_abi::{
    ConsumerControl, Cqe, ProducerControl, Sqe, TrustTier, domain_priv, errno, flight_event,
    opcode, sqe_flags,
};
use cairn_core::flight::emit_flight;

use crate::boot;
use crate::hw;
use crate::mm::frame;
use crate::sqpoll;

use super::scheduler::wake_sqpoll_core;
use super::state::{CORE_STATES, SHUTDOWN_PARKED_CPUS, SYSTEM_SHUTTING_DOWN, domain_meta};
use super::{
    CONSOLE_WRITE_FLAG_INLINE, KernelRuntime, MAX_CONSOLE_RX_BUF, SYS_CQ_LEN, SYS_SQ_LEN,
};
use crate::arch::MAX_CPUS;

impl KernelRuntime {
    pub(super) fn drain_system_sq(&mut self, domain_idx: usize, vcore_idx: usize) {
        if vcore_idx >= self.domains[domain_idx].vcores.len()
            || self.domains[domain_idx].vcores[vcore_idx]
                .sys_ring
                .is_none()
        {
            return;
        }
        let was_sqpoll = vcore_idx == 0 && self.domains[domain_idx].sqpoll_enabled;
        let dom_id = self.domains[domain_idx].id;
        if was_sqpoll {
            // Pause secondary SQPOLL core and resync shadow counters before BSP drains.
            sqpoll::unregister_domain(dom_id);
            if let Some(sr) = self.domains[domain_idx].vcores[0].sys_ring.as_ref() {
                sr.lock_ring().rebuild_consumer();
            }
        }
        self.active_sq_drain = Some((domain_idx, vcore_idx));

        let mut drained = false;
        let mut exited_self = false;
        loop {
            let sqe = match self.domains[domain_idx].vcores[vcore_idx]
                .sys_ring
                .as_ref()
                .and_then(|sr| sr.lock_ring().consumer.pop_sqe())
            {
                Some(s) => s,
                None => break,
            };
            drained = true;
            let op = sqe.opcode;
            let ud = sqe.user_data;
            if op == opcode::OP_VCORE_EXIT {
                self.domains[domain_idx]
                    .telemetry()
                    .sqes_processed
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(meta) = domain_meta(dom_id) {
                    meta.sqes_processed.fetch_add(1, Ordering::Relaxed);
                }
                let ts = self.domain_timestamp_ns(domain_idx);
                emit_flight(
                    self.domains[domain_idx].flight_page(),
                    ts,
                    flight_event::SQE_EXEC,
                    dom_id,
                    op as u32,
                    ud,
                    0,
                );
                if let Some(sr) = self.domains[domain_idx].vcores[vcore_idx]
                    .sys_ring
                    .as_ref()
                {
                    sr.lock_ring().consumer.commit_sq();
                }
                self.op_vcore_exit(domain_idx, vcore_idx);
                exited_self = true;
                break;
            }
            let maybe_cqe = if op == opcode::OP_WAIT_ANY {
                self.op_wait_any(domain_idx, vcore_idx, sqe)
            } else if op == opcode::OP_FUTEX {
                self.op_futex(domain_idx, vcore_idx, sqe)
            } else if op == opcode::OP_TIMER_ARM {
                self.op_timer_arm(domain_idx, vcore_idx, sqe)
            } else if op == opcode::OP_PAGER_REGISTER {
                self.op_pager_register(domain_idx, vcore_idx, sqe)
            } else {
                Some(self.execute_sqe(domain_idx, vcore_idx, sqe))
            };
            self.domains[domain_idx]
                .telemetry()
                .sqes_processed
                .fetch_add(1, Ordering::Relaxed);
            if let Some(meta) = domain_meta(dom_id) {
                meta.sqes_processed.fetch_add(1, Ordering::Relaxed);
            }
            let ts = self.domain_timestamp_ns(domain_idx);
            emit_flight(
                self.domains[domain_idx].flight_page(),
                ts,
                flight_event::SQE_EXEC,
                dom_id,
                op as u32,
                ud,
                maybe_cqe.map_or(0, |c| c.result as u64),
            );
            if let Some(cqe) = maybe_cqe {
                if let Some(sr) = self.domains[domain_idx].vcores[vcore_idx]
                    .sys_ring
                    .as_ref()
                {
                    let _ = sr.lock_ring().consumer.push_cqe(cqe);
                }
            }
        }
        if drained && !exited_self {
            self.sync_domain_quota_telemetry(domain_idx);
            if let Some(sr) = self.domains[domain_idx].vcores[vcore_idx]
                .sys_ring
                .as_ref()
            {
                let mut ring = sr.lock_ring();
                ring.consumer.commit_sq();
                ring.consumer.flush_cq();
            }
        }
        self.active_sq_drain = None;

        // Re-register VCore 0 with SQPOLL if still enabled and domain is alive.
        if vcore_idx == 0
            && self.domains[domain_idx].sqpoll_enabled
            && !self.domains[domain_idx].is_dead()
        {
            if let Some(sr) = self.domains[domain_idx].vcores[0].sys_ring.as_ref() {
                let prod_pa = sr.prod_pa;
                let cons_pa = sr.cons_pa;
                let prod_ptr = frame::phys_to_virt(prod_pa) as *const ProducerControl;
                let cons_ptr = frame::phys_to_virt(cons_pa) as *mut ConsumerControl;
                let sq_ptr = unsafe { frame::phys_to_virt(prod_pa).add(64) } as *const Sqe;
                let cq_ptr = unsafe { frame::phys_to_virt(cons_pa).add(64) } as *mut Cqe;
                {
                    let _ring_guard = sr.lock_ring();
                    let _ = unsafe {
                        sqpoll::register_ring(
                            dom_id, prod_ptr, cons_ptr, sq_ptr, SYS_SQ_LEN, cq_ptr, SYS_CQ_LEN,
                        )
                    };
                }
                wake_sqpoll_core();
            }
        }
    }

    fn execute_sqe(&mut self, domain_idx: usize, vcore_idx: usize, sqe: Sqe) -> Cqe {
        match sqe.opcode {
            opcode::OP_NOP => {
                self.domains[domain_idx].last_nop_user_data = sqe.user_data;
                if let Some(meta) = domain_meta(self.domains[domain_idx].id) {
                    meta.last_nop_user_data
                        .store(sqe.user_data, Ordering::Release);
                }
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            opcode::OP_CONSOLE_WRITE => self.op_console_write(domain_idx, sqe),
            opcode::OP_CONSOLE_READ => self.op_console_read(domain_idx, sqe),
            opcode::OP_SYSTEM_SHUTDOWN => {
                if !self.domains[domain_idx].has_priv(domain_priv::SYSTEM_POWER) {
                    return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                }
                let exit_code = sqe.args[0] as u32;
                let do_reboot = (sqe.flags & sqe_flags::SHUTDOWN_REBOOT) != 0;
                self.graceful_shutdown(exit_code, do_reboot);
            }
            opcode::OP_DEBUG_TOPPLE => {
                if !self.domains[domain_idx].has_priv(domain_priv::SYSTEM_POWER) {
                    return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                }
                let dom_id = self.domains[domain_idx].id;
                if sqe.args[1] != 0 {
                    crate::topple::set_keep_display(true);
                }
                panic!(
                    "intentional kernel topple test triggered by domain {} (code={:#x})",
                    dom_id, sqe.args[0]
                );
            }
            opcode::OP_SYS_INFO => self.op_sys_info(domain_idx, sqe),
            opcode::OP_BOOT_MODULE_INFO => self.op_boot_module_info(domain_idx, sqe),
            opcode::OP_BOOT_MODULE_MAP => self.op_boot_module_map(domain_idx, sqe),
            opcode::OP_MEM_ALLOC => self.op_mem_alloc(domain_idx, sqe),
            opcode::OP_MEM_MAP => self.op_mem_map(domain_idx, sqe),
            opcode::OP_MEM_UNMAP => self.op_mem_unmap(domain_idx, sqe),
            opcode::OP_SLAB_CREATE => self.op_slab_create(domain_idx, sqe),
            opcode::OP_SLAB_MAP => self.op_slab_map(domain_idx, sqe),
            opcode::OP_SLAB_UNMAP => self.op_slab_unmap(domain_idx, sqe),
            opcode::OP_QUOTA_SPLIT => self.op_quota_split(domain_idx, sqe),
            opcode::OP_CAP_MINT => self.op_cap_mint(domain_idx, sqe),
            opcode::OP_CAP_REVOKE => self.op_cap_revoke(domain_idx, sqe),
            opcode::OP_CAP_CLOSE => self.op_cap_close(domain_idx, sqe),
            opcode::OP_CAP_SEND => self.op_cap_send(domain_idx, sqe),
            opcode::OP_CAP_RECV => self.op_cap_recv(domain_idx, sqe),
            opcode::OP_CAP_CANCEL_GRANT => self.op_cap_cancel_grant(domain_idx, sqe),
            opcode::OP_RING_CREATE => self.op_ring_create(domain_idx, vcore_idx, sqe),
            opcode::OP_DOORBELL_RING => self.op_doorbell_ring(domain_idx, sqe),
            opcode::OP_DOORBELL_CREATE => self.op_doorbell_create(domain_idx, vcore_idx, sqe),
            opcode::OP_DOORBELL_BIND_VCORE => {
                self.op_doorbell_bind_vcore(domain_idx, vcore_idx, sqe)
            }
            opcode::OP_ENDPOINT_CREATE => self.op_endpoint_create(domain_idx, sqe),
            opcode::OP_WATCH_ADD => self.op_watch_add(domain_idx, vcore_idx, sqe),
            opcode::OP_WATCH_DEL => self.op_watch_del(domain_idx, sqe),
            opcode::OP_RANDOM => self.op_random(domain_idx, sqe),
            opcode::OP_CLOCK_VDSO_MAP => self.op_clock_vdso_map(domain_idx, sqe),
            opcode::OP_DOMAIN_CREATE => self.op_domain_create(domain_idx, sqe),
            opcode::OP_VCORE_CREATE => self.op_vcore_create(domain_idx, sqe),
            opcode::OP_VCORE_START => self.op_vcore_start(domain_idx, sqe),
            opcode::OP_VCORE_STOP => self.op_vcore_stop(domain_idx, sqe),
            opcode::OP_VCORE_SET_TLS => self.op_vcore_set_tls(domain_idx, vcore_idx, sqe),
            opcode::OP_VCORE_WAKE => self.op_vcore_wake(domain_idx, vcore_idx, sqe),
            opcode::OP_DOMAIN_SET_NAME => self.op_domain_set_name(domain_idx, sqe),
            opcode::OP_INSPECT => self.op_inspect(domain_idx, sqe),
            opcode::OP_CAP_INSPECT => self.op_cap_inspect(domain_idx, sqe),
            opcode::OP_SQPOLL_ENABLE => self.op_sqpoll_enable(domain_idx, sqe),
            opcode::OP_TELEMETRY_MAP => self.op_telemetry_or_flight_map(domain_idx, sqe, false),
            opcode::OP_FLIGHT_RECORDER_MAP => {
                self.op_telemetry_or_flight_map(domain_idx, sqe, true)
            }
            opcode::OP_KMSG_MAP => self.op_kmsg_map(domain_idx, sqe),
            opcode::OP_SYS_TELEMETRY_MAP => self.op_sys_telemetry_map(domain_idx, sqe),
            opcode::OP_SYSCALL_TRAP_REGISTER => self.op_syscall_trap_register(domain_idx, sqe),
            opcode::OP_SYSCALL_REPLY => self.op_syscall_reply(domain_idx, sqe),
            opcode::OP_ANON_RANGE_ADD => self.op_anon_range_add(domain_idx, sqe),
            opcode::OP_FAULT_REPLY => self.op_fault_reply(domain_idx, sqe),
            opcode::OP_PARK_WAIT_TARGET => self.op_park_wait_target(domain_idx, sqe),
            opcode::OP_RING_TAP_ATTACH => self.op_ring_tap_attach(domain_idx, sqe),
            opcode::OP_RING_TAP_DETACH => self.op_ring_tap_detach(domain_idx, sqe),
            opcode::OP_PCI_ENUM_INFO => self.op_pci_enum_info(domain_idx, sqe),
            opcode::OP_PCI_BAR_MAP => self.op_pci_bar_map(domain_idx, sqe),
            opcode::OP_IOMMU_DOMAIN_CREATE => self.op_iommu_domain_create(domain_idx, sqe),
            opcode::OP_IOMMU_MAP => self.op_iommu_map(domain_idx, sqe),
            opcode::OP_IOMMU_UNMAP => self.op_iommu_unmap(domain_idx, sqe),
            opcode::OP_DMA_DRAIN_CONFIRM => self.op_dma_drain_confirm(domain_idx, sqe),
            opcode::OP_IRQ_CLAIM => self.op_irq_claim(domain_idx, sqe),
            opcode::OP_PLATFORM_MMIO_MAP => self.op_platform_mmio_map(domain_idx, sqe),
            opcode::OP_IRQ_ACK => self.op_irq_ack(domain_idx, sqe),
            _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
        }
    }

    fn graceful_shutdown(&mut self, exit_code: u32, do_reboot: bool) -> ! {
        let me = crate::arch::current_cpu().cpu_id;
        let expected_aps = crate::arch::online_cpu_count().saturating_sub(1);

        // Signal all other online CPUs to park in an interrupt-masked halt loop.
        SYSTEM_SHUTTING_DOWN.store(true, Ordering::SeqCst);
        for cpu in 0..(MAX_CPUS as u32) {
            if cpu != me {
                CORE_STATES[cpu as usize]
                    .wake_pending
                    .store(true, Ordering::Release);
                CORE_STATES[cpu as usize]
                    .need_resched
                    .store(true, Ordering::Release);
                crate::arch::send_ipi(cpu);
            }
        }

        // Bounded ~1 ms wait for secondary CPUs to observe shutdown and park.
        if expected_aps > 0 {
            let start_ns = crate::arch::monotonic_ns();
            let mut spins = 0u32;
            while SHUTDOWN_PARKED_CPUS.load(Ordering::Acquire) < expected_aps {
                core::hint::spin_loop();
                spins += 1;
                if crate::arch::monotonic_ns().saturating_sub(start_ns) >= 1_000_000
                    || spins >= 500_000
                {
                    break;
                }
            }
        }

        // Drain any pending IOMMU DMA revocations before power-off or reboot.
        if !self.dma_drain.is_empty() {
            let pending = self.dma_drain.poll_expired(u64::MAX);
            for entry in pending {
                self.finish_dma_drain_unmap(entry, true);
            }
            self.earliest_dma_drain_deadline_ns = u64::MAX;
            crate::domain::state::sync_dma_drain_deadline(u64::MAX);
        }

        if do_reboot {
            crate::arch::reboot();
        } else {
            crate::arch::shutdown_with_code(exit_code);
        }
    }

    fn op_console_write(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if sqe.flags == CONSOLE_WRITE_FLAG_INLINE {
            let len = (sqe.len as usize).min(24);
            let mut buf = [0u8; 24];
            buf[0..8].copy_from_slice(&sqe.args[0].to_le_bytes());
            buf[8..16].copy_from_slice(&sqe.args[1].to_le_bytes());
            buf[16..24].copy_from_slice(&sqe.args[2].to_le_bytes());
            for &b in &buf[..len] {
                if b == b'\n' {
                    crate::arch::console_write_byte(b'\r');
                }
                crate::arch::console_write_byte(b);
            }
            return Cqe::simple(sqe.user_data, len as i64, 0);
        }

        let total_len = sqe.len as usize;
        let mut copied = 0usize;
        let mut chunk = [0u8; 256];
        while copied < total_len {
            let step = (total_len - copied).min(chunk.len());
            {
                let mem = self.domains[domain_idx].mem.lock();
                if mem.dead || mem.slab_pa.is_null() {
                    return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
                }
                let offset = match mem.slab_meta.validate_range(
                    sqe.slab_gen,
                    sqe.slot_idx,
                    sqe.slab_offset,
                    sqe.len,
                ) {
                    Ok(off) => off,
                    Err(e) => return Cqe::simple(sqe.user_data, e, 0),
                };
                let ptr = unsafe { frame::phys_to_virt(mem.slab_pa).add(offset + copied) };
                unsafe {
                    core::ptr::copy_nonoverlapping(ptr, chunk.as_mut_ptr(), step);
                }
            }
            for &b in &chunk[..step] {
                if b == b'\n' {
                    crate::arch::console_write_byte(b'\r');
                }
                crate::arch::console_write_byte(b);
            }
            copied += step;
        }
        Cqe::simple(sqe.user_data, sqe.len as i64, 0)
    }

    fn poll_console_rx(&mut self) -> bool {
        if self.console_uart_mmio_owner.is_some() {
            return !self.console_rx_buf.is_empty();
        }
        while self.console_rx_buf.len() < MAX_CONSOLE_RX_BUF {
            match crate::arch::console_read_byte() {
                Some(b) => self.console_rx_buf.push_back(b),
                None => break,
            }
        }
        !self.console_rx_buf.is_empty()
    }

    fn pop_console_rx(&mut self) -> Option<u8> {
        if let Some(b) = self.console_rx_buf.pop_front() {
            Some(b)
        } else {
            crate::arch::console_read_byte()
        }
    }

    fn op_console_read(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if sqe.flags == CONSOLE_WRITE_FLAG_INLINE {
            let mut buf = [0u8; 8];
            let mut count = 0usize;
            while count < 8 {
                match self.pop_console_rx() {
                    Some(b) => {
                        buf[count] = b;
                        count += 1;
                    }
                    None => break,
                }
            }
            return Cqe {
                user_data: sqe.user_data,
                result: count as i64,
                flags: 0,
                aux32: 0,
                aux64: u64::from_le_bytes(buf),
            };
        }

        let total_len = sqe.len as usize;
        // Validate slab range first under Level 2 lock before consuming any console RX bytes.
        {
            let mem = self.domains[domain_idx].mem.lock();
            if mem.dead || mem.slab_pa.is_null() {
                return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
            }
            if let Err(e) = mem.slab_meta.validate_range(
                sqe.slab_gen,
                sqe.slot_idx,
                sqe.slab_offset,
                sqe.len,
            ) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        let mut written = 0usize;
        let mut chunk = [0u8; 256];
        while written < total_len {
            let max_step = (total_len - written).min(chunk.len());
            let mut got = 0usize;
            while got < max_step {
                match self.pop_console_rx() {
                    Some(b) => {
                        chunk[got] = b;
                        got += 1;
                    }
                    None => break,
                }
            }
            if got == 0 {
                break;
            }
            {
                let mem = self.domains[domain_idx].mem.lock();
                if mem.dead || mem.slab_pa.is_null() {
                    return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
                }
                let offset = match mem.slab_meta.validate_range(
                    sqe.slab_gen,
                    sqe.slot_idx,
                    sqe.slab_offset,
                    sqe.len,
                ) {
                    Ok(off) => off,
                    Err(e) => return Cqe::simple(sqe.user_data, e, 0),
                };
                let ptr = unsafe { frame::phys_to_virt(mem.slab_pa).add(offset + written) };
                unsafe {
                    core::ptr::copy_nonoverlapping(chunk.as_ptr(), ptr, got);
                }
            }
            written += got;
            if got < max_step {
                break;
            }
        }
        Cqe::simple(sqe.user_data, written as i64, 0)
    }

    fn op_random(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if (sqe.flags & sqe_flags::RANDOM_INLINE) != 0 {
            let val = crate::rng::next_u64();
            return Cqe {
                user_data: sqe.user_data,
                result: 8,
                flags: 0,
                aux32: 0,
                aux64: val,
            };
        }
        if sqe.len == 0 {
            return Cqe::simple(sqe.user_data, 0, 0);
        }
        let mem = self.domains[domain_idx].mem.lock();
        if mem.dead || mem.slab_pa.is_null() {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let offset = match mem
            .slab_meta
            .validate_range(sqe.slab_gen, sqe.slot_idx, sqe.slab_offset, sqe.len)
        {
            Ok(off) => off,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let ptr = unsafe { frame::phys_to_virt(mem.slab_pa).add(offset) };
        let dst = unsafe { core::slice::from_raw_parts_mut(ptr, sqe.len as usize) };
        crate::rng::fill_bytes(dst);
        Cqe::simple(sqe.user_data, sqe.len as i64, 0)
    }

    fn op_sys_info(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        crate::vdso::update_fallback_mono(crate::arch::monotonic_ns());
        let (total_frames, free_frames) = frame::stats();
        match sqe.args[0] {
            0 => Cqe {
                user_data: sqe.user_data,
                result: crate::arch::online_cpu_count() as i64,
                flags: 0,
                aux32: 0,
                aux64: total_frames as u64,
            },
            1 => Cqe {
                user_data: sqe.user_data,
                result: free_frames as i64,
                flags: 0,
                aux32: 0,
                aux64: sqpoll::total_serviced(),
            },
            2 => Cqe {
                user_data: sqe.user_data,
                result: self.domain_timestamp_ns(domain_idx) as i64,
                flags: 0,
                aux32: self.domains[domain_idx].trust_tier as u32,
                aux64: hw::iommu::active_kind() as u64,
            },
            3 => {
                let cmdline = boot::init_cmdline();
                let boot_mode = if cmdline.contains("gui") {
                    3
                } else if cmdline.contains("shell") {
                    1
                } else if cmdline.contains("bench") {
                    2
                } else {
                    0
                };
                let now = self.domain_timestamp_ns(domain_idx);
                Cqe {
                    user_data: sqe.user_data,
                    result: boot_mode,
                    flags: 0,
                    aux32: hw::iommu::active_kind(),
                    aux64: now,
                }
            }
            4 => {
                let unix_secs = hw::rtc::read_wall_clock_unix_secs();
                crate::vdso::update_wall_clock(unix_secs, crate::arch::monotonic_ns());
                Cqe {
                    user_data: sqe.user_data,
                    result: errno::OK,
                    flags: 0,
                    aux32: 0,
                    aux64: unix_secs,
                }
            }
            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        }
    }
}
