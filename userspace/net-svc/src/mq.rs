//! Multi-VCore VirtIO-Net Multiqueue (`VIRTIO_NET_F_MQ`) device adapter for `net-svc`.
//!
//! - On single-queue NICs (`active_queue_pairs() == 1`), [`NetSvcDevice::Single`] wraps
//!   [`VirtioNetDriver`] directly with zero auxiliary VCores, zero SPSC ring allocations,
//!   and zero per-packet atomic overhead.
//! - On multiqueue NICs (`active_queue_pairs() > 1`), [`NetSvcDevice::Multi`] splits the
//!   NIC via [`VirtioNetDriver::split_queues`], keeps queue pair 0 on VCore 0, and spawns
//!   dedicated auxiliary RX/TX worker VCore(s) via `OP_VCORE_CREATE` driving queue pairs
//!   `1..N` over cache-line-aligned lock-free SPSC packet rings.

use alloc::alloc::{Layout, alloc_zeroed};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};

use cairn_net::{
    ETH_IPV4, ETHERTYPE_IPV6, IP_PROTO_TCP, IP_PROTO_UDP, IPV6_NEXT_TCP, IPV6_NEXT_UDP,
    MAX_FRAME_LEN, MAX_NET_QUEUE_PAIRS, NetDevice, VirtioNetControl, VirtioNetDriver,
    VirtioNetQueuePair,
};
use cairn_rt::{CapId, PAGE_SIZE, Sqe, SystemRing, enter_flags, errno, opcode, ring_enter};

/// Virtual address base for auxiliary MQ worker VCore stacks (disjoint from BARs, DMA,
/// client rings, and heap).
const WORKER_STACK_BASE_VA: u64 = 0x0000_0000_0B00_0000;
/// Stride between auxiliary worker stacks (64 KiB: 32 KiB mapped stack + 32 KiB guard gap).
const WORKER_STACK_STRIDE: u64 = 0x0001_0000;
/// Pages per auxiliary worker stack (8 pages = 32 KiB).
const WORKER_STACK_PAGES: usize = 8;
const WORKER_STACK_LEN: u64 = (WORKER_STACK_PAGES * PAGE_SIZE) as u64;

/// Power-of-two capacity of each lock-free SPSC packet ring.
const PACKET_RING_CAP: usize = 32;
const PACKET_RING_MASK: usize = PACKET_RING_CAP - 1;

const WORKER_BATCH_LIMIT: usize = 16;
const WORKER_IDLE_SPINS: usize = 32;
const WORKER_STOP_MAX_YIELDS: usize = 50_000;

/// Per-queue packet telemetry exposed via `net-svc`'s `SVC_OP_DESCRIBE`.
#[derive(Clone, Copy, Debug, Default)]
pub struct QueueStats {
    pub active_queue_pairs: usize,
    pub rx_packets: [u64; MAX_NET_QUEUE_PAIRS],
    pub tx_packets: [u64; MAX_NET_QUEUE_PAIRS],
}

#[repr(C)]
struct PacketSlot {
    len: u16,
    csum_start: u16,
    csum_offset: u16,
    _pad: u16,
    data: [u8; MAX_FRAME_LEN],
}

#[repr(C, align(64))]
struct SpscPacketRing {
    head: AtomicU32,
    _pad0: [u8; 60],
    tail: AtomicU32,
    _pad1: [u8; 60],
    slots: UnsafeCell<[PacketSlot; PACKET_RING_CAP]>,
}

// SAFETY: Each `SpscPacketRing` has strictly one producer VCore (writing `slots[tail]` and
// publishing `tail` with Release) and one consumer VCore (reading `slots[head]` after
// Acquire on `tail` and publishing `head` with Release).
unsafe impl Sync for SpscPacketRing {}

impl SpscPacketRing {
    #[inline]
    fn is_empty(&self) -> bool {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        head == tail
    }

    #[inline]
    fn is_full(&self) -> bool {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        (tail.wrapping_sub(head) as usize) >= PACKET_RING_CAP
    }

    /// Producer side: copies `frame` + optional TX checksum offload metadata into the next slot.
    fn push_frame(&self, frame: &[u8], csum_start: u16, csum_offset: u16) -> bool {
        if frame.is_empty() || frame.len() > MAX_FRAME_LEN {
            return false;
        }
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if (tail.wrapping_sub(head) as usize) >= PACKET_RING_CAP {
            return false;
        }
        let idx = (tail as usize) & PACKET_RING_MASK;
        unsafe {
            let slot = &mut (*self.slots.get())[idx];
            slot.len = frame.len() as u16;
            slot.csum_start = csum_start;
            slot.csum_offset = csum_offset;
            slot.data[..frame.len()].copy_from_slice(frame);
        }
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Producer side (zero-copy RX): invokes `fill(&mut slot.data)` directly into the next ring slot.
    fn push_rx_with<F>(&self, fill: F) -> Result<bool, i64>
    where
        F: FnOnce(&mut [u8]) -> Result<Option<usize>, i64>,
    {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if (tail.wrapping_sub(head) as usize) >= PACKET_RING_CAP {
            return Ok(false);
        }
        let idx = (tail as usize) & PACKET_RING_MASK;
        let written = unsafe {
            let slot = &mut (*self.slots.get())[idx];
            match fill(&mut slot.data)? {
                Some(len) if len > 0 && len <= MAX_FRAME_LEN => {
                    slot.len = len as u16;
                    slot.csum_start = 0;
                    slot.csum_offset = 0;
                    true
                }
                _ => false,
            }
        };
        if written {
            self.tail.store(tail.wrapping_add(1), Ordering::Release);
        }
        Ok(written)
    }

    /// Consumer side: copies the oldest queued frame into `out`.
    fn pop_frame(&self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail {
            return Ok(None);
        }
        let idx = (head as usize) & PACKET_RING_MASK;
        let res = unsafe {
            let slot = &(*self.slots.get())[idx];
            let len = (slot.len as usize).min(MAX_FRAME_LEN);
            if len > out.len() {
                Err(errno::ERR_OVERFLOW)
            } else {
                out[..len].copy_from_slice(&slot.data[..len]);
                Ok(Some(len))
            }
        };
        self.head.store(head.wrapping_add(1), Ordering::Release);
        res
    }

    /// Consumer side (zero-copy TX): passes the oldest queued frame directly to `consume`.
    fn pop_tx_with<F>(&self, consume: F) -> bool
    where
        F: FnOnce(&[u8], u16, u16) -> Result<(), i64>,
    {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail {
            return false;
        }
        let idx = (head as usize) & PACKET_RING_MASK;
        unsafe {
            let slot = &(*self.slots.get())[idx];
            let len = (slot.len as usize).min(MAX_FRAME_LEN);
            let _ = consume(&slot.data[..len], slot.csum_start, slot.csum_offset);
        }
        self.head.store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

#[repr(C, align(64))]
struct MqWorkerChannel {
    rx_ring: SpscPacketRing,
    tx_ring: SpscPacketRing,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    stop_flag: AtomicBool,
    stopped: AtomicBool,
}

impl MqWorkerChannel {
    /// Allocates a zero-initialized [`MqWorkerChannel`] directly on the heap without
    /// staging ~128 KiB on the stack.
    fn new_boxed() -> Option<Box<Self>> {
        let layout = Layout::new::<Self>();
        // SAFETY: All fields of `MqWorkerChannel` (`AtomicU32`, `AtomicU64`, `AtomicBool`,
        // `u16`, `[u8; N]`) are valid when all-zero.
        let ptr = unsafe { alloc_zeroed(layout) as *mut Self };
        if ptr.is_null() {
            None
        } else {
            Some(unsafe { Box::from_raw(ptr) })
        }
    }
}

struct MqWorkerBootstrap {
    qp: VirtioNetQueuePair,
    chan: *const MqWorkerChannel,
}

// SAFETY: `qp` is `Send` and `chan` points to a heap-allocated `MqWorkerChannel` that lives
// until after `OP_VCORE_STOP` in `MqNetDevice::shutdown_and_unmap`.
unsafe impl Send for MqWorkerBootstrap {}

extern "C" fn mq_worker_entry(arg: usize) -> ! {
    // SAFETY: `arg` was produced by `Box::into_raw(Box::new(MqWorkerBootstrap { .. }))`.
    let boot = unsafe { Box::from_raw(arg as *mut MqWorkerBootstrap) };
    let mut qp = boot.qp;
    let chan = unsafe { &*boot.chan };

    qp.set_rx_interrupts(false);

    while !chan.stop_flag.load(Ordering::Acquire) {
        let mut rx_drained = 0usize;
        while rx_drained < WORKER_BATCH_LIMIT && !chan.rx_ring.is_full() {
            match chan.rx_ring.push_rx_with(|buf| qp.recv_frame(buf)) {
                Ok(true) => {
                    chan.rx_packets.fetch_add(1, Ordering::Relaxed);
                    rx_drained += 1;
                }
                Ok(false) | Err(_) => break,
            }
        }
        if rx_drained > 0 {
            qp.flush_rx();
        }

        let mut tx_drained = 0usize;
        while tx_drained < WORKER_BATCH_LIMIT {
            let sent = chan.tx_ring.pop_tx_with(|frame, csum_start, csum_offset| {
                if csum_start != 0 {
                    qp.stage_frame_csum(frame, csum_start, csum_offset)
                } else {
                    qp.stage_frame(frame)
                }
            });
            if sent {
                chan.tx_packets.fetch_add(1, Ordering::Relaxed);
                tx_drained += 1;
            } else {
                break;
            }
        }
        if tx_drained > 0 {
            qp.flush_tx();
        }

        if rx_drained == 0 && tx_drained == 0 {
            for _ in 0..WORKER_IDLE_SPINS {
                if chan.stop_flag.load(Ordering::Relaxed)
                    || !chan.tx_ring.is_empty()
                    || qp.has_rx_pending()
                {
                    break;
                }
                spin_loop();
            }
            if !chan.stop_flag.load(Ordering::Relaxed)
                && chan.tx_ring.is_empty()
                && !qp.has_rx_pending()
            {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            }
        }
    }

    qp.flush_tx();
    qp.flush_rx();
    drop(qp);
    chan.stopped.store(true, Ordering::Release);

    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

struct MqWorkerHandle {
    qpair_idx: usize,
    chan: Box<MqWorkerChannel>,
    vcore_cap: CapId,
    stack_va: u64,
    stack_len: u64,
}

/// Multi-VCore VirtIO-Net multiqueue transport implementing [`NetDevice`].
pub struct MqNetDevice {
    ctrl: VirtioNetControl,
    primary_qp: VirtioNetQueuePair,
    primary_rx_packets: u64,
    primary_tx_packets: u64,
    workers: Vec<MqWorkerHandle>,
    /// Fallback inline queue pairs if `OP_VCORE_CREATE` was unavailable for an auxiliary queue.
    local_extra_qps: Vec<(VirtioNetQueuePair, u64, u64)>,
    rx_rr_cursor: usize,
}

/// Computes a deterministic per-flow hash over L3/L4 headers so TCP segments belonging to
/// the same connection stay ordered on a single VirtIO-Net TX virtqueue.
fn flow_hash(frame: &[u8]) -> usize {
    if frame.len() < 14 {
        return 0;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut h: u32 = 0x811C_9DC5;
    let mix = |acc: &mut u32, bytes: &[u8]| {
        for &b in bytes {
            *acc ^= b as u32;
            *acc = acc.wrapping_mul(0x0100_0193);
        }
    };
    match ethertype {
        ETH_IPV4 if frame.len() >= 34 => {
            let ihl = ((frame[14] & 0x0F) as usize) * 4;
            let proto = frame[23];
            mix(&mut h, &frame[26..34]); // src + dst IPv4
            mix(&mut h, &[proto]);
            if (proto == IP_PROTO_TCP || proto == IP_PROTO_UDP)
                && ihl >= 20
                && frame.len() >= 14 + ihl + 4
            {
                mix(&mut h, &frame[14 + ihl..14 + ihl + 4]); // src + dst ports
            }
            h as usize
        }
        ETHERTYPE_IPV6 if frame.len() >= 54 => {
            let next_hdr = frame[20];
            mix(&mut h, &frame[22..54]); // src + dst IPv6
            mix(&mut h, &[next_hdr]);
            if (next_hdr == IPV6_NEXT_TCP || next_hdr == IPV6_NEXT_UDP) && frame.len() >= 58 {
                mix(&mut h, &frame[54..58]); // src + dst ports
            }
            h as usize
        }
        _ => 0,
    }
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

fn spawn_mq_worker(
    qp: VirtioNetQueuePair,
    worker_ordinal: usize,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<MqWorkerHandle, VirtioNetQueuePair> {
    let qpair_idx = qp.qpair_idx();
    let Some(chan) = MqWorkerChannel::new_boxed() else {
        return Err(qp);
    };
    let stack_va = WORKER_STACK_BASE_VA + (worker_ordinal as u64) * WORKER_STACK_STRIDE;

    let add_ok = matches!(
        sys.submit_sync(Sqe {
            opcode: opcode::OP_ANON_RANGE_ADD,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: bump_ud(next_ud),
            args: [stack_va, WORKER_STACK_LEN, 0, 0],
            ..Sqe::default()
        }),
        Ok(cqe) if cqe.result >= 0
    );
    if !add_ok {
        return Err(qp);
    }

    // Pre-touch every stack page so physical frames are backed before the VCore enters user mode.
    for p in 0..WORKER_STACK_PAGES {
        unsafe {
            ptr::write_volatile((stack_va + (p * PAGE_SIZE) as u64) as *mut u64, 0);
        }
    }
    fence(Ordering::SeqCst);

    let chan_ptr: *const MqWorkerChannel = &*chan;
    let boot_ptr = Box::into_raw(Box::new(MqWorkerBootstrap {
        qp,
        chan: chan_ptr,
    }));

    match sys.submit_sync(Sqe {
        opcode: opcode::OP_VCORE_CREATE,
        cap_or_grant: CapId::SELF_DOMAIN.raw(),
        user_data: bump_ud(next_ud),
        args: [
            mq_worker_entry as *const () as usize as u64,
            stack_va + WORKER_STACK_LEN,
            boot_ptr as usize as u64,
            0,
        ],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => Ok(MqWorkerHandle {
            qpair_idx,
            chan,
            vcore_cap: CapId(cqe.result as u32),
            stack_va,
            stack_len: WORKER_STACK_LEN,
        }),
        _ => {
            // Reclaim `qp` and unmap the unused worker stack cleanly.
            let boot = unsafe { Box::from_raw(boot_ptr) };
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: bump_ud(next_ud),
                args: [stack_va, WORKER_STACK_LEN, 0, 0],
                ..Sqe::default()
            });
            Err(boot.qp)
        }
    }
}

impl MqNetDevice {
    fn from_split(
        ctrl: VirtioNetControl,
        mut qpairs: Vec<VirtioNetQueuePair>,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Self {
        let primary_qp = qpairs.remove(0);
        let mut workers = Vec::new();
        let mut local_extra_qps = Vec::new();

        for (ordinal, qp) in qpairs.into_iter().enumerate() {
            match spawn_mq_worker(qp, ordinal, sys, next_ud) {
                Ok(handle) => workers.push(handle),
                Err(qp) => local_extra_qps.push((qp, 0u64, 0u64)),
            }
        }

        Self {
            ctrl,
            primary_qp,
            primary_rx_packets: 0,
            primary_tx_packets: 0,
            workers,
            local_extra_qps,
            rx_rr_cursor: 0,
        }
    }

    #[inline]
    fn total_queues(&self) -> usize {
        1 + self.workers.len() + self.local_extra_qps.len()
    }

    fn stage_routed(&mut self, frame: &[u8], csum_start: u16, csum_offset: u16) -> Result<(), i64> {
        let n_queues = self.total_queues();
        let target = if n_queues <= 1 {
            0
        } else {
            flow_hash(frame) % n_queues
        };

        if target > 0 {
            let aux = target - 1;
            if let Some(worker) = self.workers.get(aux) {
                if worker.chan.tx_ring.push_frame(frame, csum_start, csum_offset) {
                    return Ok(());
                }
            } else if let Some((qp, _, tx_cnt)) =
                self.local_extra_qps.get_mut(aux - self.workers.len())
            {
                if csum_start != 0 {
                    qp.stage_frame_csum(frame, csum_start, csum_offset)?;
                } else {
                    qp.stage_frame(frame)?;
                }
                *tx_cnt = tx_cnt.saturating_add(1);
                return Ok(());
            }
        }

        if csum_start != 0 {
            self.primary_qp
                .stage_frame_csum(frame, csum_start, csum_offset)?;
        } else {
            self.primary_qp.stage_frame(frame)?;
        }
        self.primary_tx_packets = self.primary_tx_packets.saturating_add(1);
        Ok(())
    }

    fn queue_stats(&self) -> QueueStats {
        let mut stats = QueueStats {
            active_queue_pairs: self.ctrl.active_queue_pairs().min(MAX_NET_QUEUE_PAIRS),
            rx_packets: [0; MAX_NET_QUEUE_PAIRS],
            tx_packets: [0; MAX_NET_QUEUE_PAIRS],
        };
        stats.rx_packets[0] = self.primary_rx_packets;
        stats.tx_packets[0] = self.primary_tx_packets;
        for w in &self.workers {
            if w.qpair_idx < MAX_NET_QUEUE_PAIRS {
                stats.rx_packets[w.qpair_idx] = w.chan.rx_packets.load(Ordering::Relaxed);
                stats.tx_packets[w.qpair_idx] = w.chan.tx_packets.load(Ordering::Relaxed);
            }
        }
        for (qp, rx_cnt, tx_cnt) in &self.local_extra_qps {
            let idx = qp.qpair_idx();
            if idx < MAX_NET_QUEUE_PAIRS {
                stats.rx_packets[idx] = *rx_cnt;
                stats.tx_packets[idx] = *tx_cnt;
            }
        }
        stats
    }

    fn has_rx_pending(&self) -> bool {
        if self.primary_qp.has_rx_pending() {
            return true;
        }
        if self.workers.iter().any(|w| !w.chan.rx_ring.is_empty()) {
            return true;
        }
        self.local_extra_qps
            .iter()
            .any(|(qp, _, _)| qp.has_rx_pending())
    }

    fn shutdown_and_unmap(self, sys: &mut SystemRing, next_ud: &mut u64) -> Result<(), i64> {
        for w in &self.workers {
            w.chan.stop_flag.store(true, Ordering::Release);
        }
        for _ in 0..WORKER_STOP_MAX_YIELDS {
            if self
                .workers
                .iter()
                .all(|w| w.chan.stopped.load(Ordering::Acquire))
            {
                break;
            }
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        }
        for w in &self.workers {
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_VCORE_STOP,
                cap_or_grant: w.vcore_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            });
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: w.vcore_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            });
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: bump_ud(next_ud),
                args: [w.stack_va, w.stack_len, 0, 0],
                ..Sqe::default()
            });
        }
        drop(self.workers);
        drop(self.local_extra_qps);
        drop(self.primary_qp);
        self.ctrl.shutdown_and_unmap(sys, next_ud)
    }
}

impl NetDevice for MqNetDevice {
    #[inline]
    fn mac(&self) -> [u8; 6] {
        self.ctrl.mac()
    }

    #[inline]
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.stage_routed(frame, 0, 0)?;
        self.flush_tx();
        Ok(())
    }

    #[inline]
    fn stage_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.stage_routed(frame, 0, 0)
    }

    #[inline]
    fn tx_csum_offload(&self) -> bool {
        self.primary_qp.tx_csum_offload()
    }

    #[inline]
    fn stage_frame_csum(
        &mut self,
        frame: &[u8],
        csum_start: u16,
        csum_offset: u16,
    ) -> Result<(), i64> {
        self.stage_routed(frame, csum_start, csum_offset)
    }

    #[inline]
    fn flush_tx(&mut self) {
        self.primary_qp.flush_tx();
        for (qp, _, _) in &mut self.local_extra_qps {
            qp.flush_tx();
        }
    }

    fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        let total = self.total_queues();
        let start = self.rx_rr_cursor % total;
        for offset in 0..total {
            let slot = (start + offset) % total;
            let res = if slot == 0 {
                let r = self.primary_qp.recv_frame(out);
                if matches!(r, Ok(Some(_))) {
                    self.primary_rx_packets = self.primary_rx_packets.saturating_add(1);
                }
                r
            } else {
                let aux = slot - 1;
                if let Some(worker) = self.workers.get(aux) {
                    worker.chan.rx_ring.pop_frame(out)
                } else if let Some((qp, rx_cnt, _)) =
                    self.local_extra_qps.get_mut(aux - self.workers.len())
                {
                    let r = qp.recv_frame(out);
                    if matches!(r, Ok(Some(_))) {
                        *rx_cnt = rx_cnt.saturating_add(1);
                    }
                    r
                } else {
                    Ok(None)
                }
            };
            match res {
                Ok(Some(n)) => {
                    self.rx_rr_cursor = (slot + 1) % total;
                    return Ok(Some(n));
                }
                Ok(None) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    #[inline]
    fn flush_rx(&mut self) {
        self.primary_qp.flush_rx();
        for (qp, _, _) in &mut self.local_extra_qps {
            qp.flush_rx();
        }
    }

    #[inline]
    fn iommu_kind(&self) -> u32 {
        self.ctrl.iommu_kind()
    }
}

/// Top-level `net-svc` hardware transport wrapping either single-queue [`VirtioNetDriver`]
/// (zero overhead) or multi-VCore [`MqNetDevice`].
pub enum NetSvcDevice {
    Single {
        driver: VirtioNetDriver,
        rx_packets: u64,
        tx_packets: u64,
    },
    Multi(MqNetDevice),
}

impl NetSvcDevice {
    /// Wraps `drv`, keeping zero-overhead single-queue mode when `drv.active_queue_pairs() <= 1`
    /// and launching dedicated auxiliary RX/TX worker VCore(s) via `OP_VCORE_CREATE` when
    /// `VIRTIO_NET_F_MQ` negotiated multiple queue pairs.
    pub fn from_driver(
        drv: VirtioNetDriver,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Self {
        if drv.active_queue_pairs() <= 1 {
            Self::Single {
                driver: drv,
                rx_packets: 0,
                tx_packets: 0,
            }
        } else {
            let (ctrl, qpairs) = drv.split_queues();
            Self::Multi(MqNetDevice::from_split(ctrl, qpairs, sys, next_ud))
        }
    }

    /// Returns per-queue active count and RX/TX packet counters.
    pub fn queue_stats(&self) -> QueueStats {
        match self {
            Self::Single {
                rx_packets,
                tx_packets,
                ..
            } => {
                let mut stats = QueueStats {
                    active_queue_pairs: 1,
                    rx_packets: [0; MAX_NET_QUEUE_PAIRS],
                    tx_packets: [0; MAX_NET_QUEUE_PAIRS],
                };
                stats.rx_packets[0] = *rx_packets;
                stats.tx_packets[0] = *tx_packets;
                stats
            }
            Self::Multi(mq) => mq.queue_stats(),
        }
    }

    #[inline]
    pub fn set_rx_interrupts(&self, enabled: bool) {
        match self {
            Self::Single { driver, .. } => driver.set_rx_interrupts(enabled),
            Self::Multi(mq) => mq.primary_qp.set_rx_interrupts(enabled),
        }
    }

    #[inline]
    pub fn has_rx_pending(&self) -> bool {
        match self {
            Self::Single { driver, .. } => driver.has_rx_pending(),
            Self::Multi(mq) => mq.has_rx_pending(),
        }
    }

    #[inline]
    pub fn irq_line(&self) -> u8 {
        match self {
            Self::Single { driver, .. } => driver.irq_line(),
            Self::Multi(mq) => mq.ctrl.irq_line(),
        }
    }

    #[inline]
    pub fn ack_isr(&self) -> u8 {
        match self {
            Self::Single { driver, .. } => driver.ack_isr(),
            Self::Multi(mq) => mq.ctrl.ack_isr(),
        }
    }

    pub fn shutdown_and_unmap(
        self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        match self {
            Self::Single { driver, .. } => driver.shutdown_and_unmap(sys, next_ud),
            Self::Multi(mq) => mq.shutdown_and_unmap(sys, next_ud),
        }
    }
}

impl NetDevice for NetSvcDevice {
    #[inline]
    fn mac(&self) -> [u8; 6] {
        match self {
            Self::Single { driver, .. } => driver.mac(),
            Self::Multi(mq) => mq.mac(),
        }
    }

    #[inline]
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        match self {
            Self::Single {
                driver, tx_packets, ..
            } => {
                driver.send_frame(frame)?;
                *tx_packets = tx_packets.saturating_add(1);
                Ok(())
            }
            Self::Multi(mq) => mq.send_frame(frame),
        }
    }

    #[inline]
    fn stage_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        match self {
            Self::Single {
                driver, tx_packets, ..
            } => {
                driver.stage_frame(frame)?;
                *tx_packets = tx_packets.saturating_add(1);
                Ok(())
            }
            Self::Multi(mq) => mq.stage_frame(frame),
        }
    }

    #[inline]
    fn tx_csum_offload(&self) -> bool {
        match self {
            Self::Single { driver, .. } => driver.tx_csum_offload(),
            Self::Multi(mq) => mq.tx_csum_offload(),
        }
    }

    #[inline]
    fn stage_frame_csum(
        &mut self,
        frame: &[u8],
        csum_start: u16,
        csum_offset: u16,
    ) -> Result<(), i64> {
        match self {
            Self::Single {
                driver, tx_packets, ..
            } => {
                driver.stage_frame_csum(frame, csum_start, csum_offset)?;
                *tx_packets = tx_packets.saturating_add(1);
                Ok(())
            }
            Self::Multi(mq) => mq.stage_frame_csum(frame, csum_start, csum_offset),
        }
    }

    #[inline]
    fn flush_tx(&mut self) {
        match self {
            Self::Single { driver, .. } => driver.flush_tx(),
            Self::Multi(mq) => mq.flush_tx(),
        }
    }

    #[inline]
    fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        match self {
            Self::Single {
                driver, rx_packets, ..
            } => {
                let res = driver.recv_frame(out);
                if matches!(res, Ok(Some(_))) {
                    *rx_packets = rx_packets.saturating_add(1);
                }
                res
            }
            Self::Multi(mq) => mq.recv_frame(out),
        }
    }

    #[inline]
    fn flush_rx(&mut self) {
        match self {
            Self::Single { driver, .. } => driver.flush_rx(),
            Self::Multi(mq) => mq.flush_rx(),
        }
    }

    #[inline]
    fn iommu_kind(&self) -> u32 {
        match self {
            Self::Single { driver, .. } => driver.iommu_kind(),
            Self::Multi(mq) => mq.iommu_kind(),
        }
    }
}
