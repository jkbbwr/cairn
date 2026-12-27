//! Userspace VirtIO-PCI 1.0 modern network driver (`VirtioNetDriver`).
//!
//! Uses [`cairn_virtio`] for PCIe discovery, BAR mapping, native hardware IOMMU DMA
//! isolation, and split virtqueue management to perform Ethernet frame transmit and
//! receive over single or multiple RX/TX virtqueue pairs (`VIRTIO_NET_F_MQ` +
//! `VIRTIO_NET_F_CTRL_VQ`), implementing [`NetDevice`].

use alloc::vec::Vec;
use core::hint::spin_loop;
use core::mem::size_of;
use core::ptr;

use cairn_abi::errno;
use cairn_rt::SystemRing;
use cairn_virtio::{
    DeviceCfgMode, ProbeConfig, SplitVirtqueue, VIRTQ_DESC_F_WRITE, VIRTIO_DEV_NET_MODERN,
    VIRTIO_DEV_NET_TRANSITIONAL, VIRTIO_NET_CFG_MAC_OFF, VIRTIO_NET_CFG_MAX_VQ_PAIRS_OFF,
    VIRTIO_NET_CTRL_MQ, VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_CTRL_VQ,
    VIRTIO_NET_F_MAC, VIRTIO_NET_F_MQ, VIRTIO_NET_OK, VirtioNetCtrlHdr, VirtioNetCtrlMq,
    VirtioPciTransport, VirtqDesc, count_virtio_pci_devices, dma_rmb, dma_wmb,
    virtio_net_ctrl_queue_idx, virtio_net_rx_queue_idx, virtio_net_tx_queue_idx,
};

/// Default non-identity IOVA used for VirtIO-Net DMA mappings.
pub const DEFAULT_DMA_IOVA: u64 = 0x0000_0000_2800_0000;

/// Maximum number of RX/TX virtqueue pairs supported by [`VirtioNetDriver`].
pub const MAX_NET_QUEUE_PAIRS: usize = 4;

/// Size in bytes of the 40-page (160 KiB) contiguous DMA region required by single-queue
/// [`VirtioNetDriver::probe_and_init`] / [`VirtioNetDriver::probe_nth`].
pub const DMA_LEN: u64 = 160 * 1024;

/// Virtual address stride per PCI BAR slot mapped via `OP_PCI_BAR_MAP`.
pub const BAR_MAP_STRIDE: u64 = cairn_virtio::BAR_MAP_STRIDE;

/// Size in bytes of the VirtIO 1.0+ `virtio_net_hdr` (`VIRTIO_F_VERSION_1`).
pub const VIRTIO_NET_HDR_LEN: usize = 12;

/// Size in bytes of each RX/TX DMA staging buffer slot.
pub const NET_BUF_SIZE: usize = 2048;

/// Maximum Ethernet frame payload accepted by [`VirtioNetDriver`].
pub const MAX_FRAME_LEN: usize = NET_BUF_SIZE - VIRTIO_NET_HDR_LEN;

/// Fallback locally administered QEMU MAC address when `VIRTIO_NET_F_MAC` is absent.
pub const DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1 << 0;

// Split virtqueue parameters and per-queue-pair DMA layout offsets.
// Each queue pair occupies 34 pages (136 KiB = 0x22000):
//   Page 0      (0x0000..0x0FFF):  RX Virtqueue (32 descriptors)
//   Page 1      (0x1000..0x1FFF):  TX Virtqueue (32 descriptors)
//   Pages 2..18 (0x2000..0x11FFF): 32 RX buffers x 2048 bytes each (64 KiB)
//   Pages 18..34(0x12000..0x21FFF):32 pipelined TX buffers x 2048 bytes each (64 KiB)
// Control Virtqueue (optional, 2 pages = 8 KiB = 0x2000) follows the last queue pair:
//   Page 0      (+0x0000..+0x0FFF): Control Virtqueue (16 descriptors)
//   Page 1      (+0x1000..+0x1FFF): Command header, payload, and 1-byte ack status
const QUEUE_SIZE: usize = 32;
const CTRL_QUEUE_SIZE: usize = 16;

const RX_DESC_OFF: usize = 0x0000;
const RX_AVAIL_OFF: usize = 0x0200;
const RX_USED_OFF: usize = 0x0400;

const TX_DESC_OFF: usize = 0x1000;
const TX_AVAIL_OFF: usize = 0x1200;
const TX_USED_OFF: usize = 0x1400;

const RX_BUFS_OFF: usize = 0x2000;
const TX_BUFS_OFF: usize = 0x12000;

/// Contiguous DMA stride in bytes occupied by a single RX/TX queue pair (136 KiB).
pub const QUEUE_PAIR_DMA_STRIDE: usize = 0x22000;
/// Contiguous DMA bytes reserved for the control virtqueue and command scratch page (8 KiB).
pub const CTRL_DMA_LEN: usize = 0x2000;

const CTRL_DESC_OFF: usize = 0x0000;
const CTRL_AVAIL_OFF: usize = 0x0200;
const CTRL_USED_OFF: usize = 0x0400;
const CTRL_HDR_OFF: usize = 0x1000;
const CTRL_DATA_OFF: usize = 0x1010;
const CTRL_ACK_OFF: usize = 0x1100;
const CTRL_MAX_DATA_LEN: usize = CTRL_ACK_OFF - CTRL_DATA_OFF;

/// Computes the minimum page-aligned DMA region length (in bytes) needed for `pairs`
/// (`1..=MAX_NET_QUEUE_PAIRS`) RX/TX queue pairs plus the VirtIO control virtqueue.
#[inline]
pub const fn dma_len_for_queue_pairs(pairs: usize) -> u64 {
    if pairs <= 1 {
        DMA_LEN
    } else {
        (pairs * QUEUE_PAIR_DMA_STRIDE + CTRL_DMA_LEN) as u64
    }
}

/// Contiguous DMA region length in bytes needed for [`MAX_NET_QUEUE_PAIRS`] (4 pairs + controlq).
pub const MQ_DMA_LEN: u64 = dma_len_for_queue_pairs(MAX_NET_QUEUE_PAIRS);

#[cfg(test)]
const TX_BUF_OFF: usize = TX_BUFS_OFF;

/// Abstract Layer-2 Ethernet frame network device implemented by hardware drivers
/// (such as [`VirtioNetDriver`] and [`VirtioNetQueuePair`]) and in-memory loopback transports.
pub trait NetDevice {
    /// Returns the device's 6-byte Ethernet MAC address.
    fn mac(&self) -> [u8; 6];

    /// Transmits a raw Ethernet II frame (without FCS).
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64>;

    /// Stages a raw Ethernet II frame for batched transmission (follow with [`Self::flush_tx`]).
    #[inline]
    fn stage_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.send_frame(frame)
    }

    /// Returns `true` if the NIC negotiated TX checksum offload (`VIRTIO_NET_F_CSUM`).
    #[inline]
    fn tx_csum_offload(&self) -> bool {
        false
    }

    /// Stages a raw Ethernet II frame with VirtIO partial TX checksum offload metadata
    /// (`csum_start` = transport header offset, `csum_offset` = checksum field offset).
    #[inline]
    fn stage_frame_csum(
        &mut self,
        frame: &[u8],
        _csum_start: u16,
        _csum_offset: u16,
    ) -> Result<(), i64> {
        self.stage_frame(frame)
    }

    /// Commits and notifies the NIC for all frames staged via [`Self::stage_frame`].
    #[inline]
    fn flush_tx(&mut self) {}

    /// Attempts a non-blocking receive of a raw Ethernet II frame into `out`.
    /// Returns `Ok(Some(len))` when a frame was copied, or `Ok(None)` if no frame is pending.
    fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64>;

    /// Commits and notifies the NIC for any deferred RX descriptor refills.
    #[inline]
    fn flush_rx(&mut self) {}

    /// Returns the native hardware IOMMU backend kind (`cairn_abi::iommu_kind::*`), or `0`.
    fn iommu_kind(&self) -> u32 {
        0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioNetHdr {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
    num_buffers: u16,
}

const _: () = {
    assert!(size_of::<VirtioNetHdr>() == VIRTIO_NET_HDR_LEN);
    assert!(RX_BUFS_OFF + QUEUE_SIZE * NET_BUF_SIZE == TX_BUFS_OFF);
    assert!(TX_BUFS_OFF + QUEUE_SIZE * NET_BUF_SIZE == QUEUE_PAIR_DMA_STRIDE);
    assert!(QUEUE_PAIR_DMA_STRIDE + CTRL_DMA_LEN <= DMA_LEN as usize);
};

/// Exclusive per-queue-pair RX/TX VirtIO-Net handle.
///
/// Each [`VirtioNetQueuePair`] exclusively owns its disjoint RX/TX virtqueue rings,
/// doorbell pointers, and DMA staging buffers so multi-VCore workers (such as `net-svc`)
/// can drive separate RX/TX queue pairs concurrently without a global lock.
pub struct VirtioNetQueuePair {
    qpair_idx: usize,
    rx_queue: SplitVirtqueue<QUEUE_SIZE>,
    tx_queue: SplitVirtqueue<QUEUE_SIZE>,
    pair_dma_va: *mut u8,
    pair_dma_iova: u64,
    tx_in_flight: [bool; QUEUE_SIZE],
    tx_cursor: usize,
    tx_staged: usize,
    rx_refill_pending: usize,
    has_tx_csum: bool,
    iommu_kind: u32,
    mac: [u8; 6],
}

// SAFETY: Each `VirtioNetQueuePair` owns a strictly disjoint slice of DMA memory,
// descriptor tables, available/used rings, and MMIO doorbell offsets. Sending it to
// another VCore / worker thread causes no shared mutable aliasing.
unsafe impl Send for VirtioNetQueuePair {}

impl VirtioNetQueuePair {
    /// Returns this handle's zero-based queue pair index (`0..active_queue_pairs`).
    #[inline]
    pub const fn qpair_idx(&self) -> usize {
        self.qpair_idx
    }

    /// Returns the VirtIO RX virtqueue index (`2 * qpair_idx`).
    #[inline]
    pub const fn rx_queue_idx(&self) -> u16 {
        self.rx_queue.queue_idx()
    }

    /// Returns the VirtIO TX virtqueue index (`2 * qpair_idx + 1`).
    #[inline]
    pub const fn tx_queue_idx(&self) -> u16 {
        self.tx_queue.queue_idx()
    }

    /// Returns the NIC's 6-byte Ethernet MAC address.
    #[inline]
    pub const fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Returns `true` if `VIRTIO_NET_F_CSUM` partial TX checksum offload is active.
    #[inline]
    pub const fn tx_csum_offload(&self) -> bool {
        self.has_tx_csum
    }

    /// Returns the native hardware IOMMU backend kind (`cairn_abi::iommu_kind::*`).
    #[inline]
    pub const fn iommu_kind(&self) -> u32 {
        self.iommu_kind
    }

    #[inline]
    fn reclaim_tx_used(&mut self) {
        while let Some(elem) = unsafe { self.tx_queue.poll_used() } {
            let id = elem.id as usize;
            if id < QUEUE_SIZE {
                self.tx_in_flight[id] = false;
            }
        }
    }

    fn alloc_tx_slot(&mut self) -> Result<usize, i64> {
        self.reclaim_tx_used();
        for offset in 0..QUEUE_SIZE {
            let slot = (self.tx_cursor + offset) % QUEUE_SIZE;
            if !self.tx_in_flight[slot] {
                self.tx_cursor = (slot + 1) % QUEUE_SIZE;
                return Ok(slot);
            }
        }
        // If all TX slots are busy and some are only staged, kick the NIC first so it can drain.
        if self.tx_staged > 0 {
            self.flush_tx();
        }
        for spins in 0..cairn_virtio::MAX_IO_SPINS {
            self.reclaim_tx_used();
            for offset in 0..QUEUE_SIZE {
                let slot = (self.tx_cursor + offset) % QUEUE_SIZE;
                if !self.tx_in_flight[slot] {
                    self.tx_cursor = (slot + 1) % QUEUE_SIZE;
                    return Ok(slot);
                }
            }
            if spins > 0 && (spins % cairn_virtio::YIELD_EVERY_SPINS) == 0 {
                let _ = cairn_rt::ring_enter(cairn_rt::enter_flags::YIELD, 0, 0);
            }
            spin_loop();
        }
        Err(errno::ERR_TIMEOUT)
    }

    fn stage_frame_with_hdr(&mut self, frame: &[u8], hdr: VirtioNetHdr) -> Result<(), i64> {
        if frame.is_empty() || frame.len() > MAX_FRAME_LEN {
            return Err(errno::ERR_INVAL);
        }

        let slot = self.alloc_tx_slot()?;
        let slot_off = TX_BUFS_OFF + slot * NET_BUF_SIZE;

        unsafe {
            let tx_buf = self.pair_dma_va.add(slot_off);
            ptr::write(tx_buf as *mut VirtioNetHdr, hdr);
            ptr::copy_nonoverlapping(frame.as_ptr(), tx_buf.add(VIRTIO_NET_HDR_LEN), frame.len());

            self.tx_queue.write_desc(
                slot as u16,
                VirtqDesc {
                    addr: self.pair_dma_iova + slot_off as u64,
                    len: (VIRTIO_NET_HDR_LEN + frame.len()) as u32,
                    flags: 0,
                    next: 0,
                },
            );
            self.tx_in_flight[slot] = true;
            self.tx_queue.push_avail_staged(slot as u16);
        }
        self.tx_staged += 1;
        if self.tx_staged >= (QUEUE_SIZE / 2) {
            self.flush_tx();
        }
        Ok(())
    }

    /// Stages a raw Ethernet II frame with default zeroed `VirtioNetHdr`.
    pub fn stage_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.stage_frame_with_hdr(frame, VirtioNetHdr::default())
    }

    /// Stages a raw Ethernet II frame with VirtIO partial TX checksum offload metadata.
    pub fn stage_frame_csum(
        &mut self,
        frame: &[u8],
        csum_start: u16,
        csum_offset: u16,
    ) -> Result<(), i64> {
        let hdr = if self.has_tx_csum && csum_start != 0 {
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                csum_start,
                csum_offset,
                ..VirtioNetHdr::default()
            }
        } else {
            VirtioNetHdr::default()
        };
        self.stage_frame_with_hdr(frame, hdr)
    }

    /// Publishes all staged TX descriptors with a single DMA barrier and MMIO doorbell kick.
    #[inline]
    pub fn flush_tx(&mut self) {
        if self.tx_staged > 0 {
            dma_wmb();
            unsafe {
                self.tx_queue.commit_avail();
                self.tx_queue.notify();
            }
            self.tx_staged = 0;
        }
    }

    /// Transmits a raw Ethernet II frame via this queue pair's TX virtqueue.
    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.stage_frame(frame)?;
        self.flush_tx();
        Ok(())
    }

    /// Publishes any deferred RX descriptor refills with a single MMIO doorbell kick.
    #[inline]
    pub fn flush_rx(&mut self) {
        if self.rx_refill_pending > 0 {
            unsafe {
                self.rx_queue.commit_avail();
                self.rx_queue.notify();
            }
            self.rx_refill_pending = 0;
        }
    }

    /// Polls this queue pair's RX virtqueue for a completed incoming packet, strips the
    /// 12-byte `virtio_net_hdr`, copies the Ethernet frame into `out`, and stages refill.
    pub fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        unsafe {
            let Some(elem) = self.rx_queue.poll_used() else {
                return Ok(None);
            };

            let desc_id = elem.id as usize;
            if desc_id >= QUEUE_SIZE {
                return Err(errno::ERR_INVAL);
            }

            let total_len = (elem.len as usize).min(NET_BUF_SIZE);
            let frame_res = if total_len > VIRTIO_NET_HDR_LEN {
                let frame_len = total_len - VIRTIO_NET_HDR_LEN;
                if frame_len > out.len() {
                    Err(errno::ERR_OVERFLOW)
                } else {
                    let src_ptr = self
                        .pair_dma_va
                        .add(RX_BUFS_OFF + desc_id * NET_BUF_SIZE + VIRTIO_NET_HDR_LEN);
                    dma_rmb();
                    ptr::copy_nonoverlapping(src_ptr, out.as_mut_ptr(), frame_len);
                    Ok(Some(frame_len))
                }
            } else {
                Ok(None)
            };

            // Stage this RX descriptor refill; flush in batches or on `flush_rx()`.
            self.rx_queue.write_desc(
                desc_id as u16,
                VirtqDesc {
                    addr: self.pair_dma_iova + (RX_BUFS_OFF + desc_id * NET_BUF_SIZE) as u64,
                    len: NET_BUF_SIZE as u32,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                },
            );
            self.rx_queue.push_avail_staged(desc_id as u16);
            self.rx_refill_pending += 1;
            if self.rx_refill_pending >= 8 {
                self.flush_rx();
            }

            frame_res
        }
    }

    /// Enables or suppresses VirtIO RX used-buffer interrupts on this queue pair.
    #[inline]
    pub fn set_rx_interrupts(&self, enabled: bool) {
        unsafe {
            self.rx_queue.set_interrupts_enabled(enabled);
            self.tx_queue.set_interrupts_enabled(false);
        }
    }

    /// Non-consuming check whether at least one completed RX frame is waiting in the used ring.
    #[inline]
    pub fn has_rx_pending(&self) -> bool {
        unsafe { self.rx_queue.has_used() }
    }
}

impl NetDevice for VirtioNetQueuePair {
    #[inline]
    fn mac(&self) -> [u8; 6] {
        VirtioNetQueuePair::mac(self)
    }

    #[inline]
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        VirtioNetQueuePair::send_frame(self, frame)
    }

    #[inline]
    fn stage_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        VirtioNetQueuePair::stage_frame(self, frame)
    }

    #[inline]
    fn tx_csum_offload(&self) -> bool {
        self.has_tx_csum
    }

    #[inline]
    fn stage_frame_csum(
        &mut self,
        frame: &[u8],
        csum_start: u16,
        csum_offset: u16,
    ) -> Result<(), i64> {
        VirtioNetQueuePair::stage_frame_csum(self, frame, csum_start, csum_offset)
    }

    #[inline]
    fn flush_tx(&mut self) {
        VirtioNetQueuePair::flush_tx(self)
    }

    #[inline]
    fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        VirtioNetQueuePair::recv_frame(self, out)
    }

    #[inline]
    fn flush_rx(&mut self) {
        VirtioNetQueuePair::flush_rx(self)
    }

    #[inline]
    fn iommu_kind(&self) -> u32 {
        self.iommu_kind
    }
}

/// Control-plane handle returned by [`VirtioNetDriver::split_queues`].
///
/// Retains ownership of the PCIe transport, IOMMU mapping, ISR register, and optional
/// VirtIO-Net `controlq` while per-queue RX/TX handles run independently on worker VCores.
pub struct VirtioNetControl {
    transport: VirtioPciTransport,
    ctrl_queue: Option<SplitVirtqueue<CTRL_QUEUE_SIZE>>,
    ctrl_dma_off: usize,
    max_queue_pairs: u16,
    active_queue_pairs: usize,
    has_ctrl_vq: bool,
    has_mq: bool,
    mac: [u8; 6],
}

impl VirtioNetControl {
    /// Returns the NIC's 6-byte Ethernet MAC address.
    #[inline]
    pub const fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Returns the number of active RX/TX queue pairs configured on this NIC.
    #[inline]
    pub const fn active_queue_pairs(&self) -> usize {
        self.active_queue_pairs
    }

    /// Returns the maximum number of RX/TX queue pairs reported by the device config.
    #[inline]
    pub const fn max_queue_pairs(&self) -> u16 {
        self.max_queue_pairs
    }

    /// Returns `true` if `VIRTIO_NET_F_MQ` was negotiated.
    #[inline]
    pub const fn has_mq(&self) -> bool {
        self.has_mq
    }

    /// Returns `true` if `VIRTIO_NET_F_CTRL_VQ` was negotiated.
    #[inline]
    pub const fn has_ctrl_vq(&self) -> bool {
        self.has_ctrl_vq
    }

    /// Returns the native hardware IOMMU backend kind (`cairn_abi::iommu_kind::*`).
    #[inline]
    pub fn iommu_kind(&self) -> u32 {
        self.transport.iommu_kind()
    }

    /// Returns the discovered PCIe device index.
    #[inline]
    pub fn pci_dev_idx(&self) -> u32 {
        self.transport.pci_dev_idx()
    }

    /// Returns the platform hardware IRQ line for this NIC (`0` if unavailable).
    #[inline]
    pub fn irq_line(&self) -> u8 {
        self.transport.irq_line()
    }

    /// Reads and clears the VirtIO-PCI ISR status register (deasserting level-triggered INTx).
    #[inline]
    pub fn ack_isr(&self) -> u8 {
        unsafe { self.transport.read_isr_status().unwrap_or(0) }
    }

    /// Sends a VirtIO-Net control virtqueue command and waits for `VIRTIO_NET_OK (0)`.
    pub fn send_ctrl_command(&mut self, class: u8, cmd: u8, data: &[u8]) -> Result<(), i64> {
        let Some(ctrl_q) = self.ctrl_queue.as_mut() else {
            return Err(errno::ERR_NOSYS);
        };
        unsafe {
            send_ctrl_command_raw(
                &self.transport,
                ctrl_q,
                self.ctrl_dma_off,
                class,
                cmd,
                data,
            )
        }
    }

    /// Sends `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET` over `controlq` to update the active queue pair count.
    pub fn set_mq_pairs(&mut self, num_pairs: u16) -> Result<(), i64> {
        if !self.has_mq || !self.has_ctrl_vq {
            return Err(errno::ERR_NOSYS);
        }
        if num_pairs == 0 || num_pairs > self.max_queue_pairs {
            return Err(errno::ERR_INVAL);
        }
        let payload = VirtioNetCtrlMq::new(num_pairs);
        let bytes = payload.virtqueue_pairs.to_ne_bytes();
        self.send_ctrl_command(VIRTIO_NET_CTRL_MQ, VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET, &bytes)?;
        self.active_queue_pairs = num_pairs as usize;
        Ok(())
    }

    /// Resets the VirtIO device (`device_status = 0`) and unmaps its DMA region from the IOMMU.
    ///
    /// Callers must ensure all split [`VirtioNetQueuePair`] handles have stopped accessing DMA
    /// memory before invoking this teardown method.
    pub fn shutdown_and_unmap(
        self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        self.transport.shutdown_and_unmap(sys, next_ud)
    }
}

/// Executes a synchronous control virtqueue command (VirtIO 1.2 §5.1.6.5) using a 2- or
/// 3-descriptor chain `[hdr, (data), ack]` and verifies the device returns `VIRTIO_NET_OK (0)`.
unsafe fn send_ctrl_command_raw(
    transport: &VirtioPciTransport,
    ctrl_queue: &mut SplitVirtqueue<CTRL_QUEUE_SIZE>,
    ctrl_dma_off: usize,
    class: u8,
    cmd: u8,
    data: &[u8],
) -> Result<(), i64> {
    if data.len() > CTRL_MAX_DATA_LEN {
        return Err(errno::ERR_INVAL);
    }
    let dma_va = transport.dma_va();
    let dma_iova = transport.dma_iova();

    let hdr_off = ctrl_dma_off + CTRL_HDR_OFF;
    let data_off = ctrl_dma_off + CTRL_DATA_OFF;
    let ack_off = ctrl_dma_off + CTRL_ACK_OFF;

    unsafe {
        ptr::write_volatile(
            dma_va.add(hdr_off) as *mut VirtioNetCtrlHdr,
            VirtioNetCtrlHdr { class, cmd },
        );
        if !data.is_empty() {
            ptr::copy_nonoverlapping(data.as_ptr(), dma_va.add(data_off), data.len());
        }
        // Pre-fill ack sentinel with 0xFF so we can confirm the device actually wrote VIRTIO_NET_OK.
        ptr::write_volatile(dma_va.add(ack_off), 0xFFu8);

        if data.is_empty() {
            ctrl_queue.write_chain(
                0,
                &[
                    (dma_iova + hdr_off as u64, size_of::<VirtioNetCtrlHdr>() as u32, 0),
                    (dma_iova + ack_off as u64, 1, VIRTQ_DESC_F_WRITE),
                ],
            );
        } else {
            ctrl_queue.write_chain(
                0,
                &[
                    (dma_iova + hdr_off as u64, size_of::<VirtioNetCtrlHdr>() as u32, 0),
                    (dma_iova + data_off as u64, data.len() as u32, 0),
                    (dma_iova + ack_off as u64, 1, VIRTQ_DESC_F_WRITE),
                ],
            );
        }

        dma_wmb();
        let _ = ctrl_queue.submit_and_wait(0)?;
        dma_rmb();

        let ack = ptr::read_volatile(dma_va.add(ack_off));
        if ack == VIRTIO_NET_OK {
            Ok(())
        } else {
            Err(errno::ERR_INVAL)
        }
    }
}

/// Userspace VirtIO-PCI 1.0 modern network device driver with hardware IOMMU DMA isolation
/// and optional `VIRTIO_NET_F_MQ` multiqueue support.
pub struct VirtioNetDriver {
    transport: VirtioPciTransport,
    queues: Vec<VirtioNetQueuePair>,
    ctrl_queue: Option<SplitVirtqueue<CTRL_QUEUE_SIZE>>,
    ctrl_dma_off: usize,
    max_queue_pairs: u16,
    has_ctrl_vq: bool,
    has_mq: bool,
    has_tx_csum: bool,
    mac: [u8; 6],
}

/// Convenient alias for [`VirtioNetDriver`].
pub type VirtioNet = VirtioNetDriver;

impl VirtioNetDriver {
    /// Counts the number of VirtIO network PCIe devices (`0x1AF4:0x1000` or
    /// `0x1AF4:0x1041`) discovered across PCIe device indices `0..32`.
    pub fn count_net_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
        count_virtio_pci_devices(
            sys,
            next_ud,
            VIRTIO_DEV_NET_TRANSITIONAL,
            VIRTIO_DEV_NET_MODERN,
        )
    }

    /// Discovers the first `virtio-net-pci` device (ordinal `0`), maps its modern
    /// PCIe BARs, attaches a native hardware `IommuDomain`, maps [`DMA_LEN`] bytes of DMA memory
    /// (`dma_user_va` -> `dma_iova`), and initializes RX queue 0 and TX queue 1.
    pub fn probe_and_init(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        Self::probe_nth(sys, next_ud, 0, bar_map_base_va, dma_user_va, dma_iova)
    }

    /// Discovers the `net_ordinal`-th `virtio-net-pci` device (`0` = first, `1` = second,
    /// etc.), maps its modern PCIe BARs, attaches a native hardware `IommuDomain`, maps
    /// [`DMA_LEN`] bytes of DMA memory (`dma_user_va` -> `dma_iova`), and initializes
    /// single-queue RX queue 0 and TX queue 1.
    pub fn probe_nth(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        net_ordinal: usize,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        Self::probe_nth_mq(
            sys,
            next_ud,
            net_ordinal,
            bar_map_base_va,
            dma_user_va,
            dma_iova,
            DMA_LEN,
            1,
        )
    }

    /// Discovers the first `virtio-net-pci` device and negotiates up to `desired_pairs`
    /// (`1..=MAX_NET_QUEUE_PAIRS`) RX/TX virtqueue pairs via `VIRTIO_NET_F_MQ` + `VIRTIO_NET_F_CTRL_VQ`.
    ///
    /// Callers must supply a contiguous page-aligned DMA buffer of at least
    /// `dma_len_for_queue_pairs(desired_pairs)` bytes. If the device does not advertise
    /// `VIRTIO_NET_F_MQ`, the driver gracefully falls back to 1 active queue pair.
    #[allow(clippy::too_many_arguments)]
    pub fn probe_and_init_mq(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
        dma_len: u64,
        desired_pairs: usize,
    ) -> Result<Self, i64> {
        Self::probe_nth_mq(
            sys,
            next_ud,
            0,
            bar_map_base_va,
            dma_user_va,
            dma_iova,
            dma_len,
            desired_pairs,
        )
    }

    /// Discovers the `net_ordinal`-th `virtio-net-pci` device and negotiates up to
    /// `desired_pairs` (`1..=MAX_NET_QUEUE_PAIRS`) RX/TX virtqueue pairs.
    #[allow(clippy::too_many_arguments)]
    pub fn probe_nth_mq(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        net_ordinal: usize,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
        dma_len: u64,
        desired_pairs: usize,
    ) -> Result<Self, i64> {
        if desired_pairs == 0 || desired_pairs > MAX_NET_QUEUE_PAIRS {
            return Err(errno::ERR_INVAL);
        }
        let min_dma = dma_len_for_queue_pairs(desired_pairs);
        if dma_len < min_dma {
            return Err(errno::ERR_INVAL);
        }

        let transport = VirtioPciTransport::probe_and_attach(
            sys,
            next_ud,
            ProbeConfig {
                transitional_id: VIRTIO_DEV_NET_TRANSITIONAL,
                modern_id: VIRTIO_DEV_NET_MODERN,
                ordinal: net_ordinal,
                bar_map_base_va,
                dma_user_va,
                dma_iova,
                dma_len,
                device_cfg: DeviceCfgMode::Optional,
                require_hw_iommu: false,
            },
        )?;

        match unsafe { Self::init_from_transport(transport, desired_pairs) } {
            Ok(drv) => Ok(drv),
            Err((transport, err)) => {
                transport.abort_and_unmap(sys, next_ud);
                Err(err)
            }
        }
    }

    /// Initializes a [`VirtioNetDriver`] on top of an already-attached [`VirtioPciTransport`],
    /// negotiating up to `desired_pairs` (`1..=MAX_NET_QUEUE_PAIRS`) RX/TX queue pairs.
    ///
    /// On error, returns `(transport, errno)` so callers can cleanly unmap the IOMMU buffer.
    ///
    /// # Safety
    /// `transport` must point to valid mapped VirtIO-PCI registers and a zeroed DMA region.
    pub unsafe fn init_from_transport(
        transport: VirtioPciTransport,
        desired_pairs: usize,
    ) -> Result<Self, (VirtioPciTransport, i64)> {
        if desired_pairs == 0 || desired_pairs > MAX_NET_QUEUE_PAIRS {
            return Err((transport, errno::ERR_INVAL));
        }

        let res = unsafe { Self::init_device(&transport, desired_pairs) };
        match res {
            Ok((queues, ctrl_queue, ctrl_dma_off, max_queue_pairs, has_ctrl_vq, has_mq, mac, has_tx_csum)) => {
                Ok(Self {
                    transport,
                    queues,
                    ctrl_queue,
                    ctrl_dma_off,
                    max_queue_pairs,
                    has_ctrl_vq,
                    has_mq,
                    has_tx_csum,
                    mac,
                })
            }
            Err(err) => Err((transport, err)),
        }
    }

    #[allow(clippy::type_complexity)]
    unsafe fn init_device(
        transport: &VirtioPciTransport,
        desired_pairs: usize,
    ) -> Result<
        (
            Vec<VirtioNetQueuePair>,
            Option<SplitVirtqueue<CTRL_QUEUE_SIZE>>,
            usize,
            u16,
            bool,
            bool,
            [u8; 6],
            bool,
        ),
        i64,
    > {
        let mut req_lo = VIRTIO_NET_F_MAC | VIRTIO_NET_F_CSUM;
        if desired_pairs > 1 {
            req_lo |= VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MQ;
        }

        let negotiated = unsafe { transport.negotiate_features(req_lo, 0)? };
        let neg_lo = negotiated as u32;
        let has_mac = (neg_lo & VIRTIO_NET_F_MAC) != 0;
        let has_tx_csum = (neg_lo & VIRTIO_NET_F_CSUM) != 0;
        let has_ctrl_vq = (neg_lo & VIRTIO_NET_F_CTRL_VQ) != 0;
        // Per VirtIO 1.2 §5.1.3.1, VIRTIO_NET_F_MQ depends on VIRTIO_NET_F_CTRL_VQ.
        let has_mq = has_ctrl_vq && (neg_lo & VIRTIO_NET_F_MQ) != 0;

        // Read 6-byte hardware MAC address if `VIRTIO_NET_F_MAC` was negotiated.
        let mac = if has_mac {
            let mut addr = [0u8; 6];
            let mut present = true;
            for (i, slot) in addr.iter_mut().enumerate() {
                if let Some(b) = unsafe { transport.read_device_cfg_u8(VIRTIO_NET_CFG_MAC_OFF + i) }
                {
                    *slot = b;
                } else {
                    present = false;
                    break;
                }
            }
            if present { addr } else { DEFAULT_MAC }
        } else {
            DEFAULT_MAC
        };

        // Read `max_virtqueue_pairs` from device-specific PCI config at offset 0x08.
        let max_queue_pairs = if has_mq {
            unsafe { transport.read_device_cfg_u16(VIRTIO_NET_CFG_MAX_VQ_PAIRS_OFF) }
                .map(u16::from_le)
                .filter(|&n| n >= 1)
                .unwrap_or(1)
        } else {
            1
        };

        // Determine active queue pair count bounded by device max, driver max, and DMA capacity.
        let dma_len = transport.dma_len() as usize;
        let ctrl_reserve = if has_ctrl_vq { CTRL_DMA_LEN } else { 0 };
        if dma_len < QUEUE_PAIR_DMA_STRIDE + ctrl_reserve {
            return Err(errno::ERR_INVAL);
        }
        let max_dma_pairs = (dma_len - ctrl_reserve) / QUEUE_PAIR_DMA_STRIDE;
        let active_pairs = if has_mq {
            desired_pairs
                .min(MAX_NET_QUEUE_PAIRS)
                .min(max_queue_pairs as usize)
                .min(max_dma_pairs)
                .max(1)
        } else {
            1
        };

        // Configure RX/TX virtqueue pairs 0..active_pairs:
        //   receiveq_k = 2*k, transmitq_k = 2*k + 1.
        let dma_va = transport.dma_va();
        let dma_iova = transport.dma_iova();
        let iommu = transport.iommu_kind();

        let mut queues = Vec::with_capacity(active_pairs);
        for qpair in 0..active_pairs {
            let base_off = qpair * QUEUE_PAIR_DMA_STRIDE;
            let rx_idx = virtio_net_rx_queue_idx(qpair);
            let tx_idx = virtio_net_tx_queue_idx(qpair);

            let mut rx_queue = unsafe {
                transport.setup_queue::<QUEUE_SIZE>(
                    rx_idx,
                    base_off + RX_DESC_OFF,
                    base_off + RX_AVAIL_OFF,
                    base_off + RX_USED_OFF,
                )?
            };
            let tx_queue = unsafe {
                transport.setup_queue::<QUEUE_SIZE>(
                    tx_idx,
                    base_off + TX_DESC_OFF,
                    base_off + TX_AVAIL_OFF,
                    base_off + TX_USED_OFF,
                )?
            };

            let pair_dma_iova = dma_iova + base_off as u64;
            let pair_dma_va = unsafe { dma_va.add(base_off) };

            // Pre-post all 32 RX buffers (2048 bytes each) with VIRTQ_DESC_F_WRITE.
            unsafe {
                for i in 0..QUEUE_SIZE {
                    rx_queue.write_desc(
                        i as u16,
                        VirtqDesc {
                            addr: pair_dma_iova + (RX_BUFS_OFF + i * NET_BUF_SIZE) as u64,
                            len: NET_BUF_SIZE as u32,
                            flags: VIRTQ_DESC_F_WRITE,
                            next: 0,
                        },
                    );
                    rx_queue.push_avail_staged(i as u16);
                }
                rx_queue.commit_avail();
            }

            queues.push(VirtioNetQueuePair {
                qpair_idx: qpair,
                rx_queue,
                tx_queue,
                pair_dma_va,
                pair_dma_iova,
                tx_in_flight: [false; QUEUE_SIZE],
                tx_cursor: 0,
                tx_staged: 0,
                rx_refill_pending: 0,
                has_tx_csum,
                iommu_kind: iommu,
                mac,
            });
        }

        // Configure control virtqueue at `2 * max_virtqueue_pairs` (or index 2 if single-queue).
        let ctrl_dma_off = active_pairs * QUEUE_PAIR_DMA_STRIDE;
        let mut ctrl_queue = if has_ctrl_vq {
            let ctrl_idx = virtio_net_ctrl_queue_idx(max_queue_pairs, has_mq);
            Some(unsafe {
                transport.setup_queue::<CTRL_QUEUE_SIZE>(
                    ctrl_idx,
                    ctrl_dma_off + CTRL_DESC_OFF,
                    ctrl_dma_off + CTRL_AVAIL_OFF,
                    ctrl_dma_off + CTRL_USED_OFF,
                )?
            })
        } else {
            None
        };

        // Transition to DRIVER_OK before issuing control commands or notifying data queues.
        unsafe {
            transport.set_driver_ok();
        }

        // Activate multiqueue pairs on the NIC via `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET`.
        if active_pairs > 1 {
            let Some(ctrl_q) = ctrl_queue.as_mut() else {
                return Err(errno::ERR_INVAL);
            };
            let mq_cmd = VirtioNetCtrlMq::new(active_pairs as u16);
            let bytes = mq_cmd.virtqueue_pairs.to_ne_bytes();
            unsafe {
                send_ctrl_command_raw(
                    transport,
                    ctrl_q,
                    ctrl_dma_off,
                    VIRTIO_NET_CTRL_MQ,
                    VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET,
                    &bytes,
                )?;
            }
        }

        // Notify all active RX queues so the NIC begins filling receive buffers.
        for qp in &queues {
            unsafe {
                qp.rx_queue.notify();
            }
        }

        Ok((
            queues,
            ctrl_queue,
            ctrl_dma_off,
            max_queue_pairs,
            has_ctrl_vq,
            has_mq,
            mac,
            has_tx_csum,
        ))
    }

    /// Returns the number of active RX/TX virtqueue pairs (`1..=MAX_NET_QUEUE_PAIRS`).
    #[inline]
    pub fn active_queue_pairs(&self) -> usize {
        self.queues.len()
    }

    /// Returns the maximum number of RX/TX virtqueue pairs advertised by the device.
    #[inline]
    pub const fn max_queue_pairs(&self) -> u16 {
        self.max_queue_pairs
    }

    /// Returns `true` if `VIRTIO_NET_F_MQ` was negotiated.
    #[inline]
    pub const fn has_mq(&self) -> bool {
        self.has_mq
    }

    /// Returns `true` if `VIRTIO_NET_F_CTRL_VQ` was negotiated.
    #[inline]
    pub const fn has_ctrl_vq(&self) -> bool {
        self.has_ctrl_vq
    }

    /// Returns mutable access to all active [`VirtioNetQueuePair`] handles.
    #[inline]
    pub fn queues_mut(&mut self) -> &mut [VirtioNetQueuePair] {
        &mut self.queues
    }

    /// Returns shared access to all active [`VirtioNetQueuePair`] handles.
    #[inline]
    pub fn queues(&self) -> &[VirtioNetQueuePair] {
        &self.queues
    }

    /// Consumes this driver and splits it into a control-plane [`VirtioNetControl`] handle
    /// plus independent [`VirtioNetQueuePair`] handles so separate VCores can drive RX/TX
    /// queue pairs concurrently without any global lock.
    pub fn split_queues(self) -> (VirtioNetControl, Vec<VirtioNetQueuePair>) {
        let active_queue_pairs = self.queues.len();
        let ctrl = VirtioNetControl {
            transport: self.transport,
            ctrl_queue: self.ctrl_queue,
            ctrl_dma_off: self.ctrl_dma_off,
            max_queue_pairs: self.max_queue_pairs,
            active_queue_pairs,
            has_ctrl_vq: self.has_ctrl_vq,
            has_mq: self.has_mq,
            mac: self.mac,
        };
        (ctrl, self.queues)
    }

    /// Sends a VirtIO-Net control virtqueue command and waits for `VIRTIO_NET_OK (0)`.
    pub fn send_ctrl_command(&mut self, class: u8, cmd: u8, data: &[u8]) -> Result<(), i64> {
        let Some(ctrl_q) = self.ctrl_queue.as_mut() else {
            return Err(errno::ERR_NOSYS);
        };
        unsafe {
            send_ctrl_command_raw(
                &self.transport,
                ctrl_q,
                self.ctrl_dma_off,
                class,
                cmd,
                data,
            )
        }
    }

    /// Reconfigures the active RX/TX virtqueue pair count (`1..=active_queue_pairs`) via
    /// `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET` on `controlq`.
    pub fn set_mq_pairs(&mut self, num_pairs: u16) -> Result<(), i64> {
        if !self.has_mq || !self.has_ctrl_vq {
            return Err(errno::ERR_NOSYS);
        }
        if num_pairs == 0
            || (num_pairs as usize) > self.queues.len()
            || num_pairs > self.max_queue_pairs
        {
            return Err(errno::ERR_INVAL);
        }
        let payload = VirtioNetCtrlMq::new(num_pairs);
        let bytes = payload.virtqueue_pairs.to_ne_bytes();
        self.send_ctrl_command(VIRTIO_NET_CTRL_MQ, VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET, &bytes)
    }

    /// Transmits a raw Ethernet II frame on queue pair `qpair`.
    pub fn send_on_queue(&mut self, qpair: usize, frame: &[u8]) -> Result<(), i64> {
        self.queues
            .get_mut(qpair)
            .ok_or(errno::ERR_INVAL)?
            .send_frame(frame)
    }

    /// Stages a raw Ethernet II frame on queue pair `qpair` (follow with [`Self::flush_tx_queue`]).
    pub fn stage_on_queue(&mut self, qpair: usize, frame: &[u8]) -> Result<(), i64> {
        self.queues
            .get_mut(qpair)
            .ok_or(errno::ERR_INVAL)?
            .stage_frame(frame)
    }

    /// Stages a raw Ethernet II frame with TX checksum offload on queue pair `qpair`.
    pub fn stage_on_queue_csum(
        &mut self,
        qpair: usize,
        frame: &[u8],
        csum_start: u16,
        csum_offset: u16,
    ) -> Result<(), i64> {
        self.queues
            .get_mut(qpair)
            .ok_or(errno::ERR_INVAL)?
            .stage_frame_csum(frame, csum_start, csum_offset)
    }

    /// Flushes staged TX frames on queue pair `qpair`.
    #[inline]
    pub fn flush_tx_queue(&mut self, qpair: usize) {
        if let Some(qp) = self.queues.get_mut(qpair) {
            qp.flush_tx();
        }
    }

    /// Polls queue pair `qpair`'s RX virtqueue for a completed incoming packet.
    pub fn recv_on_queue(&mut self, qpair: usize, out: &mut [u8]) -> Result<Option<usize>, i64> {
        self.queues
            .get_mut(qpair)
            .ok_or(errno::ERR_INVAL)?
            .recv_frame(out)
    }

    /// Flushes deferred RX descriptor refills on queue pair `qpair`.
    #[inline]
    pub fn flush_rx_queue(&mut self, qpair: usize) {
        if let Some(qp) = self.queues.get_mut(qpair) {
            qp.flush_rx();
        }
    }

    /// Enables or suppresses RX interrupts on queue pair `qpair`.
    #[inline]
    pub fn set_rx_interrupts_on_queue(&self, qpair: usize, enabled: bool) {
        if let Some(qp) = self.queues.get(qpair) {
            qp.set_rx_interrupts(enabled);
        }
    }

    /// Non-consuming check whether queue pair `qpair` has a pending RX frame.
    #[inline]
    pub fn has_rx_pending_on_queue(&self, qpair: usize) -> bool {
        self.queues
            .get(qpair)
            .is_some_and(VirtioNetQueuePair::has_rx_pending)
    }

    // --- Backwards-compatible single-queue API (delegates to queue pair 0) ---

    /// Stages a raw Ethernet II frame with default zeroed `VirtioNetHdr` on queue pair 0.
    #[inline]
    pub fn stage_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.queues[0].stage_frame(frame)
    }

    /// Stages a raw Ethernet II frame with VirtIO partial TX checksum offload metadata on queue pair 0.
    #[inline]
    pub fn stage_frame_csum(
        &mut self,
        frame: &[u8],
        csum_start: u16,
        csum_offset: u16,
    ) -> Result<(), i64> {
        self.queues[0].stage_frame_csum(frame, csum_start, csum_offset)
    }

    /// Publishes all staged TX descriptors on queue pair 0 with a single doorbell kick.
    #[inline]
    pub fn flush_tx(&mut self) {
        self.queues[0].flush_tx();
    }

    /// Transmits a raw Ethernet II frame via pipelined TX Virtqueue 1 (queue pair 0).
    #[inline]
    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.queues[0].send_frame(frame)
    }

    /// Publishes any deferred RX descriptor refills on queue pair 0 with a single doorbell kick.
    #[inline]
    pub fn flush_rx(&mut self) {
        self.queues[0].flush_rx();
    }

    /// Polls RX Virtqueue 0 (queue pair 0) for a completed incoming packet.
    #[inline]
    pub fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        self.queues[0].recv_frame(out)
    }

    /// Returns the NIC's 6-byte Ethernet MAC address.
    #[inline]
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Returns the native hardware IOMMU backend kind (`cairn_abi::iommu_kind::*`).
    #[inline]
    pub fn iommu_kind(&self) -> u32 {
        self.transport.iommu_kind()
    }

    /// Returns the discovered PCIe device index.
    #[inline]
    pub fn pci_dev_idx(&self) -> u32 {
        self.transport.pci_dev_idx()
    }

    /// Returns the platform hardware IRQ line for this NIC (`0` if unavailable).
    #[inline]
    pub fn irq_line(&self) -> u8 {
        self.transport.irq_line()
    }

    /// Enables or suppresses VirtIO RX used-buffer interrupts (NAPI suppression) across all
    /// active queue pairs.
    #[inline]
    pub fn set_rx_interrupts(&self, enabled: bool) {
        for qp in &self.queues {
            qp.set_rx_interrupts(enabled);
        }
    }

    /// Non-consuming check whether at least one completed RX frame is waiting in queue pair 0.
    #[inline]
    pub fn has_rx_pending(&self) -> bool {
        self.queues[0].has_rx_pending()
    }

    /// Reads and clears the VirtIO-PCI ISR status register (deasserting level-triggered INTx).
    #[inline]
    pub fn ack_isr(&self) -> u8 {
        unsafe { self.transport.read_isr_status().unwrap_or(0) }
    }

    /// Resets the VirtIO device (`device_status = 0`) and unmaps its DMA region from the IOMMU.
    pub fn shutdown_and_unmap(
        self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        self.transport.shutdown_and_unmap(sys, next_ud)
    }
}

impl NetDevice for VirtioNetDriver {
    #[inline]
    fn mac(&self) -> [u8; 6] {
        VirtioNetDriver::mac(self)
    }

    #[inline]
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        VirtioNetDriver::send_frame(self, frame)
    }

    #[inline]
    fn stage_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        VirtioNetDriver::stage_frame(self, frame)
    }

    fn tx_csum_offload(&self) -> bool {
        self.has_tx_csum
    }

    fn stage_frame_csum(
        &mut self,
        frame: &[u8],
        csum_start: u16,
        csum_offset: u16,
    ) -> Result<(), i64> {
        VirtioNetDriver::stage_frame_csum(self, frame, csum_start, csum_offset)
    }

    #[inline]
    fn flush_tx(&mut self) {
        VirtioNetDriver::flush_tx(self)
    }

    #[inline]
    fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        VirtioNetDriver::recv_frame(self, out)
    }

    #[inline]
    fn flush_rx(&mut self) {
        VirtioNetDriver::flush_rx(self)
    }

    #[inline]
    fn iommu_kind(&self) -> u32 {
        self.transport.iommu_kind()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::hint::spin_loop;
    use core::sync::atomic::{AtomicBool, Ordering, fence};
    use std::boxed::Box;
    use std::sync::Arc;
    use std::thread;

    use cairn_abi::iommu_kind;
    use cairn_rt::CapId;
    use cairn_virtio::{
        COMMON_DEVICE_FEATURE, COMMON_DEVICE_STATUS, COMMON_QUEUE_NOTIFY_OFF, COMMON_QUEUE_SIZE,
        STATUS_DRIVER_OK, VIRTQ_DESC_F_NEXT, VIRTIO_NET_CFG_STATUS_OFF, VIRTIO_NET_ERR, VirtqAvail,
        VirtqUsed, VirtqUsedElem, is_virtio_device_identity,
    };

    use super::*;

    #[repr(align(4096))]
    struct AlignedDma([u8; DMA_LEN as usize]);

    #[repr(align(4096))]
    struct AlignedMqDma([u8; MQ_DMA_LEN as usize]);

    #[repr(align(4096))]
    struct FakeBar([u8; 4096]);

    fn make_test_driver(
        dma: &mut AlignedDma,
        rx_notify: &mut u16,
        tx_notify: &mut u16,
    ) -> VirtioNetDriver {
        let base = dma.0.as_mut_ptr();
        let transport = unsafe {
            VirtioPciTransport::from_raw(
                1,
                CapId(7),
                iommu_kind::ARM_SMMUV3,
                ptr::null_mut(),
                rx_notify as *mut u16 as *mut u8,
                0,
                None,
                None,
                base,
                DEFAULT_DMA_IOVA,
                DMA_LEN,
            )
        };
        let mut rx_queue = unsafe {
            SplitVirtqueue::from_raw(
                0,
                base.add(RX_DESC_OFF) as *mut VirtqDesc,
                base.add(RX_AVAIL_OFF) as *mut VirtqAvail<QUEUE_SIZE>,
                base.add(RX_USED_OFF) as *const VirtqUsed<QUEUE_SIZE>,
                rx_notify as *mut u16,
            )
        };
        let tx_queue = unsafe {
            SplitVirtqueue::from_raw(
                1,
                base.add(TX_DESC_OFF) as *mut VirtqDesc,
                base.add(TX_AVAIL_OFF) as *mut VirtqAvail<QUEUE_SIZE>,
                base.add(TX_USED_OFF) as *const VirtqUsed<QUEUE_SIZE>,
                tx_notify as *mut u16,
            )
        };

        // Pre-populate RX descriptors like init_device does.
        unsafe {
            for i in 0..QUEUE_SIZE {
                rx_queue.write_desc(
                    i as u16,
                    VirtqDesc {
                        addr: DEFAULT_DMA_IOVA + (RX_BUFS_OFF + i * NET_BUF_SIZE) as u64,
                        len: NET_BUF_SIZE as u32,
                        flags: VIRTQ_DESC_F_WRITE,
                        next: 0,
                    },
                );
                rx_queue.push_avail_staged(i as u16);
            }
            rx_queue.commit_avail();
        }

        let qp = VirtioNetQueuePair {
            qpair_idx: 0,
            rx_queue,
            tx_queue,
            pair_dma_va: base,
            pair_dma_iova: DEFAULT_DMA_IOVA,
            tx_in_flight: [false; QUEUE_SIZE],
            tx_cursor: 0,
            tx_staged: 0,
            rx_refill_pending: 0,
            has_tx_csum: false,
            iommu_kind: iommu_kind::ARM_SMMUV3,
            mac: [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC],
        };

        VirtioNetDriver {
            transport,
            queues: vec![qp],
            ctrl_queue: None,
            ctrl_dma_off: QUEUE_PAIR_DMA_STRIDE,
            max_queue_pairs: 1,
            has_ctrl_vq: false,
            has_mq: false,
            has_tx_csum: false,
            mac: [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC],
        }
    }

    #[test]
    fn virtio_net_identity_matching() {
        let is_net = |id| {
            is_virtio_device_identity(id, VIRTIO_DEV_NET_TRANSITIONAL, VIRTIO_DEV_NET_MODERN)
        };
        assert!(is_net(0x1AF4_1000));
        assert!(is_net(0x1AF4_1041));
        assert!(!is_net(0x1AF4_1001));
        assert!(!is_net(0x1AF4_1042));
        assert!(!is_net(0x8086_1000));
    }

    #[test]
    fn virtio_net_tx_and_rx_virtqueue_roundtrip() {
        let mut dma = Box::new(AlignedDma([0u8; DMA_LEN as usize]));
        let mut rx_notify = 0xFFFFu16;
        let mut tx_notify = 0xFFFFu16;
        let dma_addr = dma.0.as_mut_ptr() as usize;

        let dev_thread = thread::spawn(move || {
            let base = dma_addr as *mut u8;
            let tx_avail = unsafe { base.add(TX_AVAIL_OFF) as *const VirtqAvail<QUEUE_SIZE> };
            let tx_used = unsafe { base.add(TX_USED_OFF) as *mut VirtqUsed<QUEUE_SIZE> };
            let tx_descs = unsafe { base.add(TX_DESC_OFF) as *const VirtqDesc };

            for _ in 0..10_000_000 {
                fence(Ordering::Acquire);
                if unsafe { ptr::read_volatile(ptr::addr_of!((*tx_avail).idx)) } == 1 {
                    break;
                }
                spin_loop();
            }

            unsafe {
                let d0 = ptr::read_volatile(tx_descs.add(0));
                assert_eq!(d0.addr, DEFAULT_DMA_IOVA + TX_BUF_OFF as u64);
                assert_eq!(d0.len, (VIRTIO_NET_HDR_LEN + 20) as u32);
                assert_eq!(d0.flags, 0);

                // Verify 12-byte zeroed VirtIO 1.0 header + payload.
                for i in 0..VIRTIO_NET_HDR_LEN {
                    assert_eq!(ptr::read_volatile(base.add(TX_BUF_OFF + i)), 0);
                }
                let mut echoed = [0u8; 20];
                for (i, b) in echoed.iter_mut().enumerate() {
                    *b = ptr::read_volatile(base.add(TX_BUF_OFF + VIRTIO_NET_HDR_LEN + i));
                }

                // Complete TX.
                ptr::write_volatile(
                    ptr::addr_of_mut!((*tx_used).ring[0]),
                    VirtqUsedElem { id: 0, len: 0 },
                );
                fence(Ordering::SeqCst);
                ptr::write_volatile(ptr::addr_of_mut!((*tx_used).idx), 1);
                fence(Ordering::SeqCst);

                // Inject an incoming RX frame into RX buffer slot 0.
                let rx_slot0 = base.add(RX_BUFS_OFF);
                ptr::write_volatile(rx_slot0 as *mut VirtioNetHdr, VirtioNetHdr::default());
                for (i, &b) in echoed.iter().enumerate() {
                    ptr::write_volatile(rx_slot0.add(VIRTIO_NET_HDR_LEN + i), b ^ 0xFF);
                }
                let rx_used = base.add(RX_USED_OFF) as *mut VirtqUsed<QUEUE_SIZE>;
                ptr::write_volatile(
                    ptr::addr_of_mut!((*rx_used).ring[0]),
                    VirtqUsedElem {
                        id: 0,
                        len: (VIRTIO_NET_HDR_LEN + 20) as u32,
                    },
                );
                fence(Ordering::SeqCst);
                ptr::write_volatile(ptr::addr_of_mut!((*rx_used).idx), 1);
                fence(Ordering::SeqCst);
            }
        });

        let mut drv = make_test_driver(&mut dma, &mut rx_notify, &mut tx_notify);
        let mut frame = [0u8; 20];
        for (i, b) in frame.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(drv.send_frame(&[]), Err(errno::ERR_INVAL));
        drv.send_frame(&frame).expect("tx send");

        dev_thread.join().expect("mock virtio-net thread failed");
        assert_eq!(tx_notify, 1);

        let mut out = [0u8; 64];
        let n = drv.recv_frame(&mut out).expect("rx recv").expect("frame");
        drv.flush_rx();
        assert_eq!(n, 20);
        for (i, &byte) in out.iter().enumerate().take(20) {
            assert_eq!(byte, (i as u8) ^ 0xFF);
        }
        // RX descriptor 0 was immediately re-posted and queue 0 was notified.
        assert_eq!(rx_notify, 0);
        assert_eq!(drv.queues[0].rx_queue.next_avail_idx(), (QUEUE_SIZE + 1) as u16);
        assert_eq!(drv.recv_frame(&mut out), Ok(None));
    }

    #[test]
    fn virtio_net_mq_negotiation_ctrl_vq_and_split_queues() {
        let mut common = Box::new(FakeBar([0u8; 4096]));
        let mut notify = Box::new(FakeBar([0u8; 4096]));
        let mut dev_cfg = Box::new(FakeBar([0u8; 4096]));
        let mut dma = Box::new(AlignedMqDma([0u8; MQ_DMA_LEN as usize]));

        // Populate device_cfg: MAC at 0x00, link status = 1 at 0x06, max_virtqueue_pairs = 4 at 0x08.
        let expected_mac = [0x52, 0x54, 0x00, 0xDE, 0xAD, 0x04];
        dev_cfg.0[VIRTIO_NET_CFG_MAC_OFF..VIRTIO_NET_CFG_MAC_OFF + 6]
            .copy_from_slice(&expected_mac);
        dev_cfg.0[VIRTIO_NET_CFG_STATUS_OFF..VIRTIO_NET_CFG_STATUS_OFF + 2]
            .copy_from_slice(&1u16.to_le_bytes());
        dev_cfg.0[VIRTIO_NET_CFG_MAX_VQ_PAIRS_OFF..VIRTIO_NET_CFG_MAX_VQ_PAIRS_OFF + 2]
            .copy_from_slice(&4u16.to_le_bytes());

        // Common cfg reports queue_size = 64 and notify_off = 0 (shared doorbell slot for simplicity).
        common.0[COMMON_QUEUE_SIZE..COMMON_QUEUE_SIZE + 2]
            .copy_from_slice(&64u16.to_le_bytes());
        common.0[COMMON_QUEUE_NOTIFY_OFF..COMMON_QUEUE_NOTIFY_OFF + 2]
            .copy_from_slice(&0u16.to_le_bytes());

        // Pre-populate features deterministically (bit 0 = VIRTIO_NET_F_CSUM == VIRTIO_F_VERSION_1_HI).
        let offered_feats =
            VIRTIO_NET_F_MAC | VIRTIO_NET_F_CSUM | VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MQ;
        common.0[COMMON_DEVICE_FEATURE..COMMON_DEVICE_FEATURE + 4]
            .copy_from_slice(&offered_feats.to_le_bytes());

        let common_addr = common.0.as_mut_ptr() as usize;
        let dma_addr = dma.0.as_mut_ptr() as usize;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_dev = Arc::clone(&stop);

        // Mock VirtIO-PCI device thread serving controlq at offset `3 * QUEUE_PAIR_DMA_STRIDE`.
        let dev_thread = thread::spawn(move || {
            let common_ptr = common_addr as *mut u8;
            let dma_ptr = dma_addr as *mut u8;
            let ctrl_off = 3 * QUEUE_PAIR_DMA_STRIDE;
            let ctrl_descs = unsafe { dma_ptr.add(ctrl_off + CTRL_DESC_OFF) as *const VirtqDesc };
            let ctrl_avail =
                unsafe { dma_ptr.add(ctrl_off + CTRL_AVAIL_OFF) as *const VirtqAvail<CTRL_QUEUE_SIZE> };
            let ctrl_used =
                unsafe { dma_ptr.add(ctrl_off + CTRL_USED_OFF) as *mut VirtqUsed<CTRL_QUEUE_SIZE> };

            let mut handled_ctrl = 0u16;
            let mut saw_driver_ok_before_ctrl = false;
            let mut last_mq_pairs = 0u16;

            while !stop_dev.load(Ordering::Relaxed) {
                unsafe {
                    let avail_idx = ptr::read_volatile(ptr::addr_of!((*ctrl_avail).idx));
                    if avail_idx != handled_ctrl {
                        let status = ptr::read_volatile(common_ptr.add(COMMON_DEVICE_STATUS));
                        if (status & STATUS_DRIVER_OK) != 0 {
                            saw_driver_ok_before_ctrl = true;
                        }
                        let slot = (handled_ctrl as usize) % CTRL_QUEUE_SIZE;
                        let head = ptr::read_volatile(ptr::addr_of!((*ctrl_avail).ring[slot]));
                        let d0 = ptr::read_volatile(ctrl_descs.add(head as usize));
                        let d1 = ptr::read_volatile(ctrl_descs.add(d0.next as usize));
                        let d2 = ptr::read_volatile(ctrl_descs.add(d1.next as usize));

                        assert_eq!(d0.flags & VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_NEXT);
                        assert_eq!(d0.len, 2);
                        assert_eq!(d1.flags & VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_NEXT);
                        assert_eq!(d1.len, 2);
                        assert_eq!(d2.flags, VIRTQ_DESC_F_WRITE);
                        assert_eq!(d2.len, 1);

                        let hdr = ptr::read_volatile(
                            dma_ptr.add((d0.addr - DEFAULT_DMA_IOVA) as usize)
                                as *const VirtioNetCtrlHdr,
                        );
                        let mq = ptr::read_volatile(
                            dma_ptr.add((d1.addr - DEFAULT_DMA_IOVA) as usize)
                                as *const VirtioNetCtrlMq,
                        );
                        let ack_ptr = dma_ptr.add((d2.addr - DEFAULT_DMA_IOVA) as usize);

                        let ack = if hdr.class == VIRTIO_NET_CTRL_MQ
                            && hdr.cmd == VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET
                            && mq.pairs() >= 1
                            && mq.pairs() <= 4
                        {
                            last_mq_pairs = mq.pairs();
                            VIRTIO_NET_OK
                        } else {
                            VIRTIO_NET_ERR
                        };
                        ptr::write_volatile(ack_ptr, ack);

                        let used_slot = (handled_ctrl as usize) % CTRL_QUEUE_SIZE;
                        ptr::write_volatile(
                            ptr::addr_of_mut!((*ctrl_used).ring[used_slot]),
                            VirtqUsedElem {
                                id: head as u32,
                                len: 1,
                            },
                        );
                        fence(Ordering::SeqCst);
                        handled_ctrl = handled_ctrl.wrapping_add(1);
                        ptr::write_volatile(ptr::addr_of_mut!((*ctrl_used).idx), handled_ctrl);
                        fence(Ordering::SeqCst);
                    }
                }
                spin_loop();
            }

            (handled_ctrl, saw_driver_ok_before_ctrl, last_mq_pairs)
        });

        let transport = unsafe {
            VirtioPciTransport::from_raw(
                3,
                CapId(11),
                iommu_kind::ARM_SMMUV3,
                common.0.as_mut_ptr(),
                notify.0.as_mut_ptr(),
                4,
                None,
                Some(dev_cfg.0.as_ptr()),
                dma.0.as_mut_ptr(),
                DEFAULT_DMA_IOVA,
                MQ_DMA_LEN,
            )
        };

        let mut drv = unsafe { VirtioNetDriver::init_from_transport(transport, 3) }
            .unwrap_or_else(|(_, e)| panic!("init_from_transport failed: {e}"));

        assert_eq!(drv.mac(), expected_mac);
        assert!(drv.has_mq());
        assert!(drv.has_ctrl_vq());
        assert_eq!(drv.max_queue_pairs(), 4);
        assert_eq!(drv.active_queue_pairs(), 3);
        assert_eq!(drv.ctrl_queue.as_ref().unwrap().queue_idx(), 8); // 2 * max_vq_pairs(4) = 8

        // Verify per-queue RX/TX virtqueue indices: (0,1), (2,3), (4,5).
        for q in 0..3 {
            assert_eq!(drv.queues()[q].qpair_idx(), q);
            assert_eq!(drv.queues()[q].rx_queue_idx(), (q * 2) as u16);
            assert_eq!(drv.queues()[q].tx_queue_idx(), (q * 2 + 1) as u16);
        }

        // Reject out-of-range queue pair operations.
        assert_eq!(drv.send_on_queue(3, &[0xAA; 14]), Err(errno::ERR_INVAL));
        assert_eq!(drv.recv_on_queue(3, &mut [0u8; 64]), Err(errno::ERR_INVAL));

        // Send a second MQ reconfiguration command (3 -> 2 pairs) over controlq.
        drv.set_mq_pairs(2).expect("set_mq_pairs(2)");

        // Split queues into independent Send handles (one per VCore) + control handle.
        let (mut ctrl, mut qpairs) = drv.split_queues();
        assert_eq!(qpairs.len(), 3);
        assert_eq!(ctrl.active_queue_pairs(), 3);
        ctrl.set_mq_pairs(3).expect("ctrl set_mq_pairs(3)");
        assert_eq!(ctrl.active_queue_pairs(), 3);

        // Verify independent RX/TX on queue pair 2 (disjoint DMA region!).
        let qp2_base = 2 * QUEUE_PAIR_DMA_STRIDE;
        let payload = [0x42u8; 24];
        qpairs[2].send_frame(&payload).expect("qp2 send_frame");
        unsafe {
            let tx_avail = dma.0.as_ptr().add(qp2_base + TX_AVAIL_OFF)
                as *const VirtqAvail<QUEUE_SIZE>;
            assert_eq!(ptr::read_volatile(ptr::addr_of!((*tx_avail).idx)), 1);
            let tx_buf = dma.0.as_ptr().add(qp2_base + TX_BUFS_OFF + VIRTIO_NET_HDR_LEN);
            for i in 0..payload.len() {
                assert_eq!(ptr::read_volatile(tx_buf.add(i)), 0x42);
            }

            // Inject RX frame into queue pair 2 slot 0 and verify qp2 receives it without affecting qp0.
            let rx_slot0 = dma.0.as_mut_ptr().add(qp2_base + RX_BUFS_OFF);
            ptr::write_volatile(rx_slot0 as *mut VirtioNetHdr, VirtioNetHdr::default());
            for i in 0..16 {
                ptr::write_volatile(rx_slot0.add(VIRTIO_NET_HDR_LEN + i), (0xA0 + i) as u8);
            }
            let rx_used = dma.0.as_mut_ptr().add(qp2_base + RX_USED_OFF)
                as *mut VirtqUsed<QUEUE_SIZE>;
            ptr::write_volatile(
                ptr::addr_of_mut!((*rx_used).ring[0]),
                VirtqUsedElem {
                    id: 0,
                    len: (VIRTIO_NET_HDR_LEN + 16) as u32,
                },
            );
            fence(Ordering::SeqCst);
            ptr::write_volatile(ptr::addr_of_mut!((*rx_used).idx), 1);
        }

        let mut rx_out = [0u8; 64];
        assert_eq!(qpairs[0].recv_frame(&mut rx_out), Ok(None));
        let got = qpairs[2]
            .recv_frame(&mut rx_out)
            .expect("qp2 recv")
            .expect("qp2 frame");
        assert_eq!(got, 16);
        assert_eq!(rx_out[0], 0xA0);
        assert_eq!(rx_out[15], 0xAF);

        stop.store(true, Ordering::Relaxed);
        let (handled_ctrl, saw_driver_ok, last_pairs) = dev_thread.join().unwrap();
        assert_eq!(handled_ctrl, 3); // initial(3) + set_mq_pairs(2) + ctrl.set_mq_pairs(3)
        assert!(saw_driver_ok);
        assert_eq!(last_pairs, 3);
    }

    #[test]
    fn virtio_net_mq_graceful_fallback_without_mq_feature() {
        let mut common = Box::new(FakeBar([0u8; 4096]));
        let mut notify = Box::new(FakeBar([0u8; 4096]));
        let mut dma = Box::new(AlignedMqDma([0u8; MQ_DMA_LEN as usize]));

        common.0[COMMON_QUEUE_SIZE..COMMON_QUEUE_SIZE + 2]
            .copy_from_slice(&64u16.to_le_bytes());

        // Device only offers VIRTIO_NET_F_CSUM | VIRTIO_NET_F_CTRL_VQ (no VIRTIO_NET_F_MQ).
        // Note: on a plain-RAM fake BAR (no synchronous MMIO trap), word 0 and word 1 share
        // the `COMMON_DEVICE_FEATURE` register address; including bit 0 (`VIRTIO_NET_F_CSUM`
        // == `VIRTIO_F_VERSION_1_HI`) guarantees `VIRTIO_F_VERSION_1` is observed atomically.
        common.0[COMMON_DEVICE_FEATURE..COMMON_DEVICE_FEATURE + 4]
            .copy_from_slice(&(VIRTIO_NET_F_CSUM | VIRTIO_NET_F_CTRL_VQ).to_le_bytes());

        let transport = unsafe {
            VirtioPciTransport::from_raw(
                4,
                CapId(12),
                iommu_kind::ARM_SMMUV3,
                common.0.as_mut_ptr(),
                notify.0.as_mut_ptr(),
                4,
                None,
                None,
                dma.0.as_mut_ptr(),
                DEFAULT_DMA_IOVA,
                MQ_DMA_LEN,
            )
        };

        let mut drv = unsafe { VirtioNetDriver::init_from_transport(transport, 4) }
            .unwrap_or_else(|(_, e)| panic!("init_from_transport fallback failed: {e}"));

        assert!(!drv.has_mq());
        assert!(drv.has_ctrl_vq());
        assert!(drv.tx_csum_offload());
        assert_eq!(drv.active_queue_pairs(), 1);
        assert_eq!(drv.max_queue_pairs(), 1);
        assert_eq!(drv.ctrl_queue.as_ref().unwrap().queue_idx(), 2); // single-queue + ctrl_vq -> index 2
        assert_eq!(drv.set_mq_pairs(2), Err(errno::ERR_NOSYS));
    }
}
