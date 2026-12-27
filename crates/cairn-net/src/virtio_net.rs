//! Userspace VirtIO-PCI 1.0 modern network driver (`VirtioNetDriver`).
//!
//! Uses [`cairn_virtio`] for PCIe discovery, BAR mapping, native hardware IOMMU DMA
//! isolation, and split virtqueue management to perform Ethernet frame transmit and
//! receive over split virtqueues 0 (RX) and 1 (TX), implementing [`NetDevice`].

use core::hint::spin_loop;
use core::mem::size_of;
use core::ptr;

use cairn_abi::errno;
use cairn_rt::SystemRing;
use cairn_virtio::{
    DeviceCfgMode, ProbeConfig, SplitVirtqueue, VIRTQ_DESC_F_WRITE, VIRTIO_DEV_NET_MODERN,
    VIRTIO_DEV_NET_TRANSITIONAL, VirtioPciTransport, VirtqDesc, count_virtio_pci_devices, dma_rmb,
    dma_wmb,
};

/// Default non-identity IOVA used for VirtIO-Net DMA mappings.
pub const DEFAULT_DMA_IOVA: u64 = 0x0000_0000_2800_0000;

/// Size in bytes of the 40-page (160 KiB) contiguous DMA region required by [`VirtioNetDriver`].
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

// Feature word 0 bits (feature bits 0..31).
const VIRTIO_NET_F_CSUM_LO: u32 = 1 << 0; // bit 0: device handles partial TX checksum offload
const VIRTIO_NET_F_MAC_LO: u32 = 1 << 5; // bit 5
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1 << 0;

// Split virtqueue parameters and 40-page (160 KiB) DMA layout offsets.
// Page 0 (0x0000..0x0FFF): RX Virtqueue 0 (32 descriptors)
// Page 1 (0x1000..0x1FFF): TX Virtqueue 1 (32 descriptors)
// Pages 2..18 (0x2000..0x11FFF): 32 RX buffers x 2048 bytes each (64 KiB)
// Pages 18..34 (0x12000..0x21FFF): 32 pipelined TX buffers x 2048 bytes each (64 KiB)
const QUEUE_SIZE: usize = 32;

const RX_DESC_OFF: usize = 0x0000;
const RX_AVAIL_OFF: usize = 0x0200;
const RX_USED_OFF: usize = 0x0400;

const TX_DESC_OFF: usize = 0x1000;
const TX_AVAIL_OFF: usize = 0x1200;
const TX_USED_OFF: usize = 0x1400;

const RX_BUFS_OFF: usize = 0x2000;
const TX_BUFS_OFF: usize = 0x12000;
#[cfg(test)]
const TX_BUF_OFF: usize = TX_BUFS_OFF;

/// Abstract Layer-2 Ethernet frame network device implemented by hardware drivers
/// (such as [`VirtioNetDriver`]) and in-memory loopback transports.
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
    assert!(TX_BUFS_OFF + QUEUE_SIZE * NET_BUF_SIZE <= DMA_LEN as usize);
};

/// Userspace VirtIO-PCI 1.0 modern network device driver with hardware IOMMU DMA isolation.
pub struct VirtioNetDriver {
    transport: VirtioPciTransport,
    rx_queue: SplitVirtqueue<QUEUE_SIZE>,
    tx_queue: SplitVirtqueue<QUEUE_SIZE>,
    tx_in_flight: [bool; QUEUE_SIZE],
    tx_cursor: usize,
    tx_staged: usize,
    rx_refill_pending: usize,
    has_tx_csum: bool,
    mac: [u8; 6],
}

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
    /// PCIe BARs, attaches a native hardware `IommuDomain`, maps 64 KiB of DMA memory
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
    /// 64 KiB of DMA memory (`dma_user_va` -> `dma_iova`), and initializes RX/TX queues.
    pub fn probe_nth(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        net_ordinal: usize,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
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
                dma_len: DMA_LEN,
                device_cfg: DeviceCfgMode::Optional,
                require_hw_iommu: false,
            },
        )?;

        let init_res = unsafe { Self::init_device(&transport) };
        let (rx_queue, tx_queue, mac, has_tx_csum) = match init_res {
            Ok(res) => res,
            Err(err) => {
                transport.abort_and_unmap(sys, next_ud);
                return Err(err);
            }
        };

        Ok(Self {
            transport,
            rx_queue,
            tx_queue,
            tx_in_flight: [false; QUEUE_SIZE],
            tx_cursor: 0,
            tx_staged: 0,
            rx_refill_pending: 0,
            has_tx_csum,
            mac,
        })
    }

    unsafe fn init_device(
        transport: &VirtioPciTransport,
    ) -> Result<(SplitVirtqueue<QUEUE_SIZE>, SplitVirtqueue<QUEUE_SIZE>, [u8; 6], bool), i64> {
        let negotiated = unsafe {
            transport.negotiate_features(VIRTIO_NET_F_MAC_LO | VIRTIO_NET_F_CSUM_LO, 0)?
        };
        let has_mac = (negotiated as u32 & VIRTIO_NET_F_MAC_LO) != 0;
        let has_tx_csum = (negotiated as u32 & VIRTIO_NET_F_CSUM_LO) != 0;

        // Read 6-byte hardware MAC address if `VIRTIO_NET_F_MAC` was negotiated.
        let mac = if has_mac {
            let mut addr = [0u8; 6];
            let mut present = true;
            for (i, slot) in addr.iter_mut().enumerate() {
                if let Some(b) = unsafe { transport.read_device_cfg_u8(i) } {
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

        // Configure RX Virtqueue 0 and TX Virtqueue 1 with non-identity IOVAs.
        let mut rx_queue =
            unsafe { transport.setup_queue(0, RX_DESC_OFF, RX_AVAIL_OFF, RX_USED_OFF)? };
        let tx_queue =
            unsafe { transport.setup_queue(1, TX_DESC_OFF, TX_AVAIL_OFF, TX_USED_OFF)? };

        // Pre-post all 16 RX buffers (2048 bytes each) with VIRTQ_DESC_F_WRITE.
        let dma_iova = transport.dma_iova();
        unsafe {
            for i in 0..QUEUE_SIZE {
                rx_queue.write_desc(
                    i as u16,
                    VirtqDesc {
                        addr: dma_iova + (RX_BUFS_OFF + i * NET_BUF_SIZE) as u64,
                        len: NET_BUF_SIZE as u32,
                        flags: VIRTQ_DESC_F_WRITE,
                        next: 0,
                    },
                );
                rx_queue.push_avail_staged(i as u16);
            }
            rx_queue.commit_avail();

            // DRIVER_OK, then notify RX queue 0 so the NIC starts filling buffers.
            transport.set_driver_ok();
            rx_queue.notify();
        }

        Ok((rx_queue, tx_queue, mac, has_tx_csum))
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
        // If all TX slots are busy and some are only staged, kick the NIC first so it can drain!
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

    /// Stages a raw Ethernet II frame into the next free TX virtqueue slot without yet
    /// ringing the MMIO doorbell (call [`Self::flush_tx`] after staging a burst).
    fn stage_frame_with_hdr(&mut self, frame: &[u8], hdr: VirtioNetHdr) -> Result<(), i64> {
        if frame.is_empty() || frame.len() > MAX_FRAME_LEN {
            return Err(errno::ERR_INVAL);
        }

        let slot = self.alloc_tx_slot()?;
        let slot_off = TX_BUFS_OFF + slot * NET_BUF_SIZE;
        let dma_va = self.transport.dma_va();
        let dma_iova = self.transport.dma_iova();

        unsafe {
            let tx_buf = dma_va.add(slot_off);
            ptr::write(tx_buf as *mut VirtioNetHdr, hdr);
            ptr::copy_nonoverlapping(frame.as_ptr(), tx_buf.add(VIRTIO_NET_HDR_LEN), frame.len());

            self.tx_queue.write_desc(
                slot as u16,
                VirtqDesc {
                    addr: dma_iova + slot_off as u64,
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

    /// Transmits a raw Ethernet II frame via pipelined TX Virtqueue 1 without blocking
    /// per packet (reclaims completed TX descriptors lazily across 32 TX DMA buffers).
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

    /// Polls RX Virtqueue 0 for a completed incoming packet, copies the Ethernet payload
    /// (stripping the 12-byte `virtio_net_hdr`) into `out`, and immediately re-posts the
    /// RX descriptor back to RX queue 0.
    pub fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        unsafe {
            let Some(elem) = self.rx_queue.poll_used() else {
                return Ok(None);
            };

            let desc_id = elem.id as usize;
            if desc_id >= QUEUE_SIZE {
                return Err(errno::ERR_INVAL);
            }

            let dma_va = self.transport.dma_va();
            let dma_iova = self.transport.dma_iova();

            let total_len = (elem.len as usize).min(NET_BUF_SIZE);
            let frame_res = if total_len > VIRTIO_NET_HDR_LEN {
                let frame_len = total_len - VIRTIO_NET_HDR_LEN;
                if frame_len > out.len() {
                    Err(errno::ERR_OVERFLOW)
                } else {
                    let src_ptr =
                        dma_va.add(RX_BUFS_OFF + desc_id * NET_BUF_SIZE + VIRTIO_NET_HDR_LEN);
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
                    addr: dma_iova + (RX_BUFS_OFF + desc_id * NET_BUF_SIZE) as u64,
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

    /// Enables or suppresses VirtIO RX used-buffer interrupts (NAPI suppression).
    #[inline]
    pub fn set_rx_interrupts(&self, enabled: bool) {
        unsafe {
            self.rx_queue.set_interrupts_enabled(enabled);
            // Keep TX interrupts permanently suppressed — TX descriptors are reclaimed lazily.
            self.tx_queue.set_interrupts_enabled(false);
        }
    }

    /// Non-consuming check whether at least one completed RX frame is waiting in the used ring.
    #[inline]
    pub fn has_rx_pending(&self) -> bool {
        unsafe { self.rx_queue.has_used() }
    }

    /// Reads and clears the VirtIO-PCI ISR status register (deasserting level-triggered INTx).
    #[inline]
    pub fn ack_isr(&self) -> u8 {
        unsafe { self.transport.read_isr_status().unwrap_or(0) }
    }

    /// Resets the VirtIO device (`device_status = 0`) and unmaps its 64 KiB DMA region
    /// from the IOMMU (`OP_IOMMU_UNMAP`).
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
    use core::hint::spin_loop;
    use core::sync::atomic::{Ordering, fence};
    use std::boxed::Box;
    use std::thread;

    use cairn_abi::iommu_kind;
    use cairn_rt::CapId;
    use cairn_virtio::{VirtqAvail, VirtqUsed, VirtqUsedElem, is_virtio_device_identity};

    use super::*;

    #[repr(align(4096))]
    struct AlignedDma([u8; DMA_LEN as usize]);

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

        VirtioNetDriver {
            transport,
            rx_queue,
            tx_queue,
            tx_in_flight: [false; QUEUE_SIZE],
            tx_cursor: 0,
            tx_staged: 0,
            rx_refill_pending: 0,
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
        assert_eq!(drv.rx_queue.next_avail_idx(), (QUEUE_SIZE + 1) as u16);
        assert_eq!(drv.recv_frame(&mut out), Ok(None));
    }
}
