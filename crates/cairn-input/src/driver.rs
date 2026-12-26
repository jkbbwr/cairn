//! Userspace VirtIO-PCI 1.0 modern input driver (`VirtioInputDriver`).
//!
//! Built directly on [`cairn_virtio::VirtioPciTransport`] and
//! [`cairn_virtio::SplitVirtqueue`], pre-posting 8-byte [`VirtioInputEvent`] RX
//! descriptors on `eventq` (queue 0) in IOMMU-mapped DMA memory and re-posting each
//! buffer immediately upon consumption.

use core::mem::size_of;
use core::ptr;

use cairn_abi::errno;
use cairn_rt::SystemRing;
use cairn_virtio::{
    DEFAULT_QUEUE_SIZE, DeviceCfgMode, ProbeConfig, SplitVirtqueue, VIRTQ_DESC_F_WRITE,
    VirtioPciTransport, VirtqDesc, count_virtio_pci_devices, dma_rmb, dma_wmb,
};

use crate::keymap::{InputEvent, KeymapState};
use crate::proto::{VIRTIO_DEV_INPUT_MODERN, VIRTIO_INPUT_EVENTQ, VirtioInputEvent};

/// Size in bytes of the 4-page contiguous DMA buffer required by [`VirtioInputDriver`].
pub const INPUT_DMA_LEN: u64 = 16 * 1024;

// Split virtqueue 0 (`eventq`) layout inside the 16 KiB DMA buffer.
const QUEUE_SIZE: usize = DEFAULT_QUEUE_SIZE;
const DESC_OFF: usize = 0x0000;
const AVAIL_OFF: usize = 0x0200;
const USED_OFF: usize = 0x0400;
const RX_BUF_OFF: usize = 0x1000;
const EVENT_SIZE: usize = size_of::<VirtioInputEvent>();

/// Userspace VirtIO-PCI 1.0 modern input device driver (keyboard, mouse, or tablet)
/// with IOMMU DMA isolation and built-in [`KeymapState`] translation.
pub struct VirtioInputDriver {
    transport: VirtioPciTransport,
    eventq: SplitVirtqueue<QUEUE_SIZE>,
    keymap: KeymapState,
}

impl VirtioInputDriver {
    /// Counts the number of VirtIO-Input PCIe devices (`0x1AF4:0x1052`) across PCIe indices `0..32`.
    pub fn count_input_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
        count_virtio_pci_devices(
            sys,
            next_ud,
            VIRTIO_DEV_INPUT_MODERN,
            VIRTIO_DEV_INPUT_MODERN,
        )
    }

    /// Discovers and initializes the first VirtIO-Input PCI device (ordinal `0`).
    ///
    /// `dma_user_va` must point to at least [`INPUT_DMA_LEN`] bytes of page-aligned,
    /// pre-faulted user memory (e.g. via `OP_ANON_RANGE_ADD`).
    pub fn probe_and_init(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        Self::probe_nth(sys, next_ud, 0, bar_map_base_va, dma_user_va, dma_iova)
    }

    /// Discovers and initializes the `input_ordinal`-th VirtIO-Input PCI device (`0x1AF4:0x1052`).
    pub fn probe_nth(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        input_ordinal: usize,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        if dma_user_va == 0
            || dma_iova == 0
            || (dma_user_va & 0xFFF) != 0
            || (dma_iova & 0xFFF) != 0
        {
            return Err(errno::ERR_INVAL);
        }

        let transport = VirtioPciTransport::probe_and_attach(
            sys,
            next_ud,
            ProbeConfig {
                transitional_id: VIRTIO_DEV_INPUT_MODERN,
                modern_id: VIRTIO_DEV_INPUT_MODERN,
                ordinal: input_ordinal,
                bar_map_base_va,
                dma_user_va,
                dma_iova,
                dma_len: INPUT_DMA_LEN,
                device_cfg: DeviceCfgMode::Optional,
                require_hw_iommu: false,
            },
        )?;

        let eventq = match unsafe { Self::init_transport(&transport) } {
            Ok(q) => q,
            Err(e) => {
                transport.abort_and_unmap(sys, next_ud);
                return Err(e);
            }
        };

        let mut drv = Self {
            transport,
            eventq,
            keymap: KeymapState::new(),
        };
        drv.post_all_rx();
        Ok(drv)
    }

    /// Initializes a [`VirtioInputDriver`] from an already-configured [`VirtioPciTransport`]
    /// and `eventq` (useful for host unit tests and custom harnesses), pre-posting all
    /// `QUEUE_SIZE` RX descriptors immediately.
    ///
    /// # Safety
    /// `transport` and `eventq` must be valid and properly aligned with at least
    /// [`INPUT_DMA_LEN`] bytes of DMA backing memory for the lifetime of the driver.
    pub unsafe fn init_over_transport(
        transport: VirtioPciTransport,
        eventq: SplitVirtqueue<QUEUE_SIZE>,
    ) -> Result<Self, i64> {
        if (transport.dma_len() as usize) < RX_BUF_OFF + QUEUE_SIZE * EVENT_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let mut drv = Self {
            transport,
            eventq,
            keymap: KeymapState::new(),
        };
        drv.post_all_rx();
        Ok(drv)
    }

    unsafe fn init_transport(
        transport: &VirtioPciTransport,
    ) -> Result<SplitVirtqueue<QUEUE_SIZE>, i64> {
        let _ = unsafe { transport.negotiate_features(0, 0)? };
        let eventq = unsafe {
            transport.setup_queue(VIRTIO_INPUT_EVENTQ, DESC_OFF, AVAIL_OFF, USED_OFF)?
        };
        unsafe { transport.set_driver_ok() };
        Ok(eventq)
    }

    /// Pre-posts all `QUEUE_SIZE` 8-byte RX event buffers into `eventq` and rings the doorbell.
    fn post_all_rx(&mut self) {
        let dma_va = self.transport.dma_va();
        let dma_iova = self.transport.dma_iova();

        unsafe {
            ptr::write_bytes(dma_va.add(RX_BUF_OFF), 0, QUEUE_SIZE * EVENT_SIZE);
            for i in 0..QUEUE_SIZE {
                let slot_iova = dma_iova + (RX_BUF_OFF + i * EVENT_SIZE) as u64;
                self.eventq.write_desc(
                    i as u16,
                    VirtqDesc {
                        addr: slot_iova,
                        len: EVENT_SIZE as u32,
                        flags: VIRTQ_DESC_F_WRITE,
                        next: 0,
                    },
                );
                self.eventq.push_avail_staged(i as u16);
            }
            self.eventq.commit_avail();
            self.eventq.notify();
        }
    }

    /// Re-posts a single consumed RX descriptor slot back to `eventq` so the device
    /// can continue delivering input events without starving.
    fn repost_rx(&mut self, slot: u16) {
        let idx = slot as usize;
        debug_assert!(idx < QUEUE_SIZE);
        let dma_va = self.transport.dma_va();
        let dma_iova = self.transport.dma_iova();
        let off = RX_BUF_OFF + idx * EVENT_SIZE;
        unsafe {
            ptr::write_volatile(
                dma_va.add(off) as *mut VirtioInputEvent,
                VirtioInputEvent::default(),
            );
            dma_wmb();
            self.eventq.write_desc(
                slot,
                VirtqDesc {
                    addr: dma_iova + off as u64,
                    len: EVENT_SIZE as u32,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                },
            );
            self.eventq.submit(slot);
        }
    }

    /// Non-blocking poll for one raw [`VirtioInputEvent`] from `eventq`, automatically
    /// re-posting the consumed RX descriptor back to the device.
    pub fn poll_raw(&mut self) -> Option<VirtioInputEvent> {
        let elem = unsafe { self.eventq.poll_used()? };
        let idx = elem.id as usize;
        if idx >= QUEUE_SIZE {
            return None;
        }
        let dma_va = self.transport.dma_va();
        let off = RX_BUF_OFF + idx * EVENT_SIZE;
        dma_rmb();
        let ev = unsafe { ptr::read_volatile(dma_va.add(off) as *const VirtioInputEvent) };
        self.repost_rx(idx as u16);
        Some(ev)
    }

    /// Polls `eventq` until a translated [`InputEvent`] is available or the ring is empty.
    pub fn poll_event(&mut self) -> Option<InputEvent> {
        while let Some(raw) = self.poll_raw() {
            if let Some(ev) = self.keymap.process(raw) {
                return Some(ev);
            }
        }
        None
    }

    /// Polls `eventq` feeding raw events into a caller-owned shared [`KeymapState`].
    ///
    /// Useful when multiple VirtIO-Input devices (e.g., separate keyboard + tablet) share
    /// a unified modifier and pointer state.
    pub fn poll_event_with(&mut self, keymap: &mut KeymapState) -> Option<InputEvent> {
        while let Some(raw) = self.poll_raw() {
            if let Some(ev) = keymap.process(raw) {
                return Some(ev);
            }
        }
        None
    }

    /// Attached hardware IOMMU backend kind (`cairn_abi::iommu_kind::*`).
    #[inline]
    pub const fn iommu_kind(&self) -> u32 {
        self.transport.iommu_kind()
    }

    /// Discovered PCIe device slot index (`0..32`).
    #[inline]
    pub const fn pci_index(&self) -> u32 {
        self.transport.pci_dev_idx()
    }

    /// Shared reference to this driver's internal [`KeymapState`].
    #[inline]
    pub const fn keymap(&self) -> &KeymapState {
        &self.keymap
    }

    /// Mutable reference to this driver's internal [`KeymapState`].
    #[inline]
    pub fn keymap_mut(&mut self) -> &mut KeymapState {
        &mut self.keymap
    }

    /// Resets the VirtIO-Input PCI device and unmaps its IOMMU DMA region cleanly.
    pub fn shutdown_and_unmap(
        self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        self.transport.shutdown_and_unmap(sys, next_ud)
    }
}
