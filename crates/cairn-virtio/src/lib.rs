#![no_std]
//! Shared VirtIO-PCI 1.0 modern transport, hardware IOMMU DMA attachment,
//! and split Virtqueue ring driver for Cairn OS userspace drivers.

#[cfg(test)]
extern crate std;

pub mod pci;
pub mod queue;

pub use pci::{
    BAR_MAP_STRIDE, COMMON_DEVICE_FEATURE, COMMON_DEVICE_FEATURE_SELECT, COMMON_DEVICE_STATUS,
    COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT, COMMON_QUEUE_DESC_HI,
    COMMON_QUEUE_DESC_LO, COMMON_QUEUE_DEVICE_HI, COMMON_QUEUE_DEVICE_LO, COMMON_QUEUE_DRIVER_HI,
    COMMON_QUEUE_DRIVER_LO, COMMON_QUEUE_ENABLE, COMMON_QUEUE_NOTIFY_OFF, COMMON_QUEUE_SELECT,
    COMMON_QUEUE_SIZE, DeviceCfgMode, MAX_PCI_DEVICES, MAX_RESET_SPINS, ProbeConfig,
    STATUS_ACKNOWLEDGE, STATUS_DRIVER, STATUS_DRIVER_OK, STATUS_FEATURES_OK,
    VIRTIO_DEV_BLK_MODERN, VIRTIO_DEV_BLK_TRANSITIONAL, VIRTIO_DEV_NET_MODERN,
    VIRTIO_DEV_NET_TRANSITIONAL, VIRTIO_DEV_RNG_MODERN, VIRTIO_DEV_RNG_TRANSITIONAL,
    VIRTIO_F_ACCESS_PLATFORM_HI, VIRTIO_F_VERSION_1_HI, VIRTIO_NET_CFG_MAC_OFF,
    VIRTIO_NET_CFG_MAX_VQ_PAIRS_OFF, VIRTIO_NET_CFG_STATUS_OFF, VIRTIO_NET_CTRL_MQ,
    VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX, VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN,
    VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET, VIRTIO_NET_ERR, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_CTRL_VQ,
    VIRTIO_NET_F_MAC, VIRTIO_NET_F_MQ, VIRTIO_NET_F_STATUS, VIRTIO_NET_OK,
    VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_VENDOR_ID, VirtioCapLoc, VirtioNetCtrlHdr, VirtioNetCtrlMq,
    VirtioPciCaps, VirtioPciTransport, count_virtio_pci_devices, find_virtio_pci_device,
    is_virtio_device_identity, query_virtio_caps, virtio_net_ctrl_queue_idx,
    virtio_net_rx_queue_idx, virtio_net_tx_queue_idx,
};
pub use queue::{
    DEFAULT_QUEUE_SIZE, MAX_IO_SPINS, SplitVirtqueue, VIRTQ_AVAIL_F_NO_INTERRUPT,
    VIRTQ_DESC_F_INDIRECT, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE, VirtqAvail, VirtqDesc, VirtqUsed,
    VirtqUsedElem, YIELD_EVERY_SPINS, dma_mb, dma_rmb, dma_wmb,
};

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};
    use core::ptr;
    use std::boxed::Box;
    use std::thread;

    use cairn_abi::{errno, iommu_kind};
    use cairn_rt::CapId;

    use super::*;

    #[repr(align(4096))]
    struct AlignedDma([u8; 8192]);

    #[test]
    fn virtio_identity_and_capability_parsing() {
        assert!(is_virtio_device_identity(
            0x1AF4_1001,
            VIRTIO_DEV_BLK_TRANSITIONAL,
            VIRTIO_DEV_BLK_MODERN
        ));
        assert!(is_virtio_device_identity(
            0x1AF4_1042,
            VIRTIO_DEV_BLK_TRANSITIONAL,
            VIRTIO_DEV_BLK_MODERN
        ));
        assert!(is_virtio_device_identity(
            0x1AF4_1005,
            VIRTIO_DEV_RNG_TRANSITIONAL,
            VIRTIO_DEV_RNG_MODERN
        ));
        assert!(is_virtio_device_identity(
            0x1AF4_1044,
            VIRTIO_DEV_RNG_TRANSITIONAL,
            VIRTIO_DEV_RNG_MODERN
        ));
        assert!(is_virtio_device_identity(
            0x1AF4_1000,
            VIRTIO_DEV_NET_TRANSITIONAL,
            VIRTIO_DEV_NET_MODERN
        ));
        assert!(is_virtio_device_identity(
            0x1AF4_1041,
            VIRTIO_DEV_NET_TRANSITIONAL,
            VIRTIO_DEV_NET_MODERN
        ));
        assert!(!is_virtio_device_identity(
            0x8086_1042,
            VIRTIO_DEV_BLK_TRANSITIONAL,
            VIRTIO_DEV_BLK_MODERN
        ));
        assert!(!is_virtio_device_identity(
            0x1AF4_1041,
            VIRTIO_DEV_BLK_TRANSITIONAL,
            VIRTIO_DEV_BLK_MODERN
        ));

        // Capability CQE parsing & BAR VA calculation.
        assert_eq!(VirtioCapLoc::from_cqe_fields(-1, 0, 0), None);
        assert_eq!(VirtioCapLoc::from_cqe_fields(6, 0, 0), None);

        let cap = VirtioCapLoc::from_cqe_fields(4, 0x3000, 4).expect("valid BAR 4 cap");
        assert_eq!(cap.bar, 4);
        assert_eq!(cap.offset, 0x3000);
        assert_eq!(cap.notify_mult, 4);
        assert_eq!(
            cap.mapped_va(0x4000_0000),
            Some(0x4000_0000 + 4 * BAR_MAP_STRIDE + 0x3000)
        );
        assert_eq!(cap.mapped_va(u64::MAX), None);
    }

    #[test]
    fn split_virtqueue_layout_and_alignment() {
        assert_eq!(size_of::<VirtqDesc>(), 16);
        assert_eq!(align_of::<VirtqDesc>(), 8);
        assert_eq!(size_of::<VirtqAvail<16>>(), 38);
        assert_eq!(offset_of!(VirtqAvail<16>, flags), 0);
        assert_eq!(offset_of!(VirtqAvail<16>, idx), 2);
        assert_eq!(offset_of!(VirtqAvail<16>, ring), 4);
        assert_eq!(offset_of!(VirtqAvail<16>, used_event), 36);
        assert_eq!(size_of::<VirtqUsedElem>(), 8);
        assert_eq!(size_of::<VirtqUsed<16>>(), 136);
        assert_eq!(offset_of!(VirtqUsed<16>, flags), 0);
        assert_eq!(offset_of!(VirtqUsed<16>, idx), 2);
        assert_eq!(offset_of!(VirtqUsed<16>, ring), 4);
        assert_eq!(offset_of!(VirtqUsed<16>, avail_event), 132);

        // Verify arch DMA barriers execute cleanly on host.
        dma_wmb();
        dma_rmb();
        dma_mb();
    }

    #[test]
    fn split_virtqueue_descriptor_chaining() {
        let mut dma = Box::new(AlignedDma([0u8; 8192]));
        let mut notify = 0xFFFFu16;
        let base = dma.0.as_mut_ptr();

        let q: SplitVirtqueue<16> = unsafe {
            SplitVirtqueue::from_raw(
                0,
                base as *mut VirtqDesc,
                base.add(0x0200) as *mut VirtqAvail<16>,
                base.add(0x0400) as *const VirtqUsed<16>,
                &mut notify as *mut u16,
            )
        };

        unsafe {
            q.write_chain(
                0,
                &[
                    (0x2000_1000, 16, 0),
                    (0x2000_1100, 512, VIRTQ_DESC_F_WRITE),
                    (0x2000_1400, 1, VIRTQ_DESC_F_WRITE),
                ],
            );

            let descs = base as *const VirtqDesc;
            let d0 = ptr::read_volatile(descs.add(0));
            let d1 = ptr::read_volatile(descs.add(1));
            let d2 = ptr::read_volatile(descs.add(2));

            assert_eq!(d0.addr, 0x2000_1000);
            assert_eq!(d0.len, 16);
            assert_eq!(d0.flags, VIRTQ_DESC_F_NEXT);
            assert_eq!(d0.next, 1);

            assert_eq!(d1.addr, 0x2000_1100);
            assert_eq!(d1.len, 512);
            assert_eq!(d1.flags, VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT);
            assert_eq!(d1.next, 2);

            assert_eq!(d2.addr, 0x2000_1400);
            assert_eq!(d2.len, 1);
            assert_eq!(d2.flags, VIRTQ_DESC_F_WRITE);
            assert_eq!(d2.next, 0);

            // Single-descriptor chain clears VIRTQ_DESC_F_NEXT even if passed.
            q.write_chain(5, &[(0x2000_1800, 64, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE)]);
            let d5 = ptr::read_volatile(descs.add(5));
            assert_eq!(d5.flags, VIRTQ_DESC_F_WRITE);
            assert_eq!(d5.next, 0);
        }
    }

    #[test]
    fn split_virtqueue_avail_and_used_ring_wraparound() {
        let mut dma = Box::new(AlignedDma([0u8; 8192]));
        let mut notify = 0xFFFFu16;
        let base = dma.0.as_mut_ptr();

        let mut q: SplitVirtqueue<16> = unsafe {
            SplitVirtqueue::from_raw(
                1,
                base as *mut VirtqDesc,
                base.add(0x0200) as *mut VirtqAvail<16>,
                base.add(0x0400) as *const VirtqUsed<16>,
                &mut notify as *mut u16,
            )
        };

        let avail = unsafe { base.add(0x0200) as *mut VirtqAvail<16> };
        let used = unsafe { base.add(0x0400) as *mut VirtqUsed<16> };

        // Start near u16::MAX to exercise both modulo-16 and 16-bit integer wraparound.
        let start_idx: u16 = u16::MAX - 5;
        q.set_next_avail_idx(start_idx);
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*avail).idx), start_idx);
            ptr::write_volatile(ptr::addr_of_mut!((*used).idx), start_idx);
        }

        // Advance last_used_idx to match start_idx by polling in a 2nd queue or resetting:
        // Exercise 40 iterations (>2.5x ring size) starting from 0 first.
        let mut q2: SplitVirtqueue<16> = unsafe {
            SplitVirtqueue::from_raw(
                2,
                base as *mut VirtqDesc,
                base.add(0x0200) as *mut VirtqAvail<16>,
                base.add(0x0400) as *const VirtqUsed<16>,
                &mut notify as *mut u16,
            )
        };
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*avail).idx), 0);
            ptr::write_volatile(ptr::addr_of_mut!((*used).idx), 0);
        }

        for step in 0u16..40 {
            let head = step % 16;
            unsafe {
                q2.submit(head);
                assert_eq!(notify, 2);
                assert_eq!(q2.next_avail_idx(), step + 1);
                let avail_slot = (step as usize) % 16;
                assert_eq!(
                    ptr::read_volatile(ptr::addr_of!((*avail).ring[avail_slot])),
                    head
                );
                assert_eq!(ptr::read_volatile(ptr::addr_of!((*avail).idx)), step + 1);

                // Nothing completed yet.
                assert_eq!(q2.poll_used(), None);

                // Device completes into used ring.
                let used_slot = (step as usize) % 16;
                ptr::write_volatile(
                    ptr::addr_of_mut!((*used).ring[used_slot]),
                    VirtqUsedElem {
                        id: head as u32,
                        len: 64 + step as u32,
                    },
                );
                dma_wmb();
                ptr::write_volatile(ptr::addr_of_mut!((*used).idx), step + 1);

                let elem = q2.poll_used().expect("completed element");
                assert_eq!(elem.id, head as u32);
                assert_eq!(elem.len, 64 + step as u32);
                assert_eq!(q2.last_used_idx(), step + 1);
                assert_eq!(q2.poll_used(), None);
            }
        }

        // Verify 16-bit wrapping on push_avail_staged + commit_avail across u16::MAX -> 0.
        for i in 0u16..10 {
            unsafe { q.push_avail_staged(i % 16) };
        }
        unsafe { q.commit_avail() };
        assert_eq!(q.next_avail_idx(), start_idx.wrapping_add(10));
        assert_eq!(
            unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) },
            start_idx.wrapping_add(10)
        );
    }

    #[test]
    fn transport_mmio_setup_and_device_cfg() {
        #[repr(align(4096))]
        struct FakeBar([u8; 4096]);

        let mut common = Box::new(FakeBar([0u8; 4096]));
        let mut notify = Box::new(FakeBar([0u8; 4096]));
        let mut dev_cfg = Box::new(FakeBar([0u8; 4096]));
        let mut dma = Box::new(AlignedDma([0u8; 8192]));

        // Populate fake device_cfg: u64 capacity at offset 0 = 0x0000_0001_0000_0080.
        dev_cfg.0[0..4].copy_from_slice(&0x0000_0080u32.to_le_bytes());
        dev_cfg.0[4..8].copy_from_slice(&0x0000_0001u32.to_le_bytes());
        dev_cfg.0[8..10].copy_from_slice(&0x1234u16.to_le_bytes());

        // Pre-populate common_cfg queue size = 32, queue_notify_off = 3.
        common.0[COMMON_QUEUE_SIZE..COMMON_QUEUE_SIZE + 2]
            .copy_from_slice(&32u16.to_le_bytes());
        common.0[COMMON_QUEUE_NOTIFY_OFF..COMMON_QUEUE_NOTIFY_OFF + 2]
            .copy_from_slice(&3u16.to_le_bytes());

        let transport = unsafe {
            VirtioPciTransport::from_raw(
                2,
                CapId(9),
                iommu_kind::ARM_SMMUV3,
                common.0.as_mut_ptr(),
                notify.0.as_mut_ptr(),
                4,
                None,
                Some(dev_cfg.0.as_ptr()),
                dma.0.as_mut_ptr(),
                0x2000_0000,
                8192,
            )
        };

        unsafe {
            assert_eq!(transport.read_device_cfg_u8(0), Some(0x80));
            assert_eq!(transport.read_device_cfg_u16(8), Some(0x1234));
            assert_eq!(transport.read_device_cfg_u32(0), Some(0x0000_0080));
            assert_eq!(
                transport.read_device_cfg_u64(0),
                Some(0x0000_0001_0000_0080)
            );
            assert_eq!(transport.read_isr_status(), None);

            // Configure queue 0 and check programmed IOVAs + doorbell address.
            let mut q: SplitVirtqueue<16> = transport
                .setup_queue(0, 0x0000, 0x0200, 0x0400)
                .expect("setup_queue");
            assert_eq!(
                u16::from_le_bytes(
                    common.0[COMMON_QUEUE_ENABLE..COMMON_QUEUE_ENABLE + 2]
                        .try_into()
                        .unwrap()
                ),
                1
            );
            assert_eq!(
                u32::from_le_bytes(
                    common.0[COMMON_QUEUE_DESC_LO..COMMON_QUEUE_DESC_LO + 4]
                        .try_into()
                        .unwrap()
                ),
                0x2000_0000
            );
            assert_eq!(
                u32::from_le_bytes(
                    common.0[COMMON_QUEUE_DRIVER_LO..COMMON_QUEUE_DRIVER_LO + 4]
                        .try_into()
                        .unwrap()
                ),
                0x2000_0200
            );
            assert_eq!(
                u32::from_le_bytes(
                    common.0[COMMON_QUEUE_DEVICE_LO..COMMON_QUEUE_DEVICE_LO + 4]
                        .try_into()
                        .unwrap()
                ),
                0x2000_0400
            );

            // Out-of-bounds queue offset is rejected.
            assert_eq!(
                transport.setup_queue::<16>(0, 8192, 0x0200, 0x0400).err(),
                Some(errno::ERR_INVAL)
            );

            transport.set_driver_ok();
            assert_eq!(
                common.0[COMMON_DEVICE_STATUS],
                STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK
            );

            // Verify submit_and_wait with a mock device thread.
            let dma_addr = dma.0.as_mut_ptr() as usize;
            let dev = thread::spawn(move || {
                let base = dma_addr as *mut u8;
                let avail = base.add(0x0200) as *const VirtqAvail<16>;
                let used = base.add(0x0400) as *mut VirtqUsed<16>;
                while ptr::read_volatile(ptr::addr_of!((*avail).idx)) != 1 {
                    core::hint::spin_loop();
                }
                ptr::write_volatile(
                    ptr::addr_of_mut!((*used).ring[0]),
                    VirtqUsedElem { id: 0, len: 42 },
                );
                dma_wmb();
                ptr::write_volatile(ptr::addr_of_mut!((*used).idx), 1);
            });

            let elem = q.submit_and_wait(0).expect("submit_and_wait");
            assert_eq!(elem, VirtqUsedElem { id: 0, len: 42 });
            dev.join().unwrap();

            // notify_off = 3 * 4 = 12 bytes into notify BAR; queue_idx = 0 was written there.
            assert_eq!(
                u16::from_le_bytes(notify.0[12..14].try_into().unwrap()),
                0
            );
        }
    }

    #[test]
    fn virtio_net_mq_constants_structs_and_queue_math() {
        assert_eq!(VIRTIO_NET_F_CTRL_VQ, 1 << 17);
        assert_eq!(VIRTIO_NET_F_MQ, 1 << 22);
        assert_eq!(VIRTIO_NET_CFG_MAC_OFF, 0x00);
        assert_eq!(VIRTIO_NET_CFG_STATUS_OFF, 0x06);
        assert_eq!(VIRTIO_NET_CFG_MAX_VQ_PAIRS_OFF, 0x08);
        assert_eq!(VIRTIO_NET_CTRL_MQ, 4);
        assert_eq!(VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET, 0);
        assert_eq!(VIRTIO_NET_OK, 0);
        assert_eq!(VIRTIO_NET_ERR, 1);

        assert_eq!(size_of::<VirtioNetCtrlHdr>(), 2);
        assert_eq!(size_of::<VirtioNetCtrlMq>(), 2);
        let mq = VirtioNetCtrlMq::new(4);
        assert_eq!(mq.pairs(), 4);

        // VirtIO 1.2 §5.1.2 queue index layout:
        // receiveq1..4 = 0, 2, 4, 6; transmitq1..4 = 1, 3, 5, 7
        for qp in 0..4 {
            assert_eq!(virtio_net_rx_queue_idx(qp), (qp * 2) as u16);
            assert_eq!(virtio_net_tx_queue_idx(qp), (qp * 2 + 1) as u16);
        }

        // controlq index:
        // - single-queue + CTRL_VQ (no MQ) -> 2
        // - MQ with max_virtqueue_pairs = 1 -> 2
        // - MQ with max_virtqueue_pairs = 4 -> 8
        // - MQ with max_virtqueue_pairs = 8 -> 16
        assert_eq!(virtio_net_ctrl_queue_idx(1, false), 2);
        assert_eq!(virtio_net_ctrl_queue_idx(4, false), 2);
        assert_eq!(virtio_net_ctrl_queue_idx(1, true), 2);
        assert_eq!(virtio_net_ctrl_queue_idx(2, true), 4);
        assert_eq!(virtio_net_ctrl_queue_idx(4, true), 8);
        assert_eq!(virtio_net_ctrl_queue_idx(8, true), 16);
    }
}
