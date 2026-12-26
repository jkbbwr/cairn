#![no_std]
//! Pure `#![no_std]` PCIe NVMe 1.4 userspace block driver over Cairn's hardware IOMMU.
//!
//! Modules:
//! - [`regs`]: NVMe 1.4 BAR0 Controller Register offsets, bitfield helpers (`CapReg`, `CcReg`,
//!   `CstsReg`, `VsReg`), doorbell stride calculations, and `#[repr(C)]` `NvmeSqe`/`NvmeCqe`.
//! - [`cmd`]: Admin (`Identify`, `CreateIoCq`, `CreateIoSq`, `DeleteIoSq`, `DeleteIoCq`) and
//!   NVM I/O (`Read`, `Write`, `Flush`) command constructors with PRP1/PRP2 encoding, plus
//!   Identify Controller & Identify Namespace parsers.
//! - [`driver`]: [`NvmeQueuePair`] submission + phase-bit-inverted completion polling and
//!   [`NvmeDriver`] implementing [`cairn_fs::BlockReader`] and [`cairn_fs::BlockDevice`] for
//!   512-byte and 4096-byte native LBA namespaces.

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod cmd;
pub mod driver;
pub mod regs;

pub use cmd::{
    DSM_ATTR_DEALLOCATE, IDENTIFY_DATA_LEN, IdentifyController, IdentifyNamespace, NvmeDsmRange,
    PRP_LIST_MAX_ENTRIES, admin_opcode, create_io_cq, create_io_sq, delete_io_cq, delete_io_sq,
    encode_prp_pair, encode_prp_with_list, identify, identify_cns, identify_controller,
    identify_namespace, nvm_dataset_management_dealloc, nvm_flush, nvm_opcode, nvm_read,
    nvm_read_iova, nvm_write, nvm_write_iova,
};
pub use driver::{
    ADMIN_QUEUE_DEPTH, DATA_BUF_LEN, DATA_BUF_PAGES, DEFAULT_DMA_IOVA, DEFAULT_NSID, DMA_LEN,
    DMA_PAGES, IO_QUEUE_DEPTH, IOMMU_MAP_CHUNK, MAX_IO_SPINS, MAX_PCI_DEVICES, MAX_READY_SPINS,
    NVME_PCI_CLASS, NVME_PCI_PACKED_CLASS, NVME_PCI_PROG_IF, NVME_PCI_SUBCLASS, NvmeDriver,
    NvmeProbeConfig, NvmeQueuePair, YIELD_EVERY_SPINS, count_nvme_devices, dma_mb, dma_rmb,
    dma_wmb, find_nvme_device, is_nvme_pci_class,
};
pub use regs::{
    CapReg, CcReg, CstsReg, NvmeCqe, NvmeSqe, REG_ACQ, REG_AQA, REG_ASQ, REG_CAP, REG_CC, REG_CSTS,
    REG_DOORBELL_BASE, REG_INTMC, REG_INTMS, REG_NSSR, REG_VS, VsReg, cq_head_doorbell_offset,
    doorbell_stride, encode_aqa, sq_tail_doorbell_offset,
};

#[cfg(test)]
mod tests {
    use core::hint::spin_loop;
    use core::mem::{offset_of, size_of};
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering, fence};
    use std::boxed::Box;
    use std::sync::Arc;
    use std::thread;
    use std::vec;

    use cairn_abi::{PAGE_SIZE, errno, iommu_kind};
    use cairn_fs::{BlockDevice, BlockReader, SECTOR_SIZE};
    use cairn_rt::CapId;

    use super::*;

    #[repr(align(4096))]
    struct AlignedBar([u8; 0x2000]);

    #[repr(align(4096))]
    struct AlignedDma([u8; DMA_LEN as usize]);

    #[test]
    fn struct_layouts_and_sizes() {
        assert_eq!(size_of::<NvmeSqe>(), 64);
        assert_eq!(offset_of!(NvmeSqe, cdw0), 0);
        assert_eq!(offset_of!(NvmeSqe, nsid), 4);
        assert_eq!(offset_of!(NvmeSqe, mptr), 16);
        assert_eq!(offset_of!(NvmeSqe, prp1), 24);
        assert_eq!(offset_of!(NvmeSqe, prp2), 32);
        assert_eq!(offset_of!(NvmeSqe, cdw10), 40);
        assert_eq!(offset_of!(NvmeSqe, cdw15), 60);

        assert_eq!(size_of::<NvmeCqe>(), 16);
        assert_eq!(offset_of!(NvmeCqe, dw0), 0);
        assert_eq!(offset_of!(NvmeCqe, sq_head), 8);
        assert_eq!(offset_of!(NvmeCqe, sq_id), 10);
        assert_eq!(offset_of!(NvmeCqe, cid), 12);
        assert_eq!(offset_of!(NvmeCqe, status), 14);

        // Verify arch DMA barriers run cleanly on host.
        dma_wmb();
        dma_rmb();
        dma_mb();
    }

    #[test]
    fn register_bitfields_and_doorbell_stride() {
        // MQES=1023 (1024 entries), CQR=1, TO=20 (10s), DSTRD=2 (stride=16), CSS=1 (NVM),
        // MPSMIN=0 (4 KiB), MPSMAX=4 (64 KiB).
        let raw_cap: u64 = 1023u64
            | (1u64 << 16)
            | (20u64 << 24)
            | (2u64 << 32)
            | (1u64 << 37)
            | (0u64 << 48)
            | (4u64 << 52);
        let cap = CapReg::new(raw_cap);

        assert_eq!(cap.mqes(), 1023);
        assert_eq!(cap.max_queue_entries(), 1024);
        assert!(cap.cqr());
        assert_eq!(cap.timeout_units(), 20);
        assert_eq!(cap.timeout_ms(), 10_000);
        assert_eq!(cap.dstrd(), 2);
        assert_eq!(cap.doorbell_stride(), 16);
        assert_eq!(doorbell_stride(raw_cap), 16);
        assert_eq!(doorbell_stride(0), 4);
        assert_eq!(doorbell_stride(1u64 << 32), 8);
        assert_eq!(doorbell_stride(3u64 << 32), 32);
        assert!(cap.supports_nvm_cmd_set());
        assert_eq!(cap.min_page_size(), 4096);
        assert_eq!(cap.max_page_size(), 65536);

        // Doorbell offsets with stride = 16 bytes.
        assert_eq!(sq_tail_doorbell_offset(0, 16), 0x1000);
        assert_eq!(cq_head_doorbell_offset(0, 16), 0x1010);
        assert_eq!(sq_tail_doorbell_offset(1, 16), 0x1020);
        assert_eq!(cq_head_doorbell_offset(1, 16), 0x1030);

        // AQA encoding (0's based).
        assert_eq!(encode_aqa(16, 32), 15u32 | (31u32 << 16));

        // CC register helpers.
        let cc = CcReg::enable_nvm_4k();
        assert!(cc.enabled());
        assert_eq!(cc.css(), 0);
        assert_eq!(cc.mps(), 0);
        assert_eq!(cc.ams(), 0);
        assert_eq!(cc.iosqes(), 6);
        assert_eq!(cc.iocqes(), 4);
        assert!(!cc.with_en(false).enabled());
        assert_eq!(cc.with_shn(CcReg::SHN_NORMAL).shn(), CcReg::SHN_NORMAL);

        // CSTS register helpers.
        let csts = CstsReg::new(1 | (2 << 2));
        assert!(csts.rdy());
        assert!(!csts.cfs());
        assert_eq!(csts.shst(), CstsReg::SHST_COMPLETE);

        // Version register helper (NVMe 1.4.0).
        let vs = VsReg::new(0x0001_0400);
        assert_eq!((vs.major(), vs.minor(), vs.tertiary()), (1, 4, 0));

        // NVMe PCI class matching.
        assert!(is_nvme_pci_class(0x0001_0802));
        assert!(!is_nvme_pci_class(0x0001_0801)); // NVMHCI, not NVMe
        assert!(!is_nvme_pci_class(0x0001_0601)); // AHCI
    }

    #[test]
    fn command_builders_and_prp_encoding() {
        // Identify Controller & Namespace.
        let id_ctrl = identify_controller(7, 0x3000_4000);
        assert_eq!(id_ctrl.opcode(), admin_opcode::IDENTIFY);
        assert_eq!(id_ctrl.cid(), 7);
        assert_eq!(id_ctrl.nsid, 0);
        assert_eq!(id_ctrl.prp1, 0x3000_4000);
        assert_eq!(id_ctrl.prp2, 0);
        assert_eq!(id_ctrl.cdw10, identify_cns::CONTROLLER as u32);

        let id_ns = identify_namespace(8, 1, 0x3000_4000);
        assert_eq!(id_ns.opcode(), admin_opcode::IDENTIFY);
        assert_eq!(id_ns.cid(), 8);
        assert_eq!(id_ns.nsid, 1);
        assert_eq!(id_ns.cdw10, identify_cns::NAMESPACE as u32);

        // Create / Delete I/O CQ and SQ.
        let ccq = create_io_cq(9, 1, 64, 0x3000_3000, 0, false);
        assert_eq!(ccq.opcode(), admin_opcode::CREATE_IO_CQ);
        assert_eq!(ccq.prp1, 0x3000_3000);
        assert_eq!(ccq.cdw10, 1u32 | (63u32 << 16));
        assert_eq!(ccq.cdw11, 1u32); // PC=1, IEN=0, IV=0

        let csq = create_io_sq(10, 1, 1, 64, 0x3000_2000);
        assert_eq!(csq.opcode(), admin_opcode::CREATE_IO_SQ);
        assert_eq!(csq.prp1, 0x3000_2000);
        assert_eq!(csq.cdw10, 1u32 | (63u32 << 16));
        assert_eq!(csq.cdw11, 1u32 | (1u32 << 16)); // PC=1, CQID=1

        let dsq = delete_io_sq(11, 1);
        assert_eq!(dsq.opcode(), admin_opcode::DELETE_IO_SQ);
        assert_eq!(dsq.cdw10, 1);

        let dcq = delete_io_cq(12, 1);
        assert_eq!(dcq.opcode(), admin_opcode::DELETE_IO_CQ);
        assert_eq!(dcq.cdw10, 1);

        // PRP1/PRP2 single-page vs 4 KiB page-boundary crossing transfers.
        assert_eq!(encode_prp_pair(0x3000_4000, 512), Some((0x3000_4000, 0)));
        assert_eq!(encode_prp_pair(0x3000_4000, 4096), Some((0x3000_4000, 0)));
        assert_eq!(
            encode_prp_pair(0x3000_4000, 8192),
            Some((0x3000_4000, 0x3000_5000))
        );
        // 2 sectors (1024 B) starting 512 B before page boundary -> crosses into page 5.
        assert_eq!(
            encode_prp_pair(0x3000_4E00, 1024),
            Some((0x3000_4E00, 0x3000_5000))
        );
        // 4096 B starting at offset 0xE00 -> 512 B on page 4 + 3584 B on page 5.
        assert_eq!(
            encode_prp_pair(0x3000_4E00, 4096),
            Some((0x3000_4E00, 0x3000_5000))
        );
        // 3 pages required (512 B on page 4 + 4096 B on page 5 + 512 B on page 6) -> None.
        assert_eq!(encode_prp_pair(0x3000_4E00, 5120), None);
        assert_eq!(encode_prp_pair(0x3000_4002, 512), None); // unaligned PRP1 rejected
        assert_eq!(encode_prp_pair(0x3000_4000, 0), None);
        assert_eq!(encode_prp_pair(0, 512), None);

        // NVM Read / Write crossing a 4 KiB page boundary + 64-bit SLBA split.
        let slba: u64 = 0x0000_0005_DEAD_BEEF;
        let rd = nvm_read_iova(20, 1, slba, 4, 512, 0x3000_4C00).expect("valid 2-page read");
        assert_eq!(rd.opcode(), nvm_opcode::READ);
        assert_eq!(rd.cid(), 20);
        assert_eq!(rd.nsid, 1);
        assert_eq!(rd.prp1, 0x3000_4C00);
        assert_eq!(rd.prp2, 0x3000_5000);
        assert_eq!(rd.cdw10, 0xDEAD_BEEF);
        assert_eq!(rd.cdw11, 0x0000_0005);
        assert_eq!(rd.cdw12, 3); // 4 blocks -> NLB = 3 (0's based)

        let wr = nvm_write_iova(21, 1, 0x100, 16, 512, 0x3000_4000).expect("valid 8 KiB write");
        assert_eq!(wr.opcode(), nvm_opcode::WRITE);
        assert_eq!(wr.prp1, 0x3000_4000);
        assert_eq!(wr.prp2, 0x3000_5000);
        assert_eq!(wr.cdw10, 0x100);
        assert_eq!(wr.cdw11, 0);
        assert_eq!(wr.cdw12, 15);

        let fl = nvm_flush(22, 1);
        assert_eq!(fl.opcode(), nvm_opcode::FLUSH);
        assert_eq!(fl.cid(), 22);
        assert_eq!(fl.nsid, 1);

        // Dataset Management Deallocate (TRIM / opcode 0x09).
        let dsm = nvm_dataset_management_dealloc(23, 1, 1, 0x3000_5000);
        assert_eq!(dsm.opcode(), nvm_opcode::DATASET_MANAGEMENT);
        assert_eq!(dsm.cid(), 23);
        assert_eq!(dsm.nsid, 1);
        assert_eq!(dsm.prp1, 0x3000_5000);
        assert_eq!(dsm.prp2, 0);
        assert_eq!(dsm.cdw10, 0); // 1 range -> NR = 0 (0's based)
        assert_eq!(dsm.cdw11, DSM_ATTR_DEALLOCATE);

        let dsm4 = nvm_dataset_management_dealloc(24, 2, 4, 0x3000_6000);
        assert_eq!(dsm4.cdw10, 3);
        assert_eq!(dsm4.cdw11, DSM_ATTR_DEALLOCATE);

        // Multi-page PRP list encoding (3..=16 pages).
        let mut prp_list = [0u64; 16];
        // 1 page: no PRP list used.
        assert_eq!(
            encode_prp_with_list(0x3000_5000, 4096, 0x3000_4000, &mut prp_list),
            Some((0x3000_5000, 0, 0))
        );
        // 2 pages: PRP2 is page 2 directly, no PRP list used.
        assert_eq!(
            encode_prp_with_list(0x3000_5000, 8192, 0x3000_4000, &mut prp_list),
            Some((0x3000_5000, 0x3000_6000, 0))
        );
        // 16 pages (64 KiB): PRP1 = page 0, PRP2 = PRP list IOVA, 15 entries in PRP list.
        let (p1, p2, n) =
            encode_prp_with_list(0x3000_5000, 65536, 0x3000_4000, &mut prp_list).unwrap();
        assert_eq!(p1, 0x3000_5000);
        assert_eq!(p2, 0x3000_4000);
        assert_eq!(n, 15);
        for i in 0..15 {
            assert_eq!(prp_list[i], 0x3000_5000 + ((i as u64) + 1) * 4096);
        }
        // Unaligned PRP list IOVA rejected.
        assert_eq!(
            encode_prp_with_list(0x3000_5000, 12288, 0x3000_4004, &mut prp_list),
            None
        );
        // Buffer smaller than needed PRP list entries rejected.
        let mut tiny_list = [0u64; 2];
        assert_eq!(
            encode_prp_with_list(0x3000_5000, 16384, 0x3000_4000, &mut tiny_list),
            None
        );
    }

    #[test]
    fn identify_controller_and_namespace_parsing() {
        let mut ctrl_buf = [0u8; IDENTIFY_DATA_LEN];
        ctrl_buf[0..2].copy_from_slice(&0x1B36u16.to_le_bytes()); // QEMU/Red Hat VID
        ctrl_buf[2..4].copy_from_slice(&0x1AF4u16.to_le_bytes());
        ctrl_buf[4..24].fill(b' ');
        ctrl_buf[4..16].copy_from_slice(b"CAIRN-SN-001");
        ctrl_buf[24..64].fill(b' ');
        ctrl_buf[24..43].copy_from_slice(b"Cairn Virtual NVMe ");
        ctrl_buf[64..72].fill(b' ');
        ctrl_buf[64..69].copy_from_slice(b"1.4.0");
        ctrl_buf[77] = 5; // MDTS = 5 -> 32 * 4 KiB = 128 KiB
        ctrl_buf[78..80].copy_from_slice(&1u16.to_le_bytes());
        ctrl_buf[80..84].copy_from_slice(&0x0001_0400u32.to_le_bytes());
        ctrl_buf[516..520].copy_from_slice(&4u32.to_le_bytes());

        let ctrl = IdentifyController::parse(&ctrl_buf).expect("parse IdentifyController");
        assert_eq!(ctrl.vid, 0x1B36);
        assert_eq!(ctrl.ssvid, 0x1AF4);
        assert_eq!(ctrl.serial(), "CAIRN-SN-001");
        assert_eq!(ctrl.model(), "Cairn Virtual NVMe");
        assert_eq!(ctrl.firmware(), "1.4.0");
        assert_eq!(ctrl.mdts, 5);
        assert_eq!(ctrl.max_transfer_bytes(4096), Some(128 * 1024));
        assert_eq!(ctrl.cntlid, 1);
        assert_eq!(ctrl.ver, 0x0001_0400);
        assert_eq!(ctrl.nn, 4);

        // Identify Namespace: LBAF 0 = 512B (lbads=9), LBAF 1 = 4096B (lbads=12).
        let mut ns_buf = [0u8; IDENTIFY_DATA_LEN];
        ns_buf[0..8].copy_from_slice(&2048u64.to_le_bytes()); // NSZE
        ns_buf[8..16].copy_from_slice(&2048u64.to_le_bytes()); // NCAP
        ns_buf[16..24].copy_from_slice(&512u64.to_le_bytes()); // NUSE
        ns_buf[25] = 1; // NLBAF = 1 (2 formats: 0 and 1)
        ns_buf[26] = 0; // FLBAS = format 0 (512B)
        ns_buf[128..132].copy_from_slice(&(9u32 << 16).to_le_bytes());
        ns_buf[132..136].copy_from_slice(&(12u32 << 16).to_le_bytes());

        let ns512 = IdentifyNamespace::parse(&ns_buf).expect("parse 512B ns");
        assert_eq!(ns512.nsze, 2048);
        assert_eq!(ns512.lbads, 9);
        assert_eq!(ns512.lba_size, 512);
        assert_eq!(ns512.capacity_bytes(), Some(2048 * 512));
        assert_eq!(ns512.capacity_512b_sectors(), Some(2048));

        // Switch active LBA format to index 1 (4096B native LBA).
        ns_buf[26] = 1;
        let ns4k = IdentifyNamespace::parse(&ns_buf).expect("parse 4096B ns");
        assert_eq!(ns4k.active_lbaf, 1);
        assert_eq!(ns4k.lbads, 12);
        assert_eq!(ns4k.lba_size, 4096);
        assert_eq!(ns4k.capacity_bytes(), Some(2048 * 4096));
        assert_eq!(ns4k.capacity_512b_sectors(), Some(2048 * 8));

        // Invalid LBADS (< 9) or out-of-range FLBAS is rejected.
        ns_buf[132..136].copy_from_slice(&(8u32 << 16).to_le_bytes());
        assert_eq!(IdentifyNamespace::parse(&ns_buf), None);
        ns_buf[26] = 2; // > nlbaf
        assert_eq!(IdentifyNamespace::parse(&ns_buf), None);
    }

    #[test]
    fn queue_pair_phase_inversion_across_wraparound() {
        const DEPTH: u16 = 4;
        let mut sq = [NvmeSqe::default(); DEPTH as usize];
        let mut cq = [NvmeCqe::default(); DEPTH as usize];
        let mut sq_db = 0u32;
        let mut cq_db = 0u32;

        let mut qp = unsafe {
            NvmeQueuePair::from_raw(
                1,
                DEPTH,
                sq.as_mut_ptr(),
                cq.as_ptr(),
                0x3000_2000,
                0x3000_3000,
                &mut sq_db as *mut u32,
                &mut cq_db as *mut u32,
            )
        };

        assert!(qp.cq_phase()); // Pass 0 expects phase = 1.

        // Exercise 3.5 full revolutions (14 commands on a 4-entry queue).
        for step in 0u16..14 {
            let expected_pass_phase = ((step / DEPTH) % 2) == 0;
            assert_eq!(qp.cq_phase(), expected_pass_phase);

            let slot = (step % DEPTH) as usize;
            let cid = unsafe { qp.submit(nvm_flush(0, 1)) };
            assert_eq!(sq_db, ((step + 1) % DEPTH) as u32);
            assert_eq!(sq[slot].cid(), cid);

            // Stale entry from previous pass (opposite phase) must NOT complete.
            assert_eq!(unsafe { qp.poll_cqe() }, None);

            // Controller posts completion with the current pass's phase bit.
            cq[slot] = NvmeCqe {
                dw0: step as u32,
                dw1: 0,
                sq_head: ((step + 1) % DEPTH),
                sq_id: 1,
                cid,
                status: NvmeCqe::encode_status(expected_pass_phase, 0, 0),
            };
            dma_wmb();

            let cqe = unsafe { qp.poll_cqe() }.expect("completion ready");
            assert_eq!(cqe.cid, cid);
            assert_eq!(cqe.dw0, step as u32);
            assert!(cqe.is_success());
            assert_eq!(cq_db, ((step + 1) % DEPTH) as u32);
            assert_eq!(qp.cq_head(), (step + 1) % DEPTH);
        }

        // After 14 steps (3 full wraps + 2), phase inverted 3 times: true -> false -> true -> false.
        assert!(!qp.cq_phase());
        assert_eq!(qp.cq_head(), 2);
        assert_eq!(qp.sq_tail(), 2);
    }

    /// Spawns a mock NVMe 1.4 PCIe controller thread operating over `bar` and `dma`
    /// with a backing disk of `nsze` native blocks of size `native_lba_size` and `mqes` max queue entries (0's based).
    fn run_mock_nvme_roundtrip(native_lba_size: usize, nsze: u64, mqes: u64) {
        let mut bar = Box::new(AlignedBar([0u8; 0x2000]));
        let mut dma = Box::new(AlignedDma([0u8; DMA_LEN as usize]));

        // Populate CAP: MQES=mqes, CQR=1, TO=10, DSTRD=0 (4B stride), CSS=1 (NVM),
        // MPSMIN=0 (4 KiB), MPSMAX=0 (4 KiB).
        let cap_val: u64 = mqes | (1u64 << 16) | (10u64 << 24) | (1u64 << 37);
        bar.0[REG_CAP..REG_CAP + 4].copy_from_slice(&(cap_val as u32).to_le_bytes());
        bar.0[REG_CAP + 4..REG_CAP + 8].copy_from_slice(&((cap_val >> 32) as u32).to_le_bytes());
        bar.0[REG_VS..REG_VS + 4].copy_from_slice(&0x0001_0400u32.to_le_bytes());
        // Start with controller enabled (CC.EN=1, CSTS.RDY=1) to verify disable->enable path!
        bar.0[REG_CC..REG_CC + 4].copy_from_slice(&1u32.to_le_bytes());
        bar.0[REG_CSTS..REG_CSTS + 4].copy_from_slice(&1u32.to_le_bytes());

        let bar_addr = bar.0.as_mut_ptr() as usize;
        let dma_addr = dma.0.as_mut_ptr() as usize;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_dev = Arc::clone(&stop);

        let dev_thread = thread::spawn(move || {
            let bar_ptr = bar_addr as *mut u8;
            let dma_ptr = dma_addr as *mut u8;
            let dma_iova = DEFAULT_DMA_IOVA;
            let stride = 4usize;

            let iova_to_ptr = |iova: u64| -> *mut u8 {
                let off = (iova - dma_iova) as usize;
                assert!(off < DMA_LEN as usize);
                unsafe { dma_ptr.add(off) }
            };

            let mut disk = vec![0u8; (nsze as usize) * native_lba_size];
            // Pre-seed disk block 0 with a recognizable pattern.
            for (i, b) in disk[..native_lba_size].iter_mut().enumerate() {
                *b = ((i * 7 + 3) & 0xFF) as u8;
            }

            let mut asq_iova = 0u64;
            let mut acq_iova = 0u64;
            let mut admin_depth = 0u16;
            let mut admin_sq_head = 0u16;
            let mut admin_cq_tail = 0u16;
            let mut admin_phase = true;

            let mut iosq_iova = 0u64;
            let mut iocq_iova = 0u64;
            let mut io_depth = 0u16;
            let mut io_sq_head = 0u16;
            let mut io_cq_tail = 0u16;
            let mut io_phase = true;
            let mut io_sq_created = false;
            let mut io_cq_created = false;
            let mut flush_count = 0u32;
            let mut prp_list_cmd_count = 0u32;
            let mut trim_cmd_count = 0u32;

            while !stop_dev.load(Ordering::Acquire) {
                fence(Ordering::SeqCst);
                let cc = CcReg::new(unsafe {
                    ptr::read_volatile(bar_ptr.add(REG_CC) as *const u32)
                });
                let csts = CstsReg::new(unsafe {
                    ptr::read_volatile(bar_ptr.add(REG_CSTS) as *const u32)
                });

                // Handle CC.SHN normal shutdown transition.
                if cc.shn() == CcReg::SHN_NORMAL && csts.shst() != CstsReg::SHST_COMPLETE {
                    let next_csts = (csts.raw() & !0x0C) | ((CstsReg::SHST_COMPLETE as u32) << 2);
                    unsafe {
                        ptr::write_volatile(bar_ptr.add(REG_CSTS) as *mut u32, next_csts);
                    }
                }

                // Handle CC.EN transitions.
                if !cc.enabled() && csts.rdy() {
                    let next_csts = csts.raw() & !1u32;
                    unsafe {
                        ptr::write_volatile(bar_ptr.add(REG_CSTS) as *mut u32, next_csts);
                    }
                    admin_sq_head = 0;
                    admin_cq_tail = 0;
                    admin_phase = true;
                    continue;
                }
                if cc.enabled() && !csts.rdy() {
                    assert_eq!(cc.iosqes(), 6);
                    assert_eq!(cc.iocqes(), 4);
                    let aqa = unsafe { ptr::read_volatile(bar_ptr.add(REG_AQA) as *const u32) };
                    admin_depth = ((aqa & 0x0FFF) as u16) + 1;
                    let asq_lo =
                        unsafe { ptr::read_volatile(bar_ptr.add(REG_ASQ) as *const u32) } as u64;
                    let asq_hi =
                        unsafe { ptr::read_volatile(bar_ptr.add(REG_ASQ + 4) as *const u32) }
                            as u64;
                    let acq_lo =
                        unsafe { ptr::read_volatile(bar_ptr.add(REG_ACQ) as *const u32) } as u64;
                    let acq_hi =
                        unsafe { ptr::read_volatile(bar_ptr.add(REG_ACQ + 4) as *const u32) }
                            as u64;
                    asq_iova = asq_lo | (asq_hi << 32);
                    acq_iova = acq_lo | (acq_hi << 32);
                    unsafe {
                        ptr::write_volatile(
                            bar_ptr.add(REG_CSTS) as *mut u32,
                            csts.raw() | 1u32,
                        );
                    }
                    continue;
                }

                if !cc.enabled() || !csts.rdy() {
                    spin_loop();
                    continue;
                }

                // Check Admin SQ Tail Doorbell (qid = 0).
                let admin_sq_tail = unsafe {
                    ptr::read_volatile(
                        bar_ptr.add(sq_tail_doorbell_offset(0, stride)) as *const u32
                    )
                } as u16;
                if admin_depth > 0 && admin_sq_head != admin_sq_tail {
                    let sq_base = iova_to_ptr(asq_iova) as *const NvmeSqe;
                    let cq_base = iova_to_ptr(acq_iova) as *mut NvmeCqe;
                    let sqe = unsafe { ptr::read_volatile(sq_base.add(admin_sq_head as usize)) };
                    admin_sq_head = (admin_sq_head + 1) % admin_depth;

                    let mut status_ok = true;
                    match sqe.opcode() {
                        admin_opcode::IDENTIFY => {
                            let dst = iova_to_ptr(sqe.prp1);
                            let mut id = [0u8; IDENTIFY_DATA_LEN];
                            match (sqe.cdw10 & 0xFF) as u8 {
                                identify_cns::CONTROLLER => {
                                    id[0..2].copy_from_slice(&0x1B36u16.to_le_bytes());
                                    id[4..24].fill(b' ');
                                    id[4..13].copy_from_slice(b"MOCKNVME1");
                                    id[24..64].fill(b' ');
                                    id[24..39].copy_from_slice(b"Cairn Mock NVMe");
                                    id[64..72].fill(b' ');
                                    id[64..67].copy_from_slice(b"1.4");
                                    id[516..520].copy_from_slice(&1u32.to_le_bytes());
                                }
                                identify_cns::NAMESPACE => {
                                    id[0..8].copy_from_slice(&nsze.to_le_bytes());
                                    id[8..16].copy_from_slice(&nsze.to_le_bytes());
                                    id[16..24].copy_from_slice(&nsze.to_le_bytes());
                                    id[25] = 0; // 1 LBA format
                                    id[26] = 0; // active = 0
                                    let lbads = native_lba_size.trailing_zeros();
                                    id[128..132].copy_from_slice(&(lbads << 16).to_le_bytes());
                                }
                                _ => status_ok = false,
                            }
                            unsafe {
                                ptr::copy_nonoverlapping(id.as_ptr(), dst, IDENTIFY_DATA_LEN);
                            }
                        }
                        admin_opcode::CREATE_IO_CQ => {
                            iocq_iova = sqe.prp1;
                            io_depth = ((sqe.cdw10 >> 16) as u16) + 1;
                            io_cq_tail = 0;
                            io_phase = true;
                            io_cq_created = true;
                        }
                        admin_opcode::CREATE_IO_SQ => {
                            iosq_iova = sqe.prp1;
                            io_sq_head = 0;
                            io_sq_created = true;
                        }
                        admin_opcode::DELETE_IO_SQ => {
                            io_sq_created = false;
                        }
                        admin_opcode::DELETE_IO_CQ => {
                            io_cq_created = false;
                        }
                        _ => status_ok = false,
                    }

                    let cqe = NvmeCqe {
                        dw0: 0,
                        dw1: 0,
                        sq_head: admin_sq_head,
                        sq_id: 0,
                        cid: sqe.cid(),
                        status: NvmeCqe::encode_status(
                            admin_phase,
                            0,
                            if status_ok { 0 } else { 1 },
                        ),
                    };
                    fence(Ordering::SeqCst);
                    unsafe {
                        ptr::write_volatile(cq_base.add(admin_cq_tail as usize), cqe);
                    }
                    admin_cq_tail += 1;
                    if admin_cq_tail == admin_depth {
                        admin_cq_tail = 0;
                        admin_phase = !admin_phase;
                    }
                }

                // Check I/O SQ1 Tail Doorbell (qid = 1).
                if io_sq_created && io_cq_created && io_depth > 0 {
                    let io_sq_tail = unsafe {
                        ptr::read_volatile(
                            bar_ptr.add(sq_tail_doorbell_offset(1, stride)) as *const u32
                        )
                    } as u16;
                    if io_sq_head != io_sq_tail {
                        let sq_base = iova_to_ptr(iosq_iova) as *const NvmeSqe;
                        let cq_base = iova_to_ptr(iocq_iova) as *mut NvmeCqe;
                        let sqe = unsafe { ptr::read_volatile(sq_base.add(io_sq_head as usize)) };
                        io_sq_head = (io_sq_head + 1) % io_depth;

                        let slba = (sqe.cdw10 as u64) | ((sqe.cdw11 as u64) << 32);
                        let nlb = ((sqe.cdw12 & 0xFFFF) as usize) + 1;
                        let total_bytes = nlb * native_lba_size;
                        let disk_off = (slba as usize) * native_lba_size;

                        let mut status_ok = true;
                        match sqe.opcode() {
                            nvm_opcode::READ => {
                                let p1_off = (sqe.prp1 as usize) & (PAGE_SIZE - 1);
                                let first_len = (PAGE_SIZE - p1_off).min(total_bytes);
                                unsafe {
                                    ptr::copy_nonoverlapping(
                                        disk.as_ptr().add(disk_off),
                                        iova_to_ptr(sqe.prp1),
                                        first_len,
                                    );
                                    let mut rem = total_bytes - first_len;
                                    let mut d_off = disk_off + first_len;
                                    if rem > 0 {
                                        assert_ne!(sqe.prp2, 0);
                                        if rem <= PAGE_SIZE {
                                            ptr::copy_nonoverlapping(
                                                disk.as_ptr().add(d_off),
                                                iova_to_ptr(sqe.prp2),
                                                rem,
                                            );
                                        } else {
                                            // PRP2 points to a PRP List page!
                                            prp_list_cmd_count += 1;
                                            let list_ptr = iova_to_ptr(sqe.prp2) as *const u64;
                                            let mut idx = 0usize;
                                            while rem > 0 {
                                                let page_iova =
                                                    u64::from_le(ptr::read_volatile(list_ptr.add(idx)));
                                                let chunk = rem.min(PAGE_SIZE);
                                                ptr::copy_nonoverlapping(
                                                    disk.as_ptr().add(d_off),
                                                    iova_to_ptr(page_iova),
                                                    chunk,
                                                );
                                                d_off += chunk;
                                                rem -= chunk;
                                                idx += 1;
                                            }
                                        }
                                    }
                                }
                            }
                            nvm_opcode::WRITE => {
                                let p1_off = (sqe.prp1 as usize) & (PAGE_SIZE - 1);
                                let first_len = (PAGE_SIZE - p1_off).min(total_bytes);
                                unsafe {
                                    ptr::copy_nonoverlapping(
                                        iova_to_ptr(sqe.prp1),
                                        disk.as_mut_ptr().add(disk_off),
                                        first_len,
                                    );
                                    let mut rem = total_bytes - first_len;
                                    let mut d_off = disk_off + first_len;
                                    if rem > 0 {
                                        assert_ne!(sqe.prp2, 0);
                                        if rem <= PAGE_SIZE {
                                            ptr::copy_nonoverlapping(
                                                iova_to_ptr(sqe.prp2),
                                                disk.as_mut_ptr().add(d_off),
                                                rem,
                                            );
                                        } else {
                                            // PRP2 points to a PRP List page!
                                            prp_list_cmd_count += 1;
                                            let list_ptr = iova_to_ptr(sqe.prp2) as *const u64;
                                            let mut idx = 0usize;
                                            while rem > 0 {
                                                let page_iova =
                                                    u64::from_le(ptr::read_volatile(list_ptr.add(idx)));
                                                let chunk = rem.min(PAGE_SIZE);
                                                ptr::copy_nonoverlapping(
                                                    iova_to_ptr(page_iova),
                                                    disk.as_mut_ptr().add(d_off),
                                                    chunk,
                                                );
                                                d_off += chunk;
                                                rem -= chunk;
                                                idx += 1;
                                            }
                                        }
                                    }
                                }
                            }
                            nvm_opcode::FLUSH => {
                                flush_count += 1;
                            }
                            nvm_opcode::DATASET_MANAGEMENT => {
                                if (sqe.cdw11 & DSM_ATTR_DEALLOCATE) != 0 {
                                    let nr = ((sqe.cdw10 & 0xFF) as usize) + 1;
                                    let ranges = iova_to_ptr(sqe.prp1) as *const NvmeDsmRange;
                                    for r_idx in 0..nr {
                                        let range = unsafe { ptr::read_volatile(ranges.add(r_idx)) };
                                        let start = (range.slba as usize) * native_lba_size;
                                        let len = (range.block_count as usize) * native_lba_size;
                                        if start + len <= disk.len() {
                                            disk[start..start + len].fill(0);
                                        } else {
                                            status_ok = false;
                                        }
                                    }
                                    trim_cmd_count += 1;
                                } else {
                                    status_ok = false;
                                }
                            }
                            _ => status_ok = false,
                        }

                        let cqe = NvmeCqe {
                            dw0: 0,
                            dw1: 0,
                            sq_head: io_sq_head,
                            sq_id: 1,
                            cid: sqe.cid(),
                            status: NvmeCqe::encode_status(
                                io_phase,
                                0,
                                if status_ok { 0 } else { 1 },
                            ),
                        };
                        fence(Ordering::SeqCst);
                        unsafe {
                            ptr::write_volatile(cq_base.add(io_cq_tail as usize), cqe);
                        }
                        io_cq_tail += 1;
                        if io_cq_tail == io_depth {
                            io_cq_tail = 0;
                            io_phase = !io_phase;
                        }
                    }
                }

                spin_loop();
            }

            (flush_count, prp_list_cmd_count, trim_cmd_count, io_sq_created, io_cq_created)
        });

        // Bring up NvmeDriver against the mock MMIO controller!
        let mut drv = unsafe {
            NvmeDriver::init_from_raw(
                0,
                CapId(5),
                iommu_kind::ARM_SMMUV3,
                None,
                bar.0.as_mut_ptr(),
                bar.0.len(),
                dma.0.as_mut_ptr(),
                DEFAULT_DMA_IOVA,
                DMA_LEN,
            )
            .expect("NVMe mock controller bringup succeeded")
        };

        assert_eq!(drv.controller_info().model(), "Cairn Mock NVMe");
        assert_eq!(drv.controller_info().serial(), "MOCKNVME1");
        assert_eq!(drv.controller_info().firmware(), "1.4");
        assert_eq!(drv.native_lba_size(), native_lba_size as u32);
        let expected_512 = nsze * (native_lba_size as u64 / SECTOR_SIZE as u64);
        assert_eq!(drv.capacity_sectors(), expected_512);
        assert_eq!(drv.doorbell_stride_bytes(), 4);
        assert_eq!(drv.version().major(), 1);
        assert_eq!(drv.version().minor(), 4);

        // Verify pre-seeded sector 0 read via BlockReader.
        let mut sec0 = [0u8; SECTOR_SIZE];
        <NvmeDriver as BlockReader>::read_sector(&mut drv, 0, &mut sec0).expect("read sector 0");
        for (i, &b) in sec0.iter().enumerate() {
            assert_eq!(b, ((i * 7 + 3) & 0xFF) as u8);
        }

        // Write & read back multiple 512-byte sectors (exercises RMW on 4096B native LBA!).
        let mut pat_a = [0u8; SECTOR_SIZE];
        let mut pat_b = [0u8; SECTOR_SIZE];
        for i in 0..SECTOR_SIZE {
            pat_a[i] = ((i ^ 0x5A) & 0xFF) as u8;
            pat_b[i] = ((i.wrapping_mul(13) ^ 0xA5) & 0xFF) as u8;
        }
        {
            let dev: &mut dyn BlockDevice = &mut drv;
            assert_eq!(dev.sector_count(), expected_512);
            dev.write_sector(1, &pat_a).expect("write sector 1");
            dev.write_sector(9, &pat_b).expect("write sector 9");
            dev.flush().expect("flush");

            // Bounds checks.
            assert_eq!(dev.read_sector(expected_512, &mut sec0), Err(errno::ERR_INVAL));
            assert_eq!(dev.write_sector(expected_512, &pat_a), Err(errno::ERR_INVAL));

            // Sector 0 must be untouched (critical check for 4096B RMW!).
            let mut verify0 = [0u8; SECTOR_SIZE];
            dev.read_sector(0, &mut verify0).expect("re-read sector 0");
            assert_eq!(verify0, sec0);

            let mut verify1 = [0u8; SECTOR_SIZE];
            dev.read_sector(1, &mut verify1).expect("read sector 1");
            assert_eq!(verify1, pat_a);

            let mut verify9 = [0u8; SECTOR_SIZE];
            dev.read_sector(9, &mut verify9).expect("read sector 9");
            assert_eq!(verify9, pat_b);
        }

        // Multi-block transfer spanning 16 pages (64 KiB -> single command via PRP1 + PRP List!)
        // when namespace is large enough; otherwise 2 pages (8 KiB).
        let transfer_bytes = if (nsze as usize) * native_lba_size >= 65536 + 2 * native_lba_size {
            65536
        } else {
            8192
        };
        let blocks_n = transfer_bytes / native_lba_size;
        let mut big_w = vec![0u8; transfer_bytes];
        for (i, b) in big_w.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31) + 17) & 0xFF) as u8;
        }
        let target_native_lba = 2u64;
        let expect_prp_list = transfer_bytes > 2 * PAGE_SIZE;
        if target_native_lba + (blocks_n as u64) <= nsze {
            drv.write_blocks(target_native_lba, &big_w)
                .expect("multi-page PRP write");
            let mut big_r = vec![0u8; transfer_bytes];
            drv.read_blocks(target_native_lba, &mut big_r)
                .expect("multi-page PRP read");
            assert_eq!(big_r, big_w);

            // TRIM / Dataset Management Deallocate on the middle range of blocks!
            let trim_start = target_native_lba + 1;
            let trim_count = (blocks_n as u32).saturating_sub(2).max(1);
            drv.trim(trim_start, trim_count).expect("NVMe TRIM / DSM");

            // Invalid TRIM bounds rejected.
            assert_eq!(drv.trim(0, 0), Err(errno::ERR_INVAL));
            assert_eq!(drv.trim(nsze, 1), Err(errno::ERR_INVAL));

            let mut after_trim = vec![0xFFu8; transfer_bytes];
            drv.read_blocks(target_native_lba, &mut after_trim)
                .expect("read after TRIM");
            // First block untouched, trimmed middle blocks zeroed, trailing block untouched!
            assert_eq!(&after_trim[..native_lba_size], &big_w[..native_lba_size]);
            let trim_off = native_lba_size;
            let trim_end = trim_off + (trim_count as usize) * native_lba_size;
            assert!(
                after_trim[trim_off..trim_end].iter().all(|&b| b == 0),
                "trimmed blocks must read back zeroed"
            );
            if trim_end < transfer_bytes {
                assert_eq!(&after_trim[trim_end..], &big_w[trim_end..]);
            }
        }

        // Clean controller shutdown (DeleteIoSq -> DeleteIoCq -> CC.SHN -> CC.EN=0).
        drv.shutdown_controller();

        stop.store(true, Ordering::Release);
        let (flushes, prp_list_cmds, trim_cmds, sq_alive, cq_alive) =
            dev_thread.join().expect("mock controller thread");
        assert_eq!(flushes, 1);
        if expect_prp_list {
            assert_eq!(prp_list_cmds, 3); // 64K write + 64K read + 64K post-TRIM read
        }
        assert_eq!(trim_cmds, 1);
        assert!(!sq_alive);
        assert!(!cq_alive);

        let final_csts = CstsReg::new(u32::from_le_bytes(
            bar.0[REG_CSTS..REG_CSTS + 4].try_into().unwrap(),
        ));
        assert!(!final_csts.rdy());
        assert_eq!(final_csts.shst(), CstsReg::SHST_COMPLETE);
    }

    #[test]
    fn mock_mmio_nvme_512b_bringup_and_io_roundtrip() {
        run_mock_nvme_roundtrip(512, 256, 63);
    }

    #[test]
    fn mock_mmio_nvme_4096b_bringup_and_rmw_roundtrip() {
        run_mock_nvme_roundtrip(4096, 32, 3);
    }
}
