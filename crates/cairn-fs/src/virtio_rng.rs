//! Userspace VirtIO-PCI 1.0 modern hardware entropy driver (`VirtioRngDriver`)
//! and [`EntropySource`] abstraction.
//!
//! Uses [`cairn_virtio`] for PCIe discovery, BAR mapping, native hardware IOMMU DMA
//! isolation, and split virtqueue management to obtain hardware randomness over
//! `virtio-rng-pci` request virtqueue 0.

use core::ptr;

use cairn_abi::errno;
use cairn_rt::SystemRing;
use cairn_virtio::{
    DEFAULT_QUEUE_SIZE, DeviceCfgMode, ProbeConfig, SplitVirtqueue, VIRTQ_DESC_F_WRITE,
    VIRTIO_DEV_RNG_MODERN, VIRTIO_DEV_RNG_TRANSITIONAL, VirtioPciTransport, VirtqDesc,
    count_virtio_pci_devices, dma_rmb,
};

/// Default non-identity IOVA used for VirtIO-RNG DMA mappings.
pub const DEFAULT_DMA_IOVA: u64 = 0x0000_0000_2400_0000;

/// Size in bytes of the 2-page contiguous DMA buffer required by [`VirtioRngDriver`].
pub const DMA_LEN: u64 = 8192;

/// Virtual address stride per PCI BAR slot mapped via `OP_PCI_BAR_MAP`.
pub const BAR_MAP_STRIDE: u64 = cairn_virtio::BAR_MAP_STRIDE;

/// Maximum bytes requested per single VirtIO-RNG virtqueue submission (1 page).
pub const MAX_CHUNK_LEN: usize = 4096;

// Split virtqueue parameters and 2-page DMA layout offsets:
// Page 0 (0x0000..0x0FFF): requestq (virtqueue 0) descriptor/avail/used rings.
// Page 1 (0x1000..0x1FFF): 4 KiB device-writable entropy staging buffer.
const QUEUE_SIZE: usize = DEFAULT_QUEUE_SIZE;
const DESC_OFF: usize = 0x0000;
const AVAIL_OFF: usize = 0x0200;
const USED_OFF: usize = 0x0400;
const ENTROPY_BUF_OFF: usize = 0x1000;

/// Hardware or software random byte generator abstraction.
pub trait EntropySource {
    /// Fills `dst` with random bytes, returning the number of bytes written.
    fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64>;

    /// Reads 8 random bytes as a little-endian `u64`.
    fn next_u64(&mut self) -> Result<u64, i64> {
        let mut buf = [0u8; 8];
        let n = self.fill_bytes(&mut buf)?;
        if n < buf.len() {
            return Err(errno::ERR_INVAL);
        }
        Ok(u64::from_le_bytes(buf))
    }
}

/// Deterministic SplitMix64 entropy mixer / PRNG implementing [`EntropySource`].
///
/// Suitable for reproducible host unit tests and fast userspace stream
/// expansion after seeding from hardware entropy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Initializes a new SplitMix64 mixer from `seed`.
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advances the generator and returns the next 64-bit mixed value.
    #[inline]
    pub fn next_word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Mixes an additional 64-bit hardware entropy word into the state.
    #[inline]
    pub fn mix(&mut self, entropy: u64) {
        self.state ^= entropy;
        let _ = self.next_word();
    }
}

impl EntropySource for SplitMix64 {
    fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        let mut off = 0usize;
        while off < dst.len() {
            let word = self.next_word().to_le_bytes();
            let take = (dst.len() - off).min(word.len());
            dst[off..off + take].copy_from_slice(&word[..take]);
            off += take;
        }
        Ok(dst.len())
    }
}

/// Userspace VirtIO-PCI 1.0 modern entropy device driver (`virtio-rng-pci`)
/// with hardware IOMMU DMA isolation.
pub struct VirtioRngDriver {
    transport: VirtioPciTransport,
    queue: SplitVirtqueue<QUEUE_SIZE>,
}

impl VirtioRngDriver {
    /// Counts the number of VirtIO entropy PCIe devices (`0x1AF4:0x1005` or
    /// `0x1AF4:0x1044`) discovered across PCIe device indices `0..32`.
    pub fn count_rng_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
        count_virtio_pci_devices(
            sys,
            next_ud,
            VIRTIO_DEV_RNG_TRANSITIONAL,
            VIRTIO_DEV_RNG_MODERN,
        )
    }

    /// Discovers the first `virtio-rng-pci` device (ordinal `0`), maps its modern
    /// PCIe BARs, attaches a native hardware `IommuDomain`, maps 8 KiB of DMA memory
    /// (`dma_user_va` -> `dma_iova`), and initializes request virtqueue 0.
    pub fn probe_and_init(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        Self::probe_nth(sys, next_ud, 0, bar_map_base_va, dma_user_va, dma_iova)
    }

    /// Discovers the `rng_ordinal`-th `virtio-rng-pci` device, maps its modern
    /// PCIe BARs, attaches a native hardware `IommuDomain`, maps 8 KiB of DMA memory
    /// (`dma_user_va` -> `dma_iova`), and initializes request virtqueue 0.
    pub fn probe_nth(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        rng_ordinal: usize,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        let transport = VirtioPciTransport::probe_and_attach(
            sys,
            next_ud,
            ProbeConfig {
                transitional_id: VIRTIO_DEV_RNG_TRANSITIONAL,
                modern_id: VIRTIO_DEV_RNG_MODERN,
                ordinal: rng_ordinal,
                bar_map_base_va,
                dma_user_va,
                dma_iova,
                dma_len: DMA_LEN,
                device_cfg: DeviceCfgMode::None,
                require_hw_iommu: true,
            },
        )?;

        let queue = match unsafe { Self::init_device(&transport) } {
            Ok(q) => q,
            Err(err) => {
                transport.abort_and_unmap(sys, next_ud);
                return Err(err);
            }
        };

        Ok(Self { transport, queue })
    }

    unsafe fn init_device(
        transport: &VirtioPciTransport,
    ) -> Result<SplitVirtqueue<QUEUE_SIZE>, i64> {
        let _ = unsafe { transport.negotiate_features(0, 0)? };
        let queue = unsafe { transport.setup_queue(0, DESC_OFF, AVAIL_OFF, USED_OFF)? };
        unsafe { transport.set_driver_ok() };
        Ok(queue)
    }

    /// Submits a single device-writable entropy request of `req_len` bytes (`1..=MAX_CHUNK_LEN`),
    /// polls the used ring, and returns the actual byte count written by the device.
    unsafe fn request_chunk(&mut self, req_len: usize) -> Result<usize, i64> {
        unsafe {
            self.queue.write_desc(
                0,
                VirtqDesc {
                    addr: self.transport.dma_iova() + ENTROPY_BUF_OFF as u64,
                    len: req_len as u32,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                },
            );
            let elem = self.queue.submit_and_wait(0)?;
            let written = (elem.len as usize).min(req_len);
            if written == 0 {
                return Err(errno::ERR_INVAL);
            }
            Ok(written)
        }
    }

    /// Fills `dst` with hardware entropy bytes from the `virtio-rng-pci` device.
    ///
    /// Automatically chunks requests larger than [`MAX_CHUNK_LEN`] and handles
    /// partial device completions until all bytes of `dst` are filled.
    pub fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        let mut filled = 0usize;
        while filled < dst.len() {
            let want = (dst.len() - filled).min(MAX_CHUNK_LEN);
            let got = unsafe { self.request_chunk(want)? };
            unsafe {
                dma_rmb();
                let src_ptr = self.transport.dma_va().add(ENTROPY_BUF_OFF);
                for i in 0..got {
                    dst[filled + i] = ptr::read_volatile(src_ptr.add(i));
                }
            }
            filled += got;
        }
        Ok(filled)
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

    /// Resets the VirtIO device (`device_status = 0`) and unmaps its DMA region from the IOMMU.
    pub fn shutdown_and_unmap(
        self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        self.transport.shutdown_and_unmap(sys, next_ud)
    }
}

impl EntropySource for VirtioRngDriver {
    #[inline]
    fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        VirtioRngDriver::fill_bytes(self, dst)
    }
}

#[cfg(test)]
mod tests {
    use core::hint::spin_loop;
    use core::sync::atomic::{Ordering, fence};
    use std::boxed::Box;
    use std::thread;
    use std::vec;

    use cairn_abi::iommu_kind;
    use cairn_rt::CapId;
    use cairn_virtio::{VirtqAvail, VirtqUsed, VirtqUsedElem, is_virtio_device_identity};

    use super::*;

    #[repr(align(4096))]
    struct AlignedDma([u8; DMA_LEN as usize]);

    fn make_test_driver(dma: &mut AlignedDma, notify: &mut u16) -> VirtioRngDriver {
        let base = dma.0.as_mut_ptr();
        let transport = unsafe {
            VirtioPciTransport::from_raw(
                0,
                CapId(1),
                iommu_kind::ARM_SMMUV3,
                ptr::null_mut(),
                notify as *mut u16 as *mut u8,
                0,
                None,
                None,
                base,
                DEFAULT_DMA_IOVA,
                DMA_LEN,
            )
        };
        let queue = unsafe {
            SplitVirtqueue::from_raw(
                0,
                base.add(DESC_OFF) as *mut VirtqDesc,
                base.add(AVAIL_OFF) as *mut VirtqAvail<QUEUE_SIZE>,
                base.add(USED_OFF) as *const VirtqUsed<QUEUE_SIZE>,
                notify as *mut u16,
            )
        };
        VirtioRngDriver { transport, queue }
    }

    #[test]
    fn virtio_rng_identity_matching() {
        let is_rng = |id| {
            is_virtio_device_identity(id, VIRTIO_DEV_RNG_TRANSITIONAL, VIRTIO_DEV_RNG_MODERN)
        };
        assert!(is_rng(0x1AF4_1005));
        assert!(is_rng(0x1AF4_1044));
        assert!(!is_rng(0x1AF4_1001));
        assert!(!is_rng(0x1AF4_1042));
        assert!(!is_rng(0x8086_1005));
        assert!(!is_rng(0));
    }

    #[test]
    fn splitmix64_entropy_source_behaviour() {
        let mut a = SplitMix64::new(0xDEAD_BEEF_CAFE_BABE);
        let mut b = SplitMix64::new(0xDEAD_BEEF_CAFE_BABE);
        let mut c = SplitMix64::new(0x1234_5678_9ABC_DEF0);

        let mut buf_a = [0u8; 37];
        let mut buf_b = [0u8; 37];
        let mut buf_c = [0u8; 37];
        assert_eq!(a.fill_bytes(&mut buf_a), Ok(37));
        assert_eq!(b.fill_bytes(&mut buf_b), Ok(37));
        assert_eq!(c.fill_bytes(&mut buf_c), Ok(37));
        assert_eq!(buf_a, buf_b);
        assert_ne!(buf_a, buf_c);
        assert_eq!(a.fill_bytes(&mut []), Ok(0));

        // Verify next_u64 matches fill_bytes little-endian framing.
        let mut d1 = SplitMix64::new(42);
        let mut d2 = SplitMix64::new(42);
        let word = d1.next_u64().expect("next_u64");
        let mut raw = [0u8; 8];
        assert_eq!(d2.fill_bytes(&mut raw), Ok(8));
        assert_eq!(word, u64::from_le_bytes(raw));

        // Mixing extra entropy diverges the stream.
        d1.mix(0x55AA_55AA_55AA_55AA);
        assert_ne!(d1.next_u64().unwrap(), d2.next_u64().unwrap());
    }

    #[test]
    fn virtio_rng_fill_bytes_single_partial_and_multi_chunk() {
        let mut dma = Box::new(AlignedDma([0u8; DMA_LEN as usize]));
        let mut notify = 0xFFFFu16;
        let dma_addr = dma.0.as_mut_ptr() as usize;

        // Device thread handles 4 requests:
        // 1) 32-byte fill -> completes full 32 bytes.
        // 2..4) 5000-byte fill -> returns 1000 (short), then 3096 (short), then 904 (final).
        let dev_thread = thread::spawn(move || {
            let base = dma_addr as *mut u8;
            let avail = unsafe { base.add(AVAIL_OFF) as *const VirtqAvail<QUEUE_SIZE> };
            let used = unsafe { base.add(USED_OFF) as *mut VirtqUsed<QUEUE_SIZE> };
            let descs = unsafe { base.add(DESC_OFF) as *const VirtqDesc };

            let mut dev_prng = SplitMix64::new(0xCA1A_0000_0000_0001);
            let plan: &[(usize, usize)] = &[
                (32, 32),
                (MAX_CHUNK_LEN, 1000),
                (4000, 3096),
                (904, 904),
            ];

            for (step, &(expected_req_len, reply_len)) in plan.iter().enumerate() {
                let target_avail = (step + 1) as u16;
                for _ in 0..10_000_000 {
                    fence(Ordering::Acquire);
                    if unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) } == target_avail {
                        break;
                    }
                    spin_loop();
                }

                unsafe {
                    let d0 = ptr::read_volatile(descs.add(0));
                    assert_eq!(d0.addr, DEFAULT_DMA_IOVA + ENTROPY_BUF_OFF as u64);
                    assert_eq!(d0.len, expected_req_len as u32);
                    assert_eq!(d0.flags, VIRTQ_DESC_F_WRITE);
                    assert_eq!(d0.next, 0);

                    let mut bytes = vec![0u8; reply_len];
                    dev_prng.fill_bytes(&mut bytes).unwrap();
                    let dst_ptr = base.add(ENTROPY_BUF_OFF);
                    for (i, &b) in bytes.iter().enumerate() {
                        ptr::write_volatile(dst_ptr.add(i), b);
                    }

                    let used_slot = step % QUEUE_SIZE;
                    ptr::write_volatile(
                        ptr::addr_of_mut!((*used).ring[used_slot]),
                        VirtqUsedElem {
                            id: 0,
                            len: reply_len as u32,
                        },
                    );
                    fence(Ordering::SeqCst);
                    ptr::write_volatile(ptr::addr_of_mut!((*used).idx), target_avail);
                    fence(Ordering::SeqCst);
                }
            }
        });

        let mut drv = make_test_driver(&mut dma, &mut notify);
        assert_eq!(drv.fill_bytes(&mut []), Ok(0));
        assert_eq!(drv.queue.next_avail_idx(), 0);

        let mut expected_prng = SplitMix64::new(0xCA1A_0000_0000_0001);

        let mut small = [0u8; 32];
        let src: &mut dyn EntropySource = &mut drv;
        assert_eq!(src.fill_bytes(&mut small), Ok(32));
        let mut expected_small = [0u8; 32];
        expected_prng.fill_bytes(&mut expected_small).unwrap();
        assert_eq!(small, expected_small);

        let mut big = vec![0u8; 5000];
        assert_eq!(src.fill_bytes(&mut big), Ok(5000));
        let mut expected_big = vec![0u8; 5000];
        expected_prng.fill_bytes(&mut expected_big[0..1000]).unwrap();
        expected_prng.fill_bytes(&mut expected_big[1000..4096]).unwrap();
        expected_prng.fill_bytes(&mut expected_big[4096..5000]).unwrap();
        assert_eq!(big, expected_big);

        dev_thread
            .join()
            .expect("mock virtio-rng device thread failed");
        assert_eq!(notify, 0);
    }
}
