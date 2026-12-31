//! Split Virtqueue ring data structures, architecture DMA memory barriers, and
//! [`SplitVirtqueue`] descriptor/avail/used ring driver (VirtIO 1.2 §2.7).

use core::hint::spin_loop;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};

use cairn_abi::errno;
use cairn_rt::{enter_flags, ring_enter};

use crate::pci::VirtioPciTransport;

/// Default split virtqueue ring depth used by Cairn VirtIO drivers.
pub const DEFAULT_QUEUE_SIZE: usize = 16;

/// Descriptor continues via the `next` field (`VIRTQ_DESC_F_NEXT`).
pub const VIRTQ_DESC_F_NEXT: u16 = 1 << 0;
/// Buffer is device-writable rather than device-readable (`VIRTQ_DESC_F_WRITE`).
pub const VIRTQ_DESC_F_WRITE: u16 = 1 << 1;
/// Buffer contains a list of indirect buffer descriptors (`VIRTQ_DESC_F_INDIRECT`).
pub const VIRTQ_DESC_F_INDIRECT: u16 = 1 << 2;
/// Suppresses device-to-driver used-buffer interrupts (`VIRTQ_AVAIL_F_NO_INTERRUPT`, VirtIO 1.2 §2.7.6).
pub const VIRTQ_AVAIL_F_NO_INTERRUPT: u16 = 1 << 0;

/// Maximum poll iterations before timing out a synchronous virtqueue request.
pub const MAX_IO_SPINS: usize = 10_000_000;
/// Number of poll spins between cooperative scheduler yields.
pub const YIELD_EVERY_SPINS: usize = 100_000;

/// Orders prior DMA buffer/descriptor stores before subsequent ring-index or MMIO writes.
#[inline(always)]
pub fn dma_wmb() {
    compiler_fence(Ordering::Release);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb oshst", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("fence ow, ow", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("sfence", options(nostack, preserves_flags));
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )))]
    core::sync::atomic::fence(Ordering::Release);
}

/// Orders prior used-ring index reads before subsequent descriptor/buffer reads.
#[inline(always)]
pub fn dma_rmb() {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb oshld", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("fence ir, ir", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("lfence", options(nostack, preserves_flags));
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )))]
    core::sync::atomic::fence(Ordering::Acquire);
    compiler_fence(Ordering::Acquire);
}

/// Full system memory and MMIO barrier for DMA ring updates and VirtIO register transitions.
#[inline(always)]
pub fn dma_mb() {
    compiler_fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("fence iorw, iorw", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mfence", options(nostack, preserves_flags));
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )))]
    core::sync::atomic::fence(Ordering::SeqCst);
    compiler_fence(Ordering::SeqCst);
}

/// Split Virtqueue Descriptor Table entry (VirtIO 1.2 §2.7.5).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtqDesc {
    /// Guest-physical or IOMMU-mapped IOVA of the buffer.
    pub addr: u64,
    /// Buffer length in bytes.
    pub len: u32,
    /// Descriptor flags (`VIRTQ_DESC_F_*`).
    pub flags: u16,
    /// Next descriptor index if [`VIRTQ_DESC_F_NEXT`] is set.
    pub next: u16,
}

/// Split Virtqueue Available Ring (driver-to-device, VirtIO 1.2 §2.7.6).
#[repr(C)]
pub struct VirtqAvail<const N: usize = DEFAULT_QUEUE_SIZE> {
    pub flags: u16,
    pub idx: u16,
    pub ring: [u16; N],
    pub used_event: u16,
}

/// Split Virtqueue Used Ring element (VirtIO 1.2 §2.7.8).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtqUsedElem {
    /// Index of the start of the used descriptor chain.
    pub id: u32,
    /// Total number of bytes written into the descriptor chain by the device.
    pub len: u32,
}

/// Split Virtqueue Used Ring (device-to-driver, VirtIO 1.2 §2.7.8).
#[repr(C)]
pub struct VirtqUsed<const N: usize = DEFAULT_QUEUE_SIZE> {
    pub flags: u16,
    pub idx: u16,
    pub ring: [VirtqUsedElem; N],
    pub avail_event: u16,
}

const _: () = {
    assert!(size_of::<VirtqDesc>() == 16);
    assert!(size_of::<VirtqAvail<DEFAULT_QUEUE_SIZE>>() == 38);
    assert!(offset_of!(VirtqAvail<DEFAULT_QUEUE_SIZE>, idx) == 2);
    assert!(offset_of!(VirtqAvail<DEFAULT_QUEUE_SIZE>, ring) == 4);
    assert!(size_of::<VirtqUsedElem>() == 8);
    assert!(size_of::<VirtqUsed<DEFAULT_QUEUE_SIZE>>() == 136);
    assert!(offset_of!(VirtqUsed<DEFAULT_QUEUE_SIZE>, idx) == 2);
    assert!(offset_of!(VirtqUsed<DEFAULT_QUEUE_SIZE>, ring) == 4);
    assert!(offset_of!(VirtqUsed<DEFAULT_QUEUE_SIZE>, avail_event) == 132);
};

/// Single split Virtqueue ring driver managing descriptor submission, doorbell
/// notification, and used-ring completion polling.
pub struct SplitVirtqueue<const N: usize = DEFAULT_QUEUE_SIZE> {
    queue_idx: u16,
    desc: *mut VirtqDesc,
    avail: *mut VirtqAvail<N>,
    used: *const VirtqUsed<N>,
    notify_addr: *mut u16,
    next_avail_idx: u16,
    last_used_idx: u16,
}

impl<const N: usize> SplitVirtqueue<N> {
    /// Constructs a [`SplitVirtqueue`] from raw ring pointers and a doorbell address.
    ///
    /// # Safety
    /// All pointers must remain valid, properly aligned, and exclusively controlled
    /// by this queue (and the VirtIO device) for the lifetime of the queue.
    #[inline]
    pub const unsafe fn from_raw(
        queue_idx: u16,
        desc: *mut VirtqDesc,
        avail: *mut VirtqAvail<N>,
        used: *const VirtqUsed<N>,
        notify_addr: *mut u16,
    ) -> Self {
        Self {
            queue_idx,
            desc,
            avail,
            used,
            notify_addr,
            next_avail_idx: 0,
            last_used_idx: 0,
        }
    }

    /// Programs VirtIO common-cfg queue registers (`desc`, `driver`, `device` IOVAs and
    /// `queue_enable = 1`) for `queue_idx` using byte offsets within `transport`'s DMA region.
    ///
    /// # Safety
    /// `desc_off`, `avail_off`, and `used_off` must lie within `transport.dma_len()`,
    /// be non-overlapping, and satisfy VirtIO split virtqueue alignment requirements
    /// (desc: 16, avail: 2, used: 4).
    pub unsafe fn setup(
        transport: &VirtioPciTransport,
        queue_idx: u16,
        desc_off: usize,
        avail_off: usize,
        used_off: usize,
    ) -> Result<Self, i64> {
        if N == 0 || N > (u16::MAX as usize) {
            return Err(errno::ERR_INVAL);
        }
        let dma_len = transport.dma_len() as usize;
        if desc_off.saturating_add(N * size_of::<VirtqDesc>()) > dma_len
            || avail_off.saturating_add(size_of::<VirtqAvail<N>>()) > dma_len
            || used_off.saturating_add(size_of::<VirtqUsed<N>>()) > dma_len
        {
            return Err(errno::ERR_INVAL);
        }

        let dma_iova = transport.dma_iova();
        let notify_addr = unsafe {
            transport.configure_queue(
                queue_idx,
                N as u16,
                dma_iova + desc_off as u64,
                dma_iova + avail_off as u64,
                dma_iova + used_off as u64,
            )?
        };

        let dma_va = transport.dma_va();
        let avail_ptr = unsafe { dma_va.add(avail_off) as *mut VirtqAvail<N> };
        // Suppress used-buffer interrupts by default so polling-mode VirtIO drivers do not
        // assert shared legacy PCI INTx lines; interrupt-driven drivers opt in explicitly via
        // `set_interrupts_enabled(true)`.
        unsafe {
            ptr::write_volatile(
                ptr::addr_of_mut!((*avail_ptr).flags),
                VIRTQ_AVAIL_F_NO_INTERRUPT,
            );
        }
        dma_wmb();
        Ok(unsafe {
            Self::from_raw(
                queue_idx,
                dma_va.add(desc_off) as *mut VirtqDesc,
                avail_ptr,
                dma_va.add(used_off) as *const VirtqUsed<N>,
                notify_addr,
            )
        })
    }

    /// Returns the VirtIO queue index.
    #[inline]
    pub const fn queue_idx(&self) -> u16 {
        self.queue_idx
    }

    /// Returns the next driver available ring index (`avail.idx`).
    #[inline]
    pub const fn next_avail_idx(&self) -> u16 {
        self.next_avail_idx
    }

    /// Returns the last consumed used ring index.
    #[inline]
    pub const fn last_used_idx(&self) -> u16 {
        self.last_used_idx
    }

    /// Sets the initial available index (useful in unit tests with pre-populated rings).
    #[inline]
    pub fn set_next_avail_idx(&mut self, idx: u16) {
        self.next_avail_idx = idx;
    }

    /// Enables or suppresses VirtIO device-to-driver interrupts (`VIRTQ_AVAIL_F_NO_INTERRUPT`).
    ///
    /// # Safety
    /// `self.avail` must point to a valid mapped available ring.
    #[inline]
    pub unsafe fn set_interrupts_enabled(&self, enabled: bool) {
        let flags = if enabled { 0 } else { VIRTQ_AVAIL_F_NO_INTERRUPT };
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*self.avail).flags), flags);
        }
        dma_mb();
    }

    /// Returns `true` if the device has published at least one unconsumed used-ring entry
    /// (without consuming it — suitable for Dekker re-checks after re-enabling interrupts).
    ///
    /// # Safety
    /// `self.used` must point to a valid mapped used ring.
    #[inline]
    pub unsafe fn has_used(&self) -> bool {
        dma_rmb();
        let used_idx = unsafe { ptr::read_volatile(ptr::addr_of!((*self.used).idx)) };
        used_idx != self.last_used_idx
    }

    /// Writes a single descriptor at table index `idx`.
    ///
    /// # Safety
    /// `idx` must be `< N` and not currently owned by the device.
    #[inline]
    pub unsafe fn write_desc(&self, idx: u16, desc: VirtqDesc) {
        debug_assert!((idx as usize) < N);
        unsafe {
            ptr::write_volatile(self.desc.add(idx as usize), desc);
        }
    }

    /// Writes a contiguous descriptor chain starting at `head` from `(iova, len, flags)` tuples.
    ///
    /// Automatically links each descriptor to `i + 1` with [`VIRTQ_DESC_F_NEXT`] and
    /// terminates the final descriptor with `next = 0` and `VIRTQ_DESC_F_NEXT` cleared.
    ///
    /// # Safety
    /// `head as usize + entries.len() <= N`, `entries` must be non-empty, and the target
    /// descriptors must not currently be owned by the device.
    pub unsafe fn write_chain(&self, head: u16, entries: &[(u64, u32, u16)]) {
        debug_assert!(!entries.is_empty());
        debug_assert!((head as usize) + entries.len() <= N);
        let last = entries.len() - 1;
        for (i, &(addr, len, base_flags)) in entries.iter().enumerate() {
            let idx = head + i as u16;
            let (flags, next) = if i < last {
                (base_flags | VIRTQ_DESC_F_NEXT, idx + 1)
            } else {
                (base_flags & !VIRTQ_DESC_F_NEXT, 0)
            };
            unsafe {
                self.write_desc(
                    idx,
                    VirtqDesc {
                        addr,
                        len,
                        flags,
                        next,
                    },
                );
            }
        }
    }

    /// Writes `desc_head` into the next available ring slot and advances `next_avail_idx`
    /// without publishing `avail.idx` to the device yet. Follow with [`Self::commit_avail`].
    ///
    /// # Safety
    /// The ring must have capacity and `desc_head` must reference a valid descriptor chain.
    #[inline]
    pub unsafe fn push_avail_staged(&mut self, desc_head: u16) {
        let slot = (self.next_avail_idx as usize) % N;
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*self.avail).ring[slot]), desc_head);
        }
        self.next_avail_idx = self.next_avail_idx.wrapping_add(1);
    }

    /// Publishes all staged available ring entries by issuing a DMA write barrier and
    /// updating `avail.idx`.
    ///
    /// # Safety
    /// Must only be called after populating the descriptors referenced by staged entries.
    #[inline]
    pub unsafe fn commit_avail(&self) {
        dma_wmb();
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*self.avail).idx), self.next_avail_idx);
        }
        dma_mb();
    }

    /// Posts `desc_head` into the available ring and immediately publishes `avail.idx`.
    ///
    /// # Safety
    /// `desc_head` must point to an initialized descriptor chain not owned by the device.
    #[inline]
    pub unsafe fn push_avail(&mut self, desc_head: u16) {
        unsafe {
            self.push_avail_staged(desc_head);
            self.commit_avail();
        }
    }

    /// Rings the VirtIO doorbell for this queue.
    ///
    /// # Safety
    /// `notify_addr` must point to the mapped VirtIO-PCI notify register for this queue.
    #[inline]
    pub unsafe fn notify(&self) {
        unsafe {
            ptr::write_volatile(self.notify_addr, self.queue_idx);
        }
        dma_mb();
    }

    /// Posts `desc_head` into the available ring, publishes `avail.idx`, and rings the doorbell.
    ///
    /// # Safety
    /// `desc_head` must point to an initialized descriptor chain not owned by the device.
    #[inline]
    pub unsafe fn submit(&mut self, desc_head: u16) {
        unsafe {
            self.push_avail(desc_head);
            self.notify();
        }
    }

    /// Non-blocking check for the next completed descriptor in the used ring.
    ///
    /// Returns `Some(VirtqUsedElem)` and advances `last_used_idx` by 1 if the device has
    /// completed at least one descriptor; otherwise returns `None`.
    ///
    /// # Safety
    /// `used` must point to the device-updated used ring in DMA memory.
    #[inline]
    pub unsafe fn poll_used(&mut self) -> Option<VirtqUsedElem> {
        let cur_used = unsafe { ptr::read_volatile(ptr::addr_of!((*self.used).idx)) };
        if cur_used == self.last_used_idx {
            return None;
        }
        dma_rmb();
        let slot = (self.last_used_idx as usize) % N;
        let elem = unsafe { ptr::read_volatile(ptr::addr_of!((*self.used).ring[slot])) };
        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        Some(elem)
    }

    /// Spins (periodically yielding) until a used-ring completion arrives or [`MAX_IO_SPINS`]
    /// elapses, returning the completed [`VirtqUsedElem`].
    ///
    /// # Safety
    /// A request must have been submitted to the device on this queue.
    pub unsafe fn wait_used(&mut self) -> Result<VirtqUsedElem, i64> {
        for spin in 0..MAX_IO_SPINS {
            if let Some(elem) = unsafe { self.poll_used() } {
                return Ok(elem);
            }
            if (spin + 1) % YIELD_EVERY_SPINS == 0 {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            } else {
                spin_loop();
            }
        }
        Err(errno::ERR_TIMEOUT)
    }

    /// Submits `desc_head`, rings the doorbell, and waits for completion.
    ///
    /// # Safety
    /// `desc_head` must point to an initialized descriptor chain not owned by the device.
    #[inline]
    pub unsafe fn submit_and_wait(&mut self, desc_head: u16) -> Result<VirtqUsedElem, i64> {
        unsafe {
            self.submit(desc_head);
            self.wait_used()
        }
    }
}
