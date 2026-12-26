//! Unified kernel QSBR (Quiescent-State-Based Reclamation) engine (§6).
//!
//! A single epoch-reclamation engine safely frees retired L2 CSpace slabs,
//! tombstoned CDT nodes, and quarantined physical frames after every online
//! physical CPU has passed through a quiescent state (return-to-user or
//! scheduler context switch).
//!
//! # Reclamation Invariant
//!
//! 1. An item is unlinked from shared lock-free structures before calling
//!    [`QsbrEngine::retire`], which records `retire_epoch = global_epoch`.
//! 2. [`QsbrEngine::advance_epoch`] increments `global_epoch` and computes
//!    `safe_epoch = min(cpu_epoch[c] for c in online_cpus)`.
//! 3. Each physical core calls [`QsbrEngine::quiescent_state`] on every
//!    return-to-user or context switch, publishing `cpu_epoch[c] = global_epoch`.
//! 4. [`QsbrEngine::drain_reclaimable`] yields an item **if and only if**
//!    `item.retire_epoch < safe_epoch`, proving every online CPU has passed at
//!    least one quiescent state strictly after the item was unlinked.

use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicU64, Ordering, fence};

/// Resource deferred for reclamation once all online CPUs pass a quiescent state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetiredItem {
    /// Physical or kernel address of a retired L2 CSpace slab.
    CspaceL2Slab(u64),
    /// Arena index of a tombstoned Capability Derivation Tree (CDT) node.
    CdtNode(u32),
    /// Quarantined physical frame range awaiting TLB/IOTLB + reader quiescence.
    QuarantinedFrame { phys: u64, pages: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RetiredEntry {
    retire_epoch: u64,
    item: RetiredItem,
}

/// Unified kernel QSBR / Epoch Reclamation engine parameterized by maximum CPU count (`1..=64`).
pub struct QsbrEngine<const MAX_CPUS: usize> {
    global_epoch: AtomicU64,
    online_cpus: AtomicU64,
    cpu_epoch: [AtomicU64; MAX_CPUS],
    retired: VecDeque<RetiredEntry>,
}

impl<const MAX_CPUS: usize> QsbrEngine<MAX_CPUS> {
    const VALID_MAX_CPUS: () = assert!(
        MAX_CPUS > 0 && MAX_CPUS <= 64,
        "MAX_CPUS must be in 1..=64 to fit in the u64 online_cpus bitmask"
    );

    /// Creates a new QSBR engine starting at epoch 1 with no online CPUs.
    pub const fn new() -> Self {
        let () = Self::VALID_MAX_CPUS;
        Self {
            global_epoch: AtomicU64::new(1),
            online_cpus: AtomicU64::new(0),
            cpu_epoch: [const { AtomicU64::new(0) }; MAX_CPUS],
            retired: VecDeque::new(),
        }
    }

    /// Marks `cpu_id` as online and initializes its observed epoch to the current `global_epoch`.
    ///
    /// Storing `cpu_epoch[cpu_id]` before publishing the bit in `online_cpus` guarantees
    /// concurrent `safe_epoch` computations never observe a spurious `0` epoch for the new CPU.
    pub fn cpu_online(&self, cpu_id: usize) {
        assert!(cpu_id < MAX_CPUS, "cpu_id out of bounds");
        let epoch = self.global_epoch.load(Ordering::Acquire);
        self.cpu_epoch[cpu_id].store(epoch, Ordering::Release);
        self.online_cpus
            .fetch_or(1u64 << cpu_id, Ordering::AcqRel);
    }

    /// Marks `cpu_id` as offline so it no longer holds back `safe_epoch`.
    pub fn cpu_offline(&self, cpu_id: usize) {
        assert!(cpu_id < MAX_CPUS, "cpu_id out of bounds");
        self.online_cpus
            .fetch_and(!(1u64 << cpu_id), Ordering::AcqRel);
    }

    /// Records a quiescent state on `cpu_id` (invoked on return-to-user or context switch).
    ///
    /// Executes a `SeqCst` barrier to ensure all prior lock-free reader accesses on this CPU
    /// complete before advertising the new `cpu_epoch`.
    #[inline]
    pub fn quiescent_state(&self, cpu_id: usize) {
        assert!(cpu_id < MAX_CPUS, "cpu_id out of bounds");
        fence(Ordering::SeqCst);
        let epoch = self.global_epoch.load(Ordering::Acquire);
        self.cpu_epoch[cpu_id].store(epoch, Ordering::Release);
    }

    /// Returns the current global epoch counter.
    #[inline]
    pub fn global_epoch(&self) -> u64 {
        self.global_epoch.load(Ordering::Acquire)
    }

    /// Returns the bitmask of currently online CPUs.
    #[inline]
    pub fn online_cpu_mask(&self) -> u64 {
        self.online_cpus.load(Ordering::Acquire)
    }

    /// Returns the last quiescent epoch reported by `cpu_id`.
    #[inline]
    pub fn cpu_epoch(&self, cpu_id: usize) -> u64 {
        assert!(cpu_id < MAX_CPUS, "cpu_id out of bounds");
        self.cpu_epoch[cpu_id].load(Ordering::Acquire)
    }

    /// Computes `safe_epoch = min(cpu_epoch[c] for c in online_cpus)`.
    ///
    /// If no CPUs are currently online, returns the current `global_epoch`.
    pub fn safe_epoch(&self) -> u64 {
        let mut mask = self.online_cpus.load(Ordering::Acquire);
        if mask == 0 {
            return self.global_epoch.load(Ordering::Acquire);
        }
        let mut min_epoch = u64::MAX;
        while mask != 0 {
            let cpu = mask.trailing_zeros() as usize;
            let ep = self.cpu_epoch[cpu].load(Ordering::Acquire);
            if ep < min_epoch {
                min_epoch = ep;
            }
            mask &= mask - 1;
        }
        min_epoch
    }

    /// Bumps `global_epoch` and returns the newly computed `safe_epoch`.
    pub fn advance_epoch(&self) -> u64 {
        self.global_epoch.fetch_add(1, Ordering::SeqCst);
        self.safe_epoch()
    }

    /// Enqueues `item` for deferred reclamation stamped with the current `global_epoch`.
    ///
    /// Returns the `retire_epoch` assigned to `item`.
    pub fn retire(&mut self, item: RetiredItem) -> u64 {
        fence(Ordering::SeqCst);
        let retire_epoch = self.global_epoch.load(Ordering::Acquire);
        self.retired.push_back(RetiredEntry { retire_epoch, item });
        retire_epoch
    }

    /// Drains all retired items whose `retire_epoch < safe_epoch` in strict FIFO order,
    /// invoking `f` for each reclaimable item and returning the count reclaimed.
    pub fn drain_reclaimable(&mut self, mut f: impl FnMut(RetiredItem)) -> usize {
        let safe = self.safe_epoch();
        let mut reclaimed = 0usize;
        while let Some(front) = self.retired.front() {
            if front.retire_epoch < safe {
                let entry = self.retired.pop_front().unwrap();
                f(entry.item);
                reclaimed += 1;
            } else {
                // `retired` is monotonically ordered by `retire_epoch`, so no later entry is ready.
                break;
            }
        }
        reclaimed
    }

    /// Returns the number of items still quarantined awaiting reclamation.
    #[inline]
    pub fn pending_count(&self) -> usize {
        self.retired.len()
    }

    /// Returns `true` if no retired items are pending reclamation.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.retired.is_empty()
    }
}

impl<const MAX_CPUS: usize> Default for QsbrEngine<MAX_CPUS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn items_stay_quarantined_until_all_online_cpus_quiesce() {
        let mut qsbr: QsbrEngine<8> = QsbrEngine::new();
        qsbr.cpu_online(0);
        qsbr.cpu_online(1);
        qsbr.cpu_online(3);
        assert_eq!(qsbr.online_cpu_mask(), 0b1011);

        let ep1 = qsbr.retire(RetiredItem::CspaceL2Slab(0x1000_0000));
        let ep2 = qsbr.retire(RetiredItem::CdtNode(42));
        assert_eq!(ep1, 1);
        assert_eq!(ep2, 1);
        assert_eq!(qsbr.pending_count(), 2);

        // Before epoch advances, nothing can be reclaimed even after quiescent states.
        qsbr.quiescent_state(0);
        qsbr.quiescent_state(1);
        qsbr.quiescent_state(3);
        let mut drained = Vec::new();
        assert_eq!(qsbr.drain_reclaimable(|item| drained.push(item)), 0);
        assert!(drained.is_empty());

        // Advance epoch (1 -> 2): safe_epoch is still 1 until all online CPUs quiesce.
        assert_eq!(qsbr.advance_epoch(), 1);
        assert_eq!(qsbr.global_epoch(), 2);

        // CPU 0 and CPU 1 quiesce, but CPU 3 is still lagging at epoch 1.
        qsbr.quiescent_state(0);
        qsbr.quiescent_state(1);
        assert_eq!(qsbr.safe_epoch(), 1);
        assert_eq!(qsbr.drain_reclaimable(|item| drained.push(item)), 0);

        // Once CPU 3 passes a quiescent state, safe_epoch advances to 2 and items drain FIFO.
        qsbr.quiescent_state(3);
        assert_eq!(qsbr.safe_epoch(), 2);
        let count = qsbr.drain_reclaimable(|item| drained.push(item));
        assert_eq!(count, 2);
        assert_eq!(
            drained,
            vec![
                RetiredItem::CspaceL2Slab(0x1000_0000),
                RetiredItem::CdtNode(42),
            ]
        );
        assert!(qsbr.is_empty());
    }

    #[test]
    fn staggered_epochs_reclaim_in_strict_fifo_order() {
        let mut qsbr: QsbrEngine<4> = QsbrEngine::new();
        qsbr.cpu_online(0);
        qsbr.cpu_online(1);

        // Epoch 1 retirement.
        let frame_a = RetiredItem::QuarantinedFrame {
            phys: 0x4000_0000,
            pages: 4,
        };
        let slab_b = RetiredItem::CspaceL2Slab(0x4000_4000);
        qsbr.retire(frame_a);
        qsbr.retire(slab_b);

        // Advance to epoch 2 and retire another item in epoch 2.
        qsbr.advance_epoch();
        let node_c = RetiredItem::CdtNode(7);
        assert_eq!(qsbr.retire(node_c), 2);

        // Advance to epoch 3, but CPUs first report quiescent states at epoch 2?
        // Simulate CPUs quiescing at epoch 2 before advancing to 3:
        qsbr.quiescent_state(0);
        qsbr.quiescent_state(1);
        assert_eq!(qsbr.safe_epoch(), 2);

        // Only epoch-1 items (< 2) should reclaim; epoch-2 item must stay quarantined!
        let mut batch1 = Vec::new();
        assert_eq!(qsbr.drain_reclaimable(|item| batch1.push(item)), 2);
        assert_eq!(batch1, vec![frame_a, slab_b]);
        assert_eq!(qsbr.pending_count(), 1);

        // Advance to epoch 3; only CPU 0 quiesces -> node_c still held.
        qsbr.advance_epoch();
        qsbr.quiescent_state(0);
        let mut batch2 = Vec::new();
        assert_eq!(qsbr.drain_reclaimable(|item| batch2.push(item)), 0);

        // CPU 1 quiesces -> safe_epoch == 3 -> node_c reclaims.
        qsbr.quiescent_state(1);
        assert_eq!(qsbr.drain_reclaimable(|item| batch2.push(item)), 1);
        assert_eq!(batch2, vec![node_c]);
        assert!(qsbr.is_empty());
    }

    #[test]
    fn cpu_offline_unblocks_safe_epoch() {
        let mut qsbr: QsbrEngine<4> = QsbrEngine::new();
        qsbr.cpu_online(0);
        qsbr.cpu_online(2);

        let item = RetiredItem::QuarantinedFrame {
            phys: 0x8000_0000,
            pages: 1,
        };
        qsbr.retire(item);
        qsbr.advance_epoch();
        qsbr.quiescent_state(0);
        assert_eq!(qsbr.safe_epoch(), 1);

        // Taking lagging CPU 2 offline unblocks safe_epoch immediately.
        qsbr.cpu_offline(2);
        assert_eq!(qsbr.safe_epoch(), 2);

        let mut reclaimed = Vec::new();
        assert_eq!(qsbr.drain_reclaimable(|it| reclaimed.push(it)), 1);
        assert_eq!(reclaimed, vec![item]);
    }
}
