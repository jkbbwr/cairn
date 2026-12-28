//! Bounded graceful DMA drain manager (§6).
//!
//! When a capability backing an IOMMU-mapped DMA region is revoked, the kernel
//! notifies the owning driver domain (`cqe_flags::REVOKED`) and grants a bounded
//! graceful drain window ([`DEFAULT_DMA_DRAIN_WINDOW_NS`] = 5 ms) for the driver
//! to quiesce hardware queues and reply with `OP_DMA_DRAIN_CONFIRM`.
//!
//! - If the driver confirms before the deadline, [`DmaDrainManager::confirm_drain`]
//!   returns the entry immediately so the caller can unmap, synchronize IOTLB,
//!   and QSBR-retire the physical frames cleanly.
//! - If the deadline expires without confirmation, [`DmaDrainManager::poll_expired`]
//!   yields the overdue entries so the caller forcibly unmaps the IOMMU region,
//!   runs IOTLB sync (+ optional PCIe FLR), and QSBR-quarantines the frames.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use cairn_abi::errno;

/// Default bounded graceful DMA drain window: 5 milliseconds (5,000,000 ns).
pub const DEFAULT_DMA_DRAIN_WINDOW_NS: u64 = 5_000_000;

/// Pending DMA region awaiting graceful driver drain confirmation or timeout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmaDrainEntry {
    pub drain_id: u64,
    pub iommu_domain_id: u32,
    pub driver_domain_id: u32,
    pub iova: u64,
    pub phys_pages: Vec<u64>,
    pub deadline_ns: u64,
    pub confirmed: bool,
}

/// Resolution outcome for a pending DMA drain entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrainAction {
    /// Driver acknowledged quiescence within the drain window.
    CompleteGraceful(DmaDrainEntry),
    /// Drain window expired; caller must forcibly unmap, sync IOTLB, and quarantine frames.
    ForceUnmapTimeout(DmaDrainEntry),
}

/// Manages active bounded graceful DMA drain operations across IOMMU domains.
#[derive(Clone, Debug)]
pub struct DmaDrainManager {
    entries: BTreeMap<u64, DmaDrainEntry>,
    next_drain_id: u64,
}

impl DmaDrainManager {
    /// Creates an empty DMA drain manager.
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            next_drain_id: 1,
        }
    }

    fn alloc_drain_id(&mut self) -> u64 {
        loop {
            let candidate = self.next_drain_id;
            self.next_drain_id = self.next_drain_id.wrapping_add(1);
            if self.next_drain_id == 0 {
                self.next_drain_id = 1;
            }
            if !self.entries.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    /// Starts a bounded graceful DMA drain for a revoked IOMMU mapping.
    ///
    /// Returns the monotonic non-zero `drain_id` delivered to `driver_domain_id`
    /// alongside the `cqe_flags::REVOKED` notification.
    pub fn begin_drain(
        &mut self,
        iommu_domain_id: u32,
        driver_domain_id: u32,
        iova: u64,
        phys_pages: Vec<u64>,
        now_ns: u64,
        window_ns: u64,
    ) -> u64 {
        let drain_id = self.alloc_drain_id();
        let entry = DmaDrainEntry {
            drain_id,
            iommu_domain_id,
            driver_domain_id,
            iova,
            phys_pages,
            deadline_ns: now_ns.saturating_add(window_ns),
            confirmed: false,
        };
        self.entries.insert(drain_id, entry);
        drain_id
    }

    /// Handles `OP_DMA_DRAIN_CONFIRM` from `driver_domain_id` for `drain_id`.
    ///
    /// Validates driver ownership and removes the entry on success with
    /// `confirmed = true`, returning it so the caller can immediately perform
    /// IOMMU unmap, IOTLB sync, and QSBR frame retirement.
    ///
    /// Errors:
    /// - [`errno::ERR_INVAL`]: `drain_id` is unknown or already completed/expired.
    /// - [`errno::ERR_PERM`]: `driver_domain_id` does not own this drain entry.
    pub fn confirm_drain(
        &mut self,
        driver_domain_id: u32,
        drain_id: u64,
    ) -> Result<DmaDrainEntry, i64> {
        let existing = self.entries.get(&drain_id).ok_or(errno::ERR_INVAL)?;
        if existing.driver_domain_id != driver_domain_id {
            return Err(errno::ERR_PERM);
        }
        let mut entry = self.entries.remove(&drain_id).unwrap();
        entry.confirmed = true;
        Ok(entry)
    }

    /// Removes and returns all pending drain entries whose deadline has elapsed
    /// (`now_ns >= deadline_ns`) in deterministic `drain_id` order.
    ///
    /// The caller must forcibly unmap each returned entry's IOVA range, run
    /// IOTLB sync (plus optional FLR), and QSBR-quarantine its physical pages.
    pub fn poll_expired(&mut self, now_ns: u64) -> Vec<DmaDrainEntry> {
        let expired_ids: Vec<u64> = self
            .entries
            .iter()
            .filter_map(|(&id, entry)| (now_ns >= entry.deadline_ns).then_some(id))
            .collect();

        let mut expired = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(entry) = self.entries.remove(&id) {
                expired.push(entry);
            }
        }
        expired
    }

    /// Returns the number of DMA drains currently awaiting confirmation or timeout.
    #[inline]
    pub fn pending_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no DMA drains are currently pending.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inspects a pending drain entry by `drain_id` without removing it.
    #[inline]
    pub fn get(&self, drain_id: u64) -> Option<&DmaDrainEntry> {
        self.entries.get(&drain_id)
    }

    /// Returns `true` if any pending drain entry still targets `iommu_domain_id`.
    #[inline]
    pub fn has_pending_for_iommu_domain(&self, iommu_domain_id: u32) -> bool {
        self.entries
            .values()
            .any(|e| e.iommu_domain_id == iommu_domain_id)
    }

    /// Removes and returns all pending drain entries belonging to `driver_domain_id`
    /// (used during driver domain teardown so hardware IOMMU slots are cleanly drained).
    pub fn take_for_driver(&mut self, driver_domain_id: u32) -> Vec<DmaDrainEntry> {
        let matching_ids: Vec<u64> = self
            .entries
            .iter()
            .filter_map(|(&id, entry)| (entry.driver_domain_id == driver_domain_id).then_some(id))
            .collect();
        let mut removed = Vec::with_capacity(matching_ids.len());
        for id in matching_ids {
            if let Some(entry) = self.entries.remove(&id) {
                removed.push(entry);
            }
        }
        removed
    }
}

impl Default for DmaDrainManager {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn graceful_confirmation_before_deadline() {
        let mut mgr = DmaDrainManager::new();
        assert!(mgr.is_empty());

        let drain_id = mgr.begin_drain(
            4,
            12,
            0x2000_0000,
            vec![0x8000_1000, 0x8000_2000],
            10_000_000,
            DEFAULT_DMA_DRAIN_WINDOW_NS,
        );
        assert_eq!(drain_id, 1);
        assert_eq!(mgr.pending_count(), 1);
        assert_eq!(mgr.get(drain_id).unwrap().deadline_ns, 15_000_000);

        // Poll before deadline: nothing expires.
        assert!(mgr.poll_expired(14_999_999).is_empty());

        // Rightful driver confirms gracefully.
        let entry = mgr.confirm_drain(12, drain_id).unwrap();
        assert!(entry.confirmed);
        assert_eq!(entry.drain_id, drain_id);
        assert_eq!(entry.iommu_domain_id, 4);
        assert_eq!(entry.driver_domain_id, 12);
        assert_eq!(entry.iova, 0x2000_0000);
        assert_eq!(entry.phys_pages, vec![0x8000_1000, 0x8000_2000]);
        assert_eq!(mgr.pending_count(), 0);

        // Action wrapper matches graceful path.
        assert!(matches!(
            DrainAction::CompleteGraceful(entry),
            DrainAction::CompleteGraceful(e) if e.confirmed
        ));

        // Duplicate confirmation is rejected.
        assert_eq!(mgr.confirm_drain(12, drain_id), Err(errno::ERR_INVAL));
    }

    #[test]
    fn wrong_driver_confirmation_rejected_with_perm() {
        let mut mgr = DmaDrainManager::new();
        let drain_id = mgr.begin_drain(
            1,
            42,
            0x1000_0000,
            vec![0x9000_0000],
            1_000,
            DEFAULT_DMA_DRAIN_WINDOW_NS,
        );

        // Impostor driver domain 99 cannot confirm domain 42's drain.
        assert_eq!(mgr.confirm_drain(99, drain_id), Err(errno::ERR_PERM));
        assert_eq!(mgr.pending_count(), 1);

        // Unknown drain_id returns ERR_INVAL.
        assert_eq!(mgr.confirm_drain(42, 999), Err(errno::ERR_INVAL));

        // Original owner can still confirm after rejected attempt.
        let entry = mgr.confirm_drain(42, drain_id).unwrap();
        assert!(entry.confirmed);
        assert_eq!(mgr.pending_count(), 0);
    }

    #[test]
    fn forced_timeout_expiry_after_5ms_window() {
        let mut mgr = DmaDrainManager::new();
        let t0 = 100_000_000u64;

        let drain_id = mgr.begin_drain(
            7,
            25,
            0x4000_0000,
            vec![0x5000_0000, 0x5000_1000, 0x5000_2000],
            t0,
            DEFAULT_DMA_DRAIN_WINDOW_NS,
        );

        // 1 ns before 5ms deadline: still pending.
        assert!(mgr.poll_expired(t0 + DEFAULT_DMA_DRAIN_WINDOW_NS - 1).is_empty());
        assert_eq!(mgr.pending_count(), 1);

        // Exactly at 5ms deadline: forcibly expired.
        let expired = mgr.poll_expired(t0 + DEFAULT_DMA_DRAIN_WINDOW_NS);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].drain_id, drain_id);
        assert!(!expired[0].confirmed);
        assert_eq!(expired[0].phys_pages.len(), 3);
        assert_eq!(mgr.pending_count(), 0);

        let action = DrainAction::ForceUnmapTimeout(expired.into_iter().next().unwrap());
        assert!(matches!(action, DrainAction::ForceUnmapTimeout(e) if !e.confirmed));

        // Late confirmation after forced timeout fails with ERR_INVAL.
        assert_eq!(mgr.confirm_drain(25, drain_id), Err(errno::ERR_INVAL));
    }

    #[test]
    fn mixed_graceful_and_timed_out_drains() {
        let mut mgr = DmaDrainManager::new();

        // d1: deadline 5ms (will time out)
        let d1 = mgr.begin_drain(1, 10, 0x1000, vec![0xA000], 0, DEFAULT_DMA_DRAIN_WINDOW_NS);
        // d2: deadline 6ms (will confirm gracefully at 3ms)
        let d2 = mgr.begin_drain(
            2,
            11,
            0x2000,
            vec![0xB000],
            1_000_000,
            DEFAULT_DMA_DRAIN_WINDOW_NS,
        );
        // d3: deadline 8ms (will remain pending at 5ms, time out at 8ms)
        let d3 = mgr.begin_drain(
            3,
            12,
            0x3000,
            vec![0xC000],
            3_000_000,
            DEFAULT_DMA_DRAIN_WINDOW_NS,
        );
        // d4: deadline 5ms (will also time out at 5ms)
        let d4 = mgr.begin_drain(4, 13, 0x4000, vec![0xD000], 0, DEFAULT_DMA_DRAIN_WINDOW_NS);

        assert_eq!(mgr.pending_count(), 4);

        // Driver 11 confirms d2 gracefully at t = 3ms.
        let confirmed = mgr.confirm_drain(11, d2).unwrap();
        assert_eq!(confirmed.drain_id, d2);
        assert!(confirmed.confirmed);
        assert_eq!(mgr.pending_count(), 3);

        // At t = 5ms, d1 and d4 expire while d3 remains pending.
        let expired_at_5ms = mgr.poll_expired(5_000_000);
        let expired_ids: Vec<u64> = expired_at_5ms.iter().map(|e| e.drain_id).collect();
        assert_eq!(expired_ids, vec![d1, d4]);
        assert!(expired_at_5ms.iter().all(|e| !e.confirmed));
        assert_eq!(mgr.pending_count(), 1);

        // At t = 8ms, d3 expires.
        let expired_at_8ms = mgr.poll_expired(8_000_000);
        assert_eq!(expired_at_8ms.len(), 1);
        assert_eq!(expired_at_8ms[0].drain_id, d3);
        assert!(mgr.is_empty());
    }
}
