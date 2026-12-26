//! Two-part DAG `park_wait` enforcement and off-path cycle watchdog (§8).
//!
//! Blocking waits (`ring_enter(PARK_WAIT)`) are guarded by two complementary
//! mechanisms:
//! 1. **O(1) static trust-tier check** on the hot path: a higher-trust domain
//!    (lower numeric [`TrustTier`]) may never `park_wait` on a lower-trust
//!    domain ([`TrustTier::can_park_wait_on`]). Self-waits are rejected
//!    immediately with [`errno::ERR_DEADLOCK`].
//! 2. **Off-path cycle watchdog**: equal-tier peer dependencies are allowed on
//!    the hot path and periodically checked by [`DagWatchdog::detect_cycles`]
//!    and [`DagWatchdog::detect_and_break_cycles`] using iterative 3-color DFS.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use cairn_abi::{TrustTier, errno};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VisitColor {
    Gray,
    Black,
}

/// Tracks active `park_wait` wait-intent edges across domains and detects
/// same-tier wait cycles off the syscall fast path.
#[derive(Clone, Debug, Default)]
pub struct DagWatchdog {
    /// Active directed wait-intent edges: `waiter_domain_id -> target_domain_id`.
    edges: BTreeMap<u32, u32>,
    /// Last observed trust tier for known domains participating in wait intents.
    tiers: BTreeMap<u32, TrustTier>,
}

impl DagWatchdog {
    /// Creates an empty wait-intent graph.
    #[inline]
    pub const fn new() -> Self {
        Self {
            edges: BTreeMap::new(),
            tiers: BTreeMap::new(),
        }
    }

    /// Registers or replaces `waiter_id`'s active `park_wait` intent on `target_id`.
    ///
    /// Errors:
    /// - [`errno::ERR_DEADLOCK`]: `waiter_id == target_id` (self-wait).
    /// - [`errno::ERR_PERM`]: trust inversion (`!waiter_tier.can_park_wait_on(target_tier)`).
    pub fn set_wait_intent(
        &mut self,
        waiter_id: u32,
        waiter_tier: TrustTier,
        target_id: u32,
        target_tier: TrustTier,
    ) -> Result<(), i64> {
        if waiter_id == target_id {
            return Err(errno::ERR_DEADLOCK);
        }
        if !waiter_tier.can_park_wait_on(target_tier) {
            return Err(errno::ERR_PERM);
        }
        self.tiers.insert(waiter_id, waiter_tier);
        self.tiers.insert(target_id, target_tier);
        self.edges.insert(waiter_id, target_id);
        Ok(())
    }

    /// Clears `waiter_id`'s outgoing wait-intent edge (called when a VCore wakes or exits).
    #[inline]
    pub fn clear_wait_intent(&mut self, waiter_id: u32) {
        self.edges.remove(&waiter_id);
    }

    /// Removes all wait-intent state for `domain_id` on domain teardown, clearing
    /// both its outgoing wait edge and any incoming edges targeting it.
    pub fn remove_domain(&mut self, domain_id: u32) {
        self.edges.remove(&domain_id);
        self.edges.retain(|_, target| *target != domain_id);
        self.tiers.remove(&domain_id);
    }

    /// Returns the active wait target of `waiter_id`, if any.
    #[inline]
    pub fn wait_target(&self, waiter_id: u32) -> Option<u32> {
        self.edges.get(&waiter_id).copied()
    }

    /// Returns the recorded [`TrustTier`] for `domain_id`, if known.
    #[inline]
    pub fn domain_tier(&self, domain_id: u32) -> Option<TrustTier> {
        self.tiers.get(&domain_id).copied()
    }

    /// Returns the number of currently active wait-intent edges.
    #[inline]
    pub fn active_edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Returns `true` if no wait-intent edges are active.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }

    /// Runs iterative 3-color DFS over all active wait edges, returning every
    /// disjoint directed cycle as a list of its member domain IDs.
    fn find_cycle_groups(&self) -> Vec<Vec<u32>> {
        let mut colors: BTreeMap<u32, VisitColor> = BTreeMap::new();
        let mut path: Vec<u32> = Vec::new();
        let mut cycles: Vec<Vec<u32>> = Vec::new();

        for &start in self.edges.keys() {
            if colors.contains_key(&start) {
                continue;
            }

            path.clear();
            let mut curr = start;
            colors.insert(curr, VisitColor::Gray);
            path.push(curr);

            while let Some(&next) = self.edges.get(&curr) {
                match colors.get(&next) {
                    None => {
                        colors.insert(next, VisitColor::Gray);
                        path.push(next);
                        curr = next;
                    }
                    Some(VisitColor::Gray) => {
                        if let Some(cycle_start) = path.iter().position(|&id| id == next) {
                            cycles.push(path[cycle_start..].to_vec());
                        }
                        break;
                    }
                    Some(VisitColor::Black) => {
                        break;
                    }
                }
            }

            for &node in &path {
                colors.insert(node, VisitColor::Black);
            }
        }

        cycles
    }

    /// Off-path cycle watchdog using iterative 3-color DFS.
    ///
    /// Returns the sorted, deduplicated list of **all** domain IDs participating
    /// in at least one directed wait cycle. Domains that merely wait on a node
    /// inside a cycle (without being part of the cycle themselves) are excluded.
    /// Does not mutate the wait graph.
    pub fn detect_cycles(&self) -> Vec<u32> {
        let mut members = BTreeSet::new();
        for cycle in self.find_cycle_groups() {
            for domain_id in cycle {
                members.insert(domain_id);
            }
        }
        members.into_iter().collect()
    }

    /// Detects all directed wait cycles and breaks each cycle by selecting a
    /// deterministic victim — the **highest `domain_id`** in that cycle — and
    /// removing its outgoing wait-intent edge.
    ///
    /// Returns the sorted, deduplicated list of victim domain IDs into which
    /// the kernel should inject [`errno::ERR_DEADLOCK`]. After this call returns,
    /// the wait graph is guaranteed to be acyclic.
    pub fn detect_and_break_cycles(&mut self) -> Vec<u32> {
        let cycles = self.find_cycle_groups();
        let mut victims = BTreeSet::new();

        for cycle in cycles {
            if let Some(&victim) = cycle.iter().max() {
                self.edges.remove(&victim);
                victims.insert(victim);
            }
        }

        victims.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn valid_user_to_system_wait_allowed() {
        let mut dag = DagWatchdog::new();
        assert!(dag.is_empty());

        assert_eq!(
            dag.set_wait_intent(10, TrustTier::User, 1, TrustTier::System),
            Ok(())
        );
        assert_eq!(
            dag.set_wait_intent(20, TrustTier::Untrusted, 10, TrustTier::User),
            Ok(())
        );
        assert_eq!(
            dag.set_wait_intent(1, TrustTier::System, 0, TrustTier::Kernel),
            Ok(())
        );

        assert_eq!(dag.active_edge_count(), 3);
        assert_eq!(dag.wait_target(10), Some(1));
        assert_eq!(dag.domain_tier(10), Some(TrustTier::User));
        assert_eq!(dag.domain_tier(1), Some(TrustTier::System));
        assert!(dag.detect_cycles().is_empty());
    }

    #[test]
    fn forbidden_system_to_user_trust_inversion_rejected() {
        let mut dag = DagWatchdog::new();

        assert_eq!(
            dag.set_wait_intent(1, TrustTier::System, 10, TrustTier::User),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            dag.set_wait_intent(0, TrustTier::Kernel, 1, TrustTier::System),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            dag.set_wait_intent(10, TrustTier::User, 20, TrustTier::Untrusted),
            Err(errno::ERR_PERM)
        );

        assert!(dag.is_empty());
    }

    #[test]
    fn self_wait_rejected_with_deadlock() {
        let mut dag = DagWatchdog::new();

        assert_eq!(
            dag.set_wait_intent(7, TrustTier::User, 7, TrustTier::User),
            Err(errno::ERR_DEADLOCK)
        );
        assert!(dag.is_empty());
    }

    #[test]
    fn two_node_same_tier_cycle_detected_and_broken() {
        let mut dag = DagWatchdog::new();

        dag.set_wait_intent(10, TrustTier::User, 11, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(11, TrustTier::User, 10, TrustTier::User)
            .unwrap();

        assert_eq!(dag.detect_cycles(), vec![10, 11]);

        let victims = dag.detect_and_break_cycles();
        assert_eq!(victims, vec![11]);
        assert!(dag.detect_cycles().is_empty());
        assert_eq!(dag.wait_target(11), None);
        assert_eq!(dag.wait_target(10), Some(11));
    }

    #[test]
    fn three_node_same_tier_cycle_excludes_non_cycle_tail() {
        let mut dag = DagWatchdog::new();

        // Cycle: 10 -> 20 -> 30 -> 10, plus external waiter 5 -> 10.
        dag.set_wait_intent(5, TrustTier::Untrusted, 10, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(10, TrustTier::User, 20, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(20, TrustTier::User, 30, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(30, TrustTier::User, 10, TrustTier::User)
            .unwrap();

        // Only {10, 20, 30} are cycle members; domain 5 is not in the cycle.
        assert_eq!(dag.detect_cycles(), vec![10, 20, 30]);

        let victims = dag.detect_and_break_cycles();
        assert_eq!(victims, vec![30]);
        assert!(dag.detect_cycles().is_empty());
    }

    #[test]
    fn diamond_and_converging_dag_is_not_a_cycle() {
        let mut dag = DagWatchdog::new();

        // Converging diamond-like hierarchy:
        //   40 -> 20 -> 10 -> 1
        //   50 -> 30 -> 10 -> 1
        //   60 -> 20
        //   70 -> 30
        dag.set_wait_intent(40, TrustTier::Untrusted, 20, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(50, TrustTier::Untrusted, 30, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(60, TrustTier::Untrusted, 20, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(70, TrustTier::Untrusted, 30, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(20, TrustTier::User, 10, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(30, TrustTier::User, 10, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(10, TrustTier::User, 1, TrustTier::System)
            .unwrap();

        assert!(dag.detect_cycles().is_empty());
        assert!(dag.detect_and_break_cycles().is_empty());
        assert_eq!(dag.active_edge_count(), 7);
    }

    #[test]
    fn clear_wait_intent_replace_and_remove_domain_cleanup() {
        let mut dag = DagWatchdog::new();

        // Build cycle 10 -> 20 -> 10 and an incoming waiter 30 -> 20.
        dag.set_wait_intent(10, TrustTier::User, 20, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(20, TrustTier::User, 10, TrustTier::User)
            .unwrap();
        dag.set_wait_intent(30, TrustTier::User, 20, TrustTier::User)
            .unwrap();
        assert_eq!(dag.detect_cycles(), vec![10, 20]);

        // Replacing waiter 20's target with System domain 1 breaks the cycle.
        dag.set_wait_intent(20, TrustTier::User, 1, TrustTier::System)
            .unwrap();
        assert!(dag.detect_cycles().is_empty());
        assert_eq!(dag.wait_target(20), Some(1));

        // Re-form cycle and clear via clear_wait_intent.
        dag.set_wait_intent(20, TrustTier::User, 10, TrustTier::User)
            .unwrap();
        assert_eq!(dag.detect_cycles(), vec![10, 20]);
        dag.clear_wait_intent(10);
        assert!(dag.detect_cycles().is_empty());
        assert_eq!(dag.wait_target(10), None);
        assert_eq!(dag.wait_target(20), Some(10));

        // Re-add 10 -> 20, then tear down domain 20: clears both outgoing (20 -> 10)
        // and incoming (10 -> 20, 30 -> 20) edges plus its tier entry.
        dag.set_wait_intent(10, TrustTier::User, 20, TrustTier::User)
            .unwrap();
        dag.remove_domain(20);
        assert!(dag.is_empty());
        assert_eq!(dag.domain_tier(20), None);
        assert!(dag.detect_cycles().is_empty());
    }
}
