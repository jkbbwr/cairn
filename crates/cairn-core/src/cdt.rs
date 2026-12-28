//! seL4-style Capability Derivation Tree (CDT) with bounded preemptible revocation.
//!
//! Authority for memory, IOMMU/DMA, `MemoryQuota`, and supervisor capabilities
//! forms a forest of [`CdtNode`]s stored in a recyclable arena ([`Cdt`]).
//!
//! Revocation executes in two phases so arbitrarily large subtrees never starve
//! interrupt or scheduling latency:
//! 1. [`Cdt::begin_revoke`] atomically marks the subtree root as
//!    [`CdtState::Revoking`] and detaches it from its parent, providing instant
//!    access denial for the root and every descendant via [`Cdt::is_live`].
//! 2. [`Cdt::step_revoke`] performs stackless post-order teardown in bounded
//!    work quanta (default [`DEFAULT_REVOKE_QUANTUM`] = 64 nodes per slice),
//!    unlinking and recycling each node and reporting it via a callback so the
//!    kernel can clear CSpace slots and enqueue QSBR/TLB/IOTLB barriers.

use alloc::vec::Vec;
use cairn_abi::{CapId, errno};

/// Default number of CDT nodes torn down per preemptible kernel slice.
pub const DEFAULT_REVOKE_QUANTUM: usize = 64;

/// Arena handle identifying a node in [`Cdt`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CdtNodeId(pub u32);

impl CdtNodeId {
    /// Sentinel value representing no CDT node.
    pub const NONE: Self = Self(u32::MAX);

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn is_none(self) -> bool {
        self.0 == u32::MAX
    }

    #[inline]
    pub const fn is_some(self) -> bool {
        self.0 != u32::MAX
    }
}

impl Default for CdtNodeId {
    #[inline]
    fn default() -> Self {
        Self::NONE
    }
}

/// Lifecycle state of a [`CdtNode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CdtState {
    /// Node is live and may be used or derived from.
    Active,
    /// Node (or subtree root) is tombstoned; access and derivation are immediately denied.
    Revoking,
    /// Node has been unlinked and returned to the arena free list.
    Dead,
}

/// Single capability derivation record in the [`Cdt`] forest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdtNode {
    pub domain_id: u32,
    pub cap_id: CapId,
    pub object_id: u64,
    pub kind_tag: u16,
    pub rights: u32,
    /// Monotonic non-zero allocation generation preventing recycled-slot ABA.
    pub generation: u64,
    /// `true` iff this node is the original object-owning root authority (never inherited).
    pub is_owner: bool,
    pub state: CdtState,
    pub parent: CdtNodeId,
    pub first_child: CdtNodeId,
    pub next_sibling: CdtNodeId,
    pub prev_sibling: CdtNodeId,
}

impl CdtNode {
    const fn dead() -> Self {
        Self {
            domain_id: 0,
            cap_id: CapId::INVALID,
            object_id: 0,
            kind_tag: 0,
            rights: 0,
            generation: 0,
            is_owner: false,
            state: CdtState::Dead,
            parent: CdtNodeId::NONE,
            first_child: CdtNodeId::NONE,
            next_sibling: CdtNodeId::NONE,
            prev_sibling: CdtNodeId::NONE,
        }
    }
}

/// Metadata delivered to the kernel callback for each node torn down by [`Cdt::step_revoke`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevokedTarget {
    pub node: CdtNodeId,
    pub domain_id: u32,
    pub cap_id: CapId,
    pub object_id: u64,
    pub kind_tag: u16,
    pub is_owner: bool,
}

/// Restartable, zero-allocation cursor for preemptible subtree revocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevokeJob {
    root: CdtNodeId,
    cursor: CdtNodeId,
    total_revoked: usize,
    done: bool,
}

impl RevokeJob {
    /// The CDT root node being revoked by this job.
    #[inline]
    pub const fn root(&self) -> CdtNodeId {
        self.root
    }

    /// Number of nodes revoked so far across all completed quanta.
    #[inline]
    pub const fn total_revoked(&self) -> usize {
        self.total_revoked
    }

    /// Returns `true` once the entire subtree (including `root`) has been torn down.
    #[inline]
    pub const fn is_done(&self) -> bool {
        self.done
    }
}

/// Result of advancing a [`RevokeJob`] by one bounded quantum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeProgress {
    /// Quantum exhausted with remaining nodes still to tear down.
    More { processed: usize },
    /// Subtree revocation finished (including the root node).
    Done { total_revoked: usize },
}

/// Arena-backed Capability Derivation Tree with recyclable node IDs.
#[derive(Debug)]
pub struct Cdt {
    nodes: Vec<CdtNode>,
    free_list: Vec<u32>,
    live_nodes: usize,
    next_gen: u64,
}

impl Default for Cdt {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Cdt {
    /// Create an empty CDT arena.
    #[inline]
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free_list: Vec::new(),
            live_nodes: 0,
            next_gen: 1,
        }
    }

    /// Number of non-`Dead` nodes currently allocated in the arena (includes `Active` and `Revoking`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.live_nodes
    }

    /// Returns `true` if there are no non-`Dead` nodes in the arena.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.live_nodes == 0
    }

    /// Number of recycled slots currently available in the free list.
    #[inline]
    pub fn free_count(&self) -> usize {
        self.free_list.len()
    }

    /// Inspect a node by ID. Returns `None` if out of range.
    #[inline]
    pub fn get(&self, id: CdtNodeId) -> Option<&CdtNode> {
        if id.is_none() {
            return None;
        }
        self.nodes.get(id.0 as usize)
    }

    /// Returns the monotonic generation of an active node, or `0` if invalid/inactive.
    #[inline]
    pub fn generation(&self, id: CdtNodeId) -> u64 {
        self.get(id)
            .filter(|n| n.state == CdtState::Active)
            .map_or(0, |n| n.generation)
    }

    fn alloc_slot(&mut self, mut node: CdtNode) -> CdtNodeId {
        let gen_id = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        node.generation = gen_id;
        self.live_nodes += 1;
        if let Some(idx) = self.free_list.pop() {
            self.nodes[idx as usize] = node;
            CdtNodeId(idx)
        } else {
            let idx = self.nodes.len();
            assert!(idx < u32::MAX as usize, "CDT arena capacity exhausted");
            self.nodes.push(node);
            CdtNodeId(idx as u32)
        }
    }

    /// Unlink `node_id` from its parent's doubly-linked child list.
    fn unlink_from_parent(&mut self, node_id: CdtNodeId) {
        let idx = node_id.0 as usize;
        let parent = self.nodes[idx].parent;
        let prev = self.nodes[idx].prev_sibling;
        let next = self.nodes[idx].next_sibling;

        if prev.is_some() {
            self.nodes[prev.0 as usize].next_sibling = next;
        } else if parent.is_some() {
            self.nodes[parent.0 as usize].first_child = next;
        }

        if next.is_some() {
            self.nodes[next.0 as usize].prev_sibling = prev;
        }

        self.nodes[idx].parent = CdtNodeId::NONE;
        self.nodes[idx].prev_sibling = CdtNodeId::NONE;
        self.nodes[idx].next_sibling = CdtNodeId::NONE;
    }

    /// Insert a new root authority node into the CDT forest.
    pub fn insert_root(
        &mut self,
        domain_id: u32,
        cap_id: CapId,
        object_id: u64,
        kind_tag: u16,
        rights: u32,
    ) -> CdtNodeId {
        self.alloc_slot(CdtNode {
            domain_id,
            cap_id,
            object_id,
            kind_tag,
            rights,
            generation: 0,
            is_owner: true,
            state: CdtState::Active,
            parent: CdtNodeId::NONE,
            first_child: CdtNodeId::NONE,
            next_sibling: CdtNodeId::NONE,
            prev_sibling: CdtNodeId::NONE,
        })
    }

    /// Derive a child capability node from `parent` with monotonically attenuated rights.
    ///
    /// Errors:
    /// - [`errno::ERR_BADCAP`]: `parent` is `NONE` or out of range.
    /// - [`errno::ERR_REVOKED`]: `parent` (or any ancestor) is not [`CdtState::Active`].
    /// - [`errno::ERR_PERM`]: `new_rights` requests bits not held by `parent`
    ///   (`(new_rights & !parent.rights) != 0`).
    pub fn derive(
        &mut self,
        parent: CdtNodeId,
        domain_id: u32,
        cap_id: CapId,
        new_rights: u32,
    ) -> Result<CdtNodeId, i64> {
        let parent_node = *self.get(parent).ok_or(errno::ERR_BADCAP)?;
        self.derive_checked(
            parent,
            None,
            parent_node.object_id,
            parent_node.kind_tag,
            domain_id,
            cap_id,
            new_rights,
        )
    }

    /// Derive a child capability node from `parent`, verifying optional monotonic `expected_gen`
    /// and matching `(expected_object_id, expected_kind_tag)` to prevent recycled-node ABA.
    #[allow(clippy::too_many_arguments)]
    pub fn derive_checked(
        &mut self,
        parent: CdtNodeId,
        expected_gen: Option<u64>,
        expected_object_id: u64,
        expected_kind_tag: u16,
        domain_id: u32,
        cap_id: CapId,
        new_rights: u32,
    ) -> Result<CdtNodeId, i64> {
        let parent_node = *self.get(parent).ok_or(errno::ERR_BADCAP)?;
        if !self.is_live(parent) {
            return Err(errno::ERR_REVOKED);
        }
        if let Some(exp_gen) = expected_gen {
            if exp_gen == 0 || parent_node.generation != exp_gen {
                return Err(errno::ERR_REVOKED);
            }
        }
        if parent_node.object_id != expected_object_id || parent_node.kind_tag != expected_kind_tag
        {
            return Err(errno::ERR_REVOKED);
        }
        if (new_rights & !parent_node.rights) != 0 {
            return Err(errno::ERR_PERM);
        }

        let old_first = parent_node.first_child;
        let child_id = self.alloc_slot(CdtNode {
            domain_id,
            cap_id,
            object_id: parent_node.object_id,
            kind_tag: parent_node.kind_tag,
            rights: new_rights,
            generation: 0,
            is_owner: false,
            state: CdtState::Active,
            parent,
            first_child: CdtNodeId::NONE,
            next_sibling: old_first,
            prev_sibling: CdtNodeId::NONE,
        });

        if old_first.is_some() {
            self.nodes[old_first.0 as usize].prev_sibling = child_id;
        }
        self.nodes[parent.0 as usize].first_child = child_id;
        Ok(child_id)
    }

    /// Check whether `node` and all of its ancestors are [`CdtState::Active`].
    ///
    /// Returns `false` immediately once `node` or any ancestor is marked
    /// [`CdtState::Revoking`] (instant access denial before cascade finishes)
    /// or [`CdtState::Dead`].
    pub fn is_live(&self, mut node: CdtNodeId) -> bool {
        if node.is_none() {
            return false;
        }
        while node.is_some() {
            let Some(entry) = self.nodes.get(node.0 as usize) else {
                return false;
            };
            if entry.state != CdtState::Active {
                return false;
            }
            node = entry.parent;
        }
        true
    }

    /// Close a single live node without revoking its children (`OP_CAP_CLOSE`),
    /// reparenting any direct children to `node.parent`.
    ///
    /// Errors:
    /// - [`errno::ERR_BADCAP`]: `node` is `NONE` or out of range.
    /// - [`errno::ERR_REVOKED`]: `node` (or an ancestor) is already revoking or dead.
    pub fn close_node(&mut self, node: CdtNodeId) -> Result<CdtNode, i64> {
        if self.get(node).is_none() {
            return Err(errno::ERR_BADCAP);
        }
        if !self.is_live(node) {
            return Err(errno::ERR_REVOKED);
        }

        let idx = node.0 as usize;
        let parent = self.nodes[idx].parent;
        let first_child = self.nodes[idx].first_child;

        self.unlink_from_parent(node);

        // Reparent all direct children to `parent`. When `parent` is `NONE` (closing a root),
        // also clear each child's sibling links so detached roots do not retain dangling lists
        // and never become object owners (`is_owner` remains `false`).
        if first_child.is_some() {
            let mut cur = first_child;
            let mut last_child = first_child;
            while cur.is_some() {
                let cidx = cur.0 as usize;
                let next = self.nodes[cidx].next_sibling;
                self.nodes[cidx].parent = parent;
                if parent.is_none() {
                    self.nodes[cidx].prev_sibling = CdtNodeId::NONE;
                    self.nodes[cidx].next_sibling = CdtNodeId::NONE;
                }
                last_child = cur;
                cur = next;
            }

            if parent.is_some() {
                let pidx = parent.0 as usize;
                let existing_first = self.nodes[pidx].first_child;
                self.nodes[last_child.0 as usize].next_sibling = existing_first;
                if existing_first.is_some() {
                    self.nodes[existing_first.0 as usize].prev_sibling = last_child;
                }
                self.nodes[pidx].first_child = first_child;
            }
        }

        let closed = self.nodes[idx];
        self.nodes[idx] = CdtNode::dead();
        self.free_list.push(node.0);
        self.live_nodes -= 1;
        Ok(closed)
    }

    /// Phase 1 of preemptible revocation: atomically mark `root` as
    /// [`CdtState::Revoking`] and detach it from its parent, immediately
    /// denying access and derivation across the entire subtree.
    ///
    /// Returns a restartable [`RevokeJob`] to be driven via [`Cdt::step_revoke`].
    ///
    /// Errors:
    /// - [`errno::ERR_BADCAP`]: `root` is `NONE` or out of range.
    /// - [`errno::ERR_REVOKED`]: `root` (or any ancestor) is not [`CdtState::Active`].
    pub fn begin_revoke(&mut self, root: CdtNodeId) -> Result<RevokeJob, i64> {
        if self.get(root).is_none() {
            return Err(errno::ERR_BADCAP);
        }
        if !self.is_live(root) {
            return Err(errno::ERR_REVOKED);
        }

        // Detaching `root` from its parent ensures concurrent RevokeJobs on
        // disjoint subtrees can never interfere while `root` remains tombstoned
        // as the ancestor sentinel for all of its descendants.
        self.unlink_from_parent(root);
        self.nodes[root.0 as usize].state = CdtState::Revoking;

        Ok(RevokeJob {
            root,
            cursor: root,
            total_revoked: 0,
            done: false,
        })
    }

    /// Phase 2 of preemptible revocation: tear down up to `quantum` nodes in
    /// stackless post-order (descendants first, `root` last).
    ///
    /// Each torn-down node is unlinked, marked [`CdtState::Dead`], recycled into
    /// the arena free list, and passed to `on_revoke` so the kernel can clear
    /// its CSpace slot and schedule QSBR/TLB/IOTLB cleanup.
    pub fn step_revoke(
        &mut self,
        job: &mut RevokeJob,
        quantum: usize,
        mut on_revoke: impl FnMut(RevokedTarget),
    ) -> RevokeProgress {
        if job.done {
            return RevokeProgress::Done {
                total_revoked: job.total_revoked,
            };
        }

        let mut processed = 0usize;
        while processed < quantum {
            // Descend to the leftmost leaf under `job.cursor`.
            let mut cur = job.cursor;
            loop {
                let child = self.nodes[cur.0 as usize].first_child;
                if child.is_none() {
                    break;
                }
                cur = child;
            }

            let idx = cur.0 as usize;
            let node_snapshot = self.nodes[idx];
            let target = RevokedTarget {
                node: cur,
                domain_id: node_snapshot.domain_id,
                cap_id: node_snapshot.cap_id,
                object_id: node_snapshot.object_id,
                kind_tag: node_snapshot.kind_tag,
                is_owner: node_snapshot.is_owner,
            };

            if cur == job.root {
                self.nodes[idx] = CdtNode::dead();
                self.free_list.push(cur.0);
                self.live_nodes -= 1;

                job.total_revoked += 1;
                job.cursor = CdtNodeId::NONE;
                job.done = true;

                on_revoke(target);
                return RevokeProgress::Done {
                    total_revoked: job.total_revoked,
                };
            }

            let parent = node_snapshot.parent;
            let next_sib = node_snapshot.next_sibling;

            self.unlink_from_parent(cur);
            self.nodes[idx] = CdtNode::dead();
            self.free_list.push(cur.0);
            self.live_nodes -= 1;

            processed += 1;
            job.total_revoked += 1;
            job.cursor = if next_sib.is_some() { next_sib } else { parent };

            on_revoke(target);
        }

        RevokeProgress::More { processed }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use cairn_abi::cap_rights;

    #[test]
    fn monotonic_rights_attenuation_enforced() {
        let mut cdt = Cdt::new();
        let root = cdt.insert_root(
            0,
            CapId(1),
            0x1000,
            3,
            cap_rights::READ | cap_rights::WRITE | cap_rights::MAP,
        );
        assert!(cdt.is_live(root));

        // Attenuated subset succeeds.
        let child = cdt
            .derive(root, 1, CapId(4), cap_rights::READ | cap_rights::MAP)
            .unwrap();
        assert!(cdt.is_live(child));
        assert_eq!(cdt.get(child).unwrap().object_id, 0x1000);
        assert_eq!(cdt.get(child).unwrap().kind_tag, 3);

        // Escalating rights (adding WRITE back or DMA) fails with ERR_PERM.
        assert_eq!(
            cdt.derive(child, 2, CapId(5), cap_rights::READ | cap_rights::WRITE),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            cdt.derive(child, 2, CapId(5), cap_rights::DMA),
            Err(errno::ERR_PERM)
        );

        // Equal rights or zero rights succeed.
        let grand = cdt.derive(child, 2, CapId(6), cap_rights::READ).unwrap();
        let empty_rights = cdt.derive(grand, 3, CapId(7), 0).unwrap();
        assert!(cdt.is_live(empty_rights));

        // Invalid parent fails with ERR_BADCAP.
        assert_eq!(
            cdt.derive(CdtNodeId::NONE, 1, CapId(8), 0),
            Err(errno::ERR_BADCAP)
        );
        assert_eq!(
            cdt.derive(CdtNodeId(999), 1, CapId(8), 0),
            Err(errno::ERR_BADCAP)
        );
    }

    #[test]
    fn instant_denial_after_begin_revoke_before_step() {
        let mut cdt = Cdt::new();
        let root = cdt.insert_root(0, CapId(0), 10, 1, cap_rights::ALL);
        let child = cdt.derive(root, 1, CapId(1), cap_rights::READ).unwrap();
        let grandchild = cdt.derive(child, 2, CapId(2), cap_rights::READ).unwrap();
        let sibling_root = cdt.insert_root(9, CapId(9), 99, 1, cap_rights::ALL);

        let mut job = cdt.begin_revoke(root).unwrap();

        // Instant denial across the entire subtree before a single step_revoke runs.
        assert!(!cdt.is_live(root));
        assert!(!cdt.is_live(child));
        assert!(!cdt.is_live(grandchild));
        assert_eq!(cdt.get(root).unwrap().state, CdtState::Revoking);

        // Unrelated root remains completely unaffected.
        assert!(cdt.is_live(sibling_root));

        // New derivations and duplicate revocations on any tombstoned node fail immediately.
        assert_eq!(
            cdt.derive(root, 3, CapId(3), cap_rights::READ),
            Err(errno::ERR_REVOKED)
        );
        assert_eq!(
            cdt.derive(grandchild, 3, CapId(3), cap_rights::READ),
            Err(errno::ERR_REVOKED)
        );
        assert_eq!(cdt.begin_revoke(root), Err(errno::ERR_REVOKED));
        assert_eq!(cdt.begin_revoke(child), Err(errno::ERR_REVOKED));

        // Complete teardown and verify post-order (grandchild -> child -> root).
        let mut order = Vec::new();
        let progress = cdt.step_revoke(&mut job, DEFAULT_REVOKE_QUANTUM, |t| {
            order.push(t.node);
        });
        assert_eq!(progress, RevokeProgress::Done { total_revoked: 3 });
        assert_eq!(order, vec![grandchild, child, root]);
        assert_eq!(cdt.len(), 1);
        assert_eq!(cdt.free_count(), 3);
        assert!(cdt.is_live(sibling_root));
    }

    #[test]
    fn revoke_200_node_tree_in_64_node_quanta() {
        let mut cdt = Cdt::new();
        let root = cdt.insert_root(0, CapId(0), 0xCAFE, 4, cap_rights::ALL);

        // Build a 200-node tree (1 root + 199 descendants across varying depths/fanout).
        let mut all_nodes = Vec::with_capacity(200);
        all_nodes.push(root);
        for i in 1..200u32 {
            // Pick an existing ancestor to build a balanced, multi-level tree.
            let parent = all_nodes[(i as usize - 1) / 3];
            let node = cdt
                .derive(parent, i, CapId(i), cap_rights::READ | cap_rights::MAP)
                .unwrap();
            all_nodes.push(node);
        }
        assert_eq!(cdt.len(), 200);

        let mut job = cdt.begin_revoke(root).unwrap();

        // All 200 nodes are immediately denied.
        for &n in &all_nodes {
            assert!(!cdt.is_live(n));
        }

        // Revoke in 64-node quanta: 64 + 64 + 64 + 8 = 200 (exactly 4 slices).
        let mut revoked_targets = Vec::new();
        let mut slices = 0usize;
        let mut per_slice = Vec::new();

        loop {
            slices += 1;
            let before = revoked_targets.len();
            let progress = cdt.step_revoke(&mut job, DEFAULT_REVOKE_QUANTUM, |target| {
                assert_eq!(target.object_id, 0xCAFE);
                assert_eq!(target.kind_tag, 4);
                revoked_targets.push(target.node);
            });
            let delta = revoked_targets.len() - before;
            per_slice.push(delta);

            match progress {
                RevokeProgress::More { processed } => {
                    assert_eq!(processed, DEFAULT_REVOKE_QUANTUM);
                    assert_eq!(delta, DEFAULT_REVOKE_QUANTUM);
                    assert!(!job.is_done());
                    // Root remains Revoking until the very last slice.
                    assert_eq!(cdt.get(root).unwrap().state, CdtState::Revoking);
                }
                RevokeProgress::Done { total_revoked } => {
                    assert_eq!(total_revoked, 200);
                    assert!(job.is_done());
                    break;
                }
            }
        }

        assert_eq!(slices, 4);
        assert_eq!(per_slice, vec![64, 64, 64, 8]);
        assert_eq!(revoked_targets.len(), 200);
        // Root must be torn down last in post-order.
        assert_eq!(*revoked_targets.last().unwrap(), root);
        assert!(cdt.is_empty());
        assert_eq!(cdt.free_count(), 200);

        // Calling step_revoke again on a finished job is idempotent.
        assert_eq!(
            cdt.step_revoke(&mut job, DEFAULT_REVOKE_QUANTUM, |_| panic!("unexpected")),
            RevokeProgress::Done { total_revoked: 200 }
        );
    }

    #[test]
    fn exact_quantum_multiple_finishes_without_extra_slice() {
        let mut cdt = Cdt::new();
        let root = cdt.insert_root(0, CapId(0), 1, 2, cap_rights::ALL);
        for i in 1..DEFAULT_REVOKE_QUANTUM as u32 {
            cdt.derive(root, i, CapId(i), cap_rights::READ).unwrap();
        }
        assert_eq!(cdt.len(), DEFAULT_REVOKE_QUANTUM);

        let mut job = cdt.begin_revoke(root).unwrap();
        let mut count = 0usize;
        let progress = cdt.step_revoke(&mut job, DEFAULT_REVOKE_QUANTUM, |_| count += 1);
        assert_eq!(
            progress,
            RevokeProgress::Done {
                total_revoked: DEFAULT_REVOKE_QUANTUM
            }
        );
        assert_eq!(count, DEFAULT_REVOKE_QUANTUM);
        assert!(cdt.is_empty());
    }

    #[test]
    fn arena_recycles_freed_node_ids_and_supports_concurrent_jobs() {
        let mut cdt = Cdt::new();
        let root = cdt.insert_root(0, CapId(0), 1, 1, cap_rights::ALL);
        let a = cdt.derive(root, 1, CapId(1), cap_rights::READ).unwrap();
        let b = cdt.derive(root, 2, CapId(2), cap_rights::READ).unwrap();
        let a1 = cdt.derive(a, 3, CapId(3), cap_rights::READ).unwrap();
        let b1 = cdt.derive(b, 4, CapId(4), cap_rights::READ).unwrap();

        // Start revoking `a` and then also revoke `root` concurrently.
        let mut job_a = cdt.begin_revoke(a).unwrap();
        let mut job_root = cdt.begin_revoke(root).unwrap();

        // Interleave 1-node quanta between both jobs.
        let mut a_revoked = Vec::new();
        let mut root_revoked = Vec::new();

        assert_eq!(
            cdt.step_revoke(&mut job_a, 1, |t| a_revoked.push(t.node)),
            RevokeProgress::More { processed: 1 }
        );
        assert_eq!(
            cdt.step_revoke(&mut job_root, 1, |t| root_revoked.push(t.node)),
            RevokeProgress::More { processed: 1 }
        );
        assert_eq!(
            cdt.step_revoke(&mut job_a, 1, |t| a_revoked.push(t.node)),
            RevokeProgress::Done { total_revoked: 2 }
        );
        assert_eq!(
            cdt.step_revoke(&mut job_root, 10, |t| root_revoked.push(t.node)),
            RevokeProgress::Done { total_revoked: 3 }
        );

        assert_eq!(a_revoked, vec![a1, a]);
        assert_eq!(root_revoked, vec![b1, b, root]);
        assert!(cdt.is_empty());
        assert_eq!(cdt.free_count(), 5);

        // Next 5 allocations recycle all 5 IDs without growing the Vec.
        let initial_free = cdt.free_count();
        for i in 0..initial_free {
            let id = cdt.insert_root(10, CapId(i as u32), 77, 1, cap_rights::ALL);
            assert!((id.raw() as usize) < 5);
        }
        assert_eq!(cdt.free_count(), 0);
        assert_eq!(cdt.len(), 5);
    }

    #[test]
    fn close_node_reparents_children() {
        let mut cdt = Cdt::new();
        let root = cdt.insert_root(0, CapId(0), 50, 2, cap_rights::ALL);
        let mid = cdt.derive(root, 1, CapId(1), cap_rights::READ).unwrap();
        let leaf1 = cdt.derive(mid, 2, CapId(2), cap_rights::READ).unwrap();
        let leaf2 = cdt.derive(mid, 3, CapId(3), cap_rights::READ).unwrap();

        cdt.close_node(mid).unwrap();
        assert!(!cdt.is_live(mid));
        assert!(cdt.is_live(leaf1));
        assert!(cdt.is_live(leaf2));
        assert_eq!(cdt.get(leaf1).unwrap().parent, root);
        assert_eq!(cdt.get(leaf2).unwrap().parent, root);

        // Revoking `root` still cascades to reparented leaves.
        let mut job = cdt.begin_revoke(root).unwrap();
        let mut count = 0;
        assert_eq!(
            cdt.step_revoke(&mut job, 16, |_| count += 1),
            RevokeProgress::Done { total_revoked: 3 }
        );
        assert_eq!(count, 3);
        assert!(cdt.is_empty());
    }
}
