//! Hierarchical attenuated `MemoryQuota` accounting and revocation (§6).
//!
//! Every kernel object allocation (L2 CSpace slabs, CDT nodes, ring metadata,
//! IOMMU contexts, fault-ring state, escrow grants) is billed to a `MemoryQuota`.
//! Supervisors carve attenuated child quotas via [`MemoryQuotaTable::split`],
//! deducting `child_limit_bytes` from the parent's available budget.
//!
//! Revoking a quota immediately freezes new allocations across its entire
//! subtree. Existing live usage drains as objects close and call
//! [`MemoryQuotaTable::refund`]; once a frozen node reaches
//! `used_bytes == 0 && child_reserved_bytes == 0`, it marks itself drained and
//! returns its reserved `limit_bytes` back to its parent (cascading upward if
//! the parent is also frozen and now empty).

use alloc::vec::Vec;
use cairn_abi::errno::{ERR_INVAL, ERR_QUOTA, ERR_REVOKED};

/// Index identifying a [`QuotaNode`] inside a [`MemoryQuotaTable`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuotaId(pub u32);

impl QuotaId {
    /// Sentinel invalid quota identifier.
    pub const INVALID: Self = Self(u32::MAX);

    /// Returns the raw `u32` arena index.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Accounting state for a single node in the hierarchical quota tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaNode {
    id: QuotaId,
    parent: Option<QuotaId>,
    children: Vec<QuotaId>,
    limit_bytes: u64,
    used_bytes: u64,
    child_reserved_bytes: u64,
    billed_objects: u64,
    frozen: bool,
    drained: bool,
    force_cascade: bool,
}

impl QuotaNode {
    /// Returns this node's identifier.
    #[inline]
    pub const fn id(&self) -> QuotaId {
        self.id
    }

    /// Returns this node's parent quota, or `None` for a root quota.
    #[inline]
    pub const fn parent(&self) -> Option<QuotaId> {
        self.parent
    }

    /// Returns direct child quotas carved from this node.
    #[inline]
    pub fn children(&self) -> &[QuotaId] {
        &self.children
    }

    /// Returns the total byte ceiling assigned to this quota.
    #[inline]
    pub const fn limit_bytes(&self) -> u64 {
        self.limit_bytes
    }

    /// Returns bytes currently charged directly to this quota.
    #[inline]
    pub const fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    /// Returns bytes currently reserved by non-drained child quotas.
    #[inline]
    pub const fn child_reserved_bytes(&self) -> u64 {
        self.child_reserved_bytes
    }

    /// Returns the remaining unallocated budget available for direct charges or child splits.
    #[inline]
    pub const fn available_bytes(&self) -> u64 {
        self.limit_bytes
            .saturating_sub(self.used_bytes.saturating_add(self.child_reserved_bytes))
    }

    /// Returns the count of live objects currently billed directly to this quota.
    #[inline]
    pub const fn billed_objects(&self) -> u64 {
        self.billed_objects
    }

    /// Returns `true` if this quota (or an ancestor) has been revoked and new charges are denied.
    #[inline]
    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Returns `true` if this quota is frozen, empty, and has returned its budget to its parent.
    #[inline]
    pub const fn is_drained(&self) -> bool {
        self.drained
    }

    /// Returns `true` if `FORCE_CASCADE` teardown was requested when revoking this quota.
    #[inline]
    pub const fn force_cascade(&self) -> bool {
        self.force_cascade
    }
}

/// Summary returned by [`MemoryQuotaTable::revoke`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeQuotaResult {
    /// Root quota that was targeted by revocation.
    pub root: QuotaId,
    /// Whether `FORCE_CASCADE` teardown of live billed objects was requested.
    pub force_cascade: bool,
    /// Every quota in the revoked subtree (pre-order, starting with `root`).
    pub affected_quotas: Vec<QuotaId>,
    /// Total live bytes still charged across the subtree at revocation time.
    pub outstanding_bytes: u64,
    /// Total live billed objects across the subtree requiring drain or forced teardown.
    pub outstanding_objects: u64,
    /// `true` if `root` (and its entire subtree) drained immediately with zero live usage.
    pub drained_immediately: bool,
}

/// Arena-backed table of hierarchical attenuated `MemoryQuota` nodes.
#[derive(Clone, Debug, Default)]
pub struct MemoryQuotaTable {
    nodes: Vec<QuotaNode>,
}

impl MemoryQuotaTable {
    /// Creates an empty `MemoryQuotaTable`.
    #[inline]
    pub const fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    /// Returns the total number of quota nodes created in this table.
    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if no quota nodes have been created.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Looks up a quota node by [`QuotaId`].
    #[inline]
    pub fn get(&self, id: QuotaId) -> Option<&QuotaNode> {
        self.nodes.get(id.0 as usize)
    }

    #[inline]
    fn get_mut(&mut self, id: QuotaId) -> Option<&mut QuotaNode> {
        self.nodes.get_mut(id.0 as usize)
    }

    /// Creates a new root quota with the given `limit_bytes`.
    pub fn create_root(&mut self, limit_bytes: u64) -> QuotaId {
        let idx = self.nodes.len();
        assert!(idx < u32::MAX as usize, "MemoryQuotaTable capacity exceeded");
        let id = QuotaId(idx as u32);
        self.nodes.push(QuotaNode {
            id,
            parent: None,
            children: Vec::new(),
            limit_bytes,
            used_bytes: 0,
            child_reserved_bytes: 0,
            billed_objects: 0,
            frozen: false,
            drained: false,
            force_cascade: false,
        });
        id
    }

    /// Carves a new child quota of `child_limit_bytes` out of `parent`.
    ///
    /// Deducts `child_limit_bytes` from `parent`'s available budget by increasing
    /// `parent.child_reserved_bytes`.
    ///
    /// Returns:
    /// - `Err(ERR_INVAL)` if `parent` does not exist.
    /// - `Err(ERR_REVOKED)` if `parent` is frozen/revoked.
    /// - `Err(ERR_QUOTA)` if `parent` has insufficient available budget.
    pub fn split(&mut self, parent: QuotaId, child_limit_bytes: u64) -> Result<QuotaId, i64> {
        let parent_node = self.get(parent).ok_or(ERR_INVAL)?;
        if parent_node.frozen {
            return Err(ERR_REVOKED);
        }
        if child_limit_bytes > parent_node.available_bytes() {
            return Err(ERR_QUOTA);
        }

        let idx = self.nodes.len();
        if idx >= u32::MAX as usize {
            return Err(ERR_QUOTA);
        }
        let child_id = QuotaId(idx as u32);

        let parent_mut = self.get_mut(parent).ok_or(ERR_INVAL)?;
        parent_mut.child_reserved_bytes = parent_mut
            .child_reserved_bytes
            .checked_add(child_limit_bytes)
            .ok_or(ERR_QUOTA)?;
        parent_mut.children.push(child_id);

        self.nodes.push(QuotaNode {
            id: child_id,
            parent: Some(parent),
            children: Vec::new(),
            limit_bytes: child_limit_bytes,
            used_bytes: 0,
            child_reserved_bytes: 0,
            billed_objects: 0,
            frozen: false,
            drained: false,
            force_cascade: false,
        });

        Ok(child_id)
    }

    /// Charges `bytes` against `quota_id` and records one billed object (when `bytes > 0`).
    ///
    /// Returns:
    /// - `Err(ERR_INVAL)` if `quota_id` does not exist.
    /// - `Err(ERR_REVOKED)` if `quota_id` is frozen/revoked.
    /// - `Err(ERR_QUOTA)` if the charge would exceed `quota_id`'s remaining budget.
    pub fn charge(&mut self, quota_id: QuotaId, bytes: u64) -> Result<(), i64> {
        let node = self.get_mut(quota_id).ok_or(ERR_INVAL)?;
        if node.frozen {
            return Err(ERR_REVOKED);
        }
        if bytes == 0 {
            return Ok(());
        }
        let new_used = node.used_bytes.checked_add(bytes).ok_or(ERR_QUOTA)?;
        let total = new_used
            .checked_add(node.child_reserved_bytes)
            .ok_or(ERR_QUOTA)?;
        if total > node.limit_bytes {
            return Err(ERR_QUOTA);
        }
        node.used_bytes = new_used;
        node.billed_objects = node.billed_objects.saturating_add(1);
        Ok(())
    }

    /// Refunds `bytes` back to `quota_id`.
    ///
    /// If `quota_id` is frozen/revoked and reaches `used_bytes == 0 && child_reserved_bytes == 0`,
    /// marks it drained and returns its reserved `limit_bytes` back to its parent, cascading
    /// upward through any frozen ancestors that also become empty.
    pub fn refund(&mut self, quota_id: QuotaId, bytes: u64) {
        let Some(node) = self.get_mut(quota_id) else {
            return;
        };
        if bytes > 0 {
            node.used_bytes = node.used_bytes.saturating_sub(bytes);
            if node.used_bytes == 0 {
                node.billed_objects = 0;
            } else {
                node.billed_objects = node.billed_objects.saturating_sub(1);
            }
        }
        self.try_drain_upward(quota_id);
    }

    /// Immediately freezes `quota_id` and all of its descendants, rejecting all future
    /// charges and splits in the subtree.
    ///
    /// Any nodes in the subtree that already have zero live usage and zero non-drained
    /// children are drained immediately (bottom-up), returning their reserved budget
    /// to their parent.
    pub fn revoke(&mut self, quota_id: QuotaId, force_cascade: bool) -> RevokeQuotaResult {
        if self.get(quota_id).is_none() {
            return RevokeQuotaResult {
                root: quota_id,
                force_cascade,
                affected_quotas: Vec::new(),
                outstanding_bytes: 0,
                outstanding_objects: 0,
                drained_immediately: false,
            };
        }

        // Iterative pre-order traversal so arbitrarily deep quota trees cannot overflow the stack.
        let mut stack = Vec::new();
        let mut affected = Vec::new();
        stack.push(quota_id);

        let mut outstanding_bytes = 0u64;
        let mut outstanding_objects = 0u64;

        while let Some(id) = stack.pop() {
            affected.push(id);
            let node = &mut self.nodes[id.0 as usize];
            node.frozen = true;
            if force_cascade {
                node.force_cascade = true;
            }
            outstanding_bytes = outstanding_bytes.saturating_add(node.used_bytes);
            outstanding_objects = outstanding_objects.saturating_add(node.billed_objects);

            // Push children in reverse order to preserve left-to-right pre-order.
            for &child in node.children.iter().rev() {
                stack.push(child);
            }
        }

        // Attempt bottom-up drain (reverse pre-order guarantees children are visited before parents).
        for &id in affected.iter().rev() {
            self.try_drain_single(id);
        }

        // If `quota_id` drained, propagate upward in case its parent was already frozen.
        if let Some(parent) = self.nodes[quota_id.0 as usize].parent {
            if self.nodes[quota_id.0 as usize].drained {
                self.try_drain_upward(parent);
            }
        }

        let drained_immediately = self.nodes[quota_id.0 as usize].drained;

        RevokeQuotaResult {
            root: quota_id,
            force_cascade,
            affected_quotas: affected,
            outstanding_bytes,
            outstanding_objects,
            drained_immediately,
        }
    }

    /// Marks `id` drained and returns its `limit_bytes` to its parent if it is frozen and empty.
    /// Returns `true` if `id` transitioned from non-drained to drained.
    fn try_drain_single(&mut self, id: QuotaId) -> bool {
        let (parent, limit) = {
            let Some(node) = self.get_mut(id) else {
                return false;
            };
            if !node.frozen || node.drained || node.used_bytes != 0 || node.child_reserved_bytes != 0
            {
                return false;
            }
            node.drained = true;
            (node.parent, node.limit_bytes)
        };

        if let Some(parent_id) = parent {
            if let Some(parent_node) = self.get_mut(parent_id) {
                parent_node.child_reserved_bytes =
                    parent_node.child_reserved_bytes.saturating_sub(limit);
            }
        }
        true
    }

    /// Drains `start` and walks upward through ancestors while each becomes empty and frozen.
    fn try_drain_upward(&mut self, start: QuotaId) {
        let mut current = Some(start);
        while let Some(id) = current {
            if !self.try_drain_single(id) {
                break;
            }
            current = self.nodes[id.0 as usize].parent;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn root_split_and_charge_accounting() {
        let mut table = MemoryQuotaTable::new();
        let root = table.create_root(1024 * 1024);
        assert_eq!(table.get(root).unwrap().available_bytes(), 1024 * 1024);

        // Split 256 KiB child from root.
        let child = table.split(root, 256 * 1024).unwrap();
        assert_eq!(table.get(root).unwrap().child_reserved_bytes(), 256 * 1024);
        assert_eq!(table.get(root).unwrap().available_bytes(), 768 * 1024);
        assert_eq!(table.get(child).unwrap().available_bytes(), 256 * 1024);

        // Charge 64 KiB on child and 128 KiB on root.
        assert_eq!(table.charge(child, 64 * 1024), Ok(()));
        assert_eq!(table.charge(root, 128 * 1024), Ok(()));

        assert_eq!(table.get(child).unwrap().used_bytes(), 64 * 1024);
        assert_eq!(table.get(child).unwrap().billed_objects(), 1);
        assert_eq!(table.get(child).unwrap().available_bytes(), 192 * 1024);
        assert_eq!(table.get(root).unwrap().used_bytes(), 128 * 1024);
        assert_eq!(table.get(root).unwrap().available_bytes(), 640 * 1024);
    }

    #[test]
    fn oom_and_quota_exceeded_denial() {
        let mut table = MemoryQuotaTable::new();
        let root = table.create_root(4096);

        // Cannot split more than available.
        assert_eq!(table.split(root, 8192), Err(ERR_QUOTA));

        let child = table.split(root, 2048).unwrap();
        // Root only has 2048 left.
        assert_eq!(table.charge(root, 2049), Err(ERR_QUOTA));
        assert_eq!(table.charge(root, 2048), Ok(()));
        assert_eq!(table.charge(root, 1), Err(ERR_QUOTA));

        // Child cannot exceed its attenuated 2048 limit, nor overflow u64.
        assert_eq!(table.charge(child, 1024), Ok(()));
        assert_eq!(table.charge(child, 1025), Err(ERR_QUOTA));
        assert_eq!(table.charge(child, u64::MAX), Err(ERR_QUOTA));
        assert_eq!(table.charge(child, 1024), Ok(()));
        assert_eq!(table.get(child).unwrap().available_bytes(), 0);
        assert_eq!(table.get(child).unwrap().billed_objects(), 2);

        // Invalid quota ID returns ERR_INVAL.
        assert_eq!(table.charge(QuotaId::INVALID, 64), Err(ERR_INVAL));
        assert_eq!(table.split(QuotaId::INVALID, 64), Err(ERR_INVAL));
    }

    #[test]
    fn freeze_on_revoke_and_refund_to_drain() {
        let mut table = MemoryQuotaTable::new();
        let root = table.create_root(10_000);
        let child = table.split(root, 4_000).unwrap();

        table.charge(child, 1_500).unwrap();
        table.charge(child, 500).unwrap();

        // Revoke child without force_cascade: frozen immediately, not yet drained.
        let res = table.revoke(child, false);
        assert_eq!(res.root, child);
        assert!(!res.force_cascade);
        assert_eq!(res.affected_quotas, vec![child]);
        assert_eq!(res.outstanding_bytes, 2_000);
        assert_eq!(res.outstanding_objects, 2);
        assert!(!res.drained_immediately);

        assert!(table.get(child).unwrap().is_frozen());
        assert!(!table.get(child).unwrap().is_drained());
        // New charges and splits on revoked quota are immediately rejected.
        assert_eq!(table.charge(child, 1), Err(ERR_REVOKED));
        assert_eq!(table.charge(child, 0), Err(ERR_REVOKED));
        assert_eq!(table.split(child, 100), Err(ERR_REVOKED));
        // Parent still holds child's reservation until child drains.
        assert_eq!(table.get(root).unwrap().child_reserved_bytes(), 4_000);
        assert_eq!(table.get(root).unwrap().available_bytes(), 6_000);

        // Partial refund: still not drained.
        table.refund(child, 1_500);
        assert!(!table.get(child).unwrap().is_drained());
        assert_eq!(table.get(child).unwrap().used_bytes(), 500);
        assert_eq!(table.get(child).unwrap().billed_objects(), 1);
        assert_eq!(table.get(root).unwrap().child_reserved_bytes(), 4_000);

        // Final refund: drains child and returns full 4_000 reservation to root.
        table.refund(child, 500);
        assert!(table.get(child).unwrap().is_drained());
        assert_eq!(table.get(child).unwrap().used_bytes(), 0);
        assert_eq!(table.get(child).unwrap().billed_objects(), 0);
        assert_eq!(table.get(root).unwrap().child_reserved_bytes(), 0);
        assert_eq!(table.get(root).unwrap().available_bytes(), 10_000);

        // Idempotent second revoke must not double-refund parent.
        let res2 = table.revoke(child, true);
        assert!(res2.drained_immediately);
        assert!(res2.force_cascade);
        assert_eq!(table.get(root).unwrap().available_bytes(), 10_000);
    }

    #[test]
    fn cascading_freeze_and_multi_level_drain() {
        let mut table = MemoryQuotaTable::new();
        let root = table.create_root(100_000);
        let sup = table.split(root, 60_000).unwrap();
        let worker_a = table.split(sup, 30_000).unwrap();
        let worker_b = table.split(sup, 20_000).unwrap();

        // worker_a has live usage; worker_b is idle.
        table.charge(worker_a, 8_192).unwrap();

        // Revoke `sup` with force_cascade = true.
        let res = table.revoke(sup, true);
        assert_eq!(res.root, sup);
        assert!(res.force_cascade);
        assert_eq!(res.affected_quotas, vec![sup, worker_a, worker_b]);
        assert_eq!(res.outstanding_bytes, 8_192);
        assert_eq!(res.outstanding_objects, 1);
        assert!(!res.drained_immediately);

        // Entire subtree is frozen and marked force_cascade; root remains unaffected.
        assert!(!table.get(root).unwrap().is_frozen());
        assert!(table.get(sup).unwrap().is_frozen());
        assert!(table.get(worker_a).unwrap().is_frozen());
        assert!(table.get(worker_b).unwrap().is_frozen());
        assert!(table.get(worker_a).unwrap().force_cascade());
        assert_eq!(table.charge(worker_a, 1), Err(ERR_REVOKED));
        assert_eq!(table.charge(worker_b, 1), Err(ERR_REVOKED));

        // Idle worker_b drained immediately and returned 20_000 to `sup`.
        assert!(table.get(worker_b).unwrap().is_drained());
        assert!(!table.get(worker_a).unwrap().is_drained());
        assert!(!table.get(sup).unwrap().is_drained());
        assert_eq!(table.get(sup).unwrap().child_reserved_bytes(), 30_000);
        assert_eq!(table.get(root).unwrap().child_reserved_bytes(), 60_000);

        // Refunding worker_a drains worker_a -> cascades to drain `sup` -> returns 60_000 to root!
        table.refund(worker_a, 8_192);
        assert!(table.get(worker_a).unwrap().is_drained());
        assert!(table.get(sup).unwrap().is_drained());
        assert_eq!(table.get(sup).unwrap().child_reserved_bytes(), 0);
        assert_eq!(table.get(root).unwrap().child_reserved_bytes(), 0);
        assert_eq!(table.get(root).unwrap().available_bytes(), 100_000);
    }

    #[test]
    fn immediate_drain_on_idle_subtree_revoke() {
        let mut table = MemoryQuotaTable::new();
        let root = table.create_root(16_384);
        let child = table.split(root, 8_192).unwrap();
        let grandchild = table.split(child, 4_096).unwrap();

        let res = table.revoke(child, false);
        assert!(res.drained_immediately);
        assert_eq!(res.outstanding_bytes, 0);
        assert_eq!(res.outstanding_objects, 0);
        assert!(table.get(grandchild).unwrap().is_drained());
        assert!(table.get(child).unwrap().is_drained());
        assert_eq!(table.get(root).unwrap().available_bytes(), 16_384);
    }
}
