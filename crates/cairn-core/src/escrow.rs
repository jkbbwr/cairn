//! Two-phase user-to-user capability transfer escrow (`CAP_SEND` / `CAP_RECV` / `CAP_CANCEL_GRANT`).
//!
//! Sending a capability across a peer ring never writes directly into the
//! receiver's CSpace. Instead:
//! 1. The sender invokes `CAP_SEND`, placing an [`EscrowEntry`] bound to a
//!    monotonic non-zero [`GrantId`], `endpoint_id`, sender CDT node, and
//!    caller-chosen `seq_token` into [`EscrowTable`], bounded by a per-endpoint
//!    pending count quota.
//! 2. The receiver later invokes `CAP_RECV` specifying its own destination
//!    `CapId`, presenting `(endpoint_id, grant_id, expected_seq_token)`.
//! 3. Pending grants are released on `CAP_RECV`, explicit `CAP_CANCEL_GRANT`,
//!    TTL expiry, endpoint teardown ([`EscrowTable::purge_endpoint`]), or
//!    revocation of the sender's CDT node ([`EscrowTable::purge_cdt_node`]).

use alloc::collections::BTreeMap;
use cairn_abi::errno;

/// Default maximum number of pending capability grants queued per endpoint.
pub const DEFAULT_MAX_PER_ENDPOINT: usize = 32;

/// Monotonic, non-zero capability escrow token returned by `CAP_SEND`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantId(pub u32);

impl GrantId {
    /// Sentinel value representing an invalid or absent grant token.
    pub const INVALID: Self = Self(0);

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

/// Pending capability transfer waiting in the kernel escrow table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscrowEntry {
    pub grant_id: GrantId,
    pub endpoint_id: u64,
    pub sender_domain: u32,
    pub seq_token: u64,
    pub object_id: u64,
    pub kind_tag: u16,
    pub rights: u32,
    pub sender_cdt_node: u32,
    /// Monotonic CDT node generation captured at `OP_CAP_SEND` to prevent slot-recycling ABA.
    pub sender_cdt_gen: u64,
    /// Expiration timestamp in nanoseconds (`0` disables TTL expiration).
    pub expires_at_ns: u64,
}

impl EscrowEntry {
    /// Returns `true` if this grant has expired at `now_ns`.
    #[inline]
    pub const fn is_expired(&self, now_ns: u64) -> bool {
        self.expires_at_ns != 0 && now_ns >= self.expires_at_ns
    }
}

/// Kernel escrow table managing pending two-phase capability transfers.
#[derive(Debug)]
pub struct EscrowTable {
    entries: BTreeMap<GrantId, EscrowEntry>,
    per_endpoint_counts: BTreeMap<u64, usize>,
    max_per_endpoint: usize,
    next_grant_id: u32,
}

impl EscrowTable {
    /// Create a new escrow table enforcing at most `max_per_endpoint` pending
    /// grants per endpoint.
    #[inline]
    pub const fn new(max_per_endpoint: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            per_endpoint_counts: BTreeMap::new(),
            max_per_endpoint,
            next_grant_id: 1,
        }
    }

    /// Configured per-endpoint pending grant limit.
    #[inline]
    pub const fn max_per_endpoint(&self) -> usize {
        self.max_per_endpoint
    }

    /// Total number of pending grants across all endpoints.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no grants are pending.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of pending grants currently queued on `endpoint_id`.
    #[inline]
    pub fn pending_for_endpoint(&self, endpoint_id: u64) -> usize {
        self.per_endpoint_counts
            .get(&endpoint_id)
            .copied()
            .unwrap_or(0)
    }

    /// Inspect a pending grant without removing it.
    #[inline]
    pub fn get(&self, grant_id: GrantId) -> Option<&EscrowEntry> {
        self.entries.get(&grant_id)
    }

    fn alloc_grant_id(&mut self) -> Result<GrantId, i64> {
        // Advance monotonically, skipping 0 (INVALID). If wrapped after 2^32
        // grants, probe past any still-active ID.
        for _ in 0..=self.entries.len() {
            let candidate = GrantId(self.next_grant_id);
            self.next_grant_id = self.next_grant_id.wrapping_add(1);
            if self.next_grant_id == 0 {
                self.next_grant_id = 1;
            }
            if !self.entries.contains_key(&candidate) {
                return Ok(candidate);
            }
        }
        Err(errno::ERR_NOMEM)
    }

    fn decrement_endpoint_count(&mut self, endpoint_id: u64) {
        if let Some(count) = self.per_endpoint_counts.get_mut(&endpoint_id) {
            if *count <= 1 {
                self.per_endpoint_counts.remove(&endpoint_id);
            } else {
                *count -= 1;
            }
        }
    }

    /// Enqueue a capability grant (`CAP_SEND`) on `endpoint_id`.
    ///
    /// Errors:
    /// - [`errno::ERR_QUOTA`]: `endpoint_id` already has `max_per_endpoint` pending grants.
    #[allow(clippy::too_many_arguments)]
    pub fn send(
        &mut self,
        endpoint_id: u64,
        sender_domain: u32,
        seq_token: u64,
        object_id: u64,
        kind_tag: u16,
        rights: u32,
        sender_cdt_node: u32,
        expires_at_ns: u64,
    ) -> Result<GrantId, i64> {
        self.send_with_gen(
            endpoint_id,
            sender_domain,
            seq_token,
            object_id,
            kind_tag,
            rights,
            sender_cdt_node,
            0,
            expires_at_ns,
        )
    }

    /// Enqueue a capability grant (`CAP_SEND`) recording the sender CDT node's monotonic generation.
    #[allow(clippy::too_many_arguments)]
    pub fn send_with_gen(
        &mut self,
        endpoint_id: u64,
        sender_domain: u32,
        seq_token: u64,
        object_id: u64,
        kind_tag: u16,
        rights: u32,
        sender_cdt_node: u32,
        sender_cdt_gen: u64,
        expires_at_ns: u64,
    ) -> Result<GrantId, i64> {
        let pending = self.pending_for_endpoint(endpoint_id);
        if pending >= self.max_per_endpoint {
            return Err(errno::ERR_QUOTA);
        }

        let grant_id = self.alloc_grant_id()?;
        let entry = EscrowEntry {
            grant_id,
            endpoint_id,
            sender_domain,
            seq_token,
            object_id,
            kind_tag,
            rights,
            sender_cdt_node,
            sender_cdt_gen,
            expires_at_ns,
        };

        self.entries.insert(grant_id, entry);
        *self.per_endpoint_counts.entry(endpoint_id).or_insert(0) += 1;
        Ok(grant_id)
    }

    /// Claim a pending capability grant (`CAP_RECV`).
    ///
    /// Validates endpoint ownership, TTL expiration, and sequence token match.
    /// Expired grants are evicted immediately so they do not leak endpoint quota.
    ///
    /// Errors:
    /// - [`errno::ERR_INVAL`]: `grant_id` is invalid (`0`) or `expected_seq_token` does not match.
    /// - [`errno::ERR_BADCAP`]: `grant_id` does not exist (already claimed, cancelled, or purged).
    /// - [`errno::ERR_PERM`]: grant belongs to a different `endpoint_id`.
    /// - [`errno::ERR_GRANT_EXPIRED`]: grant TTL has elapsed (`expires_at_ns != 0 && now_ns >= expires_at_ns`).
    pub fn recv(
        &mut self,
        endpoint_id: u64,
        grant_id: GrantId,
        expected_seq_token: u64,
        now_ns: u64,
    ) -> Result<EscrowEntry, i64> {
        if !grant_id.is_valid() {
            return Err(errno::ERR_INVAL);
        }
        let entry = *self.entries.get(&grant_id).ok_or(errno::ERR_BADCAP)?;

        if entry.endpoint_id != endpoint_id {
            return Err(errno::ERR_PERM);
        }
        if entry.is_expired(now_ns) {
            self.entries.remove(&grant_id);
            self.decrement_endpoint_count(endpoint_id);
            return Err(errno::ERR_GRANT_EXPIRED);
        }
        if entry.seq_token != expected_seq_token {
            return Err(errno::ERR_INVAL);
        }

        self.entries.remove(&grant_id);
        self.decrement_endpoint_count(endpoint_id);
        Ok(entry)
    }

    /// Cancel a pending grant (`CAP_CANCEL_GRANT`) previously created by `sender_domain`.
    ///
    /// Errors:
    /// - [`errno::ERR_INVAL`]: `grant_id` is invalid (`0`).
    /// - [`errno::ERR_BADCAP`]: `grant_id` does not exist.
    /// - [`errno::ERR_PERM`]: caller `sender_domain` does not own the grant.
    pub fn cancel(&mut self, sender_domain: u32, grant_id: GrantId) -> Result<EscrowEntry, i64> {
        if !grant_id.is_valid() {
            return Err(errno::ERR_INVAL);
        }
        let entry = *self.entries.get(&grant_id).ok_or(errno::ERR_BADCAP)?;
        if entry.sender_domain != sender_domain {
            return Err(errno::ERR_PERM);
        }

        self.entries.remove(&grant_id);
        self.decrement_endpoint_count(entry.endpoint_id);
        Ok(entry)
    }

    /// Purge all pending grants bound to `endpoint_id` (e.g., on endpoint teardown).
    ///
    /// Returns the number of grants purged.
    pub fn purge_endpoint(&mut self, endpoint_id: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.endpoint_id != endpoint_id);
        self.per_endpoint_counts.remove(&endpoint_id);
        before - self.entries.len()
    }

    /// Purge all pending grants derived from `cdt_node` (e.g., during CDT revocation).
    ///
    /// Returns the number of grants purged.
    pub fn purge_cdt_node(&mut self, cdt_node: u32) -> usize {
        let mut purged = 0usize;
        self.entries.retain(|_, entry| {
            if entry.sender_cdt_node == cdt_node {
                purged += 1;
                if let Some(count) = self.per_endpoint_counts.get_mut(&entry.endpoint_id) {
                    if *count <= 1 {
                        self.per_endpoint_counts.remove(&entry.endpoint_id);
                    } else {
                        *count -= 1;
                    }
                }
                false
            } else {
                true
            }
        });
        purged
    }

    /// Purge all pending grants originated by `sender_domain` (e.g., on domain teardown).
    ///
    /// Returns the number of grants purged.
    pub fn purge_sender(&mut self, sender_domain: u32) -> usize {
        let mut purged = 0usize;
        self.entries.retain(|_, entry| {
            if entry.sender_domain == sender_domain {
                purged += 1;
                if let Some(count) = self.per_endpoint_counts.get_mut(&entry.endpoint_id) {
                    if *count <= 1 {
                        self.per_endpoint_counts.remove(&entry.endpoint_id);
                    } else {
                        *count -= 1;
                    }
                }
                false
            } else {
                true
            }
        });
        purged
    }

    /// Evict all grants whose TTL has elapsed as of `now_ns`.
    ///
    /// Returns the number of grants evicted.
    pub fn purge_expired(&mut self, now_ns: u64) -> usize {
        let mut purged = 0usize;
        self.entries.retain(|_, entry| {
            if entry.is_expired(now_ns) {
                purged += 1;
                if let Some(count) = self.per_endpoint_counts.get_mut(&entry.endpoint_id) {
                    if *count <= 1 {
                        self.per_endpoint_counts.remove(&entry.endpoint_id);
                    } else {
                        *count -= 1;
                    }
                }
                false
            } else {
                true
            }
        });
        purged
    }
}

impl Default for EscrowTable {
    #[inline]
    fn default() -> Self {
        Self::new(DEFAULT_MAX_PER_ENDPOINT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::cap_rights;

    #[test]
    fn send_and_recv_happy_path() {
        let mut table = EscrowTable::default();
        assert!(table.is_empty());

        let g1 = table
            .send(100, 1, 0xABCD, 0x5000, 4, cap_rights::READ, 7, 1_000_000)
            .unwrap();
        let g2 = table
            .send(100, 1, 0xABCE, 0x6000, 4, cap_rights::WRITE, 8, 0)
            .unwrap();

        assert_eq!(g1, GrantId(1));
        assert_eq!(g2, GrantId(2));
        assert_eq!(table.len(), 2);
        assert_eq!(table.pending_for_endpoint(100), 2);

        let entry = table.recv(100, g1, 0xABCD, 999_999).unwrap();
        assert_eq!(entry.grant_id, g1);
        assert_eq!(entry.object_id, 0x5000);
        assert_eq!(entry.sender_cdt_node, 7);
        assert_eq!(table.pending_for_endpoint(100), 1);

        // Re-claiming the same grant fails with ERR_BADCAP.
        assert_eq!(table.recv(100, g1, 0xABCD, 999_999), Err(errno::ERR_BADCAP));

        // Zero expires_at_ns never expires even at large timestamps.
        let entry2 = table.recv(100, g2, 0xABCE, u64::MAX).unwrap();
        assert_eq!(entry2.object_id, 0x6000);
        assert!(table.is_empty());
        assert_eq!(table.pending_for_endpoint(100), 0);
    }

    #[test]
    fn recv_enforces_ttl_seq_token_and_endpoint() {
        let mut table = EscrowTable::new(4);
        let g = table
            .send(10, 1, 42, 0x1111, 3, cap_rights::MAP, 5, 5_000)
            .unwrap();

        // Invalid grant id fails with ERR_INVAL.
        assert_eq!(
            table.recv(10, GrantId::INVALID, 42, 1_000),
            Err(errno::ERR_INVAL)
        );

        // Wrong endpoint fails with ERR_PERM and preserves the grant.
        assert_eq!(table.recv(99, g, 42, 1_000), Err(errno::ERR_PERM));
        assert_eq!(table.len(), 1);

        // Wrong seq_token fails with ERR_INVAL and preserves the grant.
        assert_eq!(table.recv(10, g, 43, 1_000), Err(errno::ERR_INVAL));
        assert_eq!(table.len(), 1);

        // At or past expires_at_ns fails with ERR_GRANT_EXPIRED and evicts the grant.
        assert_eq!(
            table.recv(10, g, 42, 5_000),
            Err(errno::ERR_GRANT_EXPIRED)
        );
        assert!(table.is_empty());
        assert_eq!(table.pending_for_endpoint(10), 0);
    }

    #[test]
    fn per_endpoint_quota_enforced_and_refunded() {
        let mut table = EscrowTable::new(3);
        let g1 = table.send(1, 10, 1, 100, 1, 0, 1, 10_000).unwrap();
        let _g2 = table.send(1, 10, 2, 101, 1, 0, 2, 10_000).unwrap();
        let _g3 = table.send(1, 10, 3, 102, 1, 0, 3, 10_000).unwrap();

        // 4th grant on endpoint 1 exceeds quota.
        assert_eq!(
            table.send(1, 10, 4, 103, 1, 0, 4, 10_000),
            Err(errno::ERR_QUOTA)
        );

        // Separate endpoint has its own quota.
        assert!(table.send(2, 10, 4, 103, 1, 0, 4, 10_000).is_ok());

        // Cancelling g1 frees a slot on endpoint 1.
        assert_eq!(table.cancel(99, g1), Err(errno::ERR_PERM));
        let cancelled = table.cancel(10, g1).unwrap();
        assert_eq!(cancelled.grant_id, g1);
        assert_eq!(table.pending_for_endpoint(1), 2);
        assert!(table.send(1, 10, 5, 104, 1, 0, 5, 10_000).is_ok());
    }

    #[test]
    fn purge_endpoint_cdt_node_sender_and_expired() {
        let mut table = EscrowTable::new(32);

        table.send(1, 10, 1, 100, 1, 0, 50, 1_000).unwrap();
        table.send(1, 10, 2, 101, 1, 0, 50, 2_000).unwrap();
        table.send(1, 11, 3, 102, 1, 0, 51, 3_000).unwrap();
        table.send(2, 10, 4, 103, 1, 0, 50, 4_000).unwrap();
        table.send(2, 12, 5, 104, 1, 0, 52, 500).unwrap();
        table.send(3, 12, 6, 105, 1, 0, 53, 9_000).unwrap();

        // Purge expired at t=1_000 removes (ep1, t=1000) and (ep2, t=500).
        assert_eq!(table.purge_expired(1_000), 2);
        assert_eq!(table.len(), 4);
        assert_eq!(table.pending_for_endpoint(1), 2);
        assert_eq!(table.pending_for_endpoint(2), 1);

        // Purge CDT node 50 removes remaining two entries across ep1 and ep2.
        assert_eq!(table.purge_cdt_node(50), 2);
        assert_eq!(table.len(), 2);
        assert_eq!(table.pending_for_endpoint(1), 1);
        assert_eq!(table.pending_for_endpoint(2), 0);

        // Purge endpoint 1 removes ep1's last entry.
        assert_eq!(table.purge_endpoint(1), 1);
        assert_eq!(table.pending_for_endpoint(1), 0);
        assert_eq!(table.len(), 1);

        // Purge sender 12 removes ep3's entry.
        assert_eq!(table.purge_sender(12), 1);
        assert!(table.is_empty());
        assert_eq!(table.pending_for_endpoint(3), 0);
    }

    #[test]
    fn grant_id_skips_zero_on_wraparound() {
        let mut table = EscrowTable::new(4);
        table.next_grant_id = u32::MAX;

        let g_max = table.send(1, 1, 1, 1, 1, 0, 1, 0).unwrap();
        let g_wrapped = table.send(1, 1, 2, 2, 1, 0, 2, 0).unwrap();

        assert_eq!(g_max, GrantId(u32::MAX));
        assert_eq!(g_wrapped, GrantId(1));
        assert!(g_wrapped.is_valid());
    }
}
