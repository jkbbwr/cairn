//! SAK Inbox permission & launch-attestation request client API (`cairn::perm`).
//!
//! Allows any Cairn app to request an ephemeral runtime capability (`ONCE` or `THIS_RUN`)
//! or request SAK to sign a launch-time `CapAttestation` for an installed binary without
//! ever elevating its own privileges.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::errno;
use cairn_svc::WireReader;
use cairn_svc::perm::{perm_cap, perm_scope, perm_state};
use cairn_svc::proc::decode_sak_inbox_entry;

use crate::error::{Error, Result};
use crate::rt::try_with_runtime;

pub use cairn_svc::perm::{
    CAP_ATTEST_MAGIC, EXT4_CAPS_DIR, perm_cap as cap, perm_cap_name, perm_scope as scope,
    perm_scope_name, perm_state as state, perm_state_name,
};

/// One pending request returned by [`sak_inbox_list`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SakInboxEntry {
    pub req_id: u64,
    pub dom_id: u32,
    pub prog_name: String,
    pub cap_kind: u16,
    pub scope: u8,
    pub target: String,
    pub reason: String,
}

/// Lists pending SAK Inbox capability requests (System / SAK callers only).
pub fn sak_inbox_list() -> Result<Vec<SakInboxEntry>> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| {
        let entries = m
            .perm_requests
            .iter()
            .filter(|r| r.state == perm_state::PENDING)
            .map(|r| SakInboxEntry {
                req_id: r.req_id,
                dom_id: 2,
                prog_name: String::from("mock-app"),
                cap_kind: r.cap_kind,
                scope: r.scope,
                target: r.target.clone(),
                reason: r.reason.clone(),
            })
            .collect();
        Ok(entries)
    }) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let slot_cap = (proc.slab().slot_size() as usize).max(256);
        let mut buf = vec![0u8; slot_cap];
        let len = proc
            .sak_inbox_list_raw(rt.sys, &mut buf)
            .map_err(Error::Errno)?;
        if len < 2 {
            return Ok(Vec::new());
        }
        let mut r = WireReader::new(&buf[..len]);
        let count = r.read_u16().ok_or(Error::Errno(errno::ERR_INVAL))?;
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let entry = decode_sak_inbox_entry(&mut r).ok_or(Error::Errno(errno::ERR_INVAL))?;
            out.push(SakInboxEntry {
                req_id: entry.req_id,
                dom_id: entry.dom_id,
                prog_name: String::from(entry.prog_name),
                cap_kind: entry.cap_kind,
                scope: entry.scope,
                target: String::from(entry.target),
                reason: String::from(entry.reason),
            });
        }
        Ok(out)
    })
}

/// Approves or denies a pending SAK Inbox request (System / SAK callers only).
pub fn sak_inbox_decide(req_id: u64, approve: bool, scope: u8) -> Result<()> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| {
        let Some(req) = m
            .perm_requests
            .iter_mut()
            .find(|r| r.req_id == req_id && r.state == perm_state::PENDING)
        else {
            return Err(Error::Errno(errno::ERR_INVAL));
        };
        if approve {
            req.state = perm_state::APPROVED;
            req.granted_scope = match scope {
                perm_scope::ONCE | perm_scope::THIS_RUN => scope,
                _ => req.scope,
            };
        } else {
            req.state = perm_state::DENIED;
            req.granted_scope = 0;
        }
        Ok(())
    }) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        proc.sak_inbox_decide(rt.sys, req_id, approve, scope)
            .map_err(Error::Errno)
    })
}

/// Submits a non-blocking permission or binary-attestation request to `init`'s SAK Inbox.
/// Returns `(req_id, initial_state)` (typically `perm_state::PENDING`).
pub fn request(
    cap_kind: u16,
    scope: u8,
    target: &str,
    reason: &str,
    binary_sha256: &[u8; 32],
) -> Result<(u64, u8)> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| {
        m.perm_request(cap_kind, scope, target, reason, binary_sha256)
    }) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        proc.perm_request(rt.sys, cap_kind, scope, target, reason, binary_sha256)
            .map_err(Error::Errno)
    })
}

/// Polls the SAK Inbox decision for `req_id`, returning `(perm_state, granted_scope)`.
pub fn poll(req_id: u64) -> Result<(u8, u8)> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.perm_poll(req_id)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        proc.perm_poll(rt.sys, req_id).map_err(Error::Errno)
    })
}

/// Convenience helper for installers (`stone`): requests SAK to verify `binary_sha256`
/// on `path` and Ed25519-sign a launch-time `CapAttestation` for `caps_spec`.
pub fn request_attestation(
    path: &str,
    caps_spec: &str,
    binary_sha256: &[u8; 32],
) -> Result<(u64, u8)> {
    request(
        perm_cap::ATTEST_BINARY,
        perm_scope::ONCE,
        path,
        caps_spec,
        binary_sha256,
    )
}

/// Polls `req_id` until SAK approves/denies it or `timeout_ms` elapses.
/// Returns `Ok(true)` if approved, `Ok(false)` if denied/expired/timed out.
pub fn wait_decision(req_id: u64, timeout_ms: u64) -> Result<bool> {
    let deadline_ms = timeout_ms.max(1);
    let mut waited = 0u64;
    loop {
        let (st, _) = poll(req_id)?;
        match st {
            perm_state::APPROVED => return Ok(true),
            perm_state::DENIED | perm_state::EXPIRED => return Ok(false),
            _ => {
                if waited >= deadline_ms {
                    return Ok(false);
                }
                crate::std::time::sleep_ms(20);
                waited = waited.saturating_add(20);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockHost, with_mock_runtime};

    #[test]
    fn mock_sak_inbox_list_and_decide_roundtrip() {
        let host = MockHost::new();
        let (final_host, _) = with_mock_runtime(host, || {
            let (id1, st1) = request(
                perm_cap::FS_WRITE,
                perm_scope::ONCE,
                "/ext4/etc/net.conf",
                "Save config",
                &[0u8; 32],
            )
            .expect("request 1");
            assert_eq!(st1, perm_state::PENDING);

            let (id2, st2) = request(
                perm_cap::STORE_WRITE,
                perm_scope::THIS_RUN,
                "store:system",
                "Write object",
                &[0u8; 32],
            )
            .expect("request 2");
            assert_eq!(st2, perm_state::PENDING);

            let pending = sak_inbox_list().expect("list pending");
            assert_eq!(pending.len(), 2);
            assert_eq!(pending[0].req_id, id1);
            assert_eq!(pending[0].cap_kind, perm_cap::FS_WRITE);
            assert_eq!(pending[1].req_id, id2);
            assert_eq!(pending[1].cap_kind, perm_cap::STORE_WRITE);

            sak_inbox_decide(id1, true, perm_scope::THIS_RUN).expect("approve id1");
            assert_eq!(poll(id1).expect("poll id1"), (perm_state::APPROVED, perm_scope::THIS_RUN));

            sak_inbox_decide(id2, false, 0).expect("deny id2");
            assert_eq!(poll(id2).expect("poll id2"), (perm_state::DENIED, 0));

            let remaining = sak_inbox_list().expect("list remaining");
            assert!(remaining.is_empty());

            // Deciding an already-decided or unknown ID returns ERR_INVAL.
            assert!(sak_inbox_decide(id1, true, perm_scope::ONCE).is_err());
        });
        assert_eq!(final_host.perm_requests.len(), 2);
    }
}
