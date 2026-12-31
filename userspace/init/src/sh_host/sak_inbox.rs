//! SAK Inbox (`ApprovalBroker`), strictly ephemeral runtime capability grants,
//! `vault-svc` Ed25519 signing, and `/ext4/etc/caps/*.attest` launch-time
//! `CapAttestation` management for `InitShellHost`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use cairn_sh::ShellHost;
use cairn_svc::log_svc::AuditKind;
use cairn_svc::perm::{
    ApprovalReceipt, CAP_ATTEST_VERSION, CapAttestation, EXT4_CAPS_DIR, MAX_SAK_INBOX_REQUESTS,
    RECEIPT_VERSION, SAK_POLICY_KEY_NAME, STORE_CAP_ATTEST_KIND, attest_ext4_path,
    attest_filename_for, ed25519_public_key, ed25519_sign, format_hex_prefix, perm_cap,
    perm_cap_name, perm_scope, perm_scope_name, perm_state, sha256,
};
use cairn_svc::vault::VaultKeyKind;
use cairn_test::{TrustTier, errno};

use super::{InitShellHost, ProgramPolicy, parse_caps_spec};
use crate::proc_host::ProcCaps;

/// Cooldown enforced after a SAK denial before the same domain may submit another request (10 s).
const DENY_COOLDOWN_NS: u64 = 10_000_000_000;

/// Scoped ephemeral capability elevation granted for a single `vouch <cmd>` invocation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VouchGrantSpec {
    pub(crate) extra_caps: ProcCaps,
    pub(crate) allow_system_tier: bool,
    pub(crate) allow_direct_pty: bool,
    pub(crate) extra_audio_rights: u32,
    pub(crate) consumed: bool,
}

/// Single queued or decided SAK Inbox permission request.
#[derive(Clone, Debug)]
pub(crate) struct PendingPermRequest {
    pub(crate) req_id: u64,
    pub(crate) dom_id: u32,
    pub(crate) alias: String,
    pub(crate) trust_tier: TrustTier,
    pub(crate) subject_sha256: [u8; 32],
    pub(crate) cap_kind: u16,
    pub(crate) requested_scope: u8,
    pub(crate) target: String,
    pub(crate) reason: String,
    pub(crate) state: u8,
    pub(crate) granted_scope: u8,
    pub(crate) receipt_sig_prefix: [u8; 8],
    pub(crate) vouch: Option<VouchGrantSpec>,
}

/// Strictly ephemeral capability grant bound to a single running domain instance.
#[derive(Clone, Debug)]
pub(crate) struct ActiveEphemeralGrant {
    pub(crate) req_id: u64,
    pub(crate) dom_id: u32,
    pub(crate) alias: String,
    pub(crate) cap_kind: u16,
    pub(crate) scope: u8,
    pub(crate) target: String,
    pub(crate) cap_bits: ProcCaps,
    pub(crate) consumed: bool,
}

/// Supervisor-side SAK Inbox & ephemeral grant ledger.
pub(crate) struct SakInbox {
    next_req_id: u64,
    requests: Vec<PendingPermRequest>,
    active_grants: Vec<ActiveEphemeralGrant>,
    deny_cooldowns: Vec<(u32, u64)>,
    /// Cached `vault-svc` Ed25519 policy key `(key_id, pubkey)`.
    vault_policy_key: Option<(u64, [u8; 32])>,
    /// Fallback Ring-0 `OP_RANDOM` Ed25519 boot-session keypair used when `vault-svc`
    /// is locked or absent (never exported outside `init`).
    boot_fallback_seed: Option<[u8; 32]>,
    boot_fallback_pub: Option<[u8; 32]>,
    /// Set whenever `pending_count()` changes so `init`'s main loop pushes `[SAK: N]` to `fb-svc`.
    badge_dirty: bool,
}

impl SakInbox {
    pub(crate) const fn new() -> Self {
        Self {
            next_req_id: 1,
            requests: Vec::new(),
            active_grants: Vec::new(),
            deny_cooldowns: Vec::new(),
            vault_policy_key: None,
            boot_fallback_seed: None,
            boot_fallback_pub: None,
            badge_dirty: false,
        }
    }

    pub(crate) fn pending_count(&self) -> u32 {
        self.requests
            .iter()
            .filter(|r| r.state == perm_state::PENDING)
            .count() as u32
    }

    pub(crate) fn take_badge_dirty(&mut self) -> bool {
        let was = self.badge_dirty;
        self.badge_dirty = false;
        was
    }

    /// Submits a new permission/attestation request from `dom_id`.
    /// Enforces max 1 active pending request per domain, bounded inbox size, and deny cooldown.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn submit(
        &mut self,
        dom_id: u32,
        alias: &str,
        trust_tier: TrustTier,
        cap_kind: u16,
        requested_scope: u8,
        target: &str,
        reason: &str,
        subject_sha256: [u8; 32],
        now_ns: u64,
    ) -> Result<(u64, u8), i64> {
        // Validate capability kind and ephemeral scope (reject invalid/persistent scopes).
        if perm_cap_name(cap_kind) == "unknown" {
            return Err(errno::ERR_INVAL);
        }
        let scope = match requested_scope {
            perm_scope::ONCE | perm_scope::THIS_RUN => requested_scope,
            0 => perm_scope::ONCE,
            _ => return Err(errno::ERR_INVAL),
        };

        // Untrusted domains may never request launch-time attestations or SystemOps.
        if trust_tier == TrustTier::Untrusted
            && matches!(cap_kind, perm_cap::ATTEST_BINARY | perm_cap::SYSTEM_OP)
        {
            return Err(errno::ERR_PERM);
        }

        // Enforce anti-spam deny cooldown for this domain.
        self.deny_cooldowns.retain(|&(_, until)| until > now_ns);
        if self
            .deny_cooldowns
            .iter()
            .any(|&(d, until)| d == dom_id && until > now_ns)
        {
            return Err(errno::ERR_AGAIN);
        }

        // Deduplicate pending `ATTEST_BINARY` requests for the same target; enforce max 1
        // pending runtime request per domain for all other capability kinds.
        if cap_kind == perm_cap::ATTEST_BINARY {
            if let Some(existing) = self.requests.iter_mut().find(|r| {
                r.cap_kind == perm_cap::ATTEST_BINARY
                    && r.state == perm_state::PENDING
                    && r.target == target
            }) {
                existing.dom_id = dom_id;
                existing.alias = String::from(alias);
                existing.trust_tier = trust_tier;
                existing.subject_sha256 = subject_sha256;
                existing.reason = String::from(reason);
                self.badge_dirty = true;
                return Ok((existing.req_id, perm_state::PENDING));
            }
        } else if self.requests.iter().any(|r| {
            r.dom_id == dom_id
                && r.state == perm_state::PENDING
                && r.cap_kind != perm_cap::ATTEST_BINARY
        }) {
            return Err(errno::ERR_BUSY);
        }

        // Evict oldest decided entries if inbox is at capacity.
        if self.requests.len() >= MAX_SAK_INBOX_REQUESTS {
            if let Some(pos) = self
                .requests
                .iter()
                .position(|r| r.state != perm_state::PENDING)
            {
                self.requests.remove(pos);
            } else {
                return Err(errno::ERR_BUSY);
            }
        }

        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.saturating_add(1).max(1);
        self.requests.push(PendingPermRequest {
            req_id,
            dom_id,
            alias: String::from(alias),
            trust_tier,
            subject_sha256,
            cap_kind,
            requested_scope: scope,
            target: String::from(target),
            reason: String::from(reason),
            state: perm_state::PENDING,
            granted_scope: 0,
            receipt_sig_prefix: [0u8; 8],
            vouch: None,
        });
        self.badge_dirty = true;
        Ok((req_id, perm_state::PENDING))
    }

    /// Submits a `vouch` capability-elevation request scoped strictly to one child execution
    /// (bound to `caller_id`, `prog_name`, and `subject_sha256`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn submit_vouch(
        &mut self,
        caller_id: u32,
        prog_name: &str,
        cap_kind: u16,
        requested_scope: u8,
        target: &str,
        reason: &str,
        subject_sha256: [u8; 32],
        vouch_spec: VouchGrantSpec,
        now_ns: u64,
    ) -> Result<(u64, u8), i64> {
        let (req_id, state) = self.submit(
            caller_id,
            prog_name,
            TrustTier::User,
            cap_kind,
            requested_scope,
            target,
            reason,
            subject_sha256,
            now_ns,
        )?;
        if let Some(req) = self.requests.iter_mut().find(|r| r.req_id == req_id) {
            req.vouch = Some(vouch_spec);
        }
        Ok((req_id, state))
    }

    /// Cancels a pending `vouch` request owned by `caller_id` (e.g. on `Ctrl+C`).
    pub(crate) fn cancel_vouch(&mut self, caller_id: u32, req_id: u64) -> bool {
        let before = self.requests.len();
        self.requests.retain(|r| {
            !(r.req_id == req_id
                && r.dom_id == caller_id
                && r.state == perm_state::PENDING
                && r.vouch.is_some())
        });
        if self.requests.len() != before {
            self.badge_dirty = true;
            true
        } else {
            false
        }
    }

    /// Verifies and consumes an approved `vouch` request for `(caller_id, prog_name, sha256)`.
    /// Enforces exact binary hash binding (TOCTOU guard) and single-use consumption for `ONCE`.
    pub(crate) fn consume_approved_vouch(
        &mut self,
        req_id: u64,
        caller_id: u32,
        prog_name: &str,
        subject_sha256: [u8; 32],
    ) -> Option<VouchGrantSpec> {
        let req = self.requests.iter_mut().find(|r| {
            r.req_id == req_id
                && r.dom_id == caller_id
                && r.alias == prog_name
                && r.state == perm_state::APPROVED
        })?;
        if req.subject_sha256 != [0u8; 32] && req.subject_sha256 != subject_sha256 {
            return None;
        }
        let spec = req.vouch.as_mut()?;
        if spec.consumed {
            return None;
        }
        let out = *spec;
        if req.granted_scope != perm_scope::THIS_RUN {
            spec.consumed = true;
        }
        Some(out)
    }

    /// Polls decision state for `req_id`, enforcing that only the owning `dom_id` may poll it.
    pub(crate) fn poll(&self, dom_id: u32, req_id: u64) -> Result<(u8, u8), i64> {
        let Some(req) = self.requests.iter().find(|r| r.req_id == req_id) else {
            return Err(errno::ERR_INVAL);
        };
        if req.dom_id != dom_id {
            return Err(errno::ERR_PERM);
        }
        Ok((req.state, req.granted_scope))
    }

    /// Immediately revokes all active ephemeral grants and cancels pending runtime requests for
    /// `dom_id`. Pending `ATTEST_BINARY` requests survive installer domain exit so the user can
    /// review and approve them in SAK (`Ctrl+]`).
    pub(crate) fn revoke_domain(&mut self, dom_id: u32) {
        let before_pending = self.pending_count();
        self.requests.retain(|r| {
            r.dom_id != dom_id
                || (r.cap_kind == perm_cap::ATTEST_BINARY && r.state == perm_state::PENDING)
        });
        self.active_grants.retain(|g| g.dom_id != dom_id);
        self.deny_cooldowns.retain(|&(d, _)| d != dom_id);
        if self.pending_count() != before_pending {
            self.badge_dirty = true;
        }
    }

    /// Returns any additional ephemeral `ProcCaps` granted to `dom_id` during its current run.
    pub(crate) fn extra_caps_for_domain(&self, dom_id: u32) -> ProcCaps {
        let mut bits = ProcCaps::NONE;
        for g in &self.active_grants {
            if g.dom_id == dom_id && !g.consumed {
                bits = bits | g.cap_bits;
            }
        }
        bits
    }

    /// Returns all currently pending SAK Inbox requests in submission order.
    pub(crate) fn pending_requests(&self) -> Vec<&PendingPermRequest> {
        self.requests
            .iter()
            .filter(|r| r.state == perm_state::PENDING)
            .collect()
    }

    /// Approves or denies a pending runtime SAK Inbox request on behalf of a `TrustTier::System`
    /// `cairn.proc.v1` UI (`sak-ui`), updating ephemeral grants/cooldowns and marking the top-bar
    /// `[SAK: N]` badge dirty for immediate refresh.
    pub(crate) fn decide_runtime(
        &mut self,
        req_id: u64,
        approve: bool,
        scope_override: u8,
        now_ns: u64,
    ) -> Result<(PendingPermRequest, u8), i64> {
        let Some(pos) = self
            .requests
            .iter()
            .position(|r| r.req_id == req_id && r.state == perm_state::PENDING)
        else {
            return Err(errno::ERR_INVAL);
        };
        let req_snap = self.requests[pos].clone();
        let scope = match scope_override {
            perm_scope::ONCE | perm_scope::THIS_RUN => scope_override,
            _ => req_snap.requested_scope,
        };

        if approve && req_snap.cap_kind == perm_cap::ATTEST_BINARY {
            return Err(errno::ERR_NOSYS);
        }

        if approve {
            if req_snap.vouch.is_none() {
                let cap_bits = perm_cap_to_proc_caps(req_snap.cap_kind);
                self.active_grants.push(ActiveEphemeralGrant {
                    req_id: req_snap.req_id,
                    dom_id: req_snap.dom_id,
                    alias: req_snap.alias.clone(),
                    cap_kind: req_snap.cap_kind,
                    scope,
                    target: req_snap.target.clone(),
                    cap_bits,
                    consumed: false,
                });
            }
            self.requests[pos].state = perm_state::APPROVED;
            self.requests[pos].granted_scope = scope;
            self.badge_dirty = true;
            Ok((req_snap, scope))
        } else {
            self.requests[pos].state = perm_state::DENIED;
            self.deny_cooldowns
                .push((req_snap.dom_id, now_ns.saturating_add(DENY_COOLDOWN_NS)));
            self.badge_dirty = true;
            Ok((req_snap, 0))
        }
    }

    pub(crate) fn format_inbox_text(&self) -> String {
        let pending: Vec<&PendingPermRequest> = self
            .requests
            .iter()
            .filter(|r| r.state == perm_state::PENDING)
            .collect();
        if pending.is_empty() {
            return String::from("SAK Inbox is empty (0 pending requests).\n");
        }
        let mut out = format!("SAK Inbox ({} pending):\n", pending.len());
        for r in pending {
            let tier = match r.trust_tier {
                TrustTier::Kernel => "Kernel",
                TrustTier::System => "System",
                TrustTier::User => "User",
                TrustTier::Untrusted => "Untrusted",
            };
            let hash_hex = format_hex_prefix(&r.subject_sha256, 6);
            let _ = writeln!(
                out,
                "  #{:<3} app={} (dom {}, {}, sha256:{})",
                r.req_id, r.alias, r.dom_id, tier, hash_hex
            );
            let _ = writeln!(
                out,
                "       wants: {} '{}' (scope: {})",
                perm_cap_name(r.cap_kind),
                r.target,
                perm_scope_name(r.requested_scope)
            );
            if !r.reason.is_empty() {
                let _ = writeln!(out, "       reason: \"{}\"", r.reason);
            }
            let _ = writeln!(
                out,
                "       -> approve {} [--once|--this-run]  |  deny {}",
                r.req_id, r.req_id
            );
        }
        out
    }

    pub(crate) fn format_grants_text(&self) -> String {
        let live: Vec<&ActiveEphemeralGrant> =
            self.active_grants.iter().filter(|g| !g.consumed).collect();
        if live.is_empty() {
            return String::from("No active ephemeral grants.\n");
        }
        let mut out = format!("Active Ephemeral SAK Grants ({}):\n", live.len());
        for g in live {
            let _ = writeln!(
                out,
                "  #{:<3} dom={} ({})  {} '{}'  scope={}  caps={}",
                g.req_id,
                g.dom_id,
                g.alias,
                perm_cap_name(g.cap_kind),
                g.target,
                perm_scope_name(g.scope),
                g.cap_bits.format_summary()
            );
        }
        out
    }
}

/// Maps a runtime `perm_cap::*` kind to its corresponding `ProcCaps` bit(s).
pub(crate) fn perm_cap_to_proc_caps(kind: u16) -> ProcCaps {
    match kind {
        perm_cap::FS_READ => ProcCaps::FS_READ,
        perm_cap::FS_WRITE => ProcCaps::FS_READ | ProcCaps::FS_WRITE,
        perm_cap::NET_LISTEN | perm_cap::NET_OUTBOUND => ProcCaps::NET,
        perm_cap::STORE_READ => ProcCaps::STORE_READ,
        perm_cap::STORE_WRITE => ProcCaps::STORE_READ | ProcCaps::STORE_WRITE,
        _ => ProcCaps::NONE,
    }
}

/// Applies a capability delta spec (`"+net,-fs:w"`, `"net,fs:r"`, `"none"`) to `base`.
pub(crate) fn apply_caps_delta(base: ProcCaps, spec: &str) -> ProcCaps {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return base;
    }
    let has_delta = trimmed
        .split(|c| c == ',' || c == ' ')
        .any(|tok| tok.starts_with('+') || tok.starts_with('-'));
    if !has_delta {
        return parse_caps_spec(trimmed);
    }
    let mut cur = base;
    for raw in trimmed.split(|c| c == ',' || c == ' ') {
        let tok = raw.trim();
        if let Some(add) = tok.strip_prefix('+') {
            cur = cur | parse_caps_spec(add);
        } else if let Some(sub) = tok.strip_prefix('-') {
            cur = cur.without(parse_caps_spec(sub));
        } else if !tok.is_empty() {
            cur = cur | parse_caps_spec(tok);
        }
    }
    cur
}

impl InitShellHost {
    /// Pushes the current pending SAK Inbox count to `fb-svc` so the top bar shows `[SAK: N]`.
    pub(crate) fn publish_sak_inbox_badge(&mut self) {
        let pending = self.sak_inbox.pending_count();
        self.sak_inbox.badge_dirty = false;
        if let Some((fb_svc, _, _, _)) = self.fb_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = fb_svc.publish_sak_inbox_count(sys, pending);
        }
    }

    /// Ensures we have an Ed25519 SAK policy signing key (preferring `vault-svc`'s
    /// `"cairn-sak-policy"` oracle when unlocked, falling back to a Ring-0 `OP_RANDOM`
    /// boot-session Ed25519 keypair in `init`). Returns `(pubkey, backed_by_vault)`.
    pub(crate) fn ensure_sak_policy_pubkey(&mut self) -> ([u8; 32], bool) {
        if let Some((_, pk)) = self.sak_inbox.vault_policy_key {
            return (pk, true);
        }
        // Try `vault-svc` if present and unlocked.
        if let Some((vault, _, _)) = self.vault_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if let Ok(st) = vault.status(sys)
                && (st.flags & cairn_svc::vault::VAULT_FLAG_UNLOCKED) != 0
            {
                if let Ok(existing) = vault.public_key(sys, 0, SAK_POLICY_KEY_NAME)
                    && existing.kind == VaultKeyKind::Ed25519
                {
                    self.sak_inbox.vault_policy_key = Some((existing.key_id, existing.public_key));
                    return (existing.public_key, true);
                }
                let mut pk = [0u8; 32];
                if let Ok((kid, 32)) =
                    vault.generate_key(sys, VaultKeyKind::Ed25519, SAK_POLICY_KEY_NAME, &mut pk)
                {
                    self.sak_inbox.vault_policy_key = Some((kid, pk));
                    return (pk, true);
                }
            }
        }
        // Fallback: boot-session Ed25519 keypair from hardware CSPRNG (`OP_RANDOM`).
        if let Some(pk) = self.sak_inbox.boot_fallback_pub {
            return (pk, false);
        }
        let mut seed = [0u8; 32];
        let _ = self.random_bytes(&mut seed);
        if seed == [0u8; 32] {
            seed = [0xC4; 32];
        }
        let pk = ed25519_public_key(&seed);
        self.sak_inbox.boot_fallback_seed = Some(seed);
        self.sak_inbox.boot_fallback_pub = Some(pk);
        (pk, false)
    }

    /// Signs `msg` with the SAK policy Ed25519 key (`vault-svc` oracle when available,
    /// else `init`'s boot-session key).
    pub(crate) fn sign_sak_message(&mut self, msg: &[u8]) -> ([u8; 32], [u8; 64]) {
        let (pk, in_vault) = self.ensure_sak_policy_pubkey();
        if in_vault
            && let Some((kid, _)) = self.sak_inbox.vault_policy_key
            && let Some((vault, _, _)) = self.vault_svc.as_mut()
        {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            if let Ok(sig) = vault.sign_ed25519(sys, kid, SAK_POLICY_KEY_NAME, msg) {
                return (pk, sig);
            }
        }
        let seed = self.sak_inbox.boot_fallback_seed.unwrap_or_else(|| {
            let mut s = [0u8; 32];
            let _ = self.random_bytes(&mut s);
            self.sak_inbox.boot_fallback_seed = Some(s);
            self.sak_inbox.boot_fallback_pub = Some(ed25519_public_key(&s));
            s
        });
        let fb_pk = self
            .sak_inbox
            .boot_fallback_pub
            .unwrap_or_else(|| ed25519_public_key(&seed));
        (fb_pk, ed25519_sign(&seed, msg))
    }

    /// Loads raw ELF bytes for `path_or_name` from `/ext4/...`, `/boot/...`, `store-svc`, or `initrd`.
    fn read_binary_bytes_for_attest(&mut self, path_or_name: &str) -> Result<Vec<u8>, i64> {
        let trimmed = path_or_name.trim();
        if trimmed.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        if trimmed.starts_with("/ext4/") || trimmed.starts_with("/boot/") {
            return self.fs_cat(trimmed, 32 * 1024 * 1024);
        }
        let stem = trimmed.strip_suffix(".elf").unwrap_or(trimmed);
        if let Some(bytes) = self.load_elf_bytes(stem) {
            return Ok(bytes.into_owned());
        }
        // Also try `/ext4/bin/<stem>`.
        let ext4_bin = format!("/ext4/bin/{stem}");
        self.fs_cat(&ext4_bin, 32 * 1024 * 1024)
    }

    /// Persists a signed [`CapAttestation`] under `/ext4/etc/caps/<name>.attest` and mirrors
    /// it into `store-svc` (`cap-attest:<name>`, tagged `kind=cap-attest,owner=sys`).
    fn store_signed_attestation(&mut self, att: &CapAttestation) -> Result<String, i64> {
        let encoded = att.encode();
        let ext4_path = attest_ext4_path(&att.binary_name);
        let _ = self.ext4_mkdir("/ext4/etc");
        let _ = self.ext4_mkdir(EXT4_CAPS_DIR);
        let ext4_ok = self.ext4_write(&ext4_path, &encoded).is_ok();

        let store_name = format!("cap-attest:{}", attest_filename_for(&att.binary_name));
        let hash_hex = format_hex_prefix(&att.binary_sha256, 16);
        let store_ok = self
            .store_put(
                &store_name,
                &[
                    ("kind", STORE_CAP_ATTEST_KIND),
                    ("owner", "sys"),
                    ("target", att.binary_name.as_str()),
                    ("sha256", hash_hex.as_str()),
                ],
                &encoded,
            )
            .is_ok();

        if !ext4_ok && !store_ok {
            return Err(errno::ERR_INVAL);
        }
        Ok(if ext4_ok { ext4_path } else { store_name })
    }

    /// Loads a signed [`CapAttestation`] for `bin_name` from `/ext4/etc/caps/<name>.attest`,
    /// falling back to `store-svc` (`cap-attest:<name>.attest`).
    fn load_signed_attestation(&mut self, bin_name: &str) -> Option<CapAttestation> {
        let ext4_path = attest_ext4_path(bin_name);
        if let Ok(raw) = self.fs_cat(&ext4_path, 4096)
            && let Some(att) = CapAttestation::decode(&raw)
        {
            return Some(att);
        }
        let store_name = format!("cap-attest:{}", attest_filename_for(bin_name));
        if let Ok(raw) = self.store_get(&store_name)
            && let Some(att) = CapAttestation::decode(&raw)
        {
            return Some(att);
        }
        None
    }

    /// Fail-closed exec-time verification of launch-time [`CapAttestation`].
    ///
    /// - `TrustTier::Untrusted` callers ALWAYS drop attestations (`PR_SET_NO_NEW_PRIVS`).
    /// - Verifies Ed25519 signature against the SAK policy pubkey AND exact SHA-256 of `elf_bytes`.
    /// - On any mismatch or bad signature, grants zero extra caps and records an audit alert.
    pub(crate) fn verify_and_apply_launch_attestation(
        &mut self,
        bin_name: &str,
        elf_bytes: &[u8],
        caller_tier: TrustTier,
        policy: &mut ProgramPolicy,
    ) {
        if caller_tier == TrustTier::Untrusted {
            return;
        }
        let Some(att) = self.load_signed_attestation(bin_name) else {
            return;
        };
        let (pubkey, _) = self.ensure_sak_policy_pubkey();
        let actual_hash = sha256(elf_bytes);
        if !att.verify(&pubkey, &actual_hash) {
            let msg = format!(
                "FAIL-CLOSED: invalid CapAttestation for '{bin_name}' (hash/sig mismatch)"
            );
            self.record_audit_event(AuditKind::CapDenied, "sak-attest", &msg);
            return;
        }
        let mut granted = ProcCaps::from_raw(att.cap_bits);
        if att.max_tier > (TrustTier::System as u8) {
            granted = granted.without(ProcCaps::SYS_INSPECT);
        }
        policy.caps = policy.caps | granted;
    }

    /// Admin-only (SAK): approves or denies a pending SAK Inbox request, signs an
    /// [`ApprovalReceipt`] via `vault-svc` / boot key, logs to `log-svc`, and enacts the grant.
    pub(crate) fn sak_inbox_decide(
        &mut self,
        req_id: u64,
        approve: bool,
        scope_override: u8,
    ) -> Result<String, i64> {
        let Some(pos) = self
            .sak_inbox
            .requests
            .iter()
            .position(|r| r.req_id == req_id && r.state == perm_state::PENDING)
        else {
            return Err(errno::ERR_INVAL);
        };
        let req_snap = self.sak_inbox.requests[pos].clone();
        let scope = match scope_override {
            perm_scope::ONCE | perm_scope::THIS_RUN => scope_override,
            _ => req_snap.requested_scope,
        };
        let now_unix = self.wall_clock_unix_secs().unwrap_or(0);
        let now_ns = self.monotonic_ns();

        // Build & Ed25519-sign the ApprovalReceipt.
        let decision = if approve {
            perm_state::APPROVED
        } else {
            perm_state::DENIED
        };
        let mut receipt = ApprovalReceipt {
            version: RECEIPT_VERSION,
            req_id: req_snap.req_id,
            issued_unix_s: now_unix,
            scope,
            decision,
            subject_dom_id: req_snap.dom_id,
            subject_sha256: req_snap.subject_sha256,
            cap_kind: req_snap.cap_kind,
            target: req_snap.target.clone(),
            signer_pubkey: [0u8; 32],
            sig_ed25519: [0u8; 64],
        };
        let msg = receipt.signing_message();
        let (pubkey, sig) = self.sign_sak_message(&msg);
        receipt.signer_pubkey = pubkey;
        receipt.sig_ed25519 = sig;

        let mut sig_prefix = [0u8; 8];
        sig_prefix.copy_from_slice(&sig[..8]);

        if approve && req_snap.cap_kind == perm_cap::ATTEST_BINARY {
            // Re-hash target binary on disk/store and confirm it matches `subject_sha256` (TOCTOU guard).
            let bin_bytes = self.read_binary_bytes_for_attest(&req_snap.target)?;
            let actual_hash = sha256(&bin_bytes);
            if req_snap.subject_sha256 != [0u8; 32] && actual_hash != req_snap.subject_sha256 {
                self.sak_inbox.requests[pos].state = perm_state::DENIED;
                self.sak_inbox.badge_dirty = true;
                self.publish_sak_inbox_badge();
                let audit = format!(
                    "TOCTOU hash mismatch approving attestation #{} for '{}'",
                    req_id, req_snap.target
                );
                self.record_audit_event(AuditKind::CapDenied, "sak-inbox", &audit);
                return Err(errno::ERR_PERM);
            }
            let granted_caps = parse_caps_spec(&req_snap.reason).without(ProcCaps::SYS_INSPECT);
            let mut att = CapAttestation {
                version: CAP_ATTEST_VERSION,
                issued_unix_s: now_unix,
                binary_sha256: actual_hash,
                cap_bits: granted_caps.raw(),
                max_tier: TrustTier::User as u8,
                allow_from_untrusted: false,
                binary_name: req_snap.target.clone(),
                caps_spec: granted_caps.format_summary(),
                signer_pubkey: [0u8; 32],
                sig_ed25519: [0u8; 64],
            };
            let att_msg = att.signing_message();
            let (att_pk, att_sig) = self.sign_sak_message(&att_msg);
            att.signer_pubkey = att_pk;
            att.sig_ed25519 = att_sig;
            let saved_at = self.store_signed_attestation(&att)?;

            self.sak_inbox.requests[pos].state = perm_state::APPROVED;
            self.sak_inbox.requests[pos].granted_scope = scope;
            self.sak_inbox.requests[pos].receipt_sig_prefix = sig_prefix;
            self.sak_inbox.badge_dirty = true;
            self.publish_sak_inbox_badge();

            let summary = format!(
                "Approved #{} attestation '{}' -> {} (sha256:{} caps={} sig:{})\n",
                req_id,
                att.binary_name,
                saved_at,
                format_hex_prefix(&actual_hash, 6),
                att.caps_spec,
                format_hex_prefix(&att_sig, 6)
            );
            self.record_audit_event(AuditKind::SakEscalation, "sak-attest", summary.trim());
            return Ok(summary);
        }

        if approve {
            if req_snap.vouch.is_none() {
                let cap_bits = perm_cap_to_proc_caps(req_snap.cap_kind);
                self.sak_inbox.active_grants.push(ActiveEphemeralGrant {
                    req_id: req_snap.req_id,
                    dom_id: req_snap.dom_id,
                    alias: req_snap.alias.clone(),
                    cap_kind: req_snap.cap_kind,
                    scope,
                    target: req_snap.target.clone(),
                    cap_bits,
                    consumed: false,
                });
            }
            self.sak_inbox.requests[pos].state = perm_state::APPROVED;
            self.sak_inbox.requests[pos].granted_scope = scope;
            self.sak_inbox.requests[pos].receipt_sig_prefix = sig_prefix;
            self.sak_inbox.badge_dirty = true;
            self.publish_sak_inbox_badge();

            let summary = format!(
                "Approved #{} for {} (dom {}) -> {} '{}' [scope={}, sig:{}]\n",
                req_id,
                req_snap.alias,
                req_snap.dom_id,
                perm_cap_name(req_snap.cap_kind),
                req_snap.target,
                perm_scope_name(scope),
                format_hex_prefix(&sig, 6)
            );
            self.record_audit_event(AuditKind::SakEscalation, "sak-inbox", summary.trim());
            Ok(summary)
        } else {
            self.sak_inbox.requests[pos].state = perm_state::DENIED;
            self.sak_inbox.requests[pos].receipt_sig_prefix = sig_prefix;
            self.sak_inbox
                .deny_cooldowns
                .push((req_snap.dom_id, now_ns.saturating_add(DENY_COOLDOWN_NS)));
            self.sak_inbox.badge_dirty = true;
            self.publish_sak_inbox_badge();

            let summary = format!(
                "Denied #{} for {} (dom {}) -> {} '{}' [10s cooldown, sig:{}]\n",
                req_id,
                req_snap.alias,
                req_snap.dom_id,
                perm_cap_name(req_snap.cap_kind),
                req_snap.target,
                format_hex_prefix(&sig, 6)
            );
            self.record_audit_event(AuditKind::CapDenied, "sak-inbox", summary.trim());
            Ok(summary)
        }
    }

    /// Admin-only (SAK): hashes `path_or_name`, applies `caps_spec`, Ed25519-signs a
    /// [`CapAttestation`], writes `/ext4/etc/caps/<name>.attest` (+ `store-svc`), and audits.
    pub(crate) fn sak_cap_set(
        &mut self,
        path_or_name: &str,
        caps_spec: &str,
    ) -> Result<String, i64> {
        let bin_bytes = self.read_binary_bytes_for_attest(path_or_name)?;
        let actual_hash = sha256(&bin_bytes);
        let base_caps = self
            .load_signed_attestation(path_or_name)
            .map(|a| ProcCaps::from_raw(a.cap_bits))
            .unwrap_or(ProcCaps::NONE);
        let new_caps = apply_caps_delta(base_caps, caps_spec);
        let max_tier = if new_caps.contains(ProcCaps::SYS_INSPECT) {
            TrustTier::System as u8
        } else {
            TrustTier::User as u8
        };
        let now_unix = self.wall_clock_unix_secs().unwrap_or(0);

        let mut att = CapAttestation {
            version: CAP_ATTEST_VERSION,
            issued_unix_s: now_unix,
            binary_sha256: actual_hash,
            cap_bits: new_caps.raw(),
            max_tier,
            allow_from_untrusted: false,
            binary_name: String::from(path_or_name.trim()),
            caps_spec: new_caps.format_summary(),
            signer_pubkey: [0u8; 32],
            sig_ed25519: [0u8; 64],
        };
        let msg = att.signing_message();
        let (pk, sig) = self.sign_sak_message(&msg);
        att.signer_pubkey = pk;
        att.sig_ed25519 = sig;

        let saved = self.store_signed_attestation(&att)?;
        let out = format!(
            "Signed CapAttestation -> {}\n  binary: {} (sha256:{})\n  caps:   {}\n  sig:    {}\n",
            saved,
            att.binary_name,
            format_hex_prefix(&actual_hash, 8),
            att.caps_spec,
            format_hex_prefix(&sig, 8)
        );
        self.record_audit_event(
            AuditKind::ConfigChange,
            "sak-capset",
            &format!(
                "capset '{}' caps={} sha256={}",
                att.binary_name,
                att.caps_spec,
                format_hex_prefix(&actual_hash, 6)
            ),
        );
        Ok(out)
    }

    /// Admin-only (SAK): lists and live-verifies all `.attest` records in `/ext4/etc/caps/`
    /// and `store-svc`.
    pub(crate) fn sak_cap_list_text(&mut self) -> String {
        let (pubkey, in_vault) = self.ensure_sak_policy_pubkey();
        let mut records: Vec<(String, CapAttestation)> = Vec::new();
        let mut seen: Vec<String> = Vec::new();

        if let Ok(entries) = self.fs_ls(EXT4_CAPS_DIR) {
            for e in entries {
                if e.is_dir || !e.name.ends_with(".attest") {
                    continue;
                }
                let full = format!("{EXT4_CAPS_DIR}/{}", e.name);
                if let Ok(raw) = self.fs_cat(&full, 4096)
                    && let Some(att) = CapAttestation::decode(&raw)
                {
                    seen.push(e.name.clone());
                    records.push((full, att));
                }
            }
        }
        if let Ok(objs) = self.store_query_impl(&[("kind", STORE_CAP_ATTEST_KIND)]) {
            for obj in objs {
                let fname = obj
                    .name
                    .strip_prefix("cap-attest:")
                    .unwrap_or(&obj.name)
                    .to_string();
                if seen.contains(&fname) {
                    continue;
                }
                if let Ok(raw) = self.store_get(&obj.name)
                    && let Some(att) = CapAttestation::decode(&raw)
                {
                    records.push((obj.name, att));
                }
            }
        }

        let key_src = if in_vault { "vault-svc" } else { "boot-ephemeral" };
        if records.is_empty() {
            return format!(
                "No signed CapAttestations found (signer: {key_src}, pubkey:{}).\n",
                format_hex_prefix(&pubkey, 6)
            );
        }

        let mut out = format!(
            "Signed Launch CapAttestations ({}, signer: {}, pubkey:{}):\n",
            records.len(),
            key_src,
            format_hex_prefix(&pubkey, 6)
        );
        for (loc, att) in records {
            let status = if !att.verify_signature(&pubkey) {
                "BAD-SIG"
            } else if let Ok(bytes) = self.read_binary_bytes_for_attest(&att.binary_name) {
                let actual = sha256(&bytes);
                if actual == att.binary_sha256 {
                    "VALID"
                } else {
                    "HASH-MISMATCH"
                }
            } else {
                "SIG-OK(bin-missing)"
            };
            let _ = writeln!(
                out,
                "  [{status}] {}  caps={}  sha256:{}  ({})",
                att.binary_name,
                att.caps_spec,
                format_hex_prefix(&att.binary_sha256, 6),
                loc
            );
        }
        out
    }

    /// Admin-only (SAK): removes a signed [`CapAttestation`] from `/ext4/etc/caps/` and `store-svc`.
    pub(crate) fn sak_cap_revoke(&mut self, target: &str) -> Result<String, i64> {
        let ext4_path = attest_ext4_path(target);
        let store_name = format!("cap-attest:{}", attest_filename_for(target));
        let rm_ext4 = self.ext4_rm(&ext4_path).is_ok();
        let rm_store = self.store_delete(&store_name).is_ok();
        if !rm_ext4 && !rm_store {
            return Err(errno::ERR_INVAL);
        }
        let msg = format!("Revoked CapAttestation for '{}'\n", target.trim());
        self.record_audit_event(AuditKind::ConfigChange, "sak-capset", msg.trim());
        Ok(msg)
    }
}
