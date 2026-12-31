//! Scoped object metadata, open `kind` vocabulary, magic-byte sniffing, policy-bearing OS
//! kinds, and mandatory unspoofable automatic KV stamping for `cairn-store`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use cairn_abi::errno;
use cairn_crypto::sha256;

use crate::envelope::CAIRN_VAULT_ENVELOPE_MAGIC;
use crate::store::{ObjId, ObjMeta, Tag};

/// Error code returned when an unqualified bare `name` lookup matches more than one object
/// across distinct `(owner, space, kind)` scopes.
pub const ERR_AMBIGUOUS: i64 = -15;

/// Reserved system metadata keys stamped authoritatively by [`stamp_auto_metadata`].
///
/// Unprivileged callers cannot spoof or directly overwrite these keys.
pub const RESERVED_SYS_KEYS: &[&str] = &[
    "owner",
    "kind",
    "format",
    "created_ns",
    "updated_ns",
    "sha256",
    "tier",
    "sealed",
];

/// Policy-bearing OS kinds that default to `tier:admin`.
pub const POLICY_ADMIN_KINDS: &[&str] = &["config", "secret", "audit", "bin", "pkg"];

/// Internal tag stamped by admin `unseal()` on a `kind:audit` object to authorize a single
/// administrative rewrite. Stripped on overwrite and never accepted from callers.
pub(crate) const AUDIT_UNSEALED_KEY: &str = "unsealed_by";
pub(crate) const AUDIT_UNSEALED_VAL: &str = "admin";

const MAX_IDENT_LEN: usize = 64;
const MAX_JSON_DEPTH: usize = 64;

/// Summary of a candidate object returned when resolving an ambiguous bare `name`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedCandidate {
    pub id: ObjId,
    pub owner: String,
    pub space: String,
    pub kind: String,
    pub name: String,
}

/// Returns `true` if `key` is one of [`RESERVED_SYS_KEYS`].
#[inline]
pub fn is_reserved_sys_key(key: &str) -> bool {
    RESERVED_SYS_KEYS.contains(&key)
}

/// Validates an open `kind` (or `format`) tag value: lowercase ASCII `[a-z][a-z0-9_-]*`
/// (`1..=64` bytes).
pub fn is_valid_kind(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IDENT_LEN {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Validates a user/session `space` tag value: `[a-z0-9][a-z0-9_.-]*` (`1..=64` bytes),
/// rejecting slashes, backslashes, whitespace, control characters, and `.`/`..`.
pub fn is_valid_space(s: &str) -> bool {
    is_valid_scope_ident(s)
}

/// Validates an `owner` identity string: `[a-z0-9][a-z0-9_.-]*` (`1..=64` bytes),
/// rejecting slashes, backslashes, whitespace, control characters, and `.`/`..`.
pub fn is_valid_owner(s: &str) -> bool {
    is_valid_scope_ident(s)
}

fn is_valid_scope_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IDENT_LEN || s == "." || s == ".." {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes[1..].iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' || b == b'.'
    })
}

/// Returns `true` if `s` is a valid security tier (`"admin"`, `"system"`, or `"user"`).
#[inline]
pub fn is_valid_tier(s: &str) -> bool {
    matches!(s, "admin" | "system" | "user")
}

/// Normalizes an arbitrary tier label to a canonical `'static str` (`"admin"`, `"system"`, or `"user"`).
#[inline]
pub fn normalize_tier(s: &str) -> &'static str {
    match s {
        "admin" => "admin",
        "system" => "system",
        _ => "user",
    }
}

/// Numeric privilege rank for a tier (`"admin"` = 2, `"system"` = 1, `"user"` = 0).
#[inline]
pub fn tier_rank(s: &str) -> u8 {
    match s {
        "admin" => 2,
        "system" => 1,
        _ => 0,
    }
}

#[inline]
fn max_tier(a: &'static str, b: &'static str) -> &'static str {
    if tier_rank(a) >= tier_rank(b) { a } else { b }
}

/// Computes the 16-character lowercase hexadecimal prefix of the SHA-256 digest of `data`.
pub fn sha256_prefix16(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(data);
    let mut out = String::with_capacity(16);
    for &byte in &digest[..8] {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

/// Infers `(kind, format)` from payload magic bytes and content structure when the caller omits
/// explicit `kind` or `format` tags.
pub fn sniff_kind_and_format(data: &[u8]) -> (&'static str, &'static str) {
    if data.starts_with(b"\x7fELF") {
        return ("bin", "elf");
    }
    if data.starts_with(b"STN1") {
        return ("pkg", "stone");
    }
    if data.starts_with(&CAIRN_VAULT_ENVELOPE_MAGIC) {
        return ("secret", "vault");
    }
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ("image", "png");
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return ("image", "jpeg");
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return ("image", "webp");
    }
    if data.len() >= 8 && &data[4..8] == b"ftyp" {
        return ("video", "mp4");
    }
    if data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return ("video", "webm");
    }
    if data.starts_with(b"OggS") {
        return ("audio", "ogg");
    }
    if data.starts_with(b"fLaC") {
        return ("audio", "flac");
    }
    if data.starts_with(b"ID3") {
        return ("audio", "mp3");
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        return ("audio", "wav");
    }
    if is_valid_json_container(data) {
        return ("data", "json");
    }
    if is_utf8_text(data) {
        return ("doc", "text");
    }
    ("blob", "bin")
}

fn is_utf8_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let Ok(s) = core::str::from_utf8(data) else {
        return false;
    };
    s.chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
}

/// Zero-allocation `#![no_std]` JSON object/array syntax validator (RFC 8259 subset).
fn is_valid_json_container(data: &[u8]) -> bool {
    let Ok(s) = core::str::from_utf8(data) else {
        return false;
    };
    let mut p = JsonParser {
        bytes: s.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let Some(&first) = p.bytes.get(p.pos) else {
        return false;
    };
    if first != b'{' && first != b'[' {
        return false;
    }
    if !p.parse_value(0) {
        return false;
    }
    p.skip_ws();
    p.pos == p.bytes.len()
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> bool {
        if depth > MAX_JSON_DEPTH {
            return false;
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return false;
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string(),
            b't' => self.consume_literal(b"true"),
            b'f' => self.consume_literal(b"false"),
            b'n' => self.consume_literal(b"null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => false,
        }
    }

    fn parse_object(&mut self, depth: usize) -> bool {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return true;
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') || !self.parse_string() {
                return false;
            }
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return false;
            }
            self.pos += 1;
            if !self.parse_value(depth) {
                return false;
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> bool {
        self.pos += 1; // '['
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return true;
        }
        loop {
            if !self.parse_value(depth) {
                return false;
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn parse_string(&mut self) -> bool {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return false;
        }
        self.pos += 1;
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return true,
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return false;
                    };
                    self.pos += 1;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            for _ in 0..4 {
                                let Some(&h) = self.bytes.get(self.pos) else {
                                    return false;
                                };
                                if !h.is_ascii_hexdigit() {
                                    return false;
                                }
                                self.pos += 1;
                            }
                        }
                        _ => return false,
                    }
                }
                0x00..=0x1F => return false,
                _ => {}
            }
        }
        false
    }

    fn parse_number(&mut self) -> bool {
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(&b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return false,
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return false;
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return false;
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        true
    }

    fn consume_literal(&mut self, lit: &[u8]) -> bool {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }
}

/// Trusted server/kernel-provided context for stamping unspoofable automatic KV metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoMetaContext<'a> {
    pub owner: &'a str,
    pub now_ns: u64,
    pub default_tier: &'a str,
    pub default_space: Option<&'a str>,
    pub sealed: bool,
}

impl<'a> AutoMetaContext<'a> {
    /// Creates an [`AutoMetaContext`] with no default `space`.
    #[inline]
    pub const fn new(
        owner: &'a str,
        now_ns: u64,
        default_tier: &'a str,
        sealed: bool,
    ) -> Self {
        Self {
            owner,
            now_ns,
            default_tier,
            default_space: None,
            sealed,
        }
    }

    /// Sets an optional default `space` scope for objects stamped under this context.
    #[inline]
    pub const fn with_space(mut self, space: &'a str) -> Self {
        self.default_space = Some(space);
        self
    }
}

/// Policy enforcement strictness for [`StorePolicy::enforce`] and [`stamp_auto_metadata`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyMode {
    /// Strict policy: `kind:config` requires explicit non-empty `schema`.
    Strict,
    /// Strict policy that additionally requires `kind:secret` payloads to carry encrypted envelopes.
    StrictSecret,
}

/// Policy evaluation result returned by [`StorePolicy::enforce`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDecision {
    pub effective_tier: &'static str,
    pub extra_tags: Vec<(&'static str, &'static str)>,
}

/// Policy-bearing OS kind enforcement for `cairn-store`.
pub struct StorePolicy;

impl StorePolicy {
    /// Returns the mandatory minimum tier for policy-bearing OS kinds, or `None` for open kinds.
    #[inline]
    pub fn default_tier_for_kind(kind: &str) -> Option<&'static str> {
        if POLICY_ADMIN_KINDS.contains(&kind) {
            Some("admin")
        } else {
            None
        }
    }

    /// Returns `true` if `data` carries a self-describing encrypted secret payload (`CVLT` vault envelope).
    #[inline]
    pub fn is_encrypted_secret_payload(data: &[u8]) -> bool {
        data.starts_with(&CAIRN_VAULT_ENVELOPE_MAGIC)
    }

    /// Validates kind-specific OS policies (`config`, `secret`, `audit`, `bin`, `pkg`) and
    /// computes the authoritative non-downgradable `tier` plus any policy-mandated tags.
    pub fn enforce(
        kind: &str,
        ctx: &AutoMetaContext<'_>,
        existing: Option<&ObjMeta>,
        caller_tags: &[(&str, &str)],
        data: &[u8],
        mode: PolicyMode,
    ) -> Result<PolicyDecision, i64> {
        if !is_valid_kind(kind) {
            return Err(errno::ERR_INVAL);
        }

        let caller_tier = normalize_tier(ctx.default_tier);
        let mut effective_tier = caller_tier;
        if let Some(policy_tier) = Self::default_tier_for_kind(kind) {
            effective_tier = max_tier(effective_tier, policy_tier);
        }

        if let Some(ex) = existing {
            if ex.sealed {
                return Err(errno::ERR_PERM);
            }
            // Non-admin callers may never downgrade an existing object's tier.
            if caller_tier != "admin"
                && let Some(ex_tier) = ex.tier()
            {
                effective_tier = max_tier(effective_tier, normalize_tier(ex_tier));
            }
        }

        let mut extra_tags: Vec<(&'static str, &'static str)> = Vec::new();

        // Append-only audit protection must inspect `existing.kind()` as well as the incoming
        // `kind`, so an attacker cannot bypass audit immutability by changing `kind` away from `"audit"`.
        if let Some(ex) = existing
            && (ex.kind() == Some("audit") || kind == "audit")
        {
            let admin_unsealed = caller_tier == "admin"
                && !ex.sealed
                && ex.has_tag(AUDIT_UNSEALED_KEY, AUDIT_UNSEALED_VAL);
            if !admin_unsealed {
                return Err(errno::ERR_PERM);
            }
        }

        match kind {
            "config" => {
                let caller_schema = caller_tags
                    .iter()
                    .rev()
                    .find(|(k, _)| *k == "schema")
                    .map(|(_, v)| *v);
                match caller_schema {
                    Some("") => return Err(errno::ERR_INVAL),
                    Some(_) => {}
                    None => {
                        let existing_schema = existing.and_then(|m| m.schema());
                        if !matches!(existing_schema, Some(s) if !s.is_empty()) {
                            return Err(errno::ERR_INVAL);
                        }
                    }
                }
            }
            "secret" => {
                if Self::is_encrypted_secret_payload(data) {
                    extra_tags.push(("encrypted", "true"));
                } else if mode == PolicyMode::StrictSecret {
                    return Err(errno::ERR_PERM);
                } else {
                    extra_tags.push(("encrypted", "required"));
                }
            }
            "audit" => {
                // Append-only policy: existing audit objects cannot be overwritten unless
                // explicitly unsealed by an admin.
                if let Some(ex) = existing {
                    let admin_unsealed = caller_tier == "admin"
                        && !ex.sealed
                        && ex.has_tag(AUDIT_UNSEALED_KEY, AUDIT_UNSEALED_VAL);
                    if !admin_unsealed {
                        return Err(errno::ERR_PERM);
                    }
                }
            }
            _ => {}
        }

        Ok(PolicyDecision {
            effective_tier,
            extra_tags,
        })
    }
}

/// Replaces any existing entries for `key` in `tags` with a single authoritative `(key, val)` pair.
pub fn upsert_single_tag(tags: &mut Vec<Tag>, key: &str, val: impl Into<String>) {
    tags.retain(|t| t.key != key);
    tags.push(Tag::new(key, val));
}

/// Stamps all mandatory unspoofable automatic KV tags (`owner`, `kind`, `format`, `created_ns`,
/// `updated_ns`, `sha256`, `tier`, `sealed`) plus validated optional `space` and policy tags.
///
/// Any caller attempt to spoof reserved system keys (`owner`, `created_ns`, `updated_ns`,
/// `sha256`, `tier`, `sealed`) is stripped and overwritten with authoritative values.
pub fn stamp_auto_metadata(
    ctx: &AutoMetaContext<'_>,
    existing: Option<&ObjMeta>,
    caller_tags: &[(&str, &str)],
    data: &[u8],
    mode: PolicyMode,
) -> Result<Vec<Tag>, i64> {
    if !is_valid_owner(ctx.owner) {
        return Err(errno::ERR_INVAL);
    }

    let explicit_kind = caller_tags
        .iter()
        .rev()
        .find(|(k, _)| *k == "kind")
        .map(|(_, v)| *v)
        .filter(|v| !v.is_empty());
    let explicit_format = caller_tags
        .iter()
        .rev()
        .find(|(k, _)| *k == "format")
        .map(|(_, v)| *v)
        .filter(|v| !v.is_empty());

    // Only run full-payload magic/JSON/UTF-8 sniffing if the caller omitted `kind` or `format`.
    let sniffed = if explicit_kind.is_none() || explicit_format.is_none() {
        Some(sniff_kind_and_format(data))
    } else {
        None
    };

    let kind = match explicit_kind {
        None => sniffed.unwrap().0,
        Some(k) => {
            if !is_valid_kind(k) {
                return Err(errno::ERR_INVAL);
            }
            k
        }
    };

    let format_val = match explicit_format {
        None => sniffed.unwrap().1,
        Some(f) => {
            if !is_valid_kind(f) {
                return Err(errno::ERR_INVAL);
            }
            f
        }
    };

    // Resolve optional `space` (caller-controlled scope tag, validated cleanly).
    let caller_space = caller_tags
        .iter()
        .rev()
        .find(|(k, _)| *k == "space")
        .map(|(_, v)| *v);
    let resolved_space: Option<&str> = match caller_space {
        Some(s) => {
            if !is_valid_space(s) {
                return Err(errno::ERR_INVAL);
            }
            Some(s)
        }
        None => match ctx.default_space {
            Some(s) if !s.is_empty() => {
                if !is_valid_space(s) {
                    return Err(errno::ERR_INVAL);
                }
                Some(s)
            }
            _ => None,
        },
    };

    // Enforce policy-bearing OS kinds (`config`, `secret`, `audit`, `bin`, `pkg`).
    let decision = StorePolicy::enforce(kind, ctx, existing, caller_tags, data, mode)?;

    let created_ns = existing
        .and_then(|m| m.created_ns())
        .unwrap_or(ctx.now_ns);
    let updated_ns = ctx.now_ns;
    let sha_hex = sha256_prefix16(data);

    let policy_sets_encrypted = decision.extra_tags.iter().any(|(k, _)| *k == "encrypted");

    let mut out: Vec<Tag> = Vec::with_capacity(caller_tags.len() + RESERVED_SYS_KEYS.len() + 2);

    // Preserve existing `schema` on update when caller omitted it for a config object.
    if kind == "config"
        && !caller_tags.iter().any(|(k, _)| *k == "schema")
        && let Some(ex_schema) = existing.and_then(|m| m.schema())
        && !ex_schema.is_empty()
    {
        out.push(Tag::new("schema", ex_schema));
    }

    // Copy non-reserved caller tags (stripping all spoofable system keys).
    for &(k, v) in caller_tags {
        if k.is_empty() || k.len() > u16::MAX as usize || v.len() > u16::MAX as usize {
            return Err(errno::ERR_INVAL);
        }
        if is_reserved_sys_key(k) || k == "space" || k == AUDIT_UNSEALED_KEY {
            continue;
        }
        if policy_sets_encrypted && k == "encrypted" {
            continue;
        }
        if !out.iter().any(|t| t.key == k && t.val == v) {
            out.push(Tag::new(k, v));
        }
    }

    // Stamp authoritative automatic KVs and policy tags.
    upsert_single_tag(&mut out, "owner", ctx.owner);
    if let Some(sp) = resolved_space {
        upsert_single_tag(&mut out, "space", sp);
    }
    upsert_single_tag(&mut out, "kind", kind);
    upsert_single_tag(&mut out, "format", format_val);
    upsert_single_tag(&mut out, "created_ns", format!("{created_ns}"));
    upsert_single_tag(&mut out, "updated_ns", format!("{updated_ns}"));
    upsert_single_tag(&mut out, "sha256", sha_hex);
    upsert_single_tag(&mut out, "tier", decision.effective_tier);
    upsert_single_tag(&mut out, "sealed", if ctx.sealed { "true" } else { "false" });

    for (k, v) in decision.extra_tags {
        upsert_single_tag(&mut out, k, v);
    }

    Ok(out)
}
