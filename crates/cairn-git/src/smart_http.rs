//! Git Smart HTTP(S) v1 wire protocol (`pkt-line`, ref discovery, `git-upload-pack`, side-band-64k).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{GitError, GitResult};
use crate::pack::PACK_MAGIC;
use crate::repo::is_safe_branch_name;
use crate::sha1::Oid;

/// `pkt-line` flush packet (`0000`).
pub const PKT_FLUSH: &[u8; 4] = b"0000";

/// Decoded `pkt-line` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PktLine<'a> {
    Flush,
    Delim,
    ResponseEnd,
    Data(&'a [u8]),
}

/// Encode a `pkt-line` payload with its 4-character lowercase hexadecimal length prefix.
pub fn encode_pkt_line(payload: &[u8]) -> Vec<u8> {
    let total = payload.len() + 4;
    let hdr = format!("{total:04x}");
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode one `pkt-line` from the start of `input`, returning `(frame, bytes_consumed)`.
pub fn next_pkt_line(input: &[u8]) -> GitResult<Option<(PktLine<'_>, usize)>> {
    if input.is_empty() {
        return Ok(None);
    }
    if input.len() < 4 {
        return Err(GitError::CorruptSmartHttp("truncated pkt-line length prefix"));
    }
    let len_str = core::str::from_utf8(&input[..4])
        .map_err(|_| GitError::CorruptSmartHttp("non-UTF8 pkt-line length"))?;
    let len = usize::from_str_radix(len_str, 16)
        .map_err(|_| GitError::CorruptSmartHttp("invalid hex pkt-line length"))?;
    match len {
        0 => Ok(Some((PktLine::Flush, 4))),
        1 => Ok(Some((PktLine::Delim, 4))),
        2 => Ok(Some((PktLine::ResponseEnd, 4))),
        3 => Err(GitError::CorruptSmartHttp("invalid pkt-line length 0003")),
        n => {
            if n > input.len() {
                return Err(GitError::CorruptSmartHttp("truncated pkt-line payload"));
            }
            Ok(Some((PktLine::Data(&input[4..n]), n)))
        }
    }
}

/// Decode all `pkt-line` frames in `input`.
pub fn decode_pkt_lines(input: &[u8]) -> GitResult<Vec<PktLine<'_>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let Some((pkt, consumed)) = next_pkt_line(&input[pos..])? else {
            break;
        };
        out.push(pkt);
        pos += consumed;
    }
    Ok(out)
}

/// Parsed response from `GET <repo>/info/refs?service=git-upload-pack`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefAdvertisement {
    pub head_symref: Option<String>,
    pub capabilities: Vec<String>,
    pub refs: Vec<(String, Oid)>,
}

impl RefAdvertisement {
    /// Returns `true` if the server advertised the given capability (by name or `key=val` prefix).
    pub fn has_capability(&self, cap: &str) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == cap || c.split_once('=').is_some_and(|(k, _)| k == cap))
    }

    /// Pick the default branch name and target OID to clone.
    pub fn default_branch(&self) -> Option<(String, Oid)> {
        if let Some(ref sym) = self.head_symref {
            if let Some(short) = sym.strip_prefix("refs/heads/")
                && is_safe_branch_name(short)
                && let Some((_, oid)) = self.refs.iter().find(|(name, _)| name == sym)
            {
                return Some((String::from(short), *oid));
            }
        }
        if let Some((_, head_oid)) = self.refs.iter().find(|(name, _)| name == "HEAD") {
            if let Some((bname, oid)) = self.refs.iter().find(|(name, oid)| {
                name.strip_prefix("refs/heads/")
                    .is_some_and(is_safe_branch_name)
                    && oid == head_oid
            }) {
                let short = bname.strip_prefix("refs/heads/").unwrap_or("main");
                return Some((String::from(short), *oid));
            }
            return Some((String::from("main"), *head_oid));
        }
        for preferred in ["refs/heads/main", "refs/heads/master"] {
            if let Some((bname, oid)) = self.refs.iter().find(|(name, _)| name == preferred) {
                let short = bname.strip_prefix("refs/heads/").unwrap_or("main");
                return Some((String::from(short), *oid));
            }
        }
        self.refs.iter().find_map(|(name, oid)| {
            let short = name.strip_prefix("refs/heads/")?;
            is_safe_branch_name(short).then(|| (String::from(short), *oid))
        })
    }
}

/// Parse a Git Smart HTTP `/info/refs?service=git-upload-pack` response body.
pub fn parse_ref_advertisement(body: &[u8]) -> GitResult<RefAdvertisement> {
    let lines = decode_pkt_lines(body)?;
    let mut head_symref: Option<String> = None;
    let mut capabilities: Vec<String> = Vec::new();
    let mut refs: Vec<(String, Oid)> = Vec::new();
    let mut seen_first_ref = false;

    for pkt in lines {
        let PktLine::Data(raw) = pkt else {
            continue;
        };
        if raw.starts_with(b"# service=") {
            continue;
        }
        // Trim trailing LF if present.
        let line = raw.strip_suffix(b"\n").unwrap_or(raw);
        let (ref_part, cap_part) = match line.iter().position(|&b| b == 0) {
            Some(nul) => (&line[..nul], Some(&line[nul + 1..])),
            None => (line, None),
        };

        if !seen_first_ref {
            seen_first_ref = true;
            if let Some(caps_bytes) = cap_part {
                let caps_str = core::str::from_utf8(caps_bytes)
                    .map_err(|_| GitError::CorruptSmartHttp("non-UTF8 capabilities"))?;
                for cap in caps_str.split_whitespace() {
                    if let Some(sym) = cap.strip_prefix("symref=HEAD:") {
                        head_symref = Some(String::from(sym));
                    }
                    capabilities.push(String::from(cap));
                }
            }
        }

        let ref_str = core::str::from_utf8(ref_part)
            .map_err(|_| GitError::CorruptSmartHttp("non-UTF8 ref advertisement line"))?;
        let Some((hex, name)) = ref_str.split_once(' ') else {
            continue;
        };
        if hex.len() != 40 {
            continue;
        }
        let oid = Oid::from_hex(hex)?;
        // Empty repo advertises `0000... capabilities^{}` — skip pseudo-ref.
        if oid.is_zero() && name == "capabilities^{}" {
            continue;
        }
        refs.push((String::from(name), oid));
    }

    Ok(RefAdvertisement {
        head_symref,
        capabilities,
        refs,
    })
}

/// Build a `POST <repo>/git-upload-pack` request body (`want`/`done` negotiation).
pub fn build_upload_pack_request(wants: &[Oid], capabilities: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, oid) in wants.iter().enumerate() {
        let line = if idx == 0 && !capabilities.is_empty() {
            let caps = capabilities.join(" ");
            format!("want {} {caps}\n", oid.to_hex())
        } else {
            format!("want {}\n", oid.to_hex())
        };
        out.extend_from_slice(&encode_pkt_line(line.as_bytes()));
    }
    out.extend_from_slice(PKT_FLUSH);
    out.extend_from_slice(&encode_pkt_line(b"done\n"));
    out
}

/// Demultiplexed `git-upload-pack` response containing the raw Packfile v2 and progress messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadPackResponse {
    pub pack: Vec<u8>,
    pub progress: Vec<String>,
    pub nak: bool,
}

/// Parse a `git-upload-pack` HTTP response body, demuxing `side-band` / `side-band-64k`
/// channels (`1` = pack data, `2` = progress, `3` = error) or falling back to a raw `PACK` stream.
pub fn parse_upload_pack_response(body: &[u8]) -> GitResult<UploadPackResponse> {
    let mut pack = Vec::new();
    let mut progress = Vec::new();
    let mut nak = false;
    let mut pos = 0usize;

    while pos < body.len() {
        // Non-sideband servers send raw `PACK...` right after `0008NAK\n`.
        if body[pos..].starts_with(PACK_MAGIC) {
            pack.extend_from_slice(&body[pos..]);
            break;
        }

        let Some((pkt, consumed)) = next_pkt_line(&body[pos..])? else {
            break;
        };
        pos += consumed;

        match pkt {
            PktLine::Flush | PktLine::Delim | PktLine::ResponseEnd => {}
            PktLine::Data(payload) => {
                if payload == b"NAK\n" || payload == b"NAK" {
                    nak = true;
                    continue;
                }
                if payload.starts_with(b"ACK ") {
                    continue;
                }
                if payload.is_empty() {
                    continue;
                }
                match payload[0] {
                    1 => pack.extend_from_slice(&payload[1..]),
                    2 => {
                        let msg = core::str::from_utf8(&payload[1..]).unwrap_or("");
                        if !msg.is_empty() {
                            progress.push(String::from(msg));
                        }
                    }
                    3 => {
                        return Err(GitError::CorruptSmartHttp("remote error on sideband channel 3"));
                    }
                    _ => {
                        // Tolerate plain pkt-lines if unrecognized.
                    }
                }
            }
        }
    }

    if !pack.starts_with(PACK_MAGIC) {
        return Err(GitError::CorruptSmartHttp(
            "upload-pack response did not contain a PACK stream",
        ));
    }

    Ok(UploadPackResponse {
        pack,
        progress,
        nak,
    })
}

/// Build the Smart HTTP ref-discovery URL for a repository base URL.
pub fn info_refs_url(repo_url: &str) -> String {
    let base = repo_url.trim_end_matches('/');
    format!("{base}/info/refs?service=git-upload-pack")
}

/// Build the Smart HTTP `git-upload-pack` endpoint URL for a repository base URL.
pub fn upload_pack_url(repo_url: &str) -> String {
    let base = repo_url.trim_end_matches('/');
    format!("{base}/git-upload-pack")
}

/// Infer the local destination directory name from a clone URL
/// (e.g., `https://github.com/user/cairn.git` -> `"cairn"`).
pub fn default_clone_dir(repo_url: &str) -> String {
    let trimmed = repo_url.trim_end_matches('/');
    let last = trimmed.rsplit('/').next().unwrap_or("repo");
    let stripped = last.strip_suffix(".git").unwrap_or(last);
    if stripped.is_empty()
        || stripped == "."
        || stripped == ".."
        || stripped.contains('\\')
        || stripped.contains('\0')
    {
        String::from("repo")
    } else {
        String::from(stripped)
    }
}
