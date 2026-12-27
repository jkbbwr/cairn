//! SSH-2 wire encoding/decoding (RFC 4251 §5), version banner parsing (RFC 4253 §4.2),
//! Ed25519 key/signature blob codecs (RFC 8709), and pure `#![no_std]` base64.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use cairn_crypto::sha256;

/// Server SSH-2 protocol identification string (RFC 4253 §4.2, without trailing CRLF).
pub const SSH_VERSION_STRING: &str = "SSH-2.0-CairnSSH_0.1";

/// Maximum identification line length per RFC 4253 §4.2 (including CRLF).
pub const MAX_BANNER_LEN: usize = 255;

/// SSH-2 message type numbers (RFC 4250, 4252, 4253, 4254, 5656 / 8731).
pub mod msg {
    pub const DISCONNECT: u8 = 1;
    pub const IGNORE: u8 = 2;
    pub const UNIMPLEMENTED: u8 = 3;
    pub const DEBUG: u8 = 4;
    pub const SERVICE_REQUEST: u8 = 5;
    pub const SERVICE_ACCEPT: u8 = 6;
    pub const EXT_INFO: u8 = 7;

    pub const KEXINIT: u8 = 20;
    pub const NEWKEYS: u8 = 21;
    pub const KEX_ECDH_INIT: u8 = 30;
    pub const KEX_ECDH_REPLY: u8 = 31;

    pub const USERAUTH_REQUEST: u8 = 50;
    pub const USERAUTH_FAILURE: u8 = 51;
    pub const USERAUTH_SUCCESS: u8 = 52;
    pub const USERAUTH_BANNER: u8 = 53;
    pub const USERAUTH_PK_OK: u8 = 60;

    pub const GLOBAL_REQUEST: u8 = 80;
    pub const REQUEST_SUCCESS: u8 = 81;
    pub const REQUEST_FAILURE: u8 = 82;

    pub const CHANNEL_OPEN: u8 = 90;
    pub const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
    pub const CHANNEL_OPEN_FAILURE: u8 = 92;
    pub const CHANNEL_WINDOW_ADJUST: u8 = 93;
    pub const CHANNEL_DATA: u8 = 94;
    pub const CHANNEL_EXTENDED_DATA: u8 = 95;
    pub const CHANNEL_EOF: u8 = 96;
    pub const CHANNEL_CLOSE: u8 = 97;
    pub const CHANNEL_REQUEST: u8 = 98;
    pub const CHANNEL_SUCCESS: u8 = 99;
    pub const CHANNEL_FAILURE: u8 = 100;
}

/// SSH-2 disconnect reason codes (RFC 4253 §11.1).
pub mod disconnect {
    pub const HOST_NOT_ALLOWED_TO_CONNECT: u32 = 1;
    pub const PROTOCOL_ERROR: u32 = 2;
    pub const KEY_EXCHANGE_FAILED: u32 = 3;
    pub const MAC_ERROR: u32 = 5;
    pub const SERVICE_NOT_AVAILABLE: u32 = 7;
    pub const PROTOCOL_VERSION_NOT_SUPPORTED: u32 = 8;
    pub const HOST_KEY_NOT_VERIFIABLE: u32 = 9;
    pub const BY_APPLICATION: u32 = 11;
    pub const TOO_MANY_CONNECTIONS: u32 = 12;
    pub const NO_MORE_AUTH_METHODS_AVAILABLE: u32 = 14;
}

/// SSH-2 channel open failure reason codes (RFC 4254 §5.1).
pub mod open_fail {
    pub const ADMINISTRATIVELY_PROHIBITED: u32 = 1;
    pub const CONNECT_FAILED: u32 = 2;
    pub const UNKNOWN_CHANNEL_TYPE: u32 = 3;
    pub const RESOURCE_SHORTAGE: u32 = 4;
}

/// Extended data type code for `stderr` (RFC 4254 §5.2).
pub const SSH_EXTENDED_DATA_STDERR: u32 = 1;

/// Errors produced by the SSH-2 wire codec, crypto transport, KEX, auth, or connection layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshError {
    /// Input ended before the expected field or packet was complete.
    UnexpectedEof,
    /// Malformed wire encoding or invalid UTF-8 / base64.
    InvalidEncoding,
    /// Unsupported SSH protocol version banner (not `SSH-2.0-` or `SSH-1.99-`).
    UnsupportedVersion,
    /// Client and server share no compatible KEX, host key, cipher, or compression algorithm.
    NoCommonAlgorithm(&'static str),
    /// Cryptographic error (e.g. all-zero X25519 shared secret or invalid key length).
    CryptoError(&'static str),
    /// AEAD authentication tag verification failed.
    BadMac,
    /// Packet size exceeded configured limits or padding was invalid.
    InvalidPacket,
    /// Unexpected message received for the current protocol state.
    ProtocolError(&'static str),
    /// Server host key was rejected by the client's `HostKeyPolicy` (possible MITM).
    HostKeyRejected,
    /// User authentication failed (rejected by server).
    AuthFailed,
    /// Referenced channel ID does not exist.
    UnknownChannel(u32),
    /// Peer disconnected or session already closed.
    Disconnected,
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected EOF"),
            Self::InvalidEncoding => f.write_str("invalid SSH wire encoding"),
            Self::UnsupportedVersion => f.write_str("unsupported SSH protocol version"),
            Self::NoCommonAlgorithm(cat) => write!(f, "no common {cat} algorithm"),
            Self::CryptoError(msg) => write!(f, "SSH crypto error: {msg}"),
            Self::BadMac => f.write_str("SSH AEAD MAC verification failed"),
            Self::InvalidPacket => f.write_str("invalid SSH binary packet"),
            Self::ProtocolError(msg) => write!(f, "SSH protocol error: {msg}"),
            Self::HostKeyRejected => f.write_str("server host key rejected"),
            Self::AuthFailed => f.write_str("SSH user authentication failed"),
            Self::UnknownChannel(id) => write!(f, "unknown SSH channel {id}"),
            Self::Disconnected => f.write_str("SSH session disconnected"),
        }
    }
}

/// Zero-copy reader for SSH-2 big-endian wire types (RFC 4251 §5).
#[derive(Clone, Debug)]
pub struct SshReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SshReader<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub fn remaining(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    #[inline]
    pub fn read_u8(&mut self) -> Result<u8, SshError> {
        let b = *self.buf.get(self.pos).ok_or(SshError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b)
    }

    /// Reads an RFC 4251 §5 `boolean` (`0` = false, any non-zero = true).
    #[inline]
    pub fn read_bool(&mut self) -> Result<bool, SshError> {
        Ok(self.read_u8()? != 0)
    }

    #[inline]
    pub fn read_u32(&mut self) -> Result<u32, SshError> {
        let slice = self.read_exact(4)?;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    #[inline]
    pub fn read_exact(&mut self, n: usize) -> Result<&'a [u8], SshError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(SshError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(SshError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    pub fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], SshError> {
        let slice = self.read_exact(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Reads an RFC 4251 §5 `string` (`uint32` length + raw byte slice).
    #[inline]
    pub fn read_bytes(&mut self) -> Result<&'a [u8], SshError> {
        let len = self.read_u32()? as usize;
        self.read_exact(len)
    }

    /// Reads a UTF-8 SSH `string`.
    #[inline]
    pub fn read_str(&mut self) -> Result<&'a str, SshError> {
        let raw = self.read_bytes()?;
        core::str::from_utf8(raw).map_err(|_| SshError::InvalidEncoding)
    }

    /// Reads an RFC 4251 §5 comma-separated `name-list`.
    pub fn read_name_list(&mut self) -> Result<Vec<&'a str>, SshError> {
        let s = self.read_str()?;
        if s.is_empty() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for item in s.split(',') {
            if item.is_empty() || !item.is_ascii() {
                return Err(SshError::InvalidEncoding);
            }
            names.push(item);
        }
        Ok(names)
    }

    /// Reads an RFC 4251 §5 `mpint`, validating minimal two's-complement encoding and returning
    /// the raw big-endian payload bytes.
    pub fn read_mpint_raw(&mut self) -> Result<&'a [u8], SshError> {
        let raw = self.read_bytes()?;
        if raw.is_empty() {
            return Ok(raw);
        }
        // RFC 4251 §5: unnecessary leading 0x00 (or 0xFF for negative) bytes are forbidden.
        if raw[0] == 0x00 && (raw.len() == 1 || (raw[1] & 0x80) == 0) {
            return Err(SshError::InvalidEncoding);
        }
        if raw[0] == 0xFF && raw.len() > 1 && (raw[1] & 0x80) != 0 {
            return Err(SshError::InvalidEncoding);
        }
        Ok(raw)
    }

    /// Reads a non-negative RFC 4251 §5 `mpint`, stripping any sign-padding leading `0x00` byte.
    pub fn read_mpint_unsigned(&mut self) -> Result<&'a [u8], SshError> {
        let raw = self.read_mpint_raw()?;
        if raw.is_empty() {
            return Ok(raw);
        }
        if (raw[0] & 0x80) != 0 {
            return Err(SshError::InvalidEncoding);
        }
        if raw[0] == 0x00 {
            Ok(&raw[1..])
        } else {
            Ok(raw)
        }
    }
}

/// Owned writer for SSH-2 big-endian wire types (RFC 4251 §5).
#[derive(Clone, Debug, Default)]
pub struct SshWriter {
    buf: Vec<u8>,
}

impl SshWriter {
    #[inline]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    #[inline]
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[inline]
    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }

    #[inline]
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    #[inline]
    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Writes an RFC 4251 §5 `string` (`uint32` length prefix + bytes).
    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    /// Writes a UTF-8 SSH `string`.
    #[inline]
    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    /// Writes an RFC 4251 §5 comma-separated `name-list`.
    pub fn write_name_list(&mut self, names: &[&str]) {
        let total_len: usize = names.iter().map(|s| s.len()).sum::<usize>()
            + names.len().saturating_sub(1);
        self.write_u32(total_len as u32);
        for (i, name) in names.iter().enumerate() {
            if i > 0 {
                self.buf.push(b',');
            }
            self.buf.extend_from_slice(name.as_bytes());
        }
    }

    /// Encodes a non-negative big-endian integer slice as an RFC 4251 §5 `mpint`.
    ///
    /// Strips leading `0x00` bytes; encodes zero as length `0`; prepends a single `0x00`
    /// byte if the most significant bit of the first non-zero byte is set.
    pub fn write_mpint(&mut self, big_endian_unsigned: &[u8]) {
        let first_nz = big_endian_unsigned
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(big_endian_unsigned.len());
        let trimmed = &big_endian_unsigned[first_nz..];
        if trimmed.is_empty() {
            self.write_u32(0);
        } else if (trimmed[0] & 0x80) != 0 {
            self.write_u32((trimmed.len() + 1) as u32);
            self.buf.push(0x00);
            self.buf.extend_from_slice(trimmed);
        } else {
            self.write_u32(trimmed.len() as u32);
            self.buf.extend_from_slice(trimmed);
        }
    }
}

/// Parses a client SSH-2 protocol version exchange line from `buf` (RFC 4253 §4.2).
///
/// Returns:
/// - `Ok(None)` if the terminating `\n` has not arrived yet.
/// - `Ok(Some((version_string, consumed_bytes)))` where `version_string` excludes `\r\n` / `\n`.
/// - `Err(SshError::UnsupportedVersion)` if the banner is oversized or not SSH-2.0 / SSH-1.99.
pub fn parse_version_banner(buf: &[u8]) -> Result<Option<(String, usize)>, SshError> {
    let Some(lf_pos) = buf.iter().position(|&b| b == b'\n') else {
        if buf.len() > MAX_BANNER_LEN {
            return Err(SshError::UnsupportedVersion);
        }
        return Ok(None);
    };
    let consumed = lf_pos + 1;
    if consumed > MAX_BANNER_LEN {
        return Err(SshError::UnsupportedVersion);
    }
    let line = if lf_pos > 0 && buf[lf_pos - 1] == b'\r' {
        &buf[..lf_pos - 1]
    } else {
        &buf[..lf_pos]
    };
    let text = core::str::from_utf8(line).map_err(|_| SshError::UnsupportedVersion)?;
    if !text.starts_with("SSH-2.0-") && !text.starts_with("SSH-1.99-") {
        return Err(SshError::UnsupportedVersion);
    }
    Ok(Some((String::from(text), consumed)))
}

/// Parses a server SSH-2 protocol version exchange banner from `buf` (RFC 4253 §4.2).
///
/// Unlike [`parse_version_banner`], permits up to 32 pre-banner identification lines that do
/// not begin with `"SSH-"` before the server's `SSH-2.0-...` line, per RFC 4253 §4.2.
pub fn parse_server_version_banner(buf: &[u8]) -> Result<Option<(String, usize)>, SshError> {
    const MAX_PRE_BANNER_LINES: usize = 32;
    let mut offset = 0usize;
    let mut lines = 0usize;

    loop {
        let rest = &buf[offset..];
        let Some(lf_pos) = rest.iter().position(|&b| b == b'\n') else {
            if rest.len() > MAX_BANNER_LEN {
                return Err(SshError::UnsupportedVersion);
            }
            return Ok(None);
        };
        let line_consumed = lf_pos + 1;
        if line_consumed > MAX_BANNER_LEN {
            return Err(SshError::UnsupportedVersion);
        }
        let line = if lf_pos > 0 && rest[lf_pos - 1] == b'\r' {
            &rest[..lf_pos - 1]
        } else {
            &rest[..lf_pos]
        };
        if line.starts_with(b"SSH-") {
            let text = core::str::from_utf8(line).map_err(|_| SshError::UnsupportedVersion)?;
            if !text.starts_with("SSH-2.0-") && !text.starts_with("SSH-1.99-") {
                return Err(SshError::UnsupportedVersion);
            }
            return Ok(Some((String::from(text), offset + line_consumed)));
        }
        offset += line_consumed;
        lines += 1;
        if lines > MAX_PRE_BANNER_LINES {
            return Err(SshError::UnsupportedVersion);
        }
    }
}

/// Encodes an Ed25519 public key into the RFC 8709 §4 SSH public key blob:
/// `string("ssh-ed25519") || string(32-byte key)`.
pub fn encode_ed25519_pubkey_blob(pk: &[u8; 32]) -> Vec<u8> {
    let mut w = SshWriter::with_capacity(4 + 11 + 4 + 32);
    w.write_str("ssh-ed25519");
    w.write_bytes(pk);
    w.into_vec()
}

/// Decodes an RFC 8709 §4 `ssh-ed25519` public key blob into the raw 32-byte key.
pub fn decode_ed25519_pubkey_blob(blob: &[u8]) -> Result<[u8; 32], SshError> {
    let mut r = SshReader::new(blob);
    let alg = r.read_str()?;
    if alg != "ssh-ed25519" {
        return Err(SshError::InvalidEncoding);
    }
    let key_bytes = r.read_bytes()?;
    if key_bytes.len() != 32 || !r.is_empty() {
        return Err(SshError::InvalidEncoding);
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(key_bytes);
    Ok(pk)
}

/// Encodes an Ed25519 signature into the RFC 8709 §6 SSH signature blob:
/// `string("ssh-ed25519") || string(64-byte sig)`.
pub fn encode_ed25519_sig_blob(sig: &[u8; 64]) -> Vec<u8> {
    let mut w = SshWriter::with_capacity(4 + 11 + 4 + 64);
    w.write_str("ssh-ed25519");
    w.write_bytes(sig);
    w.into_vec()
}

/// Decodes an RFC 8709 §6 `ssh-ed25519` signature blob into the raw 64-byte signature.
pub fn decode_ed25519_sig_blob(blob: &[u8]) -> Result<[u8; 64], SshError> {
    let mut r = SshReader::new(blob);
    let alg = r.read_str()?;
    if alg != "ssh-ed25519" {
        return Err(SshError::InvalidEncoding);
    }
    let sig_bytes = r.read_bytes()?;
    if sig_bytes.len() != 64 || !r.is_empty() {
        return Err(SshError::InvalidEncoding);
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(sig_bytes);
    Ok(sig)
}

/// Formats an OpenSSH `SHA256:<base64>` fingerprint for an Ed25519 public key.
pub fn ed25519_fingerprint_sha256(pk: &[u8; 32]) -> String {
    let blob = encode_ed25519_pubkey_blob(pk);
    let digest = sha256(&blob);
    format!("SHA256:{}", base64_encode(&digest, false))
}

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Pure `#![no_std]` RFC 4648 standard base64 encoder.
pub fn base64_encode(input: &[u8], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(triple & 0x3F) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

#[inline]
fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Pure `#![no_std]` RFC 4648 standard base64 decoder (accepts padded or unpadded input).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, SshError> {
    let bytes = input.as_bytes();
    let trimmed = bytes
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let mut pad_count = 0usize;
    let mut data_end = trimmed.len();
    while data_end > 0 && trimmed[data_end - 1] == b'=' {
        pad_count += 1;
        data_end -= 1;
    }
    if pad_count > 2 {
        return Err(SshError::InvalidEncoding);
    }
    // If padding is present, total length must be a multiple of 4.
    if pad_count > 0 && !trimmed.len().is_multiple_of(4) {
        return Err(SshError::InvalidEncoding);
    }

    let data = &trimmed[..data_end];
    if data.len() % 4 == 1 {
        return Err(SshError::InvalidEncoding);
    }

    let mut out = Vec::with_capacity((data.len() * 3) / 4);
    let mut i = 0;
    while i < data.len() {
        let rem = data.len() - i;
        let v0 = b64_val(data[i]).ok_or(SshError::InvalidEncoding)? as u32;
        let v1 = b64_val(data[i + 1]).ok_or(SshError::InvalidEncoding)? as u32;
        if rem >= 4 {
            let v2 = b64_val(data[i + 2]).ok_or(SshError::InvalidEncoding)? as u32;
            let v3 = b64_val(data[i + 3]).ok_or(SshError::InvalidEncoding)? as u32;
            let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
            out.push(((triple >> 16) & 0xFF) as u8);
            out.push(((triple >> 8) & 0xFF) as u8);
            out.push((triple & 0xFF) as u8);
            i += 4;
        } else if rem == 3 {
            let v2 = b64_val(data[i + 2]).ok_or(SshError::InvalidEncoding)? as u32;
            if (v2 & 0x03) != 0 {
                return Err(SshError::InvalidEncoding);
            }
            let triple = (v0 << 18) | (v1 << 12) | (v2 << 6);
            out.push(((triple >> 16) & 0xFF) as u8);
            out.push(((triple >> 8) & 0xFF) as u8);
            i += 3;
        } else {
            // rem == 2
            if (v1 & 0x0F) != 0 {
                return Err(SshError::InvalidEncoding);
            }
            let triple = (v0 << 18) | (v1 << 12);
            out.push(((triple >> 16) & 0xFF) as u8);
            i += 2;
        }
    }
    Ok(out)
}
