//! `#![no_std]` + `alloc` RFC 8446 TLS 1.3 server state machine.
//!
//! Supports `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), `TLS_AES_256_GCM_SHA384` (`0x1302`),
//! and `TLS_AES_128_GCM_SHA256` (`0x1301`) with X25519 ECDH key exchange, pluggable
//! [`TlsSigner`] authentication (including built-in [`Ed25519Signer`] and future remote
//! `vault-svc` signing oracles), post-handshake `KeyUpdate` rotation, `close_notify`, and
//! volatile zeroization of secret key material on [`Drop`].

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use cairn_abi::errno;

use super::handshake::tls13_server_cert_verify_bytes;
use super::key_schedule::{TlsSecret, Transcript};
use super::record::{TrafficKeys, wrap_handshake_msg, wrap_plaintext_record};
use super::{
    CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE,
    EXT_KEY_SHARE, EXT_SERVER_NAME, EXT_SIGNATURE_ALGORITHMS, EXT_SUPPORTED_VERSIONS,
    HELLO_RETRY_REQUEST_RANDOM, HS_CERTIFICATE, HS_CERTIFICATE_VERIFY, HS_CLIENT_HELLO,
    HS_ENCRYPTED_EXTENSIONS, HS_FINISHED, HS_KEY_UPDATE, HS_SERVER_HELLO, MAX_CIPHERTEXT_RECORD,
    MAX_PLAINTEXT_FRAG, NAMED_GROUP_X25519, SIG_SCHEME_ED25519, TLS_AES_128_GCM_SHA256,
    TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_VERSION_1_2, TLS_VERSION_1_3,
    TlsError, ct_eq, ed25519_public_key, ed25519_sign, x25519, x25519_public_key, zeroize_bytes,
};

/// Default server cipher suite preference order.
const DEFAULT_SERVER_CIPHERS: [u16; 3] = [
    TLS_CHACHA20_POLY1305_SHA256,
    TLS_AES_256_GCM_SHA384,
    TLS_AES_128_GCM_SHA256,
];

/// Pluggable TLS 1.3 `CertificateVerify` signing provider (RFC 8446 §4.4.3).
///
/// Receives the complete RFC 8446 §4.4.3 signing input (`64 * 0x20 || "TLS 1.3, server
/// CertificateVerify\0" || transcript_hash`) and returns the raw TLS signature bytes.
/// Designed so both local keys ([`Ed25519Signer`]) and remote IPC signing oracles
/// (`vault-svc`) plug directly into [`Tls13Server`] without altering the state machine.
pub trait TlsSigner {
    /// TLS 1.3 `SignatureScheme` wire identifier (e.g. `SIG_SCHEME_ED25519 = 0x0807`).
    fn algorithm(&self) -> u16;

    /// Signs `transcript_input` and returns the raw signature bytes.
    fn sign(&self, transcript_input: &[u8]) -> Result<Vec<u8>, i64>;
}

impl<T: TlsSigner + ?Sized> TlsSigner for &T {
    #[inline]
    fn algorithm(&self) -> u16 {
        (**self).algorithm()
    }

    #[inline]
    fn sign(&self, transcript_input: &[u8]) -> Result<Vec<u8>, i64> {
        (**self).sign(transcript_input)
    }
}

impl<T: TlsSigner + ?Sized> TlsSigner for Arc<T> {
    #[inline]
    fn algorithm(&self) -> u16 {
        (**self).algorithm()
    }

    #[inline]
    fn sign(&self, transcript_input: &[u8]) -> Result<Vec<u8>, i64> {
        (**self).sign(transcript_input)
    }
}

/// Built-in Ed25519 (`0x0807`) [`TlsSigner`] holding a 32-byte RFC 8032 private seed.
///
/// Scrubs its private seed via volatile writes on [`Drop`].
pub struct Ed25519Signer {
    seed: [u8; 32],
}

impl Ed25519Signer {
    /// Creates an [`Ed25519Signer`] from a 32-byte RFC 8032 private seed.
    pub const fn new(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// Derives the corresponding 32-byte compressed Ed25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        ed25519_public_key(&self.seed)
    }
}

impl Drop for Ed25519Signer {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
    }
}

impl TlsSigner for Ed25519Signer {
    #[inline]
    fn algorithm(&self) -> u16 {
        SIG_SCHEME_ED25519
    }

    fn sign(&self, transcript_input: &[u8]) -> Result<Vec<u8>, i64> {
        Ok(ed25519_sign(&self.seed, transcript_input).to_vec())
    }
}

/// TLS 1.3 handshake lifecycle state for [`Tls13Server`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsServerState {
    /// Waiting for client `ClientHello`.
    AwaitingClientHello,
    /// Server handshake flight emitted; waiting for client `Finished`.
    AwaitingClientFinished,
    /// Handshake complete; encrypted application data can flow bidirectionally.
    Established,
    /// Connection closed (`close_notify` sent or received).
    Closed,
}

/// Output emitted by [`Tls13Server::process_client_bytes_typed`] /
/// [`Tls13Server::process_client_bytes`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerStepOutput {
    /// Raw TLS records to transmit to the peer (server handshake flight or post-handshake
    /// `KeyUpdate` responses).
    pub tx_records: Vec<u8>,
    /// Decrypted application-layer plaintext received from the client.
    pub app_data: Vec<u8>,
    /// `true` if the client sent a TLS `close_notify` alert.
    pub closed: bool,
}

/// Parsed fields extracted from a client's TLS 1.3 `ClientHello`.
struct ParsedClientHello {
    session_id: Vec<u8>,
    cipher_suite: u16,
    client_x25519_pub: [u8; 32],
    sni: Option<String>,
}

/// Pure `#![no_std]` RFC 8446 TLS 1.3 server supporting
/// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), `TLS_AES_256_GCM_SHA384` (`0x1302`),
/// and `TLS_AES_128_GCM_SHA256` (`0x1301`) with `x25519` ECDH and pluggable [`TlsSigner`].
pub struct Tls13Server<S: TlsSigner> {
    signer: S,
    cert_chain_der: Vec<Vec<u8>>,
    server_random: [u8; 32],
    ephemeral_secret: [u8; 32],
    allowed_ciphers: Vec<u16>,
    emit_compat_ccs: bool,
    state: TlsServerState,
    cipher_suite: Option<u16>,
    client_sni: Option<String>,
    transcript: Transcript,
    rx_wire_buf: Vec<u8>,
    rx_hs_buf: Vec<u8>,
    pending_tx: Vec<u8>,
    client_hs_traffic: TlsSecret,
    master_secret: TlsSecret,
    client_app_traffic: TlsSecret,
    server_app_traffic: TlsSecret,
    tx_keys: Option<TrafficKeys>,
    rx_keys: Option<TrafficKeys>,
    app_tx_keys: Option<TrafficKeys>,
    app_rx_keys: Option<TrafficKeys>,
    last_error: Option<TlsError>,
}

impl<S: TlsSigner> Drop for Tls13Server<S> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ephemeral_secret);
        zeroize_bytes(&mut self.server_random);
        self.client_hs_traffic.zeroize();
        self.master_secret.zeroize();
        self.client_app_traffic.zeroize();
        self.server_app_traffic.zeroize();
        self.tx_keys = None;
        self.rx_keys = None;
        self.app_tx_keys = None;
        self.app_rx_keys = None;
    }
}

impl<S: TlsSigner> Tls13Server<S> {
    /// Creates a new [`Tls13Server`] with a leaf-first DER certificate chain, a pluggable
    /// [`TlsSigner`], and caller-supplied 32-byte `server_random` and `ephemeral_secret`
    /// (sourced from `OP_RANDOM` on Cairn OS).
    pub fn new(
        signer: S,
        cert_chain_der: Vec<Vec<u8>>,
        mut server_random: [u8; 32],
        ephemeral_secret: [u8; 32],
    ) -> Self {
        // Guard against the astronomically improbable collision with the HRR sentinel.
        if server_random == HELLO_RETRY_REQUEST_RANDOM {
            server_random[0] ^= 0x01;
        }
        Self {
            signer,
            cert_chain_der,
            server_random,
            ephemeral_secret,
            allowed_ciphers: DEFAULT_SERVER_CIPHERS.to_vec(),
            emit_compat_ccs: true,
            state: TlsServerState::AwaitingClientHello,
            cipher_suite: None,
            client_sni: None,
            transcript: Transcript::new_dual(),
            rx_wire_buf: Vec::new(),
            rx_hs_buf: Vec::new(),
            pending_tx: Vec::new(),
            client_hs_traffic: TlsSecret::zeros(false),
            master_secret: TlsSecret::zeros(false),
            client_app_traffic: TlsSecret::zeros(false),
            server_app_traffic: TlsSecret::zeros(false),
            tx_keys: None,
            rx_keys: None,
            app_tx_keys: None,
            app_rx_keys: None,
            last_error: None,
        }
    }

    /// Restricts or reorders the server's preferred TLS 1.3 cipher suites.
    /// Unknown suite IDs are ignored.
    pub fn with_cipher_suites(mut self, suites: &[u16]) -> Self {
        self.allowed_ciphers = suites
            .iter()
            .copied()
            .filter(|&c| {
                c == TLS_CHACHA20_POLY1305_SHA256
                    || c == TLS_AES_256_GCM_SHA384
                    || c == TLS_AES_128_GCM_SHA256
            })
            .collect();
        self
    }

    /// Controls whether the server emits a legacy middlebox-compatibility
    /// `ChangeCipherSpec` record after `ServerHello` (enabled by default per RFC 8446 §D.4).
    pub fn with_compat_ccs(mut self, emit: bool) -> Self {
        self.emit_compat_ccs = emit;
        self
    }

    /// Returns the current [`TlsServerState`].
    #[inline]
    pub fn state(&self) -> TlsServerState {
        self.state
    }

    /// Returns `true` once client `Finished` has been verified and application data can flow.
    #[inline]
    pub fn is_established(&self) -> bool {
        self.state == TlsServerState::Established
    }

    /// Returns the negotiated TLS 1.3 cipher suite once `ClientHello` has been processed.
    #[inline]
    pub fn cipher_suite(&self) -> Option<u16> {
        self.cipher_suite
    }

    /// Returns the client's Server Name Indication (SNI) hostname, if sent in `ClientHello`.
    #[inline]
    pub fn client_sni(&self) -> Option<&str> {
        self.client_sni.as_deref()
    }

    /// Returns the most recent structured [`TlsError`] encountered by this server, if any.
    #[inline]
    pub fn last_error(&self) -> Option<TlsError> {
        self.last_error
    }

    /// Drains any pending encrypted TLS control records queued by post-handshake
    /// processing (for example, a `KeyUpdate(update_not_requested)` reply).
    pub fn take_pending_tx(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.pending_tx)
    }

    #[cfg(test)]
    pub(super) fn client_hs_traffic(&self) -> &TlsSecret {
        &self.client_hs_traffic
    }

    fn parse_client_hello(&self, hs_msg: &[u8]) -> Result<ParsedClientHello, TlsError> {
        if hs_msg.len() < 4 || hs_msg[0] != HS_CLIENT_HELLO {
            return Err(TlsError::UnexpectedMessage);
        }
        let body = &hs_msg[4..];
        if body.len() < 2 + 32 + 1 {
            return Err(TlsError::InvalidRecord);
        }

        let legacy_ver = u16::from_be_bytes([body[0], body[1]]);
        if legacy_ver != TLS_VERSION_1_2 {
            return Err(TlsError::UnexpectedMessage);
        }

        let mut pos = 2 + 32;
        let sid_len = body[pos] as usize;
        pos += 1;
        if sid_len > 32 || pos + sid_len + 2 > body.len() {
            return Err(TlsError::InvalidRecord);
        }
        let session_id = body[pos..pos + sid_len].to_vec();
        pos += sid_len;

        let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if cs_len < 2 || (cs_len & 1) != 0 || pos + cs_len + 1 > body.len() {
            return Err(TlsError::InvalidRecord);
        }
        let cs_bytes = &body[pos..pos + cs_len];
        pos += cs_len;

        // Negotiate cipher suite using server preference order.
        let cipher_suite = self
            .allowed_ciphers
            .iter()
            .copied()
            .find(|&preferred| {
                cs_bytes
                    .chunks_exact(2)
                    .any(|pair| u16::from_be_bytes([pair[0], pair[1]]) == preferred)
            })
            .ok_or(TlsError::UnexpectedMessage)?;

        let comp_len = body[pos] as usize;
        pos += 1;
        if comp_len == 0 || pos + comp_len + 2 > body.len() {
            return Err(TlsError::InvalidRecord);
        }
        if !body[pos..pos + comp_len].contains(&0) {
            return Err(TlsError::InvalidRecord);
        }
        pos += comp_len;

        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if pos + exts_len != body.len() {
            return Err(TlsError::InvalidRecord);
        }
        let exts_end = pos + exts_len;

        let required_sig_alg = self.signer.algorithm();
        let mut supports_tls13 = false;
        let mut supports_sig_alg = false;
        let mut client_x25519_pub: Option<[u8; 32]> = None;
        let mut sni: Option<String> = None;

        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > exts_end {
                return Err(TlsError::InvalidRecord);
            }
            let ed = &body[pos..pos + ext_len];
            pos += ext_len;

            match ext_type {
                EXT_SUPPORTED_VERSIONS => {
                    if ed.is_empty() {
                        return Err(TlsError::InvalidRecord);
                    }
                    let list_len = ed[0] as usize;
                    if (list_len & 1) != 0 || 1 + list_len != ed.len() {
                        return Err(TlsError::InvalidRecord);
                    }
                    for pair in ed[1..].chunks_exact(2) {
                        if u16::from_be_bytes([pair[0], pair[1]]) == TLS_VERSION_1_3 {
                            supports_tls13 = true;
                        }
                    }
                }
                EXT_KEY_SHARE => {
                    if ed.len() < 2 {
                        return Err(TlsError::InvalidRecord);
                    }
                    let shares_len = u16::from_be_bytes([ed[0], ed[1]]) as usize;
                    if 2 + shares_len != ed.len() {
                        return Err(TlsError::InvalidRecord);
                    }
                    let mut ks_pos = 2;
                    while ks_pos + 4 <= ed.len() {
                        let group = u16::from_be_bytes([ed[ks_pos], ed[ks_pos + 1]]);
                        let klen = u16::from_be_bytes([ed[ks_pos + 2], ed[ks_pos + 3]]) as usize;
                        ks_pos += 4;
                        if ks_pos + klen > ed.len() {
                            return Err(TlsError::InvalidRecord);
                        }
                        if group == NAMED_GROUP_X25519 && klen == 32 && client_x25519_pub.is_none()
                        {
                            let mut pk = [0u8; 32];
                            pk.copy_from_slice(&ed[ks_pos..ks_pos + 32]);
                            client_x25519_pub = Some(pk);
                        }
                        ks_pos += klen;
                    }
                    if ks_pos != ed.len() {
                        return Err(TlsError::InvalidRecord);
                    }
                }
                EXT_SIGNATURE_ALGORITHMS => {
                    if ed.len() < 2 {
                        return Err(TlsError::InvalidRecord);
                    }
                    let list_len = u16::from_be_bytes([ed[0], ed[1]]) as usize;
                    if (list_len & 1) != 0 || 2 + list_len != ed.len() {
                        return Err(TlsError::InvalidRecord);
                    }
                    for pair in ed[2..].chunks_exact(2) {
                        if u16::from_be_bytes([pair[0], pair[1]]) == required_sig_alg {
                            supports_sig_alg = true;
                        }
                    }
                }
                EXT_SERVER_NAME => {
                    if ed.len() >= 2 {
                        let list_len = u16::from_be_bytes([ed[0], ed[1]]) as usize;
                        if 2 + list_len == ed.len() {
                            let mut sn_pos = 2;
                            while sn_pos + 3 <= ed.len() {
                                let name_type = ed[sn_pos];
                                let nlen =
                                    u16::from_be_bytes([ed[sn_pos + 1], ed[sn_pos + 2]]) as usize;
                                sn_pos += 3;
                                if sn_pos + nlen > ed.len() {
                                    return Err(TlsError::InvalidRecord);
                                }
                                if name_type == 0 && sni.is_none() {
                                    if let Ok(host) = core::str::from_utf8(&ed[sn_pos..sn_pos + nlen])
                                    {
                                        sni = Some(String::from(host));
                                    }
                                }
                                sn_pos += nlen;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if pos != exts_end {
            return Err(TlsError::InvalidRecord);
        }

        if !supports_tls13 || !supports_sig_alg {
            return Err(TlsError::UnexpectedMessage);
        }
        let client_x25519_pub = client_x25519_pub.ok_or(TlsError::UnexpectedMessage)?;

        Ok(ParsedClientHello {
            session_id,
            cipher_suite,
            client_x25519_pub,
            sni,
        })
    }

    fn process_client_hello(&mut self, ch_msg: &[u8]) -> Result<Vec<u8>, TlsError> {
        if self.cert_chain_der.is_empty() {
            return Err(TlsError::CertificateVerifyFailed);
        }
        let parsed = self.parse_client_hello(ch_msg)?;
        let cipher = parsed.cipher_suite;
        let use_sha384 = cipher == TLS_AES_256_GCM_SHA384;

        // Compute X25519 ECDH shared secret and reject all-zero low-order points (RFC 8446 §7.4.2).
        let server_pk = x25519_public_key(self.ephemeral_secret);
        let mut shared_secret = x25519(self.ephemeral_secret, parsed.client_x25519_pub);
        zeroize_bytes(&mut self.ephemeral_secret);
        if shared_secret.iter().all(|&b| b == 0) {
            zeroize_bytes(&mut shared_secret);
            return Err(TlsError::DecryptFailed);
        }

        // Build ServerHello (RFC 8446 §4.1.3).
        let mut sh_body = Vec::with_capacity(128);
        sh_body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        sh_body.extend_from_slice(&self.server_random);
        sh_body.push(parsed.session_id.len() as u8);
        sh_body.extend_from_slice(&parsed.session_id);
        sh_body.extend_from_slice(&cipher.to_be_bytes());
        sh_body.push(0); // legacy_compression_method = null

        let mut sh_exts = Vec::with_capacity(46);
        // supported_versions = 0x0304
        sh_exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        sh_exts.extend_from_slice(&2u16.to_be_bytes());
        sh_exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());
        // key_share = x25519(32 bytes)
        sh_exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        sh_exts.extend_from_slice(&36u16.to_be_bytes());
        sh_exts.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
        sh_exts.extend_from_slice(&32u16.to_be_bytes());
        sh_exts.extend_from_slice(&server_pk);

        sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&sh_exts);

        let sh_msg = wrap_handshake_msg(HS_SERVER_HELLO, &sh_body);

        // Hash ClientHello || ServerHello and derive handshake traffic secrets (RFC 8446 §7.1).
        self.transcript = Transcript::new_for_cipher(cipher);
        self.transcript.update(ch_msg);
        self.transcript.update(&sh_msg);
        let ch_sh_hash = self.transcript.current_hash();

        let empty_hash = TlsSecret::empty_hash(use_sha384);
        let zeros = TlsSecret::zeros(use_sha384);
        let early_secret = TlsSecret::extract(use_sha384, zeros.as_slice(), zeros.as_slice());
        let derived_early = early_secret.derive_secret(b"derived", &empty_hash);
        let hs_secret = TlsSecret::extract(use_sha384, derived_early.as_slice(), &shared_secret);
        zeroize_bytes(&mut shared_secret);

        let c_hs = hs_secret.derive_secret(b"c hs traffic", &ch_sh_hash);
        let s_hs = hs_secret.derive_secret(b"s hs traffic", &ch_sh_hash);

        let mut tx_hs = TrafficKeys::from_traffic_secret(cipher, &s_hs);
        let rx_hs = TrafficKeys::from_traffic_secret(cipher, &c_hs);

        // 1. EncryptedExtensions (empty extensions list).
        let ee_msg = wrap_handshake_msg(HS_ENCRYPTED_EXTENSIONS, &[0, 0]);
        self.transcript.update(&ee_msg);

        // 2. Certificate (leaf-first DER chain).
        let mut entries = Vec::new();
        for cert in &self.cert_chain_der {
            let len = cert.len();
            entries.push(((len >> 16) & 0xFF) as u8);
            entries.push(((len >> 8) & 0xFF) as u8);
            entries.push((len & 0xFF) as u8);
            entries.extend_from_slice(cert);
            entries.extend_from_slice(&0u16.to_be_bytes()); // empty cert extensions
        }
        let mut cert_body = Vec::with_capacity(4 + entries.len());
        cert_body.push(0); // certificate_request_context len = 0
        let list_len = entries.len();
        cert_body.push(((list_len >> 16) & 0xFF) as u8);
        cert_body.push(((list_len >> 8) & 0xFF) as u8);
        cert_body.push((list_len & 0xFF) as u8);
        cert_body.extend_from_slice(&entries);
        let cert_msg = wrap_handshake_msg(HS_CERTIFICATE, &cert_body);
        self.transcript.update(&cert_msg);

        // 3. CertificateVerify (RFC 8446 §4.4.3).
        let before_cv_hash = self.transcript.current_hash();
        let cv_input = tls13_server_cert_verify_bytes(before_cv_hash.as_slice());
        let sig = self
            .signer
            .sign(&cv_input)
            .map_err(|_| TlsError::CertificateVerifyFailed)?;
        if sig.len() > u16::MAX as usize {
            return Err(TlsError::CertificateVerifyFailed);
        }
        let mut cv_body = Vec::with_capacity(4 + sig.len());
        cv_body.extend_from_slice(&self.signer.algorithm().to_be_bytes());
        cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        cv_body.extend_from_slice(&sig);
        let cv_msg = wrap_handshake_msg(HS_CERTIFICATE_VERIFY, &cv_body);
        self.transcript.update(&cv_msg);

        // 4. Server Finished (RFC 8446 §4.4.4).
        let before_sf_hash = self.transcript.current_hash();
        let s_fin_key = if use_sha384 {
            let mut k = [0u8; 48];
            s_hs.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha384(k)
        } else {
            let mut k = [0u8; 32];
            s_hs.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha256(k)
        };
        let s_verify = s_fin_key.hmac(before_sf_hash.as_slice());
        let sf_msg = wrap_handshake_msg(HS_FINISHED, s_verify.as_slice());
        self.transcript.update(&sf_msg);

        // Derive Master Secret & Application Traffic Keys (RFC 8446 §7.1).
        let sf_hash = self.transcript.current_hash();
        let derived_hs = hs_secret.derive_secret(b"derived", &empty_hash);
        let master_secret =
            TlsSecret::extract(use_sha384, derived_hs.as_slice(), zeros.as_slice());
        let c_ap = master_secret.derive_secret(b"c ap traffic", &sf_hash);
        let s_ap = master_secret.derive_secret(b"s ap traffic", &sf_hash);

        // Assemble wire flight: ServerHello + optional dummy CCS + encrypted handshake flight.
        let mut enc_hs_plain =
            Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + sf_msg.len());
        enc_hs_plain.extend_from_slice(&ee_msg);
        enc_hs_plain.extend_from_slice(&cert_msg);
        enc_hs_plain.extend_from_slice(&cv_msg);
        enc_hs_plain.extend_from_slice(&sf_msg);

        let mut flight = Vec::with_capacity(sh_msg.len() + enc_hs_plain.len() + 128);
        flight.extend_from_slice(&wrap_plaintext_record(
            CONTENT_HANDSHAKE,
            TLS_VERSION_1_2,
            &sh_msg,
        ));
        if self.emit_compat_ccs {
            flight.extend_from_slice(&wrap_plaintext_record(
                CONTENT_CHANGE_CIPHER_SPEC,
                TLS_VERSION_1_2,
                &[1],
            ));
        }
        for chunk in enc_hs_plain.chunks(MAX_PLAINTEXT_FRAG) {
            let rec = tx_hs
                .encrypt_record(CONTENT_HANDSHAKE, chunk)
                .map_err(|_| TlsError::InvalidRecord)?;
            flight.extend_from_slice(&rec);
        }

        self.cipher_suite = Some(cipher);
        self.client_sni = parsed.sni;
        self.client_hs_traffic = c_hs;
        self.master_secret = master_secret;
        self.client_app_traffic = c_ap;
        self.server_app_traffic = s_ap;
        self.rx_keys = Some(rx_hs);
        self.app_tx_keys = Some(TrafficKeys::from_traffic_secret(
            cipher,
            &self.server_app_traffic,
        ));
        self.app_rx_keys = Some(TrafficKeys::from_traffic_secret(
            cipher,
            &self.client_app_traffic,
        ));
        self.state = TlsServerState::AwaitingClientFinished;

        Ok(flight)
    }

    fn process_client_finished(&mut self, msg: &[u8]) -> Result<(), TlsError> {
        let use_sha384 = self.client_hs_traffic.is_sha384();
        let hash_len = self.client_hs_traffic.len();
        if msg.len() != 4 + hash_len || msg[0] != HS_FINISHED {
            return Err(TlsError::UnexpectedMessage);
        }
        let received_verify = &msg[4..4 + hash_len];

        let sf_hash = self.transcript.current_hash();
        let c_fin_key = if use_sha384 {
            let mut k = [0u8; 48];
            self.client_hs_traffic.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha384(k)
        } else {
            let mut k = [0u8; 32];
            self.client_hs_traffic.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha256(k)
        };
        let expected_verify = c_fin_key.hmac(sf_hash.as_slice());
        if !ct_eq(expected_verify.as_slice(), received_verify) {
            return Err(TlsError::DecryptFailed);
        }

        // Handshake authenticated; switch both directions to application traffic keys and
        // immediately scrub handshake secrets.
        self.tx_keys = self.app_tx_keys.take();
        self.rx_keys = self.app_rx_keys.take();
        self.client_hs_traffic.zeroize();
        self.state = TlsServerState::Established;
        Ok(())
    }

    fn handle_key_update(&mut self, body: &[u8], out: &mut ServerStepOutput) -> Result<(), TlsError> {
        if body.len() != 1 || body[0] > 1 {
            return Err(TlsError::UnexpectedMessage);
        }
        let request_update = body[0];
        let cipher = self.cipher_suite.ok_or(TlsError::InvalidRecord)?;

        // Rotate client -> server receive keys immediately.
        let next_client = self.client_app_traffic.next_traffic_secret();
        self.rx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &next_client));
        self.client_app_traffic = next_client;

        if request_update == 1 {
            let ku_msg = wrap_handshake_msg(HS_KEY_UPDATE, &[0u8]);
            let tx = self.tx_keys.as_mut().ok_or(TlsError::InvalidRecord)?;
            let ku_rec = tx.encrypt_record(CONTENT_HANDSHAKE, &ku_msg).map_err(|e| {
                if e == errno::ERR_OVERFLOW {
                    TlsError::SequenceOverflow
                } else {
                    TlsError::InvalidRecord
                }
            })?;
            out.tx_records.extend_from_slice(&ku_rec);

            let next_server = self.server_app_traffic.next_traffic_secret();
            self.tx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &next_server));
            self.server_app_traffic = next_server;
        }
        Ok(())
    }

    fn drain_post_handshake(&mut self, out: &mut ServerStepOutput) -> Result<(), TlsError> {
        while self.rx_hs_buf.len() >= 4 {
            let msg_type = self.rx_hs_buf[0];
            let msg_len = ((self.rx_hs_buf[1] as usize) << 16)
                | ((self.rx_hs_buf[2] as usize) << 8)
                | (self.rx_hs_buf[3] as usize);
            let total = 4 + msg_len;
            if self.rx_hs_buf.len() < total {
                break;
            }
            let msg: Vec<u8> = self.rx_hs_buf.drain(..total).collect();
            match msg_type {
                HS_KEY_UPDATE => {
                    if !self.rx_hs_buf.is_empty() {
                        return Err(TlsError::UnexpectedMessage);
                    }
                    self.handle_key_update(&msg[4..], out)?;
                }
                _ => return Err(TlsError::UnexpectedMessage),
            }
        }
        Ok(())
    }

    /// Feeds raw TCP bytes from the client into the TLS 1.3 server state machine,
    /// returning a structured [`TlsError`] on failure.
    ///
    /// Handles all handshake and application phases, including fragmented records, legacy client
    /// `ChangeCipherSpec` compatibility records (RFC 8446 §D.4), and application data
    /// coalesced immediately after client `Finished`.
    pub fn process_client_bytes_typed(
        &mut self,
        data: &[u8],
    ) -> Result<ServerStepOutput, TlsError> {
        let mut out = ServerStepOutput::default();
        if self.state == TlsServerState::Closed {
            out.closed = true;
            return Ok(out);
        }

        self.rx_wire_buf.extend_from_slice(data);

        while self.rx_wire_buf.len() >= 5 {
            if self.state == TlsServerState::Closed {
                break;
            }

            let rec_type = self.rx_wire_buf[0];
            let rec_len = u16::from_be_bytes([self.rx_wire_buf[3], self.rx_wire_buf[4]]) as usize;
            if rec_len > MAX_CIPHERTEXT_RECORD {
                return Err(TlsError::InvalidRecord);
            }
            if self.rx_wire_buf.len() < 5 + rec_len {
                break;
            }
            let record: Vec<u8> = self.rx_wire_buf.drain(..5 + rec_len).collect();

            match self.state {
                TlsServerState::AwaitingClientHello => match rec_type {
                    CONTENT_HANDSHAKE => {
                        self.rx_hs_buf.extend_from_slice(&record[5..]);
                        if self.rx_hs_buf.len() >= 4 {
                            let msg_len = ((self.rx_hs_buf[1] as usize) << 16)
                                | ((self.rx_hs_buf[2] as usize) << 8)
                                | (self.rx_hs_buf[3] as usize);
                            let total = 4 + msg_len;
                            if self.rx_hs_buf.len() >= total {
                                if self.rx_hs_buf.len() > total {
                                    return Err(TlsError::UnexpectedMessage);
                                }
                                let ch_msg: Vec<u8> = self.rx_hs_buf.drain(..total).collect();
                                let flight = self.process_client_hello(&ch_msg)?;
                                out.tx_records.extend_from_slice(&flight);
                            }
                        }
                    }
                    CONTENT_ALERT => return Err(TlsError::AlertReceived),
                    _ => return Err(TlsError::InvalidRecord),
                },
                TlsServerState::AwaitingClientFinished => match rec_type {
                    CONTENT_CHANGE_CIPHER_SPEC => {
                        // RFC 8446 §D.4: ignore legacy middlebox compatibility CCS record.
                        if rec_len != 1 || record[5] != 1 {
                            return Err(TlsError::InvalidRecord);
                        }
                    }
                    CONTENT_ALERT => return Err(TlsError::AlertReceived),
                    CONTENT_APPLICATION_DATA => {
                        let rx = self.rx_keys.as_mut().ok_or(TlsError::InvalidRecord)?;
                        let (inner_type, plaintext) =
                            rx.decrypt_record(&record).map_err(|_| TlsError::DecryptFailed)?;
                        match inner_type {
                            CONTENT_HANDSHAKE => {
                                self.rx_hs_buf.extend_from_slice(&plaintext);
                                if self.rx_hs_buf.len() >= 4 {
                                    let msg_len = ((self.rx_hs_buf[1] as usize) << 16)
                                        | ((self.rx_hs_buf[2] as usize) << 8)
                                        | (self.rx_hs_buf[3] as usize);
                                    let total = 4 + msg_len;
                                    if self.rx_hs_buf.len() >= total {
                                        if self.rx_hs_buf.len() > total {
                                            return Err(TlsError::UnexpectedMessage);
                                        }
                                        let fin_msg: Vec<u8> =
                                            self.rx_hs_buf.drain(..total).collect();
                                        self.process_client_finished(&fin_msg)?;
                                    }
                                }
                            }
                            CONTENT_ALERT => return Err(TlsError::AlertReceived),
                            _ => return Err(TlsError::UnexpectedMessage),
                        }
                    }
                    _ => return Err(TlsError::InvalidRecord),
                },
                TlsServerState::Established => match rec_type {
                    CONTENT_CHANGE_CIPHER_SPEC => {
                        if rec_len != 1 || record[5] != 1 {
                            return Err(TlsError::InvalidRecord);
                        }
                    }
                    CONTENT_APPLICATION_DATA => {
                        let rx = self.rx_keys.as_mut().ok_or(TlsError::InvalidRecord)?;
                        let (inner_type, plaintext) =
                            rx.decrypt_record(&record).map_err(|_| TlsError::DecryptFailed)?;
                        match inner_type {
                            CONTENT_APPLICATION_DATA => out.app_data.extend_from_slice(&plaintext),
                            CONTENT_HANDSHAKE => {
                                self.rx_hs_buf.extend_from_slice(&plaintext);
                                self.drain_post_handshake(&mut out)?;
                            }
                            CONTENT_ALERT => {
                                if plaintext.len() >= 2 && plaintext[1] == 0 {
                                    self.state = TlsServerState::Closed;
                                    out.closed = true;
                                    break;
                                }
                                return Err(TlsError::AlertReceived);
                            }
                            _ => return Err(TlsError::InvalidRecord),
                        }
                    }
                    CONTENT_ALERT => {
                        // RFC 8446 §5.1 / §6.1: once application traffic keys are established,
                        // all alerts MUST be encrypted inside TLSCiphertext.
                        return Err(TlsError::UnexpectedMessage);
                    }
                    _ => return Err(TlsError::InvalidRecord),
                },
                TlsServerState::Closed => break,
            }
        }

        Ok(out)
    }

    /// Feeds raw TCP bytes from the client into the TLS 1.3 server state machine,
    /// mapping errors to Cairn's `i64` errno convention (detailed reason available via
    /// [`Self::last_error`]).
    pub fn process_client_bytes(&mut self, data: &[u8]) -> Result<ServerStepOutput, i64> {
        match self.process_client_bytes_typed(data) {
            Ok(out) => Ok(out),
            Err(err) => {
                self.last_error = Some(err);
                Err(err.to_errno())
            }
        }
    }

    /// Encrypts application `plaintext` into one or more TLS 1.3 `TLSCiphertext` records
    /// (chunked at 16 KiB per RFC 8446 §5.1) using the active server application traffic keys.
    pub fn encrypt_app_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, i64> {
        if self.state != TlsServerState::Established {
            return Err(errno::ERR_INVAL);
        }
        let mut out = self.take_pending_tx();
        let tx = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        if plaintext.is_empty() {
            let rec = tx.encrypt_record(CONTENT_APPLICATION_DATA, &[])?;
            out.extend_from_slice(&rec);
            return Ok(out);
        }
        out.reserve(plaintext.len() + 32);
        for chunk in plaintext.chunks(MAX_PLAINTEXT_FRAG) {
            let rec = tx.encrypt_record(CONTENT_APPLICATION_DATA, chunk)?;
            out.extend_from_slice(&rec);
        }
        Ok(out)
    }

    /// Builds an encrypted TLS 1.3 `close_notify` alert record and transitions the server
    /// to [`TlsServerState::Closed`].
    pub fn build_close_notify(&mut self) -> Result<Vec<u8>, i64> {
        let mut out = self.take_pending_tx();
        let tx = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        self.state = TlsServerState::Closed;
        let rec = tx.encrypt_record(CONTENT_ALERT, &[1, 0])?;
        out.extend_from_slice(&rec);
        Ok(out)
    }

    /// Drives the complete TLS 1.3 server handshake over caller-provided transport closures,
    /// returning any decrypted application data that arrived coalesced with client `Finished`.
    pub fn handshake<W, R>(&mut self, send: &mut W, recv: &mut R) -> Result<Vec<u8>, i64>
    where
        W: FnMut(&[u8]) -> Result<(), i64>,
        R: FnMut() -> Result<Vec<u8>, i64>,
    {
        let mut early_app_data = Vec::new();
        while !self.is_established() {
            let chunk = recv()?;
            if chunk.is_empty() {
                return Err(errno::ERR_INVAL);
            }
            let step = self.process_client_bytes(&chunk)?;
            if !step.tx_records.is_empty() {
                send(&step.tx_records)?;
            }
            if !step.app_data.is_empty() {
                early_app_data.extend_from_slice(&step.app_data);
            }
            if step.closed {
                return Err(errno::ERR_INVAL);
            }
        }
        Ok(early_app_data)
    }
}
