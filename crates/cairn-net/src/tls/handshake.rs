//! TLS 1.3 handshake state machine and server certificate authentication (RFC 8446 §4).

use alloc::vec::Vec;

use cairn_abi::errno;
use cairn_crypto::x509::{self, SubjectPublicKey};

use crate::proto::Ipv4Addr;

use super::key_schedule::{TlsSecret, Transcript};
use super::record::{TrafficKeys, wrap_handshake_msg, wrap_plaintext_record};
use super::{
    CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE,
    EXT_KEY_SHARE, EXT_SERVER_NAME, EXT_SIGNATURE_ALGORITHMS, EXT_SUPPORTED_GROUPS,
    EXT_SUPPORTED_VERSIONS, HELLO_RETRY_REQUEST_RANDOM, HS_CERTIFICATE, HS_CERTIFICATE_VERIFY,
    HS_CLIENT_HELLO, HS_ENCRYPTED_EXTENSIONS, HS_FINISHED, HS_KEY_UPDATE, HS_NEW_SESSION_TICKET,
    HS_SERVER_HELLO, MAX_CIPHERTEXT_RECORD, NAMED_GROUP_X25519, OwnedVerifyConfig,
    SIG_SCHEME_ECDSA_SECP256R1_SHA256, SIG_SCHEME_ECDSA_SECP384R1_SHA384, SIG_SCHEME_ED25519,
    TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_VERSION_1_0,
    TLS_VERSION_1_2, TLS_VERSION_1_3, Tls13Client, TlsError, TlsState, ct_eq, ecdsa_p256_verify,
    ecdsa_p384_verify, ed25519_verify, sha384, x25519, x25519_public_key, zeroize_bytes,
};

/// Builds the 130-byte RFC 8446 §4.4.3 server `CertificateVerify` signing payload
/// for SHA-256 cipher suites.
pub fn tls13_server_cert_verify_input(transcript_hash: &[u8; 32]) -> [u8; 130] {
    const CONTEXT: &[u8; 34] = b"TLS 1.3, server CertificateVerify\0";
    let mut out = [0u8; 130];
    for b in &mut out[..64] {
        *b = 0x20;
    }
    out[64..98].copy_from_slice(CONTEXT);
    out[98..130].copy_from_slice(transcript_hash);
    out
}

/// Builds the 146-byte RFC 8446 §4.4.3 server `CertificateVerify` signing payload
/// for SHA-384 cipher suites (`TLS_AES_256_GCM_SHA384`).
pub fn tls13_server_cert_verify_input_sha384(transcript_hash: &[u8; 48]) -> [u8; 146] {
    const CONTEXT: &[u8; 34] = b"TLS 1.3, server CertificateVerify\0";
    let mut out = [0u8; 146];
    for b in &mut out[..64] {
        *b = 0x20;
    }
    out[64..98].copy_from_slice(CONTEXT);
    out[98..146].copy_from_slice(transcript_hash);
    out
}

pub(super) fn tls13_server_cert_verify_bytes(transcript_hash: &[u8]) -> Vec<u8> {
    const CONTEXT: &[u8; 34] = b"TLS 1.3, server CertificateVerify\0";
    let mut out = Vec::with_capacity(64 + 34 + transcript_hash.len());
    out.resize(64, 0x20);
    out.extend_from_slice(CONTEXT);
    out.extend_from_slice(transcript_hash);
    out
}

impl Tls13Client {
    /// Builds the TLS 1.3 `ClientHello` record (with SNI, `supported_versions=0x0304`,
    /// `supported_groups=x25519`, `signature_algorithms`, and `key_share=x25519`),
    /// advertising `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`),
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`), and `TLS_AES_256_GCM_SHA384` (`0x1302`),
    /// updates the dual SHA-256/SHA-384 handshake transcript, and advances to
    /// `AwaitingServerHello`.
    pub fn build_client_hello(&mut self) -> Vec<u8> {
        let client_pub = x25519_public_key(self.ephemeral_secret);

        let mut body = Vec::with_capacity(256);
        body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        body.extend_from_slice(&self.client_random);
        body.push(0);
        // cipher_suites: ChaCha20-Poly1305-SHA256 (0x1303), AES-128-GCM-SHA256 (0x1301),
        // and AES-256-GCM-SHA384 (0x1302).
        body.extend_from_slice(&6u16.to_be_bytes());
        body.extend_from_slice(&TLS_CHACHA20_POLY1305_SHA256.to_be_bytes());
        body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
        body.extend_from_slice(&TLS_AES_256_GCM_SHA384.to_be_bytes());
        body.push(1);
        body.push(0);

        let mut exts = Vec::with_capacity(160);

        // 1. SNI (0x0000) — omitted for bare IPv4 literals per RFC 6066 §3.
        if !self.hostname.is_empty() && Ipv4Addr::parse(&self.hostname).is_none() {
            let name_bytes = self.hostname.as_bytes();
            let list_len = (1 + 2 + name_bytes.len()) as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0); // host_name
            exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            exts.extend_from_slice(name_bytes);
        }

        // 2. supported_groups (0x000a): x25519 (0x001d).
        exts.extend_from_slice(&EXT_SUPPORTED_GROUPS.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());

        // 3. signature_algorithms (0x000d): Ed25519, ECDSA P-256, & ECDSA P-384 (all verified in strict mode).
        let sig_algs: &[u16] = if self.verify_cfg.is_some() {
            &[
                SIG_SCHEME_ED25519,
                SIG_SCHEME_ECDSA_SECP256R1_SHA256,
                SIG_SCHEME_ECDSA_SECP384R1_SHA384,
            ]
        } else {
            &[
                SIG_SCHEME_ED25519,
                SIG_SCHEME_ECDSA_SECP256R1_SHA256,
                SIG_SCHEME_ECDSA_SECP384R1_SHA384,
                0x0804, // rsa_pss_rsae_sha256
                0x0805, // rsa_pss_rsae_sha384
                0x0401, // rsa_pkcs1_sha256
            ]
        };
        let sig_list_len = (sig_algs.len() * 2) as u16;
        exts.extend_from_slice(&EXT_SIGNATURE_ALGORITHMS.to_be_bytes());
        exts.extend_from_slice(&(sig_list_len + 2).to_be_bytes());
        exts.extend_from_slice(&sig_list_len.to_be_bytes());
        for &alg in sig_algs {
            exts.extend_from_slice(&alg.to_be_bytes());
        }

        // 4. supported_versions (0x002b): TLS 1.3 (0x0304).
        exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());

        // 5. key_share (0x0033): x25519 public key (32 bytes).
        let entry_len: u16 = 2 + 2 + 32;
        exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        exts.extend_from_slice(&(entry_len + 2).to_be_bytes());
        exts.extend_from_slice(&entry_len.to_be_bytes());
        exts.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
        exts.extend_from_slice(&32u16.to_be_bytes());
        exts.extend_from_slice(&client_pub);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_msg = wrap_handshake_msg(HS_CLIENT_HELLO, &body);
        self.transcript = Transcript::new_dual();
        self.transcript.update(&hs_msg);
        self.state = TlsState::AwaitingServerHello;

        wrap_plaintext_record(CONTENT_HANDSHAKE, TLS_VERSION_1_0, &hs_msg)
    }

    fn process_server_hello(&mut self, hs_msg: &[u8]) -> Result<(), TlsError> {
        if hs_msg.len() < 4 || hs_msg[0] != HS_SERVER_HELLO {
            return Err(TlsError::UnexpectedMessage);
        }
        let body = &hs_msg[4..];
        if body.len() < 2 + 32 + 1 {
            return Err(TlsError::InvalidRecord);
        }
        let legacy_ver = u16::from_be_bytes([body[0], body[1]]);
        if legacy_ver != TLS_VERSION_1_2 {
            return Err(TlsError::InvalidRecord);
        }

        // Detect RFC 8446 §4.1.3 HelloRetryRequest sentinel random immediately
        // instead of failing cryptographically later.
        if body[2..34] == HELLO_RETRY_REQUEST_RANDOM {
            return Err(TlsError::HelloRetryUnsupported);
        }

        let mut pos = 2 + 32;
        let sid_len = body[pos] as usize;
        pos += 1;
        if pos + sid_len + 2 + 1 + 2 > body.len() {
            return Err(TlsError::InvalidRecord);
        }
        pos += sid_len;

        let cipher = u16::from_be_bytes([body[pos], body[pos + 1]]);
        if cipher != TLS_CHACHA20_POLY1305_SHA256
            && cipher != TLS_AES_128_GCM_SHA256
            && cipher != TLS_AES_256_GCM_SHA384
        {
            return Err(TlsError::UnexpectedMessage);
        }
        pos += 2;

        let comp = body[pos];
        if comp != 0 {
            return Err(TlsError::InvalidRecord);
        }
        pos += 1;

        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if pos + exts_len > body.len() {
            return Err(TlsError::InvalidRecord);
        }

        let exts_end = pos + exts_len;
        let mut got_tls13 = false;
        let mut server_pub: Option<[u8; 32]> = None;

        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > exts_end {
                return Err(TlsError::InvalidRecord);
            }
            let ext_data = &body[pos..pos + ext_len];
            pos += ext_len;

            if ext_type == EXT_SUPPORTED_VERSIONS && ext_len == 2 {
                let ver = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                if ver == TLS_VERSION_1_3 {
                    got_tls13 = true;
                }
            } else if ext_type == EXT_KEY_SHARE && ext_len >= 4 {
                let group = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                let key_len = u16::from_be_bytes([ext_data[2], ext_data[3]]) as usize;
                if group == NAMED_GROUP_X25519 && key_len == 32 && ext_len == 4 + 32 {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&ext_data[4..36]);
                    server_pub = Some(pk);
                }
            }
        }

        if !got_tls13 {
            return Err(TlsError::UnexpectedMessage);
        }
        let server_pk = server_pub.ok_or(TlsError::UnexpectedMessage)?;

        // Compute X25519 shared secret and reject the all-zero low-order point (RFC 8446 §7.4.2).
        let mut shared_secret = x25519(self.ephemeral_secret, server_pk);
        if shared_secret.iter().all(|&b| b == 0) {
            zeroize_bytes(&mut shared_secret);
            return Err(TlsError::DecryptFailed);
        }

        // Update transcript with ServerHello, lock to negotiated hash (SHA-256 or SHA-384),
        // and derive handshake traffic keys (RFC 8446 §7.1).
        self.transcript.update(hs_msg);
        self.transcript.select_cipher(cipher);
        let use_sha384 = cipher == TLS_AES_256_GCM_SHA384;
        let ch_sh_hash = self.transcript.current_hash();
        let empty_hash = TlsSecret::empty_hash(use_sha384);
        let zeros = TlsSecret::zeros(use_sha384);

        let early_secret = TlsSecret::extract(use_sha384, zeros.as_slice(), zeros.as_slice());
        let derived_early = early_secret.derive_secret(b"derived", &empty_hash);
        let handshake_secret =
            TlsSecret::extract(use_sha384, derived_early.as_slice(), &shared_secret);
        zeroize_bytes(&mut shared_secret);
        zeroize_bytes(&mut self.ephemeral_secret);

        let c_hs = handshake_secret.derive_secret(b"c hs traffic", &ch_sh_hash);
        let s_hs = handshake_secret.derive_secret(b"s hs traffic", &ch_sh_hash);

        self.cipher_suite = Some(cipher);
        self.tx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &c_hs));
        self.rx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &s_hs));
        self.handshake_secret = handshake_secret;
        self.client_hs_traffic = c_hs;
        self.server_hs_traffic = s_hs;
        self.state = TlsState::AwaitingServerFinished;
        Ok(())
    }

    fn parse_certificates(body: &[u8]) -> Result<Vec<&[u8]>, i64> {
        if body.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let ctx_len = body[0] as usize;
        let mut pos = 1 + ctx_len;
        if pos + 3 > body.len() {
            return Err(errno::ERR_INVAL);
        }
        let list_len = ((body[pos] as usize) << 16)
            | ((body[pos + 1] as usize) << 8)
            | (body[pos + 2] as usize);
        pos += 3;
        if pos + list_len > body.len() {
            return Err(errno::ERR_INVAL);
        }
        let list_end = pos + list_len;
        let mut certs = Vec::new();
        while pos < list_end {
            if pos + 3 > list_end {
                return Err(errno::ERR_INVAL);
            }
            let cert_len = ((body[pos] as usize) << 16)
                | ((body[pos + 1] as usize) << 8)
                | (body[pos + 2] as usize);
            pos += 3;
            if pos + cert_len > list_end {
                return Err(errno::ERR_INVAL);
            }
            let cert_der = &body[pos..pos + cert_len];
            pos += cert_len;
            if pos + 2 > list_end {
                return Err(errno::ERR_INVAL);
            }
            let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2 + ext_len;
            if pos > list_end {
                return Err(errno::ERR_INVAL);
            }
            certs.push(cert_der);
        }
        Ok(certs)
    }

    pub(super) fn verify_certificate_verify(&self, body: &[u8]) -> Result<(), i64> {
        if body.len() < 4 {
            return Err(errno::ERR_INVAL);
        }
        let scheme = u16::from_be_bytes([body[0], body[1]]);
        let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
        if 4 + sig_len != body.len() {
            return Err(errno::ERR_INVAL);
        }
        let sig = &body[4..];

        if self.verify_cfg.is_none() {
            return Ok(());
        }

        let spki = self.verified_leaf_spki.as_ref().ok_or(errno::ERR_PERM)?;
        let transcript_hash = self.transcript.current_hash();
        let signing_input = tls13_server_cert_verify_bytes(transcript_hash.as_slice());

        match (scheme, spki) {
            (SIG_SCHEME_ED25519, SubjectPublicKey::Ed25519(pk)) => {
                if sig.len() != 64 {
                    return Err(errno::ERR_PERM);
                }
                let mut sig64 = [0u8; 64];
                sig64.copy_from_slice(sig);
                if ed25519_verify(pk, &signing_input, &sig64) {
                    Ok(())
                } else {
                    Err(errno::ERR_PERM)
                }
            }
            (SIG_SCHEME_ECDSA_SECP256R1_SHA256, SubjectPublicKey::EcdsaP256(pk)) => {
                let (r, s) = x509::parse_ecdsa_sig_der(sig).map_err(|_| errno::ERR_PERM)?;
                if ecdsa_p256_verify(pk, &signing_input, &r, &s) {
                    Ok(())
                } else {
                    Err(errno::ERR_PERM)
                }
            }
            (SIG_SCHEME_ECDSA_SECP384R1_SHA384, SubjectPublicKey::EcP384(pk)) => {
                let (r, s) = x509::parse_ecdsa_sig_der_48(sig).map_err(|_| errno::ERR_PERM)?;
                let digest = sha384(&signing_input);
                if ecdsa_p384_verify(pk, &digest, &r, &s) {
                    Ok(())
                } else {
                    Err(errno::ERR_PERM)
                }
            }
            _ => Err(errno::ERR_PERM),
        }
    }

    fn finish_handshake(&mut self, server_finished_msg: &[u8]) -> Result<Vec<u8>, TlsError> {
        let use_sha384 = self.handshake_secret.is_sha384();
        let hash_len = self.handshake_secret.len();
        if server_finished_msg.len() != 4 + hash_len {
            return Err(TlsError::InvalidRecord);
        }
        if self.verify_cfg.is_some()
            && (self.verified_leaf_spki.is_none() || !self.saw_certificate_verify)
        {
            return Err(TlsError::CertificateVerifyFailed);
        }
        let received_verify = &server_finished_msg[4..4 + hash_len];

        // Verify server Finished MAC over transcript up to (not including) Server Finished.
        let before_sf_hash = self.transcript.current_hash();
        let server_fin_key = if use_sha384 {
            let mut k = [0u8; 48];
            self.server_hs_traffic.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha384(k)
        } else {
            let mut k = [0u8; 32];
            self.server_hs_traffic.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha256(k)
        };
        let expected_verify = server_fin_key.hmac(before_sf_hash.as_slice());
        if !ct_eq(expected_verify.as_slice(), received_verify) {
            return Err(TlsError::DecryptFailed);
        }

        // Append Server Finished to transcript.
        self.transcript.update(server_finished_msg);
        let sf_hash = self.transcript.current_hash();

        // Derive Master Secret and Application Traffic Keys (RFC 8446 §7.1).
        let empty_hash = TlsSecret::empty_hash(use_sha384);
        let zeros = TlsSecret::zeros(use_sha384);
        let derived_hs = self.handshake_secret.derive_secret(b"derived", &empty_hash);
        let master_secret =
            TlsSecret::extract(use_sha384, derived_hs.as_slice(), zeros.as_slice());

        let c_ap = master_secret.derive_secret(b"c ap traffic", &sf_hash);
        let s_ap = master_secret.derive_secret(b"s ap traffic", &sf_hash);

        // Compute and encrypt Client Finished using client_hs_traffic keys.
        let client_fin_key = if use_sha384 {
            let mut k = [0u8; 48];
            self.client_hs_traffic.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha384(k)
        } else {
            let mut k = [0u8; 32];
            self.client_hs_traffic.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha256(k)
        };
        let client_verify = client_fin_key.hmac(sf_hash.as_slice());
        let client_fin_msg = wrap_handshake_msg(HS_FINISHED, client_verify.as_slice());

        let tx_hs = self.tx_keys.as_mut().ok_or(TlsError::InvalidRecord)?;
        let client_fin_record = tx_hs
            .encrypt_record(CONTENT_HANDSHAKE, &client_fin_msg)
            .map_err(|_| TlsError::DecryptFailed)?;

        let cipher = self.cipher_suite.ok_or(TlsError::InvalidRecord)?;
        // Switch both directions to application traffic keys and retain application traffic
        // secrets for RFC 8446 §4.6.3 KeyUpdate rotation.
        self.tx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &c_ap));
        self.rx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &s_ap));
        self.master_secret = master_secret;
        self.client_app_traffic = c_ap;
        self.server_app_traffic = s_ap;
        // Scrub handshake-phase secrets immediately once application traffic keys are active.
        self.handshake_secret.zeroize();
        self.client_hs_traffic.zeroize();
        self.server_hs_traffic.zeroize();
        self.state = TlsState::Established;

        Ok(client_fin_record)
    }

    /// Processes a post-handshake TLS 1.3 `KeyUpdate` (`0x18`) message (RFC 8446 §4.6.3).
    ///
    /// Advances `server_app_traffic` via `HKDF-Expand-Label(secret, "traffic upd", "", hash_len)`
    /// and re-derives server `rx_keys` (with `seq = 0`). When `request_update == 1`, queues an
    /// encrypted `KeyUpdate(update_not_requested)` record under the current client keys and
    /// rotates `client_app_traffic` and `tx_keys` (with `seq = 0`).
    pub(super) fn handle_key_update(&mut self, body: &[u8]) -> Result<(), TlsError> {
        if body.len() != 1 {
            return Err(TlsError::UnexpectedMessage);
        }
        let request_update = body[0];
        if request_update > 1 {
            return Err(TlsError::UnexpectedMessage);
        }
        let cipher = self.cipher_suite.ok_or(TlsError::InvalidRecord)?;

        // Rotate server -> client receive traffic secret & keys (resets seq = 0).
        let next_server = self.server_app_traffic.next_traffic_secret();
        self.rx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &next_server));
        self.server_app_traffic = next_server;

        // If update_requested (1), emit KeyUpdate(update_not_requested = 0) encrypted under
        // the current client keys, then rotate client -> server transmit traffic secret & keys.
        if request_update == 1 {
            let ku_msg = wrap_handshake_msg(HS_KEY_UPDATE, &[0u8]);
            let tx = self.tx_keys.as_mut().ok_or(TlsError::InvalidRecord)?;
            let ku_rec = tx
                .encrypt_record(CONTENT_HANDSHAKE, &ku_msg)
                .map_err(|e| {
                    if e == errno::ERR_OVERFLOW {
                        TlsError::SequenceOverflow
                    } else {
                        TlsError::InvalidRecord
                    }
                })?;
            self.pending_tx.extend_from_slice(&ku_rec);

            let next_client = self.client_app_traffic.next_traffic_secret();
            self.tx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &next_client));
            self.client_app_traffic = next_client;
        }
        Ok(())
    }

    /// Drains complete post-handshake messages (`NewSessionTicket`, `KeyUpdate`) buffered in
    /// `self.rx_hs_buf` after the handshake has reached [`TlsState::Established`].
    pub(super) fn drain_post_handshake_messages(&mut self) -> Result<(), TlsError> {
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
                HS_NEW_SESSION_TICKET => {
                    // Ignore post-handshake session tickets cleanly.
                }
                HS_KEY_UPDATE => {
                    if !self.rx_hs_buf.is_empty() {
                        return Err(TlsError::UnexpectedMessage);
                    }
                    self.handle_key_update(&msg[4..])?;
                }
                _ => return Err(TlsError::UnexpectedMessage),
            }
        }
        Ok(())
    }

    fn drain_handshake_messages(&mut self) -> Result<Option<Vec<u8>>, TlsError> {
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

            match self.state {
                TlsState::AwaitingServerHello => {
                    if msg_type != HS_SERVER_HELLO || !self.rx_hs_buf.is_empty() {
                        return Err(TlsError::UnexpectedMessage);
                    }
                    self.process_server_hello(&msg)?;
                }
                TlsState::AwaitingServerFinished => match msg_type {
                    HS_ENCRYPTED_EXTENSIONS => {
                        self.saw_encrypted_extensions = true;
                        self.transcript.update(&msg);
                    }
                    HS_CERTIFICATE => {
                        let certs = Self::parse_certificates(&msg[4..])
                            .map_err(|_| TlsError::InvalidRecord)?;
                        self.server_cert_count = certs.len();
                        if let Some(cfg) = &self.verify_cfg {
                            match cfg {
                                OwnedVerifyConfig::Strict {
                                    root_cas_der,
                                    now_unix_secs,
                                } => {
                                    let root_slices: Vec<&[u8]> =
                                        root_cas_der.iter().map(|v| v.as_slice()).collect();
                                    let leaf = x509::verify_cert_chain(
                                        &certs,
                                        &root_slices,
                                        &self.hostname,
                                        *now_unix_secs,
                                    )
                                    .map_err(|_| TlsError::CertificateVerifyFailed)?;
                                    self.verified_leaf_spki = Some(leaf.spki);
                                }
                                OwnedVerifyConfig::PinnedCert {
                                    cert_der,
                                    now_unix_secs,
                                } => {
                                    let leaf_der = certs
                                        .first()
                                        .copied()
                                        .ok_or(TlsError::CertificateVerifyFailed)?;
                                    if !ct_eq(leaf_der, cert_der) {
                                        return Err(TlsError::CertificateVerifyFailed);
                                    }
                                    let leaf = x509::X509Certificate::parse_der(leaf_der)
                                        .map_err(|_| TlsError::CertificateVerifyFailed)?;
                                    if !leaf.is_valid_at(*now_unix_secs)
                                        || !leaf.matches_hostname(&self.hostname)
                                        || !leaf.allows_server_auth()
                                    {
                                        return Err(TlsError::CertificateVerifyFailed);
                                    }
                                    if let Some(ku) = leaf.key_usage {
                                        if (ku & x509::KEY_USAGE_DIGITAL_SIGNATURE) == 0 {
                                            return Err(TlsError::CertificateVerifyFailed);
                                        }
                                    }
                                    if leaf.issuer_der == leaf.subject_der {
                                        leaf.verify_signature(&leaf.spki)
                                            .map_err(|_| TlsError::CertificateVerifyFailed)?;
                                    }
                                    self.verified_leaf_spki = Some(leaf.spki);
                                }
                            }
                        }
                        self.transcript.update(&msg);
                    }
                    HS_CERTIFICATE_VERIFY => {
                        self.verify_certificate_verify(&msg[4..])
                            .map_err(|_| TlsError::CertificateVerifyFailed)?;
                        self.saw_certificate_verify = true;
                        self.transcript.update(&msg);
                    }
                    HS_FINISHED => {
                        if !self.saw_encrypted_extensions || !self.rx_hs_buf.is_empty() {
                            return Err(TlsError::UnexpectedMessage);
                        }
                        let client_fin = self.finish_handshake(&msg)?;
                        return Ok(Some(client_fin));
                    }
                    _ => {
                        return Err(TlsError::UnexpectedMessage);
                    }
                },
                TlsState::Established => match msg_type {
                    HS_NEW_SESSION_TICKET => {}
                    HS_KEY_UPDATE => {
                        if !self.rx_hs_buf.is_empty() {
                            return Err(TlsError::UnexpectedMessage);
                        }
                        self.handle_key_update(&msg[4..])?;
                    }
                    _ => return Err(TlsError::UnexpectedMessage),
                },
                _ => return Err(TlsError::UnexpectedMessage),
            }
        }
        Ok(None)
    }

    /// Feeds raw TCP bytes received during the TLS 1.3 handshake, returning a structured
    /// [`TlsError`] (including [`TlsError::HelloRetryUnsupported`]) on failure.
    pub fn process_server_bytes_typed(&mut self, data: &[u8]) -> Result<Option<Vec<u8>>, TlsError> {
        self.rx_wire_buf.extend_from_slice(data);

        while self.rx_wire_buf.len() >= 5 {
            let rec_type = self.rx_wire_buf[0];
            let rec_len = u16::from_be_bytes([self.rx_wire_buf[3], self.rx_wire_buf[4]]) as usize;
            if rec_len > MAX_CIPHERTEXT_RECORD {
                return Err(TlsError::InvalidRecord);
            }
            if self.rx_wire_buf.len() < 5 + rec_len {
                break;
            }
            let record: Vec<u8> = self.rx_wire_buf.drain(..5 + rec_len).collect();

            match rec_type {
                CONTENT_CHANGE_CIPHER_SPEC => {
                    // Middlebox compatibility dummy CCS (RFC 8446 §5); ignore cleanly.
                }
                CONTENT_ALERT => {
                    return Err(TlsError::AlertReceived);
                }
                CONTENT_HANDSHAKE => {
                    if self.state != TlsState::AwaitingServerHello {
                        return Err(TlsError::UnexpectedMessage);
                    }
                    self.rx_hs_buf.extend_from_slice(&record[5..]);
                    if self.rx_hs_buf.len() >= 4 {
                        let msg_type = self.rx_hs_buf[0];
                        let msg_len = ((self.rx_hs_buf[1] as usize) << 16)
                            | ((self.rx_hs_buf[2] as usize) << 8)
                            | (self.rx_hs_buf[3] as usize);
                        let total = 4 + msg_len;
                        if self.rx_hs_buf.len() >= total {
                            if msg_type != HS_SERVER_HELLO || self.rx_hs_buf.len() > total {
                                return Err(TlsError::UnexpectedMessage);
                            }
                            let sh_msg: Vec<u8> = self.rx_hs_buf.drain(..total).collect();
                            self.process_server_hello(&sh_msg)?;
                        }
                    }
                }
                CONTENT_APPLICATION_DATA => {
                    let rx = self.rx_keys.as_mut().ok_or(TlsError::InvalidRecord)?;
                    let (inner_type, plaintext) =
                        rx.decrypt_record(&record).map_err(|_| TlsError::DecryptFailed)?;
                    match inner_type {
                        CONTENT_HANDSHAKE => {
                            self.rx_hs_buf.extend_from_slice(&plaintext);
                            if let Some(fin) = self.drain_handshake_messages()? {
                                return Ok(Some(fin));
                            }
                        }
                        CONTENT_ALERT => {
                            return Err(TlsError::AlertReceived);
                        }
                        _ => return Err(TlsError::UnexpectedMessage),
                    }
                }
                _ => return Err(TlsError::InvalidRecord),
            }
        }

        Ok(None)
    }

    /// Feeds raw TCP bytes received during the TLS 1.3 handshake.
    ///
    /// Returns:
    /// - `Ok(Some(client_finished_record))` once server `Finished` is verified and the
    ///   client enters [`TlsState::Established`],
    /// - `Ok(None)` when more server bytes are needed,
    /// - `Err(_)` on protocol, MAC, or alert error (detailed reason available via
    ///   [`Self::last_error`]).
    pub fn process_server_bytes(&mut self, data: &[u8]) -> Result<Option<Vec<u8>>, i64> {
        match self.process_server_bytes_typed(data) {
            Ok(out) => Ok(out),
            Err(err) => {
                self.last_error = Some(err);
                Err(err.to_errno())
            }
        }
    }

    /// Drives the complete TLS 1.3 handshake over caller-provided transport closures.
    ///
    /// - `send(bytes)` transmits raw TLS record bytes over the stream.
    /// - `recv()` returns the next chunk of stream bytes (`Ok(empty)` indicates EOF).
    pub fn handshake<S, R>(&mut self, send: &mut S, recv: &mut R) -> Result<(), i64>
    where
        S: FnMut(&[u8]) -> Result<(), i64>,
        R: FnMut() -> Result<Vec<u8>, i64>,
    {
        let ch = self.build_client_hello();
        send(&ch)?;

        while !self.is_established() {
            let chunk = recv()?;
            if chunk.is_empty() {
                return Err(errno::ERR_INVAL);
            }
            if let Some(client_fin) = self.process_server_bytes(&chunk)? {
                send(&client_fin)?;
            }
        }
        Ok(())
    }
}
