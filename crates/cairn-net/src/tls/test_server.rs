//! RFC 8446 TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256` & `TLS_AES_128_GCM_SHA256` +
//! `x25519`) loopback server with real Ed25519 X.509v3 certificate chains and
//! RFC 8446 §4.4.3 `CertificateVerify` signatures for host unit and integration tests.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::errno;
use cairn_crypto::x509::{
    OID_COMMON_NAME, OID_EC_PUBLIC_KEY, OID_ED25519, OID_EXT_BASIC_CONSTRAINTS,
    OID_EXT_SUBJECT_ALT_NAME, OID_PRIME256V1, OID_SECP384R1, SubjectPublicKey, TAG_BIT_STRING,
    TAG_BOOLEAN, TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
    TAG_SET, TAG_UTC_TIME, TAG_UTF8_STRING,
};

use super::handshake::tls13_server_cert_verify_bytes;
use super::key_schedule::{TlsSecret, Transcript};
use super::record::{TrafficKeys, wrap_handshake_msg, wrap_plaintext_record};
use super::*;
use crate::sntp::DateTime;

/// Default valid test timestamp: 2026-12-26 00:00:00 UTC.
pub const TEST_NOW_UNIX: u64 = 1_798_243_200;

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 4 + value.len());
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(TAG_SEQUENCE, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + bytes.len());
    v.push(0);
    v.extend_from_slice(bytes);
    der_tlv(TAG_BIT_STRING, &v)
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let oid = der_tlv(TAG_OID, OID_COMMON_NAME);
    let val = der_tlv(TAG_UTF8_STRING, cn.as_bytes());
    let atv = der_seq(&[&oid, &val]);
    let rdn = der_tlv(TAG_SET, &atv);
    der_seq(&[&rdn])
}

fn der_time_from_unix(unix_secs: u64) -> Vec<u8> {
    let dt = DateTime::from_unix_secs(unix_secs);
    if (1950..=2049).contains(&dt.year) {
        let yy = (dt.year % 100) as u8;
        let s = alloc::format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            yy,
            dt.month,
            dt.day,
            dt.hour,
            dt.minute,
            dt.second
        );
        der_tlv(TAG_UTC_TIME, s.as_bytes())
    } else {
        let s = alloc::format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            dt.year,
            dt.month,
            dt.day,
            dt.hour,
            dt.minute,
            dt.second
        );
        der_tlv(TAG_GENERALIZED_TIME, s.as_bytes())
    }
}

/// Builds a DER-encoded X.509v3 certificate signed with Ed25519 for loopback TLS tests.
#[allow(clippy::too_many_arguments)]
pub fn build_ed25519_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    san_dns: &[&str],
    san_ips: &[[u8; 4]],
    not_before_unix: u64,
    not_after_unix: u64,
    is_ca: bool,
    subject_spki: &SubjectPublicKey,
    issuer_ed25519_seed: &[u8; 32],
) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(TAG_INTEGER, &[2]));
    let serial_der = der_tlv(TAG_INTEGER, &[serial]);
    let sig_alg = der_seq(&[&der_tlv(TAG_OID, OID_ED25519)]);
    let issuer = der_name_cn(issuer_cn);
    let nb = der_time_from_unix(not_before_unix);
    let na = der_time_from_unix(not_after_unix);
    let validity = der_seq(&[&nb, &na]);
    let subject = der_name_cn(subject_cn);

    let spki = match subject_spki {
        SubjectPublicKey::Ed25519(pk) => {
            let alg = der_seq(&[&der_tlv(TAG_OID, OID_ED25519)]);
            let bits = der_bit_string(pk);
            der_seq(&[&alg, &bits])
        }
        SubjectPublicKey::EcdsaP256(pk) => {
            let alg = der_seq(&[
                &der_tlv(TAG_OID, OID_EC_PUBLIC_KEY),
                &der_tlv(TAG_OID, OID_PRIME256V1),
            ]);
            let bits = der_bit_string(pk);
            der_seq(&[&alg, &bits])
        }
        SubjectPublicKey::EcP384(pk) => {
            let alg = der_seq(&[
                &der_tlv(TAG_OID, OID_EC_PUBLIC_KEY),
                &der_tlv(TAG_OID, OID_SECP384R1),
            ]);
            let bits = der_bit_string(pk);
            der_seq(&[&alg, &bits])
        }
        SubjectPublicKey::Unsupported => panic!("unsupported test SPKI"),
    };

    let mut ext_body = Vec::new();
    let bc_val = if is_ca {
        der_seq(&[&der_tlv(TAG_BOOLEAN, &[0xFF])])
    } else {
        der_seq(&[])
    };
    ext_body.extend_from_slice(&der_seq(&[
        &der_tlv(TAG_OID, OID_EXT_BASIC_CONSTRAINTS),
        &der_tlv(TAG_BOOLEAN, &[0xFF]),
        &der_tlv(TAG_OCTET_STRING, &bc_val),
    ]));
    if !san_dns.is_empty() || !san_ips.is_empty() {
        let mut gns = Vec::new();
        for &dns in san_dns {
            gns.extend_from_slice(&der_tlv(0x82, dns.as_bytes()));
        }
        for &ip in san_ips {
            gns.extend_from_slice(&der_tlv(0x87, &ip));
        }
        let san_seq = der_tlv(TAG_SEQUENCE, &gns);
        ext_body.extend_from_slice(&der_seq(&[
            &der_tlv(TAG_OID, OID_EXT_SUBJECT_ALT_NAME),
            &der_tlv(TAG_OCTET_STRING, &san_seq),
        ]));
    }
    let exts = der_tlv(0xA3, &der_tlv(TAG_SEQUENCE, &ext_body));

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &sig_alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &exts,
    ]);

    let sig = ed25519_sign(issuer_ed25519_seed, &tbs);
    let sig_bits = der_bit_string(&sig);
    der_seq(&[&tbs, &sig_alg, &sig_bits])
}

pub struct LoopbackTls13Server {
    server_random: [u8; 32],
    server_secret: [u8; 32],
    cipher_suite: u16,
    root_ca_der: Vec<u8>,
    cert_chain_der: Vec<Vec<u8>>,
    leaf_ed25519_seed: [u8; 32],
    transcript: Transcript,
    client_hs_traffic: TlsSecret,
    client_app_traffic: TlsSecret,
    server_app_traffic: TlsSecret,
    tx_keys: Option<TrafficKeys>,
    rx_keys: Option<TrafficKeys>,
    app_tx_keys: Option<TrafficKeys>,
    app_rx_keys: Option<TrafficKeys>,
    wire_buf: Vec<u8>,
    pub tamper_cert_verify_sig: bool,
    pub handshake_done: bool,
    pub received_sni: Option<String>,
    pub client_key_updates_received: usize,
}

impl LoopbackTls13Server {
    /// Creates a loopback server using `TLS_CHACHA20_POLY1305_SHA256` and a real
    /// self-issued Ed25519 CA + leaf certificate valid for `*.cairn.os` and `cairn.os`.
    pub fn new(server_random: [u8; 32], server_secret: [u8; 32]) -> Self {
        Self::new_configured(
            server_random,
            server_secret,
            TLS_CHACHA20_POLY1305_SHA256,
            &["*.cairn.os", "cairn.os"],
            TEST_NOW_UNIX - 86_400,
            TEST_NOW_UNIX + 86_400 * 30,
        )
    }

    /// Creates a loopback server with custom cipher suite, SAN DNS names, and validity window.
    pub fn new_configured(
        server_random: [u8; 32],
        server_secret: [u8; 32],
        cipher_suite: u16,
        san_dns: &[&str],
        not_before_unix: u64,
        not_after_unix: u64,
    ) -> Self {
        let ca_seed = [0xCAu8; 32];
        let ca_pk = ed25519_public_key(&ca_seed);
        let leaf_seed = [0xEEu8; 32];
        let leaf_pk = ed25519_public_key(&leaf_seed);

        let root_ca_der = build_ed25519_cert(
            1,
            "Cairn Loopback Root CA",
            "Cairn Loopback Root CA",
            &[],
            &[],
            TEST_NOW_UNIX - 86_400 * 365,
            TEST_NOW_UNIX + 86_400 * 365,
            true,
            &SubjectPublicKey::Ed25519(ca_pk),
            &ca_seed,
        );
        let cn = san_dns.first().copied().unwrap_or("cairn.os");
        let leaf_der = build_ed25519_cert(
            2,
            "Cairn Loopback Root CA",
            cn,
            san_dns,
            &[],
            not_before_unix,
            not_after_unix,
            false,
            &SubjectPublicKey::Ed25519(leaf_pk),
            &ca_seed,
        );

        Self {
            server_random,
            server_secret,
            cipher_suite,
            root_ca_der,
            cert_chain_der: vec![leaf_der],
            leaf_ed25519_seed: leaf_seed,
            transcript: Transcript::new_for_cipher(cipher_suite),
            client_hs_traffic: TlsSecret::zeros(cipher_suite == TLS_AES_256_GCM_SHA384),
            client_app_traffic: TlsSecret::zeros(cipher_suite == TLS_AES_256_GCM_SHA384),
            server_app_traffic: TlsSecret::zeros(cipher_suite == TLS_AES_256_GCM_SHA384),
            tx_keys: None,
            rx_keys: None,
            app_tx_keys: None,
            app_rx_keys: None,
            wire_buf: Vec::new(),
            tamper_cert_verify_sig: false,
            handshake_done: false,
            received_sni: None,
            client_key_updates_received: 0,
        }
    }

    /// Returns the DER-encoded Root CA certificate that signed this server's leaf cert.
    pub fn root_ca_der(&self) -> &[u8] {
        &self.root_ca_der
    }

    /// Processes a ClientHello TLS record and returns the complete ServerHello +
    /// ChangeCipherSpec + encrypted `{EncryptedExtensions, Certificate, CertificateVerify, Finished}` flight.
    pub fn handle_client_hello(&mut self, wire_bytes: &[u8]) -> Result<Vec<u8>, i64> {
        self.wire_buf.extend_from_slice(wire_bytes);
        if self.wire_buf.len() < 5 {
            return Ok(Vec::new());
        }
        let rec_len = u16::from_be_bytes([self.wire_buf[3], self.wire_buf[4]]) as usize;
        if self.wire_buf.len() < 5 + rec_len {
            return Ok(Vec::new());
        }
        let rec: Vec<u8> = self.wire_buf.drain(..5 + rec_len).collect();
        if rec[0] != CONTENT_HANDSHAKE {
            return Err(errno::ERR_INVAL);
        }
        let ch_msg = &rec[5..];
        if ch_msg.len() < 4 || ch_msg[0] != HS_CLIENT_HELLO {
            return Err(errno::ERR_INVAL);
        }
        let body = &ch_msg[4..];
        let mut pos = 2 + 32;
        let sid_len = body[pos] as usize;
        pos += 1 + sid_len;
        let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let cs_bytes = &body[pos..pos + cs_len];
        let client_offers_suite = cs_bytes
            .chunks_exact(2)
            .any(|c| u16::from_be_bytes([c[0], c[1]]) == self.cipher_suite);
        if !client_offers_suite {
            return Err(errno::ERR_INVAL);
        }
        pos += cs_len;
        let comp_len = body[pos] as usize;
        pos += 1 + comp_len;
        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let exts_end = pos + exts_len;

        let mut client_pk: Option<[u8; 32]> = None;
        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            let ed = &body[pos..pos + ext_len];
            pos += ext_len;
            if ext_type == EXT_SERVER_NAME && ed.len() >= 5 {
                let nlen = u16::from_be_bytes([ed[3], ed[4]]) as usize;
                if 5 + nlen <= ed.len() {
                    if let Ok(s) = core::str::from_utf8(&ed[5..5 + nlen]) {
                        self.received_sni = Some(String::from(s));
                    }
                }
            } else if ext_type == EXT_KEY_SHARE && ed.len() >= 6 {
                let group = u16::from_be_bytes([ed[2], ed[3]]);
                let klen = u16::from_be_bytes([ed[4], ed[5]]) as usize;
                if group == NAMED_GROUP_X25519 && klen == 32 && ed.len() >= 38 {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&ed[6..38]);
                    client_pk = Some(pk);
                }
            }
        }
        let client_pk = client_pk.ok_or(errno::ERR_INVAL)?;
        let server_pk = x25519_public_key(self.server_secret);
        let shared = x25519(self.server_secret, client_pk);

        // Build ServerHello with configured cipher suite.
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        sh_body.extend_from_slice(&self.server_random);
        sh_body.push(0); // session id len = 0
        sh_body.extend_from_slice(&self.cipher_suite.to_be_bytes());
        sh_body.push(0); // compression null

        let mut sh_exts = Vec::new();
        sh_exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        sh_exts.extend_from_slice(&2u16.to_be_bytes());
        sh_exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());
        sh_exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        sh_exts.extend_from_slice(&36u16.to_be_bytes());
        sh_exts.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
        sh_exts.extend_from_slice(&32u16.to_be_bytes());
        sh_exts.extend_from_slice(&server_pk);

        sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&sh_exts);

        let sh_msg = wrap_handshake_msg(HS_SERVER_HELLO, &sh_body);
        let use_sha384 = self.cipher_suite == TLS_AES_256_GCM_SHA384;
        self.transcript = Transcript::new_for_cipher(self.cipher_suite);
        self.transcript.update(ch_msg);
        self.transcript.update(&sh_msg);
        let ch_sh_hash = self.transcript.current_hash();

        let empty_hash = TlsSecret::empty_hash(use_sha384);
        let zeros = TlsSecret::zeros(use_sha384);
        let early = TlsSecret::extract(use_sha384, zeros.as_slice(), zeros.as_slice());
        let derived_early = early.derive_secret(b"derived", &empty_hash);
        let hs_secret = TlsSecret::extract(use_sha384, derived_early.as_slice(), &shared);

        let c_hs = hs_secret.derive_secret(b"c hs traffic", &ch_sh_hash);
        let s_hs = hs_secret.derive_secret(b"s hs traffic", &ch_sh_hash);

        let mut tx_hs = TrafficKeys::from_traffic_secret(self.cipher_suite, &s_hs);
        let rx_hs = TrafficKeys::from_traffic_secret(self.cipher_suite, &c_hs);
        self.client_hs_traffic = c_hs;

        // EncryptedExtensions (empty extensions list).
        let ee_msg = wrap_handshake_msg(HS_ENCRYPTED_EXTENSIONS, &[0, 0]);
        self.transcript.update(&ee_msg);

        // Certificate message carrying real DER X.509v3 certificate chain.
        let mut entries = Vec::new();
        for cert in &self.cert_chain_der {
            let len = cert.len();
            entries.push(((len >> 16) & 0xFF) as u8);
            entries.push(((len >> 8) & 0xFF) as u8);
            entries.push((len & 0xFF) as u8);
            entries.extend_from_slice(cert);
            entries.extend_from_slice(&0u16.to_be_bytes());
        }
        let mut cert_body = Vec::new();
        cert_body.push(0); // context len
        let list_len = entries.len();
        cert_body.push(((list_len >> 16) & 0xFF) as u8);
        cert_body.push(((list_len >> 8) & 0xFF) as u8);
        cert_body.push((list_len & 0xFF) as u8);
        cert_body.extend_from_slice(&entries);
        let cert_msg = wrap_handshake_msg(HS_CERTIFICATE, &cert_body);
        self.transcript.update(&cert_msg);

        // Real RFC 8446 §4.4.3 Ed25519 CertificateVerify over transcript hash.
        let before_cv_hash = self.transcript.current_hash();
        let cv_input = tls13_server_cert_verify_bytes(before_cv_hash.as_slice());
        let mut cv_sig = ed25519_sign(&self.leaf_ed25519_seed, &cv_input);
        if self.tamper_cert_verify_sig {
            cv_sig[0] ^= 0x80;
        }
        let mut cv_body = Vec::with_capacity(4 + 64);
        cv_body.extend_from_slice(&SIG_SCHEME_ED25519.to_be_bytes());
        cv_body.extend_from_slice(&(cv_sig.len() as u16).to_be_bytes());
        cv_body.extend_from_slice(&cv_sig);
        let cv_msg = wrap_handshake_msg(HS_CERTIFICATE_VERIFY, &cv_body);
        self.transcript.update(&cv_msg);

        // Server Finished.
        let before_sf = self.transcript.current_hash();
        let s_fin_key = if use_sha384 {
            let mut k = [0u8; 48];
            s_hs.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha384(k)
        } else {
            let mut k = [0u8; 32];
            s_hs.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha256(k)
        };
        let s_verify = s_fin_key.hmac(before_sf.as_slice());
        let sf_msg = wrap_handshake_msg(HS_FINISHED, s_verify.as_slice());
        self.transcript.update(&sf_msg);

        // Derive application traffic keys.
        let sf_hash = self.transcript.current_hash();
        let derived_hs = hs_secret.derive_secret(b"derived", &empty_hash);
        let master = TlsSecret::extract(use_sha384, derived_hs.as_slice(), zeros.as_slice());
        let c_ap = master.derive_secret(b"c ap traffic", &sf_hash);
        let s_ap = master.derive_secret(b"s ap traffic", &sf_hash);

        self.app_tx_keys = Some(TrafficKeys::from_traffic_secret(self.cipher_suite, &s_ap));
        self.app_rx_keys = Some(TrafficKeys::from_traffic_secret(self.cipher_suite, &c_ap));
        self.server_app_traffic = s_ap;
        self.client_app_traffic = c_ap;
        self.rx_keys = Some(rx_hs);

        // Build flight: ServerHello + dummy CCS + encrypted {EE, Cert, CV, Finished}.
        let mut flight = Vec::new();
        flight.extend_from_slice(&wrap_plaintext_record(
            CONTENT_HANDSHAKE,
            TLS_VERSION_1_2,
            &sh_msg,
        ));
        flight.extend_from_slice(&wrap_plaintext_record(
            CONTENT_CHANGE_CIPHER_SPEC,
            TLS_VERSION_1_2,
            &[1],
        ));

        // Split encrypted handshake flight across two records to exercise reassembly.
        let mut part1 = Vec::new();
        part1.extend_from_slice(&ee_msg);
        part1.extend_from_slice(&cert_msg);
        flight.extend_from_slice(&tx_hs.encrypt_record(CONTENT_HANDSHAKE, &part1)?);

        let mut part2 = Vec::new();
        part2.extend_from_slice(&cv_msg);
        part2.extend_from_slice(&sf_msg);
        flight.extend_from_slice(&tx_hs.encrypt_record(CONTENT_HANDSHAKE, &part2)?);

        self.tx_keys = Some(tx_hs);
        Ok(flight)
    }

    /// Processes Client Finished and any subsequent encrypted application data records.
    pub fn handle_client_bytes(&mut self, data: &[u8]) -> Result<Vec<u8>, i64> {
        self.wire_buf.extend_from_slice(data);
        let mut app_data = Vec::new();

        while self.wire_buf.len() >= 5 {
            let rec_len = u16::from_be_bytes([self.wire_buf[3], self.wire_buf[4]]) as usize;
            if self.wire_buf.len() < 5 + rec_len {
                break;
            }
            let rec: Vec<u8> = self.wire_buf.drain(..5 + rec_len).collect();

            if !self.handshake_done {
                let rx = self.rx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
                let (ct, pt) = rx.decrypt_record(&rec)?;
                let hash_len = self.client_hs_traffic.len();
                if ct != CONTENT_HANDSHAKE || pt.len() != 4 + hash_len || pt[0] != HS_FINISHED {
                    return Err(errno::ERR_INVAL);
                }
                let sf_hash = self.transcript.current_hash();
                let c_fin_key = if self.client_hs_traffic.is_sha384() {
                    let mut k = [0u8; 48];
                    self.client_hs_traffic.expand_label(b"finished", &[], &mut k);
                    TlsSecret::Sha384(k)
                } else {
                    let mut k = [0u8; 32];
                    self.client_hs_traffic.expand_label(b"finished", &[], &mut k);
                    TlsSecret::Sha256(k)
                };
                let expected = c_fin_key.hmac(sf_hash.as_slice());
                if !ct_eq(expected.as_slice(), &pt[4..4 + hash_len]) {
                    return Err(errno::ERR_INVAL);
                }
                self.handshake_done = true;
                self.tx_keys = self.app_tx_keys.take();
                self.rx_keys = self.app_rx_keys.take();
            } else {
                let rx = self.rx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
                let (ct, pt) = rx.decrypt_record(&rec)?;
                if ct == CONTENT_APPLICATION_DATA {
                    app_data.extend_from_slice(&pt);
                } else if ct == CONTENT_HANDSHAKE
                    && pt.len() == 5
                    && pt[0] == HS_KEY_UPDATE
                    && pt[1] == 0
                    && pt[2] == 0
                    && pt[3] == 1
                {
                    // Rotate server's receive keys upon client's KeyUpdate!
                    let next_c = self.client_app_traffic.next_traffic_secret();
                    self.rx_keys = Some(TrafficKeys::from_traffic_secret(self.cipher_suite, &next_c));
                    self.client_app_traffic = next_c;
                    self.client_key_updates_received += 1;
                }
            }
        }
        Ok(app_data)
    }

    /// Sends an encrypted post-handshake `KeyUpdate` record under current server keys
    /// and immediately rotates the server's transmit traffic keys.
    pub fn send_key_update(&mut self, request_update: u8) -> Result<Vec<u8>, i64> {
        let ku_msg = wrap_handshake_msg(HS_KEY_UPDATE, &[request_update]);
        let tx = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        let rec = tx.encrypt_record(CONTENT_HANDSHAKE, &ku_msg)?;

        let next_s = self.server_app_traffic.next_traffic_secret();
        self.tx_keys = Some(TrafficKeys::from_traffic_secret(self.cipher_suite, &next_s));
        self.server_app_traffic = next_s;
        Ok(rec)
    }

    /// Encrypts an application data record without closing the connection.
    pub fn encrypt_app_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, i64> {
        let tx = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        tx.encrypt_record(CONTENT_APPLICATION_DATA, plaintext)
    }

    pub fn encrypt_response_and_close(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, i64> {
        let tx = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        let mut out = tx.encrypt_record(CONTENT_APPLICATION_DATA, plaintext)?;
        let cn = tx.encrypt_record(CONTENT_ALERT, &[1, 0])?;
        out.extend_from_slice(&cn);
        Ok(out)
    }
}
