#![forbid(unsafe_code)]
//! Pure `#![no_std]` + `alloc` RFC 5280 X.509 v3 self-signed Ed25519 certificate generator.
//!
//! Encodes canonical ASN.1 DER structures (version v3, positive serial integer,
//! `id-Ed25519` AlgorithmIdentifier `1.3.101.112`, `CN` Issuer/Subject, UTC/Generalized
//! Validity timestamps, SubjectPublicKeyInfo, BasicConstraints, KeyUsage,
//! ExtendedKeyUsage `serverAuth`, and SubjectAlternativeName) signed with Ed25519.

use alloc::format;
use alloc::vec::Vec;

use cairn_crypto::x509::{
    OID_COMMON_NAME, OID_ED25519, OID_EKU_SERVER_AUTH, OID_EXT_BASIC_CONSTRAINTS,
    OID_EXT_EXTENDED_KEY_USAGE, OID_EXT_KEY_USAGE, OID_EXT_SUBJECT_ALT_NAME, TAG_BIT_STRING,
    TAG_BOOLEAN, TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
    TAG_SET, TAG_UTC_TIME, TAG_UTF8_STRING,
};
use cairn_crypto::{ed25519_public_key, ed25519_sign};

use crate::proto::Ipv4Addr;
use crate::sntp::DateTime;

const TAG_CTX_0_CONSTRUCTED: u8 = 0xA0;
const TAG_CTX_3_CONSTRUCTED: u8 = 0xA3;
const TAG_SAN_DNS_NAME: u8 = 0x82;
const TAG_SAN_IP_ADDRESS: u8 = 0x87;

/// Default SAN DNS entries included by [`SelfSignedCertParams::for_server`].
const DEFAULT_SAN_DNS: &[&str] = &["localhost"];
/// Default SAN IPv4 entries included by [`SelfSignedCertParams::for_server`].
const DEFAULT_SAN_IPS: &[[u8; 4]] = &[[127, 0, 0, 1]];

/// Parameters for generating a self-signed RFC 5280 X.509 v3 Ed25519 certificate.
#[derive(Clone, Debug)]
pub struct SelfSignedCertParams<'a> {
    /// Subject and Issuer Common Name (`CN`, OID `2.5.4.3`), e.g. `"cairn.local"` or `"localhost"`.
    pub common_name: &'a str,
    /// Raw big-endian certificate serial number bytes (normalized to a positive DER integer).
    pub serial: &'a [u8],
    /// Validity start timestamp in UTC Unix epoch seconds.
    pub not_before_unix: u64,
    /// Validity end timestamp in UTC Unix epoch seconds.
    pub not_after_unix: u64,
    /// SubjectAlternativeName `dNSName` entries. `common_name` is also included automatically
    /// if it is non-empty, not an IPv4 literal, and not already listed.
    pub san_dns: &'a [&'a str],
    /// SubjectAlternativeName IPv4 `iPAddress` entries. `common_name` is also included
    /// automatically if it parses as an IPv4 literal and is not already listed.
    pub san_ips: &'a [[u8; 4]],
    /// `BasicConstraints.cA` flag. Defaults to `false` for end-entity server certificates.
    pub is_ca: bool,
}

impl<'a> SelfSignedCertParams<'a> {
    /// Creates standard end-entity (`CA=false`) TLS server certificate parameters with
    /// default SANs (`DNS:localhost`, `IP:127.0.0.1`, plus `common_name`).
    pub const fn for_server(
        common_name: &'a str,
        serial: &'a [u8],
        not_before_unix: u64,
        not_after_unix: u64,
    ) -> Self {
        Self {
            common_name,
            serial,
            not_before_unix,
            not_after_unix,
            san_dns: DEFAULT_SAN_DNS,
            san_ips: DEFAULT_SAN_IPS,
            is_ca: false,
        }
    }
}

/// Encodes a canonical ASN.1 DER Tag-Length-Value element.
pub(crate) fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(1 + 4 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(TAG_SEQUENCE, &body)
}

fn der_positive_integer(raw_be: &[u8]) -> Vec<u8> {
    // Strip leading zero bytes to satisfy canonical DER minimal integer encoding.
    let first_nz = raw_be.iter().position(|&b| b != 0);
    let trimmed = match first_nz {
        Some(idx) => &raw_be[idx..],
        // RFC 5280 §4.1.2.2 requires positive serial numbers; map 0 to 1.
        None => &[0x01],
    };
    if (trimmed[0] & 0x80) != 0 {
        let mut val = Vec::with_capacity(1 + trimmed.len());
        val.push(0x00);
        val.extend_from_slice(trimmed);
        der_tlv(TAG_INTEGER, &val)
    } else {
        der_tlv(TAG_INTEGER, trimmed)
    }
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + bytes.len());
    v.push(unused_bits);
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
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            yy, dt.month, dt.day, dt.hour, dt.minute, dt.second
        );
        der_tlv(TAG_UTC_TIME, s.as_bytes())
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
        );
        der_tlv(TAG_GENERALIZED_TIME, s.as_bytes())
    }
}

/// Generates a DER-encoded RFC 5280 X.509 v3 self-signed Ed25519 certificate.
///
/// Includes:
/// - Version `v3 (2)`
/// - Canonical positive serial integer
/// - `id-Ed25519` (`1.3.101.112`) signature algorithm & `SubjectPublicKeyInfo`
/// - `BasicConstraints` (`critical = TRUE`, `CA = params.is_ca`)
/// - `KeyUsage` (`critical = TRUE`, `digitalSignature`, plus `keyCertSign` when `is_ca == true`)
/// - `ExtendedKeyUsage` (`id-kp-serverAuth`)
/// - `SubjectAlternativeName` (`dNSName` & IPv4 `iPAddress` entries)
pub fn generate_self_signed_ed25519_cert(
    ed25519_seed: &[u8; 32],
    params: &SelfSignedCertParams<'_>,
) -> Vec<u8> {
    let public_key = ed25519_public_key(ed25519_seed);

    let version = der_tlv(TAG_CTX_0_CONSTRUCTED, &der_tlv(TAG_INTEGER, &[2]));
    let serial_der = der_positive_integer(params.serial);
    // RFC 8410 §3: id-Ed25519 AlgorithmIdentifier parameters MUST be absent.
    let sig_alg = der_seq(&[&der_tlv(TAG_OID, OID_ED25519)]);
    let name = der_name_cn(params.common_name);
    let nb = der_time_from_unix(params.not_before_unix);
    let na = der_time_from_unix(params.not_after_unix);
    let validity = der_seq(&[&nb, &na]);

    // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier(id-Ed25519), BIT STRING(pubkey) }
    let spki_bits = der_bit_string(0, &public_key);
    let spki = der_seq(&[&sig_alg, &spki_bits]);

    // Build X.509 v3 extensions.
    let mut ext_body = Vec::with_capacity(192);

    // 1. BasicConstraints (2.5.29.19), critical = TRUE.
    // Canonical DER omits BOOLEAN FALSE because cA defaults to FALSE (RFC 5280 §4.2.1.9).
    let bc_val = if params.is_ca {
        der_seq(&[&der_tlv(TAG_BOOLEAN, &[0xFF])])
    } else {
        der_seq(&[])
    };
    ext_body.extend_from_slice(&der_seq(&[
        &der_tlv(TAG_OID, OID_EXT_BASIC_CONSTRAINTS),
        &der_tlv(TAG_BOOLEAN, &[0xFF]),
        &der_tlv(TAG_OCTET_STRING, &bc_val),
    ]));

    // 2. KeyUsage (2.5.29.15), critical = TRUE.
    // Bit 0 = digitalSignature (0x80, 7 unused bits).
    // Bit 0 | Bit 5 = digitalSignature | keyCertSign (0x84, 2 unused bits) when CA=true.
    let ku_val = if params.is_ca {
        der_bit_string(2, &[0x84])
    } else {
        der_bit_string(7, &[0x80])
    };
    ext_body.extend_from_slice(&der_seq(&[
        &der_tlv(TAG_OID, OID_EXT_KEY_USAGE),
        &der_tlv(TAG_BOOLEAN, &[0xFF]),
        &der_tlv(TAG_OCTET_STRING, &ku_val),
    ]));

    // 3. ExtendedKeyUsage (2.5.29.37): id-kp-serverAuth (1.3.6.1.5.5.7.3.1).
    let eku_val = der_seq(&[&der_tlv(TAG_OID, OID_EKU_SERVER_AUTH)]);
    ext_body.extend_from_slice(&der_seq(&[
        &der_tlv(TAG_OID, OID_EXT_EXTENDED_KEY_USAGE),
        &der_tlv(TAG_OCTET_STRING, &eku_val),
    ]));

    // 4. SubjectAlternativeName (2.5.29.17): deduplicated DNS names + IPv4 addresses.
    let mut dns_list: Vec<&str> = Vec::with_capacity(params.san_dns.len() + 1);
    for &dns in params.san_dns {
        if !dns.is_empty() && !dns_list.iter().any(|&d| d.eq_ignore_ascii_case(dns)) {
            dns_list.push(dns);
        }
    }
    let mut ip_list: Vec<[u8; 4]> = Vec::with_capacity(params.san_ips.len() + 1);
    for &ip in params.san_ips {
        if !ip_list.contains(&ip) {
            ip_list.push(ip);
        }
    }
    if !params.common_name.is_empty() {
        if let Some(ip) = Ipv4Addr::parse(params.common_name) {
            if !ip_list.contains(&ip.0) {
                ip_list.push(ip.0);
            }
        } else if !dns_list
            .iter()
            .any(|&d| d.eq_ignore_ascii_case(params.common_name))
        {
            dns_list.push(params.common_name);
        }
    }

    if !dns_list.is_empty() || !ip_list.is_empty() {
        let mut gns = Vec::new();
        for dns in dns_list {
            gns.extend_from_slice(&der_tlv(TAG_SAN_DNS_NAME, dns.as_bytes()));
        }
        for ip in ip_list {
            gns.extend_from_slice(&der_tlv(TAG_SAN_IP_ADDRESS, &ip));
        }
        let san_seq = der_tlv(TAG_SEQUENCE, &gns);
        ext_body.extend_from_slice(&der_seq(&[
            &der_tlv(TAG_OID, OID_EXT_SUBJECT_ALT_NAME),
            &der_tlv(TAG_OCTET_STRING, &san_seq),
        ]));
    }

    let exts = der_tlv(TAG_CTX_3_CONSTRUCTED, &der_tlv(TAG_SEQUENCE, &ext_body));

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &sig_alg,
        &name,
        &validity,
        &name,
        &spki,
        &exts,
    ]);

    let signature = ed25519_sign(ed25519_seed, &tbs);
    let sig_bits = der_bit_string(0, &signature);
    der_seq(&[&tbs, &sig_alg, &sig_bits])
}

/// Convenience helper generating a standard end-entity (`CA=false`) self-signed Ed25519
/// server certificate with SANs for `common_name`, `DNS:localhost`, and `IP:127.0.0.1`.
pub fn generate_default_self_signed_ed25519_cert(
    ed25519_seed: &[u8; 32],
    common_name: &str,
    serial: u64,
    not_before_unix: u64,
    not_after_unix: u64,
) -> Vec<u8> {
    let serial_bytes = serial.to_be_bytes();
    let params = SelfSignedCertParams::for_server(
        common_name,
        &serial_bytes,
        not_before_unix,
        not_after_unix,
    );
    generate_self_signed_ed25519_cert(ed25519_seed, &params)
}
