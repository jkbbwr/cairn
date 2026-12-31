//! Zero-dependency `#![no_std]` + `alloc` ASN.1 DER and X.509v3 (RFC 5280)
//! certificate parser, hostname matcher (RFC 6125), validity window checker,
//! SubjectPublicKeyInfo extractor (Ed25519, ECDSA P-256 & ECDSA P-384), and chain verifier.

use alloc::vec::Vec;

use crate::{ERR_INVAL, ERR_PERM, ed25519, p256, p384, rsa, sha};

// ============================================================================
// ASN.1 DER Tags & OIDs
// ============================================================================

pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_UTF8_STRING: u8 = 0x0C;
pub const TAG_PRINTABLE_STRING: u8 = 0x13;
pub const TAG_TELETEX_STRING: u8 = 0x14;
pub const TAG_IA5_STRING: u8 = 0x16;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

const TAG_CTX_0_CONSTRUCTED: u8 = 0xA0;
const TAG_CTX_1_PRIMITIVE: u8 = 0x81;
const TAG_CTX_2_PRIMITIVE: u8 = 0x82;
const TAG_CTX_3_CONSTRUCTED: u8 = 0xA3;
const TAG_SAN_DNS_NAME: u8 = 0x82;
const TAG_SAN_IP_ADDRESS: u8 = 0x87;

/// OID `1.3.101.112` (`id-Ed25519`).
pub const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
/// OID `1.2.840.10045.2.1` (`id-ecPublicKey`).
pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// OID `1.2.840.10045.3.1.7` (`prime256v1` / `secp256r1` / P-256).
pub const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
/// OID `1.3.132.0.34` (`secp384r1` / P-384).
pub const OID_SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
/// OID `1.2.840.10045.4.3.2` (`ecdsa-with-SHA256`).
pub const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
/// OID `1.2.840.10045.4.3.3` (`ecdsa-with-SHA384`).
pub const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
/// OID `1.2.840.113549.1.1.1` (`rsaEncryption`).
pub const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// OID `1.2.840.113549.1.1.8` (`id-mgf1`).
pub const OID_MGF1: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08];
/// OID `1.2.840.113549.1.1.10` (`id-RSASSA-PSS`).
pub const OID_RSASSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
/// OID `1.2.840.113549.1.1.11` (`sha256WithRSAEncryption`).
pub const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
/// OID `1.2.840.113549.1.1.12` (`sha384WithRSAEncryption`).
pub const OID_SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
/// OID `2.16.840.1.101.3.4.2.1` (`id-sha256`).
pub const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// OID `2.16.840.1.101.3.4.2.2` (`id-sha384`).
pub const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
/// OID `2.5.4.3` (`commonName`).
pub const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.29.14` (`subjectKeyIdentifier`).
pub const OID_EXT_SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 0x0E];
/// OID `2.5.29.15` (`keyUsage`).
pub const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
/// OID `2.5.29.17` (`subjectAltName`).
pub const OID_EXT_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// OID `2.5.29.19` (`basicConstraints`).
pub const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
/// OID `2.5.29.31` (`cRLDistributionPoints`).
pub const OID_EXT_CRL_DISTRIBUTION_POINTS: &[u8] = &[0x55, 0x1D, 0x1F];
/// OID `2.5.29.32` (`certificatePolicies`).
pub const OID_EXT_CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1D, 0x20];
/// OID `2.5.29.35` (`authorityKeyIdentifier`).
pub const OID_EXT_AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 0x23];
/// OID `2.5.29.37` (`extKeyUsage`).
pub const OID_EXT_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
/// OID `1.3.6.1.5.5.7.1.1` (`authorityInfoAccess`).
pub const OID_EXT_AUTHORITY_INFO_ACCESS: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];

/// EKU OID `1.3.6.1.5.5.7.3.1` (`id-kp-serverAuth`).
pub const OID_EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// EKU OID `2.5.29.37.0` (`anyExtendedKeyUsage`).
pub const OID_EKU_ANY: &[u8] = &[0x55, 0x1D, 0x25, 0x00];

/// `KeyUsage` bit 0: `digitalSignature` (RFC 5280 §4.2.1.3).
pub const KEY_USAGE_DIGITAL_SIGNATURE: u16 = 1 << 0;
/// `KeyUsage` bit 1: `nonRepudiation` / `contentCommitment`.
pub const KEY_USAGE_CONTENT_COMMITMENT: u16 = 1 << 1;
/// `KeyUsage` bit 2: `keyEncipherment`.
pub const KEY_USAGE_KEY_ENCIPHERMENT: u16 = 1 << 2;
/// `KeyUsage` bit 3: `dataEncipherment`.
pub const KEY_USAGE_DATA_ENCIPHERMENT: u16 = 1 << 3;
/// `KeyUsage` bit 4: `keyAgreement`.
pub const KEY_USAGE_KEY_AGREEMENT: u16 = 1 << 4;
/// `KeyUsage` bit 5: `keyCertSign`.
pub const KEY_USAGE_KEY_CERT_SIGN: u16 = 1 << 5;
/// `KeyUsage` bit 6: `cRLSign`.
pub const KEY_USAGE_CRL_SIGN: u16 = 1 << 6;
/// `KeyUsage` bit 7: `encipherOnly`.
pub const KEY_USAGE_ENCIPHER_ONLY: u16 = 1 << 7;
/// `KeyUsage` bit 8: `decipherOnly`.
pub const KEY_USAGE_DECIPHER_ONLY: u16 = 1 << 8;

/// Structured RFC 5280 X.509 certificate parsing and chain verification error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X509Error {
    /// Malformed ASN.1 DER or X.509 structure.
    InvalidDer,
    /// Unrecognized X.509v3 extension marked `critical = TRUE` (RFC 5280 §4.2).
    UnsupportedCriticalExtension,
    /// `KeyUsage` extension does not permit the required role (`digitalSignature` or `keyCertSign`).
    InvalidKeyUsage,
    /// `ExtendedKeyUsage` extension on leaf does not permit `id-kp-serverAuth`.
    InvalidExtendedKeyUsage,
    /// `BasicConstraints.pathLenConstraint` was exceeded along the chain.
    PathLenExceeded,
    /// Certificate is not valid at the supplied wall-clock timestamp.
    ExpiredOrNotYetValid,
    /// Leaf certificate SAN / CN does not match the requested hostname.
    HostnameMismatch,
    /// Cryptographic certificate signature verification failed.
    InvalidSignature,
    /// Chain does not terminate at a valid trusted root CA.
    UntrustedChain,
}

impl X509Error {
    /// Converts this X.509 error into Cairn's `i64` errno convention.
    #[inline]
    pub const fn to_errno(self) -> i64 {
        match self {
            Self::InvalidDer => ERR_INVAL,
            _ => ERR_PERM,
        }
    }
}

impl From<X509Error> for i64 {
    #[inline]
    fn from(err: X509Error) -> Self {
        err.to_errno()
    }
}

impl core::fmt::Display for X509Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidDer => f.write_str("invalid X.509 DER encoding"),
            Self::UnsupportedCriticalExtension => {
                f.write_str("unsupported critical X.509 extension")
            }
            Self::InvalidKeyUsage => f.write_str("certificate KeyUsage prohibits required operation"),
            Self::InvalidExtendedKeyUsage => {
                f.write_str("certificate ExtendedKeyUsage does not allow serverAuth")
            }
            Self::PathLenExceeded => f.write_str("BasicConstraints pathLenConstraint exceeded"),
            Self::ExpiredOrNotYetValid => f.write_str("certificate expired or not yet valid"),
            Self::HostnameMismatch => f.write_str("certificate hostname mismatch"),
            Self::InvalidSignature => f.write_str("certificate signature verification failed"),
            Self::UntrustedChain => f.write_str("certificate chain is not trusted"),
        }
    }
}

// ============================================================================
// Self-contained IPv4 & UTC Calendar Helpers
// ============================================================================

fn parse_ipv4_literal(s: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        let mut val: u16 = 0;
        for b in part.bytes() {
            if !b.is_ascii_digit() {
                return None;
            }
            val = val * 10 + (b - b'0') as u16;
        }
        if val > 255 {
            return None;
        }
        octets[count] = val as u8;
        count += 1;
    }
    if count == 4 { Some(octets) } else { None }
}

/// Converts a proleptic Gregorian UTC calendar timestamp into Unix epoch seconds
/// using Howard Hinnant's `days_from_civil` algorithm. Returns `0` for pre-1970 dates.
const fn civil_to_unix_secs(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> u64 {
    if month < 1 || month > 12 || day < 1 || day > 31 {
        return 0;
    }
    let y = if month <= 2 {
        (year as i64) - 1
    } else {
        year as i64
    };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return 0;
    }
    (days as u64) * 86_400 + (hour as u64) * 3_600 + (minute as u64) * 60 + (second as u64)
}

#[cfg(test)]
const fn unix_secs_to_civil(secs: u64) -> (i32, u8, u8, u8, u8, u8) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3_600) as u8;
    let minute = ((rem % 3_600) / 60) as u8;
    let second = (rem % 60) as u8;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (if m <= 2 { y + 1 } else { y }) as i32;
    (year, m as u8, d as u8, hour, minute, second)
}

// ============================================================================
// ASN.1 DER Reader
// ============================================================================

/// A single decoded ASN.1 DER Tag-Length-Value element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerElem<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    /// Exact original DER bytes including tag and length prefix.
    pub raw: &'a [u8],
}

/// Zero-copy strict ASN.1 DER cursor.
#[derive(Clone, Copy, Debug)]
pub struct DerReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    #[inline]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.pos >= self.input.len()
    }

    #[inline]
    pub fn peek_tag(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    /// Reads the next DER TLV element, enforcing definite minimal length encoding.
    pub fn read_elem(&mut self) -> Result<DerElem<'a>, i64> {
        if self.pos >= self.input.len() {
            return Err(ERR_INVAL);
        }
        let start = self.pos;
        let tag = self.input[self.pos];
        self.pos += 1;
        // Reject high-tag-number multi-byte tags (unused in X.509).
        if (tag & 0x1F) == 0x1F {
            return Err(ERR_INVAL);
        }

        if self.pos >= self.input.len() {
            return Err(ERR_INVAL);
        }
        let len_byte = self.input[self.pos];
        self.pos += 1;

        let len = if (len_byte & 0x80) == 0 {
            len_byte as usize
        } else {
            let num_len_bytes = (len_byte & 0x7F) as usize;
            // Reject indefinite length (0) and >4-byte lengths.
            if num_len_bytes == 0 || num_len_bytes > 4 || self.pos + num_len_bytes > self.input.len()
            {
                return Err(ERR_INVAL);
            }
            // Enforce canonical DER minimal length encoding.
            if self.input[self.pos] == 0 {
                return Err(ERR_INVAL);
            }
            let mut acc = 0usize;
            for _ in 0..num_len_bytes {
                acc = (acc << 8) | (self.input[self.pos] as usize);
                self.pos += 1;
            }
            if acc < 0x80 {
                return Err(ERR_INVAL);
            }
            acc
        };

        let end = self.pos.checked_add(len).ok_or(ERR_INVAL)?;
        if end > self.input.len() {
            return Err(ERR_INVAL);
        }
        let value = &self.input[self.pos..end];
        let raw = &self.input[start..end];
        self.pos = end;
        Ok(DerElem { tag, value, raw })
    }

    /// Reads the next DER element and asserts it has `expected_tag`.
    pub fn expect_tag(&mut self, expected_tag: u8) -> Result<DerElem<'a>, i64> {
        let elem = self.read_elem()?;
        if elem.tag != expected_tag {
            return Err(ERR_INVAL);
        }
        Ok(elem)
    }

    /// Reads a `BIT STRING` with 0 unused trailing bits and returns its payload bytes.
    pub fn read_bit_string(&mut self) -> Result<&'a [u8], i64> {
        let elem = self.expect_tag(TAG_BIT_STRING)?;
        if elem.value.is_empty() || elem.value[0] != 0 {
            return Err(ERR_INVAL);
        }
        Ok(&elem.value[1..])
    }

    /// Verifies that no trailing unread bytes remain.
    pub fn finish(self) -> Result<(), i64> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(ERR_INVAL)
        }
    }
}

/// Parses an ASN.1 DER `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`
/// into fixed-width 32-byte big-endian `(r, s)` integers for P-256.
pub fn parse_ecdsa_sig_der(der: &[u8]) -> Result<([u8; 32], [u8; 32]), i64> {
    parse_ecdsa_sig_der_fixed::<32>(der)
}

/// Parses an ASN.1 DER `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`
/// into fixed-width 48-byte big-endian `(r, s)` integers for P-384.
pub fn parse_ecdsa_sig_der_48(der: &[u8]) -> Result<([u8; 48], [u8; 48]), i64> {
    parse_ecdsa_sig_der_fixed::<48>(der)
}

fn parse_ecdsa_sig_der_fixed<const N: usize>(der: &[u8]) -> Result<([u8; N], [u8; N]), i64> {
    let mut outer = DerReader::new(der);
    let seq = outer.expect_tag(TAG_SEQUENCE)?;
    outer.finish()?;

    let mut inner = DerReader::new(seq.value);
    let r_elem = inner.expect_tag(TAG_INTEGER)?;
    let s_elem = inner.expect_tag(TAG_INTEGER)?;
    inner.finish()?;

    let r = der_positive_int_to_fixed::<N>(r_elem.value)?;
    let s = der_positive_int_to_fixed::<N>(s_elem.value)?;
    Ok((r, s))
}

fn der_positive_int_to_fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], i64> {
    if bytes.is_empty() {
        return Err(ERR_INVAL);
    }
    // Reject negative DER integers.
    if (bytes[0] & 0x80) != 0 {
        return Err(ERR_INVAL);
    }
    let trimmed = if bytes[0] == 0 {
        if bytes.len() == 1 {
            // Value is 0 (invalid for ECDSA r/s).
            return Err(ERR_INVAL);
        }
        // Canonical DER only prepends 0x00 when the next byte has MSB set.
        if (bytes[1] & 0x80) == 0 {
            return Err(ERR_INVAL);
        }
        &bytes[1..]
    } else {
        bytes
    };

    if trimmed.is_empty() || trimmed.len() > N {
        return Err(ERR_INVAL);
    }
    let mut out = [0u8; N];
    out[N - trimmed.len()..].copy_from_slice(trimmed);
    Ok(out)
}

// ============================================================================
// X.509v3 Certificate Types & Parser
// ============================================================================

/// Subject public key extracted from an X.509 `SubjectPublicKeyInfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubjectPublicKey {
    /// 32-byte compressed RFC 8032 Ed25519 public key.
    Ed25519([u8; 32]),
    /// 65-byte SEC1 uncompressed P-256 (`secp256r1`) public key (`0x04 || X || Y`).
    EcdsaP256([u8; 65]),
    /// 97-byte SEC1 uncompressed P-384 (`secp384r1`) public key (`0x04 || X || Y`).
    EcP384([u8; 97]),
    /// RSA public key (`1024..=4096`-bit modulus and odd exponent `e >= 3`).
    Rsa(rsa::RsaPublicKey),
    /// Public key algorithm not supported by the verifier.
    Unsupported,
}

/// X.509 certificate signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    Ed25519,
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    RsaPkcs1Sha256,
    RsaPkcs1Sha384,
    RsaPssSha256 { salt_len: usize },
    RsaPssSha384 { salt_len: usize },
    Unsupported,
}

/// Parsed X.509v3 certificate borrowing zero-copy views from its DER encoding.
#[derive(Clone, Debug)]
pub struct X509Certificate<'a> {
    /// Raw DER-encoded `TBSCertificate` bytes covered by the signature.
    pub tbs_der: &'a [u8],
    /// Certificate version (`0` = v1, `1` = v2, `2` = v3).
    pub version: u8,
    /// Certificate serial number bytes (DER INTEGER value).
    pub serial: &'a [u8],
    /// Signature algorithm declared in the certificate.
    pub sig_alg: SignatureAlgorithm,
    /// Raw DER-encoded `issuer` `Name` SEQUENCE.
    pub issuer_der: &'a [u8],
    /// Raw DER-encoded `subject` `Name` SEQUENCE.
    pub subject_der: &'a [u8],
    /// Start of validity window as Unix epoch seconds (UTC).
    pub not_before_unix: u64,
    /// End of validity window as Unix epoch seconds (UTC).
    pub not_after_unix: u64,
    /// Subject Common Name (`CN`, OID `2.5.4.3`), if present.
    pub subject_cn: Option<&'a str>,
    /// Extracted `SubjectPublicKeyInfo`.
    pub spki: SubjectPublicKey,
    /// Subject Alternative Name `dNSName` entries.
    pub san_dns_names: Vec<&'a str>,
    /// Subject Alternative Name IPv4 `iPAddress` entries.
    pub san_ips: Vec<[u8; 4]>,
    /// `BasicConstraints.cA` boolean (`false` if extension omitted).
    pub is_ca: bool,
    /// Optional `BasicConstraints.pathLenConstraint` non-negative integer.
    pub path_len_constraint: Option<u32>,
    /// Optional `KeyUsage` bitmask (`KEY_USAGE_*` constants), if extension present.
    pub key_usage: Option<u16>,
    /// Optional `ExtendedKeyUsage` list of raw DER OID values, if extension present.
    pub extended_key_usage: Option<Vec<&'a [u8]>>,
    /// Raw signature bytes extracted from `signatureValue` BIT STRING.
    pub signature: &'a [u8],
}

fn parse_hash_alg_id(seq_bytes: &[u8]) -> Result<&[u8], i64> {
    let mut r = DerReader::new(seq_bytes);
    let oid = r.expect_tag(TAG_OID)?;
    if !r.is_empty() {
        let _ = r.expect_tag(TAG_NULL)?;
        r.finish()?;
    }
    Ok(oid.value)
}

fn parse_rsassa_pss_params(params_seq: &[u8]) -> Result<SignatureAlgorithm, i64> {
    const TAG_CTX_1_CONSTRUCTED: u8 = 0xA1;
    const TAG_CTX_2_CONSTRUCTED: u8 = 0xA2;

    let mut r = DerReader::new(params_seq);
    let mut hash_oid: Option<&[u8]> = None;
    let mut mgf1_hash_oid: Option<&[u8]> = None;
    // RFC 4055 §3.1 default saltLength = 20.
    let mut salt_len: usize = 20;

    if r.peek_tag() == Some(TAG_CTX_0_CONSTRUCTED) {
        let ctx = r.expect_tag(TAG_CTX_0_CONSTRUCTED)?;
        let mut cr = DerReader::new(ctx.value);
        let alg = cr.expect_tag(TAG_SEQUENCE)?;
        cr.finish()?;
        hash_oid = Some(parse_hash_alg_id(alg.value)?);
    }

    if r.peek_tag() == Some(TAG_CTX_1_CONSTRUCTED) {
        let ctx = r.expect_tag(TAG_CTX_1_CONSTRUCTED)?;
        let mut cr = DerReader::new(ctx.value);
        let mgf_seq = cr.expect_tag(TAG_SEQUENCE)?;
        cr.finish()?;

        let mut mr = DerReader::new(mgf_seq.value);
        let mgf_oid = mr.expect_tag(TAG_OID)?;
        if mgf_oid.value != OID_MGF1 {
            return Ok(SignatureAlgorithm::Unsupported);
        }
        let mgf_param = mr.expect_tag(TAG_SEQUENCE)?;
        mr.finish()?;
        mgf1_hash_oid = Some(parse_hash_alg_id(mgf_param.value)?);
    }

    if r.peek_tag() == Some(TAG_CTX_2_CONSTRUCTED) {
        let ctx = r.expect_tag(TAG_CTX_2_CONSTRUCTED)?;
        let mut cr = DerReader::new(ctx.value);
        let sl = cr.expect_tag(TAG_INTEGER)?;
        cr.finish()?;
        let val = parse_non_negative_der_u32(sl.value).map_err(|_| ERR_INVAL)?;
        salt_len = val as usize;
    }

    if r.peek_tag() == Some(TAG_CTX_3_CONSTRUCTED) {
        let ctx = r.expect_tag(TAG_CTX_3_CONSTRUCTED)?;
        let mut cr = DerReader::new(ctx.value);
        let tf = cr.expect_tag(TAG_INTEGER)?;
        cr.finish()?;
        let val = parse_non_negative_der_u32(tf.value).map_err(|_| ERR_INVAL)?;
        // RFC 4055 §3.1: trailerField MUST be 1 (0xBC).
        if val != 1 {
            return Err(ERR_INVAL);
        }
    }

    r.finish()?;

    // Require matching SHA-256 or SHA-384 for both hashAlgorithm and MGF1.
    match (hash_oid, mgf1_hash_oid) {
        (Some(h), Some(mh)) if h == OID_SHA256 && mh == OID_SHA256 => {
            Ok(SignatureAlgorithm::RsaPssSha256 { salt_len })
        }
        (Some(h), Some(mh)) if h == OID_SHA384 && mh == OID_SHA384 => {
            Ok(SignatureAlgorithm::RsaPssSha384 { salt_len })
        }
        _ => Ok(SignatureAlgorithm::Unsupported),
    }
}

fn parse_sig_alg(seq_bytes: &[u8]) -> Result<SignatureAlgorithm, i64> {
    let mut r = DerReader::new(seq_bytes);
    let oid = r.expect_tag(TAG_OID)?;
    if oid.value == OID_ED25519 {
        // RFC 8410 §3: Ed25519 AlgorithmIdentifier parameters MUST be absent.
        if !r.is_empty() {
            return Err(ERR_INVAL);
        }
        Ok(SignatureAlgorithm::Ed25519)
    } else if oid.value == OID_ECDSA_WITH_SHA256 {
        // RFC 5758 §3.2: parameters MUST be omitted (tolerate optional NULL if present).
        if !r.is_empty() {
            let _ = r.expect_tag(TAG_NULL)?;
            r.finish()?;
        }
        Ok(SignatureAlgorithm::EcdsaP256Sha256)
    } else if oid.value == OID_ECDSA_WITH_SHA384 {
        // RFC 5758 §3.2: parameters MUST be omitted (tolerate optional NULL if present).
        if !r.is_empty() {
            let _ = r.expect_tag(TAG_NULL)?;
            r.finish()?;
        }
        Ok(SignatureAlgorithm::EcdsaP384Sha384)
    } else if oid.value == OID_SHA256_WITH_RSA {
        if !r.is_empty() {
            let _ = r.expect_tag(TAG_NULL)?;
            r.finish()?;
        }
        Ok(SignatureAlgorithm::RsaPkcs1Sha256)
    } else if oid.value == OID_SHA384_WITH_RSA {
        if !r.is_empty() {
            let _ = r.expect_tag(TAG_NULL)?;
            r.finish()?;
        }
        Ok(SignatureAlgorithm::RsaPkcs1Sha384)
    } else if oid.value == OID_RSASSA_PSS {
        let params = r.expect_tag(TAG_SEQUENCE)?;
        r.finish()?;
        parse_rsassa_pss_params(params.value)
    } else {
        Ok(SignatureAlgorithm::Unsupported)
    }
}

fn parse_spki(seq_bytes: &[u8]) -> Result<SubjectPublicKey, i64> {
    let mut r = DerReader::new(seq_bytes);
    let alg_seq = r.expect_tag(TAG_SEQUENCE)?;
    let key_bits = r.read_bit_string()?;
    r.finish()?;

    let mut ar = DerReader::new(alg_seq.value);
    let alg_oid = ar.expect_tag(TAG_OID)?;

    if alg_oid.value == OID_ED25519 {
        if !ar.is_empty() || key_bits.len() != 32 {
            return Err(ERR_INVAL);
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(key_bits);
        Ok(SubjectPublicKey::Ed25519(pk))
    } else if alg_oid.value == OID_EC_PUBLIC_KEY {
        let curve_oid = ar.expect_tag(TAG_OID)?;
        ar.finish()?;
        if curve_oid.value == OID_PRIME256V1 {
            if key_bits.len() != 65 || key_bits[0] != 0x04 {
                return Err(ERR_INVAL);
            }
            let mut pk = [0u8; 65];
            pk.copy_from_slice(key_bits);
            Ok(SubjectPublicKey::EcdsaP256(pk))
        } else if curve_oid.value == OID_SECP384R1 {
            if key_bits.len() != 97 || key_bits[0] != 0x04 {
                return Err(ERR_INVAL);
            }
            let mut pk = [0u8; 97];
            pk.copy_from_slice(key_bits);
            Ok(SubjectPublicKey::EcP384(pk))
        } else {
            Ok(SubjectPublicKey::Unsupported)
        }
    } else if alg_oid.value == OID_RSA_ENCRYPTION {
        if !ar.is_empty() {
            let _ = ar.expect_tag(TAG_NULL)?;
            ar.finish()?;
        }
        let pk = rsa::rsa_parse_spki_pubkey(key_bits).ok_or(ERR_INVAL)?;
        Ok(SubjectPublicKey::Rsa(pk))
    } else {
        Ok(SubjectPublicKey::Unsupported)
    }
}

fn parse_two_digits(b: &[u8]) -> Result<u32, i64> {
    if b.len() < 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return Err(ERR_INVAL);
    }
    Ok(((b[0] - b'0') as u32) * 10 + ((b[1] - b'0') as u32))
}

fn is_leap_year(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i32, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parses an X.509 `UTCTime` (`YYMMDDHHMMSSZ`) or `GeneralizedTime` (`YYYYMMDDHHMMSSZ`)
/// element into Unix epoch seconds.
pub fn parse_x509_time(elem: DerElem<'_>) -> Result<u64, i64> {
    let b = elem.value;
    let (year, rest) = match elem.tag {
        TAG_UTC_TIME => {
            if b.len() != 13 || b[12] != b'Z' {
                return Err(ERR_INVAL);
            }
            let yy = parse_two_digits(&b[0..2])? as i32;
            // RFC 5280 §4.1.2.5.1: 50..=99 -> 1950..=1999, 00..=49 -> 2000..=2049.
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &b[2..12])
        }
        TAG_GENERALIZED_TIME => {
            if b.len() != 15 || b[14] != b'Z' {
                return Err(ERR_INVAL);
            }
            let hi = parse_two_digits(&b[0..2])? as i32;
            let lo = parse_two_digits(&b[2..4])? as i32;
            (hi * 100 + lo, &b[4..14])
        }
        _ => return Err(ERR_INVAL),
    };

    let month = parse_two_digits(&rest[0..2])? as u8;
    let day = parse_two_digits(&rest[2..4])? as u8;
    let hour = parse_two_digits(&rest[4..6])? as u8;
    let minute = parse_two_digits(&rest[6..8])? as u8;
    let mut second = parse_two_digits(&rest[8..10])? as u8;

    if !(1..=12).contains(&month) {
        return Err(ERR_INVAL);
    }
    let dim = days_in_month(year, month);
    if day < 1 || day > dim || hour > 23 || minute > 59 || second > 60 {
        return Err(ERR_INVAL);
    }
    if second == 60 {
        second = 59;
    }

    Ok(civil_to_unix_secs(year, month, day, hour, minute, second))
}

fn parse_common_name<'a>(name_seq_value: &'a [u8]) -> Result<Option<&'a str>, i64> {
    let mut r = DerReader::new(name_seq_value);
    let mut cn = None;
    while !r.is_empty() {
        let rdn_set = r.expect_tag(TAG_SET)?;
        let mut sr = DerReader::new(rdn_set.value);
        while !sr.is_empty() {
            let atv = sr.expect_tag(TAG_SEQUENCE)?;
            let mut ar = DerReader::new(atv.value);
            let oid = ar.expect_tag(TAG_OID)?;
            let val = ar.read_elem()?;
            ar.finish()?;
            if oid.value == OID_COMMON_NAME
                && matches!(
                    val.tag,
                    TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING | TAG_TELETEX_STRING
                )
            {
                if let Ok(s) = core::str::from_utf8(val.value) {
                    cn = Some(s);
                }
            }
        }
    }
    Ok(cn)
}

fn parse_non_negative_der_u32(bytes: &[u8]) -> Result<u32, X509Error> {
    if bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        return Err(X509Error::InvalidDer);
    }
    let trimmed = if bytes[0] == 0 {
        if bytes.len() == 1 {
            return Ok(0);
        }
        if (bytes[1] & 0x80) == 0 {
            return Err(X509Error::InvalidDer);
        }
        &bytes[1..]
    } else {
        bytes
    };
    if trimmed.len() > 4 {
        return Ok(u32::MAX);
    }
    let mut val = 0u32;
    for &b in trimmed {
        val = (val << 8) | (b as u32);
    }
    Ok(val)
}

fn parse_key_usage_bit_string(ext_val: &[u8]) -> Result<u16, X509Error> {
    let mut ku_outer = DerReader::new(ext_val);
    let bs = ku_outer
        .expect_tag(TAG_BIT_STRING)
        .map_err(|_| X509Error::InvalidDer)?;
    ku_outer.finish().map_err(|_| X509Error::InvalidDer)?;

    if bs.value.is_empty() {
        return Err(X509Error::InvalidDer);
    }
    let unused = bs.value[0] as usize;
    if unused > 7 {
        return Err(X509Error::InvalidDer);
    }
    let payload = &bs.value[1..];
    if payload.is_empty() {
        if unused != 0 {
            return Err(X509Error::InvalidDer);
        }
        return Ok(0);
    }
    // Canonical DER requires unused trailing bits to be zero.
    let last_mask = (1u8 << unused).wrapping_sub(1);
    if (payload[payload.len() - 1] & last_mask) != 0 {
        return Err(X509Error::InvalidDer);
    }
    let total_bits = payload.len() * 8 - unused;
    let mut mask = 0u16;
    for bit in 0..total_bits.min(16) {
        if (payload[bit / 8] & (0x80 >> (bit % 8))) != 0 {
            mask |= 1u16 << bit;
        }
    }
    Ok(mask)
}

fn parse_extended_key_usage<'a>(ext_val: &'a [u8]) -> Result<Vec<&'a [u8]>, X509Error> {
    let mut eku_outer = DerReader::new(ext_val);
    let eku_seq = eku_outer
        .expect_tag(TAG_SEQUENCE)
        .map_err(|_| X509Error::InvalidDer)?;
    eku_outer.finish().map_err(|_| X509Error::InvalidDer)?;

    let mut r = DerReader::new(eku_seq.value);
    let mut oids = Vec::new();
    while !r.is_empty() {
        let oid = r.expect_tag(TAG_OID).map_err(|_| X509Error::InvalidDer)?;
        oids.push(oid.value);
    }
    if oids.is_empty() {
        return Err(X509Error::InvalidDer);
    }
    Ok(oids)
}

fn is_recognized_extension_oid(oid: &[u8]) -> bool {
    matches!(
        oid,
        OID_EXT_BASIC_CONSTRAINTS
            | OID_EXT_SUBJECT_ALT_NAME
            | OID_EXT_KEY_USAGE
            | OID_EXT_EXTENDED_KEY_USAGE
    )
}

struct ParsedExtensions<'a> {
    san_dns_names: Vec<&'a str>,
    san_ips: Vec<[u8; 4]>,
    is_ca: bool,
    path_len_constraint: Option<u32>,
    key_usage: Option<u16>,
    extended_key_usage: Option<Vec<&'a [u8]>>,
}

fn parse_extensions<'a>(exts_seq_value: &'a [u8]) -> Result<ParsedExtensions<'a>, X509Error> {
    let mut out = ParsedExtensions {
        san_dns_names: Vec::new(),
        san_ips: Vec::new(),
        is_ca: false,
        path_len_constraint: None,
        key_usage: None,
        extended_key_usage: None,
    };
    let mut r = DerReader::new(exts_seq_value);
    while !r.is_empty() {
        let ext = r.expect_tag(TAG_SEQUENCE).map_err(|_| X509Error::InvalidDer)?;
        let mut er = DerReader::new(ext.value);
        let oid = er.expect_tag(TAG_OID).map_err(|_| X509Error::InvalidDer)?;
        let mut critical = false;
        if er.peek_tag() == Some(TAG_BOOLEAN) {
            let crit_elem = er
                .expect_tag(TAG_BOOLEAN)
                .map_err(|_| X509Error::InvalidDer)?;
            if crit_elem.value.len() != 1 {
                return Err(X509Error::InvalidDer);
            }
            critical = crit_elem.value[0] != 0;
        }
        let ext_val = er
            .expect_tag(TAG_OCTET_STRING)
            .map_err(|_| X509Error::InvalidDer)?;
        er.finish().map_err(|_| X509Error::InvalidDer)?;

        if !is_recognized_extension_oid(oid.value) {
            if critical {
                return Err(X509Error::UnsupportedCriticalExtension);
            }
            continue;
        }

        if oid.value == OID_EXT_SUBJECT_ALT_NAME {
            let mut san_outer = DerReader::new(ext_val.value);
            let san_seq = san_outer
                .expect_tag(TAG_SEQUENCE)
                .map_err(|_| X509Error::InvalidDer)?;
            san_outer.finish().map_err(|_| X509Error::InvalidDer)?;
            let mut gn_r = DerReader::new(san_seq.value);
            while !gn_r.is_empty() {
                let gn = gn_r.read_elem().map_err(|_| X509Error::InvalidDer)?;
                match gn.tag {
                    TAG_SAN_DNS_NAME => {
                        if let Ok(s) = core::str::from_utf8(gn.value) {
                            out.san_dns_names.push(s);
                        }
                    }
                    TAG_SAN_IP_ADDRESS => {
                        if gn.value.len() == 4 {
                            out.san_ips
                                .push([gn.value[0], gn.value[1], gn.value[2], gn.value[3]]);
                        }
                    }
                    _ => {}
                }
            }
        } else if oid.value == OID_EXT_BASIC_CONSTRAINTS {
            let mut bc_outer = DerReader::new(ext_val.value);
            let bc_seq = bc_outer
                .expect_tag(TAG_SEQUENCE)
                .map_err(|_| X509Error::InvalidDer)?;
            bc_outer.finish().map_err(|_| X509Error::InvalidDer)?;
            let mut bc_r = DerReader::new(bc_seq.value);
            if bc_r.peek_tag() == Some(TAG_BOOLEAN) {
                let ca_bool = bc_r
                    .expect_tag(TAG_BOOLEAN)
                    .map_err(|_| X509Error::InvalidDer)?;
                if ca_bool.value.len() != 1 {
                    return Err(X509Error::InvalidDer);
                }
                out.is_ca = ca_bool.value[0] != 0;
            }
            if bc_r.peek_tag() == Some(TAG_INTEGER) {
                let plen_elem = bc_r
                    .expect_tag(TAG_INTEGER)
                    .map_err(|_| X509Error::InvalidDer)?;
                out.path_len_constraint = Some(parse_non_negative_der_u32(plen_elem.value)?);
            }
            bc_r.finish().map_err(|_| X509Error::InvalidDer)?;
        } else if oid.value == OID_EXT_KEY_USAGE {
            out.key_usage = Some(parse_key_usage_bit_string(ext_val.value)?);
        } else if oid.value == OID_EXT_EXTENDED_KEY_USAGE {
            out.extended_key_usage = Some(parse_extended_key_usage(ext_val.value)?);
        }
    }
    Ok(out)
}

impl<'a> X509Certificate<'a> {
    /// Parses a DER-encoded X.509 certificate, enforcing RFC 5280 critical extension handling.
    pub fn parse_der(der: &'a [u8]) -> Result<Self, X509Error> {
        let mut outer = DerReader::new(der);
        let cert_seq = outer
            .expect_tag(TAG_SEQUENCE)
            .map_err(|_| X509Error::InvalidDer)?;
        outer.finish().map_err(|_| X509Error::InvalidDer)?;

        let mut cr = DerReader::new(cert_seq.value);
        let tbs_elem = cr
            .expect_tag(TAG_SEQUENCE)
            .map_err(|_| X509Error::InvalidDer)?;
        let outer_sig_alg_elem = cr
            .expect_tag(TAG_SEQUENCE)
            .map_err(|_| X509Error::InvalidDer)?;
        let signature = cr.read_bit_string().map_err(|_| X509Error::InvalidDer)?;
        cr.finish().map_err(|_| X509Error::InvalidDer)?;

        let outer_sig_alg =
            parse_sig_alg(outer_sig_alg_elem.value).map_err(|_| X509Error::InvalidDer)?;

        let mut tr = DerReader::new(tbs_elem.value);

        // Optional [0] EXPLICIT Version DEFAULT v1(0).
        let version = if tr.peek_tag() == Some(TAG_CTX_0_CONSTRUCTED) {
            let v_ctx = tr
                .expect_tag(TAG_CTX_0_CONSTRUCTED)
                .map_err(|_| X509Error::InvalidDer)?;
            let mut vr = DerReader::new(v_ctx.value);
            let v_int = vr
                .expect_tag(TAG_INTEGER)
                .map_err(|_| X509Error::InvalidDer)?;
            vr.finish().map_err(|_| X509Error::InvalidDer)?;
            if v_int.value.len() != 1 || v_int.value[0] > 2 {
                return Err(X509Error::InvalidDer);
            }
            v_int.value[0]
        } else {
            0
        };

        let serial = tr
            .expect_tag(TAG_INTEGER)
            .map_err(|_| X509Error::InvalidDer)?
            .value;
        let tbs_sig_alg_elem = tr
            .expect_tag(TAG_SEQUENCE)
            .map_err(|_| X509Error::InvalidDer)?;
        let tbs_sig_alg =
            parse_sig_alg(tbs_sig_alg_elem.value).map_err(|_| X509Error::InvalidDer)?;
        if tbs_sig_alg != outer_sig_alg {
            return Err(X509Error::InvalidDer);
        }

        let issuer_elem = tr
            .expect_tag(TAG_SEQUENCE)
            .map_err(|_| X509Error::InvalidDer)?;
        let validity_elem = tr
            .expect_tag(TAG_SEQUENCE)
            .map_err(|_| X509Error::InvalidDer)?;
        let mut val_r = DerReader::new(validity_elem.value);
        let not_before_unix =
            parse_x509_time(val_r.read_elem().map_err(|_| X509Error::InvalidDer)?)
                .map_err(|_| X509Error::InvalidDer)?;
        let not_after_unix =
            parse_x509_time(val_r.read_elem().map_err(|_| X509Error::InvalidDer)?)
                .map_err(|_| X509Error::InvalidDer)?;
        val_r.finish().map_err(|_| X509Error::InvalidDer)?;

        let subject_elem = tr
            .expect_tag(TAG_SEQUENCE)
            .map_err(|_| X509Error::InvalidDer)?;
        let subject_cn =
            parse_common_name(subject_elem.value).map_err(|_| X509Error::InvalidDer)?;

        let spki_elem = tr
            .expect_tag(TAG_SEQUENCE)
            .map_err(|_| X509Error::InvalidDer)?;
        let spki = parse_spki(spki_elem.value).map_err(|_| X509Error::InvalidDer)?;

        // Optional issuerUniqueID [1], subjectUniqueID [2].
        if tr.peek_tag() == Some(TAG_CTX_1_PRIMITIVE) {
            let _ = tr.read_elem().map_err(|_| X509Error::InvalidDer)?;
        }
        if tr.peek_tag() == Some(TAG_CTX_2_PRIMITIVE) {
            let _ = tr.read_elem().map_err(|_| X509Error::InvalidDer)?;
        }

        let mut parsed_exts = ParsedExtensions {
            san_dns_names: Vec::new(),
            san_ips: Vec::new(),
            is_ca: false,
            path_len_constraint: None,
            key_usage: None,
            extended_key_usage: None,
        };

        // Optional [3] EXPLICIT Extensions (v3 only).
        if tr.peek_tag() == Some(TAG_CTX_3_CONSTRUCTED) {
            let ext_ctx = tr
                .expect_tag(TAG_CTX_3_CONSTRUCTED)
                .map_err(|_| X509Error::InvalidDer)?;
            let mut ex_outer = DerReader::new(ext_ctx.value);
            let ex_seq = ex_outer
                .expect_tag(TAG_SEQUENCE)
                .map_err(|_| X509Error::InvalidDer)?;
            ex_outer.finish().map_err(|_| X509Error::InvalidDer)?;
            parsed_exts = parse_extensions(ex_seq.value)?;
        }
        tr.finish().map_err(|_| X509Error::InvalidDer)?;

        Ok(Self {
            tbs_der: tbs_elem.raw,
            version,
            serial,
            sig_alg: outer_sig_alg,
            issuer_der: issuer_elem.raw,
            subject_der: subject_elem.raw,
            not_before_unix,
            not_after_unix,
            subject_cn,
            spki,
            san_dns_names: parsed_exts.san_dns_names,
            san_ips: parsed_exts.san_ips,
            is_ca: parsed_exts.is_ca,
            path_len_constraint: parsed_exts.path_len_constraint,
            key_usage: parsed_exts.key_usage,
            extended_key_usage: parsed_exts.extended_key_usage,
            signature,
        })
    }

    /// Returns `true` if `KeyUsage` is present and has `bit` set.
    #[inline]
    pub const fn has_key_usage(&self, bit: u16) -> bool {
        match self.key_usage {
            Some(ku) => (ku & bit) != 0,
            None => false,
        }
    }

    /// Returns `true` if `ExtendedKeyUsage` is absent or explicitly includes
    /// `id-kp-serverAuth` (`1.3.6.1.5.5.7.3.1`) or `anyExtendedKeyUsage` (`2.5.29.37.0`).
    pub fn allows_server_auth(&self) -> bool {
        match &self.extended_key_usage {
            None => true,
            Some(oids) => oids
                .iter()
                .any(|&oid| oid == OID_EKU_SERVER_AUTH || oid == OID_EKU_ANY),
        }
    }

    /// Returns `true` if `now_unix_secs` falls within `[not_before_unix, not_after_unix]`.
    #[inline]
    pub const fn is_valid_at(&self, now_unix_secs: u64) -> bool {
        now_unix_secs >= self.not_before_unix && now_unix_secs <= self.not_after_unix
    }

    /// Checks whether this certificate matches `hostname` per RFC 6125 / RFC 2818.
    ///
    /// - IPv4 literals match only SAN `iPAddress` entries.
    /// - DNS hostnames match SAN `dNSName` entries when any SAN `dNSName` is present;
    ///   otherwise they fall back to Subject `CN`.
    /// - Left-most single-label wildcards (`*.example.com`) are supported.
    pub fn matches_hostname(&self, hostname: &str) -> bool {
        if hostname.is_empty() {
            return false;
        }
        if let Some(ip) = parse_ipv4_literal(hostname) {
            return self.san_ips.iter().any(|&san_ip| san_ip == ip);
        }

        if !self.san_dns_names.is_empty() {
            return self
                .san_dns_names
                .iter()
                .any(|&pat| dns_hostname_matches(pat, hostname));
        }

        if let Some(cn) = self.subject_cn {
            return dns_hostname_matches(cn, hostname);
        }
        false
    }

    /// Verifies this certificate's cryptographic signature using `issuer_spki`.
    pub fn verify_signature(&self, issuer_spki: &SubjectPublicKey) -> Result<(), i64> {
        match (self.sig_alg, issuer_spki) {
            (SignatureAlgorithm::Ed25519, SubjectPublicKey::Ed25519(pk)) => {
                if self.signature.len() != 64 {
                    return Err(ERR_PERM);
                }
                let mut sig = [0u8; 64];
                sig.copy_from_slice(self.signature);
                if ed25519::ed25519_verify(pk, self.tbs_der, &sig) {
                    Ok(())
                } else {
                    Err(ERR_PERM)
                }
            }
            (SignatureAlgorithm::EcdsaP256Sha256, SubjectPublicKey::EcdsaP256(pk)) => {
                let (r, s) = parse_ecdsa_sig_der(self.signature).map_err(|_| ERR_PERM)?;
                if p256::ecdsa_p256_verify(pk, self.tbs_der, &r, &s) {
                    Ok(())
                } else {
                    Err(ERR_PERM)
                }
            }
            (SignatureAlgorithm::EcdsaP384Sha384, SubjectPublicKey::EcP384(pk)) => {
                let (r, s) = parse_ecdsa_sig_der_48(self.signature).map_err(|_| ERR_PERM)?;
                let digest = sha::sha384(self.tbs_der);
                if p384::ecdsa_p384_verify(pk, &digest, &r, &s) {
                    Ok(())
                } else {
                    Err(ERR_PERM)
                }
            }
            // P-384 key signing with ecdsa-with-SHA256 (e.g., SSL.com EV Root ECC):
            // FIPS 186-4 §6.4 left-pads shorter digests to curve byte length.
            (SignatureAlgorithm::EcdsaP256Sha256, SubjectPublicKey::EcP384(pk)) => {
                let (r, s) = parse_ecdsa_sig_der_48(self.signature).map_err(|_| ERR_PERM)?;
                let h256 = sha::sha256(self.tbs_der);
                let mut digest48 = [0u8; 48];
                digest48[16..48].copy_from_slice(&h256);
                if p384::ecdsa_p384_verify(pk, &digest48, &r, &s) {
                    Ok(())
                } else {
                    Err(ERR_PERM)
                }
            }
            // P-256 key signing with ecdsa-with-SHA384:
            // FIPS 186-4 §6.4 truncates longer digests to leftmost 256 bits.
            (SignatureAlgorithm::EcdsaP384Sha384, SubjectPublicKey::EcdsaP256(pk)) => {
                let (r, s) = parse_ecdsa_sig_der(self.signature).map_err(|_| ERR_PERM)?;
                let h384 = sha::sha384(self.tbs_der);
                let mut digest32 = [0u8; 32];
                digest32.copy_from_slice(&h384[..32]);
                if p256::ecdsa_p256_verify_digest(pk, &digest32, &r, &s) {
                    Ok(())
                } else {
                    Err(ERR_PERM)
                }
            }
            (SignatureAlgorithm::RsaPkcs1Sha256, SubjectPublicKey::Rsa(pk)) => {
                if rsa::rsa_verify_pkcs1v15_sha256(pk, self.tbs_der, self.signature) {
                    Ok(())
                } else {
                    Err(ERR_PERM)
                }
            }
            (SignatureAlgorithm::RsaPkcs1Sha384, SubjectPublicKey::Rsa(pk)) => {
                if rsa::rsa_verify_pkcs1v15_sha384(pk, self.tbs_der, self.signature) {
                    Ok(())
                } else {
                    Err(ERR_PERM)
                }
            }
            (SignatureAlgorithm::RsaPssSha256 { salt_len }, SubjectPublicKey::Rsa(pk)) => {
                if rsa::rsa_verify_pss_sha256(pk, self.tbs_der, self.signature, salt_len) {
                    Ok(())
                } else {
                    Err(ERR_PERM)
                }
            }
            (SignatureAlgorithm::RsaPssSha384 { salt_len }, SubjectPublicKey::Rsa(pk)) => {
                if rsa::rsa_verify_pss_sha384(pk, self.tbs_der, self.signature, salt_len) {
                    Ok(())
                } else {
                    Err(ERR_PERM)
                }
            }
            _ => Err(ERR_PERM),
        }
    }
}

/// RFC 6125 DNS hostname matching with left-most single-label wildcard support.
pub fn dns_hostname_matches(pattern: &str, host: &str) -> bool {
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    if !pattern.is_ascii() || !host.is_ascii() {
        return false;
    }

    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Reject overly broad wildcards like "*.com" or "*.*.example.com".
        if suffix.is_empty() || !suffix.contains('.') || suffix.contains('*') {
            return false;
        }
        // Host must have exactly one non-empty label before "." + suffix.
        let Some(dot_idx) = host.find('.') else {
            return false;
        };
        if dot_idx == 0 {
            return false;
        }
        let host_rest = &host[dot_idx + 1..];
        host_rest.eq_ignore_ascii_case(suffix)
    } else {
        if pattern.contains('*') {
            return false;
        }
        pattern.eq_ignore_ascii_case(host)
    }
}

/// Verifies a leaf-first DER certificate chain against trusted root CAs, current Unix
/// timestamp `now_unix_secs`, and expected `hostname`, returning a structured [`X509Error`]
/// on failure.
///
/// Enforces RFC 5280 critical extensions, validity windows, hostname matching,
/// `KeyUsage` (`digitalSignature` on leaf, `keyCertSign` on CAs), `ExtendedKeyUsage`
/// (`id-kp-serverAuth` or `anyExtendedKeyUsage` on leaf), and `BasicConstraints.pathLenConstraint`.
pub fn verify_cert_chain_detailed<'a>(
    chain_der: &[&'a [u8]],
    root_cas_der: &[&[u8]],
    hostname: &str,
    now_unix_secs: u64,
) -> Result<X509Certificate<'a>, X509Error> {
    if chain_der.is_empty() || root_cas_der.is_empty() {
        return Err(X509Error::UntrustedChain);
    }

    let mut chain = Vec::with_capacity(chain_der.len());
    for &der in chain_der {
        let cert = X509Certificate::parse_der(der)?;
        if !cert.is_valid_at(now_unix_secs) {
            return Err(X509Error::ExpiredOrNotYetValid);
        }
        chain.push(cert);
    }

    let mut roots = Vec::with_capacity(root_cas_der.len());
    for &der in root_cas_der {
        if let Ok(root) = X509Certificate::parse_der(der) {
            if root.is_valid_at(now_unix_secs) && (root.is_ca || root.version == 0) {
                roots.push((der, root));
            }
        }
    }
    if roots.is_empty() {
        return Err(X509Error::UntrustedChain);
    }

    // Leaf hostname, KeyUsage, and ExtendedKeyUsage verification.
    let leaf = &chain[0];
    if !leaf.matches_hostname(hostname) {
        return Err(X509Error::HostnameMismatch);
    }
    if let Some(ku) = leaf.key_usage {
        if (ku & KEY_USAGE_DIGITAL_SIGNATURE) == 0 {
            return Err(X509Error::InvalidKeyUsage);
        }
    }
    if !leaf.allows_server_auth() {
        return Err(X509Error::InvalidExtendedKeyUsage);
    }

    // Walk chain from leaf toward a trusted root CA, enforcing KeyUsage.keyCertSign
    // and BasicConstraints.pathLenConstraint (RFC 5280 §6.1.4).
    let mut non_self_issued_intermediates: u32 = 0;
    let mut trusted = false;
    for i in 0..chain.len() {
        let cert = &chain[i];
        let cert_der = chain_der[i];

        // If this is an intermediate CA (or root included in chain), verify its
        // pathLenConstraint against the count of non-self-issued intermediates below it.
        if i >= 1 {
            if let Some(max_len) = cert.path_len_constraint {
                if non_self_issued_intermediates > max_len {
                    return Err(X509Error::PathLenExceeded);
                }
            }
        }

        // 1. Check if this cert is signed by (or identical to) any trusted root CA.
        let mut matched_root: Option<(&X509Certificate<'_>, bool)> = None;
        for (root_der, root) in &roots {
            if cert_der == *root_der && cert.verify_signature(&root.spki).is_ok() {
                matched_root = Some((root, true));
                break;
            }
            if cert.issuer_der == root.subject_der && cert.verify_signature(&root.spki).is_ok() {
                matched_root = Some((root, false));
                break;
            }
        }
        if let Some((root, is_exact_root)) = matched_root {
            if let Some(ku) = root.key_usage {
                if (ku & KEY_USAGE_KEY_CERT_SIGN) == 0 {
                    return Err(X509Error::InvalidKeyUsage);
                }
            }
            if !root.allows_server_auth() {
                return Err(X509Error::InvalidExtendedKeyUsage);
            }
            let intermediates_below_root =
                if !is_exact_root && i >= 1 && cert.subject_der != cert.issuer_der {
                    non_self_issued_intermediates.saturating_add(1)
                } else {
                    non_self_issued_intermediates
                };
            if let Some(max_len) = root.path_len_constraint {
                if intermediates_below_root > max_len {
                    return Err(X509Error::PathLenExceeded);
                }
            }
            trusted = true;
            break;
        }

        // 2. Otherwise verify against the next intermediate CA in the chain.
        if i + 1 >= chain.len() {
            return Err(X509Error::UntrustedChain);
        }
        let issuer = &chain[i + 1];
        if !issuer.is_ca || cert.issuer_der != issuer.subject_der {
            return Err(X509Error::UntrustedChain);
        }
        if let Some(ku) = issuer.key_usage {
            if (ku & KEY_USAGE_KEY_CERT_SIGN) == 0 {
                return Err(X509Error::InvalidKeyUsage);
            }
        }
        if !issuer.allows_server_auth() {
            return Err(X509Error::InvalidExtendedKeyUsage);
        }
        cert.verify_signature(&issuer.spki)
            .map_err(|_| X509Error::InvalidSignature)?;

        if i >= 1 && cert.subject_der != cert.issuer_der {
            non_self_issued_intermediates = non_self_issued_intermediates.saturating_add(1);
        }
    }

    if !trusted {
        return Err(X509Error::UntrustedChain);
    }

    Ok(chain.remove(0))
}

/// Verifies a leaf-first DER certificate chain against trusted root CAs, current Unix
/// timestamp `now_unix_secs`, and expected `hostname`.
///
/// Returns the parsed leaf [`X509Certificate`] on success, or `Err(ERR_PERM)` (`-2`) on
/// any trust, signature, extension constraint, validity-window, or hostname mismatch failure.
pub fn verify_cert_chain<'a>(
    chain_der: &[&'a [u8]],
    root_cas_der: &[&[u8]],
    hostname: &str,
    now_unix_secs: u64,
) -> Result<X509Certificate<'a>, i64> {
    verify_cert_chain_detailed(chain_der, root_cas_der, hostname, now_unix_secs)
        .map_err(|_| ERR_PERM)
}

// ============================================================================
// Test DER / X.509v3 Certificate Builder & Unit Tests
// ============================================================================

#[cfg(test)]
mod test_certs {
    use alloc::vec::Vec;

    use super::*;

    pub fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 4 + value.len());
        out.push(tag);
        let len = value.len();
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

    pub fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(TAG_SEQUENCE, &body)
    }

    pub fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + bytes.len());
        v.push(0);
        v.extend_from_slice(bytes);
        der_tlv(TAG_BIT_STRING, &v)
    }

    pub fn der_name_cn(cn: &str) -> Vec<u8> {
        let oid = der_tlv(TAG_OID, OID_COMMON_NAME);
        let val = der_tlv(TAG_UTF8_STRING, cn.as_bytes());
        let atv = der_seq(&[&oid, &val]);
        let rdn = der_tlv(TAG_SET, &atv);
        der_seq(&[&rdn])
    }

    pub fn der_utc_time_from_unix(unix_secs: u64) -> Vec<u8> {
        let (year, month, day, hour, minute, second) = unix_secs_to_civil(unix_secs);
        if (1950..=2049).contains(&year) {
            let yy = (year % 100) as u8;
            let s = alloc::format!(
                "{:02}{:02}{:02}{:02}{:02}{:02}Z",
                yy,
                month,
                day,
                hour,
                minute,
                second
            );
            der_tlv(TAG_UTC_TIME, s.as_bytes())
        } else {
            let s = alloc::format!(
                "{:04}{:02}{:02}{:02}{:02}{:02}Z",
                year,
                month,
                day,
                hour,
                minute,
                second
            );
            der_tlv(TAG_GENERALIZED_TIME, s.as_bytes())
        }
    }

    pub fn der_generalized_time_from_unix(unix_secs: u64) -> Vec<u8> {
        let (year, month, day, hour, minute, second) = unix_secs_to_civil(unix_secs);
        let s = alloc::format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year,
            month,
            day,
            hour,
            minute,
            second
        );
        der_tlv(TAG_GENERALIZED_TIME, s.as_bytes())
    }

    pub fn encode_ecdsa_sig_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
        fn enc_int(x: &[u8; 32]) -> Vec<u8> {
            let mut start = 0;
            while start < 31 && x[start] == 0 {
                start += 1;
            }
            let slice = &x[start..];
            let mut val = Vec::with_capacity(slice.len() + 1);
            if (slice[0] & 0x80) != 0 {
                val.push(0);
            }
            val.extend_from_slice(slice);
            der_tlv(TAG_INTEGER, &val)
        }
        let re = enc_int(r);
        let se = enc_int(s);
        der_seq(&[&re, &se])
    }

    /// Builds a real DER-encoded X.509v3 certificate signed with Ed25519.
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
        let version = der_tlv(TAG_CTX_0_CONSTRUCTED, &der_tlv(TAG_INTEGER, &[2]));
        let serial_der = der_tlv(TAG_INTEGER, &[serial]);
        let sig_alg = der_seq(&[&der_tlv(TAG_OID, OID_ED25519)]);
        let issuer = der_name_cn(issuer_cn);
        let nb = der_utc_time_from_unix(not_before_unix);
        let na = der_utc_time_from_unix(not_after_unix);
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
            SubjectPublicKey::Rsa(_) | SubjectPublicKey::Unsupported => {
                panic!("unsupported test SPKI")
            }
        };

        let mut ext_list = Vec::new();
        // BasicConstraints
        let bc_val = if is_ca {
            der_seq(&[&der_tlv(TAG_BOOLEAN, &[0xFF])])
        } else {
            der_seq(&[])
        };
        let bc_ext = der_seq(&[
            &der_tlv(TAG_OID, OID_EXT_BASIC_CONSTRAINTS),
            &der_tlv(TAG_BOOLEAN, &[0xFF]),
            &der_tlv(TAG_OCTET_STRING, &bc_val),
        ]);
        ext_list.push(bc_ext);

        // SubjectAltName
        if !san_dns.is_empty() || !san_ips.is_empty() {
            let mut gns = Vec::new();
            for &dns in san_dns {
                gns.extend_from_slice(&der_tlv(TAG_SAN_DNS_NAME, dns.as_bytes()));
            }
            for &ip in san_ips {
                gns.extend_from_slice(&der_tlv(TAG_SAN_IP_ADDRESS, &ip));
            }
            let san_seq = der_tlv(TAG_SEQUENCE, &gns);
            let san_ext = der_seq(&[
                &der_tlv(TAG_OID, OID_EXT_SUBJECT_ALT_NAME),
                &der_tlv(TAG_OCTET_STRING, &san_seq),
            ]);
            ext_list.push(san_ext);
        }

        let mut ext_body = Vec::new();
        for e in &ext_list {
            ext_body.extend_from_slice(e);
        }
        let exts = der_tlv(TAG_CTX_3_CONSTRUCTED, &der_tlv(TAG_SEQUENCE, &ext_body));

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

        let sig = ed25519::ed25519_sign(issuer_ed25519_seed, &tbs);
        let sig_bits = der_bit_string(&sig);
        der_seq(&[&tbs, &sig_alg, &sig_bits])
    }

    /// Builds a real DER-encoded X.509v3 certificate signed with ECDSA P-256 + SHA-256.
    #[allow(clippy::too_many_arguments)]
    pub fn build_ecdsa_p256_cert(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        san_dns: &[&str],
        not_before_unix: u64,
        not_after_unix: u64,
        is_ca: bool,
        subject_spki: &SubjectPublicKey,
        issuer_p256_priv: &[u8; 32],
        k_nonce: &[u8; 32],
    ) -> Vec<u8> {
        let version = der_tlv(TAG_CTX_0_CONSTRUCTED, &der_tlv(TAG_INTEGER, &[2]));
        let serial_der = der_tlv(TAG_INTEGER, &[serial]);
        let sig_alg = der_seq(&[&der_tlv(TAG_OID, OID_ECDSA_WITH_SHA256)]);
        let issuer = der_name_cn(issuer_cn);
        let nb = der_utc_time_from_unix(not_before_unix);
        let na = der_utc_time_from_unix(not_after_unix);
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
            SubjectPublicKey::Rsa(_) | SubjectPublicKey::Unsupported => {
                panic!("unsupported test SPKI")
            }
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
        if !san_dns.is_empty() {
            let mut gns = Vec::new();
            for &dns in san_dns {
                gns.extend_from_slice(&der_tlv(TAG_SAN_DNS_NAME, dns.as_bytes()));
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
            &issuer,
            &validity,
            &subject,
            &spki,
            &exts,
        ]);

        let (r, s) = p256::ecdsa_p256_sign_with_k(issuer_p256_priv, k_nonce, &tbs);
        let sig_der = encode_ecdsa_sig_der(&r, &s);
        let sig_bits = der_bit_string(&sig_der);
        der_seq(&[&tbs, &sig_alg, &sig_bits])
    }

    pub fn encode_ecdsa_sig_der_48(r: &[u8; 48], s: &[u8; 48]) -> Vec<u8> {
        fn enc_int(x: &[u8; 48]) -> Vec<u8> {
            let mut start = 0;
            while start < 47 && x[start] == 0 {
                start += 1;
            }
            let slice = &x[start..];
            let mut val = Vec::with_capacity(slice.len() + 1);
            if (slice[0] & 0x80) != 0 {
                val.push(0);
            }
            val.extend_from_slice(slice);
            der_tlv(TAG_INTEGER, &val)
        }
        let re = enc_int(r);
        let se = enc_int(s);
        der_seq(&[&re, &se])
    }

    /// Builds a real DER-encoded X.509v3 certificate signed with ECDSA P-384 + SHA-384.
    #[allow(clippy::too_many_arguments)]
    pub fn build_ecdsa_p384_cert(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        san_dns: &[&str],
        not_before_unix: u64,
        not_after_unix: u64,
        is_ca: bool,
        subject_spki: &SubjectPublicKey,
        issuer_p384_priv: &[u8; 48],
        k_nonce: &[u8; 48],
    ) -> Vec<u8> {
        let version = der_tlv(TAG_CTX_0_CONSTRUCTED, &der_tlv(TAG_INTEGER, &[2]));
        let serial_der = der_tlv(TAG_INTEGER, &[serial]);
        let sig_alg = der_seq(&[&der_tlv(TAG_OID, OID_ECDSA_WITH_SHA384)]);
        let issuer = der_name_cn(issuer_cn);
        let nb = der_utc_time_from_unix(not_before_unix);
        let na = der_utc_time_from_unix(not_after_unix);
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
            SubjectPublicKey::Rsa(_) | SubjectPublicKey::Unsupported => {
                panic!("unsupported test SPKI")
            }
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
        if !san_dns.is_empty() {
            let mut gns = Vec::new();
            for &dns in san_dns {
                gns.extend_from_slice(&der_tlv(TAG_SAN_DNS_NAME, dns.as_bytes()));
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
            &issuer,
            &validity,
            &subject,
            &spki,
            &exts,
        ]);

        let digest = sha::sha384(&tbs);
        let (r, s) = p384::ecdsa_p384_sign_with_k(issuer_p384_priv, k_nonce, &digest);
        let sig_der = encode_ecdsa_sig_der_48(&r, &s);
        let sig_bits = der_bit_string(&sig_der);
        der_seq(&[&tbs, &sig_alg, &sig_bits])
    }
}

#[cfg(test)]
mod tests {
    use super::test_certs::*;
    use super::*;
    use crate::ed25519::ed25519_public_key;
    use crate::p256::ecdsa_p256_public_key;

    const NOW_2026: u64 = 1_798_243_200; // 2026-12-26 00:00:00 UTC

    #[test]
    fn x509_hostname_matching_exact_wildcard_san_and_ip() {
        assert!(dns_hostname_matches("example.com", "example.com"));
        assert!(dns_hostname_matches("Example.COM", "example.com"));
        assert!(!dns_hostname_matches("example.com", "sub.example.com"));

        // Wildcard matches single left-most label only.
        assert!(dns_hostname_matches("*.cairn.os", "api.cairn.os"));
        assert!(dns_hostname_matches("*.cairn.os", "API.CAIRN.OS"));
        assert!(!dns_hostname_matches("*.cairn.os", "cairn.os"));
        assert!(!dns_hostname_matches("*.cairn.os", "a.b.cairn.os"));
        // Reject overly broad / malformed wildcards.
        assert!(!dns_hostname_matches("*.os", "cairn.os"));
        assert!(!dns_hostname_matches("*.*.cairn.os", "a.b.cairn.os"));
        assert!(!dns_hostname_matches("a*.cairn.os", "api.cairn.os"));
    }

    #[test]
    fn x509_time_parsing_utc_and_generalized() {
        // UTCTime: 2026-12-26 00:00:00Z
        let utc_der = der_utc_time_from_unix(NOW_2026);
        let elem = DerReader::new(&utc_der).read_elem().expect("der elem");
        assert_eq!(elem.tag, TAG_UTC_TIME);
        assert_eq!(parse_x509_time(elem), Ok(NOW_2026));

        // GeneralizedTime: 2055-06-15 12:30:45Z
        let ts_2055 = civil_to_unix_secs(2055, 6, 15, 12, 30, 45);
        let gen_der = der_generalized_time_from_unix(ts_2055);
        let gen_elem = DerReader::new(&gen_der).read_elem().expect("gen elem");
        assert_eq!(gen_elem.tag, TAG_GENERALIZED_TIME);
        assert_eq!(parse_x509_time(gen_elem), Ok(ts_2055));
    }

    #[test]
    fn x509_chain_verification_valid_and_failure_modes() {
        let ca_seed = [0x42u8; 32];
        let ca_pk = ed25519_public_key(&ca_seed);
        let leaf_seed = [0x99u8; 32];
        let leaf_pk = ed25519_public_key(&leaf_seed);
        let rogue_ca_seed = [0x11u8; 32];
        let rogue_ca_pk = ed25519_public_key(&rogue_ca_seed);

        let root_ca_der = build_ed25519_cert(
            1,
            "Cairn Test Root CA",
            "Cairn Test Root CA",
            &[],
            &[],
            NOW_2026 - 86_400 * 365,
            NOW_2026 + 86_400 * 365,
            true,
            &SubjectPublicKey::Ed25519(ca_pk),
            &ca_seed,
        );
        let rogue_ca_der = build_ed25519_cert(
            99,
            "Rogue Root CA",
            "Rogue Root CA",
            &[],
            &[],
            NOW_2026 - 86_400 * 365,
            NOW_2026 + 86_400 * 365,
            true,
            &SubjectPublicKey::Ed25519(rogue_ca_pk),
            &rogue_ca_seed,
        );
        let leaf_der = build_ed25519_cert(
            2,
            "Cairn Test Root CA",
            "unused-cn.example",
            &["*.cairn.os", "cairn.os"],
            &[[10, 0, 2, 2]],
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            false,
            &SubjectPublicKey::Ed25519(leaf_pk),
            &ca_seed,
        );

        // 1. Valid chain + wildcard SAN + valid time -> PASS.
        let parsed =
            verify_cert_chain(&[&leaf_der], &[&root_ca_der], "secure.cairn.os", NOW_2026)
                .expect("valid cert chain");
        assert_eq!(parsed.spki, SubjectPublicKey::Ed25519(leaf_pk));
        assert!(parsed.matches_hostname("10.0.2.2"));
        // SAN present -> CN fallback must not match.
        assert!(!parsed.matches_hostname("unused-cn.example"));

        // 2. Wrong hostname -> ERR_PERM.
        assert_eq!(
            verify_cert_chain(&[&leaf_der], &[&root_ca_der], "evil.example.com", NOW_2026)
                .unwrap_err(),
            ERR_PERM
        );

        // 3. Expired certificate -> ERR_PERM.
        assert_eq!(
            verify_cert_chain(
                &[&leaf_der],
                &[&root_ca_der],
                "secure.cairn.os",
                NOW_2026 + 7200
            )
            .unwrap_err(),
            ERR_PERM
        );

        // 4. Not yet valid -> ERR_PERM.
        assert_eq!(
            verify_cert_chain(
                &[&leaf_der],
                &[&root_ca_der],
                "secure.cairn.os",
                NOW_2026 - 7200
            )
            .unwrap_err(),
            ERR_PERM
        );

        // 5. Untrusted CA -> ERR_PERM.
        assert_eq!(
            verify_cert_chain(&[&leaf_der], &[&rogue_ca_der], "secure.cairn.os", NOW_2026)
                .unwrap_err(),
            ERR_PERM
        );

        // 6. Tampered leaf signature -> ERR_PERM.
        let mut tampered = leaf_der.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            verify_cert_chain(&[&tampered], &[&root_ca_der], "secure.cairn.os", NOW_2026)
                .unwrap_err(),
            ERR_PERM
        );
    }

    #[test]
    fn x509_ecdsa_p256_chain_verification() {
        let ca_priv = [
            0x21, 0x33, 0x45, 0x57, 0x69, 0x7b, 0x8d, 0x9f, 0x10, 0x22, 0x34, 0x46, 0x58, 0x6a,
            0x7c, 0x8e, 0x11, 0x23, 0x35, 0x47, 0x59, 0x6b, 0x7d, 0x8f, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07, 0x08,
        ];
        let leaf_priv = [
            0x09, 0x18, 0x27, 0x36, 0x45, 0x54, 0x63, 0x72, 0x81, 0x90, 0xa1, 0xb2, 0xc3, 0xd4,
            0xe5, 0xf6, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd,
            0xde, 0xef, 0x01, 0x02,
        ];
        let k1 = [0x3Au8; 32];
        let k2 = [0x5Cu8; 32];

        let ca_pk = ecdsa_p256_public_key(&ca_priv);
        let leaf_pk = ecdsa_p256_public_key(&leaf_priv);

        let root_der = build_ecdsa_p256_cert(
            1,
            "Cairn P-256 Root CA",
            "Cairn P-256 Root CA",
            &[],
            NOW_2026 - 86_400,
            NOW_2026 + 86_400 * 365,
            true,
            &SubjectPublicKey::EcdsaP256(ca_pk),
            &ca_priv,
            &k1,
        );
        let leaf_der = build_ecdsa_p256_cert(
            2,
            "Cairn P-256 Root CA",
            "p256.cairn.os",
            &["p256.cairn.os"],
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            false,
            &SubjectPublicKey::EcdsaP256(leaf_pk),
            &ca_priv,
            &k2,
        );

        let verified = verify_cert_chain(&[&leaf_der], &[&root_der], "p256.cairn.os", NOW_2026)
            .expect("valid ECDSA P-256 chain");
        assert_eq!(verified.spki, SubjectPublicKey::EcdsaP256(leaf_pk));
        assert_eq!(verified.sig_alg, SignatureAlgorithm::EcdsaP256Sha256);

        // Tampered DER signature -> ERR_PERM.
        let mut bad = leaf_der.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x02;
        assert_eq!(
            verify_cert_chain(&[&bad], &[&root_der], "p256.cairn.os", NOW_2026).unwrap_err(),
            ERR_PERM
        );
    }

    #[test]
    fn x509_ecdsa_p384_chain_verification() {
        use crate::p384::ecdsa_p384_public_key;

        let ca_priv = [0x2Au8; 48];
        let leaf_priv = [0x4Du8; 48];
        let k1 = [0x3Bu8; 48];
        let k2 = [0x5Eu8; 48];

        let ca_pk = ecdsa_p384_public_key(&ca_priv);
        let leaf_pk = ecdsa_p384_public_key(&leaf_priv);

        let root_der = build_ecdsa_p384_cert(
            1,
            "Cairn P-384 Root CA",
            "Cairn P-384 Root CA",
            &[],
            NOW_2026 - 86_400,
            NOW_2026 + 86_400 * 365,
            true,
            &SubjectPublicKey::EcP384(ca_pk),
            &ca_priv,
            &k1,
        );
        let leaf_der = build_ecdsa_p384_cert(
            2,
            "Cairn P-384 Root CA",
            "p384.cairn.os",
            &["p384.cairn.os"],
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            false,
            &SubjectPublicKey::EcP384(leaf_pk),
            &ca_priv,
            &k2,
        );

        let verified = verify_cert_chain(&[&leaf_der], &[&root_der], "p384.cairn.os", NOW_2026)
            .expect("valid ECDSA P-384 chain");
        assert_eq!(verified.spki, SubjectPublicKey::EcP384(leaf_pk));
        assert_eq!(verified.sig_alg, SignatureAlgorithm::EcdsaP384Sha384);

        // Tampered DER signature -> ERR_PERM.
        let mut bad = leaf_der.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x04;
        assert_eq!(
            verify_cert_chain(&[&bad], &[&root_der], "p384.cairn.os", NOW_2026).unwrap_err(),
            ERR_PERM
        );
    }

    /// Helper to build a custom Ed25519 X.509v3 certificate with arbitrary raw extensions.
    #[allow(clippy::too_many_arguments)]
    fn build_ed25519_cert_with_exts(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        not_before_unix: u64,
        not_after_unix: u64,
        subject_pk: &[u8; 32],
        issuer_seed: &[u8; 32],
        extensions: &[Vec<u8>],
    ) -> Vec<u8> {
        let version = der_tlv(TAG_CTX_0_CONSTRUCTED, &der_tlv(TAG_INTEGER, &[2]));
        let serial_der = der_tlv(TAG_INTEGER, &[serial]);
        let sig_alg = der_seq(&[&der_tlv(TAG_OID, OID_ED25519)]);
        let issuer = der_name_cn(issuer_cn);
        let nb = der_utc_time_from_unix(not_before_unix);
        let na = der_utc_time_from_unix(not_after_unix);
        let validity = der_seq(&[&nb, &na]);
        let subject = der_name_cn(subject_cn);

        let alg = der_seq(&[&der_tlv(TAG_OID, OID_ED25519)]);
        let bits = der_bit_string(subject_pk);
        let spki = der_seq(&[&alg, &bits]);

        let mut ext_body = Vec::new();
        for e in extensions {
            ext_body.extend_from_slice(e);
        }
        let exts = der_tlv(TAG_CTX_3_CONSTRUCTED, &der_tlv(TAG_SEQUENCE, &ext_body));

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

        let sig = ed25519::ed25519_sign(issuer_seed, &tbs);
        let sig_bits = der_bit_string(&sig);
        der_seq(&[&tbs, &sig_alg, &sig_bits])
    }

    fn ext_basic_constraints(is_ca: bool, path_len: Option<u8>) -> Vec<u8> {
        let mut bc_body = Vec::new();
        if is_ca {
            bc_body.extend_from_slice(&der_tlv(TAG_BOOLEAN, &[0xFF]));
        }
        if let Some(plen) = path_len {
            bc_body.extend_from_slice(&der_tlv(TAG_INTEGER, &[plen]));
        }
        let bc_val = der_tlv(TAG_SEQUENCE, &bc_body);
        der_seq(&[
            &der_tlv(TAG_OID, OID_EXT_BASIC_CONSTRAINTS),
            &der_tlv(TAG_BOOLEAN, &[0xFF]),
            &der_tlv(TAG_OCTET_STRING, &bc_val),
        ])
    }

    fn ext_san_dns(names: &[&str]) -> Vec<u8> {
        let mut gns = Vec::new();
        for &dns in names {
            gns.extend_from_slice(&der_tlv(TAG_SAN_DNS_NAME, dns.as_bytes()));
        }
        let san_seq = der_tlv(TAG_SEQUENCE, &gns);
        der_seq(&[
            &der_tlv(TAG_OID, OID_EXT_SUBJECT_ALT_NAME),
            &der_tlv(TAG_OCTET_STRING, &san_seq),
        ])
    }

    fn ext_key_usage(unused_bits: u8, byte0: u8, critical: bool) -> Vec<u8> {
        let bs = der_tlv(TAG_BIT_STRING, &[unused_bits, byte0]);
        if critical {
            der_seq(&[
                &der_tlv(TAG_OID, OID_EXT_KEY_USAGE),
                &der_tlv(TAG_BOOLEAN, &[0xFF]),
                &der_tlv(TAG_OCTET_STRING, &bs),
            ])
        } else {
            der_seq(&[
                &der_tlv(TAG_OID, OID_EXT_KEY_USAGE),
                &der_tlv(TAG_OCTET_STRING, &bs),
            ])
        }
    }

    fn ext_eku(oids: &[&[u8]], critical: bool) -> Vec<u8> {
        let mut body = Vec::new();
        for &oid in oids {
            body.extend_from_slice(&der_tlv(TAG_OID, oid));
        }
        let seq = der_tlv(TAG_SEQUENCE, &body);
        if critical {
            der_seq(&[
                &der_tlv(TAG_OID, OID_EXT_EXTENDED_KEY_USAGE),
                &der_tlv(TAG_BOOLEAN, &[0xFF]),
                &der_tlv(TAG_OCTET_STRING, &seq),
            ])
        } else {
            der_seq(&[
                &der_tlv(TAG_OID, OID_EXT_EXTENDED_KEY_USAGE),
                &der_tlv(TAG_OCTET_STRING, &seq),
            ])
        }
    }

    #[test]
    fn x509_unrecognized_critical_extension_rejected_and_non_critical_accepted() {
        let ca_seed = [0xA1u8; 32];
        let ca_pk = ed25519_public_key(&ca_seed);
        let leaf_seed = [0xA2u8; 32];
        let leaf_pk = ed25519_public_key(&leaf_seed);

        let root_der = build_ed25519_cert(
            1,
            "Crit Root CA",
            "Crit Root CA",
            &[],
            &[],
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            true,
            &SubjectPublicKey::Ed25519(ca_pk),
            &ca_seed,
        );

        // Private/unrecognized OID 1.3.6.1.4.1.99999.1
        let unknown_oid: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8D, 0x1F, 0x01];
        let unknown_crit_ext = der_seq(&[
            &der_tlv(TAG_OID, unknown_oid),
            &der_tlv(TAG_BOOLEAN, &[0xFF]),
            &der_tlv(TAG_OCTET_STRING, &[0x05, 0x00]),
        ]);
        let unknown_noncrit_ext = der_seq(&[
            &der_tlv(TAG_OID, unknown_oid),
            &der_tlv(TAG_OCTET_STRING, &[0x05, 0x00]),
        ]);

        let bad_leaf = build_ed25519_cert_with_exts(
            2,
            "Crit Root CA",
            "crit.cairn.os",
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            &leaf_pk,
            &ca_seed,
            &[
                ext_basic_constraints(false, None),
                ext_san_dns(&["crit.cairn.os"]),
                unknown_crit_ext,
            ],
        );

        assert_eq!(
            X509Certificate::parse_der(&bad_leaf).unwrap_err(),
            X509Error::UnsupportedCriticalExtension
        );
        assert_eq!(
            verify_cert_chain_detailed(&[&bad_leaf], &[&root_der], "crit.cairn.os", NOW_2026)
                .unwrap_err(),
            X509Error::UnsupportedCriticalExtension
        );
        assert_eq!(
            verify_cert_chain(&[&bad_leaf], &[&root_der], "crit.cairn.os", NOW_2026).unwrap_err(),
            ERR_PERM
        );

        // Same unknown OID with critical = FALSE MUST be ignored cleanly per RFC 5280 §4.2.
        let ok_leaf = build_ed25519_cert_with_exts(
            3,
            "Crit Root CA",
            "crit.cairn.os",
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            &leaf_pk,
            &ca_seed,
            &[
                ext_basic_constraints(false, None),
                ext_san_dns(&["crit.cairn.os"]),
                unknown_noncrit_ext,
            ],
        );
        verify_cert_chain_detailed(&[&ok_leaf], &[&root_der], "crit.cairn.os", NOW_2026)
            .expect("non-critical unknown extension must be accepted");
    }

    #[test]
    fn x509_key_usage_enforcement_for_ca_and_leaf() {
        let root_seed = [0xB1u8; 32];
        let root_pk = ed25519_public_key(&root_seed);
        let inter_seed = [0xB2u8; 32];
        let inter_pk = ed25519_public_key(&inter_seed);
        let leaf_seed = [0xB3u8; 32];
        let leaf_pk = ed25519_public_key(&leaf_seed);

        // Root CA with keyCertSign (0x04) + cRLSign (0x02) = 0x06, unused_bits = 1.
        let root_der = build_ed25519_cert_with_exts(
            1,
            "KU Root CA",
            "KU Root CA",
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            &root_pk,
            &root_seed,
            &[
                ext_basic_constraints(true, None),
                ext_key_usage(1, 0x06, true),
            ],
        );

        // Intermediate CA WITH KeyUsage present, but MISSING keyCertSign (only digitalSignature = 0x80).
        let inter_no_certsign = build_ed25519_cert_with_exts(
            2,
            "KU Root CA",
            "KU Inter CA",
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            &inter_pk,
            &root_seed,
            &[
                ext_basic_constraints(true, None),
                ext_key_usage(7, 0x80, true),
            ],
        );

        // Valid Intermediate CA WITH keyCertSign (0x04).
        let inter_ok = build_ed25519_cert_with_exts(
            3,
            "KU Root CA",
            "KU Inter CA",
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            &inter_pk,
            &root_seed,
            &[
                ext_basic_constraints(true, None),
                ext_key_usage(2, 0x04, true),
            ],
        );

        // Valid leaf WITH digitalSignature (0x80).
        let leaf_ok = build_ed25519_cert_with_exts(
            4,
            "KU Inter CA",
            "ku.cairn.os",
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            &leaf_pk,
            &inter_seed,
            &[
                ext_basic_constraints(false, None),
                ext_san_dns(&["ku.cairn.os"]),
                ext_key_usage(7, 0x80, true),
            ],
        );

        // Leaf WITH KeyUsage present, but MISSING digitalSignature (only keyEncipherment = 0x20).
        let leaf_no_digsig = build_ed25519_cert_with_exts(
            5,
            "KU Inter CA",
            "ku.cairn.os",
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            &leaf_pk,
            &inter_seed,
            &[
                ext_basic_constraints(false, None),
                ext_san_dns(&["ku.cairn.os"]),
                ext_key_usage(5, 0x20, true),
            ],
        );

        // 1. Valid chain passes.
        let parsed = verify_cert_chain_detailed(
            &[&leaf_ok, &inter_ok],
            &[&root_der],
            "ku.cairn.os",
            NOW_2026,
        )
        .expect("valid KeyUsage chain");
        assert!(parsed.has_key_usage(KEY_USAGE_DIGITAL_SIGNATURE));

        // 2. Intermediate missing keyCertSign -> InvalidKeyUsage.
        assert_eq!(
            verify_cert_chain_detailed(
                &[&leaf_ok, &inter_no_certsign],
                &[&root_der],
                "ku.cairn.os",
                NOW_2026,
            )
            .unwrap_err(),
            X509Error::InvalidKeyUsage
        );

        // 3. Leaf missing digitalSignature -> InvalidKeyUsage.
        assert_eq!(
            verify_cert_chain_detailed(
                &[&leaf_no_digsig, &inter_ok],
                &[&root_der],
                "ku.cairn.os",
                NOW_2026,
            )
            .unwrap_err(),
            X509Error::InvalidKeyUsage
        );
    }

    #[test]
    fn x509_extended_key_usage_server_auth_enforcement() {
        let root_seed = [0xC1u8; 32];
        let root_pk = ed25519_public_key(&root_seed);
        let leaf_seed = [0xC2u8; 32];
        let leaf_pk = ed25519_public_key(&leaf_seed);

        let root_der = build_ed25519_cert(
            1,
            "EKU Root CA",
            "EKU Root CA",
            &[],
            &[],
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            true,
            &SubjectPublicKey::Ed25519(root_pk),
            &root_seed,
        );

        // id-kp-clientAuth = 1.3.6.1.5.5.7.3.2
        const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

        let leaf_client_only = build_ed25519_cert_with_exts(
            2,
            "EKU Root CA",
            "eku.cairn.os",
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            &leaf_pk,
            &root_seed,
            &[
                ext_basic_constraints(false, None),
                ext_san_dns(&["eku.cairn.os"]),
                ext_eku(&[OID_EKU_CLIENT_AUTH], false),
            ],
        );
        assert_eq!(
            verify_cert_chain_detailed(
                &[&leaf_client_only],
                &[&root_der],
                "eku.cairn.os",
                NOW_2026,
            )
            .unwrap_err(),
            X509Error::InvalidExtendedKeyUsage
        );

        let leaf_server_auth = build_ed25519_cert_with_exts(
            3,
            "EKU Root CA",
            "eku.cairn.os",
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            &leaf_pk,
            &root_seed,
            &[
                ext_basic_constraints(false, None),
                ext_san_dns(&["eku.cairn.os"]),
                ext_eku(&[OID_EKU_CLIENT_AUTH, OID_EKU_SERVER_AUTH], true),
            ],
        );
        verify_cert_chain_detailed(
            &[&leaf_server_auth],
            &[&root_der],
            "eku.cairn.os",
            NOW_2026,
        )
        .expect("serverAuth EKU passes");

        let leaf_any_eku = build_ed25519_cert_with_exts(
            4,
            "EKU Root CA",
            "eku.cairn.os",
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            &leaf_pk,
            &root_seed,
            &[
                ext_basic_constraints(false, None),
                ext_san_dns(&["eku.cairn.os"]),
                ext_eku(&[OID_EKU_ANY], false),
            ],
        );
        verify_cert_chain_detailed(&[&leaf_any_eku], &[&root_der], "eku.cairn.os", NOW_2026)
            .expect("anyExtendedKeyUsage EKU passes");
    }

    #[test]
    fn x509_basic_constraints_path_len_constraint_enforcement() {
        let root_seed = [0xD1u8; 32];
        let root_pk = ed25519_public_key(&root_seed);
        let inter2_seed = [0xD2u8; 32];
        let inter2_pk = ed25519_public_key(&inter2_seed);
        let inter1_seed = [0xD3u8; 32];
        let inter1_pk = ed25519_public_key(&inter1_seed);
        let leaf_seed = [0xD4u8; 32];
        let leaf_pk = ed25519_public_key(&leaf_seed);

        // Root with pathLenConstraint = 0 (only direct end-entity certs allowed, no intermediates).
        let root_plen0 = build_ed25519_cert_with_exts(
            1,
            "PLen0 Root CA",
            "PLen0 Root CA",
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            &root_pk,
            &root_seed,
            &[ext_basic_constraints(true, Some(0))],
        );
        // Root with pathLenConstraint = 1 (at most 1 non-self-issued intermediate CA).
        let root_plen1 = build_ed25519_cert_with_exts(
            2,
            "PLen1 Root CA",
            "PLen1 Root CA",
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            &root_pk,
            &root_seed,
            &[ext_basic_constraints(true, Some(1))],
        );

        let direct_leaf = build_ed25519_cert_with_exts(
            3,
            "PLen0 Root CA",
            "direct.cairn.os",
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            &leaf_pk,
            &root_seed,
            &[
                ext_basic_constraints(false, None),
                ext_san_dns(&["direct.cairn.os"]),
            ],
        );
        // Root(pathLen=0) -> Leaf: 0 intermediates <= 0 -> PASS.
        verify_cert_chain_detailed(
            &[&direct_leaf],
            &[&root_plen0],
            "direct.cairn.os",
            NOW_2026,
        )
        .expect("Root(pathLen=0) -> Leaf must succeed");

        // Root(pathLen=0) -> Inter1 -> Leaf: 1 intermediate > 0 -> PathLenExceeded.
        let inter_under_plen0 = build_ed25519_cert_with_exts(
            4,
            "PLen0 Root CA",
            "Sub CA",
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            &inter1_pk,
            &root_seed,
            &[ext_basic_constraints(true, Some(0))],
        );
        let leaf_under_sub = build_ed25519_cert_with_exts(
            5,
            "Sub CA",
            "sub.cairn.os",
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            &leaf_pk,
            &inter1_seed,
            &[
                ext_basic_constraints(false, None),
                ext_san_dns(&["sub.cairn.os"]),
            ],
        );
        assert_eq!(
            verify_cert_chain_detailed(
                &[&leaf_under_sub, &inter_under_plen0],
                &[&root_plen0],
                "sub.cairn.os",
                NOW_2026,
            )
            .unwrap_err(),
            X509Error::PathLenExceeded
        );

        // Root(pathLen=1) -> Inter2(pathLen=0) -> Leaf: 1 intermediate <= 1, 0 below Inter2 -> PASS.
        let inter2_plen0 = build_ed25519_cert_with_exts(
            6,
            "PLen1 Root CA",
            "Inter2 CA",
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            &inter2_pk,
            &root_seed,
            &[ext_basic_constraints(true, Some(0))],
        );
        let leaf_under_inter2 = build_ed25519_cert_with_exts(
            7,
            "Inter2 CA",
            "one-hop.cairn.os",
            NOW_2026 - 3600,
            NOW_2026 + 3600,
            &leaf_pk,
            &inter2_seed,
            &[
                ext_basic_constraints(false, None),
                ext_san_dns(&["one-hop.cairn.os"]),
            ],
        );
        verify_cert_chain_detailed(
            &[&leaf_under_inter2, &inter2_plen0],
            &[&root_plen1],
            "one-hop.cairn.os",
            NOW_2026,
        )
        .expect("Root(pathLen=1) -> Inter2(pathLen=0) -> Leaf must succeed");

        // Root(pathLen=1) -> Inter2(pathLen=0) -> Inter1 -> Leaf: violates both Inter2(0) and Root(1).
        let inter1_under_inter2 = build_ed25519_cert_with_exts(
            8,
            "Inter2 CA",
            "Sub CA",
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            &inter1_pk,
            &inter2_seed,
            &[ext_basic_constraints(true, None)],
        );
        assert_eq!(
            verify_cert_chain_detailed(
                &[&leaf_under_sub, &inter1_under_inter2, &inter2_plen0],
                &[&root_plen1],
                "sub.cairn.os",
                NOW_2026,
            )
            .unwrap_err(),
            X509Error::PathLenExceeded
        );

        // Root(pathLen=1) -> Inter2(no constraint) -> Inter1(no constraint) -> Leaf: 2 > Root(1) -> PathLenExceeded.
        let inter2_unbounded = build_ed25519_cert_with_exts(
            9,
            "PLen1 Root CA",
            "Inter2 CA",
            NOW_2026 - 86_400,
            NOW_2026 + 86_400,
            &inter2_pk,
            &root_seed,
            &[ext_basic_constraints(true, None)],
        );
        assert_eq!(
            verify_cert_chain_detailed(
                &[&leaf_under_sub, &inter1_under_inter2, &inter2_unbounded],
                &[&root_plen1],
                "sub.cairn.os",
                NOW_2026,
            )
            .unwrap_err(),
            X509Error::PathLenExceeded
        );
    }

    #[test]
    fn x509_rsa2048_pkcs1v15_and_pss_chain_verification() {
        use crate::test_hex::hex;

        // Real OpenSSL RSA-2048 self-signed Root CA (sha256WithRSAEncryption).
        const CA_DER_HEX: &str = "\
            30820312308201faa00302010202142c051b8c36943d599bf2beeac131c98fb5\
            69e5fc300d06092a864886f70d01010b05003021311f301d06035504030c1643\
            6169726e20525341205465737420526f6f74204341301e170d32363132323631\
            39323035345a170d3336313232333139323035345a3021311f301d0603550403\
            0c16436169726e20525341205465737420526f6f7420434130820122300d0609\
            2a864886f70d01010105000382010f003082010a0282010100c8d4c0572204c4\
            3f5f1bcb01b935527e2aeef8484a6e5d2b1798b870f97f97450c11ec56ce41b1\
            6d310811ae32b4bde113532587bb85a7bbf6b9c46ccb8aec5910fe3c64f08fa3\
            ebf4912257e77e773985c927d3bdd3f85268b401f996f87ebb7445a77d5014d1\
            ebbe08965238921f0c365593d91b025c8baf8ac1e0733c990679848e3a2ca692\
            f419280b7eb1d1428732292b64f263ce3bd6a4a792865285239caf6cf2f6bbc1\
            dd86d66f9882c10c4a05e315fa7199c9afdcc281e9635ecfa2100d919b0bbf20\
            11a1dc98783db5419d39a52e754269fea93cb928d8bf818995f95d0aa0749cfa\
            d47e52cc05dbd284e3a01ad238f51a5f59ade9e7d457963c4f0203010001a342\
            3040300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403\
            020106301d0603551d0e04160414b9151be763a7044476a3ce96e962d6380959\
            1437300d06092a864886f70d01010b0500038201010000cede32ccec675b774f\
            989edabe42901f7e064476a042b02e01733fb209bab90d339be4998b2b05a6ee\
            96cde2afcc9edc4d388dfe4c94666893599a0a8ca4166f2c737129458d0862c1\
            dc98e5e2d51727d693f7fdf60ef4dd06847f075cfe3c623c435de517d06aff70\
            279d9efa4607e535dcdae06760e7bfd5819e3a99c350eb878aff278143cfebce\
            ce7ef06187676be296b2af15c4f6f063913f34d272fe41f5255ee560a70dca31\
            8c7f843a0e4fc67e09475d261b3fecf04238e9294091cf4492bb3b4b078352f8\
            8e5c4c5ff2153e4d2be3e54bfc2e003cd66072afede436b52ae341da7f4c0d17\
            2b81b517a636724e1e3523b3c095053f241130818462";

        // Real OpenSSL RSA-2048 leaf cert signed with RSASSA-PSS (SHA-256, MGF1-SHA256, salt=32).
        const LEAF_PSS_HEX: &str = "\
            308203c230820276a00302010202142416ade31a2c5966205f087bc777299111\
            533185304106092a864886f70d01010a3034a00f300d06096086480165030402\
            010500a11c301a06092a864886f70d010108300d060960864801650304020105\
            00a2030201203021311f301d06035504030c16436169726e2052534120546573\
            7420526f6f74204341301e170d3236313232363139323035345a170d32373132\
            32363139323035345a30193117301506035504030c0e7273612e636169726e2e\
            7465737430820122300d06092a864886f70d01010105000382010f003082010a\
            0282010100d681bbb25d84e2dc923eb5ce89dda06519cf6bba86bea4c80601a4\
            a284b7419a4af62a12bdd2567f652518fd4cd79a230c609255030206bc2ee5dc\
            4d90c87df233ded82e5721a97dd8305ad23233372a86203a622cd4c4261158e1\
            bc10c4a9a3de475909b394c29d5abec2f01d3def562bf57ef0aaa1a980d205ec\
            647b3f9a07e309c962c19424dbe8eb4bdbd12da65d26596a512fe2dc972c6739\
            6e6887d2ba2954a14629222d5afb322f65fcdc6735fda1c8dadb510810213c56\
            f1db645afb631a92610c245cf4f9a976804163df68e2a7e4fefe53457fa2f127\
            ba9ceed19443b9692f7f4c877cf12a6fcdbb89ec3f161160ea7916719c280498\
            9164b8fea50203010001a3819130818e300c0603551d130101ff04023000300e\
            0603551d0f0101ff04040302078030130603551d25040c300a06082b06010505\
            07030130190603551d1104123010820e7273612e636169726e2e74657374301d\
            0603551d0e041604146b2aee6d3cf333c2d86c4f5427e2645de0c2004d301f06\
            03551d23041830168014b9151be763a7044476a3ce96e962d638095914373041\
            06092a864886f70d01010a3034a00f300d06096086480165030402010500a11c\
            301a06092a864886f70d010108300d06096086480165030402010500a2030201\
            200382010100c3387decea51fbbeb9f84dce716a4cd1edd95b80404b60ae1f12\
            ea4c1c2fb47027451f7f8ca56c6dc4721973e9ed9ed6bf7f25a237d9cbcacc23\
            2b0a16032cc09d88b1b24a1a433e3666ee619d974b6e16164b6256219d09d9fd\
            ed81067e4e718eb05a4c409961575d512d67fc5730d99ff23fd105e0da15880e\
            9684b27e56f307371b60def4dc2cd2e08a6bcdb9deaa242041d92fc302edc13d\
            81cf757ad82a10a571c857fbe4e6724fc6be99612d2d38a5753bedf806c2234a\
            ed25aeb066eac944fe77a9b9efc541c807cc71427b1f6b1b9b6a6961ea990c5a\
            17cd6c435b3d395294c7e2859a9962e62c7c7fa4c8bfff4a172aaff62521a774\
            a373c44e5a15";

        // Real OpenSSL RSA-2048 leaf cert signed with sha384WithRSAEncryption.
        const LEAF_SHA384_HEX: &str = "\
            3082035a30820242a00302010202142416ade31a2c5966205f087bc777299111\
            533186300d06092a864886f70d01010c05003021311f301d06035504030c1643\
            6169726e20525341205465737420526f6f74204341301e170d32363132323631\
            39323035345a170d3237313232363139323035345a3019311730150603550403\
            0c0e7273612e636169726e2e7465737430820122300d06092a864886f70d0101\
            0105000382010f003082010a0282010100d681bbb25d84e2dc923eb5ce89dda0\
            6519cf6bba86bea4c80601a4a284b7419a4af62a12bdd2567f652518fd4cd79a\
            230c609255030206bc2ee5dc4d90c87df233ded82e5721a97dd8305ad2323337\
            2a86203a622cd4c4261158e1bc10c4a9a3de475909b394c29d5abec2f01d3def\
            562bf57ef0aaa1a980d205ec647b3f9a07e309c962c19424dbe8eb4bdbd12da6\
            5d26596a512fe2dc972c67396e6887d2ba2954a14629222d5afb322f65fcdc67\
            35fda1c8dadb510810213c56f1db645afb631a92610c245cf4f9a976804163df\
            68e2a7e4fefe53457fa2f127ba9ceed19443b9692f7f4c877cf12a6fcdbb89ec\
            3f161160ea7916719c2804989164b8fea50203010001a3819130818e300c0603\
            551d130101ff04023000300e0603551d0f0101ff04040302078030130603551d\
            25040c300a06082b0601050507030130190603551d1104123010820e7273612e\
            636169726e2e74657374301d0603551d0e041604146b2aee6d3cf333c2d86c4f\
            5427e2645de0c2004d301f0603551d23041830168014b9151be763a7044476a3\
            ce96e962d63809591437300d06092a864886f70d01010c05000382010100bdff\
            6cfeb6146ef4270a50ed2b37369c3c9415fb042a0d191e2624ad4ec15a2d8772\
            158ff338c6b6a7ddda6ae67fc863ffa5e7ca79990c4d2f4d3ac2c4b79f37d821\
            6e382f2f81570eea1c0d8ce4dc9fdf4059bcfcaa242284952aa7af4e4c524c6c\
            f1fb6c117aac478a17b4760d6ab032ead0a9cb1b5d462b5a6570c103a3e61ef8\
            95a5a000f203a59250d2eb1d3dd08b8a526394a8ad46ade0d8beb6fbce4f6d9b\
            dce271166978a26ec90761879c4a88c29b04009ba5f0ecfd8ca7577d2165a696\
            c6d537e7627711c6982b618a4ee43122e24458643c34008cc4089bef91d29fc6\
            36228bc8cc240a645fc126ceb47b215e9160af847dc30244ed2bc4b02210";

        let ca_der = hex(CA_DER_HEX);
        let leaf_pss_der = hex(LEAF_PSS_HEX);
        let leaf_sha384_der = hex(LEAF_SHA384_HEX);
        let now_valid = 1_798_313_000u64;

        // Parse & self-verify Root CA (sha256WithRSAEncryption + rsaEncryption SPKI).
        let ca_cert = X509Certificate::parse_der(&ca_der).expect("parse RSA Root CA");
        assert_eq!(ca_cert.sig_alg, SignatureAlgorithm::RsaPkcs1Sha256);
        assert!(matches!(ca_cert.spki, SubjectPublicKey::Rsa(ref pk) if pk.mod_bits == 2048));
        ca_cert
            .verify_signature(&ca_cert.spki)
            .expect("self-signed RSA-2048 CA must verify");

        // Verify full X.509 chain for RSASSA-PSS SHA-256 leaf cert.
        let verified_pss = verify_cert_chain_detailed(
            &[&leaf_pss_der],
            &[&ca_der],
            "rsa.cairn.test",
            now_valid,
        )
        .expect("RSA-PSS leaf chain must verify");
        assert_eq!(
            verified_pss.sig_alg,
            SignatureAlgorithm::RsaPssSha256 { salt_len: 32 }
        );

        // Verify full X.509 chain for sha384WithRSAEncryption leaf cert.
        let verified_384 = verify_cert_chain_detailed(
            &[&leaf_sha384_der],
            &[&ca_der],
            "rsa.cairn.test",
            now_valid,
        )
        .expect("RSA-PKCS1-SHA384 leaf chain must verify");
        assert_eq!(verified_384.sig_alg, SignatureAlgorithm::RsaPkcs1Sha384);

        // 1-bit tampered signature in leaf cert must fail verification.
        let mut tampered_pss = leaf_pss_der.clone();
        let last = tampered_pss.len() - 1;
        tampered_pss[last] ^= 0x01;
        assert!(verify_cert_chain_detailed(
            &[&tampered_pss],
            &[&ca_der],
            "rsa.cairn.test",
            now_valid,
        )
        .is_err());
    }
}
