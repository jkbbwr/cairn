//! Zero-dependency `#![no_std]` + `alloc` ASN.1 DER and X.509v3 (RFC 5280)
//! certificate parser, hostname matcher (RFC 6125), validity window checker,
//! SubjectPublicKeyInfo extractor (Ed25519, ECDSA P-256 & ECDSA P-384), and chain verifier.

use alloc::vec::Vec;

use crate::{ERR_INVAL, ERR_PERM, ed25519, p256, p384, sha};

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
/// OID `2.5.4.3` (`commonName`).
pub const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.29.17` (`subjectAltName`).
pub const OID_EXT_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// OID `2.5.29.19` (`basicConstraints`).
pub const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];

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
    /// Public key algorithm not supported by the verifier.
    Unsupported,
}

/// X.509 certificate signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    Ed25519,
    EcdsaP256Sha256,
    EcdsaP384Sha384,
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
    /// Raw signature bytes extracted from `signatureValue` BIT STRING.
    pub signature: &'a [u8],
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

fn parse_extensions<'a>(
    exts_seq_value: &'a [u8],
    san_dns_names: &mut Vec<&'a str>,
    san_ips: &mut Vec<[u8; 4]>,
    is_ca: &mut bool,
) -> Result<(), i64> {
    let mut r = DerReader::new(exts_seq_value);
    while !r.is_empty() {
        let ext = r.expect_tag(TAG_SEQUENCE)?;
        let mut er = DerReader::new(ext.value);
        let oid = er.expect_tag(TAG_OID)?;
        if er.peek_tag() == Some(TAG_BOOLEAN) {
            let _critical = er.expect_tag(TAG_BOOLEAN)?;
        }
        let ext_val = er.expect_tag(TAG_OCTET_STRING)?;
        er.finish()?;

        if oid.value == OID_EXT_SUBJECT_ALT_NAME {
            let mut san_outer = DerReader::new(ext_val.value);
            let san_seq = san_outer.expect_tag(TAG_SEQUENCE)?;
            san_outer.finish()?;
            let mut gn_r = DerReader::new(san_seq.value);
            while !gn_r.is_empty() {
                let gn = gn_r.read_elem()?;
                match gn.tag {
                    TAG_SAN_DNS_NAME => {
                        if let Ok(s) = core::str::from_utf8(gn.value) {
                            san_dns_names.push(s);
                        }
                    }
                    TAG_SAN_IP_ADDRESS => {
                        if gn.value.len() == 4 {
                            san_ips.push([gn.value[0], gn.value[1], gn.value[2], gn.value[3]]);
                        }
                    }
                    _ => {}
                }
            }
        } else if oid.value == OID_EXT_BASIC_CONSTRAINTS {
            let mut bc_outer = DerReader::new(ext_val.value);
            let bc_seq = bc_outer.expect_tag(TAG_SEQUENCE)?;
            bc_outer.finish()?;
            let mut bc_r = DerReader::new(bc_seq.value);
            if bc_r.peek_tag() == Some(TAG_BOOLEAN) {
                let ca_bool = bc_r.expect_tag(TAG_BOOLEAN)?;
                if ca_bool.value.len() != 1 {
                    return Err(ERR_INVAL);
                }
                *is_ca = ca_bool.value[0] != 0;
            }
        }
    }
    Ok(())
}

impl<'a> X509Certificate<'a> {
    /// Parses a DER-encoded X.509 certificate.
    pub fn parse_der(der: &'a [u8]) -> Result<Self, i64> {
        let mut outer = DerReader::new(der);
        let cert_seq = outer.expect_tag(TAG_SEQUENCE)?;
        outer.finish()?;

        let mut cr = DerReader::new(cert_seq.value);
        let tbs_elem = cr.expect_tag(TAG_SEQUENCE)?;
        let outer_sig_alg_elem = cr.expect_tag(TAG_SEQUENCE)?;
        let signature = cr.read_bit_string()?;
        cr.finish()?;

        let outer_sig_alg = parse_sig_alg(outer_sig_alg_elem.value)?;

        let mut tr = DerReader::new(tbs_elem.value);

        // Optional [0] EXPLICIT Version DEFAULT v1(0).
        let version = if tr.peek_tag() == Some(TAG_CTX_0_CONSTRUCTED) {
            let v_ctx = tr.expect_tag(TAG_CTX_0_CONSTRUCTED)?;
            let mut vr = DerReader::new(v_ctx.value);
            let v_int = vr.expect_tag(TAG_INTEGER)?;
            vr.finish()?;
            if v_int.value.len() != 1 || v_int.value[0] > 2 {
                return Err(ERR_INVAL);
            }
            v_int.value[0]
        } else {
            0
        };

        let serial = tr.expect_tag(TAG_INTEGER)?.value;
        let tbs_sig_alg_elem = tr.expect_tag(TAG_SEQUENCE)?;
        let tbs_sig_alg = parse_sig_alg(tbs_sig_alg_elem.value)?;
        if tbs_sig_alg != outer_sig_alg {
            return Err(ERR_INVAL);
        }

        let issuer_elem = tr.expect_tag(TAG_SEQUENCE)?;
        let validity_elem = tr.expect_tag(TAG_SEQUENCE)?;
        let mut val_r = DerReader::new(validity_elem.value);
        let not_before_unix = parse_x509_time(val_r.read_elem()?)?;
        let not_after_unix = parse_x509_time(val_r.read_elem()?)?;
        val_r.finish()?;

        let subject_elem = tr.expect_tag(TAG_SEQUENCE)?;
        let subject_cn = parse_common_name(subject_elem.value)?;

        let spki_elem = tr.expect_tag(TAG_SEQUENCE)?;
        let spki = parse_spki(spki_elem.value)?;

        // Optional issuerUniqueID [1], subjectUniqueID [2].
        if tr.peek_tag() == Some(TAG_CTX_1_PRIMITIVE) {
            let _ = tr.read_elem()?;
        }
        if tr.peek_tag() == Some(TAG_CTX_2_PRIMITIVE) {
            let _ = tr.read_elem()?;
        }

        let mut san_dns_names = Vec::new();
        let mut san_ips = Vec::new();
        let mut is_ca = false;

        // Optional [3] EXPLICIT Extensions (v3 only).
        if tr.peek_tag() == Some(TAG_CTX_3_CONSTRUCTED) {
            let ext_ctx = tr.expect_tag(TAG_CTX_3_CONSTRUCTED)?;
            let mut ex_outer = DerReader::new(ext_ctx.value);
            let ex_seq = ex_outer.expect_tag(TAG_SEQUENCE)?;
            ex_outer.finish()?;
            parse_extensions(ex_seq.value, &mut san_dns_names, &mut san_ips, &mut is_ca)?;
        }
        tr.finish()?;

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
            san_dns_names,
            san_ips,
            is_ca,
            signature,
        })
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
/// timestamp `now_unix_secs`, and expected `hostname`.
///
/// Returns the parsed leaf [`X509Certificate`] on success, or `Err(ERR_PERM)` (`-2`) on
/// any trust, signature, validity-window, or hostname mismatch failure.
pub fn verify_cert_chain<'a>(
    chain_der: &[&'a [u8]],
    root_cas_der: &[&[u8]],
    hostname: &str,
    now_unix_secs: u64,
) -> Result<X509Certificate<'a>, i64> {
    if chain_der.is_empty() || root_cas_der.is_empty() {
        return Err(ERR_PERM);
    }

    let mut chain = Vec::with_capacity(chain_der.len());
    for &der in chain_der {
        let cert = X509Certificate::parse_der(der).map_err(|_| ERR_PERM)?;
        if !cert.is_valid_at(now_unix_secs) {
            return Err(ERR_PERM);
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
        return Err(ERR_PERM);
    }

    // Leaf hostname verification.
    if !chain[0].matches_hostname(hostname) {
        return Err(ERR_PERM);
    }

    // Walk chain from leaf toward a trusted root CA.
    let mut trusted = false;
    for i in 0..chain.len() {
        let cert = &chain[i];
        let cert_der = chain_der[i];

        // 1. Check if this cert is signed by (or identical to) any trusted root CA.
        let mut matched_root = false;
        for (root_der, root) in &roots {
            if cert_der == *root_der && cert.verify_signature(&root.spki).is_ok() {
                matched_root = true;
                break;
            }
            if cert.issuer_der == root.subject_der && cert.verify_signature(&root.spki).is_ok() {
                matched_root = true;
                break;
            }
        }
        if matched_root {
            trusted = true;
            break;
        }

        // 2. Otherwise verify against the next intermediate CA in the chain.
        if i + 1 >= chain.len() {
            return Err(ERR_PERM);
        }
        let issuer = &chain[i + 1];
        if !issuer.is_ca || cert.issuer_der != issuer.subject_der {
            return Err(ERR_PERM);
        }
        cert.verify_signature(&issuer.spki)?;
    }

    if !trusted {
        return Err(ERR_PERM);
    }

    Ok(chain.remove(0))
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
            SubjectPublicKey::Unsupported => panic!("unsupported test SPKI"),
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
        // SAN present -> CN fallback must NOT match!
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
}
