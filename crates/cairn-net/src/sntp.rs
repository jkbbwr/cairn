//! Zero-dependency `#![no_std]` SNTP v4 (RFC 4330) client packet codec and
//! proleptic Gregorian UTC calendar formatting.

use core::fmt;

/// Standard UDP port for NTP / SNTP servers.
pub const SNTP_PORT: u16 = 123;

/// Fixed size in bytes of an unauthenticated SNTP v4 message.
pub const SNTP_PACKET_LEN: usize = 48;

/// Seconds between the NTP epoch (`1900-01-01 00:00:00 UTC`) and the Unix epoch
/// (`1970-01-01 00:00:00 UTC`): 70 years including 17 leap years.
pub const NTP_UNIX_EPOCH_DELTA: u64 = 2_208_988_800;

/// SNTP first-byte header fields: `LI = 0`, `VN = 4`, `Mode = 3` (client).
const SNTP_CLIENT_LI_VN_MODE: u8 = (0 << 6) | (4 << 3) | 3;

/// Parsed timestamp extracted from an SNTP v4 server response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SntpTimestamp {
    /// Whole seconds since `1970-01-01 00:00:00 UTC`.
    pub unix_secs: u64,
    /// NTP 32-bit fractional second (`frac / 2^32` of a second).
    pub frac: u32,
    /// Server stratum reported in byte 1 (`1..=15`).
    pub stratum: u8,
    /// Two-bit Leap Indicator reported in byte 0 (`0..=2`).
    pub leap_indicator: u8,
}

impl SntpTimestamp {
    /// Converts the 32-bit NTP fractional second to milliseconds (`0..=999`).
    #[inline]
    pub const fn subsec_millis(&self) -> u32 {
        (((self.frac as u64) * 1_000) >> 32) as u32
    }

    /// Converts the parsed Unix timestamp to a UTC [`DateTime`].
    #[inline]
    pub const fn to_datetime(&self) -> DateTime {
        DateTime::from_unix_secs(self.unix_secs)
    }
}

/// Encodes a 48-byte SNTP v4 client request (`LI = 0`, `VN = 4`, `Mode = 3`).
///
/// `tx_secs_1900` is written into the Transmit Timestamp whole-seconds field
/// (bytes `40..44`) as a big-endian 32-bit NTP timestamp; pass `0` if the local
/// clock is unsynchronized.
pub fn encode_sntp_request(tx_secs_1900: u64) -> [u8; SNTP_PACKET_LEN] {
    let mut pkt = [0u8; SNTP_PACKET_LEN];
    pkt[0] = SNTP_CLIENT_LI_VN_MODE;
    let tx_secs = (tx_secs_1900 as u32).to_be_bytes();
    pkt[40..44].copy_from_slice(&tx_secs);
    pkt
}

/// Parses a 48-byte (or longer) SNTP server response, validating header fields
/// and converting the NTP 1900-epoch Transmit Timestamp to Unix 1970-epoch seconds.
///
/// Rejects truncated packets, unsynchronized/alarm responses (`LI == 3`),
/// non-server modes (`Mode != 4`), unsupported versions (not v3 or v4),
/// invalid strata (`0` or `>= 16`), and pre-1970 timestamps.
pub fn parse_sntp_response(pkt: &[u8]) -> Option<SntpTimestamp> {
    if pkt.len() < SNTP_PACKET_LEN {
        return None;
    }

    let first = pkt[0];
    let li = (first >> 6) & 0x03;
    let vn = (first >> 3) & 0x07;
    let mode = first & 0x07;

    if li == 3 || (vn != 3 && vn != 4) || mode != 4 {
        return None;
    }

    let stratum = pkt[1];
    if stratum == 0 || stratum >= 16 {
        return None;
    }

    let tx_secs_1900 = u32::from_be_bytes([pkt[40], pkt[41], pkt[42], pkt[43]]) as u64;
    let frac = u32::from_be_bytes([pkt[44], pkt[45], pkt[46], pkt[47]]);
    let unix_secs = tx_secs_1900.checked_sub(NTP_UNIX_EPOCH_DELTA)?;

    Some(SntpTimestamp {
        unix_secs,
        frac,
        stratum,
        leap_indicator: li,
    })
}

/// UTC calendar date and time broken down into proleptic Gregorian components.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl DateTime {
    /// Converts Unix epoch seconds (`1970-01-01 00:00:00 UTC` = `0`) into a UTC
    /// [`DateTime`] using Howard Hinnant's `civil_from_days` algorithm.
    pub const fn from_unix_secs(secs: u64) -> Self {
        let days = (secs / 86_400) as i64;
        let rem = secs % 86_400;
        let hour = (rem / 3_600) as u8;
        let minute = ((rem % 3_600) / 60) as u8;
        let second = (rem % 60) as u8;

        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64; // [0, 146096]
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
        let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
        let year = (if m <= 2 { y + 1 } else { y }) as i32;

        Self {
            year,
            month: m as u8,
            day: d as u8,
            hour,
            minute,
            second,
        }
    }

    /// Converts this UTC [`DateTime`] back to Unix epoch seconds using Howard
    /// Hinnant's `days_from_civil` algorithm. Returns `0` for pre-1970 or
    /// invalid calendar components.
    pub const fn to_unix_secs(&self) -> u64 {
        if self.month < 1 || self.month > 12 || self.day < 1 || self.day > 31 {
            return 0;
        }
        let y = if self.month <= 2 {
            (self.year as i64) - 1
        } else {
            self.year as i64
        };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = (y - era * 400) as u64;
        let m = self.month as u64;
        let d = self.day as u64;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + (doe as i64) - 719_468;
        if days < 0 {
            return 0;
        }
        (days as u64) * 86_400
            + (self.hour as u64) * 3_600
            + (self.minute as u64) * 60
            + (self.second as u64)
    }
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn datetime_known_epochs_and_formatting() {
        // 1970-01-01 00:00:00 UTC (Unix epoch 0)
        let epoch = DateTime::from_unix_secs(0);
        assert_eq!(
            epoch,
            DateTime {
                year: 1970,
                month: 1,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0,
            }
        );
        assert_eq!(format!("{epoch}"), "1970-01-01 00:00:00 UTC");
        assert_eq!(epoch.to_unix_secs(), 0);

        // 2000-02-29 12:34:56 UTC (quadricentennial leap day)
        let leap_secs = 951_782_400 + 12 * 3_600 + 34 * 60 + 56;
        let leap = DateTime::from_unix_secs(leap_secs);
        assert_eq!(
            leap,
            DateTime {
                year: 2000,
                month: 2,
                day: 29,
                hour: 12,
                minute: 34,
                second: 56,
            }
        );
        assert_eq!(format!("{leap}"), "2000-02-29 12:34:56 UTC");
        assert_eq!(leap.to_unix_secs(), leap_secs);

        // 2026-12-26 05:28:53 UTC
        let target_secs = 1_798_243_200 + 5 * 3_600 + 28 * 60 + 53;
        let target = DateTime::from_unix_secs(target_secs);
        assert_eq!(
            target,
            DateTime {
                year: 2026,
                month: 12,
                day: 26,
                hour: 5,
                minute: 28,
                second: 53,
            }
        );
        assert_eq!(format!("{target}"), "2026-12-26 05:28:53 UTC");
        assert_eq!(target.to_unix_secs(), target_secs);
    }

    #[test]
    fn datetime_non_leap_and_leap_boundaries() {
        // 2024-02-29 23:59:59 -> +1s -> 2024-03-01 00:00:00
        let feb29_end = DateTime {
            year: 2024,
            month: 2,
            day: 29,
            hour: 23,
            minute: 59,
            second: 59,
        }
        .to_unix_secs();
        assert_eq!(
            format!("{}", DateTime::from_unix_secs(feb29_end + 1)),
            "2024-03-01 00:00:00 UTC"
        );

        // 2100 is NOT a leap year: 2100-02-28 23:59:59 -> +1s -> 2100-03-01 00:00:00
        let y2100_feb28_end = DateTime {
            year: 2100,
            month: 2,
            day: 28,
            hour: 23,
            minute: 59,
            second: 59,
        }
        .to_unix_secs();
        assert_eq!(
            format!("{}", DateTime::from_unix_secs(y2100_feb28_end + 1)),
            "2100-03-01 00:00:00 UTC"
        );
    }

    #[test]
    fn sntp_request_encoding_and_response_roundtrip() {
        let unix_secs: u64 = 1_798_243_200 + 5 * 3_600 + 28 * 60 + 53;
        let ntp_secs = unix_secs + NTP_UNIX_EPOCH_DELTA;

        let req = encode_sntp_request(ntp_secs);
        assert_eq!(req.len(), SNTP_PACKET_LEN);
        assert_eq!(req[0], 0x23); // LI=0, VN=4, Mode=3
        assert_eq!(&req[1..40], &[0u8; 39]);
        assert_eq!(u32::from_be_bytes([req[40], req[41], req[42], req[43]]), ntp_secs as u32);
        assert_eq!(&req[44..48], &[0u8; 4]);

        // Build a matching SNTP v4 server response (LI=0, VN=4, Mode=4, Stratum=2).
        let mut resp = [0u8; SNTP_PACKET_LEN];
        resp[0] = (0 << 6) | (4 << 3) | 4;
        resp[1] = 2;
        resp[40..44].copy_from_slice(&(ntp_secs as u32).to_be_bytes());
        resp[44..48].copy_from_slice(&0x8000_0000u32.to_be_bytes()); // 0.500 s

        let parsed = parse_sntp_response(&resp).expect("valid sntp v4 response");
        assert_eq!(parsed.unix_secs, unix_secs);
        assert_eq!(parsed.frac, 0x8000_0000);
        assert_eq!(parsed.subsec_millis(), 500);
        assert_eq!(parsed.stratum, 2);
        assert_eq!(parsed.leap_indicator, 0);
        assert_eq!(format!("{}", parsed.to_datetime()), "2026-12-26 05:28:53 UTC");
    }

    #[test]
    fn sntp_malformed_packet_rejection() {
        let valid_ntp = (1_798_243_200u64 + NTP_UNIX_EPOCH_DELTA) as u32;
        let make_valid = || {
            let mut pkt = [0u8; SNTP_PACKET_LEN];
            pkt[0] = (0 << 6) | (4 << 3) | 4; // LI=0, VN=4, Mode=4
            pkt[1] = 1;
            pkt[40..44].copy_from_slice(&valid_ntp.to_be_bytes());
            pkt
        };

        // Sanity check baseline passes.
        assert!(parse_sntp_response(&make_valid()).is_some());

        // 1. Truncated packet.
        assert!(parse_sntp_response(&make_valid()[..47]).is_none());
        assert!(parse_sntp_response(&[]).is_none());

        // 2. LI == 3 (alarm / unsynchronized).
        let mut bad_li = make_valid();
        bad_li[0] = (3 << 6) | (4 << 3) | 4;
        assert!(parse_sntp_response(&bad_li).is_none());

        // 3. Wrong mode (client mode 3 instead of server mode 4).
        let mut bad_mode = make_valid();
        bad_mode[0] = (0 << 6) | (4 << 3) | 3;
        assert!(parse_sntp_response(&bad_mode).is_none());

        // 4. Unsupported version (VN=2 or VN=5).
        let mut bad_vn = make_valid();
        bad_vn[0] = (0 << 6) | (2 << 3) | 4;
        assert!(parse_sntp_response(&bad_vn).is_none());

        // 5. Invalid stratum (0 = Kiss-o'-Death, 16 = unsynchronized).
        let mut bad_stratum0 = make_valid();
        bad_stratum0[1] = 0;
        assert!(parse_sntp_response(&bad_stratum0).is_none());

        let mut bad_stratum16 = make_valid();
        bad_stratum16[1] = 16;
        assert!(parse_sntp_response(&bad_stratum16).is_none());

        // 6. Pre-1970 / zero transmit timestamp.
        let mut pre_1970 = make_valid();
        pre_1970[40..44].copy_from_slice(&(NTP_UNIX_EPOCH_DELTA as u32 - 1).to_be_bytes());
        assert!(parse_sntp_response(&pre_1970).is_none());

        let mut zero_ts = make_valid();
        zero_ts[40..44].copy_from_slice(&0u32.to_be_bytes());
        assert!(parse_sntp_response(&zero_ts).is_none());
    }
}
