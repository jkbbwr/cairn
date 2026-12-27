#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Cairn OS native graphical & CLI Clock / Stopwatch Widget (`clock`).
//!
//! - **GUI mode** (`clock --gui`, or auto-entered whenever `FB_PROD_VA` / `FB_ENDPOINT_CAP`
//!   is present in `LaunchBlock`): renders a responsive analog + scaled digital clock and
//!   centisecond stopwatch into a zero-copy `MemoryObject` pixel surface over `cairn.fb.v1`.
//! - **CLI mode** (`clock` in serial shell without framebuffer): prints the current UTC
//!   Gregorian date, wall-clock time, and system uptime and exits 0.

extern crate alloc;

mod gui;

use cairn::prelude::*;
use cairn::std::{env, time};

const USAGE: &str = "\
usage: clock [--gui | --cli | --help]

Cairn OS native Analog/Digital Clock & Stopwatch widget.
Auto-enters GUI mode when launched under fb-svc (FB_PROD_VA / FB_ENDPOINT_CAP).

GUI Keybindings & Clickable Controls:
  m        Toggle Clock <-> Stopwatch mode
  Space    Start / Pause Stopwatch
  r        Reset Stopwatch
  h        Toggle 24h / 12h clock format
  s        Toggle smooth 10 Hz sweep vs crisp 1 Hz second tick
  q / Esc  Quit";

/// Decoded UTC Gregorian calendar date and wall-clock time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct UtcDateTime {
    pub(crate) year: i32,
    pub(crate) month: u8,
    pub(crate) day: u8,
    /// `0 = Sun`, `1 = Mon`, ..., `6 = Sat`.
    pub(crate) weekday: u8,
    pub(crate) hour: u8,
    pub(crate) minute: u8,
    pub(crate) second: u8,
}

const WEEKDAY_NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

impl UtcDateTime {
    /// Converts a Unix timestamp in seconds (`0` = `1970-01-01 00:00:00 UTC`) into a
    /// proleptic Gregorian UTC date and time using Howard Hinnant's integer civil-date
    /// algorithm (pure `#![no_std]`, zero floats).
    pub(crate) const fn from_unix_secs(unix_secs: u64) -> Self {
        let secs_of_day = (unix_secs % 86_400) as u32;
        let hour = (secs_of_day / 3600) as u8;
        let minute = ((secs_of_day % 3600) / 60) as u8;
        let second = (secs_of_day % 60) as u8;

        let days = (unix_secs / 86_400) as i64;
        // 1970-01-01 was Thursday (index 4 when Sun=0).
        let weekday = ((days + 4).rem_euclid(7)) as u8;

        // Shift epoch from 1970-01-01 to 0000-03-01 (719468 days earlier).
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64; // [0, 146096]
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
        let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
        let year = (y + if m <= 2 { 1 } else { 0 }) as i32;

        Self {
            year,
            month: m as u8,
            day: d as u8,
            weekday,
            hour,
            minute,
            second,
        }
    }

    #[inline]
    pub(crate) const fn weekday_str(&self) -> &'static str {
        WEEKDAY_NAMES[(self.weekday as usize) % 7]
    }

    /// Formats date as `"Sun 2026-12-27 UTC"`.
    pub(crate) fn format_date(&self) -> String {
        format!(
            "{} {:04}-{:02}-{:02} UTC",
            self.weekday_str(),
            self.year,
            self.month,
            self.day
        )
    }

    /// Formats time as `"HH:MM:SS"` (24h) or `"HH:MM:SS"` plus `Some("AM"|"PM")` (12h).
    pub(crate) fn format_time(&self, use_24h: bool) -> (String, Option<&'static str>) {
        if use_24h {
            (
                format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second),
                None,
            )
        } else {
            let am_pm = if self.hour < 12 { "AM" } else { "PM" };
            let h12 = match self.hour % 12 {
                0 => 12,
                h => h,
            };
            (
                format!("{:02}:{:02}:{:02}", h12, self.minute, self.second),
                Some(am_pm),
            )
        }
    }
}

/// Formats monotonic uptime nanoseconds as `"HH:MM:SS"` (or `"Dd HH:MM:SS"` when >= 24h).
pub(crate) fn format_uptime(uptime_ns: u64) -> String {
    let total_s = uptime_ns / 1_000_000_000;
    let days = total_s / 86_400;
    let rem = total_s % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    if days > 0 {
        format!("{days}d {hh:02}:{mm:02}:{ss:02}")
    } else {
        format!("{hh:02}:{mm:02}:{ss:02}")
    }
}

fn has_fb_launch_env() -> bool {
    env::var::<u64>("FB_PROD_VA").is_some_and(|v| v != 0)
        || env::var::<CapId>("FB_ENDPOINT_CAP").is_some_and(|c| c != CapId::INVALID)
}

#[cfg(not(test))]
#[cairn::main(heap = "512K")]
fn main() -> Result<()> {
    let mut force_gui = false;
    let mut force_cli = false;

    for arg in env::args() {
        match arg.as_str() {
            "--gui" => force_gui = true,
            "--cli" | "--once" => force_cli = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => {}
        }
    }

    if force_gui || (!force_cli && has_fb_launch_env()) {
        return gui::run_gui();
    }

    let wall_secs = time::wall_clock_unix_secs();
    let uptime_ns = time::now_ns();
    let up = format_uptime(uptime_ns);

    if wall_secs > 0 {
        let dt = UtcDateTime::from_unix_secs(wall_secs);
        let (hms, _) = dt.format_time(true);
        println!(
            "{} {:04}-{:02}-{:02} {} UTC  (up {})",
            dt.weekday_str(),
            dt.year,
            dt.month,
            dt.day,
            hms,
            up
        );
    } else {
        println!("RTC unavailable  (up {up})");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_gregorian_calendar_math_matches_known_dates() {
        // Unix epoch: Thu 1970-01-01 00:00:00 UTC.
        let epoch = UtcDateTime::from_unix_secs(0);
        assert_eq!(epoch.year, 1970);
        assert_eq!(epoch.month, 1);
        assert_eq!(epoch.day, 1);
        assert_eq!(epoch.weekday, 4);
        assert_eq!(epoch.format_date(), "Thu 1970-01-01 UTC");
        assert_eq!(epoch.format_time(true), (String::from("00:00:00"), None));
        assert_eq!(
            epoch.format_time(false),
            (String::from("12:00:00"), Some("AM"))
        );

        // Leap day 2000-02-29 12:34:56 UTC (Tuesday) = 951827696.
        let y2k_leap = UtcDateTime::from_unix_secs(951_827_696);
        assert_eq!(y2k_leap.format_date(), "Tue 2000-02-29 UTC");
        assert_eq!(
            y2k_leap.format_time(false),
            (String::from("12:34:56"), Some("PM"))
        );

        // Leap day 2024-02-29 23:59:59 UTC (Thursday) = 1709251199.
        let leap24 = UtcDateTime::from_unix_secs(1_709_251_199);
        assert_eq!(leap24.format_date(), "Thu 2024-02-29 UTC");
        assert_eq!(
            leap24.format_time(false),
            (String::from("11:59:59"), Some("PM"))
        );

        // Sun 2026-12-27 09:31:10 UTC = 1798363870.
        let dec26 = UtcDateTime::from_unix_secs(1_798_363_870);
        assert_eq!(dec26.format_date(), "Sun 2026-12-27 UTC");
        assert_eq!(dec26.format_time(true), (String::from("09:31:10"), None));
        assert_eq!(
            dec26.format_time(false),
            (String::from("09:31:10"), Some("AM"))
        );

        // Non-leap century boundary: Mon 2100-03-01 00:00:00 UTC = 4107542400.
        let c2100 = UtcDateTime::from_unix_secs(4_107_542_400);
        assert_eq!(c2100.format_date(), "Mon 2100-03-01 UTC");
    }

    #[test]
    fn uptime_formatting_handles_seconds_hours_and_days() {
        assert_eq!(format_uptime(0), "00:00:00");
        assert_eq!(format_uptime(754_000_000_000), "00:12:34");
        assert_eq!(format_uptime(90_061_000_000_000), "1d 01:01:01");
    }
}
