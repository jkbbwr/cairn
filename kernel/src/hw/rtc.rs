//! Architecture-specific hardware wall-clock RTC drivers.
//!
//! Provides a unified [`read_wall_clock_unix_secs`] entry point returning UTC
//! Unix epoch seconds across all three supported targets:
//! - **`aarch64`**: ARM PL031 RTC on QEMU `virt` (`0x0901_0000`, 32-bit `RTCDR` at `+0x000`).
//! - **`x86_64`**: Legacy CMOS MC146818 RTC on I/O ports `0x70` / `0x71`.
//! - **`riscv64`**: Google Goldfish RTC on QEMU `virt` (`0x0010_1000`, 64-bit ns counter via
//!   `TIME_LOW` at `+0x00` latched before `TIME_HIGH` at `+0x04`).

/// Converts a proleptic Gregorian UTC calendar timestamp to Unix epoch seconds
/// (`1970-01-01 00:00:00 UTC` = `0`) using Howard Hinnant's civil-to-days formula.
///
/// Returns `0` for dates prior to `1970-01-01` or invalid month/day inputs.
pub const fn civil_to_unix_secs(
    year: i64,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
) -> u64 {
    if month < 1 || month > 12 || day < 1 || day > 31 {
        return 0;
    }

    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return 0;
    }

    (days as u64) * 86_400 + (hour as u64) * 3_600 + (min as u64) * 60 + (sec as u64)
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
mod mmio_rtc {
    use core::sync::atomic::{AtomicUsize, Ordering};

    static RTC_MMIO_VA: AtomicUsize = AtomicUsize::new(0);

    #[inline]
    pub(super) fn mapped_base(phys: u64) -> Option<*const u8> {
        let cached = RTC_MMIO_VA.load(Ordering::Acquire);
        if cached != 0 {
            return Some(cached as *const u8);
        }
        let ptr = crate::arch::map_kernel_mmio_region(phys, 4096).ok()?;
        let va = ptr as usize;
        match RTC_MMIO_VA.compare_exchange(0, va, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Some(va as *const u8),
            Err(existing) => Some(existing as *const u8),
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod arch_rtc {
    use core::ptr;

    /// QEMU `virt` ARM PL031 RTC physical base address.
    const PL031_PHYS_BASE: u64 = 0x0901_0000;
    /// PL031 Data Register (`RTCDR`) offset: 32-bit Unix epoch seconds.
    const PL031_RTCDR_OFF: usize = 0x000;

    pub(super) fn read_unix_secs() -> u64 {
        let Some(base) = super::mmio_rtc::mapped_base(PL031_PHYS_BASE) else {
            return 0;
        };
        unsafe { ptr::read_volatile(base.add(PL031_RTCDR_OFF) as *const u32) as u64 }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
mod rtc_lock {
    use core::hint::spin_loop;
    use core::sync::atomic::{AtomicBool, Ordering};

    static RTC_LOCK: AtomicBool = AtomicBool::new(false);

    /// RAII IRQ-safe spinlock guard serializing multi-step hardware RTC accesses
    /// (CMOS port 0x70/0x71 index+data on x86_64 and Goldfish TIME_LOW/TIME_HIGH latch on riscv64).
    pub(super) struct RtcGuard {
        saved_irq: u64,
    }

    #[inline]
    pub(super) fn lock() -> RtcGuard {
        loop {
            let saved_irq = crate::arch::irq_save_disable();
            if RTC_LOCK
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return RtcGuard { saved_irq };
            }
            crate::arch::irq_restore(saved_irq);
            while RTC_LOCK.load(Ordering::Relaxed) {
                spin_loop();
            }
        }
    }

    impl Drop for RtcGuard {
        #[inline]
        fn drop(&mut self) {
            RTC_LOCK.store(false, Ordering::Release);
            crate::arch::irq_restore(self.saved_irq);
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod arch_rtc {
    use core::hint::spin_loop;

    use crate::arch::x86_64::cpu::{inb, outb};

    const CMOS_ADDR_PORT: u16 = 0x70;
    const CMOS_DATA_PORT: u16 = 0x71;

    const REG_SECONDS: u8 = 0x00;
    const REG_MINUTES: u8 = 0x02;
    const REG_HOURS: u8 = 0x04;
    const REG_DAY: u8 = 0x07;
    const REG_MONTH: u8 = 0x08;
    const REG_YEAR: u8 = 0x09;
    const REG_STATUS_A: u8 = 0x0A;
    const REG_STATUS_B: u8 = 0x0B;
    const REG_CENTURY: u8 = 0x32;

    const STATUS_A_UIP: u8 = 1 << 7;
    const STATUS_B_24H: u8 = 1 << 1;
    const STATUS_B_BINARY: u8 = 1 << 2;

    const MAX_UIP_SPINS: usize = 1_000_000;
    const MAX_STABLE_RETRIES: usize = 8;

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct RawCmos {
        sec: u8,
        min: u8,
        hour: u8,
        day: u8,
        month: u8,
        year: u8,
        century: u8,
        status_b: u8,
    }

    #[inline]
    unsafe fn cmos_read(reg: u8) -> u8 {
        unsafe {
            outb(CMOS_ADDR_PORT, reg & 0x7F);
            inb(CMOS_DATA_PORT)
        }
    }

    #[inline]
    fn wait_uip_clear() -> bool {
        for _ in 0..MAX_UIP_SPINS {
            if (unsafe { cmos_read(REG_STATUS_A) } & STATUS_A_UIP) == 0 {
                return true;
            }
            spin_loop();
        }
        false
    }

    #[inline]
    fn read_raw_snapshot() -> Option<RawCmos> {
        if !wait_uip_clear() {
            return None;
        }
        Some(unsafe {
            RawCmos {
                sec: cmos_read(REG_SECONDS),
                min: cmos_read(REG_MINUTES),
                hour: cmos_read(REG_HOURS),
                day: cmos_read(REG_DAY),
                month: cmos_read(REG_MONTH),
                year: cmos_read(REG_YEAR),
                century: cmos_read(REG_CENTURY),
                status_b: cmos_read(REG_STATUS_B),
            }
        })
    }

    #[inline]
    const fn bcd_to_bin(val: u8) -> u8 {
        ((val >> 4) * 10) + (val & 0x0F)
    }

    pub(super) fn read_unix_secs() -> u64 {
        let snap = {
            let _guard = super::rtc_lock::lock();
            let Some(mut cur) = read_raw_snapshot() else {
                return 0;
            };
            let mut stabilized = false;
            for _ in 0..MAX_STABLE_RETRIES {
                let Some(next) = read_raw_snapshot() else {
                    return 0;
                };
                if next == cur {
                    stabilized = true;
                    break;
                }
                cur = next;
            }
            if !stabilized {
                return 0;
            }
            cur
        };

        let is_binary = (snap.status_b & STATUS_B_BINARY) != 0;
        let is_24h = (snap.status_b & STATUS_B_24H) != 0;
        let is_pm = (snap.hour & 0x80) != 0;
        let raw_hour = snap.hour & 0x7F;

        let (sec, min, mut hour, day, month, year_2d, century_val) = if is_binary {
            (
                snap.sec,
                snap.min,
                raw_hour,
                snap.day,
                snap.month,
                snap.year,
                snap.century,
            )
        } else {
            (
                bcd_to_bin(snap.sec),
                bcd_to_bin(snap.min),
                bcd_to_bin(raw_hour),
                bcd_to_bin(snap.day),
                bcd_to_bin(snap.month),
                bcd_to_bin(snap.year),
                bcd_to_bin(snap.century),
            )
        };

        if !is_24h {
            hour = (hour % 12) + if is_pm { 12 } else { 0 };
        }

        let century = if (19..=21).contains(&century_val) {
            century_val as i64
        } else {
            20
        };
        let full_year = century * 100 + (year_2d as i64);

        super::civil_to_unix_secs(full_year, month, day, hour, min, sec)
    }
}

#[cfg(target_arch = "riscv64")]
mod arch_rtc {
    use core::ptr;

    /// QEMU `virt` Google Goldfish RTC physical base address.
    const GOLDFISH_RTC_PHYS_BASE: u64 = 0x0010_1000;
    /// Reading `TIME_LOW` (`+0x00`) latches the 64-bit nanosecond timestamp for `TIME_HIGH`.
    const GOLDFISH_TIME_LOW_OFF: usize = 0x00;
    const GOLDFISH_TIME_HIGH_OFF: usize = 0x04;
    const NS_PER_SEC: u64 = 1_000_000_000;

    pub(super) fn read_unix_secs() -> u64 {
        let Some(base) = super::mmio_rtc::mapped_base(GOLDFISH_RTC_PHYS_BASE) else {
            return 0;
        };
        let (low, high) = {
            let _guard = super::rtc_lock::lock();
            unsafe {
                let low = ptr::read_volatile(base.add(GOLDFISH_TIME_LOW_OFF) as *const u32) as u64;
                let high =
                    ptr::read_volatile(base.add(GOLDFISH_TIME_HIGH_OFF) as *const u32) as u64;
                (low, high)
            }
        };
        let ns = (high << 32) | low;
        ns / NS_PER_SEC
    }
}

#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "x86_64",
    target_arch = "riscv64"
)))]
mod arch_rtc {
    pub(super) fn read_unix_secs() -> u64 {
        0
    }
}

/// Reads the current wall-clock UTC time from the platform hardware RTC,
/// returning seconds elapsed since `1970-01-01 00:00:00 UTC`.
pub fn read_wall_clock_unix_secs() -> u64 {
    arch_rtc::read_unix_secs()
}
