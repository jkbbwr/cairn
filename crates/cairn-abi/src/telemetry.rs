//! Read-only per-domain telemetry page and lock-free overwriting flight recorder.

use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Event categories recorded in a Domain's lock-free overwriting [`FlightRecorderPage`].
pub mod flight_event {
    pub const RING_ENTER: u16 = 1;
    pub const SQE_EXEC: u16 = 2;
    pub const FAULT_INLINE: u16 = 3;
    pub const FAULT_PAGER: u16 = 4;
    pub const DEADLOCK: u16 = 5;
    pub const RING_TAP: u16 = 6;
    pub const IOMMU_OP: u16 = 7;
    pub const CAP_REVOKE: u16 = 8;
}

/// Kernel-updated, userspace read-only telemetry page (1 page = 4096 bytes).
#[repr(C, align(4096))]
pub struct DomainTelemetry {
    pub domain_id: AtomicU32,
    pub trust_tier: AtomicU32,
    pub tap_active: AtomicU32,
    pub _pad0: u32,
    pub ring_enters: AtomicU64,
    pub sqes_processed: AtomicU64,
    pub page_faults_inline: AtomicU64,
    pub page_faults_pager: AtomicU64,
    pub cpu_ns: AtomicU64,
    pub quota_used_bytes: AtomicU64,
    pub quota_limit_bytes: AtomicU64,
    pub deadlock_injections: AtomicU64,
    pub iommu_maps: AtomicU64,
    pub _reserved: [u8; 4096 - 88],
}

impl DomainTelemetry {
    pub const fn new(domain_id: u32, trust_tier: u32) -> Self {
        Self {
            domain_id: AtomicU32::new(domain_id),
            trust_tier: AtomicU32::new(trust_tier),
            tap_active: AtomicU32::new(0),
            _pad0: 0,
            ring_enters: AtomicU64::new(0),
            sqes_processed: AtomicU64::new(0),
            page_faults_inline: AtomicU64::new(0),
            page_faults_pager: AtomicU64::new(0),
            cpu_ns: AtomicU64::new(0),
            quota_used_bytes: AtomicU64::new(0),
            quota_limit_bytes: AtomicU64::new(0),
            deadlock_injections: AtomicU64::new(0),
            iommu_maps: AtomicU64::new(0),
            _reserved: [0u8; 4096 - 88],
        }
    }
}

/// Compact 32-byte flight-recorder event tuple.
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlightRecord {
    pub timestamp_ns: u64,
    pub event_kind: u16,
    pub domain_id: u16,
    pub aux32: u32,
    pub arg0: u64,
    pub arg1: u64,
}

/// Number of 32-byte records fitting in a single 4 KiB [`FlightRecorderPage`] after the 64B header.
pub const FLIGHT_RECORDER_SLOTS: usize = 126;

/// Lock-free overwriting per-domain flight-recorder ring occupying exactly one 4 KiB page.
///
/// Producers overwrite slots monotonically without ever stalling; asynchronous tracers
/// detect dropped records by comparing their private read cursor against `write_seq`.
#[repr(C, align(4096))]
pub struct FlightRecorderPage {
    pub write_seq: AtomicU64,
    pub capacity: u32,
    pub flags: AtomicU32,
    writer_lock: AtomicU32,
    pub _hdr_pad: [u8; 44],
    pub records: [FlightRecord; FLIGHT_RECORDER_SLOTS],
}

impl FlightRecorderPage {
    pub const fn new() -> Self {
        Self {
            write_seq: AtomicU64::new(0),
            capacity: FLIGHT_RECORDER_SLOTS as u32,
            flags: AtomicU32::new(0),
            writer_lock: AtomicU32::new(0),
            _hdr_pad: [0u8; 44],
            records: [FlightRecord {
                timestamp_ns: 0,
                event_kind: 0,
                domain_id: 0,
                aux32: 0,
                arg0: 0,
                arg1: 0,
            }; FLIGHT_RECORDER_SLOTS],
        }
    }

    /// Appends one record, overwriting the oldest entry if the ring wraps.
    ///
    /// Serializes concurrent multi-CPU kernel writers via `writer_lock` so
    /// sibling VCores never race on the same 32-byte slot or clobber `write_seq`.
    #[inline]
    pub fn record(&self, rec: FlightRecord) {
        while self
            .writer_lock
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.writer_lock.load(Ordering::Relaxed) != 0 {
                core::hint::spin_loop();
            }
        }
        let seq = self.write_seq.load(Ordering::Relaxed);
        let idx = (seq as usize) % FLIGHT_RECORDER_SLOTS;
        unsafe {
            let slot_ptr = (&raw const self.records as *mut FlightRecord).add(idx);
            slot_ptr.write_volatile(rec);
        }
        self.write_seq.store(seq.wrapping_add(1), Ordering::Release);
        self.writer_lock.store(0, Ordering::Release);
    }

    /// Appends a slice of records under a single `writer_lock` acquisition without
    /// per-record modulo division.
    #[inline]
    pub fn record_batch(&self, recs: &[FlightRecord]) {
        if recs.is_empty() {
            return;
        }
        while self
            .writer_lock
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.writer_lock.load(Ordering::Relaxed) != 0 {
                core::hint::spin_loop();
            }
        }
        let seq = self.write_seq.load(Ordering::Relaxed);
        let mut idx = (seq as usize) % FLIGHT_RECORDER_SLOTS;
        let base_ptr = &raw const self.records as *mut FlightRecord;
        for &rec in recs {
            unsafe {
                base_ptr.add(idx).write_volatile(rec);
            }
            idx += 1;
            if idx == FLIGHT_RECORDER_SLOTS {
                idx = 0;
            }
        }
        self.write_seq
            .store(seq.wrapping_add(recs.len() as u64), Ordering::Release);
        self.writer_lock.store(0, Ordering::Release);
    }

    /// Reads the next record at `cursor`, returning `(record, dropped_count)` if available
    /// and advancing `cursor`. If the writer lapped `cursor`, `dropped_count > 0` reports
    /// exactly how many records were lost.
    #[inline]
    pub fn read_next(&self, cursor: &mut u64) -> Option<(FlightRecord, u64)> {
        let wseq = self.write_seq.load(Ordering::Acquire);
        if *cursor >= wseq {
            return None;
        }
        let cap = FLIGHT_RECORDER_SLOTS as u64;
        let mut dropped = 0u64;
        if wseq.wrapping_sub(*cursor) > cap {
            let earliest = wseq.wrapping_sub(cap);
            dropped = earliest.wrapping_sub(*cursor);
            *cursor = earliest;
        }
        let idx = (*cursor as usize) % FLIGHT_RECORDER_SLOTS;
        let rec = unsafe {
            let slot_ptr = (&raw const self.records as *const FlightRecord).add(idx);
            slot_ptr.read_volatile()
        };
        *cursor = cursor.wrapping_add(1);
        Some((rec, dropped))
    }
}

impl Default for FlightRecorderPage {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = {
    assert!(size_of::<DomainTelemetry>() == 4096);
    assert!(align_of::<DomainTelemetry>() == 4096);
    assert!(size_of::<FlightRecord>() == 32);
    assert!(align_of::<FlightRecord>() == 32);
    assert!(size_of::<FlightRecorderPage>() == 4096);
    assert!(align_of::<FlightRecorderPage>() == 4096);
};
