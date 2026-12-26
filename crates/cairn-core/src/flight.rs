//! Flight recorder tracer cursor and emission helpers (§9).
//!
//! Wraps [`cairn_abi::FlightRecorderPage`] and [`cairn_abi::FlightRecord`] so
//! kernel producers can emit 32-byte telemetry tuples without ever stalling and
//! asynchronous tracers can maintain independent read cursors with exact
//! dropped-record accounting.

use cairn_abi::{FlightRecord, FlightRecorderPage};

/// Private consumer cursor for draining a lock-free overwriting [`FlightRecorderPage`].
///
/// Multiple tracers may hold independent [`FlightCursor`] instances against the
/// same page and drain at different speeds without interfering with each other
/// or with the kernel producer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlightCursor {
    next_seq: u64,
    total_dropped: u64,
}

impl FlightCursor {
    /// Creates a new cursor positioned at sequence `0`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            next_seq: 0,
            total_dropped: 0,
        }
    }

    /// Drains all currently available records from `page`, invoking `f` for each
    /// record in sequence order.
    ///
    /// Returns `(records_read, newly_dropped)` where `newly_dropped` is the exact
    /// number of overwritten records skipped during this drain call.
    pub fn drain(
        &mut self,
        page: &FlightRecorderPage,
        mut f: impl FnMut(FlightRecord),
    ) -> (usize, u64) {
        let mut records_read = 0usize;
        let mut newly_dropped = 0u64;

        while let Some((rec, dropped)) = page.read_next(&mut self.next_seq) {
            newly_dropped = newly_dropped.saturating_add(dropped);
            f(rec);
            records_read += 1;
        }

        self.total_dropped = self.total_dropped.saturating_add(newly_dropped);
        (records_read, newly_dropped)
    }

    /// Cumulative number of records lost to ring wrap-around across all drains.
    #[inline]
    pub const fn total_dropped(&self) -> u64 {
        self.total_dropped
    }

    /// Next monotonic sequence number this cursor will read.
    #[inline]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }
}

/// Emits a single compact 32-byte event record into `page` without stalling.
///
/// `domain_id` is stored truncated to the 16-bit `FlightRecord::domain_id` field.
#[inline]
pub fn emit_flight(
    page: &FlightRecorderPage,
    timestamp_ns: u64,
    event_kind: u16,
    domain_id: u32,
    aux32: u32,
    arg0: u64,
    arg1: u64,
) {
    page.record(FlightRecord {
        timestamp_ns,
        event_kind,
        domain_id: domain_id as u16,
        aux32,
        arg0,
        arg1,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use cairn_abi::{FLIGHT_RECORDER_SLOTS, flight_event};

    #[test]
    fn normal_write_and_drain() {
        let page = FlightRecorderPage::new();
        let mut cursor = FlightCursor::new();
        assert_eq!(cursor.next_seq(), 0);
        assert_eq!(cursor.total_dropped(), 0);

        emit_flight(&page, 1_000, flight_event::RING_ENTER, 3, 0x10, 100, 200);
        emit_flight(&page, 2_000, flight_event::SQE_EXEC, 3, 0x11, 300, 400);
        emit_flight(&page, 3_000, flight_event::IOMMU_OP, 3, 0x12, 500, 600);

        let mut drained = Vec::new();
        let (read, dropped) = cursor.drain(&page, |rec| drained.push(rec));

        assert_eq!(read, 3);
        assert_eq!(dropped, 0);
        assert_eq!(cursor.next_seq(), 3);
        assert_eq!(cursor.total_dropped(), 0);
        assert_eq!(drained.len(), 3);
        assert_eq!(drained[0].timestamp_ns, 1_000);
        assert_eq!(drained[0].event_kind, flight_event::RING_ENTER);
        assert_eq!(drained[0].domain_id, 3);
        assert_eq!(drained[0].aux32, 0x10);
        assert_eq!(drained[0].arg0, 100);
        assert_eq!(drained[0].arg1, 200);
        assert_eq!(drained[2].event_kind, flight_event::IOMMU_OP);

        // Draining again with no new writes yields (0, 0).
        let (read2, dropped2) = cursor.drain(&page, |rec| drained.push(rec));
        assert_eq!((read2, dropped2), (0, 0));
        assert_eq!(cursor.next_seq(), 3);
    }

    #[test]
    fn wrap_around_reports_exact_dropped_count_without_stalling() {
        let page = FlightRecorderPage::new();
        let mut cursor = FlightCursor::new();

        // Emit 200 records (> FLIGHT_RECORDER_SLOTS = 126) without draining.
        let total_written = 200u64;
        for i in 0..total_written {
            emit_flight(&page, i * 10, flight_event::SQE_EXEC, 7, i as u32, i, i * 2);
        }

        let mut drained = Vec::new();
        let (read, dropped) = cursor.drain(&page, |rec| drained.push(rec));

        let expected_dropped = total_written - FLIGHT_RECORDER_SLOTS as u64;
        assert_eq!(read, FLIGHT_RECORDER_SLOTS);
        assert_eq!(dropped, expected_dropped);
        assert_eq!(cursor.total_dropped(), expected_dropped);
        assert_eq!(cursor.next_seq(), total_written);
        assert_eq!(drained.len(), FLIGHT_RECORDER_SLOTS);

        // Verify the exact surviving tail [expected_dropped .. total_written).
        for (offset, rec) in drained.iter().enumerate() {
            let seq = expected_dropped + offset as u64;
            assert_eq!(rec.timestamp_ns, seq * 10);
            assert_eq!(rec.arg0, seq);
            assert_eq!(rec.arg1, seq * 2);
        }

        // Wrap a second time by emitting 150 more records and confirm cumulative totals.
        for i in total_written..(total_written + 150) {
            emit_flight(&page, i * 10, flight_event::DEADLOCK, 7, i as u32, i, 0);
        }
        let mut drained2 = Vec::new();
        let (read2, dropped2) = cursor.drain(&page, |rec| drained2.push(rec));
        let expected_dropped2 = 150 - FLIGHT_RECORDER_SLOTS as u64;
        assert_eq!(read2, FLIGHT_RECORDER_SLOTS);
        assert_eq!(dropped2, expected_dropped2);
        assert_eq!(cursor.total_dropped(), expected_dropped + expected_dropped2);
        assert_eq!(cursor.next_seq(), total_written + 150);
    }

    #[test]
    fn multiple_independent_cursors_at_different_speeds() {
        let page = FlightRecorderPage::new();
        let mut fast = FlightCursor::new();
        let mut slow = FlightCursor::new();

        let mut fast_records = Vec::new();
        let mut slow_records = Vec::new();

        // Emit 250 records in chunks of 50; fast drains every chunk, slow only drains at the end.
        for chunk in 0..5u64 {
            for j in 0..50u64 {
                let seq = chunk * 50 + j;
                emit_flight(&page, seq, flight_event::FAULT_INLINE, 2, seq as u32, seq, 0);
            }
            let (read, dropped) = fast.drain(&page, |rec| fast_records.push(rec));
            assert_eq!(read, 50);
            assert_eq!(dropped, 0);
        }

        assert_eq!(fast.next_seq(), 250);
        assert_eq!(fast.total_dropped(), 0);
        assert_eq!(fast_records.len(), 250);
        assert_eq!(fast_records[0].arg0, 0);
        assert_eq!(fast_records[249].arg0, 249);

        // Slow cursor wakes up after all 250 records and sees exact drop count.
        let (slow_read, slow_dropped) = slow.drain(&page, |rec| slow_records.push(rec));
        assert_eq!(slow_read, FLIGHT_RECORDER_SLOTS);
        assert_eq!(slow_dropped, 250 - FLIGHT_RECORDER_SLOTS as u64);
        assert_eq!(slow.total_dropped(), 250 - FLIGHT_RECORDER_SLOTS as u64);
        assert_eq!(slow.next_seq(), 250);
        assert_eq!(slow_records[0].arg0, 250 - FLIGHT_RECORDER_SLOTS as u64);
        assert_eq!(slow_records[FLIGHT_RECORDER_SLOTS - 1].arg0, 249);
    }
}
