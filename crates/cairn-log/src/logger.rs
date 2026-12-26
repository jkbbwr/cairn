//! Bounded rotating userspace log engine backed by `cairn-store` tag-indexed objects.
//!
//! Each service writes into `#log service=<service> seq=<N>` objects. When appending a
//! formatted line would exceed [`RotationPolicy::max_segment_bytes`], the logger rotates to
//! `seq = N + 1` and prunes the oldest segments so the total retained segments for that
//! service never exceed [`RotationPolicy::max_segments`].

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use cairn_abi::errno;
use cairn_abi::kmsg::{KernelLogPage, kmsg_level, kmsg_subsys};
use cairn_fs::BlockDevice;
use cairn_store::{CairnStore, ObjMeta};

/// Default maximum byte size per rotating log segment (256 KiB).
pub const DEFAULT_MAX_SEGMENT_BYTES: usize = 256 * 1024;

/// Default maximum number of retained segments per service (8 segments = 2 MiB cap).
pub const DEFAULT_MAX_SEGMENTS: usize = 8;

/// Per-service bounded rotation policy enforcing a strict upper bound of
/// `max_segments * max_segment_bytes` bytes on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationPolicy {
    pub max_segment_bytes: usize,
    pub max_segments: usize,
}

impl RotationPolicy {
    /// Creates a new [`RotationPolicy`] with explicit byte and segment bounds.
    pub const fn new(max_segment_bytes: usize, max_segments: usize) -> Self {
        Self {
            max_segment_bytes,
            max_segments,
        }
    }
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            max_segments: DEFAULT_MAX_SEGMENTS,
        }
    }
}

/// Structured userspace log entry metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: u64,
    pub service: String,
    pub timestamp_ns: u64,
    pub level: u8,
    pub text: String,
}

/// Maps a numeric severity level (`cairn_abi::kmsg::kmsg_level::*`) to a short label.
#[inline]
pub const fn level_name(level: u8) -> &'static str {
    match level {
        kmsg_level::INFO => "INFO",
        kmsg_level::WARN => "WARN",
        kmsg_level::ERROR => "ERROR",
        kmsg_level::FAULT => "FAULT",
        _ => "INFO",
    }
}

/// Maps a numeric kernel subsystem tag (`cairn_abi::kmsg::kmsg_subsys::*`) to a short label.
#[inline]
pub const fn subsys_name(subsys: u8) -> &'static str {
    match subsys {
        kmsg_subsys::BOOT => "BOOT",
        kmsg_subsys::HW => "HW",
        kmsg_subsys::SMP => "SMP",
        kmsg_subsys::IOMMU => "IOMMU",
        kmsg_subsys::SCHED => "SCHED",
        kmsg_subsys::FAULT => "FAULT",
        kmsg_subsys::IRQ => "IRQ",
        _ => "KERN",
    }
}

/// Stateless bounded rotating log coordinator operating directly over a [`CairnStore`].
#[derive(Clone, Copy, Debug)]
pub struct RotatingLogger {
    policy: RotationPolicy,
}

impl RotatingLogger {
    /// Creates a [`RotatingLogger`] enforcing `policy`.
    pub const fn new(policy: RotationPolicy) -> Self {
        Self { policy }
    }

    /// Returns the active [`RotationPolicy`].
    #[inline]
    pub const fn policy(&self) -> RotationPolicy {
        self.policy
    }

    /// Formats and appends one log line to the active `#log service=<service> seq=<N>` segment
    /// in `store`, rotating to `seq = N + 1` and pruning the oldest segments when needed so
    /// disk usage for `service` never exceeds `max_segments * max_segment_bytes`.
    ///
    /// Returns the segment sequence number (`seq`) written to.
    pub fn append<B: BlockDevice>(
        &mut self,
        store: &mut CairnStore<B>,
        service: &str,
        level: u8,
        timestamp_ns: u64,
        msg: &str,
    ) -> Result<u64, i64> {
        if service.is_empty()
            || self.policy.max_segments == 0
            || self.policy.max_segment_bytes == 0
        {
            return Err(errno::ERR_INVAL);
        }

        let line = format_bounded_line(timestamp_ns, level, msg, self.policy.max_segment_bytes);
        let line_bytes = line.as_bytes();

        let mut segments = service_segments(store, service);

        let active_seq = match segments.last() {
            Some((latest_seq, latest_meta))
                if !latest_meta.sealed
                    && (latest_meta.size as usize).saturating_add(line_bytes.len())
                        <= self.policy.max_segment_bytes =>
            {
                store.append(latest_meta.id, line_bytes)?;
                *latest_seq
            }
            last => {
                let next_seq = match last {
                    Some((latest_seq, _)) => latest_seq.checked_add(1).ok_or(errno::ERR_OVERFLOW)?,
                    None => 0,
                };
                let seq_str = next_seq.to_string();
                let new_id = store.create(
                    &[("tag", "log"), ("service", service), ("seq", &seq_str)],
                    line_bytes,
                )?;
                let new_meta = store.meta(new_id)?.clone();
                segments.push((next_seq, new_meta));
                next_seq
            }
        };

        if segments.len() > self.policy.max_segments {
            let excess = segments.len() - self.policy.max_segments;
            for (_, old_meta) in segments.iter().take(excess) {
                store.delete(old_meta.id)?;
            }
        }

        Ok(active_seq)
    }

    /// Drains all unread entries from the kernel's lock-free [`KernelLogPage`] starting at
    /// `cursor` into rotating `#log service=kmsg` segments.
    ///
    /// Returns `(entries_ingested, dropped_count)`.
    pub fn ingest_kmsg<B: BlockDevice>(
        &mut self,
        store: &mut CairnStore<B>,
        kmsg: &KernelLogPage,
        cursor: &mut u64,
    ) -> Result<(usize, u64), i64> {
        let mut ingested = 0usize;
        let mut total_dropped = 0u64;

        loop {
            let prev_cursor = *cursor;
            let Some((entry, dropped)) = kmsg.read_next(cursor) else {
                break;
            };

            let formatted = format!(
                "[cpu{} {}] {}",
                entry.cpu_id,
                subsys_name(entry.subsys),
                entry.as_str()
            );

            if let Err(err) = self.append(
                store,
                "kmsg",
                entry.level,
                entry.timestamp_ns,
                &formatted,
            ) {
                *cursor = prev_cursor;
                return Err(err);
            }

            ingested += 1;
            total_dropped = total_dropped.saturating_add(dropped);
        }

        Ok((ingested, total_dropped))
    }

    /// Queries all `#log service=<service>` segments sorted by `seq` and returns up to the
    /// newest `max_lines` log lines in chronological (oldest-to-newest) order.
    pub fn read_service_logs<B: BlockDevice>(
        &self,
        store: &mut CairnStore<B>,
        service: &str,
        max_lines: usize,
    ) -> Result<Vec<String>, i64> {
        if service.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        if max_lines == 0 {
            return Ok(Vec::new());
        }

        let segments = service_segments(store, service);
        if segments.is_empty() {
            return Ok(Vec::new());
        }

        // Read from newest segment backwards until we have enough lines, then reverse chunks
        // to preserve chronological order without scanning older segments unnecessarily.
        let mut chunks: Vec<Vec<String>> = Vec::new();
        let mut collected = 0usize;

        for (_, meta) in segments.iter().rev() {
            let raw = store.read_all(meta.id)?;
            let text = String::from_utf8_lossy(&raw);
            let seg_lines: Vec<String> = text.lines().map(String::from).collect();
            collected = collected.saturating_add(seg_lines.len());
            chunks.push(seg_lines);
            if collected >= max_lines {
                break;
            }
        }

        let mut all_lines = Vec::with_capacity(collected);
        for chunk in chunks.into_iter().rev() {
            all_lines.extend(chunk);
        }

        if all_lines.len() > max_lines {
            let drop_count = all_lines.len() - max_lines;
            all_lines.drain(..drop_count);
        }

        Ok(all_lines)
    }

    /// Returns the number of currently stored rotating segments for `service`.
    pub fn segment_count<B: BlockDevice>(&self, store: &CairnStore<B>, service: &str) -> usize {
        if service.is_empty() {
            return 0;
        }
        service_segments(store, service).len()
    }

    /// Returns total bytes currently stored across all rotating segments for `service`.
    pub fn total_bytes<B: BlockDevice>(&self, store: &CairnStore<B>, service: &str) -> u64 {
        if service.is_empty() {
            return 0;
        }
        service_segments(store, service)
            .iter()
            .map(|(_, m)| m.size)
            .sum()
    }
}

impl Default for RotatingLogger {
    fn default() -> Self {
        Self::new(RotationPolicy::default())
    }
}

/// Lists all `#log service=<service>` objects that carry a valid numeric `seq` tag,
/// sorted ascending by `(seq, obj_id)`.
fn service_segments<B: BlockDevice>(store: &CairnStore<B>, service: &str) -> Vec<(u64, ObjMeta)> {
    let mut segs: Vec<(u64, ObjMeta)> = store
        .query(&[("tag", "log"), ("service", service)])
        .into_iter()
        .filter_map(|meta| {
            let seq = meta
                .tags
                .iter()
                .find(|t| t.key == "seq")
                .and_then(|t| t.val.parse::<u64>().ok())?;
            Some((seq, meta))
        })
        .collect();
    segs.sort_by_key(|(seq, meta)| (*seq, meta.id));
    segs
}

/// Formats `[ts_ms] [LVL] msg\n` while sanitizing embedded newlines and enforcing the
/// per-segment byte cap so no single line can ever exceed `max_segment_bytes`.
fn format_bounded_line(timestamp_ns: u64, level: u8, msg: &str, max_segment_bytes: usize) -> String {
    let ts_ms = timestamp_ns / 1_000_000;
    let trimmed = msg.trim_end_matches(['\r', '\n']);

    let mut clean_msg = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch == '\n' || ch == '\r' {
            clean_msg.push(' ');
        } else {
            clean_msg.push(ch);
        }
    }

    let mut line = format!("[{}] [{}] {}\n", ts_ms, level_name(level), clean_msg);
    if line.len() <= max_segment_bytes {
        return line;
    }

    if max_segment_bytes == 1 {
        return String::from("\n");
    }

    let mut cut = max_segment_bytes - 1;
    while cut > 0 && !line.is_char_boundary(cut) {
        cut -= 1;
    }
    line.truncate(cut);
    line.push('\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use cairn_abi::kmsg::{KMSG_SLOTS, KernelLogEntry};
    use cairn_fs::{BlockReader, SECTOR_SIZE};

    struct MemBlockDev {
        sectors: Vec<[u8; SECTOR_SIZE]>,
    }

    impl MemBlockDev {
        fn new(num_blocks_4k: usize) -> Self {
            Self {
                sectors: vec![[0u8; SECTOR_SIZE]; num_blocks_4k * 8],
            }
        }
    }

    impl BlockReader for MemBlockDev {
        fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
            let idx = lba as usize;
            if idx >= self.sectors.len() {
                return Err(errno::ERR_INVAL);
            }
            buf.copy_from_slice(&self.sectors[idx]);
            Ok(())
        }
    }

    impl BlockDevice for MemBlockDev {
        fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
            let idx = lba as usize;
            if idx >= self.sectors.len() {
                return Err(errno::ERR_INVAL);
            }
            self.sectors[idx].copy_from_slice(buf);
            Ok(())
        }

        fn sector_count(&self) -> u64 {
            self.sectors.len() as u64
        }
    }

    fn make_store() -> CairnStore<MemBlockDev> {
        CairnStore::format(MemBlockDev::new(256)).expect("format CairnStore")
    }

    fn make_kmsg_entry(ts_ns: u64, cpu_id: u32, level: u8, subsys: u8, text: &str) -> KernelLogEntry {
        let mut e = KernelLogEntry::empty();
        e.timestamp_ns = ts_ns;
        e.cpu_id = cpu_id;
        e.level = level;
        e.subsys = subsys;
        let bytes = text.as_bytes();
        let n = bytes.len().min(64);
        e.len = n as u8;
        e.text[..n].copy_from_slice(&bytes[..n]);
        e
    }

    #[test]
    fn bounded_rotation_prunes_oldest_segments_and_caps_disk_usage() {
        let mut store = make_store();
        let policy = RotationPolicy::new(64, 3);
        let mut logger = RotatingLogger::new(policy);

        let max_disk_bytes = (policy.max_segment_bytes * policy.max_segments) as u64;

        for i in 0u64..50 {
            let msg = format!("event-{:02}", i);
            logger
                .append(&mut store, "blk0", kmsg_level::INFO, i * 1_000_000, &msg)
                .expect("append log line");

            assert!(
                logger.segment_count(&store, "blk0") <= policy.max_segments,
                "segment count exceeded cap after line {i}"
            );
            assert!(
                logger.total_bytes(&store, "blk0") <= max_disk_bytes,
                "total bytes exceeded cap after line {i}"
            );
        }

        assert_eq!(logger.segment_count(&store, "blk0"), 3);

        let lines = logger
            .read_service_logs(&mut store, "blk0", 100)
            .expect("read service logs");
        assert!(!lines.is_empty());
        assert!(
            lines.last().unwrap().contains("event-49"),
            "newest line must be preserved: {:?}",
            lines
        );
        assert!(
            !lines.iter().any(|l| l.contains("event-00")),
            "oldest pruned lines must not remain: {:?}",
            lines
        );

        // Verify tail limiting works cleanly in chronological order.
        let tail2 = logger
            .read_service_logs(&mut store, "blk0", 2)
            .expect("read tail 2");
        assert_eq!(tail2.len(), 2);
        assert!(tail2[0].contains("event-48"));
        assert!(tail2[1].contains("event-49"));
    }

    #[test]
    fn kmsg_ingestion_tracks_cursor_and_dropped_records() {
        let mut store = make_store();
        let mut logger = RotatingLogger::new(RotationPolicy::new(4096, 4));
        let kmsg = KernelLogPage::new();
        let mut cursor = 0u64;

        // Push 10 initial entries and ingest with zero drops.
        for i in 0u64..10 {
            kmsg.push(make_kmsg_entry(
                (i + 1) * 1_000_000,
                0,
                kmsg_level::INFO,
                kmsg_subsys::BOOT,
                &format!("boot-msg-{i}"),
            ));
        }

        let (ingested1, dropped1) = logger
            .ingest_kmsg(&mut store, &kmsg, &mut cursor)
            .expect("first kmsg ingest");
        assert_eq!(ingested1, 10);
        assert_eq!(dropped1, 0);
        assert_eq!(cursor, 10);

        // Re-ingesting with no new kernel entries is a clean no-op.
        let (ingested_empty, dropped_empty) = logger
            .ingest_kmsg(&mut store, &kmsg, &mut cursor)
            .expect("empty kmsg ingest");
        assert_eq!(ingested_empty, 0);
        assert_eq!(dropped_empty, 0);

        // Overflow the 48-slot ring by pushing 60 new entries before draining.
        let overflow_count = (KMSG_SLOTS as u64) + 12;
        for i in 0..overflow_count {
            kmsg.push(make_kmsg_entry(
                (100 + i) * 1_000_000,
                (i % 4) as u32,
                kmsg_level::WARN,
                kmsg_subsys::SMP,
                &format!("burst-{i}"),
            ));
        }

        let (ingested2, dropped2) = logger
            .ingest_kmsg(&mut store, &kmsg, &mut cursor)
            .expect("overflow kmsg ingest");
        assert_eq!(ingested2, KMSG_SLOTS);
        assert_eq!(dropped2, 12);
        assert_eq!(cursor, 10 + overflow_count);

        let logs = logger
            .read_service_logs(&mut store, "kmsg", 100)
            .expect("read kmsg logs");
        assert_eq!(logs.len(), 10 + KMSG_SLOTS);
        assert!(logs.first().unwrap().contains("boot-msg-0"));
        assert!(logs.last().unwrap().contains("burst-59"));
    }

    #[test]
    fn multi_service_isolation() {
        let mut store = make_store();
        let mut logger = RotatingLogger::new(RotationPolicy::new(64, 2));

        // Write a few lines to net0 first.
        logger
            .append(&mut store, "net0", kmsg_level::INFO, 10_000_000, "link up")
            .expect("net0 line 1");
        logger
            .append(&mut store, "net0", kmsg_level::INFO, 20_000_000, "dhcp ok")
            .expect("net0 line 2");

        let net0_before = logger
            .read_service_logs(&mut store, "net0", 10)
            .expect("read net0 before");
        assert_eq!(net0_before.len(), 2);

        // Heavily churn and rotate blk0 across many segments.
        for i in 0u64..40 {
            logger
                .append(
                    &mut store,
                    "blk0",
                    kmsg_level::ERROR,
                    (100 + i) * 1_000_000,
                    &format!("blk-io-{:02}", i),
                )
                .expect("blk0 append");
        }

        assert_eq!(logger.segment_count(&store, "blk0"), 2);
        assert_eq!(logger.segment_count(&store, "net0"), 1);

        // net0 logs must be completely untouched by blk0 rotations/pruning.
        let net0_after = logger
            .read_service_logs(&mut store, "net0", 10)
            .expect("read net0 after");
        assert_eq!(net0_before, net0_after);
        assert!(net0_after[0].contains("link up"));
        assert!(net0_after[1].contains("dhcp ok"));

        let blk0_logs = logger
            .read_service_logs(&mut store, "blk0", 10)
            .expect("read blk0");
        assert!(blk0_logs.last().unwrap().contains("blk-io-39"));
        assert!(!blk0_logs.iter().any(|l| l.contains("link up")));
    }

    #[test]
    fn oversized_line_is_truncated_on_utf8_boundary_within_segment_cap() {
        let mut store = make_store();
        let mut logger = RotatingLogger::new(RotationPolicy::new(32, 2));

        logger
            .append(
                &mut store,
                "tty0",
                kmsg_level::INFO,
                5_000_000,
                "abcdefghijklmnopqrstuvwxyz-éééééééééé",
            )
            .expect("append oversized line");

        assert_eq!(logger.segment_count(&store, "tty0"), 1);
        assert!(logger.total_bytes(&store, "tty0") <= 32);

        let lines = logger
            .read_service_logs(&mut store, "tty0", 5)
            .expect("read tty0");
        assert_eq!(lines.len(), 1);
    }
}
