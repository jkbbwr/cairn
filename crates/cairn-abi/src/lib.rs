#![no_std]

#[cfg(any(feature = "alloc", test))]
extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod bitmap;
pub mod error;
pub mod kmsg;
pub mod opcodes;
pub mod ring;
pub mod telemetry;
pub mod vdso;

pub use bitmap::ActiveBitmap;
pub use error::{
    ERROR_DETAIL_HDR_LEN, ERROR_DETAIL_MAGIC, ERROR_DETAIL_MAX_DEPTH, ERROR_DETAIL_VERSION,
    ErrorKind, ErrorSubsys,
};
#[cfg(any(feature = "alloc", test))]
pub use error::{ErrorDetail, format_rights_bits};
pub use kmsg::{
    CpuTelemetry, KMSG_SLOTS, KernelLogEntry, KernelLogPage, MAX_TELEMETRY_CPUS,
    SystemTelemetryPage, cpu_role, kmsg_level, kmsg_subsys,
};
pub use opcodes::*;
pub use ring::{ConsumerControl, Cqe, ProducerControl, RingConsumer, RingFull, RingProducer, Sqe};
pub use telemetry::{
    DomainTelemetry, FLIGHT_RECORDER_SLOTS, FlightRecord, FlightRecorderPage, flight_event,
};
pub use vdso::{CLOCK_VDSO_FLAG_DIRECT_COUNTER, CLOCK_VDSO_MAGIC, ClockVdsoPage, hwcap};

/// Fixed hardware page size used for asymmetric control pages, ActiveBitmap, and BufferSlabs.
pub const PAGE_SIZE: usize = 4096;

/// Single-trap `ring_enter` flags.
pub mod enter_flags {
    /// Drain/kick the System SQ on entry.
    pub const SUBMIT: u64 = 1 << 0;
    /// Park the calling VCore until `min_complete` CQEs are available or `deadline_ns` expires.
    pub const WAIT: u64 = 1 << 1;
    /// Declare a DAG-checked downstream wait intent (`park_wait`).
    pub const PARK_WAIT: u64 = 1 << 2;
    /// Voluntary yield of the remaining time slice without waiting on completions.
    pub const YIELD: u64 = 1 << 3;
}
