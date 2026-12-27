//! Idiomatic high-level Cairn OS standard library (`cairn::std::*`).
//!
//! Layers cleanly over `cairn-abi`, `cairn-rt`, `cairn-std`, and `cairn-svc` so userspace
//! applications can write safe, concise Rust without touching raw `Sqe`s, `UserBootstrap`,
//! or `unsafe` pointers.

/// Re-exported `alloc` collections and smart pointers.
pub mod alloc {
    pub use ::alloc::boxed::Box;
    pub use ::alloc::collections::VecDeque;
    pub use ::alloc::format;
    pub use ::alloc::string::{String, ToString};
    pub use ::alloc::vec;
    pub use ::alloc::vec::Vec;
}

/// Re-exported `core::fmt`.
pub mod fmt {
    pub use core::fmt::*;
}

/// Multi-VCore synchronization primitives (`Mutex`, `RwLock`, `Condvar`, `OnceLock`) and atomics.
pub mod sync;

/// Hardware-backed CSPRNG (`OP_RANDOM`: `fill_bytes`, `next_u64`).
pub mod random;

/// Phantom-typed capabilities, rights, and escrow grant types.
pub mod cap {
    pub use cairn_abi::{CapId, TrustTier, cap_rights};
    pub use cairn_std::cap::{
        BufferSlab, Cap, CapEndpoint, Domain, Doorbell, IommuDomain, MemoryQuota, PciDevice,
        RingEndpoint,
    };
    pub use cairn_svc::LaunchGrant;
}


/// Buffered and raw console / `cairn.proc.v1` stdout and stdin I/O.
pub mod io;

/// Command-line arguments, launch flags, and pre-staged capability grants (`LaunchBlock`).
pub mod env;

/// Capability-scoped filesystem access (`/ext4/...` and `/boot/...`) over `cairn.proc.v1`.
pub mod fs;

/// Capability-scoped native `cairn-store` object access over `cairn.proc.v1`.
pub mod store;

/// Unified object-store and mounted-filesystem reference resolver (`#id`, `store:<name>`,
/// `/path`, and context-aware bare names via `CAIRN_CWD` and `CAIRN_SCOPE`).
pub mod refs;

/// Monotonic clock, hardware RTC wall-clock, and tickless Ring-0 sleep helpers.
pub mod time;

/// Process lifecycle control and child command spawning (`Command`, `Output`).
pub mod process;

/// True multi-VCore SMP threading (`spawn`, `JoinHandle`, `yield_now`, `available_parallelism`).
pub mod thread;

/// Safe high-level Ring-0 system introspection: kernel log (`kmsg`), live SMP telemetry,
/// hardware IOMMU backend, and PCIe ECAM device enumeration.
pub mod sys;

/// Low-level capability-scoped networking primitives (`Ipv4Addr`, DNS `resolve`, `TcpStream`,
/// `TlsStream`, `TcpListener`, `UdpSocket`) — mirroring Rust's `std::net` with zero PCI or IOMMU
/// authority.
pub mod net;
