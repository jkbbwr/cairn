#![no_std]

//! Native high-level `#![no_std]` Rust standard library for Cairn OS userspace (`cairn-std`).
//!
//! Layered cleanly over [`cairn_abi`] and [`cairn_rt`] with zero heap allocation and
//! zero external dependencies so bare-metal userspace domains (`init`, `ping`, `pong`,
//! `virtio-blk`, etc.) can link and use it directly:
//!
//! - [`app`]: High-level pure-Cairn [`Runtime`], [`ConsoleOut`], [`Clock`], [`App`],
//!   and [`cairn_println!`] / [`cairn_print!`] macros replacing `std` boilerplate.
//! - [`cap`]: Zero-cost phantom-typed capabilities (`Cap<K, const RIGHTS: u32>`) with
//!   compile-time rights attenuation and linear `close(self)`.
//! - [`slab`]: Single-VCore affine [`SlabPool`] and [`SlabLease`] for linear zero-copy
//!   `BufferSlab` slot ownership.
//! - [`channel`]: Typed zero-copy SPSC [`ZeroCopySender`] and [`ZeroCopyReceiver`] with
//!   automatic slot reclamation and anti-duplicate-slot validation.
//! - [`executor`]: Single-VCore, stack-pinned, ring-driven `async/await` [`Executor`],
//!   [`yield_once`], [`join2`], and [`SystemOpFuture`].
//! - [`alloc_heap`]: Opt-in demand-zero [`DemandZeroHeap`] (`GlobalAlloc`) backed by
//!   `OP_ANON_RANGE_ADD` with segregated power-of-two free-lists.
//! - [`tar`]: Zero-dependency POSIX USTAR [`TarArchive`] parser for `initrd.tar` bundles.
//! - [`elf`]: Pure userspace ELF64 `PT_LOAD` validator and strict-W^X domain spawner
//!   ([`parse_elf64`], [`spawn_elf_from_bytes`]).

#[cfg(test)]
extern crate std;

mod alloc_cache;
pub mod alloc_heap;
pub mod app;
pub mod cap;
pub mod channel;
pub mod elf;
pub mod executor;
mod mem_fast;
pub mod slab;
pub mod tar;

pub use cairn_abi;
pub use cairn_rt;

pub use cairn_abi::{
    CapId, Cqe, PAGE_SIZE, RingFull, Sqe, TrustTier, cap_rights, cqe_flags, enter_flags, errno,
    opcode, sqe_flags,
};
pub use cairn_rt::{InflightSlotSet, SlabView, SystemRing, UserBootstrap, ring_enter};

pub use alloc_heap::{
    DemandZeroHeap, MAX_CACHE_CLASS_SIZE, MAX_CACHE_SLOTS, NUM_CACHE_CLASSES,
    set_contention_yield_fn, set_vcore_slot_fn,
};
pub use app::{App, Clock, ConsoleOut, Runtime, write_fmt_console};
pub use cap::{
    BufferSlab, Cap, CapEndpoint, Domain, Doorbell, IommuDomain, MemoryQuota, PciDevice,
    RingEndpoint,
};
pub use channel::{ZeroCopyReceiver, ZeroCopySender};
pub use elf::{
    DEFAULT_LOADER_SCRATCH_VA, ElfSegment, ParsedElf, SpawnConfig, parse_elf64,
    spawn_elf_from_bytes, spawn_elf_from_bytes_with_hook,
};
pub use executor::{Executor, Join2, SystemOpFuture, YieldOnce, join2, yield_once};
pub use slab::{SlabLease, SlabPool};
pub use tar::{TarArchive, TarEntry, TarIter};
