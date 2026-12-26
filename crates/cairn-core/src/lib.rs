//! Architecture-independent core microkernel subsystems for Cairn OS (`#![no_std]` + `alloc`).

#![no_std]

extern crate alloc;

pub mod cdt;
pub mod cspace;
pub mod escrow;
pub mod qsbr;
pub mod quota;
pub mod slab;
