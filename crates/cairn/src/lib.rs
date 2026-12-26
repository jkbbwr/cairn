#![no_std]

//! Unified Cairn OS Rust SDK (`cairn`).
//!
//! Single-dependency umbrella crate providing `#[cairn::main]`, `cairn::std::*`,
//! `cairn::prelude::*`, and `print!`/`println!` macros over Cairn's native asynchronous
//! io_uring-style ABI — with zero POSIX emulation required.
//!
//! ```ignore
//! #![no_std]
//! #![no_main]
//!
//! use cairn::prelude::*;
//! use cairn::std::{env, fs};
//!
//! #[cairn::main]
//! fn main() -> Result<()> {
//!     println!("Args: {:?}", env::args());
//!     if let Ok(text) = fs::read_to_string("/boot/README.TXT") {
//!         println!("{text}");
//!     }
//!     Ok(())
//! }
//! ```

extern crate alloc;

pub mod error;
#[doc(hidden)]
pub mod rt;
pub mod std_mod;

/// Idiomatic high-level Cairn standard library (`cairn::std::{io, env, fs, store, sys, time, process, cap, alloc}`).
pub use std_mod as std;

/// Attribute macro marking a Cairn OS userspace application entry point (`#[cairn::main]`).
pub use cairn_macros::main;

/// Hidden runtime entry/panic hooks used by `#[cairn::main]`.
#[doc(hidden)]
pub use rt as __rt;

pub use cairn_abi as abi;
pub use cairn_std as lowlevel;
pub use cairn_std::DemandZeroHeap;
pub use cairn_svc as svc;

pub use error::{Error, ExitCode, Result, Termination, errno_name};

/// Print formatted text to Cairn's buffered stdout without a trailing newline.
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        $crate::std::io::write_fmt(::core::format_args!($($arg)*));
    }};
}

/// Print formatted text to Cairn's buffered stdout followed by `\r\n` (serial-safe newline).
#[macro_export]
macro_rules! println {
    () => {{
        $crate::std::io::write_str("\r\n");
    }};
    ($($arg:tt)*) => {{
        $crate::std::io::write_fmt(::core::format_args!($($arg)*));
        $crate::std::io::write_str("\r\n");
    }};
}

/// Print formatted error text without a trailing newline (currently routed to active stdout).
#[macro_export]
macro_rules! eprint {
    ($($arg:tt)*) => {{
        $crate::std::io::write_fmt(::core::format_args!($($arg)*));
    }};
}

/// Print formatted error text followed by `\r\n`.
#[macro_export]
macro_rules! eprintln {
    () => {{
        $crate::std::io::write_str("\r\n");
    }};
    ($($arg:tt)*) => {{
        $crate::std::io::write_fmt(::core::format_args!($($arg)*));
        $crate::std::io::write_str("\r\n");
    }};
}

/// Common imports for Cairn OS applications (`use cairn::prelude::*;`).
pub mod prelude {
    pub use crate::error::{Error, ExitCode, Result, Termination, errno_name};
    pub use crate::std::alloc::{Box, String, ToString, Vec, VecDeque, format, vec};
    pub use crate::std::cap::{CapId, LaunchGrant, TrustTier, cap_rights};
    pub use crate::{eprint, eprintln, print, println};
}

#[cfg(test)]
mod tests {
    use crate::error::{Error, ExitCode, Termination, errno_name};
    use crate::std::fs::cap_utf8_slice;
    use crate::std::io::{parse_cpr_response, to_crlf};
    use crate::std::sys::{iommu_kind_name, kmsg_subsys_name, parse_kmsg_subsys, pci_class_short};
    use cairn_abi::{errno, iommu_kind, kmsg_subsys};

    #[test]
    fn error_and_termination_exit_codes() {
        assert_eq!(().report(), ExitCode::SUCCESS);
        assert_eq!(0i32.report(), ExitCode(0));
        assert_eq!(2u32.report(), ExitCode(2));
        assert_eq!(ExitCode::FAILURE.report(), ExitCode(1));

        let err = Error::from(errno::ERR_PERM);
        assert_eq!(err.errno(), Some(errno::ERR_PERM));
        assert_eq!(err.status_code(), 1);
        assert_eq!(errno_name(errno::ERR_PERM), "ERR_PERM");
        assert_eq!(alloc::format!("{err}"), "ERR_PERM (-2)");

        let exit_err = Error::exit_code(42);
        assert_eq!(exit_err.status_code(), 42);
        assert_eq!(
            core::result::Result::<(), Error>::Err(exit_err).report(),
            ExitCode(42)
        );
    }

    #[test]
    fn to_crlf_and_utf8_capping_preserve_boundaries() {
        assert_eq!(to_crlf("a\nb\r\nc\n"), "a\r\nb\r\nc\r\n");
        assert_eq!(parse_cpr_response(b"42;132"), Some((42, 132)));
        assert_eq!(parse_cpr_response(b"0;80"), None);
        assert_eq!(parse_cpr_response(b"invalid"), None);

        // Multi-byte UTF-8 character ("€" is 3 bytes: E2 82 AC).
        let text = "ab€cd";
        let (capped_slice, was_capped) = cap_utf8_slice(text.as_bytes(), 4);
        assert!(was_capped);
        assert_eq!(core::str::from_utf8(capped_slice).unwrap(), "ab");

        let (full, was_capped) = cap_utf8_slice(text.as_bytes(), 16);
        assert!(!was_capped);
        assert_eq!(full, text.as_bytes());
    }

    #[test]
    fn sys_label_helpers_match_abi_constants() {
        assert_eq!(kmsg_subsys_name(kmsg_subsys::IOMMU), "IOMMU");
        assert_eq!(parse_kmsg_subsys("iommu"), Some(kmsg_subsys::IOMMU));
        assert_eq!(parse_kmsg_subsys("nope"), None);
        assert_eq!(iommu_kind_name(iommu_kind::ARM_SMMUV3), "ARM SMMUv3");
        assert_eq!(iommu_kind_name(iommu_kind::INTEL_VTD), "Intel VT-d");
        assert_eq!(iommu_kind_name(iommu_kind::RISCV_IOMMU), "RISC-V IOMMU");
        assert_eq!(pci_class_short(0x01, 0x08), "NVMe");
        assert_eq!(pci_class_short(0x02, 0x00), "Eth");
        assert_eq!(pci_class_short(0x08, 0x06), "IOMMU");
    }
}
