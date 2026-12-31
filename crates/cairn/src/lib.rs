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
#[cfg(test)]
extern crate std as host_std;

pub mod async_mod;
pub mod error;
pub mod gui;
pub mod ipc;
pub mod lifecycle;
pub mod perm;
#[cfg(not(target_os = "none"))]
pub mod mock;
#[doc(hidden)]
pub mod rt;
pub mod std_mod;

/// Native `#![no_std]` async task runtime (`cairn::task::{block_on, spawn, yield_now, ...}`).
pub use async_mod as task;

/// Idiomatic high-level Cairn standard library (`cairn::std::{io, env, fs, store, net, sys, time, process, thread, cap, alloc}`).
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

pub use error::{
    CairnError, Error, ErrorDetail, ErrorKind, ErrorSubsys, ExitCode, Result, Termination,
    errno_name,
};
pub use std_mod::env::{EnvValue, FromEnv};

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
    pub use crate::error::{
        CairnError, Error, ErrorDetail, ErrorKind, ErrorSubsys, ExitCode, Result, Termination,
        errno_name,
    };
    pub use crate::lifecycle::{LifecycleEvent, LifecycleState};
    pub use crate::std::alloc::{Box, String, ToString, Vec, VecDeque, format, vec};
    pub use crate::std::cap::{CapId, LaunchGrant, TrustTier, cap_rights};
    pub use crate::std::env::{EnvValue, FromEnv};
    pub use crate::{eprint, eprintln, join, print, println, select};
}

#[cfg(test)]
mod tests {
    use crate::{EnvValue, FromEnv};
    use crate::error::{Error, ExitCode, Termination, errno_name};
    use crate::std::env;
    use crate::std::fs::cap_utf8_slice;
    use crate::std::io::{parse_cpr_response, to_crlf};
    use crate::std::sys::{iommu_kind_name, kmsg_subsys_name, parse_kmsg_subsys, pci_class_short};
    use cairn_abi::{CapId, errno, iommu_kind, kmsg_subsys};
    use cairn_svc::proc::{
        LaunchProp, LaunchPropValue, LaunchView, encode_launch_block_with_props,
    };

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

        // Structured CairnError / ErrorDetail integration into cairn::Error.
        let detail = crate::ErrorDetail::new(
            crate::ErrorSubsys::Audio,
            crate::ErrorKind::CapMissingRight,
            errno::ERR_PERM,
            "capture denied on PLAY-only channel",
        )
        .with_subject("mic0")
        .with_rights(1 << 1, 1 << 0)
        .with_hint("attach with audio_rights::CAPTURE");
        let structured = Error::from(crate::CairnError::new(detail.clone()));
        assert_eq!(structured.errno(), Some(errno::ERR_PERM));
        assert_eq!(structured.detail(), Some(&detail));
        let rendered = alloc::format!("{structured}");
        assert!(rendered.contains("[audio] missing capability right: capture denied on PLAY-only channel (mic0)"));
        assert!(rendered.contains("rights: missing CAPTURE (held: PLAY)"));
        assert!(rendered.contains("hint: attach with audio_rights::CAPTURE"));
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

    #[test]
    fn env_value_accessors_display_and_launch_conversion() {
        let s = EnvValue::Str(alloc::string::String::from("dark"));
        assert_eq!(s.as_str(), Some("dark"));
        assert_eq!(s.as_int(), None);
        assert_eq!(s.as_bool(), None);
        assert_eq!(s.as_cap(), None);
        assert_eq!(alloc::format!("{s}"), "dark");

        let i = EnvValue::Int(-42);
        assert_eq!(i.as_str(), None);
        assert_eq!(i.as_int(), Some(-42));
        assert_eq!(i.as_bool(), None);
        assert_eq!(i.as_cap(), None);
        assert_eq!(alloc::format!("{i}"), "-42");

        let b = EnvValue::Bool(true);
        assert_eq!(b.as_bool(), Some(true));
        assert_eq!(b.as_int(), None);
        assert_eq!(alloc::format!("{b}"), "true");

        let c = EnvValue::Cap(CapId(17));
        assert_eq!(c.as_cap(), Some(CapId(17)));
        assert_eq!(c.as_str(), None);
        assert_eq!(alloc::format!("{c}"), "@17");

        // Round-trip from encoded LaunchBlock properties into EnvValue.
        let mut buf = [0u8; 4096];
        encode_launch_block_with_props(
            &mut buf,
            0,
            &["demo"],
            &[],
            &[
                LaunchProp {
                    key: "THEME",
                    value: LaunchPropValue::Str("dark"),
                },
                LaunchProp {
                    key: "TABSTOP",
                    value: LaunchPropValue::Int(-42),
                },
                LaunchProp {
                    key: "COLOR",
                    value: LaunchPropValue::Bool(true),
                },
                LaunchProp {
                    key: "BROKER",
                    value: LaunchPropValue::Cap(CapId(17)),
                },
            ],
        )
        .expect("encode launch block with props");

        let view = LaunchView::parse(&buf).expect("parse launch block");
        assert_eq!(EnvValue::from(view.prop_by_key("THEME").unwrap()), s);
        assert_eq!(EnvValue::from(view.prop_by_key("TABSTOP").unwrap()), i);
        assert_eq!(EnvValue::from(view.prop_by_key("COLOR").unwrap()), b);
        assert_eq!(EnvValue::from(view.prop_by_key("BROKER").unwrap()), c);

        // Generic `FromEnv` conversions (including string parsing and bounds checks).
        assert_eq!(alloc::string::String::from_env(&s).as_deref(), Some("dark"));
        assert_eq!(i64::from_env(&i), Some(-42));
        assert_eq!(i32::from_env(&i), Some(-42));
        assert_eq!(u64::from_env(&i), None); // negative -> None for unsigned
        assert_eq!(usize::from_env(&EnvValue::from("128")), Some(128));
        assert_eq!(u64::from_env(&EnvValue::from(u64::MAX)), Some(u64::MAX));
        assert_eq!(bool::from_env(&b), Some(true));
        assert_eq!(bool::from_env(&EnvValue::from("0")), Some(false));
        assert_eq!(CapId::from_env(&c), Some(CapId(17)));
        assert_eq!(EnvValue::from_env(&i), Some(i.clone()));
        assert_eq!(EnvValue::from(4), EnvValue::Int(4));

        // Without an initialized Cairn runtime, generic env accessors return empty/None safely.
        assert!(env::vars().is_empty());
        assert_eq!(env::var::<alloc::string::String>("THEME"), None);
        assert_eq!(env::var::<i64>("TABSTOP"), None);
        assert_eq!(env::var::<bool>("COLOR"), None);
        assert_eq!(env::var::<CapId>("BROKER"), None);
        assert_eq!(env::var_or("TABSTOP", 4usize), 4);
        assert!(!env::remove_var("THEME"));
    }
}
