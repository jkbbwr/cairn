#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

//! Cairn OS capability-gated system power-off utility (`shutdown`).
//!
//! Requires the `sys` capability (`TrustTier::System` + `SYS_INSPECT`). From an
//! unprivileged shell, run `vouch shutdown` to request a one-shot SAK approval.

use cairn::prelude::*;
use cairn::std::{env, sys};

const USAGE: &str = "\
usage: shutdown [exit_code]

Cleanly stop services and power off Cairn OS (requires `sys` capability).
From a normal shell, run: vouch shutdown [exit_code]";

#[cfg(not(test))]
#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    let mut exit_code: u32 = 0;

    for arg in &args {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            s => match s.parse::<u32>() {
                Ok(n) => exit_code = n,
                Err(_) => {
                    println!("shutdown: invalid exit code '{s}'");
                    println!("{USAGE}");
                    return Err(Error::Errno(cairn::abi::errno::ERR_INVAL));
                }
            },
        }
    }

    sys::shutdown(exit_code)
}
