//! Shared build-script helpers for Cairn OS bare-metal PIE userspace binaries.

use std::env;
use std::path::PathBuf;

/// Configures the architecture-specific userspace PIE linker script and linker flags
/// when compiling a Cairn userspace crate for `target_os = "none"`.
pub fn configure_userspace_linker() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_OS");

    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "none" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let script = manifest_dir.join("..").join(format!("linker-{arch}.ld"));
    println!("cargo:rerun-if-changed={}", script.display());
    if script.exists() {
        println!("cargo:rustc-link-arg=-T{}", script.display());
        println!("cargo:rustc-link-arg=-z");
        println!("cargo:rustc-link-arg=max-page-size=0x1000");
        println!("cargo:rustc-link-arg=-pie");
        println!("cargo:rustc-link-arg=--no-dynamic-linker");
        if arch == "aarch64" || arch == "riscv64" {
            // Prebuilt stable-Rust `libcore`/`liballoc` for these targets are compiled with
            // relocation-model=static, placing pointer tables in non-writable input `.rodata.*`
            // sections (zero in `.text`). Our linker scripts route those sections into writable
            // `:data`, and `-z notext` allows `rust-lld` to emit `R_*_RELATIVE` entries for them.
            println!("cargo:rustc-link-arg=-z");
            println!("cargo:rustc-link-arg=notext");
        }
    }
}
