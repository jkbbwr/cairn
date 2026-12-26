use std::env;
use std::path::PathBuf;

fn main() {
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let direct_boot = env::var_os("CARGO_FEATURE_DIRECT_BOOT").is_some();

    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_DIRECT_BOOT");

    if direct_boot {
        let script = manifest_dir
            .join("linker")
            .join(format!("direct-{arch}.ld"));
        if script.exists() {
            println!("cargo:rerun-if-changed={}", script.display());
            println!("cargo:rustc-link-arg=-T{}", script.display());
            println!("cargo:rustc-link-arg=-z");
            println!("cargo:rustc-link-arg=max-page-size=0x1000");
        }
        return;
    }

    let script = manifest_dir.join("linker").join(format!("{arch}.ld"));

    if script.exists() {
        println!("cargo:rerun-if-changed={}", script.display());
        println!("cargo:rustc-link-arg=-T{}", script.display());
        println!("cargo:rustc-link-arg=-pie");
        println!("cargo:rustc-link-arg=--no-dynamic-linker");
        println!("cargo:rustc-link-arg=-z");
        println!("cargo:rustc-link-arg=max-page-size=0x1000");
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
