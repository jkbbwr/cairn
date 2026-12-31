# Cairn OS Custom Rust Target Specs (`*-unknown-cairn`)

This directory holds Cairn's Tier-1 custom Rust target specifications (`aarch64-unknown-cairn`, `x86_64-unknown-cairn`, and `riscv64gc-unknown-cairn`), baking in:

- `"os": "cairn"` (`#[cfg(target_os = "cairn")]`)
- Mandatory PIE (`relocation-model: "pic"`, `position-independent-executables: true`, `-pie --no-dynamic-linker`)
- Cairn's per-architecture linker scripts (`userspace/linker-<arch>.ld`)
- Sensible 64-bit baseline SIMD/FP features (`+v8a,+neon`, `+sse..+sse4.2`, `+m,+a,+f,+d,+c`)

## Usage (Tier-1: `no_std` + `alloc` via Nightly `-Z build-std`)

```bash
cargo +nightly build \
  -Z build-std=core,alloc \
  -Z json-target-spec \
  --target targets/aarch64-unknown-cairn.json \
  -p cairn-dmesg
```

Stable Rust builds continue to work out-of-the-box using the built-in `*-unknown-none` targets via `just build` / `just check-all`.

## Tier-2: Full Native Rust `std` PAL (`sdk/rust-std/`)

Cairn ships a non-invasive nightly `library/std` PAL overlay in `sdk/rust-std/` backed by `libcairn_c_rt.a` (`OP_FUTEX`, `OP_VCORE_CREATE`, hardware TLS, `OP_RANDOM`, vDSO clock, `cairn.proc.v1` FS/Net/Env/Process/Stdio). Standard Rust crates compile with plain `fn main()` (no `#![no_std]` or `#![no_main]`):

```bash
# 1. Prebuild std rlibs + libcairn_c_rt.a and register `+cairn` in rustup (one-time)
just install-rust-toolchain all

# 2. Build any standard Rust crate with zero `-Z build-std` and zero `RUSTFLAGS` (~0.6s!)
cargo +cairn build --release \
  --manifest-path sdk/rust-std/examples/hexdump-std/Cargo.toml \
  --target targets/aarch64-unknown-cairn.json \
  -Z json-target-spec

# 3. Run it live in Cairn QEMU
just test-app sdk/rust-std/examples/hexdump-std/target/aarch64-unknown-cairn/release/hexdump-std
```
