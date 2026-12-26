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

## Roadmap to Tier-2 (Full Rust `std` PAL)

All kernel & runtime prerequisites for a `library/std/src/sys/pal/cairn/` port are already in place:
- **Sync / Futex**: `OP_FUTEX` (`WAIT`/`WAKE`) + `cairn::std::sync::{Mutex, RwLock, Condvar, OnceLock}`
- **Entropy**: `OP_RANDOM` (ChaCha20 CSPRNG) for `HashMap` `RandomState`
- **Clock**: `OP_CLOCK_VDSO_MAP` (~2 ns monotonic) + RTC/SNTP wall clock
- **Threads & TLS**: `OP_VCORE_CREATE` + per-VCore `TPIDR_EL0` / `IA32_FS_BASE` / `tp`
- **I/O, FS, Store & Net**: `cairn::std::{io, fs, store, net, env, process}` + `DemandZeroHeap`
