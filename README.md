# Cairn OS

**Cairn OS** is a capability-based, asynchronous SPSC ring-buffer microkernel operating system written in `#![no_std]` Rust across **AArch64**, **x86_64**, and **RISC-V 64**.

There are no global PIDs, no ambient `root` user, no global `/` VFS in Ring-0, and no 400-syscall POSIX surface. Every userspace program runs inside an isolated **Domain** (mandatory PIE + ASLR, strict W^X, bounded `MemoryQuota`, immutable `TrustTier`), communicating with the kernel and peer services over lock-free asymmetric **SPSC rings** and zero-copy **Buffer Slabs**.

---

## Architecture Highlights

- **3-Architecture Capability Microkernel (`aarch64`, `x86_64`, `riscv64`)**
  - Boots via UEFI/Limine on all 3 architectures **plus** direct `-kernel` boot (ARM64 `booti` `Image` & RISC-V OpenSBI, zero EDK2/Limine overhead).
  - 2-level CSpace, Capability Derivation Tree (CDT) with cascading revocation and QSBR reclamation, mandatory PIE/ASLR (`-C relocation-model=pic`), strict W^X dual-aliasing enforcement, 128-byte cache-line padded SMP structures, and hardware-seeded ChaCha20 CSPRNG (`OP_RANDOM`).
- **Asynchronous SPSC Rings & Zero-Copy Observability**
  - Single `ring_enter` trap (`svc #0` / `syscall` / `ecall`), Dekker memory-barrier wakeups, coalesced `ActiveBitmap` dispatch, and shared `BufferSlab` leases.
  - Lock-free read-only `ClockVdsoPage` (~2 ns monotonic clock in userland), `SystemTelemetryPage`, `FlightRecorderPage`, and live `OP_RING_TAP` interposition.
- **Hardware IOMMU & Isolated `*-svc` Userspace Services**
  - Native hardware DMA isolation via **ARM SMMUv3**, **Intel VT-d**, and **RISC-V IOMMU**.
  - Out-of-process services declared in [`userspace/boot.tree`](userspace/boot.tree): `broker-svc` (`cairn.broker.v1`), `tty-svc`, `blk-svc` (VirtIO-Blk + NVMe 1.4), `store-svc` (pathless CoW `cairn-store` with CRC32C & O(1) snapshots + RW `ext4` interop), `net-svc` (VirtIO-Net + TCP/UDP/HTTP + TLS 1.3 with strict X.509 verification), and `fb-svc` (VirtIO-GPU + VirtIO-Input).
  - Least-privilege interactive shell (`sh` at `TrustTier::User`) with a kernel-protected **`Ctrl+]` Secure Attention Key (SAK)** Admin Console (`TrustTier::System`).
- **L0 / L1 / L2 Compatibility Pyramid**
  - **L0 (Native Cairn)**: Rust (`cairn` umbrella crate + `#[cairn::main]` + host `cairn::mock::with_mock_runtime`), C11 (`include/cairn_app.h`), C++20 (`include/cairn.hpp`), and Zig (`sdk/zig/build.zig`).
  - **L1 (Freestanding C11 / POSIX)**: `sdk/cairn-libc` + `cairn-posix` running portable C workloads including **MicroPython** completely in userland.
  - **L2 (Linux ELF Sandbox)**: `linux-emu` executing unmodified static Linux/musl ELF binaries inside an `TrustTier::Untrusted` capability sandbox via `OP_SYSCALL_TRAP_REGISTER`.
- **Live Framebuffer Desktop (`fb-svc` + `term`)**
  - Unspoofable 32px top status bar (`[CAIRN]` badge, clickable workspaces `[1][2][3]`, color-coded `TrustTier` pills, live CPU/RAM meters, vDSO clock, `[SAK]` shield), toggleable `F12`/`Alt+D` live telemetry drawer, Porter-Duff alpha + multi-rect damage tracking, crisp 8×16 Unicode font, and a full VT100/ANSI graphical terminal (`term`).
- **Real Apple Silicon HVF Benchmark Highlights (`just bench`)**
  - Runs the exact same C11/Rust workloads side-by-side across **Host Native**, **Cairn L0**, **Cairn L1**, and **Cairn L2** under `-accel hvf -cpu host` with **100% algorithmic checksum identity**:
    - `clock_syscall_10k`: **~2 ns** (L0) / **~5 ns** (L1) via read-only `ClockVdsoPage`
    - `sha256_4mib`: **~2,239 MiB/s** (12.2× speedup via runtime-dispatched ARMv8 Crypto)
    - `aes256_gcm_4mib`: **~927 MiB/s** (18.2× speedup via runtime-dispatched ARMv8 AES/PMULL)

---

## Prerequisites

- **Rust (stable)** with bare-metal targets and LLVM tools:
  ```bash
  rustup target add aarch64-unknown-none x86_64-unknown-none riscv64gc-unknown-none-elf
  rustup component add llvm-tools
  ```
- **QEMU** (`qemu-system-aarch64`, `qemu-system-x86_64`, `qemu-system-riscv64`) + EDK2 UEFI firmware (bundled with Homebrew `qemu` on macOS; `ovmf`, `qemu-efi-aarch64`, `opensbi`, `qemu-efi-riscv64` on Linux).
- **Zig (`0.16+`)** for C11/C++20/Zig SDK builds, `cairn-libc`, MicroPython, and static Linux guest binaries.
- **`just`** (recommended command runner) and **Python 3**.

---

## Quick Start (`just`)

```bash
# List all developer workflow commands
just

# Boot interactive Cairn shell (-smp 6, -m 4G, Apple Silicon HVF on arm64 macOS)
just shell                   # default: aarch64 (or: just shell x86_64 | riscv64)

# Boot live graphical desktop (fb-svc compositor + VT100 term)
just gui                     # default: aarch64

# Run apples-to-apples Host vs Cairn L0/L1/L2 benchmarks (HVF on Apple Silicon)
just bench
```

### Fast Inner Dev Loop & Tooling

| Command | Purpose |
| :--- | :--- |
| `just run-app <pkg_or_elf> [args...]` | ~1s inner dev loop: builds ONLY that single crate (or uses a prebuilt `.elf`) and direct-boots via HVF/TCG |
| `just test-app <pkg_or_elf> [expect]` | Smoke-tests a single app via `run-app.sh` and asserts clean exit + optional output substring |
| `just new-app <name> [--lang rust\|c\|cpp\|zig]` | Scaffolds a new L0 app in `userspace/<name>` (Rust) or `apps/<name>` (C/C++/Zig) |
| `just push <file> <ext4\|store>/<dest> [port]` | Side-loads a local file into a running VM via `httpd --allow-upload` |
| `just debug [arch]` | Launches QEMU paused (`-s -S`, `kaslr: no`), writes `build/debug.gdb`, prints GDB/LLDB attach commands |
| `just sym <elf> <load_base_hex> <pc...>` | Resolves PIE crash `(pc - load_base)` to `function+0xoffset` and `file:line` |
| `just stone-host <args...>` | Host-side `stone` CLI for packing, signing, verifying, and inspecting `.stone` bundles |
| `just test` | Runs all host unit tests & doc-tests across workspace crates (including `cairn::mock` tests) |
| `just test-qemu [arch]` | Runs full 25/25 integration CI suite (`all` \| `aarch64` \| `x86_64` \| `riscv64`) |
| `just test-qemu-direct [arch]` | Runs direct `-kernel` boot CI (`aarch64` ARM64 `Image` + `riscv64` OpenSBI) |
| `just check-all` | Strict `RUSTFLAGS="-D warnings"` check across host + all 3 bare-metal targets |
| `just check-c-header` | Verifies `include/cairn.h`, `include/cairn_app.h`, and `include/cairn.hpp` under `-Werror` |

---

## Documentation

- [**Getting Started Guide**](docs/getting-started.md) — Booting Cairn (shell & GUI), `TrustTier::User` + `Ctrl+]` SAK Admin Console, `cairn-store`, `/ext4`, networking, and `just` recipes.
- [**Userland Developer Guide**](docs/userland-guide.md) — Writing pure-Cairn L0 apps in Rust, C11, C++20, and Zig, zero-copy SPSC IPC, host unit testing (`cairn::mock::with_mock_runtime`), supervision trees, and debugging.
- [**Microkernel & ABI Specification**](docs/spec.md) — Ring geometry, opcodes, capability rights, CDT/QSBR, and IOMMU model.
- [**Roadmap**](docs/roadmap.md) & [**Master Backlog**](docs/todo.md) — Completed waves and upcoming milestones.

---

## License

Dual-licensed under **MIT** or **Apache-2.0** at your option.
