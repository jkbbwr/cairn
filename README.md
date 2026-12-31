# Cairn OS

**Cairn OS** is a capability-based, asynchronous SPSC ring-buffer microkernel operating system written in Rust across **AArch64**, **x86_64**, and **RISC-V 64**.

There are no global PIDs, no ambient `root` user, no global `/` VFS in Ring-0, and no 400-syscall POSIX surface. Every userspace program runs inside an isolated **Domain** (mandatory PIE + ASLR, strict W^X, bounded `MemoryQuota`, immutable `TrustTier`), communicating with the kernel and peer services over lock-free asymmetric **SPSC rings** and zero-copy **Buffer Slabs**.

---

## Architecture Highlights

- **3-Architecture Capability Microkernel (`aarch64`, `x86_64`, `riscv64`)**
  - Boots via UEFI/Limine on all 3 architectures **plus** direct `-kernel` boot (ARM64 `booti` `Image` & RISC-V OpenSBI, zero EDK2/Limine overhead).
  - 2-level CSpace, Capability Derivation Tree (CDT) with cascading revocation and QSBR reclamation, mandatory PIE/ASLR (`-C relocation-model=pic`), strict W^X dual-aliasing enforcement, 128-byte cache-line padded SMP structures, and hardware-seeded ChaCha20 CSPRNG (`OP_RANDOM`).
  - Lock-free read-only `ClockVdsoPage` (~2 ns monotonic clock in userland), `SystemTelemetryPage`, `FlightRecorderPage`, live `OP_RING_TAP` interposition, and in-OS ELF crash symbolization with RFC 2603 Rust v0 demangling.
- **Hardware IOMMU & 18 Isolated Out-of-Process Services**
  - Native hardware DMA isolation via **ARM SMMUv3**, **Intel VT-d**, and **RISC-V IOMMU**.
  - Out-of-process services declared in [`userspace/boot.tree`](userspace/boot.tree): `broker-svc`, `tty-svc`, `blk-svc` (VirtIO-Blk + NVMe 1.4), `fs-svc` (DirCap-confined mounts + `ext4` + 9P `/host`), `store-svc` (pathless CoW `cairn-store` with CRC32C & O(1) snapshots), `net-svc` (VirtIO-Net + TCP/UDP/HTTP + TLS 1.3 with strict X.509 verification), `vault-svc`, `pty-svc`, `usb-svc`, `hid-svc`, `fb-svc`, `audio-svc` (Intel HDA), `time-svc`, `log-svc`, `session-svc`, `crash-svc`, `dns-svc`, and `dev-svc`.
- **Capability Security You Can Actually Use**
  - Interactive shells start at least-privilege `TrustTier::User`. Programs declare their required capabilities in `[package.metadata.cairn]` (or `.stone` manifests).
  - Running a privileged command like `shutdown` without authority fails cleanly with **every missing capability** and suggests `vouch shutdown`, which posts a pending request to the kernel-protected **SAK Approval Inbox** (`[SAK:N]` top-bar pill + crimson desktop toast -> 1-click `sak-ui` or `Ctrl+]` SAK Admin Shell).
  - `run [--untrusted] [--ro] [--no-net] <prog>` attenuates capabilities on the fly for one-off sandboxing.
- **Live Framebuffer Desktop (`fb-svc`) & Split CLI/GUI Apps**
  - Unspoofable 36px top bar (`[CAIRN]` Start Menu, clickable workspaces `[1][2][3]`, window tabs, live CPU/RAM meters, vDSO clock, `[SAK:N]` shield), toggleable `F12`/`Alt+D` telemetry drawer, tiled + floating/PiP windows (`Super+Shift+Space` / `[~]`), `Alt+Tab` switcher HUD, drag-to-swap & drag-to-workspace, resizable gutters, context-aware cursors, capability-gated clipboard, transient top-right desktop toasts, and `Super+Shift+S` PNG screenshots saved to `cairn-store` & `/ext4/screenshots/`.
  - Native GUI apps: VT100 `term` (mouse selection, `Ctrl+Shift+C/V`, scrollback), `gtop` (live domain inspector), `gclock`, `gmixer`, `tracker` (4-ch synth), `sak-ui`, plus native Rust `std` + `egui` **`cairn-files`** and **`cairn-edit`** (with row-diffed dirty-rect blitting & idle scheduling). Terminal apps (`top`, `clock`, `mixer`, `edit`) stay pure CLI/TUI.
- **4-Layer Compatibility & SDK Stack**
  - **Native Rust `std` (`+cairn` toolchain)**: `sdk/rust-std/` patches upstream `library/std` over `libcairn_c_rt.a` so normal Rust crates with `fn main()`, `std::thread`, `std::net`, `std::fs`, and `egui` compile cleanly (`cargo +cairn build`).
  - **L0 Pure-Cairn (`#![no_std]` / zero-POSIX)**: Rust `cairn` umbrella crate (`#[cairn::main]`, `cairn::std::*`, `cairn::gui`, `cairn::perm`, `cairn::ipc`, `cairn::mock`), C11 (`<cairn_app.h>`, plain `int main()`, `cairn_printf`, `cairn_ipc_spawn`), C++20 (`<cairn.hpp>`), and Zig (`sdk/zig/`).
  - **L1 Freestanding C11/POSIX**: `sdk/cairn-libc` + `cairn-posix` running MicroPython, SQLite, QuickJS, TinyCC, and DOOM (with OPL2 music) as Ed25519-signed `.stone` packages.
  - **L2 Linux ELF Sandbox (`linux-emu`)**: Executes unmodified static & dynamic musl/glibc Linux ELF binaries (`curl 8.14.1` over live HTTP/2 & TLSv1.3, `jq`, `busybox`, `lua`) inside an isolated `TrustTier::Untrusted` sandbox.

---

## Quick Start

### 1. Check Your Host Environment (`just doctor`)

```bash
git clone https://github.com/jkbbwr/cairn.git
cd cairn

# Checks every prerequisite at once and prints copy-pasteable install commands for anything missing
just doctor          # or: ./scripts/doctor.sh  (pass `all` to check x86_64 & riscv64 too)
```

- **Required to build & run (`just build`, `just shell`, `just gui`, `just test`)**: Rust (`rustup`) + `aarch64-unknown-none` target + `llvm-tools` component, QEMU (`qemu-system-aarch64`) + EDK2 UEFI firmware, `cc`, `python3` (3.9+), `git`, `tar`.
- **Optional (auto-skipped if absent)**:
  - **Zig (0.14+)**: only needed for full 32-test `just test-qemu`, `just stone-repo`, C/C++/Zig ports, and `just install-rust-toolchain`.
  - **Rust `nightly` + `rust-src`**: only needed for native Rust `std` & `egui` apps (`cairn-files`, `cairn-edit`).
  - **`e2fsprogs` (`mke2fs`)**: only needed for `just stage-linux-sysroot` (Alpine Linux `curl`/`jq`/`busybox`/`lua`).

### 2. Boot Cairn

```bash
# Interactive fish-like shell (-smp 6, -m 4G, Apple Silicon HVF on arm64 macOS)
just shell                   # default: aarch64 (or: just shell x86_64 | riscv64)

# Live graphical desktop (fb-svc compositor + Start Menu + VT100 term + GUI apps)
just gui                     # headless Linux/Docker: CAIRN_DISPLAY=vnc=:0 just gui

# Reseed persistent Stage-2 cairn-store after rebuilding apps/services
just gui --reseed
```

---

## Essential `just` Recipes

| Command | Purpose |
| :--- | :--- |
| `just doctor [arch]` | Check all host requirements and list every missing dependency & fix command at once |
| `just shell [arch]` | Boot interactive `cairn-sh` (`TrustTier::User` + `Ctrl+]` SAK Admin Console) |
| `just gui [arch]` | Boot graphical Cairn desktop (`fb-svc`, Start Menu, `term`, `gtop`, `sak-ui`, etc.) |
| `just test` | Run all host unit tests & doc-tests across workspace crates (including `cairn::mock`) |
| `just test-qemu [arch]` | Run full **32/32** QEMU integration CI suite (`all` \| `aarch64` \| `x86_64` \| `riscv64`) |
| `just test-qemu-direct [arch]` | Run direct `-kernel` boot CI (`aarch64` ARM64 `Image` + `riscv64` OpenSBI) |
| `just install-rust-toolchain [arch]` | Prebuild native Rust `std` rlibs and link `+cairn` into `rustup` |
| `just run-app <pkg_or_elf> [args...]` | ~1s inner dev loop: build & direct-boot a single crate or `.elf` via HVF/TCG |
| `just test-app <pkg_or_elf> [expect]` | Smoke-test a single app via `cairn-test-harness.py` and assert exit + output |
| `just new-app <name> [--lang rust\|c\|cpp\|zig]` | Scaffold a new L0 Cairn app |
| `just stone-repo [arch]` | Build Ed25519-signed `.stone` package repository (`sqlite`, `qjs`, `tcc`, `python`, `doom`, etc.) |
| `just stage-linux-sysroot` | Stage Alpine aarch64 `curl`, `jq`, `busybox`, `lua` onto `build/ext4-aarch64.img` |
| `just push <file> <ext4\|store>/<dest> [port]` | Side-load a file into a running VM via `httpd --allow-upload` |
| `just debug [arch]` | Launch QEMU paused with GDB stub (`-s -S`, `kaslr: no`) and generate `build/debug.gdb` |
| `just sym <elf> <load_base_hex> <pc...>` | Symbolize PIE crash `(pc - load_base)` to `function+0xoffset` and `file:line` |
| `just bench` / `just bench-httpd` | Host vs Cairn L0/L1/L2 compute & HTTP/1.1 benchmarks |
| `just reset-disks [arch]` | Wipe persistent `build/ext4-*.img` & `build/store-*.img` for a clean start |

---

## Documentation Map

- [**Coming from Unix / Linux to Cairn OS**](docs/coming-from-unix.md) — Side-by-side mental model guide (`root`/`sudo` → `vouch`/SAK, `PID` → `@cap`, `/` → `cairn-store`, `fork()` → zero-copy IPC, drivers behind IOMMU, and command Rosetta Stone).
- [**10-Minute Tour of Cairn OS**](docs/tour.md) — Guided hands-on walkthrough of the desktop, `vouch` + 1-click SAK, pathless `cairn-store`, live introspection, audio, `stone` packages, and Linux `curl`.
- [**Getting Started & User Guide**](docs/getting-started.md) — Installation (`just doctor`, macOS/Linux/Docker), shell, desktop shortcuts, capability management, storage, networking, `stone`, and `linux-emu`.
- [**Userland Developer Guide**](docs/userland-guide.md) — Step-by-step tutorials for native Rust `std` (`+cairn`), `egui` & `GuiWindow` apps, `#![no_std]` `cairn` Rust, C11/C++20/Zig SDK + IPC, out-of-process `*-svc` services, packaging, and debugging.
- [**Custom Rust Targets**](targets/README.md) — `*-unknown-cairn` target specs and `+cairn` sysroot details.
- [**Microkernel & ABI Specification**](docs/spec.md) — Ring geometry, opcodes, capability rights, CDT/QSBR, and IOMMU architecture.
- [**Formal Verification**](docs/formal-verification.md), [**TPM**](docs/tpm.md), [**USB HID**](docs/usb-hid.md), [**Roadmap**](docs/roadmap.md), and [**Backlog**](docs/todo.md).

---

## License

Dual-licensed under **MIT** or **Apache-2.0** at your option.
