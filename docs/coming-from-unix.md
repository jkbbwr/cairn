# Coming from Unix / Linux to Cairn OS

If you've spent years in Linux, macOS, or BSD, your systems instincts — memory safety, non-blocking I/O, small composable tools, inspecting live state from a terminal — transfer straight to Cairn OS. What changes is **where authority lives**.

Unix is built on **ambient authority**: a process runs as a UID (often `root` or a broad user account), inherits access to a global `/` filesystem and global PID namespace, and every kernel check asks *"who are you?"*
Cairn is built on **object capabilities**: there is no `root`, no global PID table, and no ambient `/` in Ring-0. Every program starts with **zero authority** and can only touch the exact handles (**capabilities**) explicitly delegated to it.

---

## 1. Concept Rosetta Stone

| Unix / Linux / macOS | Cairn OS | Why It Changed |
| :--- | :--- | :--- |
| `root`, `sudo`, `setuid` | `TrustTier` + `[package.metadata.cairn]` + **`vouch`** + **SAK** | No ambient superuser or setuid binaries. Missing caps are reported up front; temporary elevation goes through a kernel-protected Trusted Path (`sak-ui` or `Ctrl+]`). |
| Global `PID`, `/proc`, `kill` | Local `CapId` (`@cap`) & aliases, `ps`, **`revoke`** | You cannot even name a domain you don't hold a capability for. Revoking a parent cascades atomically down its CDT subtree — zero orphan processes. |
| Global `/` VFS (`/etc`, `/var`) | Pathless CoW **`cairn-store`** (`#labels`, `k=v`) + DirCap mounts (`/ext4`, `/boot`, `/host`) | Native data is CRC32C-verified, tag-indexed, sealable, and O(1) snapshottable. Mounted filesystems are strictly confined to delegated `DirCap` roots. |
| `cd /etc/nginx` | **`scope #config app=httpd`** (and `cd /ext4` / `cd store`) | Filter `ls` and auto-tag `put` by semantic tags instead of memorizing nested paths — while keeping `cd /ext4` for traditional directories. |
| 400+ synchronous syscalls | 1 trap (**`ring_enter`**) + async SPSC rings + **`BufferSlab`** | Batch operations lock-free in user memory, share zero-copy buffers by slot lease, and read monotonic time in ~2 ns via `ClockVdsoPage`. |
| `fork()` + `exec()` + pipes | Userspace ELF spawn (**`cairn_ipc_spawn`**) + direct SPSC ring | No page-table cloning, no global fd inheritance leaks, no kernel-copied pipe bytes. |
| Signals (`SIGINT`, `SIGKILL`) | **`lifecycle` mailbox** + **`OP_CAP_REVOKE`** | Clean polling/async cancellation (zero async-signal-safety UB) paired with guaranteed atomic kernel teardown. |
| `/var/run/*.sock` & D-Bus | **`broker-svc`** (`cairn.broker.v1`) + **`OP_CAP_SEND`/`RECV`** | Typed service discovery and capability escrow with zero filesystem socket races. |
| `systemd` + `cgroups` + containers | [`userspace/boot.tree`](../userspace/boot.tree) + **`MemoryQuota`** + **`run`** | Supervision, memory accounting, and sandboxing (`run --untrusted --ro --no-net`) are native kernel primitives, not bolted-on namespaces. |
| In-kernel drivers & `/dev` | Out-of-process **`*-svc`** domains + **Hardware IOMMU** | GPU, NVMe, VirtIO-Net, USB, and Intel HDA run in isolated userspace behind SMMUv3 / VT-d / RISC-V IOMMU — driver crashes restart cleanly without panicking the kernel. |
| `apt` / `pacman` / `brew` | **`stone`** (Ed25519-signed + CoW snapshots) | Every install/remove wraps `cairn-store` in a transaction with automatic pre-change snapshot rollback. |
| `X11` / `Wayland` | **`fb-svc`** capability compositor | Unspoofable `TrustTier` window borders & top bar, focus-gated clipboard, and hardware-enforced SAK Trusted Path overlays. |
| `man` pages | **`describe`** (`describe net`, `describe caps fs`) + `help <cmd>` | Services self-describe live over `SVC_OP_DESCRIBE` alongside built-in protocol and capability docs. |

---

## 2. Six Big Mental Shifts (With Examples)

### 2.1 No `root`, No `sudo` — Why `vouch` + SAK Exists
In Unix, `sudo` trusts the terminal emulator and shell to ask for a password, and once granted, gives the child process **all** of `root`'s ambient powers. A compromised GUI app could even draw a fake password prompt.

In Cairn:
- Every binary declares its minimum capabilities in `[package.metadata.cairn]` (e.g. `shutdown` declares `tier = "system"`, `caps = "sys"`).
- Running `shutdown` from a `TrustTier::User` shell doesn't secretly fail halfway through — Cairn refuses launch immediately and tells you **every missing capability**:
  ```text
  cairn ▸ shutdown
  shutdown: missing required capabilities: sys
  hint: run with `vouch shutdown` to request temporary approval via SAK
  ```
- Running `vouch shutdown` submits a typed request to `init`'s **SAK Inbox**, lighting up `[SAK:1]` in the unspoofable top bar.
- Clicking `[SAK:1]` (or pressing `Ctrl+]`) enters the **Secure Attention Key (SAK)** Trusted Path: `fb-svc` suspends all input to `User`/`Untrusted` apps and shows **`sak-ui`** (`TrustTier::System`), where you approve just that capability (`[Approve Once]` / `[Approve Run]`) or `[Deny]`.
- Want to go the *other* direction (less privilege than your shell)? Use `run --untrusted --ro --no-net <prog>` to attenuate capabilities downward with zero container setup.

### 2.2 Pathless `cairn-store` vs. `/ext4`
In Unix, everything is crammed into a single global hierarchy (`/etc/app/conf`, `/var/log/app`, `/usr/local/bin/app`), which forces you to pick *one* rigid tree for data that naturally has many dimensions.

In Cairn, native storage (`cairn-store`) is **flat and tag-indexed**, copy-on-write, CRC32C-verified on every read, and supports O(1) snapshots:

```text
# Instead of inventing /etc/httpd/prod/tls.conf:
cairn ▸ scope #config app=httpd env=prod
cairn [#config app=httpd env=prod] ▸ put tls.conf "min_version = 1.3"
cairn [#config app=httpd env=prod] ▸ seal tls.conf     # permanently immutable
cairn [#config app=httpd env=prod] ▸ snap pre-deploy   # instant O(1) CoW snapshot
```

When you *do* want traditional POSIX directories (for interop with Linux tools, shared `/host` folders via 9P, or screenshots), mounted filesystems work naturally under `/ext4`, `/boot`, and `/host` — confined by `fs-svc`'s `DirCap` tokens so an app given `/ext4/work` literally cannot escape to `/ext4/etc` with `../`.

### 2.3 No `fork()` or Pipes — Zero-Copy Spawning & SPSC IPC
Unix `fork()` duplicates an entire process's address space and open file descriptors (a notorious source of leaks, multithreading deadlocks, and O(N) page-table overhead), and pipes copy every byte through the kernel twice.

In Cairn:
- Spawning a child (`cairn_ipc_spawn("ipc-pong", ...)` in C, `cairn::ipc` in Rust) loads a fresh PIE ELF into a clean domain with **only** the explicit arguments (`LaunchBlock` in slab slot 15) and escrowed capabilities (`OP_CAP_SEND` -> `OP_CAP_RECV`) you hand it.
- Parent and child communicate directly over a lock-free SPSC ring + shared `BufferSlab` with Dekker wakeups — under load, messages flow with **zero kernel traps and zero extra copies**.

### 2.4 No Async Signal Handlers or Orphan Processes
Unix POSIX signals (`SIGINT`, `SIGCHLD`, `SIGTERM`) asynchronously interrupt arbitrary instructions on a thread's stack, making almost every library function unsafe inside a signal handler, and killing a parent leaves orphan children reparented to PID 1.

In Cairn:
- Cooperative notifications (`Ctrl+C`, reload, graceful shutdown) arrive in a dedicated **lifecycle mailbox** (`cairn::lifecycle`, `cairn_lifecycle_poll()`) that apps poll cleanly at safe points or await in an async executor.
- Forced termination is **`OP_CAP_REVOKE`** on the domain's capability (or its parent `MemoryQuota`/supervisor). Because capabilities form a **Capability Derivation Tree (CDT)**, revoking a supervisor atomically tears down its entire descendant tree and refunds every byte of RAM via QSBR.

### 2.5 Drivers Are Just Restartable Userspace Programs
In monolithic kernels, a bug in a GPU, NIC, or audio driver corrupts kernel memory and panics the entire machine.

In Cairn, all 18 core services (`fb-svc`, `net-svc`, `blk-svc`, `fs-svc`, `store-svc`, `audio-svc`, `usb-svc`, `hid-svc`, etc.) run in separate userspace domains in [`userspace/boot.tree`](../userspace/boot.tree), with PCIe DMA strictly confined to each device's own **hardware IOMMU** domain (`ARM SMMUv3` / `Intel VT-d` / `RISC-V IOMMU`). If a service faults:
- Ring-0 isolates the fault and dumps registers + frame-pointer backtrace.
- `crash-svc` symbolizes the ELF + demangles Rust v0 symbols.
- `init` automatically restarts the service according to its `boot.tree` restart policy!

### 2.6 "What If I Just Want Standard Rust or Real Linux Tools?"
Going capability-native doesn't mean throwing away existing ecosystems. Cairn gives you a clean 4-layer escape hatch without polluting Ring-0:

1. **Native Rust `std` (`+cairn`)**: Standard `fn main()`, `std::thread`, `std::net`, `std::fs`, `HashMap`, and `egui` apps (`cairn-files`, `cairn-edit`) compile straight onto Cairn's native PAL (`sdk/rust-std/`).
2. **Pure-Cairn L0 (`cairn`, `<cairn_app.h>`, `<cairn.hpp>`, `sdk/zig`)**: Zero-POSIX native Rust, C11, C++20, and Zig apps with `int main()` and `cairn_printf`.
3. **Freestanding C11/POSIX (L1)**: `sdk/cairn-libc` + `cairn-posix` runs MicroPython, SQLite, QuickJS, TinyCC, and DOOM entirely in userland.
4. **Linux ELF Sandbox (L2)**: `linux-emu` runs unmodified static & dynamic musl/glibc Linux `aarch64` binaries — including Alpine `curl` (live HTTP/2 + TLSv1.3), `jq`, `busybox`, and `lua` — inside a `TrustTier::Untrusted` capability sandbox.

---

## 3. Command Quick-Translation Cheat Sheet

| You want to… | Unix / Linux | Cairn OS |
| :--- | :--- | :--- |
| Check processes & CPU/RAM | `ps aux`, `htop` | `ps`, `top` (TUI), `gtop` (GUI) |
| Run with extra privileges | `sudo shutdown` | `vouch shutdown` (approve via `[SAK:N]` / `sak-ui` or `Ctrl+]`) |
| Run with *fewer* privileges | `bwrap` / `docker run --ro --network=none` | `run --untrusted --ro --no-net <prog>` |
| Kill a process & its children | `kill -9 -PGID` | `revoke <alias\|@cap>` (cascades CDT subtree) |
| Browse files / configs | `cd /etc && ls` | `scope #config && ls` (or `cd /ext4 && ls`) |
| Protect a file from edits | `chattr +i file` | `seal <name>` |
| Snapshot & rollback state | `zfs snapshot` / `btrfs` | `snap <name>` / `rollback <name>` |
| Inspect services & daemons | `systemctl status` | `sv` and `describe <svc>` |
| Read kernel & service logs | `dmesg`, `journalctl -u foo` | `dmesg`, `logs <svc>` |
| Install signed packages | `apt install sqlite3` | `stone install sqlite --yes` |
| Read documentation | `man <topic>` | `help <cmd>`, `describe caps <topic>`, `describe protocol` |
| Run a Linux binary | `./curl https://...` | `linux-emu /ext4/usr/bin/curl https://...` |

---

## Where to Go Next
- **Try all of this live in 10 minutes**: [Tour of Cairn OS](tour.md)
- **Full command & desktop reference**: [Getting Started & User Guide](getting-started.md)
- **Write your own Cairn apps & services**: [Userland Developer Guide](userland-guide.md)
