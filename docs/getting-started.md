# Getting Started with Cairn OS

A hands-on guide to booting, navigating, and using **Cairn OS** — a capability-based SPSC ring-buffer operating system with a fish-like shell (`cairn-sh`), pathless CoW storage (`cairn-store`), RW Linux `ext4` interop, live `htop`-style telemetry, and hardware-IOMMU-isolated userspace drivers.

> Want to **build** your own programs or services in Rust or C for Cairn? See [docs/userland-guide.md](./userland-guide.md).  
> Want the full microkernel wire ABI and architecture spec? See [docs/spec.md](./spec.md).

---

## 1. Prerequisites & Booting Cairn

### Requirements (Host Machine)
- **Rust** (stable, with bare-metal targets & LLVM tools installed: `rustup target add aarch64-unknown-none x86_64-unknown-none riscv64gc-unknown-none-elf && rustup component add llvm-tools`)
- **QEMU** (`qemu-system-aarch64`, `qemu-system-x86_64`, `qemu-system-riscv64`) + EDK2 UEFI firmware
- **Zig (`0.16+`)** (for C11/C++20/Zig SDK binaries, `cairn-libc`, MicroPython, and Linux guest builds)
- **`just`** (optional, recommended for one-word workflows)

### Launch the Interactive Shell or Live GUI

```bash
# Boot Cairn shell on AArch64 (-smp 6, -m 4G, Apple Silicon HVF on arm64 macOS)
just shell

# Or choose a specific architecture (set CAIRN_TCG=1 on Apple Silicon to test emulated SMMUv3):
just shell aarch64
just shell x86_64
just shell riscv64

# Launch the live graphical desktop (fb-svc compositor + VirtIO-GPU/Input + VT100 term)
just gui
just gui aarch64
```

Without `just`, run `./scripts/run-shell.sh aarch64` or `./scripts/run-gui.sh aarch64`.

On boot, Cairn initializes 6 CPU cores (`CAIRN_SMP=6` by default; `CAIRN_MEM=4G`), starts its out-of-process `*-svc` services (`broker-svc`, `tty-svc`, `blk-svc`, `store-svc`, `net-svc`, and `fb-svc` in GUI mode), and drops you into Cairn's least-privilege **`TrustTier::User`** interactive shell (`sh`):

```text
  ╔══════════════════════════════════════════════════════════════╗
  ║  CAIRN OS  — Capability-Native Interactive Shell (cairn-sh)  ║
  ╚══════════════════════════════════════════════════════════════╝
  arch: aarch64  cpus: 6  tier: user  iommu: ARM SMMUv3
  Quick start: type 'help', 'ls', 'cat', 'edit', or press Ctrl+] for Admin Console (SAK).

cairn ▸
```

### Least-Privilege `User` Shell vs. `Ctrl+]` SAK Admin Console
By default, interactive `sh` runs isolated at **`TrustTier::User`** with zero raw PCI, kernel log, or domain-revocation authority.
- Press **`Ctrl+]`** (Secure Attention Key — **SAK**) at any time to switch into the kernel-protected **`TrustTier::System` Admin Console** (`init`), where privileged inspection and administration commands (`top`, `dmesg`, `lspci`, `caps`, `trace`, `tap`, `sv`, `spawn`, `revoke`, `test`) are available.
- Type **`exit`** inside the Admin Console to return seamlessly to your `TrustTier::User` shell.
- In graphical mode (`just gui`), **`fb-svc`** displays an unspoofable 32px top status bar (`[CAIRN]`, clickable workspaces `[1][2][3]`, color-coded `TrustTier` pills, live CPU/RAM meters, vDSO clock, `[SAK]` shield) and a toggleable live telemetry drawer (**`F12`** or **`Alt+D`**).

### Exiting vs. Shutting Down
- Type **`exit`** (or press **`Ctrl+D`** on an empty line) to end your current shell session — the supervisor immediately restarts a fresh `sh` session without powering off the OS.
- Type **`shutdown`** (or **`reboot`**) to flush ext4/store/NVMe disks cleanly and power off / reboot QEMU.
- Emergency QEMU exit: press **`Ctrl+A`** then **`X`**.

> **Persistent disks:** `just shell` and `just gui` automatically create persistent sparse disk images in `build/ext4-<arch>.img` (64 MiB), `build/store-<arch>.img` (64 MiB), and `build/nvme-<arch>.img` (16 MiB), so files, `cairn-store` objects, snapshots, and rotated logs survive reboots! Run `just reset-disks aarch64` any time you want fresh empty disks.

---

## 2. Cairn Mental Model (60-Second Cheat Sheet)

If you are coming from Linux or macOS, Cairn keeps the terminal ergonomic while replacing POSIX's global ambient state with explicit capabilities:

| Linux / POSIX | Cairn OS | Why it's different |
| :--- | :--- | :--- |
| Global `PID` (`kill 421`) | Local alias or `@cap` (`revoke probe`) | There is no global process table. You can only inspect or revoke domains you hold a capability for. |
| Directory tree (`/etc/app/conf`) | Pathless `cairn-store` (`#config app=httpd`) | Native objects live in a CRC32C-verified CoW store indexed by `#labels` and `k=v` tags. Legacy `/ext4/...` and `/boot/...` paths still work when you want them. |
| `cd /etc/httpd` | `use #config app=httpd` | Scopes your shell prompt (`cairn [#config app=httpd] ▸`). Every `ls` filters by it and every `put` inherits those tags automatically. |
| `systemd` / `systemctl` | `sv` & `boot.tree` | Supervision is a strict capability & `MemoryQuota` tree; revoking a parent supervisor tears down its entire subtree atomically. |
| Guessing flags / manpages | `describe <service>` | Every Cairn service answers `SVC_OP_DESCRIBE` (`0xFFFF`) over its own SPSC ring with its live protocol, opcodes, and stats. |
| `htop` / `/proc` | `top` & `ps` | Powered by lock-free read-only kernel telemetry pages (`SystemTelemetryPage` + `DomainTelemetry`), zero `/proc` parsing. |
| `dmesg` / `journalctl` | `dmesg` & `logs <svc>` | `dmesg` reads Ring-0's lock-free `kmsg` ring; `logs` reads bounded, auto-rotating `#log` segments in `cairn-store`. |

---

## 3. Navigating `cairn-sh`

`cairn-sh` is modeled after **fish**:

- **Live syntax highlighting:** Valid built-in commands and bundled `.elf` programs highlight in green, unknown commands in red, `@cap` slots and paths in cyan, `#labels` and `k=v` tags in magenta/yellow.
- **Inline autosuggestions:** Dim ghost text appears as you type from history and known commands/objects.
- **Keybindings:**
  - `Tab` — context-aware completion (commands, `@cap` aliases, initrd `.elf` programs, `cairn-store` object names, `#tags`, snapshot names)
  - `→` or `Ctrl+F` — accept inline autosuggestion
  - `↑` / `↓` — cycle command history
  - `Ctrl+R` — interactive reverse history search
  - `Ctrl+A` / `Ctrl+E` — jump to start / end of line
  - `Ctrl+W` / `Ctrl+U` — delete previous word / clear line
  - `Ctrl+L` — clear screen
  - `Ctrl+C` — cancel current line or interrupt a running program / `top`

Type `help` at any time for a categorized summary of all commands.

---

## 4. System Monitoring, Telemetry & Logs

### Quick Overview (`sysinfo`, `uptime`, `ps`)

```text
cairn ▸ sysinfo
cairn ▸ uptime
cairn ▸ ps
```

`ps` lists every domain reachable via your shell's capabilities, showing its local alias, `@cap` slot, domain ID, immutable trust tier (`system` / `user` / `untrusted`), state, `ring_enter` traps, SQEs processed, inline/pager page faults (`I/P`), and `MemoryQuota` usage.

### Live `htop`-Style Monitor (`top`)

```text
# Interactive live dashboard (probes real terminal size via VT100 DSR 6)
cairn ▸ top

# Single-shot snapshot via standalone top.elf
cairn ▸ top --once
```

`top` dynamically probes your real terminal window dimensions over the serial console using VT100 `DSR 6` (`ESC[6n`, falling back cleanly to `80×24` in headless mode) and refreshes every 500 ms directly from Ring-0's read-only `SystemTelemetryPage`. CPU meters measure true nanosecond CPU utilization with cache-warm core affinity, and the domain table immediately displays Cairn's auto-booted core services (`init`, `brokerd`, and `tty0`) right on boot (press **`q`** or **`Ctrl+C`** to exit):

```text
 0[|                       1.8% Sys   ]   2[|                       0.4% Sys   ]
 1[||||||||||||||||||||| 100.0% SQPOLL]   3[                        0.0% Idle  ]
Mem[|                      4.2M/197.1M]  Domains: 3 visible, 3 VCores; 1 running
Slb[||                      64K/197.1M]  Rings: 6 | SQPOLL: 0 (0/s) | Traps: 18420
Qsb[                           0B ep=8]  IOMMU: ARM SMMUv3 (1 doms) | Uptime: 00:00:33
────────────────────────────────────────────────────────────────────────────────
ALIAS        CAP     DOM TIER       STATE    RING_ENTERS     SQES FAULTS(I/P) QUOTA
init         @0        1 system     RUNNING        14210    11042        14/0 143K/64M
brokerd      @10       2 system     PARKED           124       86         6/0  48K/4M
tty0         @11       3 system     PARKED          4086     3912         7/0  52K/4M
```

Reading the header bars:
- **Per-CPU meters (`0`, `1`, `2`, `3`)**: Green = user nanoseconds, Red = kernel nanoseconds, Cyan = zero-trap `SQPOLL` core (Core 1), plus the live role tag (`Sys`, `User`, `Untrst`, `SQPOLL`, `Idle`).
- **`Mem`**: Total physical RAM in use (green = domain memory, yellow = shared `BufferSlab`s).
- **`Slb`**: Shared zero-copy `BufferSlab` frames vs total RAM.
- **`Qsb`**: Frames currently quarantined in QSBR awaiting grace-period reclamation + current global epoch (`ep=N`). Normally `0B`.

### Kernel & Service Logs (`dmesg`, `logs`)

```text
# Dump Ring-0's lock-free overwriting kmsg buffer (runs standalone dmesg.elf)
cairn ▸ dmesg
cairn ▸ dmesg --tail 10
cairn ▸ dmesg --subsys IOMMU

# Read bounded, rotating persistent logs stored in cairn-store (default: kmsg, 20 lines)
cairn ▸ logs
cairn ▸ logs kmsg 10
cairn ▸ logs tty0 20
```

`logs` automatically enforces a strict per-service disk budget (`256 KiB × 8` segments by default) so logs can never fill up your disk.

---

## 5. Native Storage: `cairn-store` (Pathless CoW + Tags)

Cairn's native disk (`blk2`) is a crash-safe, CRC32C-checksummed, copy-on-write object store. Instead of inventing nested folders, you attach **`#labels`** and **`key=value`** metadata tags to objects.

### Basic Create, Read, Append & Query

```text
# Save objects with #labels and k=v tags (created_at is added automatically)
cairn ▸ put notes.txt "First Cairn boot!" #personal topic=os
cairn ▸ put httpd.conf "port = 8080" #config app=httpd env=prod

# List user objects (hides internal #log segments, caps to 25 newest, prints tag summary)
cairn ▸ ls
cairn ▸ ls #config
cairn ▸ ls #config app=httpd

# Inspect the tag index, include hidden #log segments / all objects, or query #log directly
cairn ▸ ls --tags        # shorthand: ls -t
cairn ▸ ls -a            # shorthand for --all (includes #log and lifts the 25-object cap)
cairn ▸ ls #log

# Read an object (CRC32C verified on every read)
cairn ▸ cat httpd.conf

# Append to an existing object
cairn ▸ append httpd.conf "workers = 4"
cairn ▸ cat httpd.conf
```

### Working with Scopes (`use`)

Instead of typing `#config app=httpd` over and over, lock your prompt into a tag scope with **`use`**:

```text
cairn ▸ use #config app=httpd
cairn [#config app=httpd] ▸ ls
# Only shows objects matching #config AND app=httpd

cairn [#config app=httpd] ▸ put tls.conf "min_version = 1.3"
# Automatically tagged with #config, app=httpd, and created_at=<ms>!

cairn [#config app=httpd] ▸ use clear
cairn ▸
```

### Editing Tags, Sealing & Deleting

```text
# Inspect tags on an object
cairn ▸ tag httpd.conf

# Add (+...) and remove (-...) labels or k=v tags in one command
cairn ▸ tag httpd.conf +reviewed owner=alice -env=prod

# Seal an object permanently immutable (blocks edits and deletion)
cairn ▸ seal tls.conf
cairn ▸ rm tls.conf
# -> rm: ERR_PERM (sealed objects cannot be modified or deleted)

# Delete an unsealed object
cairn ▸ rm notes.txt
```

### O(1) Snapshots & Atomic Rollback

Because `cairn-store` is copy-on-write with dual atomic superblocks, snapshots are instant:

```text
# Take a named snapshot
cairn ▸ snap before-edit
cairn ▸ snap ls

# Make a bad edit
cairn ▸ put httpd.conf "port = BROKEN"
cairn ▸ cat httpd.conf

# Roll back the entire store atomically to the snapshot
cairn ▸ rollback before-edit
cairn ▸ cat httpd.conf
# -> back to the exact state at 'before-edit'!
```

---

## 6. Linux Disk Interop (`/ext4`) & Boot Volume (`/boot`)

Whenever a command receives an argument starting with **`/`**, `cairn-sh` seamlessly routes it to the mounted filesystems:
- **`/boot/...`** — Read-only FAT32 EFI System Partition (`blk0`)
- **`/ext4/...`** — Full read-write Linux `ext4` volume (`blk1`)

```text
# Browse the boot partition and inspect Limine's boot config
cairn ▸ ls /
cairn ▸ ls /boot/limine
cairn ▸ cat /boot/limine/limine.conf

# Create directories and files on the RW ext4 interop disk
cairn ▸ mkdir /ext4/etc
cairn ▸ write /ext4/etc/motd "Hello from Cairn on ext4!"
cairn ▸ ls /ext4/etc
cairn ▸ cat /ext4/etc/motd
cairn ▸ rm /ext4/etc/motd

# Low-level block & hex inspection (over hardware IOMMU)
cairn ▸ blk info
cairn ▸ blk read 0
cairn ▸ hexdump /boot/limine/limine.conf 128
```

### Interactive & Batch Text Editing (`edit`)

`edit` runs as a standalone pure-Cairn TUI editor (`edit.elf`) in its own isolated domain with zero direct disk or PCI authority — all reads and writes go through capability-scoped `cairn.proc.v1` RPCs. It works identically on both pathless `cairn-store` objects and `/ext4` files:

```text
# Open a cairn-store object in the full-screen ANSI/VT100 editor
cairn ▸ edit httpd.conf

# Open (or create) a file on the RW /ext4 volume
cairn ▸ edit /ext4/etc/motd
```

- **Interactive keys:** Arrow keys, `Home`/`Ctrl+A`, `End`/`Ctrl+E`, `PgUp`/`PgDn`, **`Ctrl+S`** to Save, **`Ctrl+Q`** (or **`Ctrl+C`**) to Quit.
- **Scripted / batch mode:** Update or append without entering the TUI using `--set` or `--append`:

```text
cairn ▸ edit httpd.conf --set "port = 8080"
cairn ▸ edit httpd.conf --append "workers = 4"
cairn ▸ edit /ext4/etc/motd --set "Welcome to Cairn OS!"
```

---

## 7. Services, Supervision (`sv`), and Running Programs

### Inspecting the Supervision Tree (`sv`)

Cairn declares its boot supervision tree in [userspace/boot.tree](../userspace/boot.tree) using nested blocks that define strict `MemoryQuota` and `TrustTier` boundaries:

```text
# Visual status of the supervision tree + live domains
cairn ▸ sv

# Print the raw declarative boot.tree manifest
cairn ▸ sv manifest
```

### Self-Describing Services (`describe`)

Every service in Cairn implements the universal `SVC_OP_DESCRIBE` (`0xFFFF`) introspection opcode. On boot, `init` starts Cairn's out-of-process `*-svc` services declared in [`userspace/boot.tree`](../userspace/boot.tree) — **`broker-svc`**, **`tty-svc`**, **`blk-svc`**, **`store-svc`**, **`net-svc`**, and **`fb-svc`** (in GUI mode):

```text
cairn ▸ describe init
cairn ▸ describe broker
cairn ▸ describe tty0
cairn ▸ describe blk0
cairn ▸ describe store0
cairn ▸ describe net0
cairn ▸ describe fb0
```

For example, `describe broker` queries `broker-svc` over its SPSC ring, and `describe tty0` queries `tty-svc`:

```text
service: broker-svc
protocol: cairn.broker.v1
ops: REGISTER(1) LOOKUP(2) LIST(3) UNREGISTER(4) SHUTDOWN(5) DESCRIBE(65535)
services: 6
```

```text
service: tty-svc
protocol: cairn.tty.v1
ops: ATTACH_IRQ(1) WRITE(2) READ(3) SHUTDOWN(4) DESCRIBE(65535)
irq: 33
bytes_tx: 4120
bytes_rx: 128
domain   : 3 (ipc_group=11, tier=system)
```

### Running Standalone `.elf` & `#bin` Programs

List all bundled programs in `initrd.tar`:

```text
cairn ▸ initrd
```

Any standalone `.elf` program in `initrd.tar` — **or any custom ELF binary stored in `cairn-store` tagged `#bin`** — can be run **directly by name** from `cairn-sh` (no `spawn` boilerplate and no `initrd.tar` rebuild needed for `#bin` apps!). Standalone CLI/TUI utilities run in isolated domains over `cairn.proc.v1` with arguments passed in shared slab slot 15:

```text
# Standalone pure-Cairn CLI & TUI binaries
cairn ▸ dmesg --tail 10
cairn ▸ lspci -v
cairn ▸ top --once
cairn ▸ edit httpd.conf

# Multi-core SMP & FPU isolation probe
cairn ▸ smp-probe
smp-probe (domain 4) completed OK (marker=0xcafebabe00000008)

# List and execute custom ELF binaries installed in cairn-store with #bin
cairn ▸ ls #bin
cairn ▸ my-tool --help
```

Press `Ctrl+C` to interrupt and tear down a long-running standalone program cleanly.

### Spawning & Revoking Long-Lived Domains (`spawn`, `revoke`)

To keep a domain running in the background with explicit trust tier, memory quota, and local alias:

```text
# Spawn a domain with a 4 MiB quota at TrustTier::User
cairn ▸ spawn fault-probe.elf --tier user --quota 4M --as probe

# Verify it appears in your local domain table
cairn ▸ ps

# Revoke its capability — tears down its VSpace, VCores, and refunds its quota
cairn ▸ revoke probe
```

You can also target any domain by its local capability slot (e.g. `revoke @4`, `caps @0`).

---

## 8. Live Capability, Flight-Recorder & Ring Inspection

Cairn's observability primitives work without pausing or breaking isolation:

```text
# Inspect all live capability slots (kind, rights, CDT node, object ID) in a domain
cairn ▸ caps
cairn ▸ caps init

# Dump a domain's lock-free overwriting flight-recorder ring
cairn ▸ trace
cairn ▸ trace init

# Attach OP_RING_TAP to an IPC group, snapshot ring head/tail + RO BufferSlab, and detach
cairn ▸ tap 1

# Inspect PCIe ECAM devices and active hardware IOMMU translation (standalone lspci.elf)
cairn ▸ lspci
cairn ▸ lspci -v
cairn ▸ iommu
```

---

## 9. Networking

Cairn ships a userspace VirtIO-PCI 1.0 network driver (`cairn-net`) behind the hardware IOMMU with Ethernet/ARP/IPv4/ICMP/UDP/TCP/HTTP support connected to QEMU's user-mode SLIRP gateway (`10.0.2.2`, guest IP `10.0.2.15`):

```text
# Show NIC MAC, IPv4 config, gateway, and IOMMU backend
cairn ▸ net

# Ping QEMU's virtual gateway (default: 10.0.2.2, 3 packets)
cairn ▸ ping
cairn ▸ ping 10.0.2.2 5

# Fetch an HTTP/1.0 endpoint (e.g., a local server running on your host at 10.0.2.2:8000)
cairn ▸ http 10.0.2.2:8000 /
```

> **Tip:** To test `http` locally, start `python3 -m http.server 8000` in another terminal on your host machine, then run `http 10.0.2.2:8000 /` inside `cairn-sh`.

---

## 10. Running Self-Tests, Benchmarks & Host Workflow (`just`)

### Inside the `Ctrl+]` SAK Admin Console
Run the full 25-test integration suite on demand without rebooting:

```text
cairn-admin ▸ test
```

### From Your Host Terminal (`justfile`)

| Command | What it does |
| :--- | :--- |
| `just` | List all available recipes |
| `just shell [arch]` | Boot interactive `sh` (`TrustTier::User` + `Ctrl+]` SAK Admin) on `-smp 6`, `-m 4G` (HVF on Apple Silicon) |
| `just gui [arch]` | Launch live graphical Cairn desktop (`fb-svc` compositor + VirtIO-GPU/Input + VT100 `term`) |
| `just bench` | Run apples-to-apples Host vs Cairn L0/L1/L2 benchmarks under Apple Silicon HVF (or TCG) |
| `just run-app <pkg_or_elf> [args...]` | ~1s inner dev loop: builds ONLY that crate (or takes a prebuilt `.elf`) and direct-boots via HVF/TCG |
| `just test-app <pkg_or_elf> [expect]` | Smoke-tests a single app via `run-app.sh` and asserts clean exit (+ optional output substring) |
| `just new-app <name> [--lang rust\|c\|cpp\|zig]` | Scaffolds a new L0 app in `userspace/<name>` (Rust) or `apps/<name>` (C/C++/Zig) |
| `just push <file> <ext4\|store>/<dest> [port]` | Side-loads a local file into a running VM running `httpd --allow-upload` |
| `just debug [arch]` | Launches QEMU paused (`-s -S`, `kaslr: no`), generates `build/debug.gdb`, prints GDB/LLDB attach commands |
| `just sym <elf> <load_base_hex> <pc...>` | Host-side PIE crash symbolizer resolving `(pc - load_base)` to `function+0xoffset` + `file:line` |
| `just stone-host <args...>` | Host-side `stone` package CLI (pack, sign, verify, inspect `.stone` bundles on macOS/Linux/CI) |
| `just test` | Run all host unit & doc tests (`cargo test`, including `cairn::mock` L0 app tests) |
| `just test-qemu [arch]` | Run full CI suite (`all` runs host tests + all 3 arches on `-smp 4`, 25/25 PASS) |
| `just test-qemu-direct [arch]` | Run direct `-kernel` boot CI (`aarch64` ARM64 `Image` + `riscv64` OpenSBI, no EDK2/Limine) |
| `just build [arch]` | Build kernel + all userspace ELFs with mandatory PIE (`-C relocation-model=pic`) |
| `just check-all` | Strict `RUSTFLAGS="-D warnings"` check across host + all 3 bare-metal targets |
| `just check-c-header` | Verify `include/cairn.h`, `include/cairn_app.h`, and `include/cairn.hpp` under `-Werror` |
| `just reset-disks [arch]` | Wipe persistent `ext4` and `cairn-store` disk images for clean re-formatting |
| `just version` | Print the workspace version (`just bump-version X.Y.Z` to bump cleanly) |
| `just log` | Show recent Jujutsu (`jj`) history |
| `just clean` | Clean Cargo and generated ESP/initrd/disk/debug artifacts (keeps cached Limine) |

---

## Where to Go Next
- **Write your own Cairn apps & services** (Rust `cairn`, C11, C++20, Zig): [docs/userland-guide.md](./userland-guide.md)
- **Deep dive into Cairn's kernel & wire ABI**: [docs/spec.md](./spec.md)
