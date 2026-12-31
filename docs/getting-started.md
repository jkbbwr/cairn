# Getting Started & User Guide

Everything you need to install prerequisites, boot Cairn OS on macOS, Linux, or inside Docker, and use the shell, graphical desktop, capability workflows (`vouch` / SAK / `run`), storage, networking, `stone` packages, and Layer-2 Linux binaries.

> Just want a quick 10-minute highlights walkthrough? Start with the [**Tour of Cairn OS**](tour.md).  
> Coming from Linux, macOS, or BSD? See [**Coming from Unix to Cairn OS**](coming-from-unix.md) for a deep dive into the capability mental model.  
> Ready to write your own apps or services? See the [**Userland Developer Guide**](userland-guide.md).

---

## 1. Host Setup & `just doctor`

Clone the repository and run the built-in doctor script first — it checks every requirement at once without stopping on the first missing tool and prints copy-pasteable install commands for your OS:

```bash
git clone https://github.com/jkbbwr/cairn.git
cd cairn

./scripts/doctor.sh          # or: just doctor
./scripts/doctor.sh all      # check aarch64, x86_64, and riscv64 toolchains + QEMU
```

### Required Dependencies (Build, Shell, GUI & Unit Tests)
- **Rust (stable via `rustup`)** + bare-metal target(s) + `llvm-tools`:
  ```bash
  rustup target add aarch64-unknown-none
  # Optional multi-arch targets:
  # rustup target add x86_64-unknown-none riscv64gc-unknown-none-elf
  rustup component add llvm-tools
  ```
- **QEMU + EDK2 UEFI firmware**:
  - **macOS (Homebrew)**: `brew install qemu just` (Homebrew `qemu` bundles EDK2 firmware for all 3 architectures).
  - **Debian / Ubuntu / Docker**:
    ```bash
    sudo apt-get update && sudo apt-get install -y \
      build-essential git tar python3 qemu-system-arm qemu-efi-aarch64
    # Add for x86_64 / riscv64:
    # sudo apt-get install -y qemu-system-x86 ovmf qemu-system-misc qemu-efi-riscv64
    ```
- **Host utilities**: `cc`, `python3` (3.9+), `git`, `tar`, `od`, and optionally `just` (`cargo install just` or via package manager).

### Optional Dependencies (Auto-Skipped When Absent)
| Dependency | What It Unlocks | If Absent |
| :--- | :--- | :--- |
| **Zig (`0.14+`)** | Full 32/32 `just test-qemu`, `just stone-repo`, C11/C++20/Zig SDK examples, MicroPython, SQLite, QuickJS, TinyCC, DOOM, and `+cairn` Rust `std` | `just build`, `just shell`, `just gui`, and `just test` work normally and skip the 7 Zig-built Stage-2 extras |
| **Rust `nightly` + `rust-src` + `just install-rust-toolchain aarch64`** | Native Rust `std` & `egui` apps (`cairn-files`, `cairn-edit`, `egui-demo`) | `just gui` skips seeding `cairn-files` & `cairn-edit` cleanly |
| **`e2fsprogs` (`mke2fs`) + `curl` + `unzip`** | `just stage-linux-sysroot` (Alpine Linux `curl`/`jq`/`busybox`/`lua`) & SQLite port | Not needed for native Cairn usage |

> **First run requires internet access** to download Cargo crates and clone Limine (`v9.x-binary`) into `build/limine` (cached afterward).

---

## 2. Booting Cairn (macOS, Linux & Headless Docker)

```bash
# Interactive fish-like shell (-smp 6, -m 4G; HVF on Apple Silicon, TCG elsewhere)
just shell                   # default: aarch64 (or: just shell x86_64 | riscv64)

# Live graphical desktop (VirtIO-GPU + VirtIO-Input + Intel HDA audio)
just gui                     # default: aarch64

# Re-seed Stage-2 binaries into build/store-<arch>.img after rebuilding
just gui --reseed
just shell --reseed

# Share a host directory into Cairn as /host over VirtIO-9P
just gui --host-dir /path/to/share

# Mount build/stone-repo-<arch> as /host for `stone` package installation
just gui --with-repo
```

Without `just`, invoke `./scripts/run-shell.sh aarch64` or `./scripts/run-gui.sh aarch64` directly.

### Useful Environment Overrides
- `CAIRN_SMP=4` / `CAIRN_MEM=2G` — override vCPU count / RAM.
- `CAIRN_TCG=1` — force TCG emulation on Apple Silicon (useful for testing emulated SMMUv3).
- `CAIRN_DISPLAY=vnc=:0` — run `just gui` inside headless Linux or a Docker container and connect with any VNC viewer on port `5900`.
- `CAIRN_AUDIO_BACKEND=none` — disable host audio output (`coreaudio` on macOS, `none` on Linux by default).
- `CAIRN_AUDIO_DUPLEX=1` — enable macOS CoreAudio microphone capture (`hda-duplex`).

### Persistent Disks & Shutting Down
- `just shell` and `just gui` create persistent sparse disk images in `build/ext4-<arch>.img`, `build/store-<arch>.img`, and `build/nvme-<arch>.img`. Files, `cairn-store` objects, snapshots, and logs survive reboots.
- Wipe disks cleanly anytime with `just reset-disks aarch64`.
- **Exit shell session**: type `exit` or press `Ctrl+D` (`init` cleanly respawns a fresh `sh` session).
- **Power off cleanly**: from a normal user shell run `vouch shutdown` (or from SAK Admin Console run `shutdown` / `reboot`).
- **Force-quit QEMU**: press `Ctrl+A` then `X` in the terminal running QEMU.

---

## 3. The Cairn Mental Model

| Linux / macOS | Cairn OS | Key Difference |
| :--- | :--- | :--- |
| Global `PID` (`kill 421`) | Local alias or `@cap` (`revoke probe`) | No global process table — you can only inspect or revoke domains you hold a capability for. |
| Directory tree (`/etc/app/conf`) | Pathless `cairn-store` (`#config app=httpd`) | Native objects live in a CRC32C-verified CoW store indexed by `#labels` and `k=v` tags. `/ext4`, `/boot`, and `/host` still work whenever you want paths. |
| `cd /etc/httpd` | `scope #config app=httpd` | Scopes your prompt (`cairn [#config app=httpd] ▸`): `ls` filters by it and `put` inherits those tags automatically. (`cd /ext4` / `cd store` switches between mounted filesystems and `cairn-store`.) |
| `sudo <cmd>` | `vouch <cmd>` + **SAK** (`sak-ui` / `Ctrl+]`) | No ambient `root` user or setuid binaries. Missing capabilities are reported up front and approved explicitly through a kernel-protected Trusted Path. |
| `systemd` / `systemctl` | `sv` & [`userspace/boot.tree`](../userspace/boot.tree) | Declarative capability + `MemoryQuota` supervision tree with cascading revocation and automatic restart on fault. |
| `man` pages | `describe [svc\|protocol\|caps]` | Live self-describing services (`SVC_OP_DESCRIBE`) plus built-in protocol/opcode/capability docs. |
| `htop` / `/proc` | `top` (TUI) & `gtop` (GUI) | Reads lock-free Ring-0 `SystemTelemetryPage` directly with zero `/proc` parsing. |

---

## 4. Using `cairn-sh` (Interactive Shell)

`cairn-sh` is a fish-inspired interactive shell running isolated at `TrustTier::User`:

- **Syntax highlighting**: valid built-ins and executables highlight green, unknown commands red, paths and `@cap` handles cyan, `#labels` and `k=v` tags magenta/yellow.
- **Inline autosuggestions**: dim ghost text from command history (`→` or `Ctrl+F` accepts).
- **Shell features**: pipelines (`|`), redirections (`>`, `>>`, `<`), command chaining (`&&`, `||`, `;`), background jobs (`&`, `jobs`), `$VAR` / `${VAR:-default}` / `$?`, glob expansion, and `alias`.
- **Keybindings**:
  - `Tab` — context-aware completion (commands, `@cap` aliases, `cairn-store` objects, `#tags`, snapshots, filesystem paths, `stone` subcommands)
  - `↑` / `↓` — history navigation (up to 512 persisted entries)
  - `Ctrl+R` — interactive `reverse-i-search` (`Ctrl+R` cycles backward, `Ctrl+S` forward, `Enter` executes, `Esc`/`Ctrl+G` cancels)
  - `Ctrl+A` / `Ctrl+E` — line start / end
  - `Ctrl+W` / `Ctrl+U` — delete previous word / clear line
  - `Ctrl+L` — clear screen
  - `Ctrl+C` — cancel line or interrupt foreground program

Run `help` for a categorized overview, or `help <command>` for detailed usage.

---

## 5. Using the Graphical Desktop (`fb-svc`)

In `just gui`, **`fb-svc`** owns VirtIO-GPU and VirtIO-Input directly behind the hardware IOMMU and renders unspoofable `TrustTier`-colored window chrome.

### Top Bar & Drawer
- **`[ CAIRN ▾ ]`** (left): Start Menu dynamically populated from `cairn-store` binaries tagged `ui=gui`.
- **`[1] [2] [3]`**: clickable virtual workspaces (also drag any window titlebar onto a workspace pill to move it there!).
- **Window tabs**: click to focus/unminimize any window on the active workspace.
- **Live telemetry & clock** (right): CPU mini-bars, RAM meter, and vDSO wall clock — click to toggle the 280px live Telemetry Drawer.
- **`[SAK]` / `[SAK:N]`** (far right): enters the kernel-protected Trusted Path. When `N > 0`, clicking **`[SAK:N]`** opens/focuses **`sak-ui`** directly; when `N == 0`, it opens the System SAK Admin Shell (`term --sak`).

### Window Manager Shortcuts & Mouse Gestures

| Action | Shortcut / Gesture |
| :--- | :--- |
| Open / close Start Menu | `F1`, `Alt+Space`, or click `[ CAIRN ▾ ]` |
| Toggle Telemetry Drawer | `F12`, `Alt+D`, or click top-right CPU/clock |
| New Terminal | `Super+Enter` or `Alt+N` |
| Launch `gtop` / `gclock` / `tracker` | `Super+T` (or `Super+M`) / `Super+C` / `Super+A` |
| Close focused window | `Super+Q` or click titlebar `[x]` |
| Focus left / down / up / right | `Super+H` / `Super+J` / `Super+K` / `Super+L` |
| Window switcher HUD | `Alt+Tab` (release `Alt` to focus) |
| Switch workspace `1..3` | `Super+1..3` or `Alt+1..3` |
| Toggle Monocle (fullscreen tile) | `Super+F` or click titlebar `[+]` |
| Toggle Floating / PiP mode | `Super+Shift+Space` or click titlebar `[~]` |
| Minimize window | Click titlebar `[_]` |
| Move floating / SAK overlay window | Drag titlebar |
| Resize floating / SAK overlay window | Drag any edge or corner |
| Swap two tiled windows | Drag a tiled window's titlebar onto another tile |
| Move window to workspace `1..3` | Drag window titlebar onto `[1]`, `[2]`, or `[3]` in top bar |
| Resize master/stack split or stack height | Drag the gutter between tiled windows |
| Take PNG screenshot | `Super+Shift+S` (saves to `cairn-store` & `/ext4/screenshots/`) |
| Enter / leave Trusted Path (SAK) | `Ctrl+]` or click `[SAK]` / `[SAK:N]` |
| Terminal copy / paste | Select text with mouse, `Ctrl+Shift+C` / `Ctrl+Shift+V` |
| Terminal scrollback | Mouse wheel or `Shift+PgUp` / `Shift+PgDn` |
| Dismiss desktop toast | Click toast card (or wait ~3.5 s) |

### Bundled GUI vs. Terminal Apps
Cairn keeps terminal utilities and GUI utilities cleanly separated:
- **Terminal / TUI**: `top`, `clock`, `mixer`, `edit`, `dmesg`, `lspci`, `curl`, `ssh`, `dig`, `nc`, `tar`, `hexdump`, `stone`, `shutdown`.
- **GUI (`fb-svc`)**: `term`, `gtop` (live domain inspector — `Enter`/`i` details, `s` sort, `r` reverse, `K` revoke in System tier), `gclock`, `gmixer`, `tracker`, `sak-ui`, plus native `egui` **`cairn-files`** and **`cairn-edit`** (when `+cairn` toolchain is installed).

---

## 6. Capabilities in Daily Use (`vouch`, `sak-ui`, `run`, `Ctrl+]`)

### Universal Missing-Cap Diagnostics & `vouch`
Every program declares its required `tier` and `caps` (`fs`, `fs:r`, `store`, `store:r`, `net`, `proc`, `sys`, `gui`, `audio`) in `[package.metadata.cairn]` (or its `.stone` manifest).

If you invoke a command whose capabilities exceed your current shell (such as `shutdown` or `top` from a `TrustTier::User` shell), Cairn refuses execution cleanly, lists **all missing capabilities**, and suggests:

```text
cairn ▸ vouch shutdown
```

`vouch` submits a pending request to `init`'s SAK Inbox without blocking the desktop:
- **GUI desktop**: a crimson toast appears and `[SAK:N]` lights up. Click `[SAK:N]` to open `sak-ui` and click **`[Approve Once]`** / **`[Approve Run]`** / **`[Deny]`** (or press `o` / `a` / `d`). Inside `sak-ui`, click **`[SAK Shell]`** (or press `t`) to open a full System terminal if needed.
- **Serial shell (`just shell`)**: press **`Ctrl+]`** to switch to the SAK Admin Console, run `inbox` to list pending requests, and run `approve <id>` (or `deny <id>`), then `exit` back to your user shell.

### Attenuating Sandbox (`run`)
Run any binary with strictly reduced privileges:

```text
cairn ▸ run --untrusted --ro --no-net <program> [args...]
```
- `--untrusted`: forces `TrustTier::Untrusted`.
- `--ro`: strips all filesystem and `cairn-store` write rights (`fs:r,store:r`).
- `--no-net`: strips all network capabilities.

---

## 7. Storage: `cairn-store`, `/ext4`, `/boot` & `/host`

### `cairn-store` (Pathless CoW + Tags)
```text
# Put, append, read, stat
cairn ▸ put notes.txt "Hello Cairn" #notes topic=os
cairn ▸ append notes.txt "Second line"
cairn ▸ cat notes.txt
cairn ▸ stat notes.txt

# Query by #label or key=value
cairn ▸ ls                     # newest 25 user objects (hides internal #log)
cairn ▸ ls -a                  # all objects including #log
cairn ▸ ls --tags              # tag index summary
cairn ▸ ls #notes topic=os

# Tag scopes (replaces nested folders)
cairn ▸ scope #config app=httpd
cairn [#config app=httpd] ▸ put server.conf "port = 8080"
cairn [#config app=httpd] ▸ ls
cairn [#config app=httpd] ▸ scope clear

# Mutate tags, seal immutable, delete
cairn ▸ tag notes.txt +pinned priority=high -topic=os
cairn ▸ seal notes.txt
cairn ▸ rm notes.txt           # ERR_PERM once sealed

# O(1) CoW snapshots & atomic rollback
cairn ▸ snap v1
cairn ▸ snap ls
cairn ▸ rollback v1
```

### Mounted Filesystems (`/ext4`, `/boot`, `/host`)
Any argument starting with `/` targets mounted filesystems, or use `cd /ext4` / `cd /host` / `cd store` to switch your working context:

```text
cairn ▸ ls /
cairn ▸ ls /boot/limine
cairn ▸ mkdir /ext4/work
cairn ▸ write /ext4/work/hello.txt "on ext4"
cairn ▸ cp notes.txt /ext4/work/notes.txt
cairn ▸ edit /ext4/work/hello.txt     # interactive TUI editor (Ctrl+S save, Ctrl+Q quit)
cairn ▸ edit notes.txt --set "updated in batch mode"
```

---

## 8. Networking, Services & Observability

Cairn runs `net-svc` + `dns-svc` behind the hardware IOMMU attached to QEMU's SLIRP gateway (`10.0.2.2`, guest IP `10.0.2.15`):

```text
cairn ▸ net                           # NIC MAC, IPv4, gateway, IOMMU
cairn ▸ dns example.com               # DNS lookup via dns-svc
cairn ▸ ping 10.0.2.2 3
cairn ▸ curl -i https://example.com   # pure-Cairn TLS 1.3 HTTPS client
cairn ▸ https https://example.com     # strict X.509 by default (-k to skip)
cairn ▸ dig example.com
cairn ▸ nc 10.0.2.2 8000
cairn ▸ httpd --port 8080 &           # serve cairn-store / /ext4 over HTTP/1.1
cairn ▸ sshd &                        # capability-sandboxed SSH server
```

### Service Introspection & Diagnostics
```text
cairn ▸ describe                      # all services
cairn ▸ describe net                  # live net-svc protocol, ops, stats
cairn ▸ describe caps fs              # capability docs
cairn ▸ logs kmsg 20                  # bounded rotating logs in cairn-store

# Inside SAK Admin Console (Ctrl+]):
cairn-admin ▸ sv                      # supervision tree status
cairn-admin ▸ sv manifest             # print active boot.tree
cairn-admin ▸ ps                      # domain list, tiers, traps, faults, quotas
cairn-admin ▸ top                     # live TUI monitor (or `top --once`)
cairn-admin ▸ dmesg --tail 20         # Ring-0 kmsg buffer
cairn-admin ▸ lspci -v                # PCIe devices + IOMMU
cairn-admin ▸ caps init               # live capability slots
cairn-admin ▸ trace init              # flight-recorder events
cairn-admin ▸ tap 1                   # live OP_RING_TAP inspection
cairn-admin ▸ test                    # run the on-demand integration self-test suite
```

---

## 9. Package Management (`stone`)

Cairn's native package manager **`stone`** installs Ed25519-signed `.stone` bundles atomically into `cairn-store`, taking a pre-transaction CoW snapshot for instant rollback on error or verification failure.

Build the local repo on your host (requires `zig`):

```bash
just stone-repo aarch64
just gui --with-repo
```

Inside Cairn:

```text
cairn ▸ stone repo add local /host
cairn ▸ stone repo update
cairn ▸ stone search
cairn ▸ stone install sqlite --yes
cairn ▸ stone install qjs --yes
cairn ▸ stone install doom --yes      # requires ports/doom/DOOM.wad on host before stone-repo
cairn ▸ stone ls
cairn ▸ stone verify
cairn ▸ stone remove qjs
```

On your host machine, use `just stone-host <pack|sign|verify|inspect ...>` to manage `.stone` archives directly.

---

## 10. Running Unmodified Linux Binaries (`linux-emu`)

`linux-emu` executes unmodified static and dynamic Linux `aarch64` ELF binaries (both musl and glibc) inside a `TrustTier::Untrusted` capability sandbox with `AF_INET`/`AF_UNIX` networking, `ppoll`/`pselect6`/`epoll`, and virtual `/etc/{resolv.conf,hosts,nsswitch.conf}`.

Stage real Alpine Linux v3.21 `aarch64` packages (`curl 8.14.1`, `jq`, `busybox`, `lua`) onto `build/ext4-aarch64.img` from your host:

```bash
just stage-linux-sysroot
just shell
```

Inside Cairn:

```text
cairn ▸ linux-emu /ext4/bin/busybox uname -a
cairn ▸ linux-emu /ext4/usr/bin/jq -n '{hello: "cairn"}'
cairn ▸ linux-emu /ext4/usr/bin/lua -e 'print("2 + 2 =", 2 + 2)'
cairn ▸ linux-emu /ext4/usr/bin/curl -sI https://example.com
```

---

## 11. Host Developer Workflow (`justfile`)

| Command | Description |
| :--- | :--- |
| `just doctor [arch] [--strict]` | Audit all host prerequisites and print copy-pasteable install fixes |
| `just shell [arch] [--reseed]` | Boot interactive serial `cairn-sh` |
| `just gui [arch] [--reseed]` | Boot graphical desktop (`fb-svc`) |
| `just build [arch]` / `just build-slim [arch]` | Build kernel + all userspace ELFs (PIE + frame pointers) |
| `just install-rust-toolchain [arch]` | Build native Rust `std` sysroot & link `+cairn` in `rustup` |
| `just run-app <pkg_or_elf> [args...]` | ~1s direct-boot inner loop for a single crate or `.elf` |
| `just test-app <pkg_or_elf> [expect]` | Automated smoke-test via `cairn-test-harness.py` |
| `just new-app <name> [--lang rust\|c\|cpp\|zig]` | Scaffold a new L0 Cairn application |
| `just push <file> <ext4\|store>/<dest> [port]` | Upload a local file into a running VM running `httpd --allow-upload` |
| `just debug [arch]` | Start QEMU paused with GDB stub (`-s -S`, `kaslr: no`) + `build/debug.gdb` |
| `just sym <elf> <load_base_hex> <pc...>` | Symbolize PIE crash addresses against an ELF |
| `just test` | Run all host unit tests & doc-tests (`cargo test`) |
| `just test-qemu [arch]` | Run full **32/32** QEMU integration test suite |
| `just test-qemu-direct [arch]` | Run direct `-kernel` boot CI (`aarch64` + `riscv64`) |
| `just check-all` / `just clippy` / `just check-c-header` | Strict `-D warnings`, Clippy, and C11/C++20 header checks |
| `just bench` / `just bench-httpd` | Host vs Cairn L0/L1/L2 compute & HTTP/1.1 benchmarks |
| `just reset-disks [arch]` / `just clean` | Reset persistent disks or clean build outputs |
