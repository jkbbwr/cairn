# A 10-Minute Tour of Cairn OS

Want to see what makes **Cairn OS** genuinely different from Linux, macOS, and BSD? Boot the desktop and take these five short stops — every command below works live inside QEMU.

> Haven't checked your host prerequisites yet? Run `just doctor` first (see [Getting Started](getting-started.md)).  
> Coming from Linux, macOS, or BSD? Read [Coming from Unix to Cairn OS](coming-from-unix.md) for the side-by-side mental model.

---

## Stop 1: The Capability Desktop (`just gui`)

Launch the graphical environment (add `--reseed` the first time after a fresh build or update):

```bash
just gui --reseed
# Inside headless Linux/Docker without X11/Wayland:
# CAIRN_DISPLAY=vnc=:0 just gui --reseed
```

When the desktop appears, look at the **unspoofable 36px top bar** drawn directly by `fb-svc` (no application can paint over it):

```text
[ CAIRN ▾ ]  [1] [2] [3]   Terminal · USER             CPU ▂▁▁▁  RAM 12%  14:32:09  [SAK]
```

Try out the window manager right away:
1. Click **`[ CAIRN ▾ ]`** (or press **`F1`** / **`Alt+Space`**) to open the Start Menu, populated dynamically from `cairn-store` binaries tagged `ui=gui`. Launch **Clock** (`gclock`) or **System Monitor** (`gtop`) alongside your terminal.
2. **Switch between tiling and floating/PiP**: click the **`[~]`** button in any window's titlebar (or press **`Super+Shift+Space`**). Drag its titlebar to move, grab any edge or corner to resize (watch the cursor change shape dynamically), or drag its titlebar onto workspace pill **`[2]`** in the top bar to drop it onto another workspace.
3. **Swap tiled windows & resize splits**: drag a tiled window's titlebar over another tiled window to swap them, or drag the gutter between master and stack panes.
4. **Window switcher & live telemetry**: press **`Alt+Tab`** for the translucent switcher HUD, and press **`F12`** (or **`Alt+D`**) to slide open the live 280px System Telemetry Drawer.
5. **Take a screenshot**: press **`Super+Shift+S`**. `fb-svc` hides the cursor, encodes a 24-bit RGB PNG, hands it to `init` to save into both `cairn-store` and `/ext4/screenshots/`, and pops a green **"Screenshot Saved"** toast in the top-right corner! Click a toast to dismiss it early or let it fade after ~3.5 seconds.
6. **Copy & paste in `term`**: drag-select any text in your terminal and press **`Ctrl+Shift+C`** — notice the blue **"Copied to Clipboard"** toast. Paste with **`Ctrl+Shift+V`** (clipboard access is strictly capability-gated to the focused window).

---

## Stop 2: Capability Security You Can Feel (`vouch`, `sak-ui`, `run`)

In Cairn there is **no `root` user and no `sudo`**. Every terminal you open starts at least-privilege **`TrustTier::User`** with only the capabilities it needs.

### Try running a privileged command without caps
In your normal terminal, run:

```text
cairn ▸ shutdown
```

Instead of a cryptic `EPERM`, Cairn inspects the binary's declared capability manifest (`[package.metadata.cairn]`) and prints **every missing capability** up front:

```text
shutdown: missing required capabilities: sys
hint: run with `vouch shutdown` to request temporary approval via SAK
```

### Escalate cleanly with `vouch` + 1-Click SAK
Now request a scoped approval:

```text
cairn ▸ vouch shutdown
```

Watch three things happen immediately:
1. A crimson **"SAK Request Pending"** toast pops up in the top-right corner.
2. The top-right shield pill turns into **`[SAK:1]`**.
3. Click **`[SAK:1]`**! Because a request is waiting, `fb-svc` immediately enters the kernel-protected **Secure Attention Key (SAK)** trusted path (suspending all input to untrusted/user apps) and opens **`sak-ui`** directly as an always-on-top `TrustTier::System` overlay.

Inside `sak-ui`, you see the exact requesting binary, target, and capability (`sys`), with 1-click **`[Approve Once]`**, **`[Approve Run]`**, and **`[Deny]`** buttons (or keyboard `o` / `a` / `d`).
- Click **`[Deny]`** for now so we don't power off mid-tour! Your terminal gets an immediate denial and exits SAK automatically when you close `sak-ui` (`q` or `[x]`).
- Need a full `TrustTier::System` admin shell instead? Click **`[SAK Shell]`** (or press **`t`**) inside `sak-ui`, or press **`Ctrl+]`** anywhere on the desktop.

### Sandbox untrusted commands on the fly with `run`
Want to run a program with *fewer* privileges than your shell? Use `run` to attenuate capabilities downward:

```text
# Run a tool read-only with networking disabled at TrustTier::Untrusted
cairn ▸ run --untrusted --ro --no-net edit /ext4/test.txt
```

Open **`gtop`** (from `[ CAIRN ▾ ] -> System Monitor`), select any running domain, and press **`Enter`** (or **`i`**) to inspect its live `TrustTier`, SQE throughput, page faults, and `MemoryQuota` — or press **`r`** to reverse sort order.

---

## Stop 3: Pathless Storage (`cairn-store`) & `/ext4` Interop

Cairn's native disk is **`cairn-store`** — a crash-safe, CRC32C-checksummed, copy-on-write object store indexed by `#labels` and `key=value` tags instead of brittle folder hierarchies.

```text
# Create tagged objects (created_ns / updated_ns are tracked automatically)
cairn ▸ put notes.txt "First Cairn tour!" #notes topic=tour
cairn ▸ put app.conf "port = 8080" #config app=demo env=dev

# Query by tag or list everything
cairn ▸ ls #config
cairn ▸ ls --tags

# Lock your shell prompt into a tag scope — ls filters and put inherits tags automatically
cairn ▸ scope #config app=demo
cairn [#config app=demo] ▸ put tls.conf "min_version = 1.3"
cairn [#config app=demo] ▸ ls
cairn [#config app=demo] ▸ scope clear

# Seal an object permanently immutable
cairn ▸ seal tls.conf
cairn ▸ rm tls.conf          # -> ERR_PERM (sealed!)

# Instant O(1) CoW snapshots and atomic rollback
cairn ▸ snap before-oops
cairn ▸ put app.conf "BROKEN"
cairn ▸ rollback before-oops
cairn ▸ cat app.conf         # -> back to "port = 8080"!
```

You also have full read-write Linux **`/ext4`** interop (plus read-only **`/boot`** and 9P **`/host`** when launched with `--host-dir` / `--with-repo`):

```text
cairn ▸ cd /ext4
cairn [/ext4] ▸ ls screenshots       # your Super+Shift+S PNGs live right here!
cairn [/ext4] ▸ cd store             # switch back to cairn-store context
```

If you installed the optional `+cairn` Rust `std` toolchain (`just install-rust-toolchain aarch64` before `just gui --reseed`), open **`Files`** (`cairn-files`) and **`Code Editor`** (`cairn-edit`) from the Start Menu — both are native Rust `std` + `egui` apps that browse both `cairn-store` and `/ext4` (and `cairn-files` even has an **`[Elevate / SAK]`** button for runtime write approvals!).

---

## Stop 4: Live Introspection, Self-Describing Services & Resilience

Every Cairn service answers `SVC_OP_DESCRIBE` over its own SPSC ring, and Cairn ships built-in man-style protocol and capability docs right inside `describe`:

```text
# List all running services + live stats
cairn ▸ describe
cairn ▸ describe fb
cairn ▸ describe audio
cairn ▸ describe caps audio          # inspect capability documentation
cairn ▸ describe protocol            # browse wire protocols
```

Press **`Ctrl+]`** (or open `[SAK Shell]`) to enter the `TrustTier::System` Admin Console and explore kernel/service observability:

```text
cairn-admin ▸ sv                     # supervision tree (userspace/boot.tree)
cairn-admin ▸ ps                     # reachable domains, tiers, traps, faults, quotas
cairn-admin ▸ top                    # responsive TUI monitor (press 'q' to exit)
cairn-admin ▸ dmesg --tail 15        # Ring-0 kmsg buffer
cairn-admin ▸ lspci -v               # PCIe devices + IOMMU status
cairn-admin ▸ caps init              # inspect live CSpace capability slots
cairn-admin ▸ trace init             # lock-free flight recorder events
cairn-admin ▸ tap 1                  # live zero-copy OP_RING_TAP inspection
cairn-admin ▸ exit                   # return cleanly to User shell
```

If a GUI app or system service ever faults, Ring-0 prints a register + frame-pointer dump, `crash-svc` symbolizes the backtrace and demangles Rust v0 names automatically, `fb-svc` shows a red **"App Crashed"** toast, and `init` auto-restarts faulted core services from `boot.tree`!

---

## Stop 5: Audio, Transactional Packages (`stone`), and Real Linux Binaries

### Intel HDA Audio
```text
cairn ▸ audio info
cairn ▸ audio melody                 # synthesized melody via audio-svc
cairn ▸ audio play cairn-boot-jingle # play a WAV straight from cairn-store
```
Or launch **`Mixer`** (`gmixer`) and **`MIDI Tracker`** (`tracker`) from the Start Menu for live 4-channel synthesis and real-time mixer sliders.

### Transactional Ed25519-Signed Packages (`stone`)
Build the local signed repository once on your host (`just stone-repo aarch64`, requires `zig`) and launch with `--with-repo`:

```bash
just gui --with-repo
```

Inside Cairn, `/host` is mounted automatically over VirtIO-9P:

```text
cairn ▸ stone repo add local /host
cairn ▸ stone search
cairn ▸ stone install sqlite --yes   # verifies Ed25519 signature, takes pre-install snapshot
cairn ▸ stone install qjs --yes
cairn ▸ stone remove sqlite          # atomic removal with rollback snapshot
```

### Unmodified Linux ELF Binaries (`linux-emu`)
Stage Alpine Linux aarch64 binaries onto your `/ext4` disk once on your host (`just stage-linux-sysroot`), then run real unmodified dynamic Linux binaries inside Cairn's `TrustTier::Untrusted` `linux-emu` sandbox:

```text
cairn ▸ linux-emu /ext4/usr/bin/jq -n '{os: "cairn", layer: 2}'
cairn ▸ linux-emu /ext4/usr/bin/curl -sI https://example.com
```

---

## Where to Go Next

- **Daily operator & shell reference**: [Getting Started & User Guide](getting-started.md)
- **Build your own Cairn apps & services** (Rust `std`, `egui`, `#![no_std]`, C11, C++20, Zig): [Userland Developer Guide](userland-guide.md)
- **Microkernel & wire ABI details**: [Specification](spec.md)
