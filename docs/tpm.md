# Capability-Native TPM 2.0 Architecture & Measured Boot Plan

This document specifies Cairn OS's userspace-only Trusted Platform Module 2.0 service (**`tpm-svc`**, protocol **`cairn.tpm.v1`**), pure `#![no_std]` TCG command marshaling library (**`crates/cairn-tpm`**), 3-architecture hardware discovery (`x86_64` ACPI `TPM2`, `aarch64`/`riscv64` DTB), measured boot chain, `cairn-store` anti-rollback protection, and `vault-svc` hardware-sealed keyslot integration.

It follows Cairn's existing isolated driver-service and security conventions (`vault-svc`, `store-svc`, `broker-svc`, `usb-svc`, and `crates/cairn-store/src/envelope.rs`).

> **Status:** Deferred architectural specification. Implementation phases in Section 7 are tracked as future work and will be executed when scheduled.

---

## 1. Goals & Cairn Threat Model

### 1.1 Design Principle: Zero TPM Stack in Ring-0

Cairn's microkernel contains **zero TPM 2.0 command marshaling, response parsing, policy evaluation, or locality state machines**. Ring-0 provides only two minimal, auditable primitives:

1. **Firmware table discovery (read-only at boot)**: `kernel/src/hw/acpi.rs` extracts the `TPM2` table on `x86_64` (and ACPI-booted `aarch64`), and `kernel/src/hw/dtb.rs` extracts `tcg,tpm-tis-mmio` / `microsoft,tpm-crb` nodes on `aarch64` and `riscv64`. Ring-0 validates alignment and bounds and records a single `TpmMmioInfo` descriptor in `FirmwareHwDesc`.
2. **Scoped capability MMIO mapping (`OP_PLATFORM_MMIO_MAP`)**: Gated behind a dedicated, monotonically attenuated privilege bit **`domain_priv::TPM_MMIO`** (excluded from `DEFAULT_CHILD_SYSTEM`), mapping **only** the validated TPM Locality 0 MMIO page (`MapFlags::USER | MapFlags::READ | MapFlags::WRITE | MapFlags::DEVICE`) to a single exclusive owner domain (`tpm-svc`).

Everything above raw MMIO register loads/stores — TIS FIFO / CRB transport state machines, TCG command/response serialization, SRK/AK lifecycle, PCR policy calculation, NV counter management, and per-client capability ACL enforcement — lives in an isolated `TrustTier::System` userspace domain (**`tpm-svc`**).

### 1.2 Threat Model & Isolation Guarantees

| Threat Vector | Cairn Mitigation |
|---|---|
| **TPM command/response parser bug (Ring-0 compromise)** | Zero TPM parsing in the microkernel. A bug in `crates/cairn-tpm` or `tpm-svc` is confined to `tpm-svc`'s isolated `VSpace` and memory quota; Ring-0, `vault-svc`, and other domains remain intact. |
| **Compromised network or user daemon (`sshd`, `httpd`, `sh`, `term`)** | Unprivileged domains hold **zero** `domain_priv::TPM_MMIO` rights and cannot connect to `tpm-svc` without a `broker-svc` grant. Even if granted `GET_RANDOM` or `QUOTE`, per-client capability bitmasks deny `PCR_EXTEND`, `SEAL`/`UNSEAL` of vault blobs, and `NV_WRITE`. |
| **Malicious PCR spoofing / boot-measurement forgery** | Only `init` (holding the supervisor-issued `tpm_cap::PCR_EXTEND` right) can extend PCR 8–10. Once early boot finishes, `init` caps the boot phase with a separator in PCR 11 and never delegates `PCR_EXTEND` to `vault-svc`, `store-svc`, or any user domain. |
| **Compromised `tpm-svc` attempting DRTM reset** | Ring-0 never maps TPM Locality 3 or Locality 4 (`+0x3000`, `+0x4000`) to `tpm-svc`. Locality 0 hardware privileges cannot reset DRTM PCRs 17–19 or issue `TPM_HASH_*`. |
| **Offline disk theft / evil-maid kernel or `initrd.tar` tampering** | `vault-svc`'s `KeySlotKind::Tpm2Sealed` wraps the volume `DEK` under a TPM-sealed KEK bound to expected PCR 0–10 digests. Booting a modified kernel, `initrd.tar`, or `boot.tree` changes PCR digests, causing the TPM hardware to reject `TPM2_Unseal` with `TPM_RC_POLICY_FAIL`. |
| **Disk / `cairn-store` snapshot rollback attack** | `store-svc` and `vault-svc` verify on-disk volume/revocation epochs against a hardware **TPM NV monotonic counter** (`TPMA_NV_COUNTER`). Reverting disk sectors to an older snapshot (e.g., to reinstate a revoked keyslot or stale `boot.tree`) fails the monotonic floor check. |
| **Physical LPC/SPI bus sniffing (discrete TPMs)** | `SEAL` and `UNSEAL` sensitive payloads are protected over the physical TPM bus using TPM 2.0 salted/bound parameter encryption (`TPMA_SESSION_DECRYPT` / `TPMA_SESSION_ENCRYPT` via AES-128-CFB seeded from the SRK public key). |
| **Compromised `vault-svc` vs. `tpm-svc` blast radius** | `tpm-svc` holds the hardware MMIO window and SRK/AK handles, but never sees `vault-svc`'s decrypted Ed25519/X25519 keys or plaintext `DEK` (it only seals/unseals an intermediate 32-byte `tpm_kek`, which `vault-svc` immediately scrubs after unwrapping its `VaultEnvelope` slot). |

### 1.3 Service Topology & Supervision

```mermaid
flowchart LR
    HW["TPM 2.0 Hardware / swtpm\nCRB or TIS FIFO\nLocality 0 MMIO Only"]
    KERN["Cairn Microkernel (Ring-0)\nACPI TPM2 / DTB Discovery\nOP_PLATFORM_MMIO_MAP + domain_priv::TPM_MMIO"]
    INIT["init (Root Supervisor)\nMeasured Boot Chain\nPCR 8..11 Extend Only"]
    TPM["tpm-svc (System)\ncairn.tpm.v1\nExclusive Locality 0 Owner"]
    BROKER["broker-svc (System)\ncairn.broker.v1\nScoped Grants & tpm_cap ACLs"]
    VAULT["vault-svc (System)\ncairn.vault.v1\nDEK + Signing/ECDH Oracles"]
    STORE["store-svc (System)\ncairn.store.v1\nCoW Object Store + Epoch Floor"]
    ATTEST["Attestation / Admin Clients\n(sshd, sv, future remote-attest)\nQUOTE / GET_RANDOM / PCR_READ"]

    KERN -.->|"Map Locality 0 (4 KiB, Exclusive)"| TPM
    HW <-->|"CRB / TIS FIFO MMIO"| TPM
    INIT -->|"PCR_EXTEND (PCR 8..11) + SHUTDOWN"| TPM
    TPM <-->|"REGISTER / ACL Policies"| BROKER
    BROKER -->|"GRANT_CONNECT (SEAL/UNSEAL/NV)"| VAULT
    BROKER -->|"GRANT_CONNECT (NV_READ/NV_INC)"| STORE
    BROKER -->|"GRANT_CONNECT (QUOTE/PCR_READ/RNG)"| ATTEST
    VAULT <-->|"cairn.tpm.v1 SPSC\nKeySlotKind::Tpm2Sealed"| TPM
    STORE <-->|"cairn.tpm.v1 SPSC\nAnti-Rollback Counter"| TPM
    ATTEST <-->|"cairn.tpm.v1 SPSC\nAttestation Quotes"| TPM
```

### 1.4 Declarative `boot.tree` Integration

Matching `userspace/boot.tree`, `tpm0` starts ahead of `vault0` and `store0` with an explicit tight memory quota (`2M` is ample since `crates/cairn-tpm` is zero-alloc/fixed-buffer) and restricted privilege mask:

```text
supervisor init tier=system {
    service broker elf=broker-svc tier=system quota=4M  restart=on-fault
    service tpm0   elf=tpm-svc    tier=system quota=2M  match=platform:tpm2 priv=tpm-mmio restart=on-fault
    service tty0   elf=tty-svc    tier=system quota=4M  restart=on-fault
    service blk0   elf=blk-svc    tier=system quota=4M  match=pci:1af4:1042 restart=on-fault
    service store0 elf=store-svc  tier=system quota=8M  restart=on-fault
    service vault0 elf=vault-svc  tier=system quota=16M restart=on-fault
    service net0   elf=net-svc    tier=system quota=8M  restart=on-fault
    service fb0    elf=fb-svc     tier=system quota=32M match=pci:1af4:1050 restart=on-fault
}
```

> **Graceful degradation on TPM-less hardware:** When firmware publishes neither an ACPI `TPM2` table nor a DTB TPM node, `match=platform:tpm2` skips spawning `tpm0` (or `OP_PLATFORM_MMIO_MAP` returns `ERR_NOSYS`). `vault-svc` continues operating normally using `KeySlotKind::Argon2idPassphrase` and `KeySlotKind::RawWrappingKey`, while `sv inspect` reports TPM hardware as absent.

---

## 2. Hardware Discovery & Transport Across All 3 Architectures

Cairn already unifies firmware hardware discovery in `kernel/src/hw/mod.rs` (`discover_firmware_hw`) from `kernel/src/hw/acpi.rs` and `kernel/src/hw/dtb.rs`. TPM 2.0 extends the exact same pipeline.

### 2.1 Kernel Discovery Extensions

Add a compact, architecture-neutral descriptor to `kernel/src/hw/mod.rs`:

```rust
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TpmInterfaceKind {
    /// TCG PC Client Platform TPM Profile (PTP) FIFO / TIS 1.3 MMIO.
    TisFifo = 1,
    /// TCG Command Response Buffer (CRB) MMIO.
    Crb = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TpmMmioInfo {
    /// Physical base address of the Locality 0 register/control window (page-aligned).
    pub base_pa: u64,
    /// Validated MMIO window size reported by firmware (clamped to Locality 0..4 max 0x5000).
    pub window_size: u64,
    /// Transport interface kind (TIS FIFO vs. CRB).
    pub interface: TpmInterfaceKind,
    /// Optional offset within `base_pa`'s page to the CRB Control Area (usually `0x0040`).
    pub control_area_offset: u32,
    /// Optional interrupt line (0 = polling fallback).
    pub irq_line: u8,
}
```

#### `x86_64` (and ACPI `aarch64`): ACPI `TPM2` Table (`kernel/src/hw/acpi.rs`)

Extend `inspect_table_phys` in `kernel/src/hw/acpi.rs` to match `b"TPM2" => parse_tpm2(table, info)`. Per the TCG ACPI Specification (Table 6, minimum length `52` bytes):

| Offset | Size | Field | Cairn Handling |
|---:|---:|---|---|
| `0..36` | 36 B | Standard ACPI SDT Header | Signature `b"TPM2"`, validate `length >= 52` |
| `36` | 2 B | `PlatformClass` | `0` = Client, `1` = Server |
| `38` | 2 B | Reserved | Ignored |
| `40` | 8 B | `ControlAreaAddress` (u64 LE) | Physical address of CRB Control Area (typically `0xFED4_0040`; base page `addr & !0xFFF` = `0xFED4_0000`, offset `addr & 0xFFF` = `0x40`) |
| `48` | 4 B | `StartMethod` (u32 LE) | `6` = Memory-mapped TIS/FIFO (`base_pa = 0xFED4_0000`, `TpmInterfaceKind::TisFifo`); `7` = CRB (`TpmInterfaceKind::Crb`); `2` / `8` (ACPI Start / CRB+SMC) logged as unsupported initially and rejected cleanly |

- **TIS/FIFO via ACPI (`StartMethod == 6`)**: On `x86_64` `q35` with `-device tpm-tis`, `ControlAreaAddress` is `0` and the standard PC Client TPM MMIO base is `0xFED4_0000` (5 localities × 4 KiB = `0x5000` bytes, `0xFED4_0000..0xFED4_5000`).
- **CRB via ACPI (`StartMethod == 7`)**: On `x86_64` `q35` with `-device tpm-crb` (and modern Intel/AMD fTPMs), `ControlAreaAddress` is typically `0xFED4_0040` (inside `0xFED4_0000..0xFED4_1000`). If bare-metal firmware places the CRB Control Area in an ACPI NVS page outside `0xFED4_0000`, `parse_tpm2` validates that `ControlAreaAddress != 0` and records `base_pa = control_area & !0xFFF` and `control_area_offset = (control_area & 0xFFF) as u32`.

#### `aarch64` & `riscv64`: DTB Discovery (`kernel/src/hw/dtb.rs`)

Extend `MatchedDevice` and `match_compatible` in `kernel/src/hw/dtb.rs`:

| `compatible` String | `TpmInterfaceKind` | Notes |
|---|---|---|
| `b"tcg,tpm-tis-mmio"` | `TisFifo` | Emitted by QEMU `-device tpm-tis-device` on both `aarch64` `virt` and `riscv64` `virt`, plus real ARM/RISC-V SoCs with MMIO TPMs |
| `b"tcg,tpm-tis-i2c"` | *(future)* | Not MMIO; ignored by MMIO discovery |
| `b"microsoft,tpm-crb"` / `b"tcg,tpm-crb"` | `Crb` | ARM/RISC-V CRB platforms (e.g. fTPM over MMIO) |

From the matched node's `reg` property (decoded with the parent's `#address-cells` / `#size-cells`, exactly like `Ecam`, `SmmuV3`, and `RiscvIommu`), `parse_dtb` records `base_pa = addr` and `window_size = size.min(0x5000)`. Validate `base_pa != 0`, `(base_pa & 0xFFF) == 0`, and `size >= 0x1000`.

### 2.2 Capability-Gated `OP_PLATFORM_MMIO_MAP` & Privilege Bit

Extend `crates/cairn-abi/src/opcodes.rs`:

```rust
pub mod domain_priv {
    pub const PCI_IOMMU: u64    = 1 << 0;
    pub const IRQ: u64          = 1 << 1;
    pub const RING_CREATE: u64  = 1 << 2;
    pub const SYSTEM_POWER: u64 = 1 << 3;
    pub const BOOT_MODULES: u64 = 1 << 4;
    /// Scoped hardware TPM 2.0 Locality 0 MMIO access (`OP_PLATFORM_MMIO_MAP` with `TPM2_LOCALITY0`).
    /// Excluded from `DEFAULT_CHILD_SYSTEM`; must be explicitly granted by `init` to `tpm-svc`.
    pub const TPM_MMIO: u64     = 1 << 5;

    pub const ALL_SYSTEM: u64 = PCI_IOMMU | IRQ | RING_CREATE | SYSTEM_POWER | BOOT_MODULES | TPM_MMIO;
    pub const DEFAULT_CHILD_SYSTEM: u64 = PCI_IOMMU | IRQ | RING_CREATE;
}

pub mod platform_mmio {
    pub const CONSOLE_UART: u64   = 0;
    /// Scoped TPM 2.0 Locality 0 MMIO window (strictly 1 page = 4 KiB).
    pub const TPM2_LOCALITY0: u64 = 1;

    pub const TPM_KIND_TIS_FIFO: u32 = 1;
    pub const TPM_KIND_CRB: u32      = 2;
}
```

#### Kernel Enforcement in `op_platform_mmio_map` (`kernel/src/domain/mem.rs`)

When `sqe.args[0] == platform_mmio::TPM2_LOCALITY0`:
1. **Privilege check**: Require `self.domains[domain_idx].has_priv(domain_priv::TPM_MMIO)` (NOT `PCI_IOMMU`!) — otherwise return `ERR_PERM`.
2. **Presence check**: Look up `TpmMmioInfo` in `HardwareState`. If absent, return `ERR_NOSYS`.
3. **Exclusive ownership check**: Atomically claim `tpm_mmio_owner_domain_id` in `HardwareState`. If another live domain already holds the mapping, return `ERR_BUSY`. When the owning domain is revoked/exits, `domain_cleanup` releases `tpm_mmio_owner_domain_id` so a restarted `tpm-svc` can re-claim cleanly.
4. **Strict Locality 0 mapping**: Validate `dst_va` (`validate_user_va_range(dst_va, PAGE_SIZE as u64)`) and map **exactly one 4 KiB page** (`tpm.base_pa`, `MapFlags::USER | MapFlags::READ | MapFlags::WRITE | MapFlags::DEVICE`).
5. **Metadata return**:
   - `Cqe.result = PAGE_SIZE as i64` (`4096`)
   - `Cqe.aux32 = (tpm.control_area_offset << 16) | (tpm.interface as u32)`
   - `Cqe.aux64 = tpm.base_pa`

*(For bare-metal CRB systems where the firmware's `CRB_CTRL_CMD_LADDR` / `CRB_CTRL_RSP_ADDR` point to a second contiguous page immediately following `base_pa`, Ring-0 inspects those two read-only registers once during boot discovery and permits mapping at most those validated NVS buffer pages — never allowing userspace to supply an arbitrary physical address.)*

### 2.3 Locality 0 vs. Locality 2 / Locality 4 Isolation

Per the TCG PC Client PTP Specification, a standard TPM 2.0 MMIO window spans five 4 KiB localities (`0xFED4_0000..0xFED4_5000`, or `dtb_base + locality * 0x1000`):

| Locality | Offset from Base | Authorized Role | Hardware Capabilities | Cairn Kernel Policy |
|---|---:|---|---|---|
| **Locality 0** | `+0x0000` (4 KiB) | Normal OS (`tpm-svc`) | PCR 0–15 extend, PCR 16/23 debug/app, SRK/AK, Seal/Unseal, Quote, NV counters | **Mapped exclusively to `tpm-svc`** via `platform_mmio::TPM2_LOCALITY0` |
| **Locality 1** | `+0x1000` (4 KiB) | Auxiliary OS environment | Optional OS use; can extend PCR 20–22 | **Unmapped** (not needed in Cairn) |
| **Locality 2** | `+0x2000` (4 KiB) | Dynamic OS / DRTM runtime | Can extend DRTM PCRs 17–22; restricted from Locality 0 | **Unmapped by default**; reserved for future Measured Launch (`TPM2_LOCALITY2`) |
| **Locality 3** | `+0x3000` (4 KiB) | Auxiliary DRTM / MLE | Can extend PCR 17–20 | **Never mapped to userspace** |
| **Locality 4** | `+0x4000` (4 KiB) | Hardware / Firmware / TXT / SKINIT | `TPM_HASH_START/DATA/END`; **resets DRTM PCRs 17–19** | **Strictly hardware/firmware-only — NEVER mapped to any domain** |

Because Ring-0 enforces page-table isolation at 4 KiB granularity and maps **only** `+0x0000..+0x1000` into `tpm-svc`'s `VSpace`, Locality 0 containment is hardware-enforced by the CPU MMU rather than trusting `tpm-svc` to stay out of `+0x2000..+0x4FFF`.

### 2.4 Transport Register Maps & State Machines

Both transports fit cleanly inside the single 4 KiB Locality 0 page and share a common trait in `crates/cairn-tpm`:

```rust
pub trait TpmTransport {
    /// Requests Locality 0, transmits `cmd`, waits for completion, reads response into `rsp`,
    /// relinquishes Locality 0, and returns response byte length.
    fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8]) -> Result<usize, TpmError>;
}
```

#### Transport A: TIS FIFO (`x86_64` `tpm-tis`, `aarch64`/`riscv64` `tpm-tis-device`)

| Offset | Register | Width | Purpose |
|---:|---|---:|---|
| `0x0000` | `TPM_ACCESS_0` | 8-bit | `tpmRegValidSts (bit 7)`, `activeLocality (bit 5)`, `beenSeized (bit 4)`, `requestUse (bit 1)` |
| `0x0018` | `TPM_STS_0` | 32-bit | `stsValid (bit 7)`, `commandReady (bit 6)`, `tpmGo (bit 5)`, `dataAvail (bit 4)`, `Expect (bit 3)`, `burstCount (bits 23:8)` |
| `0x0024` | `TPM_DATA_FIFO_0` | 8/32-bit | Command write / response read FIFO port |
| `0x0030` | `TPM_INTERFACE_ID_0` | 32-bit | `InterfaceType (bits 3:0)`: `0x0` = FIFO 1.3, `0x1` = CRB |
| `0x0F00` | `TPM_DID_VID_0` | 32-bit | Vendor ID (`bits 15:0`) + Device ID (`bits 31:16`) |
| `0x0F04` | `TPM_RID_0` | 8-bit | Revision ID |

**TIS FIFO Transaction Sequence:**
1. Write `requestUse = 1` to `TPM_ACCESS_0`; poll with bounded timeout (via `ClockVdsoPage` monotonic ticks) until `tpmRegValidSts && activeLocality`.
2. Write `commandReady = 1` to `TPM_STS_0`; poll until `commandReady == 1`.
3. Write `cmd[0..cmd.len() - 1]` to `TPM_DATA_FIFO_0` in chunks bounded by `burstCount`, checking `stsValid && Expect == 1`; write the final byte and verify `stsValid && Expect == 0`.
4. Write `tpmGo = 1` to `TPM_STS_0`.
5. Poll `TPM_STS_0` until `stsValid && dataAvail == 1` (yielding via short `OP_WAIT_ANY` timer ticks for long-running crypto like `TPM2_CreatePrimary`, never burning 100% CPU!).
6. Read the 10-byte TPM response header (`tag: u16`, `responseSize: u32`, `responseCode: u32`) from `TPM_DATA_FIFO_0`, validate `10 <= responseSize <= rsp.len()`, then read the remaining `responseSize - 10` bytes respecting `burstCount`. Verify `stsValid && dataAvail == 0`.
7. Write `commandReady = 1` (reset state) and write `activeLocality = 1` to `TPM_ACCESS_0` (relinquish Locality 0).

#### Transport B: CRB (`x86_64` `tpm-crb`, modern Intel/AMD fTPMs)

| Offset | Register | Width | Purpose |
|---:|---|---:|---|
| `0x0000` | `LOC_STATE` | 32-bit | `tpmRegValidSts (bit 7)`, `locAssigned (bit 1)`, `activeLocality (bits 4:2)` |
| `0x0008` | `LOC_CTRL` | 32-bit | `requestAccess (bit 0)`, `relinquish (bit 1)` |
| `0x0030` | `CRB_INTF_ID` | 64-bit | `InterfaceType (bits 3:0) == 0x1` (CRB), VID/DID |
| `0x0040` | `CRB_CTRL_REQ` | 32-bit | `cmdReady (bit 0)`, `goIdle (bit 1)` |
| `0x0044` | `CRB_CTRL_STS` | 32-bit | `tpmSts (bit 0 = error)`, `tpmIdle (bit 1)` |
| `0x0048` | `CRB_CTRL_CANCEL` | 32-bit | Cancel command in flight |
| `0x004C` | `CRB_CTRL_START` | 32-bit | Write `1` to start execution; hardware clears to `0` on completion |
| `0x0058` | `CRB_CTRL_CMD_SIZE` | 32-bit | Max command buffer capacity (typically `3968` bytes) |
| `0x005C` | `CRB_CTRL_CMD_ADDR` | 64-bit | Command buffer PA (typically `base_pa + 0x0080`) |
| `0x0064` | `CRB_CTRL_RSP_SIZE` | 32-bit | Max response buffer capacity (typically `3968` bytes) |
| `0x0068` | `CRB_CTRL_RSP_ADDR` | 64-bit | Response buffer PA (typically `base_pa + 0x0080`) |
| `0x0080` | `CRB_DATA_BUFFER` | 3968 B | Shared command/response MMIO buffer within Locality 0 page |

**CRB Transaction Sequence:**
1. Write `LOC_CTRL.requestAccess = 1`; poll `LOC_STATE` until `tpmRegValidSts && locAssigned && activeLocality == 0`.
2. Write `CRB_CTRL_REQ.cmdReady = 1`; poll until `CRB_CTRL_REQ.cmdReady == 0`.
3. Copy `cmd` into `CRB_DATA_BUFFER` (`<= CRB_CTRL_CMD_SIZE`), issue a memory write barrier (`core::sync::atomic::fence(Ordering::Release)`), and write `CRB_CTRL_START = 1`.
4. Poll `CRB_CTRL_START` until `0` (checking `CRB_CTRL_STS.tpmSts == 0`, with bounded timeout + `CRB_CTRL_CANCEL = 1` on timeout).
5. Issue a read barrier (`fence(Ordering::Acquire)`), read 10-byte response header from `CRB_DATA_BUFFER`, validate `10 <= responseSize <= rsp.len().min(CRB_CTRL_RSP_SIZE)`, and copy full response out.
6. Write `CRB_CTRL_REQ.goIdle = 1` and `LOC_CTRL.relinquish = 1`.

---

## 3. Wire Protocol (`cairn.tpm.v1`) & Capability Attenuation

`tpm-svc` uses Cairn's standard multi-client `RpcServer` pattern (`crates/cairn-svc/src/tpm.rs`): one privileged supervisor ring from `init` plus up to `MAX_TPM_CLIENTS = 8` isolated client SPSC rings attached after `broker-svc` (`cairn.broker.v1`) authorization.

### 3.1 Per-Client Capability Attenuation (`tpm_cap::*`)

Every client slot attached to `tpm-svc` is assigned an immutable capability bitmask by `init` / `broker-svc` at connection time (zero dynamic privilege escalation):

```rust
pub mod tpm_cap {
    /// Query status, hardware properties, and read PCR digests (`STATUS`, `PCR_READ`).
    pub const READ_INFO: u32  = 1 << 0;
    /// Draw hardware TRNG bytes (`GET_RANDOM`).
    pub const RANDOM: u32     = 1 << 1;
    /// Extend PCRs (`PCR_EXTEND`) — STRICTLY restricted to `init` / boot-chain supervisor.
    pub const PCR_EXTEND: u32 = 1 << 2;
    /// Seal and unseal blobs under the SRK (`SEAL`, `UNSEAL`) — granted to `vault-svc`.
    pub const SEAL_UNSEAL: u32 = 1 << 3;
    /// Generate hardware-signed PCR attestation quotes (`QUOTE`).
    pub const QUOTE: u32      = 1 << 4;
    /// Read TPM NV indices / monotonic counters (`NV_READ`).
    pub const NV_READ: u32    = 1 << 5;
    /// Increment or write TPM NV indices (`NV_WRITE` / `NV_INCREMENT`) — scoped by NV index ACL!
    pub const NV_WRITE: u32   = 1 << 6;
    /// Supervisor shutdown (`SHUTDOWN`) — `init` only.
    pub const ADMIN: u32      = 1 << 7;
}
```

#### Default Domain ACL Matrix

| Client Domain | `TrustTier` | Permitted `tpm_cap` Mask | NV Index Ownership Scope |
|---|---|---|---|
| `init` (supervisor ring) | `System` | `READ_INFO \| RANDOM \| PCR_EXTEND \| ADMIN` | None (boot measurements only) |
| `vault-svc` | `System` | `READ_INFO \| RANDOM \| SEAL_UNSEAL \| NV_READ \| NV_WRITE` | `0x0140_0002` (vault revocation epoch) only |
| `store-svc` | `System` | `READ_INFO \| NV_READ \| NV_WRITE` | `0x0140_0001` (`cairn-store` anti-rollback floor) only |
| `sshd` / attestation daemon | `User` | `READ_INFO \| RANDOM \| QUOTE` | None |
| Arbitrary `User` / `Untrusted` app | `User`/`Untrusted` | Denied at `broker-svc` (`ERR_PERM`) or `RANDOM` only if explicitly granted | None |

Any RPC whose opcode requires a bit absent from the client slot's `tpm_cap` mask — or whose `nv_index` falls outside the client's assigned NV range — is rejected immediately with `errno::ERR_PERM` before touching the TPM hardware.

### 3.2 Wire Opcodes (`tpm_op::*`)

All slab-bearing SQEs pass through `RpcServer::acquire_slab_range(slab, inflight, sqe, true)` for anti-TOCTOU validation before any read/write, and release the slot before emitting the CQE. Request buffers sit in slab slot `0`; response buffers sit in slab slot `1`.

| Opcode | Value | Required Cap | Slab / Args Layout | Reply & Behavior |
|---|---:|---|---|---|
| `STATUS` | `1` | `READ_INFO` | Resp slot 1: `TpmStatus` (32 B: `flags`, `interface_kind`, `vendor_id`, `device_id`, `fw_version_hi/lo`, `pcr_banks_mask`, `srk_ready`, `ak_ready`, `requests_served`) | Returns live hardware identity & telemetry |
| `GET_RANDOM` | `2` | `RANDOM` | `args[0] = requested_bytes` (`1..=64`); Resp slot 1 receives raw hardware TRNG bytes | Executes `TPM2_GetRandom` (looping if hardware returns a short chunk); returns exact byte count |
| `PCR_READ` | `3` | `READ_INFO` | `args[0] = pcr_mask` (24-bit SHA-256 PCR bitmask, bits `0..23`); Resp slot 1: `[update_counter: u32][count: u16][{pcr_index: u8, digest: [u8; 32]}...]` | Executes `TPM2_PCR_Read` (chunked 8 PCRs per TPM command if >8 bits set) |
| `PCR_EXTEND` | `4` | `PCR_EXTEND` | `args[0] = pcr_index` (`8..=15` or `16`/`23`; **PCR 0–7 rejected with `ERR_PERM`**); Req slot 0: 32-byte SHA-256 digest | Extends SHA-256 bank via `TPM2_PCR_Extend` (`PCR_new = SHA-256(PCR_old \|\| digest)`). Strictly `init`-only |
| `SEAL` | `5` | `SEAL_UNSEAL` | Req slot 0: `[pcr_mask: u32][flags: u32][expected_pcr_digest: 32 B (or all-zero = snapshot current PCRs)][auth_value: bytes16][secret: bytes16 (1..=128 B)]`; Resp slot 1: `[blob_version: u16][pcr_mask: u32][pub_len: u16][priv_len: u16][tpm2b_public][tpm2b_private]` | Computes `TPM2_PolicyPCR` (+ `TPM2_PolicyAuthValue` if `auth_value` non-empty) via `TPM_SE_TRIAL`, creates a `TPM_ALG_KEYEDHASH` object under the ECC P-256 SRK with parameter encryption, scrubs plaintext secret from local stack/slab, and returns opaque sealed blob |
| `UNSEAL` | `6` | `SEAL_UNSEAL` | Req slot 0: `[auth_value: bytes16][sealed_blob: bytes16]`; Resp slot 1: raw unsealed secret bytes | Loads blob under SRK (`TPM2_Load`), starts `TPM_SE_POLICY` session, executes `TPM2_PolicyPCR` (+ `TPM2_PolicyAuthValue`), executes `TPM2_Unseal` with response parameter encryption, flushes transient handle (`TPM2_FlushContext`), writes plaintext to caller's private slab slot 1, and **immediately volatile-zeroizes** all `tpm-svc` stack/heap copies. Returns `ERR_PERM` on `TPM_RC_POLICY_FAIL` / `TPM_RC_AUTH_FAIL` |
| `QUOTE` | `7` | `QUOTE` | Req slot 0: `[pcr_mask: u32][nonce: bytes16 (16..=64 B)]`; Resp slot 1: `[ak_pub_x: 32 B][ak_pub_y: 32 B][attest: bytes16][sig_r: 32 B][sig_s: 32 B]` | Executes `TPM2_Quote` under the TPM-resident ECDSA-P256 Attestation Key (AK) over `pcr_mask` + `qualifyingData = nonce`, returning `TPMS_ATTEST` and raw ECDSA-SHA256 signature |
| `NV_READ` | `8` | `NV_READ` | `args[0] = nv_index`, `args[1] = max_len`; Resp slot 1: raw NV bytes (8-byte big-endian `u64` for `TPMA_NV_COUNTER` indices) | Validates caller's NV index ACL, executes `TPM2_NV_Read` |
| `NV_WRITE` | `9` | `NV_WRITE` | `args[0] = nv_index`, `args[1] = op_mode` (`0 = INCREMENT_COUNTER`, `1 = WRITE_RAW`); Req slot 0: payload (empty for `INCREMENT_COUNTER`, `<= 64 B` for `WRITE_RAW`) | Validates caller's NV index ACL; for `INCREMENT_COUNTER` executes `TPM2_NV_Increment` and returns the new 64-bit counter value in `Cqe.aux64` |
| `SHUTDOWN` | `10` | `ADMIN` | Supervisor-only (`ERR_PERM` from non-supervisor) | Flushes any transient handles, executes `TPM2_Shutdown(TPM_SU_CLEAR)`, relinquishes Locality 0, replies `OK`, emits `TPM_SVC_SHUTDOWN_MARKER` (`0xCAFE_BABE_0000_0024`), and parks cleanly |
| `SVC_OP_DESCRIBE` | `65535` | Any | Standard `RpcServer::handle_describe` | Human-readable status for `sv inspect tpm0`: transport (`CRB`/`TIS`), vendor/device ID, firmware version, SRK/AK status, PCR 8–11 summary, NV counter epochs, and requests served |

---

## 4. `vault-svc` Integration (`KeySlotKind::Tpm2Sealed`) & SAK Recovery

`crates/cairn-store/src/envelope.rs` already reserves `KeySlotKind::Tpm2Sealed = 2` inside `VaultEnvelope` (`CAIRN_VAULT_ENVELOPE_MAGIC = *b"CVLT"`, version `1`, `MAX_KEY_SLOTS = 4`, fixed `KEY_SLOT_WIRE_LEN = 92` bytes per slot). Integrating TPM 2.0 requires **zero breaking changes** to existing `CVLT` v1 envelopes.

### 4.1 Mapping `Tpm2Sealed` onto `VaultEnvelope` v1 + `CVDB`

Instead of sealing the volume's master `DEK` directly as a raw TPM object (which would require changing the `DEK` or re-encrypting volume data whenever PCRs change), Cairn preserves the LUKS2-style two-level key hierarchy:

1. **Enrollment (`vault_op::ADD_TPM2_SLOT`, requires unlocked vault)**:
   - `vault-svc` draws a fresh 32-byte random `tpm_kek` and 12-byte `nonce` from `OP_RANDOM` (optionally XOR-mixed with `tpm_op::GET_RANDOM`).
   - `vault-svc` calls `tpm_op::SEAL` over `tpm_kek` bound to `pcr_mask` (default: PCRs `0..=10` on UEFI/Limine or `8..=10` on direct boot) and optional PIN `auth_value`, receiving the opaque `tpm2_sealed_blob` (~240–320 bytes).
   - `vault-svc` computes `blob_id = SHA-256("CAIRN-TPM2-BLOB-V1" || tpm2_sealed_blob)[0..16]`.
   - `vault-svc` wraps the existing `DEK` into a free `VaultEnvelope` slot with `kind = KeySlotKind::Tpm2Sealed`:
     - `slot.salt[0..16]` = `blob_id` (16-byte cryptographic commitment to the companion TPM blob).
     - `slot.argon2_params` fields carry structured TPM policy metadata: `m_cost_kib = pcr_mask`, `t_cost = tpm_slot_flags` (e.g. `bit 0 = pin_required`, `bit 1 = nv_epoch_bound`), `lanes = nv_epoch_lo`.
     - `KeySlot::build_aad` automatically authenticates `(version, slot_id, KeySlotKind::Tpm2Sealed, blob_id, pcr_mask, flags, nv_epoch_lo)` inside the AES-256-GCM tag protecting `wrapped_dek`! An attacker cannot swap blobs, downgrade `pcr_mask`, or change slot types without failing GCM verification.
   - `vault-svc` immediately volatile-zeroizes `tpm_kek` (`Drop` on `Kek`), stores `tpm2_sealed_blob` in a companion `cairn-store` object (`name:vault.tpm2.slot<N>`, `#vault`) or in an optional trailing TLV section of `CVDB` v2, and persists the updated envelope.

2. **Unattended Boot Unlock (`vault_op::UNLOCK_TPM2`)**:
   - At boot, after `init` finishes measuring PCR 8–10 and starts `vault-svc` (importing `CVDB` into the fail-closed `LOCKED` state), `init` invokes `vault_op::UNLOCK_TPM2`.
   - `vault-svc` locates the active `KeySlotKind::Tpm2Sealed` slot, verifies `SHA-256("CAIRN-TPM2-BLOB-V1" || tpm2_sealed_blob)[0..16] == slot.salt`, and sends `tpm2_sealed_blob` to `tpm-svc` via `tpm_op::UNSEAL`.
   - If the boot chain is untampered, the TPM unseals and returns `tpm_kek` into `vault-svc`'s slab. `vault-svc` unwraps the `DEK` via `slot.unwrap_dek(version, &tpm_kek)`, volatile-zeroizes `tpm_kek` immediately, decrypts its managed Ed25519/X25519/AES keys into isolated RAM, and enters `UNLOCKED`.
   - **Boot-phase cap**: Immediately after `vault-svc` unlocks (or fails to unlock), `init` extends PCR 11 with the post-boot separator (`EV_SEPARATOR`). Any later attempt to call `tpm_op::UNSEAL` with the boot-sealed blob will fail inside the TPM until the next clean reboot!

3. **PCR Drift & Trusted-Path SAK Recovery Fallback**:
   - Whenever a legitimate kernel, `initrd.tar`, or `boot.tree` update changes PCR 0–10 (or if an attacker tampers with the boot chain), `tpm_op::UNSEAL` returns `ERR_PERM` (`TPM_RC_POLICY_FAIL`).
   - `vault-svc` remains **fail-closed `LOCKED`**, emits an auditable console/compositor notice (`[vault] TPM2 unseal denied (PCR mismatch); enter SAK recovery`), and prompts on the trusted path (`Ctrl+]` `[SAK ADMIN]` in `fb-svc` / `tty-svc`).
   - The operator authenticates against the backup `KeySlotKind::Argon2idPassphrase` slot (`vault_op::UNLOCK_PASSPHRASE`).
   - Once the operator verifies the update is legitimate, running `vault reseal` (`vault_op::RESEAL_TPM2_SLOT`) generates a fresh `tpm_kek`, seals it to the new current PCR 0–10 state (or signed future PCR policy), replaces the `Tpm2Sealed` slot in-place without re-encrypting the volume `DEK`, and increments the vault NV epoch counter if revoking an old slot.

### 4.2 Planned `cairn.vault.v1` Opcode Additions

| New Opcode | Value | Behavior |
|---|---:|---|
| `ADD_TPM2_SLOT` | `16` | Requires unlocked vault; generates `tpm_kek`, calls `tpm-svc` `SEAL`, populates a `KeySlotKind::Tpm2Sealed` slot, returns `slot_id` + opaque `tpm2_sealed_blob` |
| `UNLOCK_TPM2` | `17` | Calls `tpm-svc` `UNSEAL` with stored blob (+ optional PIN `auth_value`), unwraps `DEK` via `KeySlot::unwrap_dek`, decrypts managed keys, zeroizes `tpm_kek` |
| `RESEAL_TPM2_SLOT` | `18` | Requires unlocked vault (e.g. after SAK passphrase recovery); atomically replaces an existing `Tpm2Sealed` slot against current/target PCRs |

---

## 5. Measured Boot Chain & Anti-Rollback

### 5.1 End-to-End PCR Allocation (SHA-256 Bank)

Cairn uses exclusively the **SHA-256 PCR bank** (`TPM_ALG_SHA256 = 0x000B`; SHA-1 bank is never relied upon for policy sealing).

| PCR | Measured By | Contents Measured | Seal Default? |
|---:|---|---|---|
| **0** | UEFI / EDK2 Firmware | Core platform firmware (SRTM, PEI/DXE volumes) | Yes (UEFI) |
| **1** | UEFI / EDK2 Firmware | Platform configuration, SMBIOS, ACPI/DTB hardware tables | Optional |
| **2–3** | UEFI / EDK2 Firmware | Option ROMs / third-party UEFI drivers | No |
| **4** | UEFI / Limine | Boot Manager & Limine EFI binary (`BOOT*.EFI`) + Cairn kernel ELF | Yes (UEFI) |
| **5** | UEFI / Limine | GPT partition table & boot configuration (`limine.conf`) | Optional |
| **7** | UEFI / EDK2 Firmware | Secure Boot state, PK/KEK/db/dbx certificates | Yes (UEFI) |
| **8** | `init` → `tpm-svc` | Full SHA-256 digest of `initrd.tar` mapped via `OP_BOOT_MODULE_MAP` | **Always** |
| **9** | `init` → `tpm-svc` | Active `boot.tree` supervision policy + kernel boot parameters | **Always** |
| **10** | `init` → `tpm-svc` | Signed `stone` package trust root (Ed25519 pubkey set) + verified manifest digests | **Always** |
| **11** | `init` → `tpm-svc` | Boot-phase boundary separator (`EV_SEPARATOR` extended right after `vault-svc` auto-unlock so boot secrets cannot be unsealed post-boot) | **Always** |
| **16** | Debug / Self-Test | Resettable debug PCR (`TPM2_PCR_Reset` allowed in Locality 0); used by CI & unit tests | Never |

#### Measured Boot Flow in `init`

```text
[Firmware / EDK2 / Limine]
   ├── Measures firmware, Secure Boot, Limine, kernel ELF -> PCR 0..7
   ▼
[Cairn Kernel (Ring-0)]
   ├── Discovers ACPI TPM2 or DTB tcg,tpm-tis-mmio / tpm-crb -> HardwareState
   ├── Spawns `init` (domain 1, domain_priv::ALL_SYSTEM including TPM_MMIO)
   ▼
[init — Early Measured Boot]
   ├── 1. Maps `initrd.tar` read-only via OP_BOOT_MODULE_MAP and hashes it in RAM (SHA-256)
   ├── 2. Spawns `tpm-svc` with explicit mask `EXPLICIT_MASK | TPM_MMIO`
   ├── 3. `tpm-svc` runs TPM2_Startup(CLEAR) + SelfTest + SRK/AK init
   ├── 4. `init` extends:
   │      • PCR 8  <- SHA-256("CAIRN-PCR8-INITRD-V1" || initrd.tar bytes)
   │      • PCR 9  <- SHA-256("CAIRN-PCR9-BOOTTREE-V1" || active boot.tree bytes)
   │      • PCR 10 <- SHA-256("CAIRN-PCR10-STONE-V1" || Ed25519 trust anchors + manifests)
   ├── 5. Spawns `broker-svc`, `blk-svc`, `store-svc`, `vault-svc` (NONE receive PCR_EXTEND)
   ├── 6. `store-svc` checks `sb.txg` / security epoch >= TPM NV counter `0x0140_0001`
   ├── 7. `vault-svc` attempts `UNLOCK_TPM2` (PCR 0..10 + PCR 11 == all-zeros)
   ├── 8. `init` extends PCR 11 <- SHA-256("CAIRN-PCR11-BOOT-DONE-V1")  [caps boot window!]
   └── 9. Proceeds to `net-svc`, `fb-svc`, user domains (or SAK recovery prompt if step 7 failed)
```

> **Direct-boot (`-kernel` without EDK2/Limine):** On `aarch64` / `riscv64` direct-boot QEMU runs, firmware does not populate PCR 0–7 (they remain all-zero after `TPM2_Startup(CLEAR)`). `init` detects the all-zero PCR 0 state, logs `[tpm ] direct-boot mode: sealing against OS PCRs 8..11`, and still enforces full OS-layer measurement and PCR 11 boot-window capping.

### 5.2 Anti-Rollback via TPM NV Monotonic Counters

Discrete TPM 2.0 chips store NV indices in internal EEPROM/flash with finite write endurance (typically 100,000–1,000,000 cycles). Therefore, Cairn does **not** increment a TPM NV counter on every `cairn-store` CoW transaction (`txg`). Instead, Cairn defines two coarse-grained **security epoch monotonic counters** (`TPM_NT_COUNTER`, `TPMA_NV_ORDERLY | TPMA_NV_OWNERWRITE | TPMA_NV_AUTHREAD`):

| NV Handle | Owner Service | Purpose & Increment Policy |
|---|---|---|
| `0x0140_0001` | `store-svc` | **`cairn-store` Volume Security Epoch**: Stored in the `CairnStore` superblock (`security_epoch: u64`, verified by CRC32C). Checked on every mount (`sb.security_epoch >= nv_read(0x0140_0001)` -> refuse mount with `ERR_PERM` on rollback!). Incremented only on security-critical commits: `boot.tree` updates, `stone` package upgrades/revocations, or explicit `store checkpoint --epoch`. |
| `0x0140_0002` | `vault-svc` | **Vault Key-Revocation Epoch**: Embedded in `VaultEnvelope` / `CVDB` authenticated metadata. Checked on `IMPORT_ENVELOPE` (`cvdb.revocation_epoch >= nv_read(0x0140_0002)`). Incremented whenever a keyslot (`revoke_slot`) or managed key (`REVOKE_KEY`) is revoked, preventing an offline attacker from replaying an older `CVDB` snapshot that still contains a compromised passphrase slot or revoked signing key. |

---

## 6. Pure `#![no_std]` TPM 2.0 Command Builder (`crates/cairn-tpm`)

Core protocol logic lives in a standalone `#![no_std]` crate **`crates/cairn-tpm/`** (zero external dependencies beyond `cairn-crypto` for SHA-256/AES-128-CFB/HMAC-SHA256/zeroization), natively unit-testable on macOS/Linux via `cargo test` against golden TCG command/response byte vectors and mock TIS/CRB MMIO registers.

### 6.1 Crate Layout & Zero-Alloc Marshaling

```text
crates/cairn-tpm/
├── Cargo.toml
└── src/
    ├── lib.rs          # TpmClient<T: TpmTransport>, TpmError, TPM_RC_* mapping
    ├── types.rs        # TCG constants (TPM_ST_*, TPM_CC_*, TPM_ALG_*, TPM_RH_*, TPMA_*)
    ├── wire.rs         # Strict big-endian TpmWriter / TpmReader over fixed &[u8] / &mut [u8]
    ├── session.rs      # Password, HMAC, Policy, and AES-128-CFB parameter-encryption sessions
    ├── commands.rs     # Minimal TCG Part 3 command builders & response parsers
    └── transport/
        ├── mod.rs      # TpmTransport trait + volatile MMIO helpers + bounded timeout clock trait
        ├── tis.rs      # TIS FIFO 1.3 driver (burstCount, Expect, dataAvail, locality mgmt)
        └── crb.rs      # CRB driver (LOC_CTRL, CRB_CTRL_REQ/START, 3968 B data buffer)
```

All TPM 2.0 wire integers are **big-endian** (`u16::to_be_bytes`, `u32::to_be_bytes`, `u64::to_be_bytes`). `TpmWriter` / `TpmReader` enforce checked bounds on every `TPM2B_*` length-prefixed buffer and `TPML_*` list count so malformed responses from faulty or hostile hardware can never panic or overflow.

### 6.2 Minimal TCG TPM 2.0 Command Subset

Implementing only the 16 commands below covers 100% of Cairn's measured boot, hardware TRNG, vault sealing/unsealing, remote attestation, and anti-rollback requirements:

| TCG Command | Code (`TPM_CC_*`) | Auth / Session | Cairn Purpose |
|---|---:|---|---|
| `TPM2_Startup` | `0x0000_0144` | `NO_SESSIONS` | Initialize TPM (`TPM_SU_CLEAR`); accept `TPM_RC_INITIALIZE` (`0x100`) if UEFI already started TPM |
| `TPM2_SelfTest` | `0x0000_0143` | `NO_SESSIONS` | Run `fullTest = YES` before trusting crypto outputs |
| `TPM2_GetCapability` | `0x0000_017A` | `NO_SESSIONS` | Query vendor/FW (`TPM_CAP_TPM_PROPERTIES`), SHA-256 PCR bank (`TPM_CAP_PCRS`), persistent handles |
| `TPM2_GetRandom` | `0x0000_017B` | `NO_SESSIONS` | Draw up to 64 bytes of hardware TRNG entropy |
| `TPM2_PCR_Read` | `0x0000_017E` | `NO_SESSIONS` | Read SHA-256 PCR digests + `pcrUpdateCounter` |
| `TPM2_PCR_Extend` | `0x0000_0182` | `SESSIONS` (`TPM_RS_PW`) | Extend SHA-256 digest into PCR 8–11 (and PCR 16 for tests) |
| `TPM2_CreatePrimary` | `0x0000_0131` | `SESSIONS` (`TPM_RS_PW`) | Derive deterministic **ECC NIST P-256 Storage Root Key (SRK)** under `TPM_RH_OWNER` (`fixedTPM \| fixedParent \| sensitiveDataOrigin \| userWithAuth \| restricted \| decrypt`, AES-128-CFB symmetric wrapper) |
| `TPM2_EvictControl` | `0x0000_0120` | `SESSIONS` (`TPM_RS_PW`) | Optionally persist SRK at standard TCG handle `0x8100_0001` (and AK at `0x8101_0001`) to avoid re-derivation latency on every boot |
| `TPM2_StartAuthSession` | `0x0000_0176` | `NO_SESSIONS` | Create `TPM_SE_TRIAL` (compute `authPolicy` for sealing), `TPM_SE_POLICY` (live unseal), or salted `TPM_SE_HMAC` with `AES-128-CFB` parameter encryption |
| `TPM2_PolicyPCR` | `0x0000_017F` | `NO_SESSIONS` | Bind policy session digest to SHA-256 PCR selection + expected PCR hash |
| `TPM2_PolicyAuthValue` | `0x0000_016B` | `NO_SESSIONS` | Require caller-supplied PIN/authValue in addition to PCR policy |
| `TPM2_PolicyGetDigest` | `0x0000_0189` | `NO_SESSIONS` | Extract final 32-byte `authPolicy` digest from a `TPM_SE_TRIAL` session |
| `TPM2_Create` | `0x0000_0153` | `SESSIONS` (SRK + Encrypt) | Seal ≤128-byte secret (`TPM_ALG_KEYEDHASH`, `fixedTPM \| fixedParent`, `authPolicy`) into `(TPM2B_PUBLIC, TPM2B_PRIVATE)` |
| `TPM2_Load` | `0x0000_0157` | `SESSIONS` (SRK) | Load `(TPM2B_PUBLIC, TPM2B_PRIVATE)` into a transient TPM handle |
| `TPM2_Unseal` | `0x0000_015E` | `SESSIONS` (Policy + Encrypt) | Unseal secret if live PCRs satisfy `authPolicy`; hardware enforces `TPM_RC_POLICY_FAIL` otherwise |
| `TPM2_Quote` | `0x0000_0158` | `SESSIONS` (AK) | Sign `TPMS_ATTEST` (selected SHA-256 PCRs + nonce) with ECDSA-P256 Attestation Key |
| `TPM2_NV_DefineSpace` / `NV_Read` / `NV_Increment` / `NV_Write` | `0x012A` / `0x014E` / `0x0134` / `0x0137` | `SESSIONS` (`TPM_RS_PW`) | Provision and advance 64-bit `TPM_NT_COUNTER` anti-rollback indices |
| `TPM2_FlushContext` | `0x0000_0165` | `NO_SESSIONS` | Free transient object/session handles immediately (discrete TPMs only have ~3 transient slots!) |
| `TPM2_Shutdown` | `0x0000_0145` | `NO_SESSIONS` | Clean `TPM_SU_CLEAR` state flush before system poweroff/reboot |

### 6.3 SRK Template & Transient Slot Hygiene

- **Why ECC NIST P-256 for SRK & AK (not RSA-2048)**: Generating an RSA-2048 primary key on a discrete TPM can take 5–30 seconds; ECC P-256 (`TPM_ECC_NIST_P256`) takes ~50–150 ms on hardware and <5 ms in `swtpm`, matches TCG's modern L-2 SRK profile, and keeps `TPM2B_PUBLIC` compact (~100 bytes).
- **Strict `TPM2_FlushContext` discipline**: Real hardware TPMs typically expose only 3 transient object slots and 3 active session slots (`TPM_RC_OBJECT_MEMORY` / `TPM_RC_SESSION_MEMORY` if leaked). `TpmClient` wraps every transient handle and session in an RAII guard (`ScopedTpmHandle`) that always issues `TPM2_FlushContext` on drop/error.

---

## 7. QEMU + `swtpm` Testing & CI Plan

All three Cairn architectures (`x86_64`, `aarch64`, `riscv64`) support full TPM 2.0 emulation in QEMU using **`swtpm`** (available via `brew install swtpm` on macOS and `apt-get install swtpm swtpm-tools` on Ubuntu CI runners).

### 7.1 Starting `swtpm` (Per-Run Isolated State)

```sh
TPM_DIR="$(mktemp -d /tmp/cairn-swtpm.XXXXXX)"
swtpm socket \
    --tpm2 \
    --tpmstate "dir=${TPM_DIR}" \
    --ctrl "type=unixio,path=${TPM_DIR}/swtpm-sock" \
    --log "level=10,file=${TPM_DIR}/swtpm.log" \
    --daemon
```

### 7.2 Exact QEMU Device Flags Across All 3 Architectures

Append the following flags to Cairn's existing QEMU invocations in `scripts/test-qemu.sh`:

#### `x86_64` (`-M q35`, ACPI `TPM2` table)
- **CRB transport (primary)**:
  ```sh
  -chardev "socket,id=chrtpm,path=${TPM_DIR}/swtpm-sock" \
  -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-crb,tpmdev=tpm0
  ```
- **TIS FIFO transport (secondary CI matrix test)**:
  ```sh
  -chardev "socket,id=chrtpm,path=${TPM_DIR}/swtpm-sock" \
  -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-tis,tpmdev=tpm0
  ```

#### `aarch64` (`-M virt,gic-version=3,iommu=smmuv3`, DTB `tcg,tpm-tis-mmio`)
```sh
-chardev "socket,id=chrtpm,path=${TPM_DIR}/swtpm-sock" \
-tpmdev emulator,id=tpm0,chardev=chrtpm \
-device tpm-tis-device,tpmdev=tpm0
```

#### `riscv64` (`-M virt`, DTB `tcg,tpm-tis-mmio`)
```sh
-chardev "socket,id=chrtpm,path=${TPM_DIR}/swtpm-sock" \
-tpmdev emulator,id=tpm0,chardev=chrtpm \
-device tpm-tis-device,tpmdev=tpm0
```

*(Note: `swtpm` exits automatically when QEMU closes the control socket on shutdown; test scripts clean up `${TPM_DIR}` in an `EXIT` trap. For persistence/anti-rollback reboot tests, reuse the same `${TPM_DIR}` across two sequential QEMU boots!)*

### 7.3 Automated Verification Matrix

1. **Host Unit Tests (`cargo test`, zero QEMU or `swtpm` required)**:
   - `crates/cairn-tpm`: Big-endian `TpmWriter`/`TpmReader` fuzz/bounds tests, golden TCG command/response byte vector tests for all 16 commands, mock TIS FIFO transport tests (`burstCount` fragmentation, `Expect` transitions, timeout recovery), mock CRB transport tests, `TPM2_PolicyPCR` SHA-256 digest calculation, and `ScopedTpmHandle` flush-on-error guarantees.
   - `crates/cairn-svc`: `cairn.tpm.v1` wire codec round-trips, per-client `tpm_cap` ACL rejection tests (non-`init` rejected on `PCR_EXTEND`, `vault-svc` denied `store-svc`'s NV index `0x0140_0001`, PCR 0–7 extend always denied).
   - `crates/cairn-store`: `VaultEnvelope` `KeySlotKind::Tpm2Sealed` wrap/unwrap, `SLOT_AAD_DOMAIN` tamper detection (modifying `pcr_mask` or `blob_id` fails GCM), and coexistence with `Argon2idPassphrase` backup slot.
   - `kernel`: ACPI `TPM2` table parser unit tests (Start Method 6 TIS, Start Method 7 CRB, truncated/corrupt bounds) and DTB `tcg,tpm-tis-mmio` / `microsoft,tpm-crb` parser unit tests.
2. **3-Arch QEMU + `swtpm` Integration Tests (`scripts/test-qemu.sh` + CI)**:
   - **Discovery & Isolation**: Assert `tpm-svc` maps Locality 0 via `OP_PLATFORM_MMIO_MAP` (`CRB` on `x86_64`, `TIS FIFO` on `aarch64`/`riscv64` + `x86_64` TIS run), a second domain calling `OP_PLATFORM_MMIO_MAP(TPM2_LOCALITY0)` receives `ERR_PERM` (without `TPM_MMIO`) or `ERR_BUSY` (if already claimed), and `TPM2_Startup` + `TPM2_SelfTest` + `GET_RANDOM` succeed.
   - **Measured Boot & Seal/Unseal Happy Path**: Assert `init` extends PCR 8–10, `vault-svc` enrolls `KeySlotKind::Tpm2Sealed`, reboots with the same `swtpm` state directory, and unattended `UNLOCK_TPM2` recovers the exact `DEK`.
   - **PCR Drift + SAK Recovery Negative Test**: Extend PCR 16 (or boot a modified `initrd.tar` / `boot.tree`) and assert `UNLOCK_TPM2` fails closed with `ERR_PERM` (`TPM_RC_POLICY_FAIL`), followed by successful `UNLOCK_PASSPHRASE` recovery and `RESEAL_TPM2_SLOT`.
   - **PCR 11 Boot-Window Cap**: Verify that after `init` extends PCR 11, calling `UNSEAL` with the boot-sealed blob fails with `ERR_PERM`.
   - **Attestation Quote**: Request `QUOTE` with a random 32-byte nonce and verify the ECDSA-P256 signature and PCR digest inside `TPMS_ATTEST` using `cairn-crypto`.
   - **Anti-Rollback Counter**: Increment NV counter `0x0140_0001` (`store-svc`) and `0x0140_0002` (`vault-svc`), persist across reboot, replay a pre-increment disk/envelope snapshot, and assert mount/import rejects the rollback with `ERR_PERM`.

---

## 8. Phased Implementation Checklist (Deferred)

### Phase 1 — Kernel Discovery, `domain_priv::TPM_MMIO` & `crates/cairn-tpm`
- [ ] Add `domain_priv::TPM_MMIO` (`1 << 5`, excluded from `DEFAULT_CHILD_SYSTEM`) and `platform_mmio::TPM2_LOCALITY0` / `TPM_KIND_*` constants to `crates/cairn-abi/src/opcodes.rs`.
- [ ] Extend `kernel/src/hw/acpi.rs` (`parse_tpm2` for `b"TPM2"`, Start Methods 6 & 7), `kernel/src/hw/dtb.rs` (`tcg,tpm-tis-mmio`, `microsoft,tpm-crb`, `tcg,tpm-crb`), and `kernel/src/hw/mod.rs` (`TpmMmioInfo` in `FirmwareHwDesc` / `HardwareState`).
- [ ] Extend `op_platform_mmio_map` in `kernel/src/domain/mem.rs` to validate `domain_priv::TPM_MMIO`, enforce exclusive single-domain ownership (cleared on domain teardown), and map strictly the single 4 KiB Locality 0 page.
- [ ] Create `#![no_std]` crate `crates/cairn-tpm/` with big-endian `TpmWriter`/`TpmReader`, TIS FIFO and CRB transports, `ScopedTpmHandle`, and TCG Part 3 builders (`Startup`, `SelfTest`, `GetCapability`, `GetRandom`, `PCR_Read`, `PCR_Extend`, `CreatePrimary`, `EvictControl`, `StartAuthSession`, `PolicyPCR`, `PolicyAuthValue`, `PolicyGetDigest`, `Create`, `Load`, `Unseal`, `Quote`, `NV_*`, `FlushContext`, `Shutdown`) plus comprehensive host unit tests.

### Phase 2 — `tpm-svc` (`cairn.tpm.v1`) & Measured Boot Chain
- [ ] Define `cairn.tpm.v1` wire codecs, `tpm_op::*`, `tpm_cap::*`, `TpmStatus`, and `TpmClient` in `crates/cairn-svc/src/tpm.rs`.
- [ ] Implement `userspace/tpm-svc/` wrapping `crates/cairn-tpm` in a multi-client `RpcServer` with per-client `tpm_cap` + NV-index ACL enforcement, anti-TOCTOU slab validation, SRK/AK initialization, `SVC_OP_DESCRIBE`, and clean `TPM2_Shutdown`.
- [ ] Wire `init` (`userspace/init/`) to spawn `tpm-svc` with `EXPLICIT_MASK | domain_priv::TPM_MMIO` when `match=platform:tpm2` matches, measure `initrd.tar` (PCR 8), `boot.tree` (PCR 9), and `stone` manifests (PCR 10), and cap the boot window via PCR 11.
- [ ] Add `swtpm` + QEMU 3-arch boot/measurement/ACL/quote integration tests to `scripts/test-qemu.sh` and CI.

### Phase 3 — `vault-svc` Sealing, SAK Recovery & `cairn-store` Anti-Rollback
- [ ] Add `KeySlotKind::Tpm2Sealed` wrap/unwrap helpers to `crates/cairn-store/src/envelope.rs` (binding `blob_id`, `pcr_mask`, and policy flags into `KeySlot::build_aad`) and companion sealed-blob persistence in `CVDB`.
- [ ] Implement `vault_op::{ADD_TPM2_SLOT, UNLOCK_TPM2, RESEAL_TPM2_SLOT}` in `crates/cairn-svc/src/vault.rs` and `userspace/vault-svc/`, with `AES-128-CFB` parameter-encrypted TPM sessions and SAK `Argon2idPassphrase` recovery fallback.
- [ ] Add security-epoch monotonic counter checks (`NV 0x0140_0001` for `store-svc`, `NV 0x0140_0002` for `vault-svc`) with two-boot rollback rejection tests in QEMU + `swtpm`.
- [ ] Add CLI ergonomics (`sv inspect tpm0`, `vault enroll-tpm`, `vault reseal`, `tpm quote`) and document bare-metal UEFI Secure Boot + fTPM validation notes.
