# Formal Verification & Model Checking Notes

Cairn's `#![no_std]` crate layout separates pure data structures, protocol parsers, and capability algebra from `arch/` inline assembly and hardware MMIO. Roughly **50–65% of the security-critical surface** can be verified directly with **Kani** (`#[cfg(kani)]` bounded model checking harnesses) without rewriting the kernel.

## 1. High-ROI Kani Targets (Directly Verifiable)

Kani (CBMC-backed) proves absence of panics, integer overflow, out-of-bounds memory access, and functional invariants across *all* symbolic inputs within a bounded size.

- **Capability & Quota Algebra (`cairn-core`, `cairn-abi`, `kernel/src/domain/`)**
  - Rights monotonicity on delegation/attenuation (children can never gain rights parents lack).
  - Revocation subtree completeness (revoking a capability invalidates all descendants; no dangling slots; no ABA generation reuse).
  - Quota invariants (child quota `<=` parent quota; no arithmetic overflow or underflow).
- **Lock-Free Rings & Slot Allocators (`cairn-core`, `cairn-svc`, `cairn-virtio`)**
  - SPSC ring `head`/`tail` wraparound across `u32::MAX`, empty/full boundary invariants, and index bounds.
  - `InflightSlotSet` / bitmap slot allocators never double-allocate or leak slots.
  - VirtIO split-queue descriptor chaining bounds, cycle prevention, and avail/used wraparound.
- **Untrusted-Input Parsers & Loaders**
  - **ELF64 loader & PIE relocator (`cairn-std/src/elf.rs`)**: `p_vaddr + p_memsz` overflow checks, W^X segment enforcement, `.symtab`/`.strtab` symbolizer bounds, `R_*_RELATIVE` bounds.
  - **ASN.1 DER & X.509 (`cairn-crypto/src/x509.rs`)**: panic-free parsing over arbitrary bounded byte slices.
  - **Network protocols (`cairn-net/src/{proto,dns,sntp}.rs`)**: Ethernet, ARP, IPv4, ICMP, UDP, TCP, DNS, SNTP parsers.
  - **Storage & boot parsers (`cairn-std/src/tar.rs`, `cairn-ext4`, `cairn-store`, `cairn-svc` wire codec, `cairn-sh` parser)**: panic-free, overflow-free decoding.
- **Virtual Memory, ASLR & IOMMU Encoding (`kernel/`)**
  - `validate_user_va_range` and canonical address checks.
  - Stack, heap, and PIE load-base ASLR bounds (cannot collide with guard pages or upper-half kernel space).
  - SMMUv3, VT-d, and RISC-V IOMMU page-table descriptor bit-packing and IOVA overlap checks.

## 2. Partial Kani Targets (Abstract State Machines)

- **Scheduler & TrustTier Isolation (`kernel/src/domain/scheduler.rs`)**: Extract the pure scheduling state machine (mocking context-switch assembly) to exhaustively verify for small core/domain counts (e.g. 2–4 cores, 4 domains) that `System` and `User` domains are never co-scheduled on SMT siblings and runnable domains are never lost.
- **TLS 1.3 State Machine (`cairn-net/src/tls.rs`)**: Verify handshake state transitions (no application data before `Finished`, monotonic sequence numbers, no nonce reuse/wrap). Do *not* run Kani on big-int cryptographic primitives (SHA-256/512, X25519, Ed25519, P-256) due to SAT solver blowup — those belong to deductive verification (e.g. Verus / Fiat-Crypto) or differential testing against reference vectors.

## 3. Outside Kani's Scope (Complementary Tools)

- **Inline assembly & privilege transitions** (`svc`/`syscall`/`ecall`, `eret`/`sysret`/`sret`, `TTBR0`/`CR3`/`SATP` switches, TLB shootdowns): verified via multi-arch QEMU CI and hardware testing.
- **Weak memory-model concurrency** (Dekker doorbell barriers, `Acquire`/`Release`/`SeqCst` vs ARMv8 `dsb`/RISC-V `fence` store-buffer reordering): Kani is sequential; verify with **Loom** (C11 atomic interleavings) and **GenMC / Herd7** (ARMv8 / RVWMO weak memory models).
- **Hardware MMIO & DMA semantics**: verified via QEMU `-smp 4` CI across `aarch64` (SMMUv3), `x86_64` (VT-d), and `riscv64` (RISC-V IOMMU).
