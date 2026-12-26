# Cairn OS Roadmap Status

All 15 queued userland, subsystem, and architectural upgrades have been implemented and verified across `aarch64`, `x86_64`, and `riscv64`.

## Completed
1. **6 Architecture Lifts** — `cairn-crypto`, `cairn-virtio`, `cairn_svc::{wire, rpc}`, full `cairn::std::store`, and monolith splits of `kernel/src/domain/`, `crates/cairn-sh/src/commands/`, and `userspace/init/src/`.
2. **Full Userspace PIE (`ET_DYN` + 16-bit Load-Base ASLR) & Kernel KASLR** — Limine `kaslr: yes` across `aarch64`, `x86_64`, and `riscv64` for `cairn-kernel` + all Rust, C11, C++20, Zig, and MicroPython ELFs.
3. **`stone` Package Manager (`userspace/stone`)** — zero-`unsafe`, Ed25519 + SHA-256 `STN1` signed bundles over `cairn-crypto`, full `cairn::std::store`, `.rodata.cairn.abi`, and atomic CoW snapshot/rollback.
4. **Kernel VMA Auto-Allocator (`va == 0` with ASLR)** — per-domain VMA allocator in `[0x1_0000_0000 .. 0x8_0000_0000)` across `OP_MEM_MAP`, `OP_SLAB_MAP`, `OP_BOOT_MODULE_MAP`, and kernel RO map syscalls.
5. **Multi-Source Capability Wait-Set (`OP_WAIT_ANY = 0x0038`)** — zero-CPU park/wake wait across doorbells, IRQs, peer rings/endpoints, console, and timeout deadlines.
6. **Shell UX, Job Control & Unified Storage** — unified path-dispatched `ls`/`rm`/`cat` for `/ext4/...` + `cairn-store`, `&`/`jobs`/`fg`/`kill`, `/ext4` + alias + `$VAR` + `stone` tab completion, `date --sync`, and strict-by-default `https` (`--insecure`/`-k` opt-out).
7. **Curated ECDSA P-256 Root CAs & Strict TLS Default** — verified embedded WebPKI root CAs in `cairn-crypto/src/roots.rs` and `https_get_default_strict` in `cairn-net`.
8. **`--strip-debug` `initrd.tar` Shrinking** — strips DWARF `.debug_*` (~86% smaller `initrd.tar`) while keeping 100% of `.symtab`/`.strtab` crash symbols and `.rodata.cairn.abi`.
9. **Break Up Global Kernel `SCHED` Lock** — cache-line-aligned per-CPU (`CORE_STATES`) + per-domain (`DOMAIN_META`) lock-free fast paths, zero-lock idle pre-checks, single-lock-per-trap hot path, and Level-2 `IPC_STATE` lock.
10. **Out-of-Process `store-svc` (`cairn.store.v1`) + Zero-Copy Sealed Mappings** — standalone `store-svc` daemon granting read-only `MemoryObject` capabilities via escrow for zero-copy immutable mapping of sealed `cairn-store` objects.
11. **Live `boot.tree` Fault-Restart Supervision** — continuous `poll_supervised_restarts` watchdog hooked into interactive shell sessions.
12. **NVMe 1.4 PCIe Driver (`crates/cairn-nvme`)** — pure `#![no_std]` Admin + I/O SQ/CQ driver over hardware IOMMU implementing `BlockReader` / `BlockDevice` for 512 B and 4 KiB native LBAs.
13. **VirtIO-GPU 2D Driver + `fb-svc` Display Stack (`crates/cairn-gpu`, `cairn.fb.v1`, `userspace/fb-svc`)** — built on `cairn-virtio`, with 8×8 bitmap font, dirty-rect BGRX canvas, and headless fallback.
14. **Freestanding C11/POSIX `libc` Sysroot (`sdk/cairn-libc/`)** — 16 standard headers, 111 exported symbols, `crt0.c` auto-tagging `CAIRN_ABI\0L1`, and `scripts/build-libc.sh` across all 3 PIE targets.
15. **Direct `booti` / OpenSBI `-kernel` Boot (`aarch64` & `riscv64`)** — bootloader-neutral `kernel/src/boot/{mod,limine,direct}.rs`, ARM64 `Image` + PSCI `CPU_ON`, RISC-V OpenSBI + SBI HSM `hart_start`, and `scripts/test-qemu-direct.sh` (<0.11s kernel boot, ~1.3s full SMP bringup without EDK2/Limine).

## Future Notes
- **Layer-2 Dynamic `glibc` Support (`userspace/linux-emu`, zero kernel changes)**:
  - Static `glibc`: ensure `uname.release >= "5.15.0"`, return `-ENOSYS` for `rseq`, add `statx` + single-thread `futex` stub, and populate `AT_HWCAP`/`AT_PLATFORM`/`AT_EXECFN` in `auxv`.
  - Dynamic `glibc` (`PT_INTERP = /lib/ld-linux-*.so.*`):
    1. Load both the guest ELF and `ld-linux.so` into `GuestMem`, pass `AT_BASE = ld_so_base` + `AT_ENTRY = guest_entry`, and transfer control to `ld-linux.so` (which handles all `.so` loading, symbols, and `IFUNC` relocations itself).
    2. Add file-backed `mmap(fd, offset)` + `MAP_FIXED` + `pread64` in `GuestMem` so `ld-linux.so` can map `libc.so.6` and shared libraries from `/ext4/lib/` or a sealed immutable `cairn-store` sysroot installed via `stone`.
    3. For multi-threaded glibc apps, map Linux `clone(CLONE_THREAD | CLONE_VM | CLONE_SETTLS)` + `futex` onto Cairn's existing `OP_VCORE_CREATE` / `OP_VCORE_START`.
- See [formal-verification.md](formal-verification.md) for the Kani / Loom / GenMC verification plan.
