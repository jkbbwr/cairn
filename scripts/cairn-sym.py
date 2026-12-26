#!/usr/bin/env python3
"""Host-side PIE crash symbolizer for Cairn OS.

Resolves `(pc - load_base)` addresses from Cairn OS PIE crash dumps into exact
`function+0xoffset` (and `source_file:line` when DWARF debug info is present)
using `llvm-nm` / `nm` and `llvm-addr2line` / `addr2line` discovered from the
active `rustc` sysroot or PATH.

Usage:
    scripts/cairn-sym.py <elf> <load_base_hex> <pc_hex...>
"""

from __future__ import annotations

import bisect
import os
import pathlib
import shutil
import subprocess
import sys
from typing import Optional


def find_rustc_bin_dir() -> Optional[pathlib.Path]:
    try:
        sysroot = subprocess.check_output(
            ["rustc", "--print", "sysroot"], text=True, stderr=subprocess.DEVNULL
        ).strip()
        vv = subprocess.check_output(
            ["rustc", "-vV"], text=True, stderr=subprocess.DEVNULL
        )
    except (OSError, subprocess.CalledProcessError):
        return None

    host = ""
    for line in vv.splitlines():
        if line.startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    if not sysroot or not host:
        return None
    bin_dir = pathlib.Path(sysroot) / "lib" / "rustlib" / host / "bin"
    return bin_dir if bin_dir.is_dir() else None


def find_tool(names: list[str]) -> Optional[str]:
    rustc_bin = find_rustc_bin_dir()
    extra_dirs: list[pathlib.Path] = []
    if rustc_bin is not None:
        extra_dirs.append(rustc_bin)
    extra_dirs.extend(
        [
            pathlib.Path("/opt/homebrew/opt/llvm/bin"),
            pathlib.Path("/usr/local/opt/llvm/bin"),
        ]
    )

    for name in names:
        for d in extra_dirs:
            cand = d / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        found = shutil.which(name)
        if found:
            return found
    return None


def parse_hex(val: str) -> int:
    cleaned = val.strip().rstrip(",;:")
    if cleaned.lower().startswith("0x"):
        return int(cleaned, 16)
    return int(cleaned, 16)


def load_symbols(nm_bin: str, elf_path: str) -> tuple[list[int], list[str]]:
    # Prefer demangled defined symbols sorted numerically.
    cmds = [
        [nm_bin, "-n", "-C", "--defined-only", elf_path],
        [nm_bin, "-n", "--defined-only", elf_path],
        [nm_bin, "-n", elf_path],
    ]
    out = ""
    for cmd in cmds:
        proc = subprocess.run(cmd, text=True, capture_output=True)
        if proc.returncode == 0:
            out = proc.stdout
            break
    else:
        return [], []

    addrs: list[int] = []
    names: list[str] = []
    for line in out.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        addr_str, sym_type, sym_name = parts
        # Keep defined function/code symbols; skip undefined, debug, and AArch64/ARM mapping symbols ($x/$d).
        if sym_type in ("U", "u", "w", "N"):
            continue
        if sym_name in ("$x", "$d", "$a", "$t") or sym_name.startswith(("$x.", "$d.", "$a.", "$t.", ".L")):
            continue
        try:
            addr = int(addr_str, 16)
        except ValueError:
            continue
        addrs.append(addr)
        names.append(sym_name)
    return addrs, names


def lookup_nm(addrs: list[int], names: list[str], rel_addr: int) -> Optional[str]:
    if not addrs:
        return None
    idx = bisect.bisect_right(addrs, rel_addr) - 1
    if idx < 0:
        return None
    offset = rel_addr - addrs[idx]
    return f"{names[idx]}+0x{offset:x}"


def lookup_addr2line(
    a2l_bin: Optional[str], elf_path: str, rel_addrs: list[int]
) -> list[tuple[Optional[str], Optional[str]]]:
    if not a2l_bin or not rel_addrs:
        return [(None, None)] * len(rel_addrs)

    cmd = [a2l_bin, "-f", "-C", "-e", elf_path] + [f"0x{a:x}" for a in rel_addrs]
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if proc.returncode != 0:
        return [(None, None)] * len(rel_addrs)

    lines = [ln.strip() for ln in proc.stdout.splitlines()]
    results: list[tuple[Optional[str], Optional[str]]] = []
    for i in range(len(rel_addrs)):
        fn = lines[2 * i] if 2 * i < len(lines) else ""
        loc = lines[2 * i + 1] if 2 * i + 1 < len(lines) else ""
        fn_clean = None if (not fn or fn == "??") else fn
        loc_clean = (
            None
            if (not loc or loc.startswith("??:") or loc == "??")
            else loc
        )
        results.append((fn_clean, loc_clean))
    return results


def main(argv: list[str]) -> int:
    if len(argv) < 4 or argv[1] in ("-h", "--help"):
        print(
            "Usage: cairn-sym.py <elf> <load_base_hex> <pc_hex...>\n\n"
            "Example:\n"
            "  scripts/cairn-sym.py target/aarch64-unknown-none/debug/dmesg 0x10000000 0x100012a4 0x10002010",
            file=sys.stderr,
        )
        return 0 if (len(argv) >= 2 and argv[1] in ("-h", "--help")) else 2

    elf_path = argv[1]
    if not os.path.isfile(elf_path):
        print(f"error: ELF file not found: {elf_path}", file=sys.stderr)
        return 1

    try:
        load_base = parse_hex(argv[2])
        pcs = [parse_hex(a) for a in argv[3:]]
    except ValueError as exc:
        print(f"error: invalid hex address: {exc}", file=sys.stderr)
        return 2

    nm_bin = find_tool(["llvm-nm", "rust-nm", "nm"])
    a2l_bin = find_tool(["llvm-addr2line", "addr2line"])
    if not nm_bin and not a2l_bin:
        print(
            "error: neither llvm-nm/nm nor llvm-addr2line/addr2line found in rustc sysroot or PATH",
            file=sys.stderr,
        )
        return 1

    addrs, names = load_symbols(nm_bin, elf_path) if nm_bin else ([], [])

    rel_addrs: list[int] = []
    notes: list[str] = []
    for pc in pcs:
        if pc >= load_base:
            rel_addrs.append(pc - load_base)
            notes.append("")
        else:
            # Allow already-relative PCs while warning explicitly.
            rel_addrs.append(pc)
            notes.append(" [warn: pc < load_base; treating as relative]")

    a2l_results = lookup_addr2line(a2l_bin, elf_path, rel_addrs)

    print(f"ELF:       {elf_path}")
    print(f"Load base: 0x{load_base:016x}")
    print("-" * 78)
    for idx, (pc, rel, (a2l_fn, a2l_loc), note) in enumerate(
        zip(pcs, rel_addrs, a2l_results, notes)
    ):
        nm_sym = lookup_nm(addrs, names, rel)
        sym_display = nm_sym or a2l_fn or "<unknown>"
        loc_suffix = f"  [{a2l_loc}]" if a2l_loc else ""
        print(f"#{idx:02d}  0x{pc:016x}  (rel 0x{rel:08x})  {sym_display}{loc_suffix}{note}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
