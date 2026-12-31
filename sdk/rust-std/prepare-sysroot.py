#!/usr/bin/env python3
"""Prepare a non-invasive nightly Rust sysroot overlay with Cairn OS `std` PAL.

Never modifies ~/.rustup in place. Stages a symlinked sysroot under
`build/cairn-std-sysroot/` containing a patched copy of `library/std` and a
`bin/rustc-cairn` wrapper that directs Cargo `-Z build-std` to it.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SRC_DIR = REPO_ROOT / "sdk" / "rust-std" / "src"
DEFAULT_OUT = REPO_ROOT / "build" / "cairn-std-sysroot"

PAL_FILES: dict[str, str] = {
    "pal_cairn.rs": "src/sys/pal/cairn/mod.rs",
    "alloc_cairn.rs": "src/sys/alloc/cairn.rs",
    "stdio_cairn.rs": "src/sys/stdio/cairn.rs",
    "args_cairn.rs": "src/sys/args/cairn.rs",
    "env_cairn.rs": "src/sys/env/cairn.rs",
    "time_cairn.rs": "src/sys/time/cairn.rs",
    "random_cairn.rs": "src/sys/random/cairn.rs",
    "futex_cairn.rs": "src/sys/sync/futex/cairn.rs",
    "thread_cairn.rs": "src/sys/thread/cairn.rs",
    "tls_key_cairn.rs": "src/sys/thread_local/key/cairn.rs",
    "io_error_cairn.rs": "src/sys/io/error/cairn.rs",
    "paths_cairn.rs": "src/sys/paths/cairn.rs",
    "fs_cairn.rs": "src/sys/fs/cairn.rs",
    "net_cairn.rs": "src/sys/net/connection/cairn.rs",
    "process_cairn.rs": "src/sys/process/cairn.rs",
    "is_terminal_cairn.rs": "src/sys/io/is_terminal/cairn.rs",
}


def patch_file(path: Path, replacements: list[tuple[str, str]]) -> None:
    text = path.read_text(encoding="utf-8")
    for old, new in replacements:
        if old not in text:
            raise RuntimeError(
                f"Anchor not found in {path}:\n---\n{old}\n---"
            )
        count = text.count(old)
        if count != 1:
            raise RuntimeError(
                f"Anchor matched {count} times (expected 1) in {path}:\n---\n{old}\n---"
            )
        text = text.replace(old, new, 1)
    path.write_text(text, encoding="utf-8")


def detect_nightly(toolchain: str) -> tuple[Path, Path]:
    sysroot = Path(
        subprocess.check_output(
            ["rustc", f"+{toolchain}", "--print", "sysroot"], text=True
        ).strip()
    )
    rustc_bin = sysroot / "bin" / "rustc"
    if not rustc_bin.is_file():
        raise RuntimeError(f"Could not locate rustc binary at {rustc_bin}")
    rust_src = sysroot / "lib" / "rustlib" / "src" / "rust" / "library" / "std"
    if not rust_src.is_dir():
        raise RuntimeError(
            f"Nightly rust-src not found at {rust_src}. "
            f"Install with: rustup component add rust-src --toolchain {toolchain}"
        )
    return sysroot, rustc_bin


def ensure_symlink(link_path: Path, target: Path) -> None:
    if link_path.is_symlink() or link_path.exists():
        if link_path.is_symlink() and link_path.resolve() == target.resolve():
            return
        if link_path.is_dir() and not link_path.is_symlink():
            shutil.rmtree(link_path)
        else:
            link_path.unlink()
    link_path.symlink_to(target)


def apply_std_patches(std_root: Path) -> None:
    # Copy Cairn PAL modules into library/std/src/sys/
    for src_name, rel_dst in PAL_FILES.items():
        src_path = SRC_DIR / src_name
        dst_path = std_root / rel_dst
        if not src_path.is_file():
            raise RuntimeError(f"Missing Cairn PAL source: {src_path}")
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_path, dst_path)

    # 1. std/build.rs — opt Cairn out of cfg(restricted_std)
    patch_file(
        std_root / "build.rs",
        [
            (
                '        || target_os == "vexos"\n',
                '        || target_os == "vexos"\n        || target_os == "cairn"\n',
            ),
        ],
    )

    # 2. std/src/sys/env_consts.rs
    patch_file(
        std_root / "src/sys/env_consts.rs",
        [
            (
                '#[cfg(target_os = "cygwin")]',
                """#[cfg(target_os = "cairn")]
pub mod os {
    pub const FAMILY: &str = "";
    pub const OS: &str = "cairn";
    pub const DLL_PREFIX: &str = "";
    pub const DLL_SUFFIX: &str = "";
    pub const DLL_EXTENSION: &str = "";
    pub const EXE_SUFFIX: &str = "";
    pub const EXE_EXTENSION: &str = "";
}

#[cfg(target_os = "cygwin")]""",
            ),
        ],
    )

    # 3. std/src/sys/pal/mod.rs
    patch_file(
        std_root / "src/sys/pal/mod.rs",
        [
            (
                '    target_os = "hermit" => {\n        mod hermit;\n        pub use self::hermit::*;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        pub use self::cairn::*;\n    }\n    target_os = "hermit" => {\n        mod hermit;\n        pub use self::hermit::*;\n    }\n',
            ),
        ],
    )

    # 4. std/src/sys/alloc/mod.rs
    patch_file(
        std_root / "src/sys/alloc/mod.rs",
        [
            (
                '    target_os = "hermit" => {\n        mod hermit;\n        use hermit as imp;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        use cairn as imp;\n    }\n    target_os = "hermit" => {\n        mod hermit;\n        use hermit as imp;\n    }\n',
            ),
        ],
    )

    # 5. std/src/sys/stdio/mod.rs
    patch_file(
        std_root / "src/sys/stdio/mod.rs",
        [
            (
                '    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        pub use cairn::*;\n    }\n    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
            ),
        ],
    )

    # 6. std/src/sys/args/mod.rs
    patch_file(
        std_root / "src/sys/args/mod.rs",
        [
            (
                '    target_os = "hermit",\n    target_os = "motor",\n',
                '    target_os = "cairn",\n    target_os = "hermit",\n    target_os = "motor",\n',
            ),
            (
                '    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        pub use cairn::*;\n    }\n    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
            ),
        ],
    )

    # 7. std/src/sys/env/mod.rs
    patch_file(
        std_root / "src/sys/env/mod.rs",
        [
            (
                '    target_os = "hermit",\n    target_os = "motor",\n',
                '    target_os = "cairn",\n    target_os = "hermit",\n    target_os = "motor",\n',
            ),
            (
                '    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        pub use cairn::*;\n    }\n    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
            ),
        ],
    )

    # 8. std/src/sys/time/mod.rs
    patch_file(
        std_root / "src/sys/time/mod.rs",
        [
            (
                '    target_os = "motor" => {\n        mod motor;\n        use motor as imp;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        use cairn as imp;\n    }\n    target_os = "motor" => {\n        mod motor;\n        use motor as imp;\n    }\n',
            ),
        ],
    )

    # 9. std/src/sys/random/mod.rs
    patch_file(
        std_root / "src/sys/random/mod.rs",
        [
            (
                '    target_os = "motor" => {\n        mod motor;\n        pub use motor::fill_bytes;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        pub use cairn::fill_bytes;\n    }\n    target_os = "motor" => {\n        mod motor;\n        pub use motor::fill_bytes;\n    }\n',
            ),
        ],
    )

    # 10. std/src/sys/thread/mod.rs
    patch_file(
        std_root / "src/sys/thread/mod.rs",
        [
            (
                '    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        pub use cairn::*;\n    }\n    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
            ),
        ],
    )

    # 11. std/src/sys/fs/mod.rs
    patch_file(
        std_root / "src/sys/fs/mod.rs",
        [
            (
                '    target_os = "motor" => {\n        mod motor;\n        use motor as imp;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        use cairn as imp;\n    }\n    target_os = "motor" => {\n        mod motor;\n        use motor as imp;\n    }\n',
            ),
        ],
    )

    # 12. std/src/sys/net/connection/mod.rs
    patch_file(
        std_root / "src/sys/net/connection/mod.rs",
        [
            (
                '    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        pub use cairn::*;\n    }\n    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
            ),
        ],
    )

    # 13. std/src/sys/io/error/mod.rs
    patch_file(
        std_root / "src/sys/io/error/mod.rs",
        [
            (
                '    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        pub use cairn::*;\n    }\n    target_os = "motor" => {\n        mod motor;\n        pub use motor::*;\n    }\n',
            ),
        ],
    )

    # 14. std/src/sys/paths/mod.rs
    patch_file(
        std_root / "src/sys/paths/mod.rs",
        [
            (
                '    target_os = "hermit" => {\n',
                """    target_os = "cairn" => {
        mod cairn;
        use cairn as imp;
    }
    target_os = "hermit" => {
""",
            ),
        ],
    )

    # 14b. std/src/sys/process/mod.rs
    patch_file(
        std_root / "src/sys/process/mod.rs",
        [
            (
                '    target_os = "motor" => {\n        mod motor;\n        use motor as imp;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        use cairn as imp;\n    }\n    target_os = "motor" => {\n        mod motor;\n        use motor as imp;\n    }\n',
            ),
        ],
    )

    # 14c. std/src/sys/io/mod.rs (is_terminal)
    patch_file(
        std_root / "src/sys/io/mod.rs",
        [
            (
                '        target_os = "motor" => {\n            mod motor;\n            pub use motor::*;\n        }\n',
                '        target_os = "cairn" => {\n            mod cairn;\n            pub use cairn::*;\n        }\n        target_os = "motor" => {\n            mod motor;\n            pub use motor::*;\n        }\n',
            ),
        ],
    )

    # 15. std/src/sys/exit.rs
    patch_file(
        std_root / "src/sys/exit.rs",
        [
            (
                '        target_os = "hermit" => unsafe { hermit_abi::exit(code) },\n',
                '        target_os = "cairn" => unsafe { crate::sys::pal::ffi::cairn_app_exit(code) },\n        target_os = "hermit" => unsafe { hermit_abi::exit(code) },\n',
            ),
        ],
    )

    # 16. std/src/sys/path/unix_like.rs
    patch_file(
        std_root / "src/sys/path/unix_like.rs",
        [
            (
                '        target_os = "motor"\n    )) {',
                '        target_os = "motor",\n        target_os = "cairn",\n    )) {',
            ),
        ],
    )

    # 17. std/src/sys/sync/futex/mod.rs
    patch_file(
        std_root / "src/sys/sync/futex/mod.rs",
        [
            (
                '    target_os = "hermit" => {\n        mod hermit;\n        pub use hermit::*;\n    }\n',
                '    target_os = "cairn" => {\n        mod cairn;\n        pub use cairn::*;\n    }\n    target_os = "hermit" => {\n        mod hermit;\n        pub use hermit::*;\n    }\n',
            ),
        ],
    )

    # 18-22. std/src/sys/sync/{mutex,condvar,rwlock,once,thread_parking}/mod.rs
    for sync_sub in ("mutex", "condvar", "rwlock", "once", "thread_parking"):
        patch_file(
            std_root / f"src/sys/sync/{sync_sub}/mod.rs",
            [
                (
                    '        target_os = "hermit",\n',
                    '        target_os = "cairn",\n        target_os = "hermit",\n',
                ),
            ],
        )

    # 23. std/src/sys/thread_local/mod.rs
    patch_file(
        std_root / "src/sys/thread_local/mod.rs",
        [
            (
                '        any(target_os = "hermit", target_os = "xous") => {\n',
                '        any(target_os = "cairn", target_os = "hermit", target_os = "xous") => {\n',
            ),
            (
                '        target_os = "xous" => {\n',
                """        target_os = "cairn" => {
            mod racy;
            mod cairn;
            pub(super) use racy::LazyKey;
            pub(crate) use cairn::run_dtors;
            pub(super) use cairn::{Key, get, set};
            use cairn::{create, destroy};
        }
        target_os = "xous" => {
""",
            ),
        ],
    )


def main() -> int:
    toolchain = os.environ.get("CAIRN_NIGHTLY_TOOLCHAIN", "nightly")
    out_dir = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT_OUT

    orig_sysroot, rustc_bin = detect_nightly(toolchain)

    out_dir.mkdir(parents=True, exist_ok=True)
    bin_dir = out_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    # Mirror top-level lib/ dylibs and lib/rustlib/<host> via symlinks
    lib_dir = out_dir / "lib"
    lib_dir.mkdir(parents=True, exist_ok=True)
    for entry in (orig_sysroot / "lib").iterdir():
        if entry.name == "rustlib":
            continue
        ensure_symlink(lib_dir / entry.name, entry)

    rustlib_dir = lib_dir / "rustlib"
    rustlib_dir.mkdir(parents=True, exist_ok=True)
    for entry in (orig_sysroot / "lib" / "rustlib").iterdir():
        if entry.name == "src":
            continue
        ensure_symlink(rustlib_dir / entry.name, entry)

    # Stage lib/rustlib/src/rust/library with symlinks for all crates except `std`
    src_rust_dir = rustlib_dir / "src" / "rust"
    src_rust_dir.mkdir(parents=True, exist_ok=True)
    orig_src_rust = orig_sysroot / "lib" / "rustlib" / "src" / "rust"
    for entry in orig_src_rust.iterdir():
        if entry.name == "library":
            continue
        ensure_symlink(src_rust_dir / entry.name, entry)

    lib_src_dir = src_rust_dir / "library"
    lib_src_dir.mkdir(parents=True, exist_ok=True)
    orig_lib_src = orig_src_rust / "library"
    for entry in orig_lib_src.iterdir():
        if entry.name == "std":
            continue
        ensure_symlink(lib_src_dir / entry.name, entry)

    # Always refresh the `std` directory copy so patches apply cleanly & idempotently
    std_dst = lib_src_dir / "std"
    if std_dst.exists() or std_dst.is_symlink():
        if std_dst.is_symlink():
            std_dst.unlink()
        else:
            shutil.rmtree(std_dst)
    shutil.copytree(orig_lib_src / "std", std_dst)

    apply_std_patches(std_dst)

    # Populate bin/: symlink all nightly tools except `rustc`, which is wrapped so
    # both Cargo `-Z build-std` and `rustup toolchain link cairn` use this sysroot.
    orig_bin = orig_sysroot / "bin"
    for entry in orig_bin.iterdir():
        if entry.name == "rustc":
            continue
        ensure_symlink(bin_dir / entry.name, entry)

    wrapper_script = f"""#!/bin/sh
has_sysroot=0
target_arg=""
prev=""
for arg in "$@"; do
    case "$prev" in
        --target) target_arg="$arg" ;;
    esac
    case "$arg" in
        --sysroot|--sysroot=*) has_sysroot=1 ;;
        --target=*) target_arg="${{arg#--target=}}" ;;
    esac
    prev="$arg"
done
extra_args=""
case "$target_arg" in
    *unknown-cairn|*unknown-cairn.json)
        stem="$(basename "$target_arg" .json)"
        cairn_lib="{out_dir}/lib/rustlib/$stem/lib"
        if [ -d "$cairn_lib" ]; then
            if [ "$has_sysroot" -eq 1 ]; then
                exec "{rustc_bin}" -L "native=$cairn_lib" -C "link-arg=-L$cairn_lib" "$@"
            else
                exec "{rustc_bin}" --sysroot "{out_dir}" -L "native=$cairn_lib" -C "link-arg=-L$cairn_lib" "$@"
            fi
        fi
        ;;
esac
if [ "$has_sysroot" -eq 1 ]; then
    exec "{rustc_bin}" "$@"
else
    exec "{rustc_bin}" --sysroot "{out_dir}" "$@"
fi
"""
    for name in ("rustc", "rustc-cairn"):
        w = bin_dir / name
        if w.is_symlink():
            w.unlink()
        w.write_text(wrapper_script, encoding="utf-8")
        w.chmod(w.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    print(f"Prepared Cairn std sysroot at {out_dir}")
    print(f"  upstream nightly: {orig_sysroot}")
    print(f"  rustc wrapper:    {bin_dir / 'rustc'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
