#!/usr/bin/env python3
"""Structured QEMU test runner and serial-log verifier for Cairn OS.

Replaces raw bash `grep` checks with:
  - Process-group managed execution with wall-clock and idle-hang timeouts
  - Real-time parsing of boot milestones, per-test PASS/FAIL/SKIP outcomes,
    per-test durations, and failure context lines
  - Unexpected KERNEL PANIC / *bonk!* detection
  - Structured summary output (slowest tests, exact failure excerpts)
  - Optional JSON and JUnit XML report emission
"""

from __future__ import annotations

import argparse
import json
import os
import re
import selectors
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple


ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
TEST_LINE_RE = re.compile(
    r"\[TEST\]\s+(?P<name>[A-Za-z0-9_.\-]+)\s+\.\.\.\s+(?P<status>PASS|FAIL|SKIP)(?P<detail>.*)"
)
SUMMARY_RE = re.compile(
    r"\[TEST-SUMMARY\]\s+passed=(?P<passed>\d+)\s+failed=(?P<failed>\d+)\s+skipped=(?P<skipped>\d+)"
)
RUN_EXIT_RE = re.compile(
    r"(?:finished|\[RUN-DONE\][^\n]*)\s+exit=(?P<code>-?\d+)"
)
APP_ERROR_RE = re.compile(
    r"faulted=true|timed_out=true|\[run\] .* timed out|crash: .* faulted at|"
    r"spawn error:|missing initrd entry:|KERNEL PANIC|\*bonk!\*|\[run-app\] error:"
)


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text).replace("\r", "")


@dataclass
class TestRecord:
    name: str
    status: str  # PASS | FAIL | SKIP
    duration_s: float
    detail: str = ""
    context: List[str] = field(default_factory=list)


@dataclass
class RunReport:
    mode: str
    label: str
    arch: str
    elapsed_s: float
    exit_code: int
    timed_out: bool = False
    idle_timed_out: bool = False
    panics: List[str] = field(default_factory=list)
    boot_lines: List[str] = field(default_factory=list)
    hw_lines: List[str] = field(default_factory=list)
    smp_lines: List[str] = field(default_factory=list)
    tests: List[TestRecord] = field(default_factory=list)
    summary: Optional[Tuple[int, int, int]] = None
    summary_line: Optional[str] = None
    failures: List[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return len(self.failures) == 0


def kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=3.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def run_command_streamed(
    cmd: List[str],
    log_path: Optional[Path],
    timeout_s: float,
    idle_timeout_s: float,
    quiet: bool,
) -> Tuple[List[Tuple[float, str]], int, float, bool, bool]:
    """Run `cmd` in its own process group, streaming lines with wall & idle timeouts."""
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
    log_fp = open(log_path, "wb") if log_path is not None else None

    start = time.monotonic()
    last_activity = start
    timed_out = False
    idle_timed_out = False

    lines: List[Tuple[float, str]] = []
    pending = bytearray()

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    os.set_blocking(fd, False)

    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)

    try:
        while True:
            now = time.monotonic()
            if timeout_s > 0 and (now - start) >= timeout_s:
                timed_out = True
                kill_process_group(proc)
                break
            if idle_timeout_s > 0 and (now - last_activity) >= idle_timeout_s:
                idle_timed_out = True
                kill_process_group(proc)
                break

            wait_slice = 0.25
            if timeout_s > 0:
                wait_slice = min(wait_slice, max(0.01, timeout_s - (now - start)))
            if idle_timeout_s > 0:
                wait_slice = min(wait_slice, max(0.01, idle_timeout_s - (now - last_activity)))

            events = sel.select(timeout=wait_slice)
            if events:
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    chunk = b""
                if not chunk:
                    if proc.poll() is not None:
                        break
                else:
                    last_activity = time.monotonic()
                    if log_fp is not None:
                        log_fp.write(chunk)
                        log_fp.flush()
                    if not quiet:
                        sys.stdout.buffer.write(chunk)
                        sys.stdout.buffer.flush()
                    pending.extend(chunk)
                    while True:
                        nl = pending.find(b"\n")
                        if nl == -1:
                            break
                        raw_line = bytes(pending[:nl])
                        del pending[: nl + 1]
                        lines.append(
                            (
                                last_activity - start,
                                strip_ansi(raw_line.decode("utf-8", errors="replace")),
                            )
                        )
            elif proc.poll() is not None:
                # Drain any trailing buffered bytes after process exit.
                while True:
                    try:
                        chunk = os.read(fd, 8192)
                    except BlockingIOError:
                        break
                    if not chunk:
                        break
                    if log_fp is not None:
                        log_fp.write(chunk)
                    if not quiet:
                        sys.stdout.buffer.write(chunk)
                    pending.extend(chunk)
                if not quiet:
                    sys.stdout.buffer.flush()
                break

        if pending:
            lines.append(
                (
                    time.monotonic() - start,
                    strip_ansi(bytes(pending).decode("utf-8", errors="replace")),
                )
            )

        rc = proc.wait(timeout=2.0) if proc.poll() is None else proc.returncode
    finally:
        sel.close()
        if log_fp is not None:
            log_fp.close()

    elapsed = time.monotonic() - start
    return lines, rc if rc is not None else -1, elapsed, timed_out, idle_timed_out


def parse_lines(
    timed_lines: List[Tuple[float, str]],
    mode: str,
    label: str,
    arch: str,
    elapsed_s: float,
    exit_code: int,
    timed_out: bool,
    idle_timed_out: bool,
) -> RunReport:
    report = RunReport(
        mode=mode,
        label=label,
        arch=arch,
        elapsed_s=elapsed_s,
        exit_code=exit_code,
        timed_out=timed_out,
        idle_timed_out=idle_timed_out,
    )

    recent_context: List[str] = []
    prev_test_t: Optional[float] = None
    for ts, line in timed_lines:
        if "KERNEL PANIC" in line or "*bonk!*" in line:
            report.panics.append(line.strip())
        if "[boot]" in line:
            report.boot_lines.append(line.strip())
        if "[hw  ]" in line:
            report.hw_lines.append(line.strip())
        if "[smp ]" in line:
            report.smp_lines.append(line.strip())

        m = TEST_LINE_RE.search(line)
        if m:
            status = m.group("status")
            dur = max(0.0, ts - prev_test_t) if prev_test_t is not None else 0.0
            prev_test_t = ts
            rec = TestRecord(
                name=m.group("name"),
                status=status,
                duration_s=dur,
                detail=m.group("detail").strip(),
                context=list(recent_context[-12:]) if status == "FAIL" else [],
            )
            report.tests.append(rec)
            recent_context.clear()
            continue

        ms = SUMMARY_RE.search(line)
        if ms:
            report.summary = (
                int(ms.group("passed")),
                int(ms.group("failed")),
                int(ms.group("skipped")),
            )
            report.summary_line = line.strip()
            continue

        stripped = line.strip()
        if stripped:
            recent_context.append(stripped)
            if len(recent_context) > 24:
                recent_context.pop(0)

    return report


def validate_report(report: RunReport, lines: List[str], args: argparse.Namespace) -> None:
    full_text = "\n".join(lines)

    if report.timed_out:
        report.failures.append(
            f"wall-clock timeout after {report.elapsed_s:.1f}s (limit {args.timeout}s)"
        )
    if report.idle_timed_out:
        report.failures.append(
            f"serial idle hang timeout after {args.idle_timeout}s of silence"
        )
    if report.panics:
        report.failures.append(f"kernel panic detected: {report.panics[0]}")

    for req in args.require_substr:
        if req not in full_text:
            report.failures.append(f"missing required output substring: {req!r}")

    if args.mode == "suite":
        if report.summary is None:
            report.failures.append(
                f"missing [TEST-SUMMARY] in serial output (qemu rc={report.exit_code})"
            )
        else:
            passed, failed, skipped = report.summary
            failed_tests = [t for t in report.tests if t.status == "FAIL"]
            passed_tests = [t for t in report.tests if t.status == "PASS"]
            if failed > 0 or failed_tests:
                names = ", ".join(t.name for t in failed_tests) or f"{failed} test(s)"
                report.failures.append(f"failed tests: {names}")
            if not args.allow_skip and skipped > 0:
                report.failures.append(f"unexpected skipped tests: skipped={skipped}")
            if passed < args.min_passed:
                report.failures.append(
                    f"expected at least {args.min_passed} passed tests, got passed={passed}"
                )
            if passed_tests and len(passed_tests) != passed:
                report.failures.append(
                    f"summary mismatch: [TEST-SUMMARY] reported passed={passed}, "
                    f"but saw {len(passed_tests)} [TEST] PASS lines"
                )
    elif args.mode == "direct":
        if not any("Direct-FDT" in b for b in report.boot_lines):
            report.failures.append("missing '[boot] Direct-FDT' boot line")
        if not report.hw_lines:
            report.failures.append("missing '[hw  ]' hardware discovery line")
        if not any("online_cpus=4" in s for s in report.smp_lines):
            report.failures.append("missing '[smp ] online_cpus=4' SMP confirmation")
        if not any(
            t.name == "sys_info_and_boot_modules" and t.status == "PASS"
            for t in report.tests
        ):
            report.failures.append(
                "init.elf did not pass sys_info_and_boot_modules"
            )
        if report.summary is None:
            report.failures.append("missing [TEST-SUMMARY] from init.elf")
    elif args.mode == "app":
        if report.exit_code != 0:
            report.failures.append(f"runner exited with code {report.exit_code}")
        err_match = APP_ERROR_RE.search(full_text)
        if err_match:
            report.failures.append(
                f"fault, timeout, panic, or spawn error detected: {err_match.group(0)!r}"
            )
        for m in RUN_EXIT_RE.finditer(full_text):
            code = int(m.group("code"))
            if code != 0:
                report.failures.append(f"application returned non-zero exit code {code}")
        if not any(
            marker in full_text
            for marker in ("Cairn microkernel", "[BENCH-DONE]", "[RUN-DONE]")
        ):
            report.failures.append(
                "guest did not boot Cairn microkernel or emit a completion marker"
            )


def write_json_report(report: RunReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "mode": report.mode,
        "label": report.label,
        "arch": report.arch,
        "passed": report.passed,
        "elapsed_s": round(report.elapsed_s, 3),
        "exit_code": report.exit_code,
        "timed_out": report.timed_out,
        "idle_timed_out": report.idle_timed_out,
        "summary": (
            {
                "passed": report.summary[0],
                "failed": report.summary[1],
                "skipped": report.summary[2],
            }
            if report.summary is not None
            else None
        ),
        "failures": report.failures,
        "panics": report.panics,
        "tests": [
            {
                "name": t.name,
                "status": t.status,
                "duration_s": round(t.duration_s, 3),
                "detail": t.detail,
                "context": t.context,
            }
            for t in report.tests
        ],
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def write_junit_report(report: RunReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tests = report.tests
    if not tests:
        tests = [
            TestRecord(
                name=report.label,
                status="PASS" if report.passed else "FAIL",
                duration_s=report.elapsed_s,
                detail="; ".join(report.failures),
            )
        ]
    failures_n = sum(1 for t in tests if t.status == "FAIL")
    skipped_n = sum(1 for t in tests if t.status == "SKIP")
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": f"cairn.{report.mode}.{report.arch}",
            "tests": str(len(tests)),
            "failures": str(failures_n),
            "skipped": str(skipped_n),
            "time": f"{report.elapsed_s:.3f}",
        },
    )
    for t in tests:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": f"cairn.{report.arch}",
                "name": t.name,
                "time": f"{t.duration_s:.3f}",
            },
        )
        if t.status == "FAIL":
            fail = ET.SubElement(tc, "failure", attrib={"message": t.detail or "test failed"})
            if t.context:
                fail.text = "\n".join(t.context)
        elif t.status == "SKIP":
            ET.SubElement(tc, "skipped", attrib={"message": t.detail or "skipped"})
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def print_summary(report: RunReport) -> None:
    tag = f"[cairn-harness:{report.mode}]"
    if report.passed:
        extra = ""
        if report.summary is not None:
            p, f, s = report.summary
            extra = f" — passed={p} failed={f} skipped={s}"
        print(f"{tag} PASS ({report.label}){extra} in {report.elapsed_s:.2f}s")
        if report.mode == "suite" and report.tests:
            slowest = sorted(report.tests, key=lambda t: t.duration_s, reverse=True)[:5]
            top_str = ", ".join(f"{t.name}={t.duration_s:.2f}s" for t in slowest)
            print(f"  slowest: {top_str}")
        if report.mode == "direct":
            for lines in (report.boot_lines, report.hw_lines, report.smp_lines):
                if lines:
                    print(f"  {lines[-1]}")
            if report.summary_line:
                print(f"  {report.summary_line}")
    else:
        print(
            f"{tag} FAIL ({report.label}) after {report.elapsed_s:.2f}s:",
            file=sys.stderr,
        )
        for reason in report.failures:
            print(f"  - {reason}", file=sys.stderr)
        for t in report.tests:
            if t.status == "FAIL":
                print(f"  [FAILED TEST] {t.name} {t.detail}", file=sys.stderr)
                for ctx_line in t.context[-8:]:
                    print(f"    | {ctx_line}", file=sys.stderr)


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Structured Cairn OS QEMU test harness")
    p.add_argument("--mode", choices=("suite", "direct", "app"), required=True)
    p.add_argument("--arch", default="aarch64")
    p.add_argument("--label", default="")
    p.add_argument("--log", type=Path, default=None)
    p.add_argument("--json", type=Path, default=None)
    p.add_argument("--junit", type=Path, default=None)
    p.add_argument("--timeout", type=float, default=180.0)
    p.add_argument("--idle-timeout", type=float, default=45.0)
    p.add_argument("--min-passed", type=int, default=31)
    p.add_argument("--allow-skip", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument(
        "--require-substr",
        action="append",
        default=[],
        help="Required substring in captured output (repeatable)",
    )
    p.add_argument("cmd", nargs=argparse.REMAINDER)
    args = p.parse_args(argv)
    if args.cmd and args.cmd[0] == "--":
        args.cmd = args.cmd[1:]
    if not args.cmd:
        p.error("missing command to execute after '--'")
    if not args.label:
        args.label = args.arch
    return args


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    timed_lines, rc, elapsed, timed_out, idle_timed_out = run_command_streamed(
        args.cmd,
        args.log,
        args.timeout,
        args.idle_timeout,
        args.quiet,
    )
    plain_lines = [line for _, line in timed_lines]
    report = parse_lines(
        timed_lines,
        args.mode,
        args.label,
        args.arch,
        elapsed,
        rc,
        timed_out,
        idle_timed_out,
    )
    validate_report(report, plain_lines, args)
    if args.json is not None:
        write_json_report(report, args.json)
    if args.junit is not None:
        write_junit_report(report, args.junit)
    print_summary(report)
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
