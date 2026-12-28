#!/usr/bin/env python3
"""Run host Python unittest suites in parallel with buffered output and fail-fast cancellation."""
from __future__ import annotations

import argparse
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
import os
from pathlib import Path
import subprocess
import sys
import time

# Ordered longest-processing-time first so slow suites overlap with fast ones.
DEFAULT_SUITES: tuple[str, ...] = (
    "Source/tests/test_d3dmetal_manager.py",
    "Source/tests/test_windows_updates_catalog.py",
    "Source/tests/test_windows_profiles.py",
    "Source/tests/test_express_install_ux.py",
    "Source/tests/test_vag_vm_create.py",
    "Source/tests/test_session_sampling.py",
    "Source/tests/test_vim_display_metal.py",
    "Source/tests/test_graphics_settings_ui.py",
    "Source/tests/test_win_guest_tools_installer.py",
    "Source/tests/test_win7_driver_signing.py",
    "Source/tests/test_win7_pe_imports.py",
    "Source/tests/test_win7_kernel_stack_audit.py",
    "Source/tests/test_check_wddm_kernel_safety.py",
    "Source/tests/test_usb_archive_identity.py",
    "Source/tests/test_usb_passthrough_packaging.py",
    "Source/tests/test_usb_passthrough_runtime.py",
    "Source/tests/test_chimeravm_release.py",
    "Source/tests/test_vag_ctl.py",
)


def _run_suite(repo_root: Path, suite: str) -> tuple[str, int, float, str]:
    t0 = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "-v", suite],
        cwd=str(repo_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return suite, proc.returncode, time.monotonic() - t0, proc.stdout or ""


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=4,
        help="Maximum number of test modules to execute concurrently (default: 4)",
    )
    parser.add_argument(
        "suites",
        nargs="*",
        help=f"Optional subset of unittest files to run (defaults to all {len(DEFAULT_SUITES)} host suites)",
    )
    args = parser.parse_args(argv)

    suites = tuple(args.suites) if args.suites else DEFAULT_SUITES
    jobs = max(1, min(args.jobs, len(suites), os.cpu_count() or 4))

    for suite in suites:
        if not (repo_root / suite).is_file():
            print(f"ERROR: test suite not found: {suite}", file=sys.stderr)
            return 2

    t_start = time.monotonic()
    failed: list[tuple[str, int]] = []
    cancelled_count = 0

    print(f"Running {len(suites)} host unittest suites with -j {jobs}...", flush=True)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending: dict[Future[tuple[str, int, float, str]], str] = {
            pool.submit(_run_suite, repo_root, suite): suite for suite in suites
        }
        while pending:
            done, _ = wait(pending.keys(), return_when=FIRST_COMPLETED)
            for fut in done:
                pending.pop(fut)
                suite, rc, dur, output = fut.result()
                status = "PASS" if rc == 0 else f"FAIL (rc={rc})"
                print(f"\n=== [{status}] {suite} ({dur:.2f}s) ===", flush=True)
                if output:
                    sys.stdout.write(output)
                    if not output.endswith("\n"):
                        sys.stdout.write("\n")
                    sys.stdout.flush()
                if rc != 0:
                    failed.append((suite, rc))
                    # Fail fast: cancel queued suites that have not started yet while allowing
                    # already-running suites to clean up temp dirs / hdiutil mounts cleanly.
                    for other_fut in list(pending.keys()):
                        if other_fut.cancel():
                            pending.pop(other_fut)
                            cancelled_count += 1

    total = time.monotonic() - t_start
    if failed:
        summary = ", ".join(f"{s} (rc={rc})" for s, rc in failed)
        extra = f"; cancelled {cancelled_count} queued suite(s)" if cancelled_count else ""
        print(f"\nFAILED host unittest suites in {total:.2f}s: {summary}{extra}", file=sys.stderr)
        return 1

    print(f"\nALL {len(suites)} host unittest suites PASSED in {total:.2f}s (-j {jobs}).", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
