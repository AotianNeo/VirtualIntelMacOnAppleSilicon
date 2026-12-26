#!/usr/bin/env python3
"""Build and run deterministic regression tests for held-IRQ / stop-request invariants."""
from pathlib import Path
import subprocess
import sys
import tempfile


def main() -> int:
    here = Path(__file__).resolve().parent
    hv = here.parent
    repo = hv.parent
    lib_candidates = [
        hv / '.build/release/libEngine.a',
        repo / 'Build/HybridEngine/Package/.build/release/libEngine.a',
    ]
    lib_engine = next((p for p in lib_candidates if p.is_file()), None)
    if lib_engine is None:
        sys.exit('libEngine.a not found; build Engine first')

    swiftc = subprocess.check_output(['xcrun', '--find', 'swiftc'], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / 'lib/swift/macosx'

    with tempfile.TemporaryDirectory(prefix='hvdbt-held-irq-') as td:
        exe = Path(td) / 'test-held-irq-stop'
        subprocess.run([
            'xcrun', 'clang', '-O2', '-Wall', '-Wextra', '-Werror',
            '-target', 'arm64-apple-macosx11.0',
            '-I', str(hv / 'Sources/CEngine/include'),
            str(here / 'test-held-irq-stop.c'),
            str(lib_engine),
            '-lc++',
            '-L', str(swift_libs), '-L/usr/lib/swift',
            '-lswiftCompatibility56', '-lswiftCompatibilityConcurrency',
            '-Wl,-rpath,/usr/lib/swift',
            '-framework', 'Foundation', '-framework', 'Hypervisor',
            '-o', str(exe),
        ], check=True)
        subprocess.run([
            'codesign', '--force', '--sign', '-',
            '--entitlements', str(hv / 'Engine.entitlements'),
            str(exe),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        for case_id in range(1, 8):
            res = subprocess.run([str(exe), str(case_id)], check=False)
            if res.returncode != 0:
                print(f'FAIL test-held-irq-stop case {case_id} (rc={res.returncode})', file=sys.stderr)
                return res.returncode

    return 0


if __name__ == '__main__':
    raise SystemExit(main())
