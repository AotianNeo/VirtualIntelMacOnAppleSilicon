#!/usr/bin/env python3
"""Build and run the standalone 32-bit Legacy Protected Mode (EFER.LMA == 0) test suite."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main() -> int:
    here = Path(__file__).resolve().parent
    hv = here.parent
    repo = hv.parent
    lib_candidates = [
        repo / 'Build/HybridEngine/Package/.build/release/libEngine.a',
        hv / '.build/release/libEngine.a',
    ]
    lib_engine = next((p for p in lib_candidates if p.is_file()), None)
    if lib_engine is None:
        sys.exit('libEngine.a not found; run build-hybrid-engine first')

    swiftc = subprocess.check_output(['xcrun', '--find', 'swiftc'], text=True).strip()
    swift_libs = Path(swiftc).resolve().parent.parent / 'lib/swift/macosx'
    link32 = here / 'x86/compat/link32.py'

    with tempfile.TemporaryDirectory(prefix='hvdbt-legacy32-') as td:
        work = Path(td)
        k_obj, u_obj = work / 'kernel.o', work / 'user.o'
        k_bin, u_bin = work / 'kernel.bin', work / 'user.bin'
        exe = work / 'test-legacy32'

        subprocess.run(['xcrun', 'clang', '-target', 'i386-unknown-none-elf', '-c',
                        str(here / 'test-legacy32-kernel.S'), '-o', str(k_obj)], check=True)
        subprocess.run(['xcrun', 'clang', '-target', 'i386-unknown-none-elf', '-c',
                        str(here / 'test-legacy32-user.S'), '-o', str(u_obj)], check=True)
        subprocess.run(['python3', str(link32), '0x80100000', str(k_bin), str(k_obj)], check=True)
        subprocess.run(['python3', str(link32), '0x00100000', str(u_bin), str(u_obj)], check=True)

        subprocess.run([
            'xcrun', 'clang', '-O2', '-Wall', '-Wextra', '-Werror',
            '-target', 'arm64-apple-macosx11.0',
            '-I', str(hv / 'Sources/CEngine/include'),
            str(here / 'test-legacy32.c'),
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

        res = subprocess.run([str(exe), str(k_bin), str(u_bin)], check=False)
        return res.returncode


if __name__ == '__main__':
    raise SystemExit(main())
