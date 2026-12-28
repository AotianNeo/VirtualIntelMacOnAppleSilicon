#!/usr/bin/env python3
"""Build and run the three data-only C fixtures, including negative controls."""
from pathlib import Path
import subprocess
import sys
import tempfile

TESTS = Path(__file__).resolve().parent


def main():
    controls = {
        'compile-input-census': ('--negative-control-omit-fetch-capture', 'stats.compile_inputs_admitted==1'),
        'invalidation-census': None,
        'retain-shared-dead': ('--baseline-negative-control', 'FAIL retained hint survived partial flush'),
    }
    with tempfile.TemporaryDirectory() as tmp:
        for name, control in controls.items():
            binary = Path(tmp) / name
            source = binary.with_suffix('.c')
            subprocess.run([sys.executable, TESTS / f'test-{name}.py', '--emit-c', source],
                           check=True, stdout=subprocess.DEVNULL)
            subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                            source, '-o', binary], check=True)
            subprocess.run([binary], check=True, timeout=30)
            if control:
                flag, expected = control
                result = subprocess.run([binary, flag], stderr=subprocess.PIPE, text=True, timeout=30)
                if result.returncode != 1 or expected not in result.stderr:
                    sys.exit(f'{name} unexpected negative control ({result.returncode}): {result.stderr}')
                print(f'PASS {name} negative control', flush=True)


if __name__ == '__main__':
    main()
