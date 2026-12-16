#!/bin/sh
set -eu
tests=$(cd "$(dirname "$0")" && pwd)
engine="$tests/../Sources/CEngine"
work=$(mktemp -d "${TMPDIR:-/tmp}/vim-tier3-scope.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$work"
xcrun clang -std=gnu11 -O2 -Wl,-dead_strip -I "$engine" -I "$engine/include" \
    "$tests/test-live-tier3-scope.c" "$engine/aot_cache.c" -o scope

# Satisfy tool discovery. The fixture records the real compiler arguments,
# and the placeholders produce no compiled code.
for name in opt llc llvm-objdump; do ln -s /usr/bin/true "$name"; done
unset LC_HVDBT_T3_NO_GATE
LC_HVDBT_LLVM_BIN="$work" LC_HVDBT_PYTHON3=/usr/bin/true \
LC_HVDBT_T3_LIFT=/usr/bin/true LC_HVDBT_T3_COMPILE=/usr/bin/true ./scope
