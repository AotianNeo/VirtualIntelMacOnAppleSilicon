#!/bin/sh
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/../Sources/CEngine"
work="$(mktemp -d "${TMPDIR:-/tmp}/t1-edges.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
xcrun clang -std=gnu11 -O2 -Wl,-dead_strip -I "$src" -I "$src/include" \
    "$here/t1-int-edges.c" "$src/emit_int.c" "$src/x86_decode.c" -o "$work/edges"
"$work/edges" "$work/mul32.inc"
LC_HVDBT_NO_FAST_SCALAR=1 "$work/edges" "$work/mul32-reference.inc"
cmp "$work/mul32.inc" "$work/mul32-reference.inc"
if [ "$(uname -m)" = arm64 ]; then
    xcrun clang -std=gnu11 -O2 -I "$work" "$here/t1-mul32-native.c" -o "$work/mul32"
    "$work/mul32"
fi
