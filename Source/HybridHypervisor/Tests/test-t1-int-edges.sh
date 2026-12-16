#!/bin/sh
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/../Sources/CEngine"
work="$(mktemp -d "${TMPDIR:-/tmp}/t1-edges.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
xcrun clang -std=gnu11 -O2 -Wl,-dead_strip -I "$src" -I "$src/include" \
    "$here/t1-int-edges.c" "$src/emit_int.c" "$src/x86_decode.c" -o "$work/edges"
"$work/edges"
LC_HVDBT_NO_FAST_SCALAR=1 "$work/edges"
