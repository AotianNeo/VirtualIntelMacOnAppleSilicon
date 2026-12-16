#!/bin/sh
# Test the production Tier-2 guard and descriptor helpers in isolation.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/../Sources/CEngine"
work="$(mktemp -d "${TMPDIR:-/tmp}/t2-state.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
for suite in t2-guard-pages t2-pending aot-frame t2-watch t2-aot-snapshot t2-aot-hit; do
    xcrun clang -std=gnu11 -O2 -Wl,-dead_strip -I "$src" -I "$src/include" \
        "$here/test-$suite.c" -o "$work/$suite"
    "$work/$suite"
done
