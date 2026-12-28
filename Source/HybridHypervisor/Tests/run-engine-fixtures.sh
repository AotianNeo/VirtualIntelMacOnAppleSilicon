#!/bin/sh
# Host assertions against the release translator. The data-only cache census
# stays separately runnable on hosts without Hypervisor.framework.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/../Sources/CEngine"
lib="$here/../.build/release/libEngine.a"
work="$(mktemp -d "${TMPDIR:-/tmp}/engine-fixtures.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
for name in pfn-fetch-cache-cow reuse-dead-block-link stk-cache-store-invalidation \
            test-pfn-sharing-and-hash128k test-hash-tear-and-pt-class \
            ftol2-invalidation synic-stimer-hlt-race; do
    xcrun clang -O2 -march=armv8.5-a+crc -Wl,-dead_strip -I"$src" -I"$src/include" \
        "$here/$name.c" "$lib" -o "$work/$name"
    "$work/$name"
done
python3 "$here/test-lookup-tail.py" "$work" --lib "$lib"
