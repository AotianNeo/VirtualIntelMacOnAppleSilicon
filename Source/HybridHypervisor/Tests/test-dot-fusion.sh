#!/bin/sh
# Build the release library first. No VM or writable guest image is needed.
set -eu
tests=$(cd "$(dirname "$0")" && pwd)
engine=$tests/../Sources/CEngine
work=$(mktemp -d "${TMPDIR:-/tmp}/vim-dot-fusion.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
swift_dir=$(dirname "$(dirname "$(xcrun -f swiftc)")")/lib/swift/macosx
xcrun clang -Wl,-dead_strip -O2 -std=gnu11 -I"$engine" -I"$engine/include" \
    -I"$engine/third_party/zydis" -I"$engine/third_party/box64" \
    "$tests/test-dot-fusion.c" "$engine/emit_sse.c" "$engine/emit_ext.c" \
    "$tests/../.build/release/libEngine.a" -lc++ -lpthread -L"$swift_dir" -L/usr/lib/swift \
    -lswiftCompatibility56 -lswiftCompatibilityConcurrency -Wl,-rpath,/usr/lib/swift \
    -framework Foundation -framework Hypervisor -o "$work/dot"
"$work/dot"
