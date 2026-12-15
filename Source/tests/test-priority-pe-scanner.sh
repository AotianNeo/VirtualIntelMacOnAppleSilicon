#!/bin/zsh
set -euo pipefail
root=${0:A:h:h:h}
src="$root/Source/VirtualIntelMac"
bin="$root/Source/Build/Probes/test-priority-pe-scanner"
mkdir -p "${bin:h}"

xcrun clang -std=c11 -Wall -Wextra -Werror -Wno-unused-parameter -mmacosx-version-min=13.0 -arch arm64 \
    -I "$src" -I "$root/Source/Shared" \
    "$src/VIMGuestDiskScanner.c" \
    "$root/Source/tests/test-priority-pe-scanner.c" \
    -lz \
    -o "$bin"

cd "$root"
exec "$bin"
