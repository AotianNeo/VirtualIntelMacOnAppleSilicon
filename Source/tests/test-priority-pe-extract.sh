#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h:h}"
engine=Source/HybridHypervisor/Sources/CEngine
probe=Source/Build/Probes/test-priority-pe-extract
mkdir -p Source/Build/Probes
xcrun clang -O2 -I Source/VirtualIntelMac -I "$engine" -I "$engine/include" \
    Source/tests/test-priority-pe-extract.c Source/VirtualIntelMac/VIMGuestDiskScanner.c \
    "$engine/aot_cache.c" -lz -o "$probe"
exec "$probe"
