#!/bin/zsh
set -euo pipefail
root=${0:A:h:h:h}
src="$root/Source/VirtualIntelMac"
obj="$root/Source/Build/Probes/perf-late-attach-obj"
bin="$root/Source/Build/Probes/test-perf-monitor-late-attach"
mkdir -p "$obj"

objs=()
for f in "$src"/*.m "$src"/*.c; do
    base=${f:t}
    [[ "$base" == "main.m" ]] && continue
    o="$obj/${base}.o"
    objs+=("$o")
    if [[ ! -f "$o" || "$f" -nt "$o" || "$src/VIMPerformanceMonitorController.h" -nt "$o" || "$src/VIMSession.h" -nt "$o" || "$src/VIMMetalView.h" -nt "$o" ]]; then
        if [[ "$f" == *.m ]]; then
            xcrun clang -fobjc-arc -fmodules -Wall -Wextra -Wno-unused-parameter -mmacosx-version-min=13.0 -arch arm64 \
                -I "$src" -I "$root/Source/Shared" -c "$f" -o "$o"
        else
            xcrun clang -std=c11 -Wall -Wextra -mmacosx-version-min=13.0 -arch arm64 \
                -I "$src" -I "$root/Source/Shared" -c "$f" -o "$o"
        fi
    fi
done

xcrun clang -fobjc-arc -fmodules -Wall -Wextra -mmacosx-version-min=13.0 -arch arm64 \
    -I "$src" -I "$root/Source/Shared" \
    "$root/Source/tests/test-perf-monitor-late-attach.m" "${objs[@]}" \
    -framework Cocoa -framework Metal -framework QuartzCore -framework Carbon \
    -framework CoreVideo -framework AVFoundation -framework AudioToolbox \
    -framework CoreAudio -framework IOBluetooth -framework IOKit \
    -framework Security -framework UniformTypeIdentifiers -framework DiskArbitration \
    -framework SystemConfiguration -framework Network -framework CoreWLAN \
    -lbsm -lz \
    -o "$bin"

cd "$root"
exec "$bin"
