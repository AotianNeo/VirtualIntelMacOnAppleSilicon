#!/bin/zsh
set -euo pipefail
source_dir=${0:A:h:h}
src="$source_dir/VirtualIntelMac"
probes="$source_dir/Build/Probes"
mkdir -p "$probes"

flags=(-mmacosx-version-min=11.0 -arch arm64 -I "$src" -I "$source_dir/Shared")
xcrun clang "${flags[@]}" -c "$src/VIMHGFSServer.c" -o "$probes/vmtools-hgfs.o"
xcrun clang "${flags[@]}" -fobjc-arc -fmodules -Wall \
    "$source_dir/tests/test-vmtools-appkit.m" "$src/VIMVMwareToolsController.m" \
    "$probes/vmtools-hgfs.o" -framework Cocoa -o "$probes/test-vmtools-appkit"
exec "$probes/test-vmtools-appkit"
