#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$DIR/D3D9ShadowArena.exe}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

DLLTOOL="${DLLTOOL:-$(command -v llvm-dlltool || echo /opt/homebrew/Cellar/llvm/23.1.4/bin/llvm-dlltool)}"
LLD_LINK="${LLD_LINK:-$(command -v lld-link || echo /opt/homebrew/bin/lld-link)}"

cat > "$TMP/kernel32.def" <<'EOF'
LIBRARY kernel32.dll
EXPORTS
GetModuleHandleA@4
GetCommandLineA@0
GetTickCount@0
Sleep@4
ExitProcess@4
CreateFileA@28
WriteFile@20
CloseHandle@4
CreateDirectoryA@8
OutputDebugStringA@4
EOF

cat > "$TMP/user32.def" <<'EOF'
LIBRARY user32.dll
EXPORTS
RegisterClassA@4
CreateWindowExA@48
ShowWindow@8
UpdateWindow@4
AdjustWindowRect@12
PeekMessageA@20
TranslateMessage@4
DispatchMessageA@4
DefWindowProcA@16
PostQuitMessage@4
LoadCursorA@8
SetWindowTextA@8
EOF

cat > "$TMP/d3d9.def" <<'EOF'
LIBRARY d3d9.dll
EXPORTS
Direct3DCreate9@4
EOF

"$DLLTOOL" -m i386 -d "$TMP/kernel32.def" -l "$TMP/kernel32.lib" -k
"$DLLTOOL" -m i386 -d "$TMP/user32.def"   -l "$TMP/user32.lib"   -k
"$DLLTOOL" -m i386 -d "$TMP/d3d9.def"     -l "$TMP/d3d9.lib"     -k

clang --target=i386-pc-windows-msvc -O2 -Wall -Wextra \
  -ffreestanding -fno-builtin -fno-stack-protector -mno-stack-arg-probe \
  -c "$DIR/d3d9_shadow_arena.c" -o "$TMP/game.obj"

"$LLD_LINK" /nologo /machine:x86 /subsystem:windows,5.01 \
  /entry:WinMainCRTStartup /nodefaultlib \
  "$TMP/game.obj" "$TMP/kernel32.lib" "$TMP/user32.lib" "$TMP/d3d9.lib" \
  /out:"$OUT"

ls -lh "$OUT"
file "$OUT"
