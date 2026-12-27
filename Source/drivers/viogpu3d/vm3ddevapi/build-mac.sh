#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_PKG_DIR="${SCRIPT_DIR}/../win2022-pkg"
CLANG_CL="${CLANG_CL:-/opt/homebrew/opt/llvm/bin/clang-cl}"
LLD_LINK="${LLD_LINK:-/opt/homebrew/bin/lld-link}"
OSSLSIGNCODE="${OSSLSIGNCODE:-/opt/homebrew/bin/osslsigncode}"
XWIN="${XWIN:-/Users/admin/.cache/xwin/splat}"
SDK_INC="${SDK_INC:-/Users/admin/.cache/anertia-wdk/pkgs/Microsoft.Windows.SDK.CPP/c/Include/10.0.28000.0}"
CERT_PFX="${CERT_PFX:?set CERT_PFX to viogpu_test.pfx}"
PFX_PASS="${PFX_PASS:-viogputest}"
OUT_DIR="${OUT_DIR:-${SCRIPT_DIR}/build}"

mkdir -p "${OUT_DIR}/unsigned"

"${CLANG_CL}" \
  --target=x86_64-pc-windows-msvc \
  /nologo /c /O2 /Oi /Gy /MT /W4 /WX /utf-8 \
  -D_AMD64_ -DAMD64 -DNDEBUG -D_WINDOWS -D_USRDLL \
  -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 -DUNICODE -D_UNICODE \
  -Wno-nonportable-include-path \
  -imsvc "${XWIN}/crt/include" \
  -imsvc "${XWIN}/sdk/include/ucrt" \
  -imsvc "${XWIN}/sdk/include/um" \
  -imsvc "${XWIN}/sdk/include/shared" \
  -imsvc "${SDK_INC}/shared" \
  "/Fo${OUT_DIR}/viogpu_vm3ddevapi64.obj" \
  -- "${SCRIPT_DIR}/viogpu_vm3ddevapi64.c"

"${LLD_LINK}" \
  /nologo /DLL /MACHINE:X64 /SUBSYSTEM:WINDOWS,10.00 /OSVERSION:10.00 \
  /OPT:REF /OPT:ICF /RELEASE \
  "/LIBPATH:${XWIN}/crt/lib/x86_64" \
  "/LIBPATH:${XWIN}/sdk/lib/ucrt/x86_64" \
  "/LIBPATH:${XWIN}/sdk/lib/um/x86_64" \
  "/OUT:${OUT_DIR}/unsigned/viogpu_vm3ddevapi64.dll" \
  "${OUT_DIR}/viogpu_vm3ddevapi64.obj" \
  libcmt.lib libvcruntime.lib libucrt.lib kernel32.lib user32.lib

rm -f "${OUT_DIR}/viogpu_vm3ddevapi64.dll"
"${OSSLSIGNCODE}" sign \
  -pkcs12 "${CERT_PFX}" -pass "${PFX_PASS}" \
  -n "VirtIO GPU VM3D DevAPI Shim" -h sha256 \
  -in "${OUT_DIR}/unsigned/viogpu_vm3ddevapi64.dll" \
  -out "${OUT_DIR}/viogpu_vm3ddevapi64.dll" >/dev/null

echo "BUILT ${OUT_DIR}/viogpu_vm3ddevapi64.dll ($(wc -c < "${OUT_DIR}/viogpu_vm3ddevapi64.dll" | tr -d ' ') bytes)"
