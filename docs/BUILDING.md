# Building Virtual Aero Glass from Source

This guide covers building the complete **Virtual Aero Glass** stack from source:

1. **Windows 7 Guest Drivers & Guest Agent** (`viogpu3d.sys`, `neptune_umd.dll`, `neptune_umd_x86.dll`, `vag-agent.exe`) on Windows.
2. **macOS Host Runtime** (`ANGLE`, `libepoxy`, `DXMT`, `virglrenderer`, `HybridHypervisor`, `QEMU`) on Apple silicon.
3. **Self-Contained `Virtual Aero Glass.app` + `VirtualAeroGlassTools.iso`** release bundle.

> [!NOTE]
> Running `Source/Build.command` or `xcodebuild` alone only builds the Cocoa app wrapper (`Virtual Aero Glass.app`). Windows 7 Aero Glass requires both the host GPU runtime (`virglrenderer` + `DXMT` + `ANGLE` + `QEMU`) and the signed Windows 7 guest drivers packaged into `VirtualAeroGlassTools.iso`.

---

## 1. Upstream Sources & Canonical Patches

All external GPU and Windows driver components are pinned to exact commits and canonical patches in [`Source/vendor/upstream-sources.json`](../Source/vendor/upstream-sources.json):

| Component | Upstream Repository | Pinned Commit | Branch | Canonical Patch |
|---|---|---|---|---|
| **ANGLE** | `utmapp/WebKit` (`Source/ThirdParty/ANGLE`) | `6a7f464047e` | `main` | — |
| **libepoxy** | `utmapp/libepoxy` | `15d904dcb1d` | `macos-venus` | — |
| **DXMT** | `utmapp/dxmt` | `1fe2e752c98` | `main` | [`dxmt-win7-stability-rgb32.patch`](../Source/vendor/patches/dxmt-win7-stability-rgb32.patch) |
| **virglrenderer** | `utmapp/virglrenderer` | `dd0652b13e5` | `macos-next` | [`virglrenderer-metal-shared-shm.patch`](../Source/vendor/patches/virglrenderer-metal-shared-shm.patch) |
| **WDDM KMD** | `utmapp/viogpu-wddm` | `d25bb08c4a9` | `neptune` | [`viogpu-wddm-win7-wddm11.patch`](../Source/vendor/patches/viogpu-wddm-win7-wddm11.patch) |
| **Triton / Neptune UMD** | `utmapp/mesa` | `68b837cda82` | `neptune` | [`mesa-triton-win7-ddi.patch`](../Source/vendor/patches/mesa-triton-win7-ddi.patch) |

---

## 2. Step 1 — Build the Windows 7 Drivers & Guest Agent (Windows)

### Prerequisites (Windows x64 or Windows ARM64)
- **Visual Studio 2022** with *Desktop development with C++* (x64 & x86 MSVC build tools)
- **Windows Driver Kit (WDK)** `10.0.26100` (providing `d3d10umddi.h`, `d3dkmthk.h`, `Inf2Cat.exe`, `signtool.exe`)
- **Python 3.12+** with Meson, Ninja, Mako, and PyYAML:
  ```powershell
  python -m pip install meson ninja mako pyyaml
  ```
- **Git for Windows**

### Build Command
From an x64 or ARM64 PowerShell prompt at the repository root:

```powershell
.\Source\scripts\build-win7-drivers.ps1 -Minor 58200 -BuildProbe
```

What this script does automatically:
1. Clones `viogpu-wddm` and `mesa` at their pinned commits and applies the Windows 7 patches.
2. Compiles `viogpu3d.sys` (KMD), `viogpuap.exe`, and `vgpusrv.exe` via MSBuild (`Win10 Release | x64`).
3. Compiles x64 `neptune_umd.dll` and x86 `neptune_umd_x86.dll` via Meson + Ninja with static CRT (`-Db_vscrt=mt`) and WDK headers, and verifies via `dumpbin /imports` and `dumpbin /exports` that there are no UCRT/VCRUNTIME dependencies (required for stock Windows 7 SP1).
4. Compiles `vag-agent.exe` (and `d3dprobe.exe` when `-BuildProbe` is passed) with static `/MT`.
5. Stages `Source/Build/Win7-Drivers/pkg58200/`, updates `DriverVer` in [`viogpu3d.inf`](../Source/vendor/win7-drivers/viogpu3d.inf), generates `viogpu3d.cat` (`Inf2Cat /os:7_X64`), and signs the catalog (`/fd sha1`).

Optional signing parameters:
- `-PfxPath C:\path\to\cert.pfx -PfxPassword "..."`: sign with a persistent test-signing `.pfx`.
- `-CertThumbprint <SHA1>`: sign with a certificate already in `Cert:\CurrentUser\My`.
- If omitted, the script uses an existing `WDKTestCert` in `Cert:\CurrentUser\My` or creates a local `CN=Virtual Aero Glass Test Signing` self-signed code-signing certificate.

Output artifacts:
- Driver package: `Source/Build/Win7-Drivers/pkg58200/`
- Guest agent: `Source/Build/Win7-Drivers/agent/vag-agent.exe`

---

## 3. Step 2 — Build the macOS Host Runtime & App (Apple Silicon)

### Prerequisites (macOS on Apple Silicon)
- **macOS 27** with **Xcode 27** (command line tools & macOS SDK)
- **Homebrew** packages:
  ```bash
  brew install meson ninja pkg-config llvm@15 zstd pixman glib libslirp sdl2 libusb python@3.13
  ```

### 3.1 Build Host GPU Runtime, HybridHypervisor & QEMU
Run [`Source/scripts/build-host-runtime.py`](../Source/scripts/build-host-runtime.py) from the repository root:

```bash
python3 Source/scripts/build-host-runtime.py
```

This fetches and patches `ANGLE`, `libepoxy`, `DXMT`, and `virglrenderer`, builds `Source/HybridHypervisor`, and configures + builds `qemu-system-x86_64` and `qemu-img` in `Source/Build/QEMU-arm64/`.

You can also rebuild a single component via `--component`:
```bash
python3 Source/scripts/build-host-runtime.py --component dxmt --skip-fetch
python3 Source/scripts/build-host-runtime.py --component qemu --skip-fetch
```

### 3.2 Build `VirtualAeroGlassTools.iso`
Copy the Windows build outputs (`pkg58200/` and `agent/vag-agent.exe`) into `Source/Build/Win7-Drivers/` (if built on a separate Windows machine), then run [`Source/scripts/build-win7-guest-tools-iso.py`](../Source/scripts/build-win7-guest-tools-iso.py):

```bash
python3 Source/scripts/build-win7-guest-tools-iso.py \
  --drivers Source/Build/Win7-Drivers/pkg58200 \
  --agent Source/Build/Win7-Drivers/agent/vag-agent.exe \
  --output Source/Build/Win7-Drivers/VirtualAeroGlassTools.iso
```

The script automatically extracts the public X.509 certificate from `viogpu3d.cat` into `cert/WDKTestCert.cer` inside the ISO so `InstallTools.bat` can trust it automatically in the guest.

### 3.3 Build & Package `Virtual Aero Glass.app`
```bash
python3 Source/scripts/build-app --fresh-release \
  --guest-tools-iso Source/Build/Win7-Drivers/VirtualAeroGlassTools.iso
```

Or build an unsigned/ad-hoc `.app` directly into `Source/Build/Products/Virtual Aero Glass.app`:
```bash
python3 Source/scripts/build-app --configuration Release \
  --guest-tools-iso Source/Build/Win7-Drivers/VirtualAeroGlassTools.iso
```

`package-vag-runtime.py` relocates all Homebrew/local dylibs into `Contents/Resources/Runtime/lib/`, verifies there are zero external `/opt/homebrew` or `/Users/` references, signs nested helpers and binaries inside-out (with `com.apple.security.hypervisor` + `com.apple.security.cs.allow-jit` entitlements on `qemu-system-x86_64`), and runs a clean-environment smoke check.

---

## 4. Troubleshooting Notes

- **Missing UCRT on Windows 7 SP1**: Stock Windows 7 lacks Windows 10 Universal CRT (`api-ms-win-crt-*.dll`). Every Windows guest binary (`neptune_umd.dll`, `neptune_umd_x86.dll`, `vag-agent.exe`, `d3dprobe.exe`) **must** be linked with `/MT` (`-Db_vscrt=mt` in Meson).
- **`Inf2Cat` date rejection**: `Inf2Cat.exe` fails if `DriverVer` in `viogpu3d.inf` is ahead of the build host's UTC clock. `build-win7-drivers.ps1` and `pack-driver.ps1` default to the current UTC date.
- **Ad-hoc signed `.app` Gatekeeper prompt**: Builds signed with `--signing-identity -` (without a Developer ID certificate) may trigger macOS quarantine warnings when downloaded. Clear quarantine attributes once with:
  ```bash
  xattr -cr "/Applications/Virtual Aero Glass.app"
  ```
- **Automated CI builds**: See [CI-SIGNING.md](./CI-SIGNING.md) and [`.github/workflows/build-release.yml`](../.github/workflows/build-release.yml) for GitHub Actions build and signing configuration.
