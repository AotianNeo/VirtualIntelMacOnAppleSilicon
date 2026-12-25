# Third-Party Software Notices and Licenses

Virtual Aero Glass (`Virtual Aero Glass.app`, `vag-agent.exe`, `Setup.exe`, and host tooling) is licensed under the **MIT License** (see [LICENSE](LICENSE)). The application packages and interoperates with the following open-source projects, each governed by its respective license. Pinned upstream commits and checksums are tracked in [`Source/vendor/upstream-sources.json`](Source/vendor/upstream-sources.json).

---

## WinFsp (Windows File System Proxy)

> **WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos**  
> Source & releases: <https://github.com/winfsp/winfsp>

- **License**: GNU General Public License v3.0 with the [WinFsp FLOSS License Exception](https://github.com/winfsp/winfsp/blob/master/License.txt)
- **Usage & Compliance**:
  - `VirtualAeroGlassTools.iso` redistributes the **unmodified official signed WinFsp v2.2 MSI** (`winfsp-2.2.26323.msi`), verified by pinned SHA-256 at build time.
  - Guest `virtiofs.exe` (BSD-3-Clause, OSI-approved) dynamically links against `winfsp-x64.dll` / `winfsp-x86.dll` under the WinFsp FLOSS License Exception.

---

## virtio-win (`kvm-guest-drivers-windows`) & `viogpu-wddm`

- **Sources**:
  - <https://github.com/virtio-win/kvm-guest-drivers-windows>
  - <https://github.com/utmapp/viogpu-wddm>
- **License**: BSD-3-Clause (Red Hat, Inc. and contributors)
- **Usage**:
  - Windows guest VirtIO-FS kernel driver (`viofs.sys`) and resident service (`virtiofs.exe` / `virtiofs-x86.exe`), built from pinned upstream source with Virtual Aero Glass patches (`Source/vendor/patches/kvm-guest-drivers-viofs-win7.patch`).
  - Windows WDDM 1.0–2.2 kernel-mode graphics driver (`viogpu3d.sys`) and support utilities (`viogpuap.exe`, `vgpusrv.exe`), built from pinned upstream source with Virtual Aero Glass patches (`Source/vendor/patches/viogpu-wddm-win7-wddm11.patch`).

---

## QEMU

- **Source**: <https://gitlab.com/qemu-project/qemu>
- **License**: GNU General Public License v2.0
- **Usage**: Vendored out-of-process emulator (`qemu-system-x86_64`, `qemu-img`) including the in-process macOS `virtio-fs-pci` device (`Source/vendor/qemu/hw/virtio/virtio-fs*.{c,h}`) and TPM emulator backend (`--enable-tpm`). Communicates with the MIT-licensed macOS host app solely over QMP and Unix domain sockets. QEMU is strictly kept free of Apache-2.0 OpenSSL (`libcrypto`/`libssl`) and `libtpms` linkage.

---

## swtpm & libtpms

- **Sources**:
  - `swtpm` (`v0.10.2`): <https://github.com/stefanberger/swtpm>
  - `libtpms` (`v0.10.3`): <https://github.com/stefanberger/libtpms>
- **License**: BSD-3-Clause
- **Usage**: Local out-of-process virtual TPM 2.0 emulator (`Contents/Resources/Runtime/libexec/swtpm`, statically linking TPM 2.0-only `libtpms`) enabling native Windows 11 UEFI + TPM 2.0 boot and installation without cloud or external host daemons. Communicates with QEMU strictly over a per-VM Unix domain socket.

---

## DXMT Neptune

- **Source**: <https://github.com/HongyuS/dxmt> (fork of [3Shain/dxmt](https://github.com/3Shain/dxmt) and [utmapp/dxmt](https://github.com/utmapp/dxmt))
- **License**: GNU Lesser General Public License v2.1 (or later), Copyright Feifan He / CodeWeavers and contributors
- **Usage**: Native Apple Silicon Metal 3.x Direct3D 10/11 & DXGI graphics backend dynamically loaded as `libdxmt-native.dylib`.

---

## d3dmetal-native

- **Source**: <https://github.com/utmapp/d3dmetal-native>
- **License**: MIT License, Copyright Turing Software LLC / UTM
- **Usage**: Open-source pure-`arm64` bridge shim (`libd3dmetal-native.dylib`, built with `Source/vendor/patches/d3dmetal-native-arm64-d3dm4.patch`) that dynamically loads a user-supplied Apple `D3DMetal.framework` when opted in via **D3DMetal Setup…**.

---

## KosmicKrisp (Mesa Vulkan-on-Metal ICD)

- **Source**: <https://github.com/LunarG/KosmicKrisp> (LunarG Vulkan SDK `1.4.370.0`, upstream Mesa)
- **License**: MIT License (full notice bundled in [`Source/vendor/licenses/Mesa-LICENSE.txt`](Source/vendor/licenses/Mesa-LICENSE.txt))
- **Usage**: Native macOS Metal Vulkan 1.4 ICD (`libvulkan_kosmickrisp.dylib`), SHA-256 verified at build time and bundled into the host runtime to power guest Vulkan 1.4 via `virglrenderer` Venus with zero MoltenVK dependency.

---

## Khronos Vulkan-Loader & Vulkan-Headers

- **Sources**:
  - `Vulkan-Loader` (`vulkan-sdk-1.4.370.0`): <https://github.com/KhronosGroup/Vulkan-Loader>
  - `Vulkan-Headers` (`vulkan-sdk-1.4.370.0`): <https://github.com/KhronosGroup/Vulkan-Headers>
- **License**: Apache License 2.0
- **Usage**: Official Windows Vulkan ICD loader (`vulkan-1.dll`, x64 and x86) built from pinned source with static CRT linkage and bundled inside `VirtualAeroGlassTools.iso` (installed without downgrading any newer existing system loader).

---

## Mesa (`neptune` / `triton` / `venus` / `zink` / `d3d12` / `OpenGLOn12` / `softpipe`)

- **Source**: <https://github.com/utmapp/mesa> (fork of <https://gitlab.freedesktop.org/mesa/mesa>)
- **License**: MIT License
- **Usage**: Built with `Source/vendor/patches/mesa-triton-win7-ddi.patch` into the Windows guest graphics user-mode drivers (x64 & x86):
  - `neptune_umd.dll` / `neptune_umd_x86.dll` — Triton D3D8/D3D9Ex-on-D3D11, D3D10/10.1, D3D11, and D3D12 (DDI 0075/0082) user-mode driver.
  - `vulkan_virtio.dll` / `vulkan_virtio_x86.dll` — VirtIO Venus Vulkan 1.4 ICD with DXGI keyed-mutex WSI (Win10/11) and GDI WSI (Win7/8).
  - `libgallium_wgl.dll` / `libgallium_wgl_x86.dll` — Unified tiered Gallium WGL OpenGL ICD supporting `OpenGLOn12` (OpenGL 4.2 on Win10/11 with D3D12), hardware `Zink` over Venus (OpenGL 2.1 on Win7–Win11), and `softpipe` (OpenGL 3.3 software fallback).

---

## virglrenderer, libepoxy, ANGLE

- **virglrenderer**: <https://github.com/utmapp/virglrenderer> (fork of <https://gitlab.freedesktop.org/virgl/virglrenderer>), **MIT License** — out-of-process VirtIO-GPU 3D server (`virgl_render_server`, `libvirglrenderer.1.dylib`) with Neptune and Venus contexts (`Source/vendor/patches/virglrenderer-metal-shared-shm.patch`).
- **libepoxy**: <https://github.com/utmapp/libepoxy> (fork of <https://github.com/anholt/libepoxy>), **MIT License** — OpenGL/EGL function pointer dispatch.
- **ANGLE**: <https://github.com/utmapp/WebKit> (`Source/ThirdParty/ANGLE`, upstream <https://chromium.googlesource.com/angle/angle>), **BSD-3-Clause License** — host OpenGL ES / EGL translation (`Source/vendor/patches/webkit-angle-dylib-loader.patch`).

---

## Zydis

- **Source**: <https://github.com/zyantific/zydis> (`v4.1.1`)
- **License**: MIT License
- **Usage**: Vendored minimal x86/x86_64 instruction decoder used by Hybrid Hypervisor (`Source/HybridHypervisor`).

---

## EDK II (OVMF)

- **Source**: <https://github.com/tianocore/edk2>
- **License**: BSD-2-Clause-Patent
- **Usage**: Bundled UEFI firmware images (`OVMF_CODE.fd`, `OVMF_VARS.fd`, SHA-256 verified against `BuildReceipt.plist`) for modern Windows UEFI booting.

---

## libusb & usbredir

- **libusb**: <https://libusb.info> — **GNU Lesser General Public License v2.1 (or later)** (`Source/vendor/patches/libusb-darwin-cancel-bulk-stream.patch`)
- **usbredir**: <https://www.spice-space.org/usbredir.html> — **GNU Lesser General Public License v2.1 (or later)**
- `qemu-system-x86_64` statically links libusb and the usbredir parser for USB passthrough (`usb-redir`). The macOS USB helper, when included, statically links libusb, the usbredir parser and the usbredir host library.
- Every app with the runtime includes `libusb-LGPL-2.1.txt`, `usbredir-LGPL-2.1.txt`, `QEMU-GPL-2.0.txt`, and `THIRD_PARTY_NOTICES.md` under `Contents/Resources/Licenses/`, including ad-hoc builds without the helper.
- Corresponding source code for every release (including QEMU, libusb, usbredir, patches, and build/relinking scripts) is published at <https://github.com/HongyuS/VirtualAeroGlassOnAppleSilicon> under the matching release tag. The libusb sources are in `libusb/` inside `Source/vendor/qemu-dependency-sources.tar.gz`, with patches in `Source/vendor/patches/libusb-*.patch`. The usbredir, QEMU and helper sources are in `Source/vendor/usbredir/`, `Source/vendor/qemu/` and `Source/USBHelper/`.
- To relink with modified libraries, run `python3 Source/scripts/build_usb_deps.py --rebuild` (update `Source/vendor/qemu-dependency-sources.sha256` if replacing the source archive), then rebuild QEMU with `python3 Source/scripts/build-host-runtime.py --component qemu` and package the app and helper with `python3 Source/scripts/build-app --signing-identity local`. See [LGPL 2.1, section 6](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html) and [GPL 2.0, sections 1–3](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html) for distribution and relinking terms.

---

## YY-Thunks

- **Source**: <https://github.com/Chuyu-Team/YY-Thunks> (`v1.2.3`)
- **License**: MIT License
- **Usage**: Windows XP SP3 / Vista / Windows 7 SP1 ABI compatibility thunks for statically linked guest user-mode binaries (`vag-agent`, `Setup.exe`, `d3dprobe`).

---

## dashboard-icons

- **Source**: <https://github.com/homarr-labs/dashboard-icons> (Windows icons by [lammersbjorn](https://github.com/lammersbjorn))
- **License**: Apache License 2.0
- **Usage**: Bundled Windows OS artwork in the VM library and creation wizard. Microsoft and Windows trademarks remain the property of Microsoft Corporation.

---

## Wine Direct3D Test Suite (Developer Conformance Only — Not Bundled)

- **Source**: <https://github.com/wine-mirror/wine> (`wine-11.0`)
- **License**: GNU Lesser General Public License v2.1 (or later)
- **Usage**: Fetched on demand by `Source/scripts/build-wine-dx-tests.py` for developer Direct3D/DXGI conformance testing only; never committed to the repository or bundled in releases.

---

## Proprietary Third-Party Software Non-Redistribution Boundaries

1. **Microsoft Windows Updates (`.msu` / `.cab`)**: Distributed release artifacts (`VirtualAeroGlass.dmg`, `VirtualAeroGlass.zip`, and `VirtualAeroGlassTools.iso`) strictly contain **no** proprietary Microsoft `.msu` or `.cab` update binaries. `Source/support/windows-updates-catalog.json` stores public catalog metadata only; users' Macs download verified `.msu` files directly from official Microsoft Update Catalog HTTPS servers into their local `UpdatesCache/` during local VM setup.
2. **Apple D3DMetal (`D3DMetal.framework`)**: Apple's `D3DMetal.framework` and its shader compiler libraries (`libmetalirconverter`, `libdxcompiler`, `libdxilconv`, `libdxccontainer`) are proprietary Apple software and are **never** committed, bundled, redistributed, or automatically downloaded (enforced by automated packaging checks). Built-in open-source DXMT Neptune is always the default; users who opt into Apple D3DMetal supply `D3DMetal.framework` locally under Apple's license via **D3DMetal Setup…**.
3. **Microsoft Windows SDK `dxil.dll`**: On Windows 10/11 driver builds, `build-win7-drivers.ps1` stages the unmodified Microsoft-signed Windows SDK `dxil.dll` (required by Windows D3D12 / Mesa `OpenGLOn12` DXIL signing validation) with Microsoft's original Authenticode signature intact and never re-signed.
