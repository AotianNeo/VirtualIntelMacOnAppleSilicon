# Virtual Aero Glass on Apple silicon

Run **Windows 7** (and experimental **Windows Vista**) with genuine **WDDM 1.1 Aero Glass** and **D3D9Ex / D3D10.1 / D3D11** hardware acceleration via DXMT & Metal on Apple silicon — alongside full Intel macOS guest support inherited from [VirtualIntelMacOnAppleSilicon](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon).

Virtual Aero Glass pairs [Hybrid Hypervisor](Source/HybridHypervisor) 2.3 (x86_64 dynamic binary translation on Hypervisor.framework with AVX/AVX2/FMA3/BMI & Hyper-V enlightenments) with a custom `viogpu3d` WDDM 1.1 kernel/user-mode driver stack (`neptune_umd`) backed by `virglrenderer`, DXMT, and Metal. Windows 7 achieves full **Aero Glass** desktop compositing, ProMotion high-refresh-rate output (`Auto / 60 / 75 / 90 / 120 / 144 Hz`), and a **7.9** graphics score in Windows Experience Index (`winsat formal`).

Virtual Aero Glass is a community fork and is not affiliated with UTM, VirtualBuddy, Parallels Desktop, Microsoft, or Apple. Contributions are welcome!

## Quick Start (Windows 7 Aero Glass)

1. **Download or build** `VirtualAeroGlass.zip` (and optionally `VirtualAeroGlassTools.iso`) from [Releases](https://github.com/HongyuS/VirtualAeroGlassOnAppleSilicon/releases), or see [docs/BUILDING.md](docs/BUILDING.md) to compile from source.
   - *Note*: If the release was built with ad-hoc signing (no Apple Developer ID), clear macOS quarantine once after extracting:
     ```bash
     xattr -cr "/Applications/Virtual Aero Glass.app"
     ```
2. **Create a Windows 7 SP1 x64 VM** in Virtual Aero Glass and install Windows 7.
3. **Install Guest Tools & WDDM 1.1 Drivers**:
   - Mount `VirtualAeroGlassTools.iso` inside the VM (bundled in `Virtual Aero Glass.app/Contents/Resources/Runtime/VirtualAeroGlassTools.iso`, or attached as a separate Release asset).
   - Open the mounted CD drive in Windows 7 and run **`InstallTools.bat` as Administrator** (or run `InstallTools.bat /quiet /norestart` from an elevated Command Prompt).
   - `InstallTools.bat` automatically installs the driver test-signing certificate, enables `bcdedit /set testsigning on`, installs the `viogpu3d` WDDM 1.1 driver (`viogpu3d.sys` + `neptune_umd.dll` + `neptune_umd_x86.dll`), configures WebClient shared folders, and installs `vag-agent.exe`.
4. **Reboot Windows 7** and run `winsat formal` (or click *Rate this computer* in System Properties) if Aero Glass is not yet active; Aero Glass compositing activates natively with zero registry hacks.

## Documentation

- [**Building from Source**](docs/BUILDING.md) — Pinned upstream repos (`ANGLE`, `libepoxy`, `DXMT`, `virglrenderer`, `viogpu-wddm`, `mesa`), canonical patches, and end-to-end Windows + macOS build instructions.
- [**Windows 7 Aero Glass Architecture**](docs/ARCHITECTURE-WIN7-AERO.md) — WDDM 1.1 (`1105`) / `DxgkDdiRenderKm` invariants, primary allocation contract, host SHM Metal scanout, and ProMotion VSync pipeline.
- [**Benchmarks & Optimizations**](docs/BENCHMARKS.md) — Verified WEI 7.9, 3DMark 06/Vantage/11, PCMark 7/Vantage results and HybridHypervisor / DXMT / D3D9-on-D3D11 highlights.
- [**CI Builds, Test-Signing & Apple Notarization**](docs/CI-SIGNING.md) — Automated GitHub Actions workflow, persistent Windows test-signing `.pfx` setup, and macOS Developer ID + Notarization secrets guide.

## Frequently Asked Questions

### Which guest operating systems are supported?

- **Windows**: Windows 7 SP1 x64 with full WDDM 1.1 Aero Glass, `D3D9Ex`, `D3D10.0`/`10.1`, and `D3D11` GPU acceleration; Windows Vista (experimental).
- **Intel macOS**: Mac OS X Tiger 10.4 through macOS Big Sur 11 (inherited from upstream Virtual Intel Mac, with OpenGL and Mojave–Big Sur Metal acceleration).

### Which versions of macOS do I need as the host?

Virtual Aero Glass requires macOS 27 Golden Gate on Apple silicon.

### What kind of performance does Virtual Aero Glass offer?

On Apple silicon hosts, Virtual Aero Glass uses Hybrid Hypervisor for CPU workloads (with `Accurate / Balanced / Fast` x87 modes, AVX/AVX2, and Hyper-V enlightenments) and Metal-backed DXMT/ANGLE for Windows D3D9–D3D11 workloads. See the Windows 7 3DMark, PCMark, and WEI 7.9 benchmarks below.

### What if I encounter crashes, bugs, or other issues?

First, check the [Virtual Aero Glass Releases](https://github.com/HongyuS/VirtualAeroGlassOnAppleSilicon/releases) page for updates, and temporarily uninstall third-party system tweaks such as [Ammonia](https://github.com/CoreBedtime/ammonia) that may interfere with virtualization software.

If the issue remains, [open a GitHub issue](https://github.com/HongyuS/VirtualAeroGlassOnAppleSilicon/issues?q=is%3Aissue) or submit a pull request. Include clear reproduction steps, a screenshot or screen recording, and diagnostics exported from Settings > Export Diagnostics (or the VM's `State/session.log` / `State/com1.log`).

## Screenshots

<p align="center">
  <a href="Source/screenshots/3DMark06_Score.png"><img src="Source/screenshots/3DMark06_Score.png" alt="3DMark 06 score: 26041" width="32%"></a>
  <a href="Source/screenshots/3DMarkVantage_Score.png"><img src="Source/screenshots/3DMarkVantage_Score.png" alt="3DMark Vantage Performance score: P49433" width="32%"></a>
  <a href="Source/screenshots/3DMark11_Score.png"><img src="Source/screenshots/3DMark11_Score.png" alt="3DMark 11 Performance score: P14010" width="32%"></a>
</p>
<p align="center">
  <a href="Source/screenshots/PCMark7_Score.png"><img src="Source/screenshots/PCMark7_Score.png" alt="PCMark 7 score: 6075" width="32%"></a>
  <a href="Source/screenshots/PCMarkVantage_x86_Score.png"><img src="Source/screenshots/PCMarkVantage_x86_Score.png" alt="PCMark Vantage x86 score: 13353" width="32%"></a>
  <a href="Source/screenshots/PCMarkVantage_x64_Score.png"><img src="Source/screenshots/PCMarkVantage_x64_Score.png" alt="PCMark Vantage x64 score: 16409" width="32%"></a>
</p>
<p align="center">
  <a href="Source/screenshots/WEI_ControlPanel.png"><img src="Source/screenshots/WEI_ControlPanel.png" alt="Windows Experience Index base score: 7.9" width="32%"></a>
</p>

## Technical Overview

As the world's first high performance full-system x86_64 emulation engine on arm64 hosts, [Hybrid Hypervisor](Source/HybridHypervisor) premieres with Virtual Intel Mac and is permissively licensed under MIT for developers to improve upon and virtualization apps to integrate. It [translates x86 instructions into AArch64 blocks](Source/HybridHypervisor/Sources/CEngine/translate.c) and runs them inside a [Hypervisor.framework virtual machine](Source/HybridHypervisor/Sources/Engine/Engine.swift), using hardware-backed shadow paging and x86-compatible memory ordering. A small [in-VM monitor](Source/HybridHypervisor/Monitor/monitor.c) handles page tables, exceptions, and frequent kernel operations without returning to the host for each operation. [QEMU's handoff layer](Source/vendor/qemu/target/i386/tcg/system/hvdbt.c) synchronizes CPU state when execution falls back to TCG, while QEMU continues to emulate devices and timers through the engine's [C interface](Source/HybridHypervisor/Sources/Engine/EngineAPI.swift).

For Tiger up to Mojave guests, the groundbreaking [PassthroughOpenGL](Source/PassthroughOpenGL) implementation connects a compiled [GLD engine](Source/PassthroughOpenGL/passthrough-opengl-gli.c) to the host's [native hardware OpenGL executor](Source/PassthroughOpenGL/passthrough-opengl-host.c). [Generated dispatch marshalling](Source/scripts/generate-passthrough-opengl.py) carries the guest's OpenGL calls, while [shared-memory render targets](Source/PassthroughOpenGL/direct-vram-render-target-host.c) and [surface publication](Source/PassthroughOpenGL/direct-iosurface-writes.h) enables fast graphics routing. The [VMsvga2-derived guest drivers](Source/vendor/source/VMsvga2) supply framebuffer and surface integration.

Because the ParavirtualizedGraphics stack was first introduced in macOS Big Sur, enabling Metal in macOS Catalina and macOS Mojave guests means backporting its guest side support. Since AppleParavirtGPU depends on Big Sur's changes to surface cache ownership and release, it is transplanted together with IOSurface, IOAcceleratorFamily2 and IOGraphicsFamily, with newer kernel APIs shimmed using [`PVGKernelCompat`](Source/compat/PVGKernelCompat/PVGKernelCompat.cpp). Guest-side [IOSurface and accelerator ABI translations](Source/compat/PVGIOSurfaceABI/PVGIOSurfaceABI.cpp), [surface-limit fixes](Source/compat/PVGIOSurfaceABI/PVGSurfaceLimits.h), and [framebuffer initialization](Source/compat/PVGFramebufferBootstrap/PVGFramebufferBootstrap.cpp) bridge the older display stack. [MetalSerializer is then extracted](Source/scripts/build-metalserializer) from Big Sur's dyld shared cache using [dsce](Source/vendor/source/dsce), and rebuilt for the [older Objective-C runtime](Source/compat/PVGMojaveObjC.m), including [Mojave's pipeline descriptor serialization](Source/compat/PVGMojavePipelineSerialization.m).

Big Sur's compiler plugin is built against LLVM 31001, whose C++ layouts differ from the LLVM 3902 in Mojave and Catalina. To bridge them, [`PVGCompilerPluginBridge`](Source/compat/PVGCompilerPluginBridge/PVGCompilerPluginBridge.c) has the guest's LLVM serialize each shader as bitcode and Big Sur's LLVM parse it back, so both compilers run side by side in one process. The [Metal compatibility layer](Source/compat/PVGMetalCompat/PVGMetalCompat.m) adapts command encoding and library loading, with [completion-layout recognition](Source/compat/PVGMetalCompat/PVGCompletionSite.h) and a [shader cache](Source/compat/PVGMetalCompat/PVGShaderCache.h) for the older guest stack.

OpenGL acceleration on Catalina comes from Big Sur's Metal-based OpenGL renderer, with [`PVGOpenGLMetal`](Source/compat/PVGOpenGLProbe/PVGOpenGLMetal.m) filling in the Metal and IOSurface APIs it expects and a [small registration driver](Source/compat/PVGOpenGLProbe/PVGOpenGLProbe.cpp) connecting it to the virtual accelerator. Its built-in shaders are [downgraded](Source/scripts/opengl-downgrade-builtins) to Mojave's AIR 2.1, while [pixel-buffer lifetime compatibility](Source/compat/PVGOpenGLProbe/PVGCGLPBufferCompat.m) handles older CGL clients.

Additional QEMU optimizations are made to reduce [audio skips and crackling](Source/vendor/qemu/hw/audio/hda-codec.c), as well as improve [USB passthrough](Source/USBHelper/main.m) and [networking support](Source/NetworkHelper/main.m).

## Version 2.3 Highlights (Windows 7 / Vista Fork Sync)

Version 2.3 adopts key engine, storage, and UI upgrades from upstream `nfzerox/VirtualIntelMacOnAppleSilicon` 2.3 alongside Windows 7/Vista fork optimizations:

- **HybridHypervisor 2.3 + Windows Optimizations**: Expanded code-cache capacity (750 MB total), up to 64 vCPUs and 512 GiB guest RAM limits, AVX / AVX2 / FMA3 / F16C / BMI1 / BMI2 / XSAVE / FSGSBASE / RDRAND ISA support (`Haswell-noTSX` for Windows 7; opt-out via `VIM_WIN_NO_AVX=1`), in-engine vAPIC + Hyper-V enlightenments, HPET seqlock, 64-bit PCI `high_direct`, Stage-1 2M + 64K `PTE_CONT`, and EL0 x87 fast paths.
- **QCOW2 Online TRIM/UNMAP & Disk Caches**: Enabled `l2-cache-size=16M,refcount-cache-size=4M,discard=unmap,detect-zeroes=unmap` and `rotation_rate=1` for automatic host space reclamation.
- **App Experience**: Added Performance HUD (`⌘⌥P` / toolbar speedometer), Offline Snapshots manager (`Actions → Snapshots…`), Full Screen Menu Bar toggle, Multiple Libraries support, and lifted UI CPU/RAM caps.

## Credits

Virtual Aero Glass / Virtual Intel Mac is made possible thanks to upstream [VirtualIntelMacOnAppleSilicon](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon) (2.3 release by [nfzerox](https://github.com/nfzerox), [Hybrid Hypervisor](Source/HybridHypervisor) by Sam Henri Gold, and contributors including `AotianNeo` and PR #66/#67/#71/#72 authors), learnings from [Virtual Mac on iPad](https://github.com/nfzerox/VirtualMacOniPad), further advances in agentic coding, and these excellent open source projects:

- [QEMU](https://www.qemu.org) provides x86_64 emulation and the `apple-gfx-pci` device that connects Intel guests to Apple's paravirtualized graphics framework.
- [Hybrid Hypervisor](Source/HybridHypervisor), invented by Sam Henri Gold (developer of Light Touch), delivers up to 8x faster CPU emulation on Apple silicon.
- [dsce](https://github.com/moraea/dsce) makes it possible to extract loadable x86_64 libraries from Big Sur's and macOS 26's dyld shared caches.
- [reims-vgpu](https://github.com/steelbrain/reims-vgpu) provides an invaluable reference for the paravirtualized graphics protocol.
- [Lilu](https://github.com/acidanthera/Lilu) and [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK) underpin this project's kernel compatibility extensions.
- [OpenCore](https://github.com/acidanthera/OpenCorePkg) and [OpenCore-ISO](https://github.com/LongQT-sea/OpenCore-ISO) boot macOS in QEMU.
- [macos-iso-builder](https://github.com/LongQT-sea/macos-iso-builder) informs this project's installer media assembly.
- [VoodooHDA](https://sourceforge.net/projects/voodoohda/) brings sound to Tiger through Catalina guests.
- [EDK II](https://github.com/tianocore/edk2) provides the UEFI firmware and libraries used by the boot-policy driver.
- [UTM](https://github.com/utmapp/UTM) provides references for split process graphics, networking and USB integration on macOS.
- [OpenSSH Portable](https://www.openssh.org/portable.html) and [LibreSSL](https://www.libressl.org) provide the isolated SSH client for older OS X guests, without changing the host's SSH security policy.
- [JSONKit](https://github.com/johnezang/JSONKit) provides JSON serialization for Snow Leopard's guest-control tools, outside the graphics hot path.
- [Samba](https://www.samba.org) supplies SMB compatibility components for older guests.
- The native SMB client backports include software developed by [Boris Popov](https://github.com/apple-oss-distributions/smb), with Apple's Darwin8/9 filesystem interfaces preserved.
- [libusb](https://libusb.info) and [usbredir](https://www.spice-space.org/usbredir.html) provide the USB capture and redirection libraries used by the USB helper.
- [XZ Utils](https://tukaani.org/xz/) provides compression for the bundled guest payloads.
- [VMsvga2](https://sourceforge.net/projects/vmsvga2/) by Zenith432 provides the framebuffer and surface-driver foundation for PassthroughOpenGL.
- [gfxCardStatus](https://github.com/codykrieger/gfxCardStatus) informs the physical-reference-only Intel GPU selection probe, not the shipped VM runtime.
- [dashboard-icons](https://github.com/homarr-labs/dashboard-icons) (Apache License 2.0, Windows icons by [lammersbjorn](https://github.com/lammersbjorn)) provides the bundled Windows OS icons (Microsoft and Windows trademarks remain the property of Microsoft Corporation).
