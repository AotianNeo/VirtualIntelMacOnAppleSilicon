# VirtualIntelMacOnAppleSilicon — Windows Edition (x86-64 & XP32)

> [!NOTE]
> **Looking for a VirtIO-GPU / DXMT fork?**
> See also [**HongyuS/VirtualAeroGlassOnAppleSilicon**](https://github.com/HongyuS/VirtualAeroGlassOnAppleSilicon), an actively maintained companion fork pairing `VirtIO-GPU` + `WDDM 1.1` + `DXMT` directly to Apple Metal.

> **This fork optimizes running both x86-64 Windows (`Windows 11`, `Windows 10`, `Windows 7 SP1`, `Windows Server 2022`, `WinPE`) and 32-bit Windows (`Windows XP SP3` Non-PAE & PAE `3–16 GB`, up to 16 vCPUs) on Apple Silicon via pure-software full-system binary translation (`HVDBT`, zero external FEX dependencies), packaged into a decoupled `Virtual Intel Mac.app`.**
>
> Derived from [`nfzerox/VirtualIntelMacOnAppleSilicon`](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon) (MIT License), pairing Apple `Hypervisor.framework` with an in-tree pure-C / ARM64 NEON dynamic binary translator and freestanding EL1 monitor.

---

## Overview

- **100% Pure-Native & Self-Contained**: Pure-C / ARM64 NEON x86 & x86-64 translation engine (`CEngine` + freestanding EL1 `Monitor` + Swift `Hypervisor.framework` runner) with **zero external FEXCore / fmt / xxhash dependencies**.
- **Unified x86-64 & 32-bit Protected/PAE Execution (`12th Gen Intel(R) Core(TM) i9-12900K` + `AVX-VNNI` CPUID)**:
  - **64-bit Windows (`Win7 SP1` / `Win10` / `Win11` / `Win2022`)**: Lockless EL1-to-EL1 Fast-IPI (`114×` lower `HC_IRQ`), 5-level fine-grained shadow PT locks, CR3 context switches, lockless HPET + 1 ms slew, deferred edge-triggered LAPIC EOIs, 44 RAPL/thermal/platform MSRs, WoW64 segment transitions, zero user-mode VEX/AVX2/PT-store fallbacks, and full AVX/AVX2/FMA3/BMI1/BMI2/ADX/AES-NI/SHA-NI/`AVX-VNNI` acceleration.
  - **32-bit Windows XP SP3 (Non-PAE & PAE, `1..16` vCPUs)**: Full 32-bit legacy/compatibility mode (`test-legacy32.py`) with 99.9%+ HVDBT residency, `-smp N,sockets=1,cores=N,threads=1` socket-limit bypass (`1..16` cores), `3–16 GB` PAE memory sizing (`max-ram-below-4g=3G`), LBA `2048`-aligned disk creation, PIIX3 IDE / ICH9 AHCI storage options, and fine-grained concurrent PAE shadow PT + `64 KB PTE_CONT` large-page coalescing (`monitor.c`).
- **Decoupled AppKit Windows Edition (`Virtual Intel Mac.app`)**:
  - One-command reproducible packager [`Source/scripts/build-win-appkit.py`](Source/scripts/build-win-appkit.py) builds `HybridEngine`, a headless `qemu-win-appkit` (`--disable-cocoa --disable-sdl`), and Release [`VirtualIntelMac`](Source/VirtualIntelMac) AppKit UI featuring [`VIMMetalView`](Source/VirtualIntelMac/VIMMetalView.m) zero-copy `IOSurface` presentation at up to **120 Hz ProMotion**, hardware `NSCursor`, shared folders UI, and 1-click XP VMware Tools ISO injection.
- **VMware SVGA3D (`vgpu=9/10/11`, DX9/DX11 FL `11_0`) + Official VMware Tools (`vmtoolsd`, `vmhgfs`, `vmrun`)**:
  - Direct-mapped BAR1 coherent GART, 4-slot zero-flicker `IOSurface` zero-copy on `CAMetalLayer`, cross-API `D3D11 ↔ D3D9` Metal GPU-to-GPU blit, native RPCI/TCLO/VIX FoundryTools/HGFS server (`VIMHGFSServer.c`, `VIMVMwareToolsController.m`), and zero-QGA CLI [`Source/tools/vmrun`](Source/tools/vmrun).
- **Automated Apple Silicon Releases**: GitHub Actions CI ([`.github/workflows/release.yml`](.github/workflows/release.yml)) builds, runs unit verification, signs with `com.apple.security.hypervisor`, and packages `.zip`, `.dmg`, and `SHA256SUMS`.

---

## Measured Benchmarks (Apple M5 Pro)

Measured on an **Apple M5 Pro** host with native XNU scheduling (`LC_HVDBT=1`, default-ON `FAST_FLAGS`, persistent AOT cache, idle `HC_HLT`, zero QoS/core-pinning APIs):

### 1. Windows Server 2022 & Windows 7 (16-vCPU x86-64)

| Benchmark | Score / Result | Notes |
|---|---:|---|
| **7-Zip 26.06 — 1-Thread** (`-mmt1 -md22`) | **`8,599 MIPS`** | **`+35.5%`** vs macOS Rosetta 2 (`6,346 MIPS`, `ROSETTA_ADVERTISE_AVX=1`) |
| **7-Zip 26.06 — 16-Thread** (`-mmt16 -md24`) | **`132,350 MIPS`** | **`+29.1%`** vs macOS Rosetta 2 (`102,547 MIPS`) · **`83.4%`** of native ARM64 (`158,765 MIPS`) |
| **Geekbench 7.1.0 Pro AVX2 — SC / MC** | **`1,702–1,723+`** / **`14,411+`** | **`4.1×`** / **`7.6×`** historical baseline · **`+19.6%`** / **`+12.0%+`** vs Rosetta 2 |
| **Speedometer 3.0 (Chrome)** | **`13.4`** (`13.3585`) | **`0`** code-cache resets (`0` user-mode VEX/AVX2/PT-store fallbacks) |
| **WinSAT (Win7 `2560×1440` / Win2022 `10.0.20348`)** | **Win7 `7.9`** / **Win2022 `9.2` CPU** | Win7 CPU `7.9` / Mem `7.9` (`183.8 GB/s`) / DWM `7.9` (`35,119 MB/s`) / Disk `7.9`; Win2022 CPU `9.2` / Mem `9.2` / Graphics `8.0` |

### 2. Windows XP SP3 32-bit (Wave 3 `i9-12900K` + `AVX-VNNI`, up to 16 vCPUs)

| Workload | Threads / Mode | Measured Wave 3 Result | Comparison / Notes |
|---|---|---:|---|
| **SuperPI 1M (x87)** | `1T` (`pi_data.txt` exact) | **`08.156 s`** | **`3.86×`** vs Phase 0 (`31.468 s`), **`2.07×`** vs Wave 2 (`16.891 s`), `1,048,576` digits SHA-256 exact |
| **7-Zip 24.09 (x86)** | `1T` / `2T` | **`6,282`** / **`15,053 MIPS`** | **`+11.5%`** 1T over Wave 2 (`5,636`); `SVC_49` `MOV_SEG` eliminated |
| **7-Zip 24.09 (x86)** | `6T` / `12T` | **`35,381`** / **`46,267 MIPS`** | Phase 4 fine-grained PAE/CR3 locking + `PTE_CONT` 64 KB coalescing |
| **7-Zip 24.09 (x86)** | `16T` (`-md23`) | **`52,217 MIPS`** (avg decomp **`74,626`**, d22 **`77,668 MIPS`**) | `-smp 16,sockets=1,cores=16,threads=1` |
| **CPU-Z 3.02 (`-bench`)** | `6T` / `12T` / `16T` | **`71.08 / 290.42`** · **`70.89 / 689.05`** · **`70.78 / 949.97`** | **`13.42×`** MT scaling · **`27.0×`** over baseline (`35.2`); `SYSENTER`/`SYSEXIT` `ring_peer` |
| **WinRAR 6.02 (x86)** | `6T` / `12T` / `16T` | **`9,364`** / **`16,616`** / **`19,294 KB/s`** | **`6.38×`** over 2T (`3,024 KB/s`), `0` data/corruption errors |
| **Fritz Chess** | `2T` | **`9.65×` / `4,633 kn/s`** (clean peak **`9.84×` / `4,721 kn/s`**) | **`+53–56%`** over Wave 2 (`6.30×` / `3,022 kn/s`) via cross-integer MMX residency |
| **CrystalMark Retro 2.1.0** | `6T` / `16T` | **CPU `8,500 / 47,223`** · **`8,439 / 119,655`** | **`14.18×`** CPU scaling; Disk `16,069` Seq Read / `14,892` Seq Write |
| **32-bit AOT Cache** | Warm XP Boot | **`82.30%`** hit rate (M4 check) | `0` relocation failures; ISA-isolated vs 64-bit caches |

---

## Core Engine & AppKit Architecture

1. **Pure-C AVX/AVX2/`AVX-VNNI`, `FEAT_CSSC`, Resident x87/MMX & 32-bit Tier-2**
   - Vendored **Zydis v4.1.0** decoder ([`x86_decode.c`](Source/HybridHypervisor/Sources/CEngine/x86_decode.c)) paired with pure-C ARM64/NEON emitters ([`emit_ext.c`](Source/HybridHypervisor/Sources/CEngine/emit_ext.c), [`emit_int.c`](Source/HybridHypervisor/Sources/CEngine/emit_int.c), [`emit_sse.c`](Source/HybridHypervisor/Sources/CEngine/emit_sse.c), [`emit_x87.c`](Source/HybridHypervisor/Sources/CEngine/emit_x87.c)).
   - **Resident Register Allocation**:
     - `8-slot d8..d15` hardware x87 FP stack residency (`emit_x87.c`), `d16..d23` MMX cache (`emit_sse.c`), `v16..v23` upper 128-bit `YMM0..7_HI` lanes + LRU `YMM8..15_HI` pool (`vectors.s`, `x87.c`, `EngineAPI.swift`).
     - **`FEAT_CSSC` & `AVX-VNNI`**: Accelerated `POPCNT`/`BSF`/`BSR`/`TZCNT`/`LZCNT` and full `VPDPBUSD`/`VPDPBUSDS`/`VPDPWSSD`/`VPDPWSSDS` (`USDOT`/`SDOT` with automatic M1–M3 fallback and ISA-keyed persistent AOT caching in [`aot_cache.h`](Source/HybridHypervisor/Sources/CEngine/aot_cache.h) / [`aot_cache.c`](Source/HybridHypervisor/Sources/CEngine/aot_cache.c)).
   - **32-bit Compat Tier-2 ([`tier2.c`](Source/HybridHypervisor/Sources/CEngine/tier2.c))**: `x10..x13` local stack-slot promotion with exact `#PF` trap materialization, 64-bit integer pair fusion (`pair64`), leaf inlining, 32-bit VEX decoding, EL0 `FXSAVE`/`MXCSR`, push-pairing, and exact `REP` fault precision ([`translate.c`](Source/HybridHypervisor/Sources/CEngine/translate.c)).

2. **Forward-DAG, Split `248 MiB` Code Cache & `9`-Instruction Inline L1 Cache**
   - Split `OFF_CC` / `OFF_CC2` (`248 MiB` code cache), `128 MiB` `PCMAP_BYTES`, and dual branch-stub tables (`OFF_STUBS` / `OFF_STUBS_HI`) keeping `±128 MiB` ARM64 branches in range ([`engine_abi.h`](Source/HybridHypervisor/Sources/CEngine/include/engine_abi.h), [`Engine.swift`](Source/HybridHypervisor/Sources/Engine/Engine.swift)).
   - `_stub_lookup_l1_fast` (`0x900` in [`vectors.s`](Source/HybridHypervisor/Monitor/vectors.s)) + `x26` hardware RAS (`OFF_RSTACKS`).

3. **EL1 Concurrent 32-bit/PAE Shadow PT, Lockless HPET & Fast-IPI ([`monitor.c`](Source/HybridHypervisor/Monitor/monitor.c))**
   - Fine-grained per-directory concurrent PAE32/x64 shadow page-table locking (`walk_upper_write`, `shadow_desc_nobody_home`), lock-free 8-byte leaf PTE fast path, and `PTE_CONT` `64 KB` contiguous large-page coalescing across multi-vCPU workloads.
   - Lockless `cntvct_el0` HPET counter ([`hvdbt.c`](Source/vendor/qemu/target/i386/tcg/system/hvdbt.c)), deferred edge-triggered LAPIC EOI, lockless EL1-to-EL1 Fast-IPI (`HC_IRQ` **`21.75 s → 0.19 s` [`114×`]**), and 44 RAPL/platform MSRs.

4. **Decoupled AppKit `Windows Edition` & Official VMware Tools**
   - [`VIMGuestFamilies.h`](Source/VirtualIntelMac/VIMGuestFamilies.h) defines hardware profiles for `winxp`, `win7`, and UEFI Windows 10/11/Server 2022 (`12th Gen Intel(R) Core(TM) i9-12900K`, `+avx-vnni`, Hyper-V enlightenments).
   - [`VIMMetalView.m`](Source/VirtualIntelMac/VIMMetalView.m) & [`VIMDisplayConnection.m`](Source/VirtualIntelMac/VIMDisplayConnection.m) drive the 4-slot `IOSurface` zero-copy `CAMetalLayer` presenter at host ProMotion rate (`120 Hz`).
   - [`VIMHGFSServer.c`](Source/VirtualIntelMac/VIMHGFSServer.c), [`VIMVMwareToolsController.m`](Source/VirtualIntelMac/VIMVMwareToolsController.m), and [`Source/tools/vmrun`](Source/tools/vmrun) implement official VMware Tools `RPCI`/`TCLO`/`VIX FoundryTools`/HGFS without requiring `qemu-ga`.

---

## Quick Start: Build, Test & Package

### Prerequisites

- Apple Silicon Mac (macOS 11+ target, Xcode / Swift 6 toolchain, Python 3.12+)
- Homebrew build tools:
  ```zsh
  brew install python@3.12 meson ninja pkgconf glib pixman libslirp dtc nasm \
    gnutls jpeg-turbo libpng zstd libssh libusb gettext molten-vk vulkan-loader vulkan-headers glslang
  ```

### Option A: One-Command Decoupled AppKit `Virtual Intel Mac.app` Build

```zsh
python3 Source/scripts/build-win-appkit.py \
  --output "Source/Build/WinAppKit/Virtual Intel Mac.app" \
  --jobs "$(sysctl -n hw.ncpu)" \
  --allow-missing-aero-runtime
```

> Pass `--aero-runtime /path/to/aero-runtime` (containing `libMoltenVK.dylib`, `libdxvk_d3d11.0.dylib`, `libdxvk_dxgi.0.dylib`, `libvmsvga3d_wsi.dylib`, and `MoltenVK_icd.json`) to bundle full DXVK/MoltenVK SVGA3D acceleration, and optionally `--xp-vmware-tools-iso /path/to/VMware-Tools-XP-winPreVista.iso`.

### Option B: CLI `HybridEngine` + `qemu-win-hvdbt` Build & Differential Verification

1. **Build `HybridHypervisor` (`libEngine.a`)**:
   ```zsh
   ./Source/scripts/build-hybrid-engine Source/Build/HybridEngine --library-only
   ```
2. **Build & sign QEMU with HVDBT (`qemu-system-x86_64`)**:
   ```zsh
   meson setup Source/Build/qemu-win-hvdbt Source/vendor/qemu \
     -Dhvf=disabled -Dcocoa=enabled -Dsdl=enabled -Dpixman=enabled -Dslirp=enabled \
     -Dspice_protocol=enabled -Dpvg=disabled -Dguest_agent=disabled -Dwerror=false -Db_pie=false -Ddocs=disabled \
     -Dhvdbt_engine="$PWD/Source/Build/HybridEngine/Package"

   ninja -C Source/Build/qemu-win-hvdbt -j"$(sysctl -n hw.ncpu)" qemu-system-x86_64 qemu-img
   xattr -cr Source/Build/qemu-win-hvdbt/qemu-system-x86_64
   codesign --force --sign - \
     --entitlements Source/HybridHypervisor/Engine.entitlements \
     Source/Build/qemu-win-hvdbt/qemu-system-x86_64
   ```
3. **Run unit & differential test suites**:
   ```zsh
   ./Source/scripts/test-machine-configuration
   python3 Source/HybridHypervisor/Tests/test-legacy32.py
   python3 Source/HybridHypervisor/Tests/test-t2-compat.py
   python3 Source/HybridHypervisor/Tests/test-ext-diff.py --ymm
   python3 Source/HybridHypervisor/Tests/test-vnni-diff.py
   ```
4. **Launch an x86-64 Windows Guest (SVGA3D + Official VMware Tools Ready)**:
   ```zsh
   LC_HVDBT=1 \
   ./Source/Build/qemu-win-hvdbt/qemu-system-x86_64 \
     -name Windows-x64-HVDBT \
     -M q35,accel=tcg,vmport=on,hpet=on \
     -cpu Westmere,level=0xd,+sse4.2,+popcnt,+aes,+pclmulqdq,+vaes,+vpclmulqdq,+movbe,+xsave,+avx,+avx2,+f16c,+fma,+bmi1,+bmi2,+abm,+adx,+sha-ni,+avx-vnni,+x2apic,+invtsc,model=151,stepping=2,model-id="12th Gen Intel(R) Core(TM) i9-12900K" \
     -smbios type=1,manufacturer=VMware,product="VMware Virtual Platform" \
     -smp 16,sockets=1,cores=16,threads=1 -m 16G \
     -drive if=pflash,format=raw,readonly=on,file=Source/prebuilt/firmware/OVMF_CODE.fd \
     -object iothread,id=iothread0 \
     -drive if=none,id=hd0,file=/path/to/windows.qcow2,format=qcow2 \
     -device virtio-blk-pci,drive=hd0,iothread=iothread0 \
     -vga none -device vmware-svga,vgpu=11,vgamem_mb=256 \
     -display cocoa,show-cursor=on \
     -device qemu-xhci -device usb-kbd -device usb-tablet \
     -qmp unix:/tmp/qmp-win.sock,server=on,wait=off \
     -netdev user,id=net0 -device e1000,netdev=net0
   ```

> **Tip**: `LC_HVDBT_FAST_FLAGS` and persistent ISA-isolated `~/.cache/hvdbt/` AOT caches (`LC_HVDBT_NO_AOT_CACHE=1` to opt out) are enabled by default. For rapid `CEngine` iteration on a running VM, [`Source/scripts/hot-reload-jit.sh`](Source/scripts/hot-reload-jit.sh) compiles the C translation emitters into a signed dylib for live reload. Keep hardware TSO enabled on Windows SMP guests (do not set `LC_HVDBT_NO_TSO=1`).

### Zero-QGA Host CLI (`Source/tools/vmrun`)

```zsh
./Source/tools/vmrun --qmp /tmp/qmp-win.sock info
./Source/tools/vmrun --qmp /tmp/qmp-win.sock getGuestIPAddress -wait
./Source/tools/vmrun --qmp /tmp/qmp-win.sock runProgramInGuest C:\Windows\System32\cmd.exe /c ver
./Source/tools/vmrun --qmp /tmp/qmp-win.sock copyFileFromHostToGuest ./app.exe C:\Users\Public\app.exe
./Source/tools/vmrun --qmp /tmp/qmp-win.sock addSharedFolder Projects "$HOME/Projects" --readonly
./Source/tools/vmrun --qmp /tmp/qmp-win.sock stop soft
```

---

## Upstream Attribution & License

This project is a fork of [**Virtual Intel Mac on Apple silicon**](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon) (`MIT License`, Copyright (c) 2026 [nfzerox](https://github.com/nfzerox)). See [LICENSE](LICENSE) for full license terms.

Key upstream and third-party open-source projects powering this stack:

- **[VirtualIntelMacOnAppleSilicon](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon)** by `nfzerox` — original Virtual Intel Mac application, macOS guest graphics stack, and [Hybrid Hypervisor](Source/HybridHypervisor) (invented by Sam Henri Gold).
- **[QEMU](https://www.qemu.org)** — x86-64 platform/device emulation and [HVDBT handoff layer](Source/vendor/qemu/target/i386/tcg/system/hvdbt.c).
- **[Zydis](https://github.com/zyantific/zydis)** (`v4.1.0`, MIT License) — vendored x86-64/VEX/EVEX instruction decoder in [`third_party/zydis`](Source/HybridHypervisor/Sources/CEngine/third_party/zydis).
- **[Box64](https://github.com/ptitSeb/box64)** (MIT License) — ARM64/NEON emitter macros adapted in [`third_party/box64`](Source/HybridHypervisor/Sources/CEngine/third_party/box64).
