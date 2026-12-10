# VirtualIntelMacOnAppleSilicon — Windows x86-64 Edition

> [!NOTE]
> **Looking for a better-maintained fork?**
> Please use [**HongyuS/VirtualAeroGlassOnAppleSilicon**](https://github.com/HongyuS/VirtualAeroGlassOnAppleSilicon) instead. It is more actively maintained, packaged as a standalone native macOS app, and uses a cleaner open-source graphics pipeline (`VirtIO-GPU` + `WDDM 1.1` + `DXMT` directly to Apple Metal) alongside newer `HybridHypervisor` updates.

> **This fork is specifically optimized for running x86-64 Windows (`Windows 10`, `Windows 11`, `Windows Server 2022`, and `WinPE`) on Apple Silicon via pure-software full-system binary translation (HVDBT, zero external FEX dependencies).**
>
> Derived from [`nfzerox/VirtualIntelMacOnAppleSilicon`](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon) (MIT License), pairing Apple `Hypervisor.framework` with an in-tree pure-C / ARM64 NEON dynamic binary translator and freestanding EL1 monitor.

---

## Overview

This repository adapts the [Hybrid Hypervisor](Source/HybridHypervisor) full-system x86-64 engine and QEMU HVDBT handoff layer for **x86-64 Windows guests** on Apple Silicon Macs:

- **100% Pure-Native & Self-Contained**: Pure C / ARM64 NEON x86-64 translation engine (`CEngine` + freestanding EL1 `Monitor` + Swift `Hypervisor.framework` runner) with **zero external FEXCore / fmt / xxhash dependencies** on `main` and `aero-svga3d`.
- **Windows Kernel, ISA & Browser Workloads**: Targeted fast paths for NT kernel scheduling, lockless EL1-to-EL1 Fast-IPI (`114×` lower `HC_IRQ`), 5-level fine-grained shadow PT locks, CR3 context switches, lockless HPET + 1 ms catch-up slew, deferred edge-triggered LAPIC EOIs, 44 RAPL/thermal/platform MSRs, WoW64 segment transitions, zero user-mode VEX/AVX2/PT-store fallbacks, adaptive lookahead TCG fallback, and full AVX/AVX2/FMA3/BMI1/BMI2/ADX/AES-NI/SHA-NI user-mode acceleration (M4/M5 `USDOT` + automatic M1–M3 `SDOT` fallback).
- **VMware SVGA3D (`vgpu=9/10/11`, DX9/DX11 FL `11_0`) + Native Metal Cocoa Frontend**: Full DXVK + MoltenVK D3D9/D3D11 acceleration with direct-mapped BAR1 coherent GART, 4-slot zero-flicker `IOSurface` zero-copy on `CAMetalLayer`, cross-API `D3D11 ↔ D3D9` Metal GPU-to-GPU blit, 120 Hz ProMotion passthrough + hardware `NSCursor`, and off-BQL SVGA3D Render Thread.
- **Out-of-the-Box Official VMware Tools (`vmtoolsd.exe` + `vmhgfs.sys`) & Zero-QGA `vmrun`**: Native RPCI/TCLO/VIX FoundryTools/HGFS server supporting unmodified official VMware Tools (`12.5.6` on Win7, `13.1.10` on Win2022/10/11), macOS `"VMware Tools"` menu bar hot controls, and [`Source/tools/vmrun`](Source/tools/vmrun).
- **Branch Layout**:
  - `main` & `aero-svga3d` (synced): Latest pure-native Windows x86-64 engine, SVGA3D/Metal Cocoa stack, and official VMware Tools integration.
  - [`fex-frozen`](https://github.com/AotianNeo/VirtualIntelMacOnAppleSilicon/tree/fex-frozen): Frozen archive of the earlier experimental FEXCore JIT bridge exploration.

---

## Measured Benchmarks (Apple M5 Pro, 16-vCPU Windows Server 2022 & Windows 7)

Measured on an **Apple M5 Pro** host with zero-config defaults (`LC_HVDBT=1`, default-ON `FAST_FLAGS`, persistent `~/.cache/hvdbt/default.aot`, `F_BARRIERFSYNC`, Metal `-display cocoa`):

### 7-Zip 26.06 Benchmark (16-vCPU Win2022)

| Configuration | Score (MIPS) | Comparison |
|---|---:|---|
| **1-Thread** (`-mmt1 -md22`) | **`8,599 MIPS`** | **`+35.5%`** vs macOS Rosetta 2 (`6,346 MIPS`, `ROSETTA_ADVERTISE_AVX=1`) |
| **16-Thread** (`-mmt16 -md24`) | **`132,350 MIPS`** | **`+29.1%`** vs macOS Rosetta 2 (`102,547 MIPS`) · **`83.4%`** of native ARM64 (`158,765 MIPS`) |

### Geekbench 7.1.0 Pro AVX2 & Speedometer 3.0 (16-vCPU Win2022)

| Metric | Historical Baseline | Latest `main` | Comparison / Notes |
|---|---|---|---|
| **Geekbench 7 SC (AVX2)** | `419` | **`1,702–1,723+`** | **`4.1×`** baseline · **`+19.6%`** vs Rosetta 2 (`1,423`) |
| **Geekbench 7 MC (AVX2)** | `1,897` | **`14,411+`** | **`7.6×`** baseline · **`+12.0%+`** vs Rosetta 2 (`12,867`) |
| **Speedometer 3.0 (Chrome)** | — | **`13.4`** (`13.3585`) | **`0`** code-cache resets (`0` user-mode VEX/AVX2/PT-store fallbacks: `29,845 → 0`) |
| **WinSAT (Win7 `2560×1440` / Win2022 `10.0.20348` 9.9-scale)** | — | **Win7 `7.9`** / **Win2022 `9.2` CPU** | Win7 CPU `7.9` / Mem `7.9` (`183.8 GB/s`) / DWM `7.9` (`35,119 MB/s`) / Disk `7.9`; Win2022 CPU `9.2` / Mem `9.2` / Graphics `8.0` |

---

## Core Architectural Optimizations for Windows

1. **Pure-C AVX/AVX2/FMA/BMI/ADX Translator & `YMM8..15_HI` Register Cache**
   - Vendored **Zydis v4.1.0** decoder ([`x86_decode.c`](Source/HybridHypervisor/Sources/CEngine/x86_decode.c)) paired with a pure-C ARM64/NEON emitter ([`emit_ext.c`](Source/HybridHypervisor/Sources/CEngine/emit_ext.c)) using MIT-licensed Box64 encoding primitives ([`arm64_emitter.h`](Source/HybridHypervisor/Sources/CEngine/third_party/box64/arm64_emitter.h)).
   - Resident `YMM0..7` upper 128-bit lanes in NEON `v16..v23` (spilled/reloaded across monitor transitions via `CTX_YMM_HI` in [`vectors.s`](Source/HybridHypervisor/Monitor/vectors.s)), paired with a 4-slot LRU dirty-tracking pool and `ymm_zero_mask` for `YMM8..15_HI`.
   - Complete `XSAVE`/`XRSTOR` 256-bit `YMM` state plumbing ([`x87.c`](Source/HybridHypervisor/Monitor/x87.c), [`EngineAPI.swift`](Source/HybridHypervisor/Sources/Engine/EngineAPI.swift)) and `log2sz(16)` fix in [`tr_internal.h`](Source/HybridHypervisor/Sources/CEngine/tr_internal.h) for full 128-bit memory loads on `VPMOV{S,Z}X* ymm, m128`.

2. **Forward-DAG, 9-Instruction Inline L1 Indirect Cache & `x26` Hardware RAS**
   - CPL-tiered Forward-DAG translation ([`translate.c`](Source/HybridHypervisor/Sources/CEngine/translate.c)) with compact codegen and EL0 inlining of narrow 8/16-bit shifts/rotates and 32/64-bit `ROL`/`ROR` by `CL` ([`emit_int.c`](Source/HybridHypervisor/Sources/CEngine/emit_int.c)), `LDMXCSR` fast-path skip, and pure-NEON EL0 `PCMPISTRI`/`VPCMPISTRI` ([`emit_sse.c`](Source/HybridHypervisor/Sources/CEngine/emit_sse.c)).
   - 9-instruction `_stub_lookup_l1_fast` (`0x900` in [`vectors.s`](Source/HybridHypervisor/Monitor/vectors.s)) probing per-vCPU 64 KB `OFF_FEX_L1` (`x18 + 4 MiB`), shrinking shared-partition block footprint from `520 B` to `289.7 B/block` (`-44.3%`) alongside the `x26` hardware return-address stack (`OFF_RSTACKS`).

3. **EL1 Lockless HPET / Deferred LAPIC EOI / CR3 / RAPL-MSR Fast Paths**
   - **Lockless HPET Main Counter**: Read-only EL1 `c0` seqlock fast path driven by `cntvct_el0` with monotonic floor enforcement, invalidated automatically on HPET writes/resets in [`hvdbt.c`](Source/vendor/qemu/target/i386/tcg/system/hvdbt.c).
   - **Deferred Edge-Triggered LAPIC EOI**: EL1 fast path updating `apic_isr` and `hybrid_eoi_pending` when `TMR=0` and `apic_irr_prio <= new_ppr`, synchronized prior to QEMU APIC reads (`hvdbt_sync_eoi_to_apic`).
   - **Platform & RAPL MSRs + CR3 Pinning**: Direct EL1 handling in [`monitor.c`](Source/HybridHypervisor/Monitor/monitor.c) for `MSR_IA32_TSC`, `MSR_APIC_BASE`, `MSR_CORE_THREAD_COUNT`, and 44 RAPL/thermal/performance MSRs (`CPL != 0 -> #GP(0)`), lockless pinned kernel-view switching (`me->pin[2]`), 64-byte-aligned TTAS `mon_lock`, and WoW64/64-bit `do_mov_seg` / `do_iret` segment validation fixes.

4. **248 MiB Split Code Cache & 128 MiB PcMap Layout**
   - Expanded per-partition code cache from `118 MiB` to `248 MiB` (`OFF_CC` shared + `OFF_CC2` private), `PCMAP_BYTES` from `44 MiB` to `128 MiB`, and `BLOCKS_MAX` to `1M` shared / `512K` private, with dual stub copies (`OFF_STUBS` / `OFF_STUBS_HI` and `OFF_STUBS2` / `OFF_STUBS2_HI`) so `+/-128 MiB` ARM64 `B`/`BL` branches stay in range across the entire code cache ([`engine_abi.h`](Source/HybridHypervisor/Sources/CEngine/include/engine_abi.h), [`Engine.swift`](Source/HybridHypervisor/Sources/Engine/Engine.swift)).

5. **45+/45+ Zero-Bit-Diff AVX2/YMM Differential Test Suite**
   - Bare-metal x86-64 Multiboot1 differential harness ([`test-ext-diff.py`](Source/HybridHypervisor/Tests/test-ext-diff.py)) verifying QEMU TCG (`LC_HVDBT=0`) vs HVDBT (`LC_HVDBT=1`) across 53 instruction suites (GPRs, RFLAGS, XMM0-15, YMM0-15) with **0 bit differences**, plus cross-page VEX decode coverage ([`page-edge-decode.c`](Source/HybridHypervisor/Tests/page-edge-decode.c)).

---

## Official VMware Tools Out-of-the-Box (`vmtoolsd` + HGFS + `vmrun`)

Unmodified official **VMware Tools** work directly out of the box on QEMU (`-M ...,vmport=on -smbios type=1,manufacturer=VMware,product="VMware Virtual Platform" -device vmware-svga,vgpu=11,vgamem_mb=256`), with no custom guest resize agent required:

- **Recommended Guest Versions**:
  - **Windows 7**: Official **VMware Tools 12.5.6** (`vm3dmp` `9.17.6.5`, WDDM + `D3D11 FL 11_0` + hardware `256×256` cursor; `10.3.10` also verified).
  - **Windows Server 2022 / Windows 10 / 11**: Official **VMware Tools 13.1.10** (`vm3dmp` `9.17.11.5`, WDDM 2.0 + `D3D11 FL 11_0`).
- **Built-in Guest/Host Protocol (`hw/i386/vmport.c` + `hw/i386/vmport_hgfs.c`)**:
  - **Auto-Fit Custom Resolution**: Binary-safe dual-channel `TCLO` (`vmsvc`/`vmusr`) supporting `DisplayTopology_Set` / `Resolution_Set` for arbitrary window resize dimensions.
  - **`CopyPaste V4` Clipboard & Time Sync**: Bidirectional UTF-8 text + PNG image clipboard (`CopyPaste V4` + legacy V1 fallback, coexisting with `qemu-vdagent`) and host UTC time sync (`GETTIME` / `GETTIMEFULL` / `STOPCATCHUP`).
  - **Native HGFS Shared Folders (`\\vmware-host\Shared Folders\<Name>`)**: Out-of-the-box HGFS v1–v4 server over RPCI with canonical `realpath` host sandboxing and `:ro` read-only enforcement. Pass initial shares via `VMPORT_SHARED_FOLDERS="Share=/abs/host/dir[:ro];..."` or manage them live at runtime.
- **macOS Menu Bar `VMware Tools` Controls (`ui/cocoa.m`)**:
  - Zero-reboot runtime menu in `-display cocoa`: **Enable Shared Folders**, **Add Shared Folder…** (`NSOpenPanel` with custom share name + Read-Only checkbox), per-share submenu (**Read-Only** toggle / **Reveal in Finder** / **Remove**), **Auto-Fit Guest Resolution**, and **Clipboard Sync**.
- **Zero-QGA Host CLI — [`Source/tools/vmrun`](Source/tools/vmrun)**:
  - Standalone Python 3 CLI speaking VMware Tools' official `VIX FoundryTools` (`vix.dll`), HGFS-over-VIX, TCLO power control, and GuestInfo directly over QMP — **zero QEMU Guest Agent (`qemu-ga`) needed**:
    ```zsh
    # Inspect guest info & IP (no QGA needed)
    ./Source/tools/vmrun --qmp /tmp/qmp-win7.sock info
    ./Source/tools/vmrun --qmp /tmp/qmp-win7.sock getGuestIPAddress -wait

    # Run commands & transfer files via official VMware Tools
    ./Source/tools/vmrun --qmp /tmp/qmp-win7.sock runProgramInGuest C:\Windows\System32\cmd.exe /c ver
    ./Source/tools/vmrun --qmp /tmp/qmp-win7.sock copyFileFromHostToGuest ./app.exe C:\Users\Public\app.exe
    ./Source/tools/vmrun --qmp /tmp/qmp-win7.sock copyFileFromGuestToHost C:\logs\out.txt ./out.txt

    # Live-manage HGFS shared folders & graceful ACPI/TCLO shutdown
    ./Source/tools/vmrun --qmp /tmp/qmp-win7.sock addSharedFolder Projects "$HOME/Projects" --readonly
    ./Source/tools/vmrun --qmp /tmp/qmp-win7.sock removeSharedFolder Projects
    ./Source/tools/vmrun --qmp /tmp/qmp-win7.sock stop soft
    ```

---

## Display, Timing & SVGA3D Breakthroughs (`1afa90e6` → `07f59149`)

- **Direct-Mapped BAR1 Coherent GART (`06c4120a`)**: Eliminates per-page 4 KiB BAR1 aliases; 4K `MAP_MOB_INTO_GART` / `UNMAP_GART_RANGE` (`cmd1122`/`1123`) sped up **`165×–660×`** (`984 ms → 1.5–5.9 ms`, `898 ms → 0.003–1.2 ms`), BAR1 MMIO VMEXITs **`4,811,971 → 0`**, and 4K Aero drag **`33.2 FPS`** (matching `1440×900` `33.6 FPS`, `17 ms` `gap-max-us`).
- **120 Hz Native Hardware `NSCursor` & USB 3.0 (`6644831c`)**: Retina-scaled premultiplied macOS hardware `NSCursor` with **`0 px`** framebuffer redraws and zero AppKit BQL stalls, paired with `qemu-xhci` 1000 Hz mouse input.
- **Automatic ProMotion 120 Hz & Idle Fix (`4beb1889`)**: Auto-detects host display refresh (`NSScreen.maximumFramesPerSecond`: 60 / 75 / 120 Hz ProMotion / 144 / 240 Hz) and sets `guestinfo.svga.wddm.vsyncThread=FALSE` by default, eliminating `vm3dmp.sys`'s inverted QPC busy-wait (idle host CPU **`~119% → 0–15%`** while sustaining `124.89 Hz` VBlank / `124.90 Hz` DwmFlush).
- **macOS Nanosecond `pselect` & HPET 1 ms Slew (`45bcb334`)**: Sub-50 ms `pselect()` polling plus bounded lost-tick catch-up slew keeps Win7 `1 ms` `timeBeginPeriod(1)` clock accuracy at **`GetTickCount64/QPC = 1.000`** (`16.001 ms` @ 60 Hz, `7.998 ms` @ 120 Hz under saturation).
- **Win7 `D3D11 ↔ D3D9` Cross-API Metal GPU-to-GPU Blit (`a4a2420e`)**: `MTLEvent` + `MTLBlitCommandEncoder` VRAM copy removes CPU readbacks and `VMVGA-EVICT` stalls (`handoff9/11` `2,426 ms → 0 ms`, 4K SVGA3D `fifo-us` **`5.46×–8.16×`** faster, 1080p60 GPU blit **`14.1×`** [`0.19 ms/blit`], Supermium 1080p60 drop rate **`16.5% → 0.42%–0.43%`**).
- **Zero-Flicker 4-Slot `IOSurface` ZC, Budget Overcommit & Stability (`da4d5b0f`, `46567232`, `39846f3d`, `d2cdffaf`)**: 4-slot GPU-pinned `IOSurface` ring (`80.7 µs` 1080p60 present, `55.1 s` / `3,305` consecutive YouTube 1080p60 frames with `0` drops on Win2022), 4 GiB default surface budget overcommit eliminating 4K black tiles, `>2 MiB` DXVK pipeline cache auto-rotation fixing `11.2 s` Win7 boot stalls, GB-mode D3D9 draw fix (`1149a4d6`), Render Thread mid-CB `0x1B` BSOD & `SVGA_REG_SYNC` livelock fixes, and `DX_PRESENTBLT` alpha fix restoring translucent Win7 Aero glass titlebars in D3D11 apps.
- **Lockless EL1-to-EL1 Fast-IPI, Resize Offload & Cocoa Live-Resize (`07f59149`)**: Lock-free Dekker-ordered `hybrid_try_fast_icr()` (`HC_IRQ` **`21.75 s → 0.19 s` [`114×`]**, `HC_APIC_ICR` `252,308 → 80`), off-BQL GART/MOB ops + bulk MOB readback, and non-blocking `CAMetalLayer` live-resize (`Win7 4K Explorer resize` **`7.8×`** [`23.7 s → 3.0 s`, `13.2 FPS`], `Supermium 4K resize` **`4.5×`**, macOS Cocoa `inLiveResize` **`60×–76×`** [`8.2 → 0.11–0.14 ms/step`]).

---

## Quick Start: Build, Test & Run Windows

### Prerequisites

- Apple Silicon Mac (macOS with `Hypervisor.framework` entitlement support and Xcode / Swift toolchain)
- Build & test tools (e.g., via Homebrew): `meson`, `ninja`, `glib`, `pixman`, `libslirp`, `sdl2-compat`, `spice-protocol`, `molten-vk`, `vulkan-loader`, `nasm`, `lld` (`ld.lld`)

### 1. Build Hybrid Hypervisor (`libEngine.a`)

```zsh
./Source/HybridHypervisor/build.sh release --library-only
```

Sync sources and build `Source/Build/HybridEngine/Package` for QEMU linking:

```zsh
./Source/scripts/build-hybrid-engine Source/Build/HybridEngine --library-only
```

### 2. Build & Sign QEMU with HVDBT (`qemu-system-x86_64`)

```zsh
meson setup Source/Build/qemu-win-hvdbt Source/vendor/qemu \
  -Dhvf=disabled -Dcocoa=enabled -Dsdl=enabled -Dpixman=enabled -Dslirp=enabled \
  -Dspice_protocol=enabled -Dpvg=disabled -Dguest_agent=disabled -Dwerror=false -Db_pie=false -Ddocs=disabled \
  -Dhvdbt_engine="$PWD/Source/Build/HybridEngine/Package"

ninja -C Source/Build/qemu-win-hvdbt -j"$(sysctl -n hw.ncpu)" qemu-system-x86_64

xattr -cr Source/Build/qemu-win-hvdbt/qemu-system-x86_64
codesign --force --sign - \
  --entitlements Source/HybridHypervisor/Engine.entitlements \
  Source/Build/qemu-win-hvdbt/qemu-system-x86_64
```

### 3. Run the 53-Case AVX2/YMM Differential Test Suite

```zsh
python3 Source/HybridHypervisor/Tests/test-ext-diff.py --ymm
```

Expected result: `ALL 53 DIFFERENTIAL TESTS PASSED (0 bit differences)!`

### 4. Launch an x86-64 Windows Guest (SVGA3D + Official VMware Tools Ready)

```zsh
LC_HVDBT=1 \
./Source/Build/qemu-win-hvdbt/qemu-system-x86_64 \
  -name Windows-x64-HVDBT \
  -M q35,accel=tcg,vmport=on,hpet=on \
  -cpu Westmere,level=0xd,+sse4.2,+popcnt,+aes,+pclmulqdq,+vaes,+vpclmulqdq,+movbe,+xsave,+avx,+avx2,+f16c,+fma,+bmi1,+bmi2,+abm,+adx,+sha-ni,+x2apic,+invtsc,model=151,stepping=2,model-id="12th Gen Intel(R) Core(TM) i9-12900K" \
  -smbios type=1,manufacturer=VMware,product="VMware Virtual Platform" \
  -smp 16,sockets=1,cores=16,threads=1 -m 16G \
  -drive if=pflash,format=raw,readonly=on,file=/path/to/OVMF_CODE.fd \
  -object iothread,id=iothread0 \
  -drive if=none,id=hd0,file=/path/to/windows.qcow2,format=qcow2 \
  -device virtio-blk-pci,drive=hd0,iothread=iothread0 \
  -vga none -device vmware-svga,vgpu=11,vgamem_mb=256 \
  -display cocoa,show-cursor=on \
  -device qemu-xhci -device usb-kbd -device usb-tablet \
  -qmp unix:/tmp/qmp-win.sock,server=on,wait=off \
  -netdev user,id=net0 -device e1000,netdev=net0
```

> **Tip**: `LC_HVDBT_FAST_FLAGS` and persistent `~/.cache/hvdbt/default.aot` (`LC_HVDBT_NO_AOT_CACHE=1` to opt out) are enabled by default. For rapid `CEngine` iteration on a running VM, [`Source/scripts/hot-reload-jit.sh`](Source/scripts/hot-reload-jit.sh) compiles the C translation emitters into a signed dylib for live reload. Keep hardware TSO enabled on Windows SMP guests (do not set `LC_HVDBT_NO_TSO=1`).

---

## Upstream Attribution & License

This project is a fork of [**Virtual Intel Mac on Apple silicon**](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon) (`MIT License`, Copyright (c) 2026 [nfzerox](https://github.com/nfzerox)). See [LICENSE](LICENSE) for full license terms.

Key upstream and third-party open-source projects powering this stack:

- **[VirtualIntelMacOnAppleSilicon](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon)** by `nfzerox` — original Virtual Intel Mac application, macOS guest graphics stack, and [Hybrid Hypervisor](Source/HybridHypervisor) (invented by Sam Henri Gold).
- **[QEMU](https://www.qemu.org)** — x86-64 platform/device emulation and [HVDBT handoff layer](Source/vendor/qemu/target/i386/tcg/system/hvdbt.c).
- **[Zydis](https://github.com/zyantific/zydis)** (`v4.1.0`, MIT License) — vendored x86-64/VEX/EVEX instruction decoder in [`third_party/zydis`](Source/HybridHypervisor/Sources/CEngine/third_party/zydis).
- **[Box64](https://github.com/ptitSeb/box64)** (MIT License) — ARM64/NEON emitter macros adapted in [`third_party/box64`](Source/HybridHypervisor/Sources/CEngine/third_party/box64).
