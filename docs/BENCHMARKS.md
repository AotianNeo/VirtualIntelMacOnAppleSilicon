# Benchmarks & Performance Highlights

Sections 1–5 reproduce the Virtual Aero Glass results from `aeroglass/main` at
`de62f334`. ChimeraVM performance has not been measured here. Section 6 shows
how to collect new samples with ChimeraVM.

The upstream measurements were collected on an **Apple M4 Max** (16-core: 12P + 4E, 128 GiB RAM, macOS `arm64`, AC power) in clean performance runs with Metal API validation and profiler/tally instrumentation disabled (`MTL_DEBUG_LAYER`, `NPT_DEBUG`, `DXMT_PROFILE`, and HVDBT tally flags unset). Separate dedicated runs under `MTL_DEBUG_LAYER=1` verified **0 Metal validation errors** across every supported guest OS.

> [!NOTE]
> **Measurement Conditions & Scope**: Unless otherwise noted, benchmarks are single runs (`N=1`) executed from local guest disk after idle CPU stabilization (`<8%` guest CPU). Cinebench R23 runs used single-pass rendering (`MinimumTestDuration=1`) identically on both Virtual Aero Glass and VMPal x64. Steam titles (`Shadow of the Tomb Raider`, `Black Myth: Wukong Benchmark Tool`, `GTA V Enhanced`, `Outer Wilds`, `Quake II Enhanced`) ran exclusively through official Valve `steam.exe` in Steam Offline Mode with unmodified binaries.

---

## 1. Modern Windows 11 26H2 & Windows 10 22H2 Benchmarks

Guest configuration: **12 vCPUs / 24 GiB RAM / 8 GiB VRAM**, NVMe storage (`QEMU NVMe Ctrl`), UEFI OVMF + local `swtpm` vTPM 2.0 (Windows 11), Raptor Lake non-AVX-512 ISA (`10.0.26300` Win11 26H2 / `10.0.19045` Win10 22H2). Reference comparison against **VMPal x64** uses an identical 12 vCPU / 24 GiB RAM / 8 GiB VRAM Windows 11 26H2 guest on the same Mac.

### 1.1 CPU & Modern Intel ISA (Windows 11 26H2 x64 — Virtual Aero Glass vs. VMPal x64)

| Benchmark | Virtual Aero Glass (`12C/24G`, NVMe) | VMPal x64 (`12C/24G`, Win11 26H2) | VAG vs. VMPal |
|---|---:|---:|---:|
| **Cinebench R23 (12T)** *(single pass)* | **`13,724.96 pts`** (`56.8 s`) | `9,827.70 pts` (`80.0 s`) | **`+39.7%`** |
| **Cinebench R23 (1T)** *(single pass)* | **`1,251.48 pts`** (`632.9 s`) | `1,111.11 pts` (`712.8 s`) | **`+12.6%`** |
| **Cinebench R15 (12T)** *(first / back-to-back)* | **`2,963.40`** (`2,914.81` / `2,731.12`†) | `2,755.20` | **`+7.6%`** |
| **Cinebench R15 (1T)** *(cold / post-12T)* | **`276.76`** (`251.61–266.15` post-12T†) | `245.40` | **`+12.8%`** |
| **7-Zip 26.06 LZMA (1T / 12T)** (`MIPS`) | **`8,194` / `98,027`** | `7,786` / `96,647` | **`+5.2%` / `+1.4%`** |
| **7-Zip SHA-256 (`-mmt1 -mm=SHA256`)** | **`2,016 MB/s`** (peak `2,083 MB/s`) | `1,063 MB/s` | **`+89.7%`** |
| **7-Zip SHA-256 512 MiB** *(warm page cache)* | **`1,077.01 MB/s`** (`0.475 s`) | `706.33 MB/s` (`0.725 s`) | **`+52.5%`** |
| **y-cruncher 0.8.5 Pi 25M** *(compute, lower is better)* | **`0.889 s`** (`14-BDW` AVX2/FMA3/ADX) | `1.198 s` (`13-HSW`) | **`25.8% faster`** |
| **y-cruncher 0.8.5 Pi 100M** *(compute, lower is better)* | **`3.938 s`** (`14-BDW`) / `3.984 s` (`13-HSW`) | `5.739 s` (`13-HSW`) | **`31.4% faster`** |
| **CoreMark 1.0 (1T / 12T)** | **`39,113` / `434,382`** | `37,328` / `408,922` | **`+4.8%` / `+6.2%`** |
| **STREAM 5.10 Triad (1T / 12T)** (`MB/s`) | **`73,451`** / `252,233` | `69,859` / `253,405` | **`+5.1%`** / `-0.5%` |
| **zstd L1 / L3 / L5** *(Comp / Decomp `MB/s`)* | **`375.9 / 1,305`** · `242.1 / 1,232` · **`124.8 / 1,095`** | `362.5 / 1,320` · `247.0 / 1,230` · `120.9 / 1,093` | Parity / ahead |
| **lz4 L1 / L2 / L3** *(Comp / Decomp `MB/s`)* | **`482.2 / 3,053`** · **`376.0 / 2,919`** · **`107.3 / 3,268`** | `480.5 / 3,075` · `360.6 / 2,906` · `102.4 / 3,272` | Parity / ahead |
| **Stockfish 17.1 AVX2 (1T / 12T)** (`nps`) | `725,812` / `11,333,155` | **`773,208` / `11,570,791`** | `-6.1%` / `-2.1%` |
| **CPU-Z 3.02.1 (`17.01.64`, 1T / 12T)** | **`730.55`** / `7,425.13` | `714.9` / **`8,277.5`** | **`+2.2%`** / `-10.3%` |
| **Modern Intel ISA Suite** *(17 checks)* | **17/17 PASS** (`VAES 5.27 GB/s`, `VPCLMUL 50.3 GB/s`, `VNNI 74.7 GMAC/s`, `GFNI 1,032 MB/s`) | 2/17 FAIL (`VAES`/`VPCLMUL`/`VNNI`/`GFNI` absent) | Full non-AVX-512 ISA |

> † Back-to-back 4-run validation on a fresh NVMe Win11 26H2 install after fixing sequential standby-page-cache PFN promotion confirmed sustained `2,914.81 → 2,731.12` (12T) and `251.61 → 266.15` (1T) without the earlier second-launch drop.

---

### 1.2 Direct3D 11 & Direct3D 12 Games & Benchmarks (Windows 11 26H2 & Windows 10 22H2)

Measured on `12 vCPU / 24 GiB RAM / 8 GiB VRAM` at `1920×1080` (except GTA V Enhanced at `2880×1620`), comparing built-in **DXMT Neptune**, optional pure-`arm64` **Apple D3DMetal 4.0 beta 4**, and **VMPal x64** where tested:

| Title & Preset | Guest OS | API | Backend | Avg FPS / Score | 1% Low / 0.1% Low (FPS) | Notes & Comparison |
|---|---|---|---|---:|---:|---|
| **Unigine Superposition 1.1** (`1080p Medium`) | Win11 26H2 | DX11 | **DXMT Neptune** *(built-in)* | **`161.92–166.31 FPS`** *(PM)* | `121.68–123.68` / `18.47–19.61` | **+10.7% to +13.7%** vs VMPal x64 (`146.28 FPS`, `1%L 114.25`); spotless volumetric lighting & shadows |
| **Unigine Superposition 1.1** (`1080p Medium`) | Win11 26H2 | DX11 | **Apple D3DMetal 4.0b4** | **`161.84–168.25 FPS`** *(PM)* | `122.51–125.14` / `18.86–19.24` | `0` dropped frames; `-27.5%` single-worker RSS after donor-heap fix |
| **GravityMark 1.89** (`1080p`, 200k asteroids, TAA) | Win11 26H2 | DX11 | **DXMT Neptune** *(built-in)* | **`10,890` / `65.2 FPS`** | `43.12` / `26.25` *(PM)* | Beats VMPal x64 DX11 (`9,600 / 57.5 FPS`, PM `52.66 FPS`, `0.1%L 4.45`); Win10 22H2: **`10,531` / `63.0 FPS`** |
| **GravityMark 1.89** (`1080p`, 200k asteroids, TAA) | Win11 26H2 | **DX12** | **Apple D3DMetal 4.0b4** | **`33,302–34,260` / `199.4–205.1 FPS`**‡ | `38.92–40.73` *(PM flip)* | **~12.5× faster** than VMPal x64 DX12 (`2,655 / 15.9 FPS`) on identical 200k asteroid geometry |
| **FFXIV: Dawntrail v1.1** (`1080p High Desktop`) | Win11 26H2 | DX11 | **DXMT Neptune** *(built-in)* | **`9,799` / `71.33 FPS`** | `32.37` / `17.26` *(PM)* | `(30000000)` DirectX error resolved across DXMT & D3DMetal |
| **FFXIV: Dawntrail v1.1** (`1080p High Desktop`) | Win10 22H2 | DX11 | **DXMT Neptune** *(built-in)* | **`10,454` / `75.48 FPS`** *(cold)* · `10,203` / `74.26` *(warm)* | `36.80–37.81` / `18.34–21.54` *(PM)* | `0` dropped frames |
| **FFXIV: Evercold v1.0** (`1080p High Desktop`) | Win10 22H2 | DX11 | **DXMT Neptune** *(built-in)* | **`11,022` / `63.40 FPS`** | `28.00` / `10.68` *(PM)* | `0` dropped frames |
| **Shadow of the Tomb Raider** (`1080p High`, Excl. FS, TAA, 100%) | Win11 26H2 | DX11 | **DXMT Neptune** *(built-in)* | **`44.5 FPS`** *(Max `112.6`)* | `24.29` / `18.15` *(FT)* | CPU-render-thread bound (`0% GPU Bound`); beats D3DMetal DX11 (`42.7 FPS`, `1%L 15.13`) |
| **Shadow of the Tomb Raider** (`1080p High`, Excl. FS, TAA, 100%) | Win11 26H2 | **DX12** | **Apple D3DMetal 4.0b4** | **`110.4–113.6 FPS`** *(Max `194.5`)* | `59.26–63.51` / `30.25–31.07` *(FT)* | **2.5× faster** than DX11; only `2–3` `>50 ms` hitches across `17,355–17,864` frames |
| **Black Myth: Wukong Benchmark Tool** (`1080p High`, TSR 100%, FG Off, RT Off) | Win11 26H2 | **DX12** | **Apple D3DMetal 4.0b4** | **`45 FPS`** *(PM `44.28`, Max `58`)* | `17.07` *(PM)* / `29` *(Native 95%)* | Unreal Engine 5; balanced CPU/GPU load (`22.2 ms / 20.8 ms`); 3 consecutive runs `45 / 45 / 45 FPS` |
| **Grand Theft Auto V Enhanced** (`2880×1620` High, Borderless, VSync Off, `-nobattleye`) | Win11 26H2 | **DX12** | **Apple D3DMetal 4.0b4** | **`113.7–127.8 FPS`** *(5-pass bench)* | `97.1%–98.7%` `<16 ms` (`99.9%` `<33 ms`) | Built-in 5-pass benchmark: Pass 0–4 `126.3 / 120.7 / 121.2 / 127.8 / 113.7 FPS` (`12,535` fr Pass 4); minor distant horizon artifact observed on Pass 3 under D3DMetal 4.0b4 |
| **Outer Wilds** *(3D Timber Hearth live scene)* | Win11 26H2 | DX11 | **DXMT Neptune** *(built-in)* | **`114.27 FPS`** *(PM)* | `57.83` / `27.17` | Visual smoke PASS (`6,499` frames, `0` dropped) |
| **Quake II Enhanced** *(live 3D attract demo)* | Win11 26H2 | DX11 | **DXMT Neptune** *(built-in)* | **`112.95 FPS`** *(PM)* | `54.77` / `26.73` | Visual smoke PASS (`12,572` frames, `0` dropped) |

> ‡ **GravityMark DX12 Telemetry Note**: `gravitymark_times.txt` records `33,303–34,261` rendered frames over `167 s` (`199.4–205.1` native FPS), while PresentMon v2.6.1 ETW observes `~50.7–51.2` DWM `Composed: Flip` presentations/s (exact 4:1 ratio). Both numbers are disclosed transparently.

---

### 1.3 Vulkan 1.4 & Tiered OpenGL Benchmarks (Windows 11 26H2, Windows 10 22H2 & Windows 7 SP1)

| Benchmark & Settings | Guest OS | API / Renderer | Score / Frames | Avg FPS (Min / Max) | Notes |
|---|---|---|---:|---:|---|
| **FurMark 2.12** (`1920×1080`, No AA, `60 s`) | Win11 26H2 | **Vulkan 1.4** (`Venus` + `KosmicKrisp`) | **`3,707`** *(DXMT)* / `3,623` *(D3DM)* | **`61.33 FPS`** (`55.1 / 64.0`) | Zero MoltenVK; native Metal via LunarG KosmicKrisp |
| **FurMark 2.12** (`1920×1080`, No AA, `60 s`) | Win10 22H2 | **Vulkan 1.4** (`Venus` + `KosmicKrisp`) | **`3,011`** *(DXMT)* / `2,936` *(D3DM)* | **`50.02 FPS`** (`42.0 / 66.0`) | DXGI keyed-mutex WSI |
| **FurMark 2.12** (`1920×1080`, No AA, `60 s`) | Win11 26H2 | **OpenGL 4.2** (`OpenGLOn12` + D3DMetal) | **`6,874`** | **`114.55 FPS`** (`109.0 / 120.0`) | Core & Compatibility 4.2 verified on x64 & WoW64 x86 |
| **FurMark 2.12** (`1920×1080`, No AA, `60 s`) | Win10 22H2 | **OpenGL 4.2** (`OpenGLOn12` + D3DMetal) | **`6,277`** | **`104.96 FPS`** (`71.0 / 125.0`) | Enabled via Triton D3D12 DDI 0075/0082 + SDK `dxil.dll` |
| **FurMark 1.38.1** (`1894×1009` Windowed, `60 s`) | Win11 26H2 | **OpenGL 4.2** (`OpenGLOn12`) / **GL 2.1** (`Zink`) | **`10,107`** / `1,785` frames | **`168.5 FPS`** / `29.8 FPS` | Built-in `Zink` runs without D3DMetal; `OpenGLOn12` activates with optional D3DMetal |
| **FurMark 1.38.1** (`1894×1009` Windowed, `60 s`) | Win10 22H2 | **OpenGL 4.2** (`OpenGLOn12`) / **GL 2.1** (`Zink`) | **`8,561`** / `1,402` frames | **`142.7 FPS`** / `23.4 FPS` | — |
| **FurMark 1.38.1** (`1444×792` Windowed, `60 s`) | Win7 SP1 x64 | **OpenGL 2.1** (`Zink` over Venus) | **`2,975`** frames | **`49.6 FPS`** | Hardware OpenGL on Windows 7 SP1 |
| **GravityMark 1.89** (`1080p`, 200k asteroids, TAA) | Win11 / Win10 | **Vulkan 1.4** (`Venus` + `KosmicKrisp`) | `748` / `754` | `4.5 FPS` | Functional milestone; heavy-geometry Vulkan throughput is early compared to DX11 (`65.2 FPS`) and DX12 (`199–205 FPS`) |

---

### 1.4 Multi-OS Conformance & VirtIO-FS Shared Folder Highlights

- **7/7 Guest OS Conformance under `MTL_DEBUG_LAYER=1` (`0` Metal Validation Errors)**:
  - **Windows Vista SP2 x64 & x86** (WDDM 1.0, genuine frosted Aero Glass, WinSAT `5.9`, `vag_dxtest` `18/18` x64 + `21/21` x86 with Platform Update or `9/9` + `12/12` base OS, `0` Metal errors).
  - **Windows 7 SP1 x64 & x86** (WDDM 1.1, Aero Glass, WinSAT `7.9`, `18/18` x64 + `21/21` x86, Superposition `159.94 FPS` / `1%L 128.47`, `0` Metal errors).
  - **Windows 8.0 x64** (`7.9`) & **Windows 8.1 x64** (`8.2`, Superposition `129.82 FPS`): `18/18` x64 + `21/21` x86, `0` Metal errors.
  - **Windows 10 22H2 x64** (`8.8 / 9.9`) & **Windows 11 26H2 x64** (`8.8 / 9.9`): `18/18` x64 + `21/21` x86 + `vag_d3d12_smoke` `6/6` (D3DMetal), `0` Metal errors.
- **VirtIO-FS Shared Folders (`Z:`, in-process QEMU `virtio-fs-pci` + `viofs.sys` + WinFsp v2.2)**:
  - **21/21 conformance gates PASS** across Windows 7 SP1 (x64 & x86) and Windows 10 22H2 x64 (`0` `FUSE_WRITE` errors, `5 GiB` SHA-256 round-trip verified, `Cc` read-only-to-read-write paging durability verified).
  - **Unbuffered 4K random read**: **`95,477 IOPS`** (QD32, `298 µs` p50) / **`28,655 IOPS`** (QD1, `31.9 µs` p50) on Win7 SP1 x64; **`90,332 IOPS`** (QD32) on Win7 SP1 x86.
  - **32-thread unbuffered multi-file throughput**: **`1,442.2 MB/s`** (`59,059 ops/s`, `0` errors) on Win7 SP1 x64; **`1,125.2 MB/s`** on Win7 SP1 x86.

---

## 2. Classic Windows 7 SP1 Suites (x64 & x86)

All benchmarks below were measured on **Windows 7 SP1 (x64 & x86)** with **zero-hack WDDM 1.1 Aero Glass** enabled (no `CompositionPolicy`, `Force10OnWDDM1_0`, or forged WinSAT XML), running on **Apple M4 Max** (`12` vCPUs, default `X87Mode=balanced`, `60 Hz` Aero ON) under `HybridHypervisor` + `viogpu3d.sys` / `neptune_umd.dll` (`neptune_umd_x86.dll`) → `virglrenderer` → **DXMT Neptune** or optional pure-`arm64` **Apple D3DMetal 4.0 beta 4** → `Metal`.

| Benchmark | Result (Win7 SP1, 12 vCPU) | Key Subscores / Details | Screenshot |
|---|---|---|---|
| **Windows Experience Index (`winsat formal`, 60 Hz)** | **7.9 Base** | CPU `7.9`, Memory `7.9`, Aero Graphics `7.9`, Gaming `7.9`, Primary Disk `7.9` (`VideoEncode=7.9`) | [WEI_ControlPanel.png](../Source/screenshots/WEI_ControlPanel.png) |
| **3DMark 06** (DX9, `1280×1024`) | **`36,594`** *(DXMT Neptune)* / **`33,882`** *(D3DMetal 4.0b4)* | Honest, uncorrupted, `FCMOVcc`-accelerated DXMT Neptune: SM2.0 `14,048` (`GT1 118.71`, `GT2 115.43 fps`), HDR/SM3.0 `17,971` (`HDR1 230.45`, `HDR2 128.96 fps`), CPU **`9,854`** (`CPU1 3.708`, `CPU2 4.189 fps`, `+75.3%` vs initial x87 baseline `5,620`); optional ARM64 D3DMetal 4.0b4: SM2.0 `13,533`, HDR/SM3.0 `17,165`, CPU `8,148` (`1.89×` vs prior D3DMetal `17,928`) | [3DMark06_Score.png](../Source/screenshots/3DMark06_Score.png) |
| **3DMark Vantage** (DX10, Performance + F1–F6, `1280×1024`) | **`P74,211`** *(DXMT Neptune, `+50.1%`)* | GPU **`75,568`** (`GT1 210.98`, `GT2 232.08 FPS`), CPU **`70,418`** (`CPU1 11,328.1`, `CPU2 53.56 OPS`, `2.70×`), `FT1 356.84`, `FT2 197.78`, `FT3 325.04`, **`FT4 GPU Cloth 88.90 FPS`** (`+53.3%`), `FT5 302.94`, `FT6 999.80` | [3DMarkVantage_Score.png](../Source/screenshots/3DMarkVantage_Score.png) |
| **3DMark 11** (DX11, Performance `1280×720`) | **`P26,379`** *(DXMT Neptune)* / **`P24,790`** *(ARM64 D3DMetal 4.0b4)* | DXMT Neptune: Graphics **`32,315`** (`176.44 / 165.76 / 207.41 / 83.70 FPS`, `+83.7%` overall / `+138.1%` Graphics vs stock v0.81 `P14,360` / `13,574`, beats D3DMetal 4.0b4 across all 4 GTs), Physics `18,056` (peak `18,204`), Combined `15,646`; optional ARM64 D3DMetal 4.0b4: Graphics `29,630` (`173.38 / 155.80 / 187.76 / 73.87 FPS`), Physics `17,530`, Combined `15,458` | [3DMark11_Score.png](../Source/screenshots/3DMark11_Score.png) |
| **PCMark 7** (`PCMark suite`, 60 Hz Aero ON) | **`6,962`** | `Graphics - DirectX 9`: `153.53 fps`, Video playback `23.96 fps`, Data decrypting `290.13 MB/s` | [PCMark7_Score.png](../Source/screenshots/PCMark7_Score.png) |
| **PCMark Vantage x64** (`1440×810`, all 8 `Status=0`) | **`16,125`** | Memories `8,497`, TV & Movies `7,150`, Gaming **`21,878`**, Music `12,325`, Comm `21,036`, Prod `18,081`, HDD `9,969` | [PCMarkVantage_x64_Score.png](../Source/screenshots/PCMarkVantage_x64_Score.png) |
| **PCMark Vantage x86** (`1440×810`, all 8 `Status=0`) | **`13,658`** | Memories `6,217`, TV & Movies `5,791`, Gaming **`17,229`**, Music `8,355`, Comm `15,741`, Prod `15,425`, HDD `10,079` | [PCMarkVantage_x86_Score.png](../Source/screenshots/PCMarkVantage_x86_Score.png) |
| **`winsat mediaex` & `winsat dwm`** (60 Hz) | **`151 / 150 (TRUE)`** · **`544,751` / `588,550 MB/s`** | `mediaex`: 1080p H.264 `151`, 1080p VC-1 `151`, 1080i MPEG2 `297`; DWM: DXMT Neptune **`544,751 MB/s`** (x64) / **`511,940 MB/s`** (x86), D3DMetal 4.0b4 **`588,550 MB/s`** (x64, `2.32×`) / **`586,737 MB/s`** (x86, `2.28×`); raw `mem`: `219,692 MB/s` (x64) / `219,109 MB/s` (x86) | — |
| **CPU-Z 3.02.1** (`17.01.64` / `17.01.32`, 12T) | **`762.9` ST / `8,695.6` MT** (x64 GUI) | x64 GUI `11.40×` scaling; x86 native **`80.5 / 903.0`** (up to `80.5 / 946.5`), WoW64 `81.4 / 896.1` (up to `82.3 / 947.2`) | [CPUZ_x64_Score.png](../Source/screenshots/CPUZ_x64_Score.png) |
| **7-Zip 26.06** (`-md23 -mmt12`) | **`101,069`** (x64) / **`72,641`** (x86) | x64 3-pass avg `98,376` C / `103,763` D (Pass 1 peak **`103,364`**, `-mmt1` `8,179`, default 12T `95,468`); x86 3-pass avg **`72,641`** (`-mmt1` `5,727`, default 12T **`69,353`**) | — |
| **WinSAT `cpuformal`** (12 vCPUs) | **Dshow `0.454 s`** (x64) / **`0.584 s`** (x86) | x64: Multi LZW **`2,338`**, AES **`1,166`**, Vista **`6,264`**, SHA1 `6,931.7 MB/s`; x86: Multi LZW `1,998.0`, AES `1,131.7`, Vista `7,064.0`, SHA1 `5,932.6 MB/s` | — |

---

## 3. Expanded Dual-Arch Windows 7 Benchmark Suite (x64 & x86)

Measured on Apple M4 Max (`12` vCPUs, `X87Mode=balanced`, `0` fault markers):

| Benchmark | Configuration | Win7 SP1 x64 | Win7 SP1 x86 | Screenshot |
|---|---|---|---|---|
| **Cinebench R15** (64-bit) | 12C/12T GUI · CLI (`-cb_cpux` / `-cb_cpu1`) | **`3,158 cb`** (GUI) · **`3,067.48 / 284.22 cb`** (CLI 12T / ST, `10.79×`) | N/A (x64-only) | [CinebenchR15_Score.png](../Source/screenshots/CinebenchR15_Score.png) |
| **Unigine Heaven 4.0** | `1280×720` High, AA Off (D3D11 Normal Tess / D3D9) | **D3D11 `108.90 FPS`** (peak **`109.18 FPS`**, `28,453` frames; beats D3DMetal `105.09`) / **D3D9 `245.42 FPS`** (`63,945` frames; D3DMetal `230.98 FPS`) | — | [UnigineHeaven_D3D11.png](../Source/screenshots/UnigineHeaven_D3D11.png) |
| **Unigine Valley 1.0** | `1280×720` High (`QUALITY_HIGH`), AA Off (D3D11) | **D3D11 `89.07 FPS`** (`16,794` frames, `+35.3%` vs `65.83 FPS`) | — | [UnigineValley_D3D11.png](../Source/screenshots/UnigineValley_D3D11.png) |
| **CoreMark v1.02** | ST / 12T | **`39,259` / `429,869`** (`10.95×`) | **`32,778` / `359,695`** (`10.97×`) | — |
| **Whetstone 1.2** | Single-thread (`MWIPS`) | **SSE2 `3,649.9`** | **Pure x87 `1,999.8`** vs **SSE2 `1,994.9`** | — |
| **STREAM 5.10** (`228.9 MiB`) | 12T Copy / Scale / Add / Triad | **`241.1 / 237.1 / 246.6 / 250.0 GB/s`** (ST `55.5–73.2`) | **`243.2 / 240.3 / 250.5 / 252.1 GB/s`** (ST `52.2–54.7`) | — |
| **SQLite 3.55.0 `speedtest1`** | `--memdb --size 100` *(lower is better)* | **`2.875 s`** | **`3.742 s`** | — |
| **zstd v1.6.0 / lz4 v1.11.1** | Compress / Decompress (`MB/s`) | zstd `-b1` **`378.5 / 1,327.7`**, `-b3` `250.7 / 1,238.6`; lz4 `-b1` **`486.8 / 3,120.0`** | zstd `-b3` `205.6 / 1,000.9`; lz4 `-b1` **`429.0 / 2,630.0`** | — |
| **VideoLAN x264 `r3222`** | 720p YUV420p (120f), `--preset medium --crf 23` | ST **`9.27`** / 12T **`83.04 fps`** (`8.96×`) | ST **`7.54`** / 12T **`70.30 fps`** (`9.32×`) | — |
| **Stockfish 17.1 AVX2** | ST / 12T (`nps`) | **`688.5K`** (`688,523`) / **`11.02M`** (`11,019,422`) | N/A (x64 AVX2) | — |
| **y-cruncher v0.8.5.9543** | Pi 25M compute *(lower is better)* | **`13-HSW`** (AVX2/FMA3): **`28.00 s`** (1T) / **`5.83 s`** (12T) | **`04-P4P`** (SSE2): **`13.83 s`** (1T) / **`1.46 s`** (12T, `9.49×`) | — |
| **Super PI Mod 1.5 XS** | `1M` (19 iters, `x87=balanced`) | **`12.51 s`** (WoW64) | **`12.61 s`** (native x86) | — |
| **Microsoft DiskSpd v2.0.21a** | `-c256M -d15 -W5 -Sh -L` (R / W) | Seq 1M QD8 **`2,688 / 2,699 MB/s`** (`2.70 GB/s`); Rnd 4K QD32 **`25.5k / 20.2k IOPS`**; QD1 **`20.5k / 15.2k IOPS`** (`0.048 / 0.065 ms`) | Seq 1M QD8 **`2,239 / 2,529 MB/s`**; Rnd 4K QD32 **`24.4k / 18.2k IOPS`**; QD1 **`19.8k / 15.7k IOPS`** (`0.050 / 0.063 ms`) | — |
| **CrystalDiskMark 6.0.2** | `1 × 100MiB`, `C:` (R / W `MB/s`) | SeqQ32T1 **`2,409.7 / 2,498.5`**, 4K Q8T8 `92.26 / 89.28`, Q32T1 `84.62 / 83.54`, Q1T1 `76.48 / 63.88` | SeqQ32T1 **`2,068.7 / 2,175.9`**, 4K Q8T8 `91.09 / 86.94`, Q32T1 `79.44 / 81.65`, Q1T1 `71.73 / 61.41` | [CrystalDiskMark_x64.png](../Source/screenshots/CrystalDiskMark_x64.png) |

---

## 4. Key CPU & GPU Optimizations

- **Modern Intel ISA, Multi-REX, SHA-NI 4-Round Fusion & SMP Hyper-V Enlightenments**:
  - Full non-AVX-512 Raptor Lake instruction set (`VAES`, `VPCLMULQDQ`, `GFNI`, `AVX-VNNI`, `SHA-NI`, `RDPID`, `SERIALIZE`, `XGETBV1`), multi-REX prefix decoding and 32-bit `RDRAND` (eliminating `2.90M → 0` TCG fallbacks in `y-cruncher`, delivering a `5.3×` speedup), and direct EL1 `#UD` delivery (`166,977 → 0` fallbacks on Vista).
  - 4-round fused SHA-NI code generation with intra-block unpacked state caching (`2,016 MB/s`, `~3.9×` faster than scalar lane shuffling).
  - Bidirectional QEMU/EL1 Hyper-V MSR handoff (`32,769 → 0` UEFI `VMCALL` fallbacks) and EL1 message-mode SynIC `STIMER` acceleration (`HC_WRMSR` dropped `1,957×–3,460×`), paired with EL1 lock-free PFN fast links, `128K` view hash tables, live-view-only PFN sharing (preserving standby-page-cache performance on back-to-back launches), and default `nvme` storage on Windows 10/11 x64.
- **32-Bit Resident `FCMOVcc` Inlining, x87 Pipelines & `YMM8..15` Register Cache**:
  - Inlined all 8 `FCMOVcc` variants in 32-bit resident x87 translation (`73.42M → 0` `SVC_X87` traps in 3DMark 06 CPU1, `+21.9%` CPU score), three-tier `X87Mode` (`accurate` passing `108/108` differential checks, `balanced` default, `fast`), inline `FILD m64` / `FISTTP`, backward-liveness `YMM8..15` caching with `vpmaddubsw`/`vpack*` slot preservation, and `VPMOVMSKB` `SHRN` fusion.
- **Built-in DXMT Neptune & Neptune RPC Pipeline**:
  - Dedicated LGPL-2.1-or-later fork [HongyuS/dxmt](https://github.com/HongyuS/dxmt) (`neptune` branch) with queue-wide `MTLResidencySet`, two-pass TBDR `StoreActionDontCare`/`MultisampleResolve`, wide GS Object TG, multi-patch packed-strip tessellation, exact FP-contraction/depth-comparison lowering (fixing Superposition shadows & restoring volumetric sun shafts), 32-bit typeless-to-`R32` UAV casting, and built-in per-app profiles.
  - Per-thread 16 KiB guest UMD D3D11 command staging, 128-bit DXBC input-signature layout caching, host linear Metal SHM scanout, and Neptune RPC decode / handle-cache / ring-head batching — cutting Superposition host CPU work by **-37.9%** (`dxmt_encode -48.3%`, `lock_wait -94.8%`) and lifting FFXIV Dawntrail (`8,696 → 9,799`), GravityMark DX11 (`8,644 → 10,890`), and SOTTR DX11 (`41.6 → 44.5 FPS`, `0.1% Low 7.07 → 18.15 FPS`).
- **D3D8/D3D9Ex-on-D3D11 Bridge & Optional ARM64 Apple D3DMetal 4.0b4+**:
  - Wire-compatible `UpdateSubresource1` `CopyFlags` + right-sized dynamic rings boosted D3DMetal DX9/DWM `1.89×–4.26×` (`588,550 MB/s` WinSAT DWM, `230.98 FPS` Heaven D3D9).
  - `MTL4CommandQueue` residency-set hooking, `MDEFenceD3DMetal` fence capture, and `DmnShadowHeap` release handling enable stable, zero-Metal-error D3D12 (`FL 12_1` / `SM 6_6`) and `OpenGLOn12` 4.2 execution with lower peak worker memory (`-304 MiB` on SOTTR DX12, `-252 MiB` on Superposition).

---

## 5. DirectX Backend Comparison on Windows 7 SP1 (Apple M4 Max)

Apples-to-apples comparison on Windows 7 SP1 (`12` vCPUs, pure `arm64`, zero Rosetta 2, warm shader cache) showing gains from stock [3Shain/dxmt v0.81](https://github.com/3Shain/dxmt/releases/tag/v0.81) to built-in **DXMT Neptune** and optional **ARM64 Apple D3DMetal 4.0b4**:

| Benchmark / Metric | Stock DXMT v0.81 | **DXMT Neptune (Built-in Default)** | **ARM64 Apple D3DMetal 4.0b4 (Optional)** |
|---|---|---|---|
| **3DMark 11 Performance (`720p`, D3D11)** | `P14,360` (GFX `13,574`, GT4 `28.12`) | **`P26,379` (`+83.7%`, beats D3DMetal `+6.4%`)** — GFX **`32,315`** (`2.38×`), GT4 **`83.70`** (`2.98×`) | `P24,790` (GFX `29,630`, GT4 `73.87`) |
| **Unigine Heaven 4.0 D3D11 (`720p`)** | `79.56 FPS` | **`108.90 FPS`** (peak **`109.18 FPS`**, `+36.9%`) | `105.09 FPS` |
| **Unigine Valley 1.0 D3D11 (`720p`, High)** | `61.11 FPS` | **`89.07 FPS`** (`+45.8%`) | — |
| **3DMark Vantage (`1280×1024`, D3D10)** | `P49,433` | **`P74,211` (`+50.1%`)** — GPU `75,568`, CPU `70,418`, FT4 `88.90 FPS` | — |
| **Unigine Heaven 4.0 D3D9 (`720p`)** | `235.44 FPS` | **`245.42 FPS`** (`+4.2%`, fastest DX9) | **`230.98 FPS`** *(up `4.26×` from `54.24`)* |
| **3DMark 06 (`1280×1024`, D3D9)** | — | **`36,594`** *(SM2 `14,048`, SM3 `17,971`, CPU `9,854`)* | **`33,882`** *(up `1.89×` from `17,928`)* |
| **`winsat dwm -v` (Win7 x64 / x86)** | `472,062` / `473,710 MB/s` | **`544,751` / `511,940 MB/s`** (`+15.4%` / `+8.1%`) | **`588,550` / `586,737 MB/s`** *(`2.32×` / `2.28×`)* |
| **Host `npt_backend_test` (`MTL_DEBUG_LAYER=1`)** | `324/0/1` (`0` errs) | **`324/0/1`** (`0` errs) | `300/2/3` (`13/13` CRCs identical) |
| **Guest `vag-dxtest` (x64 + wow64 + x86)** | `60/60 (100%)` | **`60/60 (100%)`** (`39/39` x64+wow64, `21/21` x86) | `57/60` (upstream `dx11.rgb32_texture2d`) |

---

## 6. Sampling a Running VM on macOS

Use a private diagnostic directory and an idle test copy of the VM. Build the app
from the same checkout as the CLI. Set `vm` to the absolute path of the test
`.vintelmac` bundle. Set `app` if using a build outside `/Applications`.

```sh
app="${app:-/Applications/ChimeraVM.app}"
diag=$(mktemp -d)
"$app/Contents/MacOS/ChimeraVM" --open-vm "$vm" --guest-diagnostics "$diag" &
# Once Session.json appears in $diag, use a single diagnostic client.
python3 Source/tools/vag-ctl.py --diag-dir "$diag" sample --samples 91 --interval 1 > run.jsonl
```

Keep the window visible and hold resolution, guest tools, vCPU count, guest
workload, power source and host background load constant. Record the commit,
host model and OS, guest version, RAM, backend and cache state. Compare the same
phase across runs. For example, separate startup from the last 30 seconds of a
quiet desktop. Windows guest agent connection is a useful milestone but does not
prove the desktop is idle.

Each JSON line records elapsed monotonic time, configured memory, vCPUs,
Windows guest agent connection, visibility and the following measurements.

* `AgentConnected` reflects the Windows guest agent (`windowsAgent.isConnected`),
  not generic non-Windows QEMU Guest Agent (QGA) connections; on non-Windows
  guests it remains `false`.
* `FootprintBytes` sums physical footprints for QEMU and its observable
  descendants, including renderer workers. It excludes the AppKit process.
  Shared allocations may be counted more than once. This total is distinct
  from guest RAM, resident size and unique physical pages.
* `CPUPercent` uses 100% per core. The first value is null. An interval
  includes only processes with matching PID and start time at both endpoints.
  Short-lived workers may be missed. Use elapsed timestamps for the interval.
* `HostPressureLevel` is the raw macOS pressure level (1 normal, 2 warning,
  4 critical). `HostSwapUsedBytes` is system-wide. Compare its change with
  the pre-run value and record concurrent activity.
* `Frame` comes from the display view. `CompletedFrames` is cumulative,
  `FPS` covers the last second, and `P50Ms` and `P90Ms` describe recent
  completion gaps. Idle desktops may produce few frames. These counters
  measure host presentation, not guest game FPS or GPU utilization.

The tool stops on a diagnostic error or session change. Keep incomplete
captures separate. Diagnostic mode enables other guest control commands,
so quit the test instance when finished.
