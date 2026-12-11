# Windows 7 Benchmarks & Performance Highlights

All benchmarks below were measured on **Windows 7 SP1 x64** with **zero-hack WDDM 1.1 Aero Glass** enabled (no `CompositionPolicy`, `Force10OnWDDM1_0`, or forged WinSAT XML), running on Apple silicon under `HybridHypervisor 2.3` + `viogpu3d.sys` / `neptune_umd.dll` → `virglrenderer` → `DXMT` → `Metal`.

---

## 1. Verified Benchmark Summary (`pkg58143`)

| Benchmark | Result | Key Subscores / Details | Screenshot |
|---|---|---|---|
| **Windows Experience Index (`winsat formal`)** | **7.9 Base** | CPU `7.9`, Memory `7.9`, Aero Graphics `7.9`, Gaming `7.9`, Primary Disk `7.9` | [WEI_ControlPanel.png](../Source/screenshots/WEI_ControlPanel.png) |
| **3DMark 06** (DX9, `1280×1024`) | **26041** | SM2.0 `10518`, HDR/SM3.0 `14008`, CPU `5620` | [3DMark06_Score.png](../Source/screenshots/3DMark06_Score.png) |
| **3DMark Vantage** (DX10, Performance + F1–F6) | **P49433** | GPU `70548` (`GT1 190.83`, `GT2 223.02`), CPU `26046` (`CPU1 4088.06`, `CPU2 22.37`), FT4 GPU Cloth `58.00 FPS` | [3DMarkVantage_Score.png](../Source/screenshots/3DMarkVantage_Score.png) |
| **3DMark 11** (DX11, Performance `1280×720`) | **P14010** | Graphics `14221` (`144.78` / `75.72` / `86.06` / `30.34`), Physics `13955` (`44.30`), Combined `12679` (`58.97`) | [3DMark11_Score.png](../Source/screenshots/3DMark11_Score.png) |
| **PCMark 7** (`PCMark suite`, 60 Hz Aero ON) | **6075** | `Graphics - DirectX 9`: `134.11 fps` | [PCMark7_Score.png](../Source/screenshots/PCMark7_Score.png) |
| **PCMark Vantage x86** (`1280×768`) | **13353** | Memories `6796`, TV & Movies `5676`, Gaming `22242`, Music `7320`, Comm `14590`, Prod `14149`, HDD `11177` | [PCMarkVantage_x86_Score.png](../Source/screenshots/PCMarkVantage_x86_Score.png) |
| **PCMark Vantage x64** (`1280×768`) | **16409** | Memories `8801`, TV & Movies `7169`, Gaming `25128`, Music `10993`, Comm `20161`, Prod `17007`, HDD `10460` | [PCMarkVantage_x64_Score.png](../Source/screenshots/PCMarkVantage_x64_Score.png) |
| **`winsat mediaex`** (60 Hz) | **151 / 150 (`TRUE`)** | 1080p H.264 `151`, 1080p VC-1 `151`, 1080i MPEG2 `297` | — |

---

## 2. Key CPU & GPU Optimizations Behind These Results

- **HybridHypervisor 2.3 x87 & Non-x87 Fast Paths**:
  - Three-tier `X87Mode` setting (`accurate`, `balanced` default, `fast`) with 18 out-of-line EL0 x87/MXCSR stubs and `d26..d31` register slot allocation coexisting with resident `ymm0–ymm7` upper halves.
  - Native EL0 `LSL`/`LAR`, inline `RDTSCP`, EL1 ACPI PM timer (`0x608`), EL0 `MOV CR8`, live `FS` base updates, `DBGBVR0_EL1` hardware breakpoint boundary stepping, EL1 `CPUID` cache, native 32-bit `tr_compat` addressing, and AES-NI round-chain fusion.
- **D3D9Ex-on-D3D11 Bridge (`tritonDDI9*`)**:
  - Zero-IPC shared-memory command rings, coalesced dirty-range `UpdateSubresource`, static fan index buffers, draw-state caching, YUV/DXVA2 video processor support (for VMR9 / PCMark Vantage TV & Movies), and DWM-queued presentation pacing.
- **DXMT + Metal Fixes**:
  - `DXGI_FORMAT_R32G32B32_*` Texture1D/2D emulation onto `RGBA32` Metal textures, safe immediate-context drain on teardown (`WaitUntilGPUIdle`), Stream Output (SO-only GS) support, and persistent `DXMT_SHADER_CACHE_PATH` shader caching.
