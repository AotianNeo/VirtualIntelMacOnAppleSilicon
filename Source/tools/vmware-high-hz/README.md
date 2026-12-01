# vmware-high-hz

Unlock true **120 Hz / 144 Hz / 165 Hz / 240 Hz** VSync and custom high-refresh resolutions on **stock VMware Workstation & VMware Fusion** Windows guests — **without** the 100% single-core CPU busy-spin bug in VMware's `vm3dmp.sys`.

[中文文档 (README_ZH.md)](README_ZH.md)

## Why Stock VMware Guests Are Stuck at ~45–64 Hz (or 100% CPU)

Reverse-engineering VMware's official WDDM display miniport driver (`vm3dmp.sys` `9.17.11.4` / `9.17.11.5`, VMware Tools 13.x) revealed **three** separate bottlenecks that prevent smooth high-refresh VSync on stock VMware Workstation / Fusion:

1. **Software Timer Quantization (`KeSetTimerEx`)**: By default (`vsyncThread = FALSE`), `vm3dmp.sys` drives VSync with a coarse Windows `KeSetTimerEx` timer quantized to the default `15.625 ms` clock tick — capping real `WaitForVBlank` / `DwmFlush` throughput to **~44–64 Hz** even when Windows reports `120 Hz`.
2. **Inverted Wait Bug in `VSyncThreadProc` (`cmovbe` + `jle`)**: VMware actually built a QPC-paced VSync worker thread (`guestinfo.svga.wddm.vsyncThread = "TRUE"`), **but shipped two inverted x86-64 branch conditions** in `VSyncThreadProc`:
   ```asm
   ; Stock vm3dmp.sys 9.17.11.5 @ VSyncThreadProc (0x140021216)
   add    r12, r14                 ; r12 = next_vsync = last_vsync + period
   sub    rcx, r12                 ; rcx = now - next_vsync (NEGATIVE relative 100ns timeout when next > now)
   cmp    r12, r8                  ; compare next_vsync vs now
   cmovbe rax, rcx                 ; BUG #1: moves when next <= now! Should be `cmova` (next > now)
   jmp    +7
   mov    rax, -600000000          ; -60s relative timeout when paused (hz == 0)
   mov    [rsp + 0x30], rax
   test   rax, rax
   jle    +0x1f                    ; BUG #2: skips KeWaitForSingleObject when rax <= 0! Should be `jge` (rax >= 0)
   ...
   call   [KeWaitForSingleObject]  ; NEVER REACHED while waiting -> permanent 100% single-core busy-spin!
   ```
   Because `KeWaitForSingleObject` uses **negative** 64-bit values for relative timeouts, `cmovbe` leaves `rax = 0` while waiting, and `jle` skips sleeping for **every** negative timeout (including the `-60s` pause timeout!), causing `System (PID 4)` to permanently burn **100%+ of 1 full CPU core** even at idle.
3. **`vm3ddevapi64` 60 Hz Custom-Mode Cap**: VMware's user-mode display helper clamps custom resolutions to 60 Hz, even though `vm3dmp.sys` natively accepts custom `WxH@Hz` modes up to `vsyncMaxHz` via `D3DKMTEscape(cmd=6)` (using millihertz, `hz * 1000`).

## What `vmware_high_hz.py` Does

Zero third-party dependencies — **pure Python 3 standard library**, cross-platform (macOS / Linux / Windows):

1. **`vmx`**: Safely backs up (`.highhz.bak`) and configures `.vmx` keys (`mks.maxRefreshRate`, `guestinfo.svga.wddm.vsyncDefaultHz`, `vsyncMaxHz`, `vsyncToleranceFactor = 128`, `vsyncThread = TRUE`) for any target refresh rate (`120` / `144` / `165` / `240` Hz), with `--show`, `--dry-run`, and `--restore`.
2. **`patch-driver`**:
   - Matches the exact 32-byte `VSyncThreadProc` signature across `vm3dmp.sys` `9.17.11.4`, `9.17.11.5`, and compatible `9.17.11.x` builds.
   - Fixes **`cmovbe` -> `cmova`** and **`jle` -> `jge`** so `VSyncThreadProc` actually sleeps instead of spinning.
   - Appends strictly **W^X non-paged** `.hvsync` (`0x68000020`, RX) + `.hvsdat` (`0xc8000040`, RW) sections implementing a hybrid **`EX_TIMER_HIGH_RESOLUTION`** (`ExAllocateTimer` / `ExSetTimer` via PE `GuardCFDispatch`, 100% kCFG/ASLR safe) sleep with a `2.5 ms` precision yield tail — delivering **~120.0 Hz / ~144.0 Hz** even on a completely idle `15.625 ms` Windows desktop (falling back cleanly to `KeWaitForSingleObject` on older Windows lacking `ExAllocateTimer`).
   - Hooks `FillTargetMode` in `vm3dmp.sys` so VMware Autofit Guest dynamic window resolutions (`60000 mHz` by default) automatically upgrade to `vsyncDefaultHz * 1000` (e.g. `120 Hz`) directly in the kernel driver — no background watcher or user-mode DLL patch required (disable with `--no-autofit-hz`).
   - Unlocks the `g_isWin8OrHigher` OS version gate (`je -> nop nop`, disable with `--no-unlock-win7`) so `vsyncThread` also works when running `9.17.11.x` on Windows 7/8.
   - Strips the old signature, recalculates and verifies the Windows PE `CheckSum`, supports `--check`, `--in-place`, `--restore`, and optional `--self-sign-dir` (`openssl` + `osslsigncode`).
3. **`set-mode`** *(run inside Windows guest)*: Registers any custom `WxH@Hz` mode directly with `vm3dmp.sys` via `D3DKMTEscape(cmd=6)` (`refreshMHz = hz * 1000`, `bpp = 32`) and applies it with `ChangeDisplaySettingsExW`.

## Measured Benchmark Results (Windows Server 2022, `vm3dmp.sys 9.17.11.5`, `vgpu=11`, `vsyncThread=TRUE`)

| Configuration | `WaitForVBlank` | `DwmFlush` | `System (PID 4)` CPU (16-vCPU Total / 1-Core) |
|---|---|---|---|
| **Stock unpatched `vsyncThread=TRUE` (`3840×2160@120Hz`)** | `119.818 Hz` (`std=0.073 ms`) | `119.737 Hz` (`std=0.140 ms`) | **`6.363%` / `101.801%`** (1 full core pinned) |
| **Patched (`vmware-high-hz`), Idle `15.625 ms` tick @ `120 Hz`** | **`119.031 Hz`** (`std=0.297 ms`) | **`118.857 Hz`** (`std=0.250 ms`) | **`0.024%` / `0.390%`** (**261× lower CPU**) |
| **Patched (`vmware-high-hz`), Active `1 ms` tick @ `120 Hz`** | **`119.602 Hz`** (`std=0.132 ms`) | **`119.674 Hz`** (`std=0.187 ms`) | **`1.221%` / `19.528%`** (**5.3× lower CPU**) |
| **Patched + `set-mode` `1920×1080@144Hz`, Idle `15.625 ms` tick** | **`143.340 Hz`** (`std=0.134 ms`) | **`143.601 Hz`** (`std=0.152 ms`) | **`0.122%` / `1.952%`** (**52× lower CPU**) |

> Custom mode escape verified live: `D3DKMTEscape(cmd=6)` returned `0x00000000` (`ChangeDisplaySettingsExW = 0`) for both `2560×1440@120Hz` and `1920×1080@144Hz`.

## Quick Start

### 1. Configure `.vmx` (Host, VM Powered Off)

```bash
python3 vmware_high_hz.py vmx "/path/to/Windows.vmx" --hz 120
# Supports 144 / 165 / 240 Hz too:
# python3 vmware_high_hz.py vmx "/path/to/Windows.vmx" --hz 144

# Rollback anytime:
# python3 vmware_high_hz.py vmx "/path/to/Windows.vmx" --restore
```

### 2. Patch & Test-Sign `vm3dmp.sys`

Find the active `vm3dmp.sys` inside the Windows guest:
- **Windows 10 / 11 / Server 2019–2025**: `C:\Windows\System32\DriverStore\FileRepository\vm3d.inf_*\vm3dmp.sys` (check `reg query HKLM\SYSTEM\CurrentControlSet\Services\vm3dmp /v ImagePath`)
- **Windows 7 / 8 / 8.1**: `C:\Windows\System32\drivers\vm3dmp.sys` *(Note: WDDM 1.1 `9.17.6.5` from Tools 12.5.6 does not contain `VSyncThreadProc`, so it has no busy-spin bug; use `vmx` + `set-mode` directly.)*

**Option A — Patch & sign on macOS/Linux (requires `openssl` + `osslsigncode`):**
```bash
python3 vmware_high_hz.py patch-driver --check vm3dmp.sys
python3 vmware_high_hz.py patch-driver vm3dmp.sys -o vm3dmp.highhz.sys --self-sign-dir ./testcert
```
Copy `vm3dmp.highhz.sys` and `testcert/vmware-high-hz-test.cer` to the Windows guest, then run in **Administrator PowerShell**:
```powershell
certutil -addstore -f Root .\vmware-high-hz-test.cer
certutil -addstore -f TrustedPublisher .\vmware-high-hz-test.cer
bcdedit /set testsigning on

$p = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\vm3dmp').ImagePath -replace '^\\SystemRoot\\', 'C:\Windows\'
takeown /f $p /a
icacls $p /grant 'Administrators:(F)'
Move-Item -Force $p "$p.orig"
Copy-Item -Force .\vm3dmp.highhz.sys $p
Get-AuthenticodeSignature $p   # Must show Status: Valid
shutdown /r /t 0
```

**Option B — Patch & sign entirely inside Windows (Admin PowerShell):**
```powershell
python vmware_high_hz.py patch-driver vm3dmp.sys -o vm3dmp.highhz.sys
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=vmware-high-hz Test" -CertStoreLocation Cert:\LocalMachine\My
Export-Certificate -Cert $c -FilePath C:\vmware-high-hz.cer
Import-Certificate -FilePath C:\vmware-high-hz.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath C:\vmware-high-hz.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
Set-AuthenticodeSignature -FilePath .\vm3dmp.highhz.sys -Certificate $c
bcdedit /set testsigning on
```
Then replace the active `vm3dmp.sys` (backing up `.orig`) and reboot.

### 3. Set Any Custom Resolution & Refresh Rate (Inside Windows Guest)

```powershell
python vmware_high_hz.py set-mode --width 2560 --height 1440 --hz 120
python vmware_high_hz.py set-mode --width 1920 --height 1080 --hz 144
```

## Rollback

```powershell
# Inside Windows guest (Admin PowerShell):
$p = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\vm3dmp').ImagePath -replace '^\\SystemRoot\\', 'C:\Windows\'
Move-Item -Force $p "$p.highhz.bak"
Move-Item -Force "$p.orig" $p
bcdedit /set testsigning off
shutdown /r /t 0
```
And on the host: `python3 vmware_high_hz.py vmx "/path/to/Windows.vmx" --restore`.

## Notes on Kernel Test-Signing & Secure Boot

Replacing any Windows x64 kernel `.sys` driver requires `bcdedit /set testsigning on` (with Secure Boot disabled in VM firmware settings) and trusting your local self-signed code-signing certificate in `LocalMachine\Root` and `LocalMachine\TrustedPublisher`. No third-party unsigned-driver bypasses are used.

## License

[MIT](LICENSE)
