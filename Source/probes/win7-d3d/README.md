# Windows 7 D3D / Aero Probes & Three-Channel Harness

Diagnostic tools and test harness for the Windows 7 x64 WDDM display driver (`viogpu3d.sys` + `neptune_umd.dll`).

## Guest Probes

### `d3dprobe.cpp`
Directly exercises the display driver from a controlled Win7 process: DXGI adapter enumeration, D3D9Ex (`Direct3DCreate9Ex` / `GetDeviceCaps` / `CreateDeviceEx`), D3D10.0, D3D10.1 (`SetExceptionMode`, shared textures), D3D11, WinSAT store, and DWM composition state. Each step runs inside its own SEH frame and logs to stdout, `%TEMP%\d3dprobe.txt`, and the KMD `VIOGPU_LOG` escape (`0x403`).

Build (VMPal Windows 11 on ARM build VM, static `/MT` for bare Win7):
```cmd
cl /nologo /utf-8 /MT /O2 /W3 /EHsc /D_WIN32_WINNT=0x0601 ^
   d3dprobe.cpp /Fe:d3dprobe.exe ^
   /link /SUBSYSTEM:CONSOLE user32.lib advapi32.lib dxguid.lib
```

Run:
```cmd
run-probe.bat              rem == d3dprobe.exe all
d3dprobe.exe d10           rem single step: dxgi | dx9 | dx9dev | d10 | d10_0 | d11 | winsat | dwm
```

### `diag-aero-win7.bat`
Self-contained elevated `.bat` + PowerShell report for adapter status, `uxsms`/`Themes`, DWM composition state, WinSAT store, and Application event log. Supports `-Enable`, `-Force`, `-ForceAero`, and `-Winsat`.

## Tools (`tools/`)

| Tool | Purpose |
|---|---|
| `relay-server.py` | Host daemon (`0.0.0.0:8765`) bridging Win7 guest (`10.0.2.2:8765`) ↔ `/tmp/vag-relay` file IPC + heartbeat `status.json` + host `com1.log`/`session.log` mirror |
| `win7-agent.ps1` | PowerShell 2.0-compatible Win7 guest agent (exec, file upload/download, driver package installation, structured exit code & boot ID reporting) |
| `install-win7-agent.ps1` | Registers `win7-agent.ps1` as a persistent elevated `ONLOGON` Scheduled Task (`VAGWin7Agent`) and optionally trusts `wdk-test.cer` |
| `win7-ctl.py` | Unified 3-channel host CLI (`status`, `screenshot`, `click`, `key`, `type`, `exec`, `stage-pkg`, `install-pkg`, `wait-agent`, `logs`, `collect`) |
| `build-kmd.cmd` | Builds `viogpu3d.sys` via MSBuild inside the VMPal build VM |
| `pack-driver.ps1` | Packages `viogpu3d.inf` + KMD + x64/x86 UMD + services, runs `Inf2Cat /os:7_X64`, and signs with `WDKTestCert` |
| `capture-dwm-debug.ps1` | Captures `OutputDebugString` via DBWIN while restarting `uxsms` |
| `kmt-probe.ps1` | Calls `D3DKMTOpenAdapterFromHdc` and `D3DKMTQueryAdapterInfo` per info type |
| `dwm-trace.cmd` | Captures `Microsoft-Windows-Dwm-Core` ETW trace during `uxsms` restart |
