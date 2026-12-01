# vmware-high-hz

为**原版 VMware Workstation / VMware Fusion** Windows 虚拟机解锁真正的 **120 Hz / 144 Hz / 165 Hz / 240 Hz** 高刷新率 VSync 与自定义高刷分辨率，彻底修复 VMware 官方驱动 `vm3dmp.sys` 的 **100% 占满单核 CPU 忙等 Bug**。

[English Documentation (README.md)](README.md)

## 为什么原版 VMware 虚拟机总是卡在 ~45–64 Hz（或 100% 占核）？

对 VMware 官方 WDDM 显卡驱动（`vm3dmp.sys` `9.17.11.4` / `9.17.11.5`，VMware Tools 13.x）进行逆向分析，定位到三个叠加瓶颈：

1. **软件定时器量化 (`KeSetTimerEx`)**：默认情况下（`vsyncThread = FALSE`），`vm3dmp.sys` 使用受 Windows `15.625 ms` 默认时钟节拍限制的 `KeSetTimerEx` 驱动 VSync，即使 Windows 显示设置已选 `120 Hz`，实测 `WaitForVBlank` / `DwmFlush` 仍被卡死在 **~44–64 Hz**。
2. **`VSyncThreadProc` 反转休眠条件 Bug (`cmovbe` + `jle`)**：VMware 实际已内置高精度 QPC 驱动的 VSync 线程（`guestinfo.svga.wddm.vsyncThread = "TRUE"`），但发版驱动里写反了两条关键 x86-64 条件指令：
   ```asm
   ; 原版 vm3dmp.sys 9.17.11.5 @ VSyncThreadProc (0x140021216)
   add    r12, r14                 ; r12 = next_vsync = last_vsync + period
   sub    rcx, r12                 ; rcx = now - next_vsync（next > now 时为负数，即 Windows 相对超时格式）
   cmp    r12, r8                  ; 比较 next_vsync 与 now
   cmovbe rax, rcx                 ; BUG #1：写成了 next <= now！正确应为 cmova (next > now)
   jmp    +7
   mov    rax, -600000000          ; 暂停时的 -60s 相对超时
   mov    [rsp + 0x30], rax
   test   rax, rax
   jle    +0x1f                    ; BUG #2：rax <= 0 就跳过 KeWaitForSingleObject！正确应为 jge (rax >= 0)
   ...
   call   [KeWaitForSingleObject]  ; 等待期间永远执行不到 -> 永久 100% 忙等吃满 1 整核 CPU！
   ```
   由于 `KeWaitForSingleObject` 用**负数**表示相对等待时间，`cmovbe` 导致等待期间 `rax = 0`，而 `jle` 跳过所有 `<= 0` 的超时（连 `-60s` 暂停休眠也跳过！），结果 `System (PID 4)` 空闲时也会永久占满 **100%+ 单核 CPU**。
3. **`vm3ddevapi64` 60 Hz 硬编码上限**：官方用户态辅助库把自定义分辨率锁死在 60 Hz，而内核 `vm3dmp.sys` 实际原生支持通过 `D3DKMTEscape(cmd=6)`（刷新率单位为毫赫兹 `hz * 1000`）注册任意高刷分辨率直至 `vsyncMaxHz`。

## `vmware_high_hz.py` 核心能力

**纯 Python 3 标准库实现，零第三方依赖**，跨平台支持 macOS / Linux / Windows：

1. **`vmx`**：自动备份原配置（`.highhz.bak`）并写入/还原 `.vmx` 关键高刷参数（`mks.maxRefreshRate`、`guestinfo.svga.wddm.vsyncDefaultHz`、`vsyncMaxHz`、`vsyncToleranceFactor = 128`、`vsyncThread = TRUE`），支持 120 / 144 / 165 / 240 Hz 与 `--show` / `--dry-run` / `--restore`。
2. **`patch-driver`**：
   - 基于 32 字节唯一机器码特征精准匹配 `vm3dmp.sys` `9.17.11.4`、`9.17.11.5` 及后续 `9.17.11.x`；
   - 修复 **`cmovbe` -> `cmova`** 与 **`jle` -> `jge`** 彻底根除忙等；
   - 追加严格 **W^X 非分页节** `.hvsync` (`0x68000020`, RX) + `.hvsdat` (`0xc8000040`, RW)，采用 **`EX_TIMER_HIGH_RESOLUTION`**（经 PE `GuardCFDispatch` 合法调用 `ExAllocateTimer` / `ExSetTimer`，100% 兼容 kCFG/ASLR）+ `2.5 ms` 精密微调尾部的混合等待方案——即使在 Windows 默认 `15.625 ms` 空闲时钟节拍下也能稳跑 **~120 Hz / ~144 Hz** 且 CPU 暴降（在无 `ExAllocateTimer` 的旧版系统上自动回退 `KeWaitForSingleObject`）；
   - 在 `vm3dmp.sys` 的 `FillTargetMode` 入口注入轻量内核钩子，将 VMware 窗口自适应（Autofit Guest）动态生成的 `60000 mHz (60 Hz)` 分辨率直接在驱动源头提升至 `vsyncDefaultHz * 1000`（如 `120 Hz`），**无需后台监听进程、无需修改任何用户态 DLL**，拖动窗口即可直接自适应为高刷分辨率（可用 `--no-autofit-hz` 关闭）；
   - 默认解锁 `g_isWin8OrHigher` 系统版本门控（`je -> nop nop`，可用 `--no-unlock-win7` 关闭），支持在 Win7/8 运行 `9.17.11.x` 时启用 `vsyncThread`；
   - 自动剥离旧签名、重算并校验 Windows PE `CheckSum`，支持 `--check`、`--in-place`、`--restore` 及 `--self-sign-dir`（`openssl` + `osslsigncode` 一键自签）。
3. **`set-mode`** *（在 Windows 客户机内运行）*：直接通过 `D3DKMTEscape(cmd=6)`（`refreshMHz = hz * 1000`、`bpp = 32`）向 `vm3dmp.sys` 注册并应用任意自定义 `宽×高@Hz` 模式。

## 实机压测数据（Windows Server 2022，`vm3dmp.sys 9.17.11.5`，`vgpu=11`，`vsyncThread=TRUE`）

| 场景 | `WaitForVBlank` | `DwmFlush` | `System (PID 4)` CPU（16 核总占比 / 单核占比） |
|---|---|---|---|
| **未修补原版 `vsyncThread=TRUE`（`3840×2160@120Hz`）** | `119.818 Hz` (`std=0.073 ms`) | `119.737 Hz` (`std=0.140 ms`) | **`6.363%` / `101.801%`**（永久跑满 1 核） |
| **修补后，空闲 `15.625 ms` 节拍 @ `120 Hz`** | **`119.031 Hz`** (`std=0.297 ms`) | **`118.857 Hz`** (`std=0.250 ms`) | **`0.024%` / `0.390%`**（**CPU 狂降 261 倍**） |
| **修补后，活跃 `1 ms` 节拍（浏览器/游戏）@ `120 Hz`** | **`119.602 Hz`** (`std=0.132 ms`) | **`119.674 Hz`** (`std=0.187 ms`) | **`1.221%` / `19.528%`**（**CPU 降 5.3 倍**） |
| **修补后 + `set-mode` `1920×1080@144Hz`（空闲节拍）** | **`143.340 Hz`** (`std=0.134 ms`) | **`143.601 Hz`** (`std=0.152 ms`) | **`0.122%` / `1.952%`**（**比原版 120Hz 低 52 倍**） |

> 自定义模式实测：`D3DKMTEscape(cmd=6)` 对 `2560×1440@120Hz` 与 `1920×1080@144Hz` 均返回 `0x00000000` 且 `ChangeDisplaySettingsExW = 0` 即时生效。

## 快速上手

### 1. 修改 `.vmx`（宿主机操作，请先彻底关闭虚拟机而非挂起）

```bash
python3 vmware_high_hz.py vmx "/path/to/Windows.vmx" --hz 120
# 同样支持 144 / 165 / 240 Hz：
# python3 vmware_high_hz.py vmx "/path/to/Windows.vmx" --hz 144

# 随时一键还原：
# python3 vmware_high_hz.py vmx "/path/to/Windows.vmx" --restore
```

### 2. 修补并测试签名 `vm3dmp.sys`

在 Windows 客户机中确认当前生效的驱动路径（`reg query HKLM\SYSTEM\CurrentControlSet\Services\vm3dmp /v ImagePath`）：
- **Windows 10 / 11 / Server 2019–2025**：`C:\Windows\System32\DriverStore\FileRepository\vm3d.inf_*\vm3dmp.sys`
- **Windows 7 / 8 / 8.1**：`C:\Windows\System32\drivers\vm3dmp.sys` *（注：Tools 12.5.6 自带的 WDDM 1.1 驱动 `9.17.6.5` 不含 `VSyncThreadProc`，因此没有 100% 忙等 Bug，直接使用 `vmx` + `set-mode` 即可。）*

**方式 A — 在 macOS / Linux 宿主机修补并自签（需安装 `openssl` 与 `osslsigncode`）：**
```bash
python3 vmware_high_hz.py patch-driver --check vm3dmp.sys
python3 vmware_high_hz.py patch-driver vm3dmp.sys -o vm3dmp.highhz.sys --self-sign-dir ./testcert
```
将 `vm3dmp.highhz.sys` 与 `testcert/vmware-high-hz-test.cer` 拷入 Windows 客户机，以**管理员身份运行 PowerShell**：
```powershell
certutil -addstore -f Root .\vmware-high-hz-test.cer
certutil -addstore -f TrustedPublisher .\vmware-high-hz-test.cer
bcdedit /set testsigning on

$p = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\vm3dmp').ImagePath -replace '^\\SystemRoot\\', 'C:\Windows\'
takeown /f $p /a
icacls $p /grant 'Administrators:(F)'
Move-Item -Force $p "$p.orig"
Copy-Item -Force .\vm3dmp.highhz.sys $p
Get-AuthenticodeSignature $p   # 应显示 Status: Valid
shutdown /r /t 0
```

**方式 B — 全程在 Windows 客户机内修补并自签（管理员 PowerShell）：**
```powershell
python vmware_high_hz.py patch-driver vm3dmp.sys -o vm3dmp.highhz.sys
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=vmware-high-hz Test" -CertStoreLocation Cert:\LocalMachine\My
Export-Certificate -Cert $c -FilePath C:\vmware-high-hz.cer
Import-Certificate -FilePath C:\vmware-high-hz.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath C:\vmware-high-hz.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
Set-AuthenticodeSignature -FilePath .\vm3dmp.highhz.sys -Certificate $c
bcdedit /set testsigning on
```
随后按上方步骤备份 `.orig`、替换驱动并重启即可。

### 3. 设置任意自定义高刷分辨率（在 Windows 客户机内执行）

```powershell
python vmware_high_hz.py set-mode --width 2560 --height 1440 --hz 120
python vmware_high_hz.py set-mode --width 1920 --height 1080 --hz 144
```

## 完整回滚

```powershell
# Windows 客户机（管理员 PowerShell）：
$p = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\vm3dmp').ImagePath -replace '^\\SystemRoot\\', 'C:\Windows\'
Move-Item -Force $p "$p.highhz.bak"
Move-Item -Force "$p.orig" $p
bcdedit /set testsigning off
shutdown /r /t 0
```
宿主机执行：`python3 vmware_high_hz.py vmx "/path/to/Windows.vmx" --restore`。

## 关于测试签名与安全启动

Windows x64 加载任何修改后的内核 `.sys` 驱动都需要通过微软官方支持的测试签名模式（在虚拟机固件关闭 Secure Boot、执行 `bcdedit /set testsigning on` 并将本地自签证书导入 `LocalMachine\Root` 与 `LocalMachine\TrustedPublisher`）。本工具不使用任何未授权绕过手段。

## 开源协议

[MIT](LICENSE)
