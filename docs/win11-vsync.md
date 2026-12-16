# Win11 26H1 在 75 Hz 外接屏上的拖动帧率

## Windows 10/11 x64 启用硬件 VSync

这是实验性驱动方案，只建议在可回滚的测试虚拟机中使用。先做快照并备份原驱动。已经安装本补丁的客户机无需重复修改驱动。

1. 将 ChimeraVM 刷新率设为自动。用客户机中的 `sc.exe qc vm3dmp` 确认正在使用的驱动路径，将原版 `vm3dmp.sys` 复制到 Mac。当前 Windows 10/11 配置支持 VMware Tools 13.1.10 的 9.17.11.5，工具会核对 SHA-256。
2. 在仓库根目录执行以下命令，将示例路径换成副本位置。只有 `--check` 显示 `SUPPORTED STOCK DRIVER` 时才执行第二条。自签名需要 `openssl` 和 `osslsigncode`。

   ```sh
   python3 Source/tools/patch-vm3dmp-hwvsync.py --check ~/Downloads/vm3dmp.sys
   python3 Source/tools/patch-vm3dmp-hwvsync.py ~/Downloads/vm3dmp.sys --self-sign-dir ~/.chimera-testcert
   ```

3. 仅将输出的 `vm3dmp.hwvsync.sys` 和证书目录中的 `.cer` 复制到测试客户机。私钥和 `.pfx` 留在 Mac。按工具输出在客户机管理员终端中导入证书、开启测试签名。将已签名的补丁文件按原文件名安装到第一步确认的位置，重启客户机。若系统策略禁止测试签名，请保留原驱动。
4. 在窗口可见且聚焦时运行下方探针。客户机启用 `SVGA_IRQFLAG_HOST_VSYNC`（`0x100`）后，宿主持续按屏幕刷新率发送 VBlank，无需输入保活。窗口失焦、完全遮挡或最小化时暂停 DisplayLink，保留低频保活和按需唤醒。客户机屏蔽该中断后停止发送。

验收时，在两次拖动之间停顿一秒以上，检查客户机 VBlank、DWM 和首帧响应。75 Hz 的目标间隔约为 13.33 ms。静止桌面不一定提交新画面，单独看 `displayPerf` 的帧间隔无法判定中断是否停发。

### 宿主侧无盘复测

构建后可在仓库根目录运行 `python3 Source/tests/test-qemu-tdd-vsync.py`。该测试模拟宿主 VBlank，通过 QTest 确认无输入时持续收到中断，并检查失焦、遮挡、恢复、切换刷新率和屏蔽中断。

2026-12-17 的另一次无盘测试使用真实 DisplayLink 和模拟焦点，全程未发送输入提示。75 Hz 屏幕上，约 3 秒内 DisplayLink 实测 75.000 Hz，`0x100` 中断约 75.01 Hz。视图完成全部 226 个 3992×2180 测试画面，完成间隔 P50 为 13.30 ms、P90 为 13.88 ms。此次未测 Windows 客户机或从鼠标事件到屏幕显示的端到端延迟。

## 原版驱动测量记录

2026-12-16，基于 `63d186fe`。原测量的 PID 54283 已退出。本次复测使用同一台虚拟机的新会话 PID 57744，未重启或替换运行中的程序。macOS 外接屏为 4096×2304，逻辑尺寸 2048×1152，75.00 Hz。客户机初始模式为 3992×2180 @ 60 Hz，VMware Tools 的 `vsyncDefaultHz` 已是 75。通过 VMware 的自定义模式接口注册 75 Hz，临时切换后用 `EnumDisplaySettingsW` 确认生效。测试结束后恢复并复核了 60 Hz。未写入持久显示首选项。

### 客户机先出现了约 64 Hz 的节拍

在 Windows 交互桌面运行 [win-vblank.ps1](../Source/probes/win-vblank.ps1)。默认只测当前模式，加入 `-CompareTimers` 可短时请求更细的计时精度，脚本在每组结束时释放请求。每组先预热 8 次，分别对 [D3DKMTWaitForVerticalBlankEvent](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/d3dkmthk/nf-d3dkmthk-d3dkmtwaitforverticalblankevent) 和 [DwmFlush](https://learn.microsoft.com/en-us/windows/win32/api/dwmapi/nf-dwmapi-dwmflush) 的连续返回时间采样。后者测调用方的 DWM 同步等待。两项均不经过 AppKit 输入路径。

```powershell
.\win-vblank.ps1 -Samples 90 -CompareTimers
```

下表是临时 75 Hz 模式下的两轮对照，每项各 90 个间隔。计时精度取自探针进程的 `NtQueryTimerResolution`。

| 条件 | 精度 ms | VBlank Hz | VBlank P50 ms | DwmFlush Hz | DwmFlush P50 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 第一轮基线 | 15.625 | 63.85 | 15.663 | 63.89 | 15.654 |
| timeBeginPeriod(1) | 1 | 63.51 | 15.837 | 63.96 | 15.758 |
| 第一轮释放后 | 15.625 | 63.85 | 15.664 | 63.88 | 15.648 |
| 第二轮基线 | 15.625 | 63.86 | 15.662 | 63.88 | 15.650 |
| NtSetTimerResolution(10000) | 1 | 63.87 | 15.711 | 63.96 | 15.623 |
| NtSetTimerResolution(5000) | 0.5 | 64.51 | 15.490 | 64.50 | 15.475 |
| 第二轮释放后 | 15.625 | 63.80 | 15.658 | 63.66 | 15.666 |

另外，在 75 Hz 下用 `SetWindowPos` 移动一个临时测试窗口，每次移动等待一次 DWM。360 次测得 63.90 Hz，P50 15.678 ms，P90 16.099 ms。同期 AppKit 的一个稳态快照为 64 FPS、P50 15.649 ms、P90 16.923 ms、合并帧 0。该实验排除了指针采样的影响。原始 QMP 拖动同样绕过 `VIMInputCoalescer`。约 64 次更新分配到每秒 75 次扫描，平均约有 11 次刷新用不到新画面。

### 驱动与宿主的分界

- 运行中的 `vm3dmp.sys` 为 9.17.11.5，SHA-256 为 `f07f8e2b59f2dbab71725d79a91a281ed363b96e059414b8efe29dc020c428ed`。[仓库检查工具](../Source/tools/patch-vm3dmp-hwvsync.py) 的 `--check` 确认是原版。客户机用 VMware Tools 读回 `vsyncThread=FALSE`、`hostVsyncIrq=1` 和 `vsyncDefaultHz=75`。
- 对该版本的只读检查显示，启用中断处（RVA `0x13c26`）写入掩码 `0x19`，缺少 ChimeraVM 的 `0x100`。软件路径（RVA `0x12958`）用整数毫秒计算间隔，可能再扣除提前量，经计时器槽 2 调用 `KeSetTimerEx`（RVA `0x17505`）。该路径没有宿主 VBlank 的相位信息。15.62 ms 与[系统时钟粒度](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/timer-accuracy)一致。仅凭相同数值无法断言每一帧都被同一个内核时钟中断唤醒。[timeBeginPeriod](https://learn.microsoft.com/en-us/windows/win32/api/timeapi/nf-timeapi-timebeginperiod) 的进程请求也不能保证改变内核驱动的周期。测试保持 `hpet=off`、`hv_stimer` 和 `hv_stimer_direct` 不变，没有证据支持调整这些选项。
- [VMware Tools 控制器](../Source/VirtualIntelMac/VIMVMwareToolsController.m) 的 `setHostRefreshHz:` 同步目标值和模式提示。[SVGA 设备](../Source/vendor/qemu/hw/display/vmsvga3d/vmware_vga.c) 的寄存器 85 暴露目标频率，`vmsvga_host_vsync_update_arm_bql` 还要求客户机在寄存器 33 中启用 `0x100`。当时的宿主在前台静置 350 ms 后可能降至 1 Hz。原版驱动不订阅这个中断。
- 会话日志确认渲染线程和 IOSurface 零拷贝已启用。渲染线程按 FIFO 和命令缓冲唤醒。[Metal 生产端](../Source/vendor/qemu/hw/display/vmsvga3d/vmware_vga_metal.m) 完成后通知 [vim-display.c](../Source/vendor/qemu/ui/vim-display.c) 立即尝试发送最新帧，忙时等 ACK 再查。此路径无需等下一次 DCL 定时刷新。[VIMMetalView](../Source/VirtualIntelMac/VIMMetalView.m) 异步取 drawable，串行管理在途帧。`displayPerf` 统计 Metal 命令完成后主线程记录的时间，不能直接代表物理扫描时刻，也不能用零合并帧排除上游丢帧。
- 独立无盘测试使用新构建的 QEMU、真实 `VIMDisplayConnection` 和 `VIMMetalView`。QTest 读寄存器 85 得到 75，写入掩码 `0x119`，以 80 ms 间隔发送活动提示。DisplayLink 回调实测 74.999 Hz，轮询并确认 `0x100` 中断得 75.01 Hz。每次回调另送一个 3992×2180 测试 IOSurface 到视图，226/226 次完成，P50 13.326 ms、P90 13.385 ms。这验证了宿主时钟、中断和合成帧能力，未测改版 Windows 驱动。

### 原版驱动的限制

输入合并器以 4 ms 为纯移动最小发送间隔，仍按 QMP 完成状态限流。USB tablet 全速和高速中断端点均为 1 ms。原会话所用的高速描述符已经是 1 ms。单独调整输入延迟无法让原版驱动按宿主时钟出帧。

要实现与显示器锁相的 75 Hz，需要可信、兼容且已签名的客户机驱动，在 DWM 请求 VBlank 时启用并处理宿主 IRQ，读取寄存器 85 并同步显示模式。仓库已有实验性实现。此次只核对兼容性，未改驱动、签名策略或启动设置。单独开启原版 `vsyncThread` 有[持续忙等风险](../Source/tools/vmware-high-hz/README_ZH.md)，不作为默认方案。验收时应同时检查活动窗口下的 IRQ、客户机 VBlank、DWM 及连续拖动的完成帧间隔，目标约为 13.33 ms。
