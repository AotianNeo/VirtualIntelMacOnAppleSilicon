# ExpressInstall Post-Install Templates

Templates packaged by `Source/tools/vag-vm-create.py` into each VM's temporary
`State/VAGExpressSetup.iso` under `\express\`:

- `stage-express.cmd` — Invoked during the `specialize` pass (`NT AUTHORITY\SYSTEM`)
  for Longhorn Post-Reset (`build >= 5219`) through Windows 11+ (`x86`/`x64`).
  Stages `\express\`, `\tools\`, and `\harness\` locally onto `%SystemDrive%\vag\`,
  generates a battery-safe (`DisallowStartIfOnBatteries=false`), locale-independent
  (`S-1-5-18`) Task Scheduler 1.2 logon task (`VAGExpressPostInstall`), registers it
  immediately if Task Scheduler is reachable, and installs a `%SystemRoot%\Setup\Scripts\SetupComplete.cmd`
  hook so non-built-in local administrators under default UAC (`EnableLUA=1`) execute
  `post-install.cmd` reliably on first logon even when Windows 10/11 skips `HKLM\...\RunOnce`.
- `post-install.cmd` — Longhorn Post-Reset (`build >= 5219`) through Windows 11+
  (`x86`/`x64`). Invoked from `%SystemDrive%\vag\express\` by the self-deleting
  `VAGExpressPostInstall` SYSTEM logon task (with `SetupComplete.cmd` and
  `Autounattend.xml` `FirstLogonCommands` fallbacks, guarded by `net session`,
  atomic `%SystemDrive%\vag\express.lock`, and `express-complete.txt`). Stages
  `\harness\` and `\tools\` locally if not already staged (zero cyclic-copy and
  zero CD-ROM read dependency once `vag-agent` connects), uses Well-Known SIDs
  (`*S-1-5-32-544`, `*S-1-5-18`), dynamically detects `%RUNTIME_ARCH%` and
  registry `CurrentBuildNumber`, gates DISM `/ResetBase` to `build >= 9600`
  (avoiding Error 87 on Win8.0 `9200`), and routes drivers strictly by continuous
  NT build thresholds (`< 6000` `/nodriver`, `6000..6999` `drivers\vista-<arch>`,
  `7000..7849` Win7 WDDM 1.1, `>= 7850` `drivers\wddm-modern-<arch>`).
- `xp-post-install.cmd` — Windows 2000, Whistler/XP (`x86` & `x64`), Server
  2003 (`5.2.3790`), and Longhorn Pre-Reset (`build < 5219`). Copied locally to
  `%SystemDrive%\vag\express\` by `A:\WINNT.SIF` `[GuiRunOnce]`, stages
  `\harness\` and `\tools\` locally, dynamically resolves `x86`/`x64` agent
  binary and `CurrentBuildNumber`, and stays strictly NT 5.x-safe (no `bcdedit`,
  `pnputil`, `icacls`, `dism`, or Task Scheduler 2.0).

All `.cmd` files must remain pure ASCII with CRLF line endings (enforced
automatically by `vag-vm-create.py` when staging `State/VAGExpressSetup.iso`).
