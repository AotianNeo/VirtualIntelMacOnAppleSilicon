# Windows 10/11 Hardware VSync

Stock `vm3dmp.sys` does not enable ChimeraVM's host VSync interrupt (`SVGA_IRQFLAG_HOST_VSYNC`, `0x100`). Instead, it falls back to `KeSetTimerEx` (~15.6 ms, roughly 64 Hz) even on higher-refresh displays. Raising Windows timer resolution with `timeBeginPeriod(1)` or `NtSetTimerResolution` does not fix this (~63.9–64.5 Hz measured on a 75 Hz display).

[patch-vm3dmp-hwvsync.py](../Source/tools/patch-vm3dmp-hwvsync.py) patches a supported `vm3dmp.sys` to lock guest VBlank to the host display refresh rate.

> **Experimental.** Take a VM snapshot and keep a backup of the stock driver before modifying it.

## Requirements

- Windows 10 or 11 x64 guest with **VMware Tools 13.1.10** (`vm3dmp.sys` `9.17.11.5`, SHA-256 `f07f8e2b59f2dbab71725d79a91a281ed363b96e059414b8efe29dc020c428ed`)
- `openssl` and `osslsigncode` on macOS (for self-signing)
- Ability to enable Windows test signing in the guest

## Setup

1. Set ChimeraVM's refresh rate to **Auto**.
2. In the Windows guest, run `sc.exe qc vm3dmp` to find the active driver path, then copy `vm3dmp.sys` to your Mac.
3. From the repository root, verify the binary and generate a patched, self-signed copy:

   ```sh
   python3 Source/tools/patch-vm3dmp-hwvsync.py --check ~/Downloads/vm3dmp.sys
   python3 Source/tools/patch-vm3dmp-hwvsync.py ~/Downloads/vm3dmp.sys --self-sign-dir ~/.chimera-testcert
   ```

   Only run the second command if `--check` reports `SUPPORTED STOCK DRIVER`.

4. Copy `vm3dmp.hwvsync.sys` and the `.cer` file from `~/.chimera-testcert` to the guest. Keep the private key and `.pfx` on your Mac.
5. In an administrator terminal inside the guest, run the certificate import and `bcdedit` test-signing commands printed by the script. Replace the original `vm3dmp.sys` (at the path from step 2) with `vm3dmp.hwvsync.sys`, keeping the filename `vm3dmp.sys`, then reboot.

## Verification

With the VM window visible and focused, run [win-vblank.ps1](../Source/probes/win-vblank.ps1) inside the guest:

```powershell
.\win-vblank.ps1 -Samples 90
```

Both `D3DKMTWaitForVerticalBlankEvent` and `DwmFlush` should pace close to your monitor's refresh rate (e.g., ~13.33 ms at 75 Hz). Pass `-CompareTimers` to also compare against 1 ms and 0.5 ms system timer resolutions.

On macOS, you can also verify the host VSync interrupt path without booting Windows:

```sh
python3 Source/tests/test-qemu-tdd-vsync.py
```

## Notes

- **Focus behavior:** Once the guest enables IRQ `0x100`, the host sends VBlank at the display's refresh rate whenever the VM window is visible and focused. DisplayLink pauses (with a low-rate keepalive) when unfocused, hidden, or minimized, and stops completely if the guest masks the interrupt.
- **Idle frames:** A static desktop does not always submit new frames, so `displayPerf` intervals alone cannot tell you whether VBlank is firing. Use `win-vblank.ps1` instead.
- **Stock `vsyncThread`:** Do not enable VMware's built-in `vsyncThread` as a workaround; it can busy-wait.
