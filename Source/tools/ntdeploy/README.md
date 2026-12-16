# Direct Windows deployment

The Windows AppKit target builds `vim-deploy` and bundles it beside `qemu-img` and `qemu-nbd`. The initial build downloads the sources and IA32 firmware listed in `build.sh` and checks each SHA-256 digest. Subsequent builds reuse that directory. The helper does not install a host NTFS driver.

## Using the app

Choose a Windows guest and select an ISO, WIM or ESD. For an ISO, choose to boot from the ISO or apply its Windows image directly when creating the VM. Choose an image index and firmware. The wizard creates a new system disk, validates it, then publishes the VM package. The progress bar shows the current stage and the percentage of image data extracted. Windows completes its first-run setup after the VM starts and may reboot automatically. The original ISO boot path is also available.

For a stopped Windows guest, use **Settings → Hard Disk → Firmware**. Changing the firmware preserves all disk contents. A disk created for a different boot mode may not boot until the previous mode is restored.

| Boot mode | Table | System | MSR | OS |
| --- | --- | --- | --- | --- |
| BIOS (NT 5.x) | MBR | Same as OS | — | One active NTFS partition with offline-expanded `\WINDOWS` (Stage 1 complete), compiled `regf 1.3` (Windows 2000) / `regf 1.5` (XP/2003) hives (`system`/`software`/`default`/`userdiff`), `$winnt$.inf` pointing to `\Device\CdRom0` (optional `--cache-source` stages `$WIN_NT$.~LS`), real `NTLDR`, `NTDETECT.COM`, `boot.ini` and NT52 boot records — boots directly into GUI-Mode Stage 2 Setup with the ISO mounted |
| BIOS (NT 6.x/10.x) | MBR | Same as OS | — | One active NTFS partition with Windows, `bootmgr` and `Boot/BCD` |
| 32-bit or 64-bit UEFI | GPT | 300 MiB FAT32 ESP | 128 MiB for NT 6.x, 16 MiB for NT 10.x | Remaining aligned space, NTFS |

Partition starts and lengths are multiples of 1 MiB. NTFS and FAT32 clusters are 4096 bytes. Logical sectors are 512 bytes. Windows extends to the end of the MBR disk or the last 1 MiB boundary before the backup GPT. No separate recovery partition is created.

Windows 10 x86 uses the standard AVX/AVX2 CPU profile under both BIOS and IA32 UEFI.

## Input requirements

* Single-file WIM or ESD, an ISO containing `sources/install.wim` or `sources/install.esd`, or an original Windows 2000/XP/Server 2003 ISO containing `I386/` or `AMD64/` with `DOSNET.INF` and `TXTSETUP.SIF`. The ISO is mounted read-only for the duration of the operation.
* NT 5.x (2000/XP/Server 2003), 6.x or 10.x, x86 or AMD64. NT 5.x, Vista and Windows 7 x86 require BIOS. UEFI must match the selected image architecture.
* Boot files and the BCD template must be present. NT 5.x BIOS extracts the NT52 NTFS boot record from the ISO's `AUTOFMT.EXE` or `UNTFS.DL_`. NT 6.x/10.x BIOS requires compatible NT60 records in `Windows/System32/bootsect.exe` or the ISO's `boot/bootsect.exe`. For older standalone images missing these records, use the full installation ISO. UEFI requires matching `bootmgfw.efi` and `winload.efi`.
* Split SWM, encrypted files and unsupported extended attributes are outside this deployment path. No guest program is executed during offline deployment.

## Implementation

The helper opens a private Unix socket to a single QEMU NBD export of a new staging file. Its partition device enforces the volume bounds for NTFS-3G, mkntfs and FatFs. For NT 6.x/10.x, wimlib applies to NTFS directly with strict ACL, short-name and timestamp handling, and the helper builds BCD from the selected image using the disk signature and byte offsets for MBR, or disk and partition GUIDs for GPT. For NT 5.x (2000/XP/Server 2003), the helper performs Stage 1 offline: formatting genuine NTFS 3.0 for Windows 2000 (RTM/SP1–SP4) or NTFS 3.1 for XP/2003, decoding `TXTSETUP.SIF`/`DOSNET.INF`/`PRODSPEC.INI` with the image's `[NLS] AnsiCodepage` into UTF-8 (while preserving OEM/ANSI encoding for `boot.ini` and `WINNT.SIF`), honoring `[SetupData] DefaultPath` (`\WINNT` on Windows 2000, `\WINDOWS` on XP/2003), selecting UP vs MP kernel and ACPI APIC HAL via `--cpus N`, expanding `TXTSETUP.SIF` files using exact `SpGenerateCompressedName` rules (`libmspack` CAB/SZDD/KWAJ), `DriverCabName` SP CAB fallback, `[asmcabs]` WinSxS assemblies, `[FontListE]` early GUI fonts, `[SystemPartitionFiles]`, and optional F6/`$OEM$/TEXTMODE` `TXTSETUP.OEM` mass-storage drivers (`--oem-driver DIR`). It compiles `[HiveInfs.Fresh]` (including `FLG_ADDREG_DELVAL` and `.in_` fallback), `[SetupKeysToMigrate]` from `SETUPREG.HIV`, default keyboard layout (`Preload\1` & `Control\Keyboard Layouts`), `[FontListE]` font mappings, `ProductSuite` SKU flags, and boot-time USB/HID drivers into compact `regf 1.3` (Windows 2000, with `system.alt` backup) or `regf 1.5` (XP/2003) hives verified with `libhivex`, writes `<WinDir>\system32\$winnt$.inf` (`MsDosInitiated="0"`, `sourcepath="\device\cdrom0\"`, retail `UnattendedInstall="no"` when no `WINNT.SIF`/`$OEM$` is present), full `<WinDir>\repair\setup.log` with PE/setup checksums, real `\NTLDR`, `\boot.ini`, and the ISO's NT52 boot code so first boot enters GUI-Mode Stage 2 Setup directly while reading setup media from the mounted ISO (which `VIMMachine` keeps attached in `OpticalMedia` at `bootindex=1` behind the `bootindex=0` hard disk). Pass `--cache-source` to stage `\$WIN_NT$.~LS\` on disk for disc-free standalone operation. Both NT 5.x and NT 6.x/10.x emit bounded `VIMDEPLOY` and `VIMDETAIL` events for the wizard's live scrolling progress view. It reopens the volumes, checks partition tables, closes NBD and checks QCOW2 before an exclusive rename. An existing destination is rejected.

## Checks

Run from the Source directory on macOS with a built application. Set APP to its path and IMAGE to the installation file. Choose the correct index and firmware for that image. The example creates a new temporary 24 GiB virtual disk.

```sh
set -eu
scratch=$(mktemp -d)
clang -Wall -Wextra -Werror -I tools/ntdeploy tests/test-nt-layout.c tools/ntdeploy/layout.c -lz -o "$scratch/layout"
"$scratch/layout"
scripts/test-machine-configuration
bin="$APP/Contents/Resources/Runtime/bin"
"$bin/vim-deploy" --list "$IMAGE"
"$bin/vim-deploy" "$IMAGE" 1 bios 24 "$scratch/test.qcow2"
"$bin/qemu-img" check "$scratch/test.qcow2"
python3 tests/test-nt-deploy.py "$scratch/test.qcow2" bios
```

For GPT, use `uefi32` or `uefi64` in both commands. Pass `--nt 5` for Windows XP/2003 or `--nt 6` for NT 6.x media to the Python check. The structural checks do not boot the guest. Use a snapshot with no network, shared folders or installation media for the boot check.
