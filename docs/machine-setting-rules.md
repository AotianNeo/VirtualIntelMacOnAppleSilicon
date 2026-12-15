# VM configuration validation

[VIMMachineValidation.h](../Source/VirtualIntelMac/VIMMachineValidation.h) registers 42 editable keys. `SettingsValid` checks the full set of present fields on package load and requires both processor count and memory. `ValidatedSettings` checks an edit or queued group against a previously validated package. It returns exactly the normalized values to write. Missing optional fields stay absent, so readers retain their existing defaults.

The [machine probe](../Source/probes/machine-validation-tests.h) compares the editable set with independent test cases for every key. Run `./Source/scripts/test-machine-configuration` from the repository root.

## Error conventions

- A rejected edit returns an error in the `VirtualIntelMac.Machine` domain. Its `Setting` entry identifies the field or dependency. Invalid field types, ranges, list entries and enum choices use `vimmachine.invalid-setting` with the key. The table lists extra diagnostics where applicable.
- Explicit writes outside the editable set, including `DragAndDropEnabled`, return `ui.unsupported-setting`. Full package reads preserve unrelated metadata.
- During [package load](../Source/VirtualIntelMac/VIMMachine.m), a failed field or forwarding check returns the existing invalid memory, processor or network settings error. Package structure, identity and file checks have separate diagnostics below.

## Editable fields

All limits are inclusive. A Boolean accepts a number with value 0 or 1. An integer accepts a number whose double and integer values agree. Numeric strings fail both checks. String lengths use `NSString.length`. Enumerated values are case-sensitive strings.

| Key | Accepted value | Context and special errors |
|---|---|---|
| `CPUCount` | Integer 1–64 | Required in the base package |
| `MemoryMiB` | Integer 1,024–1,048,576 | Required. `Guest = winxp` lowers the minimum to 512 |
| `CPUBackend` | `hybrid`, `tcg` | |
| `X87Mode` | `accurate`, `balanced`, `fast` | |
| `MouseRegionAccommodation` | `automatic`, `on`, `off` | |
| `InputReleaseShortcut` | `command-option`, `control-option` | |
| `NetworkMode` | `shared`, `host`, `bridged` | |
| `NetworkAdapter` | `e1000`, `e1000e`, `virtio-net-pci`, `rtl8139` | |
| `NetworkConnected` | Boolean | |
| `BridgeInterface` | String up to 64 | |
| `MACAddress` | Empty string or six colon-separated hex octets | [MAC validator](../Source/VirtualIntelMac/VIMNetworkDefaults.m) requires a nonzero unicast address |
| `SSHEnabled`, `FileSharingEnabled` | Boolean | Either triggers the forwarding rule |
| `SSHPort`, `FileSharingPort` | Integer 1,024–65,535 | Either triggers the forwarding rule, even for a disabled service |
| `Description` | String up to 4,096 | |
| `OpticalMedia` | Empty string or absolute path string | |
| `AdditionalMedia` | Array of 0–3 values of the same type as `OpticalMedia` | Count below [VIMImageSlotCount](../Source/VirtualIntelMac/VIMImageSlots.h) |
| `SharedFoldersEnabled` | Boolean | Grouped with the folder array when reading pending edits |
| `SharedFolders` | Array of folder dictionaries | See entry checks below. Offline paths are valid |
| `PriorityExecutables` | Array of up to 128 executable dictionaries | See entry checks below |
| `DisplayMode` | `retina`, `scaled`, `space` | |
| `DisplayScalingFilter` | `linear`, `nearest` | |
| `DisplayRefreshRate` | `auto`, `60`, `75`, `90`, `120`, `144` | |
| `RetinaEnabled`, `AutoDisplayScalingEnabled` | Boolean | |
| `DiskBus` | `virtio`, `virtio-blk`, `ahci`, `ide` | |
| `WindowsGPU` | `vmware-svga`, `svga`, `qxl`, `vga` | |
| `Win11AutoUnattend`, `AudioEnabled` | Boolean | |
| `AudioOutputDevice`, `AudioInputDevice` | String up to 1,024 | |
| `PassthroughOpenGLEnabled` | Boolean | Writes including false require `Guest = mojave`. Other guests get the Mojave-only renderer error |
| `PassPowerStatus` | Boolean | Enabling requires a [Windows guest](../Source/VirtualIntelMac/VIMGuestFamilies.h). Other guests get the battery passthrough error |
| `ClipboardSyncEnabled`, `ClipboardEnabled` | Boolean | Windows clipboard pair |
| `AutoFitEnabled`, `DynamicResolutionEnabled` | Boolean | Windows Auto-Fit pair |
| `AutoTier3AOTOnIdleAC`, `autoTier3AOTOnIdleAC` | Boolean | Tier 3 aliases |
| `Tier3HotProcessPromptsEnabled`, `tier3HotProcessPromptsEnabled` | Boolean | Tier 3 aliases |

The renderer and battery restrictions apply to edits and queued replay. Package reads retain the original Boolean checks for both.

### Entry checks

- A folder needs a string `Name` of length 1–255 and an absolute string `Path`. Reject `.`, `..`, slash, backslash, colon and NUL in names. Optional `ReadOnly` must be Boolean.
- An executable needs a string `Name` of length 1–128. Reject slash, backslash, comma, semicolon, line feed, carriage return, tab and NUL. Optional `Enabled` must be Boolean. Optional `Level` accepts `max`, `high` or `tier3`.

### Cross-field checks

Any forwarding key triggers one check of all four final values. A submitted field overrides a queued value, which overrides the base. Missing ports on enabled services identify `SSHPort` or `FileSharingPort` and use `vimmachine.ssh-port-required` or `vimmachine.sharing-port-required`. If both services are enabled, equal ports fail with `Setting = Forwarding` and `vimmachine.conflicting-ports`. A simultaneous swap is valid.

For each pair in the table, existing packages prefer the first name, then the second. Tier 3 edits use the first spelling and its value wins if both appear. On Windows, either clipboard or Auto-Fit spelling writes both names. Contradictory values in a submitted pair fail with `vimmachine.conflicting-aliases`. Other guests handle the two names independently. Changes to one pair leave other pairs alone.

## Package-only checks

These keys and paths are outside the preference edit API. The first four share the same full-package field error described above.

| Field or path | Rule | Additional failure reported by the loader |
|---|---|---|
| `DiskFormat` | Optional `raw` or `qcow2` | |
| `DiskExternal` | Optional Boolean | Determines the disk path check |
| `FirmwareSource` | Optional `application`, `package`, `seabios`, `ovmf` or `uefi` | Determines which files are required |
| `UEFIFirmware` | Optional string up to 1,024 | |
| Package URL and `Machine.plist` | Local `.vintelmac` URL with a readable dictionary | Choose a package, unavailable Mac, or invalid configuration |
| `FormatVersion`, `Identifier`, `Guest` | Version 1, UUID string and member of `VIMSupportedGuests()` | Invalid or unsupported configuration |
| Package stem and optional `Name` | Strings of length 1–128 with some non-whitespace content | Invalid or unsupported configuration |
| `BootMediaKind` | Optional `legacy-opencore-iso` or `efi-disk` | Unsupported boot media |
| `Disk`, `Firmware`, `NVRAM`, `BootMedia` | Nonempty relative string resolving to a regular file inside the package. Windows, `seabios` and `ovmf` require only the disk. Otherwise `application` requires disk and NVRAM. External disks require an absolute path to a regular file | Invalid path or named file missing or outside package |
| `InstallerMedia`, `InstallerMediaKind`, `InstallState`, `InstallerMediaShared` | Attached media requires `installing` or `patching`. Optional kind accepts `optical` or `disk`. Require a regular file at `Installation/Installer.iso` inside the package, or an absolute regular file for shared media | Unsupported device, invalid installation state, invalid path or missing media |
| `State` | Regular directory | State folder missing or invalid |

The separate rename action stages `RequestedBundleName`. It applies the name length and whitespace checks and rejects a leading dot, slash, colon, line feed or carriage return.
