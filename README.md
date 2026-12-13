# ChimeraVM

Run x86 and x86-64 Windows (`XP`, `Vista`, `7`, `8`, `10`, `11`, `Server`) on Apple Silicon Macs with a native macOS app. ChimeraVM uses its own bundle identifier (`com.aotianneo.chimeravm`) so it can be installed alongside upstream `Virtual Intel Mac.app` while sharing the existing `.vintelmac` VM library.

## Performance at a Glance

![Measured Performance on Apple M5 Pro vs. Core i9-12900K](docs/benchmarks.svg)

## Download the Latest Build

Every push automatically builds the latest macOS Apple Silicon app in GitHub Actions:

1. Open the [**Actions**](https://github.com/AotianNeo/VirtualIntelMacOnAppleSilicon/actions) tab.
2. Click the latest green workflow run.
3. Download **`ChimeraVM-arm64`** under **Artifacts** (contains `ChimeraVM-arm64.zip`, `ChimeraVM-arm64.dmg`, and `SHA256SUMS`).

Tagged releases are also available on the [**Releases**](https://github.com/AotianNeo/VirtualIntelMacOnAppleSilicon/releases) page.

## Troubleshooting & Support

Run into a bug, setup issue, crash, or anything you want customized? **Hand it directly to an AI Agent.**

Point your AI coding agent at this repository, describe what happened (or paste the error/screenshot), and let the agent inspect the codebase, diagnose the issue, apply a fix, or rebuild the app for you.

### Built-in Local Debug Interface (Always On, Owner-Only)

ChimeraVM exposes a minimal, owner-only (`0700`/`0600`) local interface under `~/Library/Caches/com.aotianneo.chimeravm/debug/`:

- **Session discovery**: `sessions/<id>.json` lists each running VM's PID, bundle path, log paths, guest IPs, connected VMware Tools TCLO apps, raw per-VM QGA socket (`qga_socket`), and dedicated secondary QEMU QMP socket (`qmp_socket`, supporting full QMP, HMP register/memory inspection, `input-send-event`, and on-demand `gdbserver`).
- **App NDJSON Unix socket**: `debug.sock` accepts one JSON line per request (`list`, `screenshot` for live Metal/SVGA3D PNG capture, `tclo` for raw VMware Tools TCLO/VIX passthrough, and `launch` with optional `boot_to_firmware` and per-boot `env`).

## License & Attribution

Derived from [`nfzerox/VirtualIntelMacOnAppleSilicon`](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon) under the [MIT License](LICENSE). See also companion fork [`HongyuS/VirtualAeroGlassOnAppleSilicon`](https://github.com/HongyuS/VirtualAeroGlassOnAppleSilicon).
