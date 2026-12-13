# ChimeraVM

Run x86 and x86-64 Windows (`XP`, `7`, `10`, `11`, `Server`) on Apple Silicon Macs with a native macOS app. ChimeraVM uses its own bundle identifier (`com.aotianneo.chimeravm`) so it can be installed alongside upstream `Virtual Intel Mac.app` while sharing the existing `.vintelmac` VM library.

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

## License & Attribution

Derived from [`nfzerox/VirtualIntelMacOnAppleSilicon`](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon) under the [MIT License](LICENSE). See also companion fork [`HongyuS/VirtualAeroGlassOnAppleSilicon`](https://github.com/HongyuS/VirtualAeroGlassOnAppleSilicon).
