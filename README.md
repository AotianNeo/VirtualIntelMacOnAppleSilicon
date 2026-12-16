# ChimeraVM

Run x86 and x86-64 Windows (`XP`, `Vista`, `7`, `8`, `10`, `11`, `Server`) on Apple Silicon Macs with a native macOS app. ChimeraVM uses its own bundle identifier (`com.aotianneo.chimeravm`) so it can be installed alongside upstream `Virtual Intel Mac.app` while sharing the existing `.vintelmac` VM library.

## Performance at a Glance

![ChimeraVM Geekbench 7 Benchmarks vs. Intel Core i9-12900K and Native Apple M5 Pro](docs/benchmarks.svg)

## Download the Latest Build

Every push automatically builds the latest macOS Apple Silicon app in GitHub Actions:

1. Open the [**Actions**](https://github.com/AotianNeo/VirtualIntelMacOnAppleSilicon/actions) tab.
2. Click the latest green workflow run.
3. Download **`ChimeraVM-arm64`** under **Artifacts** (contains `ChimeraVM-arm64.zip`, `ChimeraVM-arm64.dmg`, and `SHA256SUMS`).

Tagged releases are also available on the [**Releases**](https://github.com/AotianNeo/VirtualIntelMacOnAppleSilicon/releases) page.

## Troubleshooting & Support

This is a toy project. We strongly recommend using it together with an AI Agent backed by a frontier model (such as **Gemini 4 Neon**). ChimeraVM already includes built-in local debug ports designed specifically for AI Agents — if you hit a bug, crash, or setup issue, simply point your AI coding agent at this repository and let it inspect, diagnose, fix, or rebuild the app for you.

## License & Attribution

Derived from [`nfzerox/VirtualIntelMacOnAppleSilicon`](https://github.com/nfzerox/VirtualIntelMacOnAppleSilicon) under the [MIT License](LICENSE). See also companion fork [`HongyuS/VirtualAeroGlassOnAppleSilicon`](https://github.com/HongyuS/VirtualAeroGlassOnAppleSilicon).
