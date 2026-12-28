// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Engine",
    platforms: [.macOS(.v11)],
    products: [
        .library(name: "Engine", type: .static, targets: ["Engine"]),
        .executable(name: "engine-run", targets: ["engine-run"]),
    ],
    targets: [
        // SwiftPM discovers the resident x87 emitter, reciprocal/GFNI tables,
        // bundled decoders and generated monitor_blob.c in Sources/CEngine.
        .target(name: "CEngine",
            cSettings: [
                .headerSearchPath("third_party/zydis"),
                .headerSearchPath("third_party/box64"),
                .unsafeFlags([
                    "-march=armv8.5-a+crc", "-target", "arm64-apple-macosx11.0"
                ]),
            ]
        ),
        .target(
            name: "Engine", dependencies: ["CEngine"],
            linkerSettings: [.linkedFramework("Hypervisor"), .linkedFramework("AudioToolbox")]),
        .executableTarget(name: "engine-run", dependencies: ["Engine", "CEngine"]),
    ]
)
