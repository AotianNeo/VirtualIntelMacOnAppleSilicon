"""Automated Objective-C unit & integration tests for VIMD3DMetalManager.

Compiles a pure-arm64 Objective-C harness directly against
Source/VirtualIntelMac/VIMD3DMetalManager.m
and verifies:
  1. Version gate (>= 4.0b4 / 4.0 GM / 4.0.x / > 4.0 vs < 4.0 and 4.0b1-b3).
  2. Direct Mach-O fat/thin header validation across all 5 required binaries
     (D3DMetal + 4 shader/DXC dylibs), LC_SOURCE_VERSION, and dynamic
     LC_BUILD_VERSION minos checks (using synthetic Mach-O fixtures + real
     installations when present).
  3. In-memory Mach-O header inspection (`inspectMachOHeaderData:relativePath:`).
  4. Direct DMG import AND nested DMG import (outer Game_Porting_Toolkit_*.dmg
     containing inner Evaluation environment for Windows games 4.0b4.dmg) with
     verified zero leftover hdiutil mounts on both success and failure.
  5. Real 4.0b4 and x86_64-only 3.0 detection, validation and framework
     fixtures when installed, plus optional VAG_D3DMETAL_DMG import.
  6. Isolated out-of-process live self-test when real 4.0b4 framework + bridge exist.
"""

from __future__ import annotations

from pathlib import Path
import json
import os
import platform
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile
import time
import unittest

SOURCE = Path(__file__).resolve().parents[1]
APP_SRC = SOURCE / "VirtualIntelMac"
REPO_ROOT = SOURCE.parent

CROSSOVER_4B4 = Path(
    "/Applications/CrossOver Preview.app/Contents/SharedSupport/CrossOver/lib/apple_gptk/external/D3DMetal.framework"
)
CROSSOVER_3X = Path(
    "/Applications/CrossOver Preview.app/Contents/SharedSupport/CrossOver/lib/apple_gptk3/external/D3DMetal.framework"
)
UTM_3X = Path("/Applications/UTM.app/Contents/Frameworks/D3DMetal.framework")
_ENV_D3DMETAL_DMG = (
    os.environ.get("VAG_D3DMETAL_DMG")
    or os.environ.get("VAG_D3DMETAL_TEST_DMG")
    or ""
).strip()
APPLE_4B4_DMG = Path(_ENV_D3DMETAL_DMG).expanduser() if _ENV_D3DMETAL_DMG else None

LIB_CANDIDATES = [
    REPO_ROOT / "build-out/ChimeraVM.app/Contents/Resources/Runtime/lib/libd3dmetal-native.dylib",
    REPO_ROOT / "build-out/gpu-arm64/lib/libd3dmetal-native.dylib",
    SOURCE / "Build/GPU-arm64/lib/libd3dmetal-native.dylib",
]

# Mach-O constants
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
LC_SOURCE_VERSION = 0x2A
LC_BUILD_VERSION = 0x32
PLATFORM_MACOS = 1


def pack_source_version(a: int, b: int = 0, c: int = 0, d: int = 0, e: int = 0) -> int:
    return ((a & 0xFFFFFF) << 40) | ((b & 0x3FF) << 30) | ((c & 0x3FF) << 20) | ((d & 0x3FF) << 10) | (e & 0x3FF)


def pack_os_version(major: int, minor: int = 0, patch: int = 0) -> int:
    return ((major & 0xFFFF) << 16) | ((minor & 0xFF) << 8) | (patch & 0xFF)


def make_thin_macho(
    cputype: int,
    *,
    cpusubtype: int = 0,
    source_ver: tuple[int, ...] = (44, 5),
    minos: tuple[int, int, int] = (27, 0, 0),
    pad_bytes: int = 4096,
) -> bytes:
    cmds = bytearray()
    # LC_SOURCE_VERSION (16 bytes)
    sv_packed = pack_source_version(*source_ver)
    cmds += struct.pack("<IIQ", LC_SOURCE_VERSION, 16, sv_packed)
    # LC_BUILD_VERSION (24 bytes)
    minos_packed = pack_os_version(*minos)
    cmds += struct.pack("<IIIIII", LC_BUILD_VERSION, 24, PLATFORM_MACOS, minos_packed, minos_packed, 0)
    # mach_header_64 (32 bytes)
    hdr = struct.pack("<IIIIIIII", MH_MAGIC_64, cputype, cpusubtype, 6, 2, len(cmds), 0, 0)
    out = bytearray(hdr) + cmds
    if len(out) < pad_bytes:
        out += b"\x00" * (pad_bytes - len(out))
    return bytes(out)


def make_fat_macho(slices: list[tuple[int, int, bytes]]) -> bytes:
    # Align slices to 4096-byte page boundaries
    hdr = bytearray(struct.pack(">II", FAT_MAGIC, len(slices)))
    offset = 4096
    arch_entries = []
    body = bytearray(b"\x00" * (offset - (8 + 20 * len(slices))))
    for cputype, cpusubtype, data in slices:
        arch_entries.append((cputype, cpusubtype, offset, len(data), 12))
        body += data
        rem = len(data) % 4096
        if rem:
            body += b"\x00" * (4096 - rem)
        offset = 8 + 20 * len(slices) + len(body)
    for ct, cst, off, sz, align in arch_entries:
        hdr += struct.pack(">IIIII", ct, cst, off, sz, align)
    return bytes(hdr + body)


def build_synthetic_framework_macho(
    dest_framework: Path,
    *,
    short_version: str | None = "4.0b4",
    bundle_version: str | None = "4.0b4",
    cputype: int = CPU_TYPE_ARM64,
    universal: bool = False,
    source_ver: tuple[int, ...] = (44, 5),
    minos: tuple[int, int, int] = (27, 0, 0),
    base_framework: Path | None = None,
    replace_binaries: dict[str, bytes | Path] | None = None,
    omit_files: set[str] | None = None,
) -> Path:
    replace_binaries = replace_binaries or {}
    omit_files = omit_files or set()
    versions_a = dest_framework / "Versions/A"
    res_dir = versions_a / "Resources"
    res_dir.mkdir(parents=True, exist_ok=True)
    (dest_framework / "Versions/Current").symlink_to("A")
    (dest_framework / "D3DMetal").symlink_to("Versions/Current/D3DMetal")
    (dest_framework / "Resources").symlink_to("Versions/Current/Resources")

    if universal:
        default_bin = make_fat_macho([
            (CPU_TYPE_X86_64, 3, make_thin_macho(CPU_TYPE_X86_64, source_ver=source_ver, minos=minos)),
            (CPU_TYPE_ARM64, 0, make_thin_macho(CPU_TYPE_ARM64, source_ver=source_ver, minos=minos)),
        ])
    else:
        default_bin = make_thin_macho(cputype, source_ver=source_ver, minos=minos)

    rel_bins = [
        "Versions/A/D3DMetal",
        "Versions/A/Resources/libmetalirconverter.dylib",
        "Versions/A/Resources/libdxcompiler.dylib",
        "Versions/A/Resources/libdxilconv.dylib",
        "Versions/A/Resources/libdxccontainer.dylib",
    ]
    for rel in rel_bins:
        name = Path(rel).name
        if name in omit_files or rel in omit_files:
            continue
        p = dest_framework / rel
        binary = replace_binaries.get(name, base_framework / rel if base_framework else default_bin)
        if isinstance(binary, Path):
            # External symlinks would fail ChimeraVM's bundle containment check
            # before reaching the version and architecture gates under test.
            shutil.copyfile(binary, p)
        else:
            p.write_bytes(binary)
        p.chmod(0o755)

    plist_dict = {
        "CFBundleExecutable": "D3DMetal",
        "CFBundleIdentifier": "com.apple.D3DMetal",
        "CFBundleName": "D3DMetal",
        "CFBundlePackageType": "FMWK",
    }
    if short_version is not None:
        plist_dict["CFBundleShortVersionString"] = short_version
    if bundle_version is not None:
        plist_dict["CFBundleVersion"] = bundle_version
    with (res_dir / "Info.plist").open("wb") as f:
        plistlib.dump(plist_dict, f)
    return dest_framework


HARNESS_OBJC = r"""
#import <Foundation/Foundation.h>
#import "VIMD3DMetalManager.h"

static NSDictionary *SerializeValidation(VIMD3DMetalValidationResult *v) {
    return @{
        @"valid": @(v.valid),
        @"frameworkPath": v.frameworkPath ?: @"",
        @"bundleVersion": v.bundleVersion ?: @"",
        @"shortVersion": v.shortVersion ?: @"",
        @"displayVersion": v.displayVersion ?: @"",
        @"bundleIdentifier": v.bundleIdentifier ?: @"",
        @"sourceVersionDecimal": @(v.sourceVersionDecimal),
        @"sourceVersionDisplay": v.sourceVersionDisplay ?: @"",
        @"arm64SliceCount": @(v.arm64SliceCount),
        @"expectedBinaryCount": @(v.expectedBinaryCount),
        @"allARM64Present": @(v.allARM64Present),
        @"x86_64Only": @(v.x86_64Only),
        @"versionSupported": @(v.versionSupported),
        @"sourceVersionSupported": @(v.sourceVersionSupported),
        @"hasMinOS": @(v.hasMinOS),
        @"requiredMinOSString": v.requiredMinOSString ?: @"",
        @"hostOSString": v.hostOSString ?: @"",
        @"hostOSCompatible": @(v.hostOSCompatible),
        @"failureReason": v.failureReason ?: @"",
    };
}

static void EmitJSON(id obj) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    if (data) {
        fwrite(data.bytes, 1, data.length, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "Usage: harness <cmd> [args...]\n");
            return 64;
        }
        NSString *cmd = @(argv[1]);

        if (([cmd isEqualToString:@"--d3dmetal-selftest"] || [cmd isEqualToString:@"--d3dmetal-self-test"]) && (argc == 3 || argc == 4)) {
            NSString *fwPath = @(argv[2]);
            NSString *libPath = argc == 4 ? @(argv[3]) : nil;
            VIMD3DMetalSelfTestResult *res = [VIMD3DMetalManager runInProcessSelfTestForFrameworkAtPath:fwPath libraryPath:libPath];
            NSDictionary *payload = [VIMD3DMetalManager dictionaryForSelfTestResult:res];
            NSData *json = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
            NSString *jsonStr = json ? [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] : @"{}";
            fprintf(stdout, "\nVIM_D3DMETAL_SELFTEST_JSON:%s\n", jsonStr.UTF8String);
            fflush(stdout);
            return res.passed ? 0 : 1;
        }

        if ([cmd isEqualToString:@"check-version"] && argc == 3) {
            BOOL ok = [VIMD3DMetalManager isSupportedVersionString:@(argv[2])];
            EmitJSON(@{@"supported": @(ok)});
            return 0;
        }

        if ([cmd isEqualToString:@"validate"] && (argc == 3 || argc == 6)) {
            NSString *path = @(argv[2]);
            VIMD3DMetalValidationResult *v = nil;
            if (argc == 6) {
                NSOperatingSystemVersion host = {
                    (NSInteger)strtol(argv[3], NULL, 10),
                    (NSInteger)strtol(argv[4], NULL, 10),
                    (NSInteger)strtol(argv[5], NULL, 10),
                };
                v = [VIMD3DMetalManager validateFrameworkAtPath:path hostOSVersion:host];
            } else {
                v = [VIMD3DMetalManager validateFrameworkAtPath:path];
            }
            EmitJSON(SerializeValidation(v));
            return 0;
        }

        if ([cmd isEqualToString:@"detect"]) {
            NSArray<VIMD3DMetalDetectedCandidate *> *cands = [VIMD3DMetalManager detectLocalInstallations];
            NSMutableArray *arr = [NSMutableArray new];
            for (VIMD3DMetalDetectedCandidate *c in cands) {
                [arr addObject:@{
                    @"sourceLabel": c.sourceLabel ?: @"",
                    @"frameworkPath": c.frameworkPath ?: @"",
                    @"validation": SerializeValidation(c.validation),
                }];
            }
            EmitJSON(arr);
            return 0;
        }

        if ([cmd isEqualToString:@"inspect-mem"] && argc == 3) {
            NSData *data = [NSData dataWithContentsOfFile:@(argv[2])];
            VIMD3DMetalBinaryCheck *c = [VIMD3DMetalManager inspectMachOHeaderData:data ?: [NSData data] relativePath:@"Versions/A/D3DMetal"];
            EmitJSON(@{
                @"exists": @(c.exists),
                @"hasARM64": @(c.hasARM64),
                @"hasX86_64": @(c.hasX86_64),
                @"arm64HeaderParsed": @(c.arm64HeaderParsed),
                @"arm64SliceOffset": @(c.arm64SliceOffset),
                @"sourceVersionDecimal": @(c.sourceVersionDecimal),
                @"sourceVersionDisplay": c.sourceVersionDisplay ?: @"",
                @"hasMinOS": @(c.hasMinOS),
                @"minOSString": c.minOSString ?: @"",
            });
            return 0;
        }

        if ([cmd isEqualToString:@"selftest-persistence"] && argc == 3) {
            NSString *fwPath = @(argv[2]);
            [VIMD3DMetalManager clearRecordedSelfTestFailure];
            NSString *before = [VIMD3DMetalManager lastSelfTestFailureForFrameworkAtPath:fwPath];
            VIMD3DMetalSelfTestResult *failRes = [VIMD3DMetalManager runInProcessSelfTestForFrameworkAtPath:fwPath libraryPath:@"/nonexistent/libd3dmetal-native.dylib"];
            [VIMD3DMetalManager recordSelfTestResult:failRes forFrameworkAtPath:fwPath];
            NSString *afterFail = [VIMD3DMetalManager lastSelfTestFailureForFrameworkAtPath:fwPath];
            NSString *otherPath = [VIMD3DMetalManager lastSelfTestFailureForFrameworkAtPath:@"/tmp/other/D3DMetal.framework"];
            [VIMD3DMetalManager clearRecordedSelfTestFailure];
            NSString *afterClear = [VIMD3DMetalManager lastSelfTestFailureForFrameworkAtPath:fwPath];
            EmitJSON(@{
                @"before": before ?: @"",
                @"afterFail": afterFail ?: @"",
                @"otherPath": otherPath ?: @"",
                @"afterClear": afterClear ?: @"",
            });
            return 0;
        }

        if ([cmd isEqualToString:@"import-dmg"] && argc == 4) {
            NSURL *dmgURL = [NSURL fileURLWithPath:@(argv[2])];
            NSURL *destDir = [NSURL fileURLWithPath:@(argv[3]) isDirectory:YES];
            NSError *err = nil;
            VIMD3DMetalValidationResult *v = [VIMD3DMetalManager importFrameworkFromDMGAtURL:dmgURL toDirectoryURL:destDir error:&err];
            if (v) {
                EmitJSON(@{@"ok": @YES, @"validation": SerializeValidation(v)});
            } else {
                EmitJSON(@{@"ok": @NO, @"error": err.localizedDescription ?: @"unknown error"});
            }
            return 0;
        }

        if ([cmd isEqualToString:@"remove-managed"] && argc == 3) {
            NSURL *runtimeDir = [NSURL fileURLWithPath:@(argv[2]) isDirectory:YES];
            NSError *err = nil;
            BOOL ok = [VIMD3DMetalManager removeManagedCopyInDirectory:runtimeDir clearDefaults:NO error:&err];
            EmitJSON(@{@"ok": @(ok), @"error": err.localizedDescription ?: @""});
            return 0;
        }

        if ([cmd isEqualToString:@"isolated-selftest"] && argc == 5) {
            NSString *fwPath = @(argv[2]);
            NSString *libPath = @(argv[3]);
            NSString *helperPath = @(argv[4]);
            VIMD3DMetalSelfTestResult *res = [VIMD3DMetalManager runIsolatedSelfTestForFrameworkAtPath:fwPath
                                                                                           libraryPath:libPath
                                                                                  helperExecutablePath:helperPath];
            EmitJSON([VIMD3DMetalManager dictionaryForSelfTestResult:res]);
            return 0;
        }

        fprintf(stderr, "Unknown command: %s\n", cmd.UTF8String);
        return 64;
    }
}
"""


def hdiutil_attached_images() -> set[str]:
    proc = subprocess.run(["hdiutil", "info", "-plist"], capture_output=True, check=True)
    info = plistlib.loads(proc.stdout)
    return {img.get("image-path", "") for img in info.get("images", [])}


def create_readonly_dmg(src_folder: Path, out_dmg: Path, volname: str) -> None:
    subprocess.run(
        [
            "hdiutil",
            "create",
            "-quiet",
            "-srcfolder",
            str(src_folder),
            "-volname",
            volname,
            "-format",
            "UDZO",
            "-ov",
            str(out_dmg),
        ],
        check=True,
        timeout=60,
    )


@unittest.skipUnless(platform.system() == "Darwin" and platform.machine() == "arm64", "requires Apple Silicon macOS")
class D3DMetalManagerTests(unittest.TestCase):
    _tmpdir: tempfile.TemporaryDirectory
    _harness: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="chimera-d3dmetal-tests-")
        tmp = Path(cls._tmpdir.name)
        harness_src = tmp / "harness.m"
        harness_src.write_text(HARNESS_OBJC)
        cls._harness = tmp / "d3dmetal-manager-test"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-arch",
                "arm64",
                "-fobjc-arc",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-unused-parameter",
                "-mmacosx-version-min=11.0",
                "-I",
                str(APP_SRC),
                str(harness_src),
                str(APP_SRC / "VIMD3DMetalManager.m"),
                "-framework",
                "Foundation",
                "-framework",
                "Cocoa",
                "-framework",
                "Metal",
                "-o",
                str(cls._harness),
            ],
            check=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def run_harness(self, *args: str) -> object:
        proc = subprocess.run([str(self._harness), *args], capture_output=True, text=True, check=True, timeout=120)
        return json.loads(proc.stdout)

    def test_version_string_gate(self) -> None:
        rejected = [
            "", "invalid", "1.1", "2.1", "3.0", "3.1", "3.9.9",
            "4.0a1", "4.0alpha2", "4.0dp1", "4.0b0", "4.0b1", "4.0b2", "4.0b3",
            "4.0 beta 3", "4.0-beta.3", "4.0beta3",
        ]
        accepted = [
            "4.0b4", "4.0b5", "4.0b10", "4.0 beta 4", "4.0-beta.4",
            "4.0", "4.0.0", "4.0.1", "4.1", "4.1b1", "4.0rc1", "4.0gm", "5.0", "5.0b1",
        ]
        for ver in rejected:
            self.assertFalse(self.run_harness("check-version", ver)["supported"], f"Expected {ver!r} REJECTED")
        for ver in accepted:
            self.assertTrue(self.run_harness("check-version", ver)["supported"], f"Expected {ver!r} ACCEPTED")

    def test_macho_validation_and_minos_gates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chimera-d3dm-macho-") as td:
            root = Path(td)

            # 1. Valid thin arm64 4.0b4
            fw_ok = build_synthetic_framework_macho(root / "ok/D3DMetal.framework")
            res = self.run_harness("validate", str(fw_ok), "27", "2", "0")
            self.assertTrue(res["valid"], f"Expected ACCEPTED: {res}")
            self.assertEqual(res["arm64SliceCount"], 5)
            self.assertEqual(res["sourceVersionDecimal"], 44005000000000)
            self.assertEqual(res["requiredMinOSString"], "27.0")

            # 2. Valid universal fat (x86_64 + arm64) 4.0 GM
            fw_fat = build_synthetic_framework_macho(root / "fat/D3DMetal.framework", short_version="4.0", bundle_version="4.0", universal=True)
            res_fat = self.run_harness("validate", str(fw_fat), "27", "0", "0")
            self.assertTrue(res_fat["valid"], f"Expected fat 4.0 GM ACCEPTED: {res_fat}")
            self.assertEqual(res_fat["arm64SliceCount"], 5)

            # 3. Dynamic minos rejects macOS 15.4
            res_old_os = self.run_harness("validate", str(fw_ok), "15", "4", "0")
            self.assertFalse(res_old_os["valid"])
            self.assertFalse(res_old_os["hostOSCompatible"])
            self.assertIn("27.0", res_old_os["failureReason"])

            # 4. x86_64-only 3.0 rejected
            fw_x86 = build_synthetic_framework_macho(
                root / "x86/D3DMetal.framework",
                short_version="3.0",
                bundle_version="3.0",
                cputype=CPU_TYPE_X86_64,
                source_ver=(32, 47),
                minos=(14, 0, 0),
            )
            res_x86 = self.run_harness("validate", str(fw_x86), "27", "2", "0")
            self.assertFalse(res_x86["valid"])
            self.assertTrue(res_x86["x86_64Only"])
            self.assertIn("x86_64", res_x86["failureReason"])

            # 5. 4.0b3 rejected even with arm64
            fw_b3 = build_synthetic_framework_macho(root / "b3/D3DMetal.framework", short_version="4.0b3", bundle_version="4.0b3")
            self.assertFalse(self.run_harness("validate", str(fw_b3), "27", "2", "0")["valid"])

            # 6. LC_SOURCE_VERSION < 44.5 rejected even if Info.plist says 4.0b4
            fw_oldsrc = build_synthetic_framework_macho(root / "oldsrc/D3DMetal.framework", source_ver=(44, 4))
            res_oldsrc = self.run_harness("validate", str(fw_oldsrc), "27", "2", "0")
            self.assertFalse(res_oldsrc["valid"])
            self.assertFalse(res_oldsrc["sourceVersionSupported"])

            # 7. Partial 4/5 arm64 (one support dylib is x86_64-only) rejected
            fw_partial = build_synthetic_framework_macho(
                root / "partial/D3DMetal.framework",
                replace_binaries={"libdxccontainer.dylib": make_thin_macho(CPU_TYPE_X86_64, source_ver=(32, 47), minos=(14, 0, 0))},
            )
            res_partial = self.run_harness("validate", str(fw_partial), "27", "2", "0")
            self.assertFalse(res_partial["valid"])
            self.assertEqual(res_partial["arm64SliceCount"], 4)
            self.assertIn("4 of 5", res_partial["failureReason"])

            # 8. Missing support dylib rejected
            fw_missing = build_synthetic_framework_macho(root / "missing/D3DMetal.framework", omit_files={"libdxilconv.dylib"})
            res_missing = self.run_harness("validate", str(fw_missing), "27", "2", "0")
            self.assertFalse(res_missing["valid"])
            self.assertIn("libdxilconv.dylib", res_missing["failureReason"])

            # 9. In-memory Mach-O header parser
            mem_res = self.run_harness("inspect-mem", str(fw_fat / "Versions/A/D3DMetal"))
            self.assertTrue(mem_res["hasARM64"])
            self.assertTrue(mem_res["hasX86_64"])
            self.assertEqual(mem_res["sourceVersionDecimal"], 44005000000000)
            self.assertEqual(mem_res["minOSString"], "27.0")

    def test_direct_and_nested_dmg_import_zero_leftover_mounts(self) -> None:
        before_mounts = hdiutil_attached_images()
        with tempfile.TemporaryDirectory(prefix="chimera-d3dm-dmg-") as td:
            root = Path(td)

            # Build inner "Evaluation environment for Windows games 4.0b4.dmg"
            inner_stage = root / "inner-stage"
            build_synthetic_framework_macho(inner_stage / "redist/lib/external/D3DMetal.framework")
            inner_dmg = root / "Evaluation environment for Windows games 4.0b4.dmg"
            create_readonly_dmg(inner_stage, inner_dmg, "EvalEnv4b4")

            # Build outer "Game_Porting_Toolkit_4.0_beta_4.dmg" containing the inner DMG!
            outer_stage = root / "outer-stage"
            outer_stage.mkdir()
            shutil.copy2(inner_dmg, outer_stage / inner_dmg.name)
            (outer_stage / "Read Me.rtf").write_text("Apple GPTK 4.0 beta 4")
            outer_dmg = root / "Game_Porting_Toolkit_4.0_beta_4.dmg"
            create_readonly_dmg(outer_stage, outer_dmg, "GPTK4b4")

            # Test 1: Direct DMG import
            dest_direct = root / "RuntimeDirect"
            res_direct = self.run_harness("import-dmg", str(inner_dmg), str(dest_direct))
            self.assertTrue(res_direct["ok"], f"Direct DMG import failed: {res_direct}")
            self.assertTrue((dest_direct / "D3DMetal.framework/D3DMetal").is_symlink())
            self.assertEqual(res_direct["validation"]["arm64SliceCount"], 5)

            # Test 2: Nested DMG import (outer -> inner -> validate -> copy -> detach inner -> detach outer)
            dest_nested = root / "RuntimeNested"
            res_nested = self.run_harness("import-dmg", str(outer_dmg), str(dest_nested))
            self.assertTrue(res_nested["ok"], f"Nested DMG import failed: {res_nested}")
            self.assertTrue((dest_nested / "D3DMetal.framework/Versions/Current").is_symlink())
            self.assertEqual(res_nested["validation"]["bundleVersion"], "4.0b4")

            # Test 3: Nested INCOMPATIBLE DMG (x86_64 3.0) fails cleanly & leaves zero mounts
            bad_inner_stage = root / "bad-inner-stage"
            build_synthetic_framework_macho(
                bad_inner_stage / "redist/lib/external/D3DMetal.framework",
                short_version="3.0",
                bundle_version="3.0",
                cputype=CPU_TYPE_X86_64,
                source_ver=(32, 47),
                minos=(14, 0, 0),
            )
            bad_inner_dmg = root / "Evaluation environment for Windows games 3.0.dmg"
            create_readonly_dmg(bad_inner_stage, bad_inner_dmg, "EvalEnv30")
            bad_outer_stage = root / "bad-outer-stage"
            bad_outer_stage.mkdir()
            shutil.copy2(bad_inner_dmg, bad_outer_stage / bad_inner_dmg.name)
            bad_outer_dmg = root / "Game_Porting_Toolkit_3.0.dmg"
            create_readonly_dmg(bad_outer_stage, bad_outer_dmg, "GPTK30")

            dest_bad = root / "RuntimeBad"
            res_bad = self.run_harness("import-dmg", str(bad_outer_dmg), str(dest_bad))
            self.assertFalse(res_bad["ok"])
            self.assertIn("x86_64", res_bad["error"])
            self.assertFalse((dest_bad / "D3DMetal.framework").exists())

            # Test 4: Clean remove managed copy
            rm = self.run_harness("remove-managed", str(dest_nested))
            self.assertTrue(rm["ok"])
            self.assertFalse((dest_nested / "D3DMetal.framework").exists())

        after_mounts = hdiutil_attached_images()
        leftover = after_mounts - before_mounts
        self.assertEqual(leftover, set(), f"Leftover hdiutil mounts: {leftover}")

    def test_security_symlink_containment_and_dmg_escape_rejection(self) -> None:
        before_mounts = hdiutil_attached_images()
        with tempfile.TemporaryDirectory(prefix="chimera-d3dm-symsec-") as td:
            root = Path(td)

            # 1. Direct escaping symlink inside framework
            fw_esc = build_synthetic_framework_macho(root / "esc/D3DMetal.framework")
            (fw_esc / "Versions/A/escape").symlink_to("../../../../../etc/hosts")
            res_esc = self.run_harness("validate", str(fw_esc), "27", "2", "0")
            self.assertFalse(res_esc["valid"], f"Escaping symlink must fail: {res_esc}")

            # 2. Chained symlink escaping root (including intermediate symlink/.. POSIX bypass — P0-R1)
            fw_chain = build_synthetic_framework_macho(root / "chain/D3DMetal.framework")
            (fw_chain / "Versions/A/hop1").symlink_to("..")
            (fw_chain / "Versions/A/hop2").symlink_to("hop1/../../../etc/hosts")
            res_chain = self.run_harness("validate", str(fw_chain), "27", "2", "0")
            self.assertFalse(res_chain["valid"], f"Chained escaping symlink must fail: {res_chain}")

            fw_inter = build_synthetic_framework_macho(root / "inter/D3DMetal.framework")
            (fw_inter / "Versions/A/hop1").symlink_to("../..")
            (fw_inter / "Versions/A/hop2").symlink_to("hop1/../..")
            res_inter = self.run_harness("validate", str(fw_inter), "27", "2", "0")
            self.assertFalse(res_inter["valid"], f"Intermediate symlink/.. escape must fail: {res_inter}")

            # 3. Dangling symlink inside framework
            fw_dang = build_synthetic_framework_macho(root / "dang/D3DMetal.framework")
            (fw_dang / "Versions/A/dangling").symlink_to("does-not-exist")
            res_dang = self.run_harness("validate", str(fw_dang), "27", "2", "0")
            self.assertFalse(res_dang["valid"], f"Dangling symlink must fail: {res_dang}")

            # 4. Symlink loop inside framework
            fw_loop = build_synthetic_framework_macho(root / "loop/D3DMetal.framework")
            (fw_loop / "Versions/A/a").symlink_to("b")
            (fw_loop / "Versions/A/b").symlink_to("a")
            res_loop = self.run_harness("validate", str(fw_loop), "27", "2", "0")
            self.assertFalse(res_loop["valid"], f"Symlink loop must fail: {res_loop}")

            # 5. DMG containing a symlink pointing to an external framework outside the DMG
            ext_fw = build_synthetic_framework_macho(root / "external/D3DMetal.framework")
            evil_dmg_stage = root / "evil-dmg-stage"
            (evil_dmg_stage / "redist/lib/external").mkdir(parents=True)
            (evil_dmg_stage / "redist/lib/external/D3DMetal.framework").symlink_to(ext_fw)
            evil_dmg = root / "EvilSymlink.dmg"
            create_readonly_dmg(evil_dmg_stage, evil_dmg, "EvilSym")

            res_dmg = self.run_harness("import-dmg", str(evil_dmg), str(root / "RuntimeEvil"))
            self.assertFalse(res_dmg["ok"], f"DMG symlink escape must fail: {res_dmg}")
            self.assertFalse((root / "RuntimeEvil/D3DMetal.framework").exists())

        after_mounts = hdiutil_attached_images()
        self.assertEqual(after_mounts - before_mounts, set())

    def test_preexisting_dmg_mount_preserved_and_broken_dest_symlink_replaced(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chimera-d3dm-premount-") as td:
            root = Path(td)
            stage = root / "stage"
            build_synthetic_framework_macho(stage / "redist/lib/external/D3DMetal.framework")
            dmg = root / "PreMounted.dmg"
            create_readonly_dmg(stage, dmg, "PreMount4b4")

            # Pre-attach the DMG externally
            attach_proc = subprocess.run(
                ["hdiutil", "attach", "-readonly", "-nobrowse", "-noverify", "-noautoopen", "-plist", str(dmg)],
                capture_output=True,
                check=True,
            )
            plist = plistlib.loads(attach_proc.stdout)
            pre_dev = next(
                e["dev-entry"] for e in plist["system-entities"] if e.get("dev-entry", "").startswith("/dev/disk")
            )
            m_dev = re.match(r"^(/dev/disk\d+)", pre_dev)
            assert m_dev is not None
            whole_dev = m_dev.group(1)
            try:
                # Place a broken symlink at destination to also verify P2-2 replacement
                dest = root / "Runtime"
                dest.mkdir()
                (dest / "D3DMetal.framework").symlink_to("/nonexistent/broken/target")

                res = self.run_harness("import-dmg", str(dmg), str(dest))
                self.assertTrue(res["ok"], f"Import over broken symlink & pre-mounted DMG failed: {res}")
                self.assertTrue((dest / "D3DMetal.framework").is_dir())
                self.assertFalse((dest / "D3DMetal.framework").is_symlink())

                # Verify our pre-existing mount was NOT detached by importFrameworkFromDMGAtURL:
                info_proc = subprocess.run(["hdiutil", "info", "-plist"], capture_output=True, check=True)
                still_attached = any(
                    e.get("dev-entry", "").startswith(whole_dev)
                    for img in plistlib.loads(info_proc.stdout).get("images", [])
                    for e in img.get("system-entities", [])
                )
                self.assertTrue(still_attached, "Pre-existing DMG mount was unexpectedly detached!")
            finally:
                subprocess.run(["hdiutil", "detach", "-force", "-quiet", whole_dev], check=False)

    def test_macho_load_command_overflow_and_fat_unparsed_arm64_and_selftest_persistence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chimera-d3dm-edge-") as td:
            root = Path(td)

            # 1. Malformed Mach-O with cmdsize=0xFFFFFFF0 (uint32 overflow regression - P1-9)
            bad_cmd = struct.pack("<II", 0x1, 0xFFFFFFF0) + b"\x00" * 16
            bad_hdr = struct.pack("<IIIIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 0, 6, 2, len(bad_cmd), 0, 0)
            bad_path = root / "overflow.macho"
            bad_path.write_bytes(bad_hdr + bad_cmd)
            res_ov = self.run_harness("inspect-mem", str(bad_path))
            self.assertTrue(res_ov["hasARM64"])
            self.assertEqual(res_ov["sourceVersionDecimal"], 0)

            # 2. Universal Fat Mach-O where x86_64 (source 32.47) precedes arm64 slice beyond 64 KiB buffer (P2-1)
            x86_slice = make_thin_macho(CPU_TYPE_X86_64, source_ver=(32, 47), minos=(14, 0, 0), pad_bytes=70000)
            arm_slice = make_thin_macho(CPU_TYPE_ARM64, source_ver=(44, 5), minos=(27, 0, 0), pad_bytes=4096)
            fat_bytes = make_fat_macho([(CPU_TYPE_X86_64, 3, x86_slice), (CPU_TYPE_ARM64, 0, arm_slice)])
            trunc_path = root / "trunc-fat.macho"
            trunc_path.write_bytes(fat_bytes[:65536])
            res_trunc = self.run_harness("inspect-mem", str(trunc_path))
            self.assertTrue(res_trunc["hasARM64"])
            self.assertTrue(res_trunc["hasX86_64"])
            self.assertFalse(res_trunc["arm64HeaderParsed"])
            self.assertEqual(res_trunc["sourceVersionDecimal"], 0, "Must NOT inherit x86_64 sourceVersion for unparsed arm64 slice")
            self.assertGreaterEqual(res_trunc["arm64SliceOffset"], 65536)

            # 3. Self-test failure persistence round-trip (P2-4)
            fw_ok = build_synthetic_framework_macho(root / "ok/D3DMetal.framework")
            pers = self.run_harness("selftest-persistence", str(fw_ok))
            self.assertEqual(pers["before"], "")
            self.assertTrue(len(pers["afterFail"]) > 0)
            self.assertEqual(pers["otherPath"], "")
            self.assertEqual(pers["afterClear"], "")

    @unittest.skipUnless(CROSSOVER_4B4.is_dir(), "CrossOver Preview 4.0b4 D3DMetal.framework not installed")
    def test_real_crossover_4b4_accepted_and_minos_gate(self) -> None:
        res = self.run_harness("validate", str(CROSSOVER_4B4))
        self.assertTrue(res["valid"], f"Expected 4.0b4 ACCEPTED, got: {res}")
        self.assertTrue(res["allARM64Present"])
        self.assertEqual(res["arm64SliceCount"], 5)
        self.assertEqual(res["bundleVersion"], "4.0b4")
        self.assertEqual(res["sourceVersionDecimal"], 44005000000000)
        self.assertTrue(res["hasMinOS"])
        self.assertEqual(res["requiredMinOSString"], "27.0")
        self.assertTrue(res["hostOSCompatible"])

        # Dynamic LC_BUILD_VERSION minos gate must reject older host macOS (e.g. 15.4.0)
        old_host = self.run_harness("validate", str(CROSSOVER_4B4), "15", "4", "0")
        self.assertFalse(old_host["valid"])
        self.assertFalse(old_host["hostOSCompatible"])
        self.assertIn("27.0", old_host["failureReason"])

        # Exact minos match (27.0.0) must be accepted
        exact_host = self.run_harness("validate", str(CROSSOVER_4B4), "27", "0", "0")
        self.assertTrue(exact_host["valid"])
        self.assertTrue(exact_host["hostOSCompatible"])

    @unittest.skipUnless(UTM_3X.is_dir() or CROSSOVER_3X.is_dir(), "No local 3.0 x86_64 D3DMetal.framework present")
    def test_real_3x_x86_only_rejected(self) -> None:
        for path in (UTM_3X, CROSSOVER_3X):
            if not path.is_dir():
                continue
            res = self.run_harness("validate", str(path))
            self.assertFalse(res["valid"], f"Expected 3.0 x86_64 at {path} REJECTED")
            self.assertEqual(res["arm64SliceCount"], 0)
            self.assertTrue(res["x86_64Only"])
            self.assertFalse(res["versionSupported"])
            self.assertEqual(res["sourceVersionDecimal"], 32047000000000)
            self.assertIn("x86_64", res["failureReason"])
            self.assertIn("3.0", res["failureReason"])

    @unittest.skipUnless(CROSSOVER_4B4.is_dir(), "Requires 4.0b4 binaries for synthetic Mach-O fixtures")
    def test_synthetic_versions_and_structural_gates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vag-d3dm-synth-") as td:
            root = Path(td)

            # 4.0b3 must be rejected even with real ARM64 binaries
            b3 = build_synthetic_framework_macho(root / "b3/D3DMetal.framework", base_framework=CROSSOVER_4B4, short_version="4.0b3", bundle_version="4.0b3")
            res_b3 = self.run_harness("validate", str(b3))
            self.assertFalse(res_b3["valid"])
            self.assertFalse(res_b3["versionSupported"])
            self.assertIn("4.0b3", res_b3["failureReason"])

            # 4.0 GM, 4.0.1, 4.1 must be accepted
            for ver in ("4.0", "4.0.1", "4.1"):
                fw = build_synthetic_framework_macho(root / f"v_{ver}/D3DMetal.framework", base_framework=CROSSOVER_4B4, short_version=ver, bundle_version=ver)
                res = self.run_harness("validate", str(fw))
                self.assertTrue(res["valid"], f"Expected synthetic {ver} ACCEPTED, got: {res}")

            # Missing one support dylib must be rejected
            missing = build_synthetic_framework_macho(root / "missing/D3DMetal.framework", base_framework=CROSSOVER_4B4, omit_files={"libdxilconv.dylib"})
            res_missing = self.run_harness("validate", str(missing))
            self.assertFalse(res_missing["valid"])
            self.assertEqual(res_missing["arm64SliceCount"], 4)
            self.assertIn("libdxilconv.dylib", res_missing["failureReason"])

            # Swapping one dylib to an x86_64-only 3.0 dylib must be rejected (4/5 arm64)
            x86_source = CROSSOVER_3X if CROSSOVER_3X.is_dir() else (UTM_3X if UTM_3X.is_dir() else None)
            if x86_source is not None:
                partial = build_synthetic_framework_macho(
                    root / "partial/D3DMetal.framework",
                    base_framework=CROSSOVER_4B4,
                    replace_binaries={"libdxccontainer.dylib": x86_source / "Versions/A/Resources/libdxccontainer.dylib"},
                )
                res_partial = self.run_harness("validate", str(partial))
                self.assertFalse(res_partial["valid"])
                self.assertFalse(res_partial["allARM64Present"])
                self.assertEqual(res_partial["arm64SliceCount"], 4)
                self.assertIn("4 of 5", res_partial["failureReason"])

    @unittest.skipUnless(CROSSOVER_4B4.is_dir(), "Requires local D3DMetal installations for auto-detect")
    def test_auto_detect_flags_valid_and_incompatible(self) -> None:
        detected = self.run_harness("detect")
        valid_paths = [c["frameworkPath"] for c in detected if c["validation"]["valid"]]
        invalid_paths = [c["frameworkPath"] for c in detected if not c["validation"]["valid"]]
        self.assertIn(str(CROSSOVER_4B4), valid_paths)
        if UTM_3X.is_dir():
            self.assertIn(str(UTM_3X), invalid_paths)
        if CROSSOVER_3X.is_dir():
            self.assertIn(str(CROSSOVER_3X), invalid_paths)

    @unittest.skipUnless(
        APPLE_4B4_DMG is not None and APPLE_4B4_DMG.is_file(),
        "Set VAG_D3DMETAL_DMG to a local Apple D3DMetal 4.0b4+ DMG to run DMG import test",
    )
    def test_dmg_readonly_import_and_zero_leftover_mounts(self) -> None:
        assert APPLE_4B4_DMG is not None
        before_mounts = hdiutil_attached_images()
        with tempfile.TemporaryDirectory(prefix="vag-d3dm-dmg-import-") as td:
            dest_dir = Path(td) / "Runtime"
            res = self.run_harness("import-dmg", str(APPLE_4B4_DMG), str(dest_dir))
            self.assertTrue(res["ok"], f"DMG import failed: {res}")
            val = res["validation"]
            self.assertTrue(val["valid"])
            self.assertEqual(val["arm64SliceCount"], 5)
            self.assertEqual(val["bundleVersion"], "4.0b4")
            self.assertEqual(val["requiredMinOSString"], "27.0")

            imported_fw = dest_dir / "D3DMetal.framework"
            self.assertTrue(imported_fw.is_dir())
            self.assertTrue((imported_fw / "D3DMetal").is_symlink())
            self.assertTrue((imported_fw / "Resources").is_symlink())
            self.assertTrue((imported_fw / "Versions/Current").is_symlink())

            recheck = self.run_harness("validate", str(imported_fw))
            self.assertTrue(recheck["valid"])

            # Remove managed copy cleanly
            rm = self.run_harness("remove-managed", str(dest_dir))
            self.assertTrue(rm["ok"])
            self.assertFalse(imported_fw.exists())

            # Bogus DMG fails cleanly without leaving mounts
            bogus = Path(td) / "not-a-dmg.dmg"
            bogus.write_bytes(b"not a real dmg")
            bad_res = self.run_harness("import-dmg", str(bogus), str(dest_dir))
            self.assertFalse(bad_res["ok"])
            self.assertTrue(len(bad_res["error"]) > 0)

        after_mounts = hdiutil_attached_images()
        leftover = after_mounts - before_mounts
        self.assertEqual(leftover, set(), f"Leftover hdiutil mounts after DMG import: {leftover}")

    @unittest.skipUnless(CROSSOVER_4B4.is_dir(), "Requires 4.0b4 framework for live self-test")
    def test_isolated_self_test_live(self) -> None:
        lib_path = next((p for p in LIB_CANDIDATES if p.is_file()), None)
        if lib_path is None:
            self.skipTest("libd3dmetal-native.dylib not built yet")

        res = self.run_harness("isolated-selftest", str(CROSSOVER_4B4), str(lib_path), str(self._harness))
        self.assertTrue(res["passed"], f"Live isolated self-test failed: {res}")
        self.assertEqual(res["abiVersion"], 1)
        self.assertEqual(res["frameworkVersion"], "4.0b4")
        self.assertTrue(len(res.get("gpuName", "")) > 0)
        self.assertIn("Apple", res.get("gpuName", ""))
        self.assertIn(res.get("featureLevel"), ("11.1", "11.0"))

        # Incompatible 3.0 copy must fail cleanly without crashing
        if UTM_3X.is_dir():
            bad = self.run_harness("isolated-selftest", str(UTM_3X), str(lib_path), str(self._harness))
            self.assertFalse(bad["passed"])
            self.assertIn("x86_64", bad.get("errorMessage", ""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
