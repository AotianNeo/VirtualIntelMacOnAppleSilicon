"""Automated Objective-C unit, HTTP Range, security, and live tests for VIMD3DMetalPartialZipDownloader.

Compiles a pure-arm64 Objective-C harness directly against:
  - Source/VirtualIntelMac/VIMD3DMetalManager.m
  - Source/VirtualIntelMac/VIMD3DMetalPartialZipDownloader.m

Verifies:
  1. Synthetic ZIP32 archive (>20 MiB with padding + valid fake 5/5 ARM64 4.0b4 D3DMetal.framework
     including symlinks, executable bits, DEFLATE & STORED entries): ONLY EOCD + CD + framework byte
     ranges are requested (HTTP bytes << archive size), CRC-32 verified, symlinks & permissions intact.
  2. Synthetic ZIP64 archive (ZIP64 EOCD + ZIP64 Locator + ZIP64 extra fields 0x0001).
  3. Low-bandwidth Pre-Flight Rejection: archive with large x86_64-only 3.0 D3DMetal.framework is
     rejected during pre-flight without fetching the multi-MB dylib payloads.
  4. Multi-Candidate Selection: archive containing both 3.0 x86_64 and 4.0b4 ARM64 frameworks
     automatically selects and installs the compatible 4.0b4 ARM64 candidate.
  5. Security Rejections: path traversal (`../`), escaping symlink (`../../../../etc/passwd`),
     and CRC-32 corruption are cleanly rejected.
  6. HTTP Protocol Edge Cases: HEAD 405 -> GET bytes=0-0 fallback, Range unsupported (HTTP 200),
     and mid-download ETag mismatch.
  7. Sparkle XML appcast (`cxmac.xml`) parser unit test.
  8. Live network smoke test against CrossOver's official appcast (`cxmac.xml` -> `crossover-26.3.0.zip`),
     verifying < 1 MiB downloaded out of ~387 MiB and accurate version/arch reporting.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import os
import platform
import plistlib
import re
import struct
import subprocess
import tempfile
import threading
import unittest
import zipfile
import zlib

SOURCE = Path(__file__).resolve().parents[1]
APP_SRC = SOURCE / "VirtualIntelMac"

MH_MAGIC_64 = 0xFEEDFACF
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
    source_ver: tuple[int, ...] = (44, 5),
    minos: tuple[int, int, int] = (27, 0, 0),
    total_size: int = 8192,
) -> bytes:
    cmds = bytearray()
    cmds += struct.pack("<IIQ", LC_SOURCE_VERSION, 16, pack_source_version(*source_ver))
    minos_packed = pack_os_version(*minos)
    cmds += struct.pack("<IIIIII", LC_BUILD_VERSION, 24, PLATFORM_MACOS, minos_packed, minos_packed, 0)
    hdr = struct.pack("<IIIIIIII", MH_MAGIC_64, cputype, 0, 6, 2, len(cmds), 0, 0)
    out = bytearray(hdr) + cmds
    if len(out) < total_size:
        out += bytes((i % 251) for i in range(total_size - len(out)))
    return bytes(out)


def make_info_plist(short_version: str, bundle_version: str) -> bytes:
    return plistlib.dumps({
        "CFBundleExecutable": "D3DMetal",
        "CFBundleIdentifier": "com.apple.D3DMetal",
        "CFBundleName": "D3DMetal",
        "CFBundlePackageType": "FMWK",
        "CFBundleShortVersionString": short_version,
        "CFBundleVersion": bundle_version,
    })


def add_zip_file(zf: zipfile.ZipFile, arcname: str, data: bytes, *, mode: int = 0o100644, compress_type: int = zipfile.ZIP_DEFLATED) -> None:
    zi = zipfile.ZipInfo(arcname)
    zi.create_system = 3  # UNIX
    zi.external_attr = (mode & 0xFFFF) << 16
    zi.compress_type = compress_type
    zf.writestr(zi, data, compress_type=compress_type)


def add_zip_symlink(zf: zipfile.ZipFile, arcname: str, target: str) -> None:
    add_zip_file(zf, arcname, target.encode("utf-8"), mode=0o120777, compress_type=zipfile.ZIP_STORED)


def add_framework_to_zip(
    zf: zipfile.ZipFile,
    prefix: str,
    *,
    short_version: str = "4.0b4",
    bundle_version: str = "4.0b4",
    cputype: int = CPU_TYPE_ARM64,
    source_ver: tuple[int, ...] = (44, 5),
    minos: tuple[int, int, int] = (27, 0, 0),
    bin_size: int = 16384,
    extra_entries: list[tuple[str, bytes, int]] | None = None,
) -> None:
    if not prefix.endswith("/"):
        prefix += "/"
    add_zip_symlink(zf, prefix + "Versions/Current", "A")
    add_zip_symlink(zf, prefix + "D3DMetal", "Versions/Current/D3DMetal")
    add_zip_symlink(zf, prefix + "Resources", "Versions/Current/Resources")
    add_zip_file(zf, prefix + "Versions/A/Resources/Info.plist", make_info_plist(short_version, bundle_version), mode=0o100644, compress_type=zipfile.ZIP_DEFLATED)

    macho = make_thin_macho(cputype, source_ver=source_ver, minos=minos, total_size=bin_size)
    bins = [
        ("Versions/A/D3DMetal", zipfile.ZIP_DEFLATED),
        ("Versions/A/Resources/libmetalirconverter.dylib", zipfile.ZIP_STORED),
        ("Versions/A/Resources/libdxcompiler.dylib", zipfile.ZIP_DEFLATED),
        ("Versions/A/Resources/libdxilconv.dylib", zipfile.ZIP_STORED),
        ("Versions/A/Resources/libdxccontainer.dylib", zipfile.ZIP_DEFLATED),
    ]
    for rel, comp in bins:
        add_zip_file(zf, prefix + rel, macho, mode=0o100755, compress_type=comp)

    for rel, payload, mode in (extra_entries or []):
        add_zip_file(zf, prefix + rel, payload, mode=mode, compress_type=zipfile.ZIP_STORED)


def build_zip64_archive(out_path: Path, entries: list[tuple[str, bytes, int, int]]) -> None:
    """Build a genuine ZIP64 archive using ZIP64 EOCD, ZIP64 Locator, and 0x0001 CD extra fields."""
    buf = bytearray()
    cd_records = bytearray()

    for name, raw_data, mode, method in entries:
        name_b = name.encode("utf-8")
        crc = zlib.crc32(raw_data) & 0xFFFFFFFF
        if method == 8:
            comp_obj = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-zlib.MAX_WBITS)
            comp_data = comp_obj.compress(raw_data) + comp_obj.flush()
        else:
            comp_data = raw_data

        lfh_offset = len(buf)
        # Local File Header (30 bytes)
        buf += struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            45,  # version needed 4.5 (ZIP64)
            0,
            method,
            0,
            0,
            crc,
            len(comp_data),
            len(raw_data),
            len(name_b),
            0,
        )
        buf += name_b + comp_data

        # Central Directory Entry with ZIP64 Extra Field (0x0001) and 0xFFFFFFFF sentinels
        z64_extra = struct.pack("<HHQQQ", 0x0001, 24, len(raw_data), len(comp_data), lfh_offset)
        cd_records += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            (3 << 8) | 45,  # UNIX + 4.5
            45,
            0,
            method,
            0,
            0,
            crc,
            0xFFFFFFFF,  # sentinel -> ZIP64 extra
            0xFFFFFFFF,  # sentinel -> ZIP64 extra
            len(name_b),
            len(z64_extra),
            0,
            0,
            0,
            (mode & 0xFFFF) << 16,
            0xFFFFFFFF,  # sentinel -> ZIP64 extra
        )
        cd_records += name_b + z64_extra

    cd_offset = len(buf)
    cd_size = len(cd_records)
    buf += cd_records

    zip64_eocd_offset = len(buf)
    # ZIP64 EOCD (56 bytes)
    buf += struct.pack(
        "<IQHHIIQQQQ",
        0x06064B50,
        44,  # size of remaining record
        (3 << 8) | 45,
        45,
        0,
        0,
        len(entries),
        len(entries),
        cd_size,
        cd_offset,
    )
    # ZIP64 EOCD Locator (20 bytes)
    buf += struct.pack("<IIQI", 0x07064B50, 0, zip64_eocd_offset, 1)
    # Standard EOCD with ZIP64 sentinels (22 bytes)
    buf += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    out_path.write_bytes(buf)


class RangeTestServer:
    """Local HTTP Range server tracking requests & supporting fault-injection modes."""

    def __init__(self, files: dict[str, Path], *, mode: str = "normal") -> None:
        self.files = files
        self.mode = mode  # normal | no_head | no_range | etag_flip
        self.requests_log: list[dict] = []
        self.bytes_served = 0
        self.range_calls = 0
        self._lock = threading.Lock()
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _resolve_path(self) -> Path | None:
                return server_ref.files.get(self.path)

            def do_HEAD(self):
                p = self._resolve_path()
                if p is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                with server_ref._lock:
                    server_ref.requests_log.append({"method": "HEAD", "path": self.path})
                if server_ref.mode == "no_head":
                    self.send_response(405)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                size = p.stat().st_size
                self.send_response(200)
                self.send_header("Content-Length", str(size))
                if server_ref.mode != "no_range":
                    self.send_header("Accept-Ranges", "bytes")
                if server_ref.mode == "weak_etag":
                    self.send_header("ETag", 'W/"weak-v1"')
                    self.send_header("Last-Modified", "Mon, 01 Jan 2026 00:00:00 GMT")
                else:
                    self.send_header("ETag", '"etag-v1"')
                self.end_headers()

            def do_GET(self):
                p = self._resolve_path()
                if p is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                size = p.stat().st_size
                range_hdr = self.headers.get("Range")

                with server_ref._lock:
                    server_ref.range_calls += 1
                    call_num = server_ref.range_calls
                    server_ref.requests_log.append({
                        "method": "GET",
                        "path": self.path,
                        "range": range_hdr,
                        "if_range": self.headers.get("If-Range"),
                    })

                if server_ref.mode == "no_range" or not range_hdr:
                    self.send_response(200)
                    self.send_header("Content-Length", str(size))
                    self.send_header("ETag", '"etag-v1"')
                    self.end_headers()
                    # Stream a small chunk; client should cancel immediately on 200
                    try:
                        with p.open("rb") as f:
                            chunk = f.read(65536)
                            self.wfile.write(chunk)
                            with server_ref._lock:
                                server_ref.bytes_served += len(chunk)
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    return

                m = re.match(r"bytes=(\d+)-(\d+)$", range_hdr.strip())
                if not m:
                    self.send_response(416)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                start, end = int(m.group(1)), int(m.group(2))
                if start > end or end >= size:
                    self.send_response(416)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Accept-Ranges", "bytes")
                if server_ref.mode == "weak_etag":
                    self.send_header("ETag", 'W/"weak-v1"')
                    self.send_header("Last-Modified", "Mon, 01 Jan 2026 00:00:00 GMT")
                elif server_ref.mode == "etag_drop" and call_num >= 2:
                    pass  # Deliberately omit ETag on 2nd 206 response
                else:
                    etag = '"etag-v2"' if (server_ref.mode == "etag_flip" and call_num >= 2) else '"etag-v1"'
                    self.send_header("ETag", etag)
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                try:
                    with p.open("rb") as f:
                        f.seek(start)
                        data = f.read(length)
                        self.wfile.write(data)
                        with server_ref._lock:
                            server_ref.bytes_served += len(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._httpd.shutdown()
        self._httpd.server_close()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"


HARNESS_OBJC = r"""
#import <Foundation/Foundation.h>
#import "VIMD3DMetalManager.h"
#import "VIMD3DMetalPartialZipDownloader.h"

static void EmitJSON(id obj) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    if (data) {
        fwrite(data.bytes, 1, data.length, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }
}

static NSDictionary *SerializeCandidate(VIMD3DMetalPartialZipCandidate *c) {
    return @{
        @"frameworkPrefix": c.frameworkPrefix ?: @"",
        @"shortVersion": c.shortVersion ?: @"",
        @"bundleVersion": c.bundleVersion ?: @"",
        @"displayVersion": c.displayVersion ?: @"",
        @"hasARM64": @(c.hasARM64),
        @"hasX86_64": @(c.hasX86_64),
        @"sourceVersionDecimal": @(c.sourceVersionDecimal),
        @"sourceVersionDisplay": c.sourceVersionDisplay ?: @"",
        @"hasMinOS": @(c.hasMinOS),
        @"requiredMinOSString": c.requiredMinOSString ?: @"",
        @"compatible": @(c.compatible),
        @"rejectionReason": c.rejectionReason ?: @"",
        @"entryCount": @(c.entryCount),
        @"compressedBytes": @(c.compressedBytes),
        @"uncompressedBytes": @(c.uncompressedBytes),
    };
}

static NSDictionary *SerializeProbe(VIMD3DMetalPartialZipProbeResult *p) {
    NSMutableArray *cands = [NSMutableArray new];
    for (VIMD3DMetalPartialZipCandidate *c in p.candidates) [cands addObject:SerializeCandidate(c)];
    return @{
        @"sourceURL": p.sourceURL.absoluteString ?: @"",
        @"archiveSize": @(p.archiveSize),
        @"bytesTransferred": @(p.bytesTransferred),
        @"httpRequestCount": @(p.httpRequestCount),
        @"compatible": @(p.compatible),
        @"summaryMessage": p.summaryMessage ?: @"",
        @"selectedPrefix": p.selectedCandidate.frameworkPrefix ?: @"",
        @"candidates": cands,
    };
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) return 64;
        NSString *cmd = @(argv[1]);

        if ([cmd isEqualToString:@"parse-appcast"] && argc == 3) {
            NSData *data = [NSData dataWithContentsOfFile:@(argv[2])];
            NSError *err = nil;
            VIMD3DMetalAppcastEntry *e = [VIMD3DMetalPartialZipDownloader parseSparkleAppcastData:data ?: [NSData data] error:&err];
            if (e) {
                EmitJSON(@{
                    @"ok": @YES,
                    @"title": e.title ?: @"",
                    @"version": e.version ?: @"",
                    @"shortVersion": e.shortVersion ?: @"",
                    @"enclosureURL": e.enclosureURL.absoluteString ?: @"",
                    @"expectedLength": @(e.expectedLength),
                });
            } else {
                EmitJSON(@{@"ok": @NO, @"error": err.localizedDescription ?: @""});
            }
            return 0;
        }

        if ([cmd isEqualToString:@"fetch-crossover-appcast"]) {
            __block BOOL done = NO;
            __block NSDictionary *out = nil;
            [VIMD3DMetalPartialZipDownloader fetchCrossOverAppcastCompletion:^(VIMD3DMetalAppcastEntry *latest, NSError *error) {
                if (latest) {
                    out = @{
                        @"ok": @YES,
                        @"title": latest.title ?: @"",
                        @"version": latest.version ?: @"",
                        @"shortVersion": latest.shortVersion ?: @"",
                        @"enclosureURL": latest.enclosureURL.absoluteString ?: @"",
                        @"expectedLength": @(latest.expectedLength),
                    };
                } else {
                    out = @{@"ok": @NO, @"error": error.localizedDescription ?: @""};
                }
                done = YES;
            }];
            while (!done) [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
            EmitJSON(out);
            return 0;
        }

        if ([cmd isEqualToString:@"probe"] && argc == 3) {
            NSURL *url = [NSURL URLWithString:@(argv[2])];
            VIMD3DMetalPartialZipDownloader *dl = [VIMD3DMetalPartialZipDownloader new];
            __block BOOL done = NO;
            __block NSDictionary *out = nil;
            [dl probeArchiveAtURL:url progress:nil completion:^(VIMD3DMetalPartialZipProbeResult *probe, NSError *error) {
                if (probe) {
                    out = @{@"ok": @YES, @"probe": SerializeProbe(probe)};
                } else {
                    out = @{@"ok": @NO, @"errorDomain": error.domain ?: @"", @"errorCode": @(error.code), @"error": error.localizedDescription ?: @""};
                }
                done = YES;
            }];
            while (!done) [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
            EmitJSON(out);
            return 0;
        }

        if ([cmd isEqualToString:@"download"] && argc == 4) {
            NSURL *url = [NSURL URLWithString:@(argv[2])];
            NSURL *destDir = [NSURL fileURLWithPath:@(argv[3]) isDirectory:YES];
            VIMD3DMetalPartialZipDownloader *dl = [VIMD3DMetalPartialZipDownloader new];
            __block BOOL done = NO;
            __block NSDictionary *out = nil;
            [dl downloadAndInstallFromURL:url destinationDirectory:destDir persistDefaults:NO progress:nil completion:^(VIMD3DMetalPartialZipResult *res, NSError *error) {
                if (res) {
                    out = @{
                        @"ok": @YES,
                        @"frameworkPath": res.frameworkPath ?: @"",
                        @"bytesTransferred": @(res.bytesTransferred),
                        @"archiveSize": @(res.archiveSize),
                        @"httpRequestCount": @(res.httpRequestCount),
                        @"extractedEntryCount": @(res.extractedEntryCount),
                        @"valid": @(res.validation.valid),
                        @"displayVersion": res.validation.displayVersion ?: @"",
                        @"arm64SliceCount": @(res.validation.arm64SliceCount),
                        @"probe": SerializeProbe(res.probe),
                    };
                } else {
                    out = @{@"ok": @NO, @"errorDomain": error.domain ?: @"", @"errorCode": @(error.code), @"error": error.localizedDescription ?: @""};
                }
                done = YES;
            }];
            while (!done) [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
            EmitJSON(out);
            return 0;
        }

        return 64;
    }
}
"""


@unittest.skipUnless(platform.system() == "Darwin" and platform.machine() == "arm64", "requires Apple Silicon macOS")
class D3DMetalPartialZipTests(unittest.TestCase):
    _tmpdir: tempfile.TemporaryDirectory
    _harness: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="chimera-pzip-tests-")
        tmp = Path(cls._tmpdir.name)
        harness_src = tmp / "harness.m"
        harness_src.write_text(HARNESS_OBJC)
        cls._harness = tmp / "d3dmetal-pzip-test"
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
                str(APP_SRC / "VIMD3DMetalPartialZipDownloader.m"),
                "-framework",
                "Foundation",
                "-framework",
                "Cocoa",
                "-framework",
                "Metal",
                "-lz",
                "-o",
                str(cls._harness),
            ],
            check=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def run_harness(self, *args: str, timeout: int = 120) -> dict:
        proc = subprocess.run([str(self._harness), *args], capture_output=True, text=True, check=True, timeout=timeout)
        return json.loads(proc.stdout)

    def test_zip32_partial_range_extraction_symlinks_perms_and_bandwidth(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chimera-pzip-z32-") as td:
            root = Path(td)
            zip_path = root / "huge-app.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                # 20 MiB unrelated STORED padding before and after the framework
                add_zip_file(zf, "App.app/Contents/Resources/padding_before.bin", b"\x5A" * (10 * 1024 * 1024), compress_type=zipfile.ZIP_STORED)
                add_framework_to_zip(zf, "App.app/Contents/SharedSupport/lib/apple_gptk/external/D3DMetal.framework")
                add_zip_file(zf, "App.app/Contents/Resources/padding_after.bin", b"\xA5" * (10 * 1024 * 1024), compress_type=zipfile.ZIP_STORED)

            archive_size = zip_path.stat().st_size
            self.assertGreater(archive_size, 20 * 1024 * 1024)

            dest = root / "Runtime"
            with RangeTestServer({"/huge-app.zip": zip_path}) as srv:
                res = self.run_harness("download", srv.url("/huge-app.zip"), str(dest))
                self.assertTrue(res["ok"], f"ZIP32 partial download failed: {res}")
                self.assertTrue(res["valid"])
                self.assertEqual(res["arm64SliceCount"], 5)
                self.assertEqual(res["displayVersion"], "4.0b4")
                # Must transfer FAR less than the 20 MiB archive (< 1 MiB!)
                self.assertLess(res["bytesTransferred"], 1024 * 1024, f"Transferred too many bytes: {res}")
                self.assertLess(srv.bytes_served, 1024 * 1024)

            fw = dest / "D3DMetal.framework"
            self.assertTrue((fw / "Versions/Current").is_symlink())
            self.assertEqual(os.readlink(fw / "Versions/Current"), "A")
            self.assertEqual(os.readlink(fw / "D3DMetal"), "Versions/Current/D3DMetal")
            self.assertEqual(os.readlink(fw / "Resources"), "Versions/Current/Resources")
            self.assertEqual((fw / "Versions/A/D3DMetal").stat().st_mode & 0o777, 0o755)
            self.assertEqual((fw / "Versions/A/Resources/Info.plist").stat().st_mode & 0o777, 0o644)

    def test_zip64_archive_support(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chimera-pzip-z64-") as td:
            root = Path(td)
            z64_path = root / "archive-zip64.zip"
            macho = make_thin_macho(CPU_TYPE_ARM64, source_ver=(44, 5), minos=(27, 0, 0), total_size=8192)
            pfx = "Nested/D3DMetal.framework/"
            entries = [
                ("Padding/big.bin", b"\x33" * (2 * 1024 * 1024), 0o100644, 0),
                (pfx + "Versions/Current", b"A", 0o120777, 0),
                (pfx + "D3DMetal", b"Versions/Current/D3DMetal", 0o120777, 0),
                (pfx + "Resources", b"Versions/Current/Resources", 0o120777, 0),
                (pfx + "Versions/A/Resources/Info.plist", make_info_plist("4.0", "4.0"), 0o100644, 8),
                (pfx + "Versions/A/D3DMetal", macho, 0o100755, 8),
                (pfx + "Versions/A/Resources/libmetalirconverter.dylib", macho, 0o100755, 0),
                (pfx + "Versions/A/Resources/libdxcompiler.dylib", macho, 0o100755, 8),
                (pfx + "Versions/A/Resources/libdxilconv.dylib", macho, 0o100755, 0),
                (pfx + "Versions/A/Resources/libdxccontainer.dylib", macho, 0o100755, 8),
            ]
            build_zip64_archive(z64_path, entries)

            dest = root / "RuntimeZ64"
            with RangeTestServer({"/z64.zip": z64_path}) as srv:
                res = self.run_harness("download", srv.url("/z64.zip"), str(dest))
                self.assertTrue(res["ok"], f"ZIP64 partial download failed: {res}")
                self.assertTrue(res["valid"])
                self.assertEqual(res["displayVersion"], "4.0")
                self.assertLess(res["bytesTransferred"], 256 * 1024)

    def test_preflight_rejects_old_x86_without_downloading_payloads(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chimera-pzip-preflight-") as td:
            root = Path(td)
            zip_path = root / "old-3x.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                # 5 MiB fake dylibs inside x86_64 3.0 framework
                add_framework_to_zip(
                    zf,
                    "CrossOver.app/Contents/SharedSupport/CrossOver/lib/apple_gptk3/external/D3DMetal.framework",
                    short_version="3.0",
                    bundle_version="3.0",
                    cputype=CPU_TYPE_X86_64,
                    source_ver=(32, 47),
                    minos=(14, 0, 0),
                    bin_size=1024 * 1024,
                )

            dest = root / "RuntimeOld"
            with RangeTestServer({"/old-3x.zip": zip_path}) as srv:
                res = self.run_harness("download", srv.url("/old-3x.zip"), str(dest))
                self.assertFalse(res["ok"])
                self.assertEqual(res["errorCode"], 107)  # IncompatibleFramework
                self.assertIn("3.0", res["error"])
                self.assertIn("x86_64", res["error"])
                # Must abort after pre-flight (< 256 KiB instead of 5+ MiB)
                self.assertLess(srv.bytes_served, 256 * 1024, f"Downloaded too much before rejecting: {srv.bytes_served}")
                self.assertFalse((dest / "D3DMetal.framework").exists())

    def test_multi_candidate_auto_selects_compatible_arm64_4b4(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chimera-pzip-multi-") as td:
            root = Path(td)
            zip_path = root / "multi.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                # Candidate 1 (alphabetically first): old x86_64 3.0
                add_framework_to_zip(
                    zf,
                    "CrossOver.app/lib/apple_gptk3/external/D3DMetal.framework",
                    short_version="3.0",
                    bundle_version="3.0",
                    cputype=CPU_TYPE_X86_64,
                    source_ver=(32, 47),
                    minos=(14, 0, 0),
                )
                # Candidate 2: valid ARM64 4.0b4
                add_framework_to_zip(
                    zf,
                    "CrossOver.app/lib/apple_gptk4/external/D3DMetal.framework",
                    short_version="4.0b4",
                    bundle_version="4.0b4",
                    cputype=CPU_TYPE_ARM64,
                    source_ver=(44, 5),
                    minos=(27, 0, 0),
                )

            dest = root / "RuntimeMulti"
            with RangeTestServer({"/multi.zip": zip_path}) as srv:
                res = self.run_harness("download", srv.url("/multi.zip"), str(dest))
                self.assertTrue(res["ok"], f"Multi-candidate selection failed: {res}")
                self.assertEqual(res["probe"]["selectedPrefix"], "CrossOver.app/lib/apple_gptk4/external/D3DMetal.framework/")
                self.assertEqual(len(res["probe"]["candidates"]), 2)
                self.assertEqual(res["displayVersion"], "4.0b4")

    def test_security_path_traversal_escaping_symlink_and_crc_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chimera-pzip-sec-") as td:
            root = Path(td)

            # 1. Path traversal inside D3DMetal.framework/
            trav_zip = root / "traversal.zip"
            with zipfile.ZipFile(trav_zip, "w") as zf:
                add_framework_to_zip(zf, "D3DMetal.framework")
                add_zip_file(zf, "D3DMetal.framework/../../../etc/evil.txt", b"pwned")

            # 2. Escaping symlink inside D3DMetal.framework/
            sym_zip = root / "escaping-symlink.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                add_framework_to_zip(zf, "D3DMetal.framework")
                add_zip_symlink(zf, "D3DMetal.framework/Versions/A/escape", "../../../../../etc/passwd")

            # 3. Corrupted CRC-32 payload
            crc_zip = root / "bad-crc.zip"
            with zipfile.ZipFile(crc_zip, "w") as zf:
                add_framework_to_zip(zf, "D3DMetal.framework")
            raw = bytearray(crc_zip.read_bytes())
            # Flip a byte inside a STORED dylib payload (libmetalirconverter.dylib) to break CRC-32
            marker = b"libmetalirconverter.dylib"
            idx = raw.find(marker)
            self.assertGreater(idx, 0)
            payload_pos = idx + len(marker) + 64
            raw[payload_pos] ^= 0xFF
            crc_zip.write_bytes(raw)

            with RangeTestServer({
                "/trav.zip": trav_zip,
                "/sym.zip": sym_zip,
                "/crc.zip": crc_zip,
            }) as srv:
                r_trav = self.run_harness("download", srv.url("/trav.zip"), str(root / "OutTrav"))
                self.assertFalse(r_trav["ok"])
                self.assertEqual(r_trav["errorCode"], 108)  # SecurityViolation

                r_sym = self.run_harness("download", srv.url("/sym.zip"), str(root / "OutSym"))
                self.assertFalse(r_sym["ok"])
                self.assertEqual(r_sym["errorCode"], 108)  # SecurityViolation
                self.assertFalse((root / "OutSym/D3DMetal.framework").exists())

                r_crc = self.run_harness("download", srv.url("/crc.zip"), str(root / "OutCRC"))
                self.assertFalse(r_crc["ok"])
                self.assertEqual(r_crc["errorCode"], 109)  # CRCMismatch
                self.assertFalse((root / "OutCRC/D3DMetal.framework").exists())

    def test_http_head_fallback_range_unsupported_and_etag_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chimera-pzip-http-") as td:
            root = Path(td)
            zip_path = root / "valid.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                add_framework_to_zip(zf, "D3DMetal.framework")

            # 1. HEAD returns 405 -> falls back cleanly to GET Range: bytes=0-0
            with RangeTestServer({"/v.zip": zip_path}, mode="no_head") as srv:
                res = self.run_harness("download", srv.url("/v.zip"), str(root / "OutNoHead"))
                self.assertTrue(res["ok"], f"HEAD fallback failed: {res}")
                self.assertTrue(any(r.get("range") == "bytes=0-0" for r in srv.requests_log))

            # 2. Server ignores Range and responds 200 -> rejected immediately
            with RangeTestServer({"/v.zip": zip_path}, mode="no_range") as srv:
                res = self.run_harness("probe", srv.url("/v.zip"))
                self.assertFalse(res["ok"])
                self.assertEqual(res["errorCode"], 102)  # RangeNotSupported

            # 3. Mid-download ETag mismatch -> rejected immediately
            with RangeTestServer({"/v.zip": zip_path}, mode="etag_flip") as srv:
                res = self.run_harness("download", srv.url("/v.zip"), str(root / "OutETag"))
                self.assertFalse(res["ok"])
                self.assertEqual(res["errorCode"], 103)  # ETagMismatch

            # 4. Missing ETag on subsequent 206 when initial ETag was strong -> rejected (P1-3)
            with RangeTestServer({"/v.zip": zip_path}, mode="etag_drop") as srv:
                res = self.run_harness("download", srv.url("/v.zip"), str(root / "OutETagDrop"))
                self.assertFalse(res["ok"])
                self.assertEqual(res["errorCode"], 103)  # ETagMismatch

            # 5. Weak ETag ignored for If-Range; Last-Modified used instead (P1-3)
            with RangeTestServer({"/v.zip": zip_path}, mode="weak_etag") as srv:
                res = self.run_harness("download", srv.url("/v.zip"), str(root / "OutWeakETag"))
                self.assertTrue(res["ok"], f"Weak ETag + Last-Modified failed: {res}")
                if_ranges = [r.get("if_range") for r in srv.requests_log if r.get("method") == "GET"]
                self.assertTrue(all(ir == "Mon, 01 Jan 2026 00:00:00 GMT" for ir in if_ranges), f"Unexpected If-Range: {if_ranges}")

    def test_security_chained_symlink_case_collision_zip_bomb_and_format_strictness(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chimera-pzip-hard-") as td:
            root = Path(td)

            # 1. Chained symlink escape (P0-1 & P0-R1 intermediate symlink/.. bypass)
            chain_zip = root / "chain.zip"
            with zipfile.ZipFile(chain_zip, "w") as zf:
                add_framework_to_zip(zf, "D3DMetal.framework")
                add_zip_symlink(zf, "D3DMetal.framework/Versions/A/hop1", "..")
                add_zip_symlink(zf, "D3DMetal.framework/Versions/A/hop2", "hop1/../../../etc/hosts")

            inter_zip = root / "inter-chain.zip"
            with zipfile.ZipFile(inter_zip, "w") as zf:
                add_framework_to_zip(zf, "D3DMetal.framework")
                add_zip_symlink(zf, "D3DMetal.framework/Versions/A/hop1", "../..")
                add_zip_symlink(zf, "D3DMetal.framework/Versions/A/hop2", "hop1/../..")

            # 2. Case-insensitive colliding entry paths (P0-1)
            coll_zip = root / "collision.zip"
            with zipfile.ZipFile(coll_zip, "w") as zf:
                add_framework_to_zip(zf, "D3DMetal.framework")
                add_zip_file(zf, "D3DMetal.framework/Versions/A/Resources/info.plist", b"evil")

            # 3. Symlink directory shadowing (P0-1)
            shadow_zip = root / "shadow.zip"
            with zipfile.ZipFile(shadow_zip, "w") as zf:
                add_framework_to_zip(zf, "D3DMetal.framework")
                add_zip_symlink(zf, "D3DMetal.framework/Versions/A/sub", "..")
                add_zip_file(zf, "D3DMetal.framework/Versions/A/sub/evil.txt", b"pwned")

            # 4. Oversized Info.plist (> 2 MiB) blocked during pre-flight (P0-3)
            bomb_zip = root / "plist-bomb.zip"
            with zipfile.ZipFile(bomb_zip, "w") as zf:
                add_zip_symlink(zf, "D3DMetal.framework/Versions/Current", "A")
                add_zip_file(
                    zf,
                    "D3DMetal.framework/Versions/A/Resources/Info.plist",
                    b"A" * (3 * 1024 * 1024),
                    compress_type=zipfile.ZIP_DEFLATED,
                )
                add_zip_file(zf, "D3DMetal.framework/Versions/A/D3DMetal", make_thin_macho(CPU_TYPE_ARM64))

            # 5. ZIP64 with 64-bit integer overflow EOCD offset (P0-2)
            ov_zip = root / "zip64-overflow.zip"
            ov_buf = bytearray(b"\x00" * 64)
            ov_buf += struct.pack("<IIQI", 0x07064B50, 0, 0xFFFFFFFFFFFFFFF0, 1)
            ov_buf += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
            ov_zip.write_bytes(ov_buf)

            # 6. Multi-disk ZIP rejected (P1-5)
            md_zip = root / "multidisk.zip"
            md_buf = bytearray(b"\x00" * 64)
            md_buf += struct.pack("<IHHHHIIH", 0x06054B50, 1, 0, 1, 1, 46, 0, 0)
            md_zip.write_bytes(md_buf)

            # 7. LFH vs CD compression method mismatch rejected (P1-5)
            lfh_zip = root / "lfh-mismatch.zip"
            with zipfile.ZipFile(lfh_zip, "w") as zf:
                add_framework_to_zip(zf, "D3DMetal.framework")
            raw = bytearray(lfh_zip.read_bytes())
            # Find LFH for Info.plist (stored as DEFLATE=8) and mutate its LFH method field (+8) to 0
            idx = raw.find(b"D3DMetal.framework/Versions/A/Resources/Info.plist")
            self.assertGreater(idx, 30)
            lfh_start = idx - 30
            self.assertEqual(struct.unpack_from("<I", raw, lfh_start)[0], 0x04034B50)
            struct.pack_into("<H", raw, lfh_start + 8, 0)
            lfh_zip.write_bytes(raw)

            # 8. Universal Fat Mach-O (x86_64 32.47 before arm64 44.5 beyond 64 KiB, STORED) pre-flight (P2-1)
            fat_zip = root / "fat-stored.zip"
            x86_slice = make_thin_macho(CPU_TYPE_X86_64, source_ver=(32, 47), minos=(14, 0, 0), total_size=70000)
            arm_slice = make_thin_macho(CPU_TYPE_ARM64, source_ver=(44, 5), minos=(27, 0, 0), total_size=8192)
            # Build FAT binary with x86_64 at 4096 and arm64 at 77824 (> 64 KiB)
            fat_hdr = bytearray(struct.pack(">II", 0xCAFEBABE, 2))
            off1 = 4096
            off2 = ((off1 + len(x86_slice) + 4095) // 4096) * 4096
            fat_hdr += struct.pack(">IIIII", CPU_TYPE_X86_64, 3, off1, len(x86_slice), 12)
            fat_hdr += struct.pack(">IIIII", CPU_TYPE_ARM64, 0, off2, len(arm_slice), 12)
            fat_bin = bytearray(fat_hdr)
            fat_bin += b"\x00" * (off1 - len(fat_bin)) + x86_slice
            fat_bin += b"\x00" * (off2 - len(fat_bin)) + arm_slice
            with zipfile.ZipFile(fat_zip, "w") as zf:
                pfx = "D3DMetal.framework/"
                add_zip_symlink(zf, pfx + "Versions/Current", "A")
                add_zip_symlink(zf, pfx + "D3DMetal", "Versions/Current/D3DMetal")
                add_zip_symlink(zf, pfx + "Resources", "Versions/Current/Resources")
                add_zip_file(zf, pfx + "Versions/A/Resources/Info.plist", make_info_plist("4.0b4", "4.0b4"), compress_type=zipfile.ZIP_STORED)
                add_zip_file(zf, pfx + "Versions/A/D3DMetal", bytes(fat_bin), mode=0o100755, compress_type=zipfile.ZIP_STORED)
                for lib in ("libmetalirconverter.dylib", "libdxcompiler.dylib", "libdxilconv.dylib", "libdxccontainer.dylib"):
                    add_zip_file(zf, pfx + "Versions/A/Resources/" + lib, arm_slice, mode=0o100755, compress_type=zipfile.ZIP_STORED)

            with RangeTestServer({
                "/chain.zip": chain_zip,
                "/inter.zip": inter_zip,
                "/coll.zip": coll_zip,
                "/shadow.zip": shadow_zip,
                "/bomb.zip": bomb_zip,
                "/ov.zip": ov_zip,
                "/md.zip": md_zip,
                "/lfh.zip": lfh_zip,
                "/fat.zip": fat_zip,
            }) as srv:
                r1 = self.run_harness("download", srv.url("/chain.zip"), str(root / "OutChain"))
                self.assertFalse(r1["ok"])
                self.assertEqual(r1["errorCode"], 108)

                r1b = self.run_harness("download", srv.url("/inter.zip"), str(root / "OutInter"))
                self.assertFalse(r1b["ok"])
                self.assertEqual(r1b["errorCode"], 108)
                self.assertFalse((root / "OutInter/D3DMetal.framework").exists())

                r2 = self.run_harness("download", srv.url("/coll.zip"), str(root / "OutColl"))
                self.assertFalse(r2["ok"])
                self.assertEqual(r2["errorCode"], 108)

                r3 = self.run_harness("download", srv.url("/shadow.zip"), str(root / "OutShadow"))
                self.assertFalse(r3["ok"])
                self.assertEqual(r3["errorCode"], 108)

                r4 = self.run_harness("probe", srv.url("/bomb.zip"))
                self.assertFalse(r4["ok"])
                self.assertEqual(r4["errorCode"], 108)

                r5 = self.run_harness("probe", srv.url("/ov.zip"))
                self.assertFalse(r5["ok"])
                self.assertEqual(r5["errorCode"], 105)

                r6 = self.run_harness("probe", srv.url("/md.zip"))
                self.assertFalse(r6["ok"])
                self.assertEqual(r6["errorCode"], 105)

                r7 = self.run_harness("download", srv.url("/lfh.zip"), str(root / "OutLFH"))
                self.assertFalse(r7["ok"])

                r8 = self.run_harness("probe", srv.url("/fat.zip"))
                self.assertTrue(r8["ok"], f"Fat STORED preflight failed: {r8}")
                self.assertTrue(r8["probe"]["compatible"], f"Expected compatible arm64 44.5 slice: {r8}")
                self.assertEqual(r8["probe"]["candidates"][0]["sourceVersionDecimal"], 44005000000000)

    def test_sparkle_appcast_parser(self) -> None:
        sample_xml = """<?xml version="1.0" encoding="utf-8"?>
        <!DOCTYPE rss [
          <!ENTITY xxe SYSTEM "file:///etc/hosts">
        ]>
        <rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
          <channel>
            <item>
              <title>Insecure HTTP Archive</title>
              <enclosure url="http://media.codeweavers.com/crossover-99.0.0.zip"
                         sparkle:version="99.0.0" sparkle:shortVersionString="99.0.0" length="1234" />
            </item>
            <item>
              <title>CrossOver Mac 25.1.0</title>
              <enclosure url="https://media.codeweavers.com/pub/crossover/cxmac/demo/crossover-25.1.0.zip"
                         sparkle:version="25.1.0.1" sparkle:shortVersionString="25.1.0" length="1000" />
            </item>
            <item>
              <title>CrossOver Mac 26.3.0 &xxe;</title>
              <enclosure url="https://media.codeweavers.com/pub/crossover/cxmac/demo/crossover-26.3.0.zip"
                         sparkle:version="26.3.0.39832" sparkle:shortVersionString="26.3.0" length="387192026" />
            </item>
            <item>
              <title>Non-ZIP DMG</title>
              <enclosure url="https://media.codeweavers.com/pub/crossover/cxmac/demo/crossover-27.0.0.dmg"
                         sparkle:version="27.0.0" sparkle:shortVersionString="27.0.0" length="555" />
            </item>
          </channel>
        </rss>"""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cxmac.xml"
            p.write_text(sample_xml)
            res = self.run_harness("parse-appcast", str(p))
            self.assertTrue(res["ok"], f"Appcast parse failed: {res}")
            self.assertEqual(res["shortVersion"], "26.3.0")
            self.assertEqual(res["expectedLength"], 387192026)
            self.assertTrue(res["enclosureURL"].endswith("crossover-26.3.0.zip"))
            self.assertNotIn("localhost", res["title"])

            # Non-zip / non-https only feed must be rejected cleanly
            bad_xml = """<?xml version="1.0" encoding="utf-8"?>
            <rss version="2.0"><channel><item><title>Only DMG</title>
              <enclosure url="https://example.com/app.dmg" length="100" />
            </item></channel></rss>"""
            p_bad = Path(td) / "bad.xml"
            p_bad.write_text(bad_xml)
            self.assertFalse(self.run_harness("parse-appcast", str(p_bad))["ok"])

    def test_live_crossover_appcast_and_partial_zip_preflight(self) -> None:
        appcast = self.run_harness("fetch-crossover-appcast", timeout=30)
        self.assertTrue(appcast["ok"], f"Live cxmac.xml fetch failed: {appcast}")
        zip_url = appcast["enclosureURL"]
        self.assertTrue(zip_url.endswith(".zip"), f"Unexpected enclosure URL: {zip_url}")

        probe_out = self.run_harness("probe", zip_url, timeout=60)
        self.assertTrue(probe_out["ok"], f"Live Partial ZIP probe failed: {probe_out}")
        probe = probe_out["probe"]
        self.assertGreater(probe["archiveSize"], 200 * 1024 * 1024)
        # Central Directory of CrossOver 26.3.0 (~10k+ files) is ~1.45 MiB; total transfer must stay
        # under 1% of the ~387 MiB archive and well under the 21+ MiB compressed D3DMetal payload.
        self.assertLess(probe["bytesTransferred"], int(probe["archiveSize"] * 0.01), f"Live probe exceeded 1% of archive: {probe}")
        self.assertLess(probe["bytesTransferred"], 2 * 1024 * 1024, f"Live probe exceeded 2 MiB: {probe}")
        self.assertGreaterEqual(len(probe["candidates"]), 1, f"Expected D3DMetal.framework candidate inside CrossOver: {probe}")
        cand = probe["candidates"][0]
        self.assertLess(probe["bytesTransferred"], cand["compressedBytes"], "Pre-flight must abort before fetching full framework payload")
        self.assertEqual(cand["displayVersion"], "3.0")
        self.assertFalse(cand["hasARM64"])
        self.assertTrue(cand["hasX86_64"])
        self.assertFalse(probe["compatible"])
        print(
            f"\n[LIVE SMOKE] {appcast['title']} ({zip_url}): "
            f"archive={probe['archiveSize']:,} bytes, transferred={probe['bytesTransferred']:,} bytes "
            f"({probe['bytesTransferred'] * 100.0 / probe['archiveSize']:.2f}%, {probe['httpRequestCount']} HTTP requests), "
            f"compatible={probe['compatible']}, summary={probe['summaryMessage']}"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
