#!/usr/bin/env python3
"""Tests for Microsoft Update Catalog metadata, VIMWindowsUpdateCatalog.{h,m},
persistent local UpdatesCache, Joliet-safe Express/Repair ISO assembly, and
vag-vm-create.py update staging & redirect security policy.
"""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.parse


REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_DIR = REPO_ROOT / "Source"
VIM_DIR = SOURCE_DIR / "VirtualIntelMac"
TOOLS_DIR = SOURCE_DIR / "tools"
CATALOG_JSON = VIM_DIR / "Support" / "windows-updates-catalog.json"
if not CATALOG_JSON.is_file():
    CATALOG_JSON = SOURCE_DIR / "support" / "windows-updates-catalog.json"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import vag_iso_inspect as iso_inspect  # noqa: E402


def _load_vm_create():
    spec = importlib.util.spec_from_file_location("vag_vm_create_upd_test", TOOLS_DIR / "vag-vm-create.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["vag_vm_create_upd_test"] = mod
    spec.loader.exec_module(mod)
    return mod


vm_create = _load_vm_create()


OBJC_CATALOG_PROBE = r'''
#import <Foundation/Foundation.h>
#import "VIMWindowsProfiles.h"
#import "VIMWindowsUpdateCatalog.h"

#define EXPECT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 5) {
            fprintf(stderr, "usage: probe <catalog.json> <synthetic_catalog.json> <seed_dir> <out_dir>\n");
            return 2;
        }
        NSURL *realCatalogURL = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[1]]];
        NSURL *synthCatalogURL = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[2]]];
        NSURL *seedDirURL = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[3]]];
        NSURL *outDirURL = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[4]]];
        NSURL *cacheDirURL = [outDirURL URLByAppendingPathComponent:@"UpdatesCache" isDirectory:YES];

        // 1. Real catalog filtering across OS eras and build boundaries.
        NSError *err = nil;
        NSArray<VIMWindowsUpdateEntry *> *w7x64 = [VIMWindowsUpdateCatalog entriesForGuest:@"win7" arch:@"x64" build:7601 catalogURL:realCatalogURL error:&err];
        EXPECT(w7x64.count == 3 && !err, "Win7 SP1 x64 returns 3 locked updates");
        EXPECT([w7x64[0].kb isEqualToString:@"KB4490628"], "order 1 is KB4490628");
        EXPECT([w7x64[1].kb isEqualToString:@"KB4474419"], "order 2 is KB4474419");
        EXPECT([w7x64[2].kb isEqualToString:@"KB3140245"], "order 3 is KB3140245");

        NSArray<VIMWindowsUpdateEntry *> *w7x86 = [VIMWindowsUpdateCatalog entriesForGuest:@"win7" arch:@"x86" build:7601 catalogURL:realCatalogURL error:&err];
        EXPECT(w7x86.count == 3 && !err, "Win7 SP1 x86 returns 3 locked updates");

        NSArray<VIMWindowsUpdateEntry *> *w7rtm = [VIMWindowsUpdateCatalog entriesForGuest:@"win7" arch:@"x64" build:7600 catalogURL:realCatalogURL error:&err];
        EXPECT(w7rtm.count == 0 && !err, "Win7 RTM 7600 returns 0 updates (strict SP1 guard)");

        NSArray<VIMWindowsUpdateEntry *> *vistaRTM = [VIMWindowsUpdateCatalog entriesForGuest:@"vista" arch:@"x64" build:6000 catalogURL:realCatalogURL error:&err];
        EXPECT(vistaRTM.count == 0 && !err, "Vista RTM 6000 returns 0 updates (strict SP2 guard)");
        NSArray<VIMWindowsUpdateEntry *> *vistaSP1 = [VIMWindowsUpdateCatalog entriesForGuest:@"vista" arch:@"x64" build:6001 catalogURL:realCatalogURL error:&err];
        EXPECT(vistaSP1.count == 0 && !err, "Vista SP1 6001 returns 0 updates (strict SP2 guard)");

        NSArray<VIMWindowsUpdateEntry *> *vistaX64 = [VIMWindowsUpdateCatalog entriesForGuest:@"vista" arch:@"x64" build:6002 catalogURL:realCatalogURL error:&err];
        EXPECT(vistaX64.count == 6 && !err, "Vista SP2 x64 returns 6 locked updates");
        EXPECT([vistaX64[0].kb isEqualToString:@"KB971512"] && vistaX64[0].requiredForPlatformUpdate, "Vista order 1 is KB971512");
        EXPECT([vistaX64[1].kb isEqualToString:@"KB971513"] && vistaX64[1].requiredForPlatformUpdate, "Vista order 2 is KB971513");
        EXPECT([vistaX64[2].kb isEqualToString:@"KB971514"] && vistaX64[2].requiredForPlatformUpdate, "Vista order 3 is KB971514");
        EXPECT([vistaX64[3].kb isEqualToString:@"KB960362"] && vistaX64[3].requiredForPlatformUpdate, "Vista order 4 is KB960362");
        EXPECT([vistaX64[4].kb isEqualToString:@"KB2117917"] && vistaX64[4].requiredForPlatformUpdate, "Vista order 5 is KB2117917 (after KB971512)");
        EXPECT([vistaX64[5].kb isEqualToString:@"KB4019276"] && vistaX64[5].requiredForModernHTTPS, "Vista order 6 is KB4019276");

        NSArray<VIMWindowsUpdateEntry *> *vistaX86 = [VIMWindowsUpdateCatalog entriesForGuest:@"vista" arch:@"x86" build:6002 catalogURL:realCatalogURL error:&err];
        EXPECT(vistaX86.count == 6 && !err, "Vista SP2 x86 returns 6 locked updates");

        NSArray<VIMWindowsUpdateEntry *> *win10 = [VIMWindowsUpdateCatalog entriesForGuest:@"win10" arch:@"x64" build:19045 catalogURL:realCatalogURL error:&err];
        EXPECT(win10.count == 0 && !err, "Win10 returns 0 updates");

        // 2. Strict HTTPS Microsoft host whitelist.
        EXPECT([VIMWindowsUpdateCatalog isAllowedDownloadURL:[NSURL URLWithString:@"https://catalog.s.download.windowsupdate.com/c/foo.msu"]], "allow catalog.s.download.windowsupdate.com");
        EXPECT([VIMWindowsUpdateCatalog isAllowedDownloadURL:[NSURL URLWithString:@"https://www.catalog.update.microsoft.com/DownloadDialog.aspx"]], "allow www.catalog.update.microsoft.com");
        EXPECT(![VIMWindowsUpdateCatalog isAllowedDownloadURL:[NSURL URLWithString:@"http://catalog.s.download.windowsupdate.com/c/foo.msu"]], "reject plain http");
        EXPECT(![VIMWindowsUpdateCatalog isAllowedDownloadURL:[NSURL URLWithString:@"https://evil.example.com/foo.msu"]], "reject non-microsoft domain");
        EXPECT(![VIMWindowsUpdateCatalog isAllowedDownloadURL:[NSURL URLWithString:@"https://evilwindowsupdate.com/foo.msu"]], "reject suffix spoof");
        EXPECT(![VIMWindowsUpdateCatalog isAllowedDownloadURL:[NSURL URLWithString:@"https://user:pass@catalog.s.download.windowsupdate.com/foo.msu"]], "reject userinfo");

        // 3. DownloadDialog.aspx HTML URL extraction (prefers matching filename when multiple MSUs present).
        NSString *sampleHTML = @"downloadInformation[0].files[0].url = 'https://evil.com/x.msu'; "
                                "downloadInformation[0].files[1].url = 'https:\\/\\/catalog.s.download.windowsupdate.com\\/c\\/msdownload\\/other.msu'; "
                                "downloadInformation[0].files[2].url = 'https:\\/\\/catalog.s.download.windowsupdate.com\\/c\\/msdownload\\/kb4474419.msu';";
        NSURL *parsed = [VIMWindowsUpdateCatalog extractDownloadURLFromCatalogDialogHTML:sampleHTML preferredFilename:@"kb4474419.msu"];
        EXPECT(parsed && [parsed.absoluteString isEqualToString:@"https://catalog.s.download.windowsupdate.com/c/msdownload/kb4474419.msu"],
               "extractDownloadURLFromCatalogDialogHTML prefers matching filename among whitelisted Microsoft HTTPS .msu links");
        NSURL *parsedFirst = [VIMWindowsUpdateCatalog extractDownloadURLFromCatalogDialogHTML:sampleHTML];
        EXPECT(parsedFirst && [parsedFirst.absoluteString isEqualToString:@"https://catalog.s.download.windowsupdate.com/c/msdownload/other.msu"],
               "extractDownloadURLFromCatalogDialogHTML falls back to first whitelisted Microsoft HTTPS .msu");

        // 4. Synthetic seed import (strict bytes + SHA-256 verification; tampered file rejected).
        NSArray<VIMWindowsUpdateEntry *> *synthEntries = [VIMWindowsUpdateCatalog entriesForGuest:@"win7" arch:@"x64" build:7601 catalogURL:synthCatalogURL error:&err];
        EXPECT(synthEntries.count == 2 && !err, "synthetic catalog loads 2 entries");

        NSUInteger imported = [VIMWindowsUpdateCatalog importUpdatesFromDirectory:seedDirURL entries:synthEntries cacheDirectory:cacheDirURL error:&err];
        EXPECT(imported == 1, "only the 1 valid seed file is imported; tampered file is rejected");

        NSString *verifiedPath = nil;
        EXPECT([VIMWindowsUpdateCatalog verifyCachedEntry:synthEntries[0] cacheDirectory:cacheDirURL verifiedPath:&verifiedPath], "valid entry is cached and verified");
        EXPECT(verifiedPath.length > 0, "verifiedPath returned");
        EXPECT(![VIMWindowsUpdateCatalog verifyCachedEntry:synthEntries[1] cacheDirectory:cacheDirURL verifiedPath:nil], "tampered entry was NOT cached");

        // Verify Time Machine backup exclusion attribute on cache directory.
        NSNumber *excluded = nil;
        EXPECT([cacheDirURL getResourceValue:&excluded forKey:NSURLIsExcludedFromBackupKey error:nil] && excluded.boolValue,
               "UpdatesCache has NSURLIsExcludedFromBackupKey = YES");

        // 5. Build transient pure-MSU Path B VAGWindowsUpdates.iso and unified Express ISO.
        NSArray<NSDictionary<NSString *, id> *> *staged = [VIMWindowsUpdateCatalog stagedUpdatesForEntries:@[synthEntries[0]] cacheDirectory:cacheDirURL error:&err];
        EXPECT(staged.count == 1 && !err, "stagedUpdatesForEntries returns verified entry");

        NSURL *repairISO = [outDirURL URLByAppendingPathComponent:@"VAGWindowsUpdates.iso"];
        EXPECT([VIMWindowsUpdateCatalog createTransientUpdatesISOForStagedUpdates:staged guest:@"win7" arch:@"x64" build:7601 outputURL:repairISO error:&err],
               "createTransientUpdatesISOForStagedUpdates succeeds");

        NSURL *expressISO = [outDirURL URLByAppendingPathComponent:@"VAGExpressSetup.iso"];
        NSString *xml = VIMWindowsRenderAutounattendXMLWithOptions(@"win7", @"x64", 7601, 4, @"Ultimate", @"en-US", @"User", @"", NO, NO, YES);
        NSString *tplDir = [NSProcessInfo.processInfo.environment[@"VAG_TEST_EXPRESS_TEMPLATES"] copy];
        EXPECT(VIMWindowsCreateExpressISO(xml, @"win7", @"x64", 7601, @"User", nil, staged, tplDir, expressISO, &err),
               "VIMWindowsCreateExpressISO succeeds with staged updates");

        // Reject overly long Joliet filename (> 60 chars).
        NSDictionary *tooLong = @{
            @"order": @1,
            @"kb": @"KB9999999",
            @"isoFilename": @"windows6.1-kb4474419-v3-x64_b5614c6cea5cb4e198717789633dca16308ef79c.msu",
            @"sha256": synthEntries[0].sha256,
            @"bytes": @(synthEntries[0].bytes),
            @"localPath": verifiedPath,
        };
        NSURL *badISO = [outDirURL URLByAppendingPathComponent:@"Bad.iso"];
        err = nil;
        EXPECT(!VIMWindowsCreateExpressISO(xml, @"win7", @"x64", 7601, @"User", nil, @[tooLong], tplDir, badISO, &err),
               "VIMWindowsCreateExpressISO rejects >60-char Joliet filename");

        // Reject path traversal in isoFilename and missing/corrupt guestToolsISOPath (fail-closed).
        NSDictionary *traversal = @{
            @"order": @1,
            @"kb": @"KB9999999",
            @"isoFilename": @"../escape.msu",
            @"sha256": synthEntries[0].sha256,
            @"bytes": @(synthEntries[0].bytes),
            @"localPath": verifiedPath,
        };
        err = nil;
        EXPECT(!VIMWindowsCreateExpressISO(xml, @"win7", @"x64", 7601, @"User", nil, @[traversal], tplDir, badISO, &err),
               "VIMWindowsCreateExpressISO rejects path traversal isoFilename");

        NSURL *corruptTools = [outDirURL URLByAppendingPathComponent:@"corrupt-tools.iso"];
        [@"not-an-iso" writeToURL:corruptTools atomically:YES encoding:NSUTF8StringEncoding error:nil];
        err = nil;
        EXPECT(!VIMWindowsCreateExpressISO(xml, @"win7", @"x64", 7601, @"User&whoami", corruptTools.path, nil, tplDir, badISO, &err),
               "VIMWindowsCreateExpressISO fails closed when hdiutil attach on guestToolsISOPath fails");

        // 6. Cache sizing & clearCacheAtDirectory.
        NSUInteger fileCount = 0;
        uint64_t totalSize = [VIMWindowsUpdateCatalog totalCacheSizeBytesAtDirectory:cacheDirURL fileCount:&fileCount];
        EXPECT(fileCount == 1 && totalSize == (uint64_t)synthEntries[0].bytes, "totalCacheSizeBytes matches imported file");
        EXPECT([VIMWindowsUpdateCatalog clearCacheAtDirectory:cacheDirURL error:&err], "clearCacheAtDirectory succeeds");
        fileCount = 99;
        totalSize = [VIMWindowsUpdateCatalog totalCacheSizeBytesAtDirectory:cacheDirURL fileCount:&fileCount];
        EXPECT(fileCount == 0 && totalSize == 0, "cache empty after clearCacheAtDirectory");

        return 0;
    }
}
'''


class TestWindowsUpdatesCatalogAndCache(unittest.TestCase):
    def test_real_catalog_json_schema_and_locked_win7_entries(self) -> None:
        self.assertTrue(CATALOG_JSON.is_file(), f"Missing catalog manifest: {CATALOG_JSON}")
        self.assertEqual(vm_create.DEFAULT_UPDATES_CATALOG, CATALOG_JSON)
        data = vm_create.load_updates_catalog(CATALOG_JSON)
        self.assertEqual(data["schemaVersion"], 1)
        self.assertEqual(data["allowedDownloadHosts"], ["download.windowsupdate.com", "update.microsoft.com"])

        expected = {
            ("win7", "x64", "KB4490628"): (
                7601,
                1,
                "e45cd0f7-e37e-405e-8204-ade6d492b713",
                "01_KB4490628_x64.msu",
                9543846,
                "8075f6d889bcb27be6f52ed47081675e5bb8a5390f2f5bfe4ec27a2bb70cbf5e",
            ),
            ("win7", "x86", "KB4490628"): (
                7601,
                1,
                "71c7172c-f6ea-493d-ab74-65d2548e834b",
                "01_KB4490628_x86.msu",
                4217422,
                "b86849fda570f906012992a033f6342373c00a3b3ec0089780eabb084a9a0182",
            ),
            ("win7", "x64", "KB4474419"): (
                7601,
                2,
                "38222b3b-2bd2-4269-880d-35feddf42984",
                "02_KB4474419_x64.msu",
                55853327,
                "99312df792b376f02e25607d2eb3355725c47d124d8da253193195515fe90213",
            ),
            ("win7", "x86", "KB4474419"): (
                7601,
                2,
                "3589375e-8147-4d21-b3ad-fc27bd126d6c",
                "02_KB4474419_x86.msu",
                35919018,
                "8cf49fc7ac61e0b217859313a96337b149ab41b3307eb0d9529615142ea34c6c",
            ),
            ("win7", "x64", "KB3140245"): (
                7601,
                3,
                "15561620-b712-4a0e-8de8-f0c27b3a007a",
                "03_KB3140245_x64.msu",
                815493,
                "bc35e63a125eb2dce45971bedc7ef8a78706b7e26286aed0cf664999ad833eda",
            ),
            ("win7", "x86", "KB3140245"): (
                7601,
                3,
                "fa9ed8cd-16b9-4d90-af7d-98147a3700c9",
                "03_KB3140245_x86.msu",
                497084,
                "0b08390e2f2b12e4e89af45829c0645081920fb93abe604d6d850a1f0a92be43",
            ),
            ("vista", "x64", "KB971512"): (
                6002,
                1,
                "eb9cd2f0-8acd-4d58-b4ba-f3fc808b9153",
                "01_KB971512_x64.msu",
                9848595,
                "05127e5cef082bad20cfdb9e87ebe89b6285dbc0ec43e7a6fb36a4b294ce0722",
            ),
            ("vista", "x86", "KB971512"): (
                6002,
                1,
                "93d66dd9-6e5f-471f-b35f-0fc869b7264c",
                "01_KB971512_x86.msu",
                4814058,
                "ebfae656dc0936ed003ac0c2ea9b0b0dd1810558ff32c61a0952e92e6bf9c3d1",
            ),
            ("vista", "x64", "KB971513"): (
                6002,
                2,
                "0540932e-d75f-4838-8afc-34a58abe94fb",
                "02_KB971513_x64.msu",
                1144639,
                "997a761233d9da2c42379914302b3bf13d911bcdaee1a9845f01769b28353fa6",
            ),
            ("vista", "x86", "KB971513"): (
                6002,
                2,
                "26d61861-88ea-4500-ae7f-d20c22e8dad5",
                "02_KB971513_x86.msu",
                786959,
                "c5cadf73852e0341bbd04c66607b5eceb16a4082dcf5982fd2d37f3512aca627",
            ),
            ("vista", "x64", "KB971514"): (
                6002,
                3,
                "e7fe0e7f-d601-4723-90d8-2335866fe48f",
                "03_KB971514_x64.msu",
                4209272,
                "1bff91b42c6fa0967fd5c4ad3ebffcd41787bb71c9f1c0499c3916021a4e8829",
            ),
            ("vista", "x86", "KB971514"): (
                6002,
                3,
                "9fe48d6f-32f6-4513-9268-db140fb24cf6",
                "03_KB971514_x86.msu",
                3133664,
                "619040996ca26c729a3f12b929751189b759cefcbac774e41f6e1e4c6dae7fd9",
            ),
            ("vista", "x64", "KB960362"): (
                6002,
                4,
                "e1f34933-4692-4d58-9194-32a7719969dd",
                "04_KB960362_x64.msu",
                3139588,
                "3896afe514e94b55ff2d4220ab8352ce2e97543bbb60dee2c2c61a9ec97b06a4",
            ),
            ("vista", "x86", "KB960362"): (
                6002,
                4,
                "b51a9d97-c160-4ca3-a2b7-cdd60fbb886b",
                "04_KB960362_x86.msu",
                2069621,
                "92905c2afecfb7c254b7bfb46f4cc72d969adfa7a294b1ed37f70de991784830",
            ),
            ("vista", "x64", "KB2117917"): (
                6002,
                5,
                "c8530ea4-1d96-4c2e-ac2b-2617ff1f10a6",
                "05_KB2117917_x64.msu",
                13354378,
                "f188b7ccb72fcd45a96bf8487e1d5e683bf7a7379e6491adb61398972ff9548c",
            ),
            ("vista", "x86", "KB2117917"): (
                6002,
                5,
                "3ba2d1dd-68ad-4594-9449-c13a6cdb347a",
                "05_KB2117917_x86.msu",
                6284817,
                "eaf649252e2d784f994236fc413356bd433798599b924a7c07645cb050a513fa",
            ),
            ("vista", "x64", "KB4019276"): (
                6002,
                6,
                "3553152c-29b2-429b-9aa5-44b615140cf0",
                "06_KB4019276_x64.msu",
                11242447,
                "ad5e2dd7faf20cf939a885b23bff3c4ccc44127e959f1f39753babe36e68dc67",
            ),
            ("vista", "x86", "KB4019276"): (
                6002,
                6,
                "0ef32cde-6b2c-45f5-bb74-124c37f59706",
                "06_KB4019276_x86.msu",
                8877139,
                "494aefc106d46802bee70260e63815ad6d55ccbb3a855c4981c36258ae3df370",
            ),
        }

        enabled_entries = [e for e in data["entries"] if e.get("enabled")]
        self.assertEqual(len(enabled_entries), 18)
        for entry in enabled_entries:
            key = (entry["guest"], entry["arch"], entry["kb"])
            self.assertIn(key, expected)
            exp_build, order, uid, iso_name, nbytes, sha = expected[key]
            self.assertEqual(entry["minBuild"], exp_build)
            self.assertEqual(entry["maxBuild"], exp_build)
            self.assertEqual(entry["order"], order)
            self.assertEqual(entry["updateId"], uid)
            self.assertEqual(entry["isoFilename"], iso_name)
            self.assertLessEqual(len(entry["isoFilename"]), 60)
            self.assertEqual(entry["bytes"], nbytes)
            self.assertEqual(entry["sha256"], sha)
            self.assertTrue(vm_create.is_allowed_update_url(entry["url"]))

        disabled = [e for e in data["entries"] if not e.get("enabled")]
        self.assertEqual(len(disabled), 0)

        # Strict Win7 RTM (7600) vs SP1 (7601) and Vista RTM/SP1 (6000/6001) vs SP2 (6002) filter parity.
        self.assertEqual(vm_create.matching_updates_for_guest("win7", "x64", 7600, CATALOG_JSON), [])
        self.assertEqual(len(vm_create.matching_updates_for_guest("win7", "x64", 7601, CATALOG_JSON)), 3)
        self.assertEqual(len(vm_create.matching_updates_for_guest("win7", "x86", 7601, CATALOG_JSON)), 3)
        self.assertEqual(vm_create.matching_updates_for_guest("vista", "x64", 6000, CATALOG_JSON), [])
        self.assertEqual(vm_create.matching_updates_for_guest("vista", "x64", 6001, CATALOG_JSON), [])
        vista_x64 = vm_create.matching_updates_for_guest("vista", "x64", 6002, CATALOG_JSON)
        self.assertEqual([e["kb"] for e in vista_x64], ["KB971512", "KB971513", "KB971514", "KB960362", "KB2117917", "KB4019276"])
        vista_x86 = vm_create.matching_updates_for_guest("vista", "x86", 6002, CATALOG_JSON)
        self.assertEqual([e["kb"] for e in vista_x86], ["KB971512", "KB971513", "KB971514", "KB960362", "KB2117917", "KB4019276"])
        self.assertEqual(vm_create.matching_updates_for_guest("win10", "x64", 19045, CATALOG_JSON), [])

    def test_objc_update_catalog_cache_seed_and_pure_msu_iso(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vag-test-objc-updates-", dir="/tmp") as td:
            root = Path(td)
            seed_dir = root / "seed"
            out_dir = root / "out"
            seed_dir.mkdir()
            out_dir.mkdir()

            good_bytes = b"MSCF" + b"synthetic-kb4490628-payload-" * 64
            good_sha = hashlib.sha256(good_bytes).hexdigest()
            (seed_dir / "windows6.1-kb4490628-x64_good.msu").write_bytes(good_bytes)

            bad_bytes = b"MSCF" + b"tampered-kb4474419-payload-" * 64
            expected_bad_sha = hashlib.sha256(b"different-content").hexdigest()
            (seed_dir / "windows6.1-kb4474419-v3-x64_bad.msu").write_bytes(bad_bytes)

            synth_catalog = {
                "schemaVersion": 1,
                "allowedDownloadHosts": ["download.windowsupdate.com", "update.microsoft.com"],
                "downloadDialogURL": "https://www.catalog.update.microsoft.com/DownloadDialog.aspx",
                "entries": [
                    {
                        "enabled": True,
                        "guest": "win7",
                        "arch": "x64",
                        "minBuild": 7601,
                        "maxBuild": 7601,
                        "order": 1,
                        "kb": "KB4490628",
                        "title": "Synthetic SSU",
                        "updateId": "00000000-0000-0000-0000-000000000001",
                        "filename": "windows6.1-kb4490628-x64_good.msu",
                        "isoFilename": "01_KB4490628_x64.msu",
                        "bytes": len(good_bytes),
                        "sha256": good_sha,
                        "url": "https://catalog.s.download.windowsupdate.com/c/good.msu",
                        "requiredForVirtioFS": True,
                        "requiredForModernHTTPS": False,
                    },
                    {
                        "enabled": True,
                        "guest": "win7",
                        "arch": "x64",
                        "minBuild": 7601,
                        "maxBuild": 7601,
                        "order": 2,
                        "kb": "KB4474419",
                        "title": "Synthetic SHA-2",
                        "updateId": "00000000-0000-0000-0000-000000000002",
                        "filename": "windows6.1-kb4474419-v3-x64_bad.msu",
                        "isoFilename": "02_KB4474419_x64.msu",
                        "bytes": len(bad_bytes),
                        "sha256": expected_bad_sha,
                        "url": "https://catalog.s.download.windowsupdate.com/c/bad.msu",
                        "requiredForVirtioFS": True,
                        "requiredForModernHTTPS": False,
                    },
                ],
            }
            synth_cat_path = root / "synth-catalog.json"
            synth_cat_path.write_text(json.dumps(synth_catalog), encoding="utf-8")

            src = root / "catalog_probe.m"
            bin_path = root / "catalog_probe"
            src.write_text(OBJC_CATALOG_PROBE, encoding="utf-8")
            subprocess.run(
                (
                    "xcrun", "clang", "-fobjc-arc",
                    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-I", str(VIM_DIR),
                    str(src),
                    str(VIM_DIR / "VIMWindowsUpdateCatalog.m"),
                    "-framework", "Cocoa",
                    "-o", str(bin_path),
                ),
                check=True,
            )
            env = dict(os.environ)
            env["VAG_TEST_EXPRESS_TEMPLATES"] = str(TOOLS_DIR / "ExpressInstall")
            res = subprocess.run(
                [str(bin_path), str(CATALOG_JSON), str(synth_cat_path), str(seed_dir), str(out_dir)],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(res.returncode, 0, msg=f"ObjC update catalog probe failed:\n{res.stderr}")

            # Verify Path B pure-MSU VAGWindowsUpdates.iso contents & WinFsp FLOSS isolation!
            repair_iso = out_dir / "VAGWindowsUpdates.iso"
            self.assertTrue(repair_iso.is_file())
            with iso_inspect.mount_iso_readonly(repair_iso) as mnt:
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "VAG_UPDATES.TAG"))
                manifest_p = iso_inspect.find_ci(mnt.mount_point, "updates", "manifest.json")
                self.assertIsNotNone(manifest_p)
                assert manifest_p is not None
                manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
                self.assertEqual(manifest["schemaVersion"], 1)
                self.assertEqual(len(manifest["updates"]), 1)
                self.assertEqual(manifest["updates"][0]["isoFilename"], "01_KB4490628_x64.msu")
                self.assertEqual(manifest["updates"][0]["sha256"], good_sha)
                msu_p = iso_inspect.find_ci(mnt.mount_point, "updates", "01_KB4490628_x64.msu")
                self.assertIsNotNone(msu_p)
                assert msu_p is not None
                self.assertEqual(msu_p.read_bytes(), good_bytes)
                cmd_p = iso_inspect.find_ci(mnt.mount_point, "InstallUpdates.cmd")
                self.assertIsNotNone(cmd_p)
                assert cmd_p is not None
                cmd_raw = cmd_p.read_bytes()
                self.assertIn(b"\r\n", cmd_raw)
                cmd_txt = cmd_raw.decode("ascii")
                self.assertIn("expand.exe", cmd_txt)
                self.assertIn("-F:Windows*.cab", cmd_txt)
                self.assertIn("dism.exe", cmd_txt)
                self.assertIn("pkgmgr.exe", cmd_txt)
                self.assertIn("Sysnative", cmd_txt)
                self.assertIn("call :install_one", cmd_txt)
                self.assertIn("call :install_cab", cmd_txt)
                self.assertIn('if defined SUB if exist "%SUB%" rd /s /q "%SUB%"', cmd_txt)
                self.assertNotIn("wusa.exe", cmd_txt.lower())
                # Compliance red line: ZERO WinFsp or Guest Tools binaries in VAGWindowsUpdates.iso!
                all_names = [p.name.lower() for p in mnt.mount_point.rglob("*")]
                for forbidden in ("winfsp", "virtiofs.exe", "setup.exe", "installtools.bat"):
                    self.assertFalse(any(forbidden in n for n in all_names), f"Forbidden {forbidden} found in VAGWindowsUpdates.iso")

            # Verify unified GUI VAGExpressSetup.iso contains Express scripts + Joliet-safe updates/.
            express_iso = out_dir / "VAGExpressSetup.iso"
            self.assertTrue(express_iso.is_file())
            with iso_inspect.mount_iso_readonly(express_iso) as mnt:
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "VAG_EXPRESS.TAG"))
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "Autounattend.xml"))
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "express", "stage-express.cmd"))
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "express", "post-install.cmd"))
                cfg_p = iso_inspect.find_ci(mnt.mount_point, "express", "express.cfg")
                assert cfg_p is not None
                self.assertIn("VAG_HAS_UPDATES=1", cfg_p.read_text(encoding="ascii"))
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "updates", "01_KB4490628_x64.msu"))
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "updates", "manifest.json"))

    def test_python_cli_cache_seed_redirect_whitelist_and_offline_mode(self) -> None:
        # 1. URL whitelist & redirect handler enforcement.
        self.assertTrue(vm_create.is_allowed_update_url("https://catalog.s.download.windowsupdate.com/a.msu"))
        self.assertTrue(vm_create.is_allowed_update_url("https://www.catalog.update.microsoft.com/DownloadDialog.aspx"))
        for bad_url in (
            "http://catalog.s.download.windowsupdate.com/a.msu",
            "https://evil.com/a.msu",
            "https://evilwindowsupdate.com/a.msu",
            "https://user:pass@download.windowsupdate.com/a.msu",
        ):
            self.assertFalse(vm_create.is_allowed_update_url(bad_url), f"Must reject {bad_url}")

        handler = vm_create._StrictMicrosoftRedirectHandler()
        req = vm_create.urllib.request.Request("https://catalog.s.download.windowsupdate.com/a.msu")
        with self.assertRaises(vm_create.UpdateIntegrityError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.com/a.msu")
        with self.assertRaises(vm_create.UpdateIntegrityError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://catalog.s.download.windowsupdate.com/a.msu")

        # 1b. Preferred filename match in DownloadDialog.aspx HTML parser.
        html = (
            "downloadInformation[0].files[0].url = 'https://evil.com/target.msu'; "
            "downloadInformation[0].files[1].url = 'https:\\/\\/catalog.s.download.windowsupdate.com\\/c\\/other.msu'; "
            "downloadInformation[0].files[2].url = 'https:\\/\\/catalog.s.download.windowsupdate.com\\/c\\/target.msu';"
        )
        self.assertEqual(
            vm_create.extract_download_url_from_catalog_dialog_html(html, preferred_filename="target.msu"),
            "https://catalog.s.download.windowsupdate.com/c/target.msu",
        )
        self.assertEqual(
            vm_create.extract_download_url_from_catalog_dialog_html(html),
            "https://catalog.s.download.windowsupdate.com/c/other.msu",
        )

        # 2. Seed import, offline strict fail-closed vs offline cache-hit, and Express ISO packaging.
        with tempfile.TemporaryDirectory(prefix="vag-test-py-updates-", dir="/tmp") as td:
            root = Path(td)
            seed_dir = root / "seed"
            cache_dir = root / "cache"
            seed_dir.mkdir()

            payload = b"MSCF" + b"cli-synthetic-update-" * 32
            sha = hashlib.sha256(payload).hexdigest()
            (seed_dir / "windows6.1-kb4490628-x64_cli.msu").write_bytes(payload)

            cat_path = root / "cat.json"
            cat_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "entries": [
                            {
                                "enabled": True,
                                "guest": "win7",
                                "arch": "x64",
                                "minBuild": 7601,
                                "maxBuild": 7601,
                                "order": 1,
                                "kb": "KB4490628",
                                "title": "CLI SSU",
                                "updateId": "00000000-0000-0000-0000-000000000001",
                                "filename": "windows6.1-kb4490628-x64_cli.msu",
                                "isoFilename": "01_KB4490628_x64.msu",
                                "bytes": len(payload),
                                "sha256": sha,
                                "url": "https://catalog.s.download.windowsupdate.com/c/cli.msu",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # Offline mode with empty cache & no seed MUST fail closed.
            with self.assertRaises(vm_create.UpdateNetworkError):
                vm_create.ensure_updates_staged(
                    guest="win7",
                    arch="x64",
                    build=7601,
                    mode="offline",
                    cache_dir=cache_dir,
                    seed_dir=root / "nonexistent-seed",
                    catalog_path=cat_path,
                )

            # Offline mode with valid seed imports to cache and stages cleanly.
            staged, meta = vm_create.ensure_updates_staged(
                guest="win7",
                arch="x64",
                build=7601,
                mode="offline",
                cache_dir=cache_dir,
                seed_dir=seed_dir,
                catalog_path=cat_path,
            )
            self.assertEqual(len(staged), 1)
            self.assertEqual(meta["imported_from_seed"], 1)
            self.assertEqual(meta["status"], "cached")

            # Second offline call without seed reuses persistent cache with 0 imports.
            staged2, meta2 = vm_create.ensure_updates_staged(
                guest="win7",
                arch="x64",
                build=7601,
                mode="offline",
                cache_dir=cache_dir,
                seed_dir=root / "nonexistent-seed",
                catalog_path=cat_path,
            )
            self.assertEqual(len(staged2), 1)
            self.assertEqual(meta2["imported_from_seed"], 0)
            self.assertEqual(meta2["status"], "cached")

            # Build Express ISO via CLI helper and verify Joliet-safe updates/ + VAG_HAS_UPDATES=1.
            out_iso = root / "cli-express.iso"
            info = vm_create.build_express_setup_iso(
                output_iso=out_iso,
                guest="win7",
                arch="x64",
                build="7601",
                installer_kind="wim",
                autounattend_bytes=b"<unattend/>",
                guest_tools_mode="skip",
                guest_tools_source=None,
                with_harness=False,
                harness_dir=None,
                driver_dir=None,
                compact_os="off",
                cleanup_dism=False,
                auto_reboot=True,
                staged_updates=staged2,
            )
            self.assertEqual(info["bundled_updates"], 1)
            with iso_inspect.mount_iso_readonly(out_iso) as mnt:
                cfg_p = iso_inspect.find_ci(mnt.mount_point, "express", "express.cfg")
                assert cfg_p is not None
                self.assertIn("VAG_HAS_UPDATES=1", cfg_p.read_text(encoding="ascii"))
                msu_p = iso_inspect.find_ci(mnt.mount_point, "updates", "01_KB4490628_x64.msu")
                assert msu_p is not None
                self.assertEqual(msu_p.read_bytes(), payload)
                mf_p = iso_inspect.find_ci(mnt.mount_point, "updates", "manifest.json")
                assert mf_p is not None
                self.assertEqual(json.loads(mf_p.read_text(encoding="utf-8"))["updates"][0]["sha256"], sha)

            # Reject >60-char Joliet isoFilename.
            with self.assertRaises(vm_create.UpdateIntegrityError):
                vm_create.build_express_setup_iso(
                    output_iso=root / "bad-joliet.iso",
                    guest="win7",
                    arch="x64",
                    build="7601",
                    installer_kind="wim",
                    autounattend_bytes=b"<unattend/>",
                    guest_tools_mode="skip",
                    guest_tools_source=None,
                    with_harness=False,
                    harness_dir=None,
                    driver_dir=None,
                    compact_os="off",
                    cleanup_dism=False,
                    auto_reboot=True,
                    staged_updates=[
                        {
                            **staged2[0],
                            "isoFilename": "windows6.1-kb4474419-v3-x64_b5614c6cea5cb4e198717789633dca16308ef79c.msu",
                        }
                    ],
                )

    def _start_mock_update_servers(self):
        """Start two local loopback servers: allowed ('ms') and disallowed ('evil')."""
        payloads = {
            "flaky503": b"MSCF" + b"flaky-503-recovery-payload-" * 128,
            "flaky_trunc": b"MSCF" + b"flaky-trunc-corrupt-payload-" * 128,
            "file1": b"MSCF" + b"partial-resume-file1-payload-" * 128,
            "file2": b"MSCF" + b"partial-resume-file2-payload-" * 128,
            "rotated": b"MSCF" + b"rotated-404-fallback-payload-" * 128,
            "evil": b"MSCF" + b"evil-redirect-payload-" * 128,
            "range_resume": b"MSCF" + (bytes(range(256)) * 800)[: 204800 - 4],
            "range_ignore": b"MSCF" + (b"range-ignore-200-fallback-" * 256),
            "range_corrupt": b"MSCF" + (b"range-corrupt-self-heal---" * 256),
        }
        state = {
            "hits": {},
            "ranges": {},
            "evil_hits": 0,
            "fail_file2": True,
            "lock": threading.Lock(),
            "evil_port": 0,
            "ms_port": 0,
        }

        class EvilHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                with state["lock"]:
                    state["evil_hits"] += 1
                body = payloads["evil"]
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        evil_srv = ThreadingHTTPServer(("127.0.0.1", 0), EvilHandler)
        state["evil_port"] = evil_srv.server_address[1]

        class MSHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _bump(self, path: str) -> int:
                with state["lock"]:
                    state["hits"][path] = state["hits"].get(path, 0) + 1
                    return state["hits"][path]

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(length) if length > 0 else b""
                self._bump(self.path)
                if self.path == "/DownloadDialog.aspx":
                    ms_port = state["ms_port"]
                    evil_port = state["evil_port"]
                    html = (
                        f"downloadInformation[0].files[0].url = 'http://127.0.0.1:{evil_port}/rotated_ok.msu'; "
                        f"downloadInformation[0].files[1].url = 'http:\\/\\/127.0.0.1:{ms_port}\\/rotated_ok.msu';"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html)))
                    self.end_headers()
                    self.wfile.write(html)
                    return
                self.send_response(404)
                self.end_headers()

            def do_GET(self):
                n = self._bump(self.path)
                rng_hdr = self.headers.get("Range")
                with state["lock"]:
                    state["ranges"].setdefault(self.path, []).append(rng_hdr)
                if self.path == "/range_resume.msu":
                    body = payloads["range_resume"]
                    total = len(body)
                    start = 0
                    if rng_hdr and rng_hdr.lower().startswith("bytes=") and rng_hdr.endswith("-"):
                        start = int(rng_hdr[6:-1])
                    if start > 0:
                        self.send_response(206)
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Range", f"bytes {start}-{total - 1}/{total}")
                        self.send_header("Content-Length", str(total - start))
                        self.send_header("Connection", "close")
                        self.end_headers()
                    else:
                        self.send_response(200)
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Length", str(total))
                        self.send_header("Connection", "close")
                        self.end_headers()
                    # Drop after 70,000 bytes on hits 1 & 2, finish cleanly on hit 3.
                    # Brief pause after flush ensures NSURLSession drains bytes before FIN.
                    if n <= 2:
                        self.wfile.write(body[start : min(total, start + 70000)])
                        self.wfile.flush()
                        time.sleep(0.08)
                        return
                    self.wfile.write(body[start:])
                    self.wfile.flush()
                    return
                if self.path == "/range_ignore_200.msu":
                    body = payloads["range_ignore"]
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/range_corrupt_heal.msu":
                    body = payloads["range_corrupt"]
                    total = len(body)
                    if rng_hdr and rng_hdr.lower().startswith("bytes=") and rng_hdr.endswith("-"):
                        start = int(rng_hdr[6:-1])
                        self.send_response(206)
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Range", f"bytes {start}-{total - 1}/{total}")
                        self.send_header("Content-Length", str(total - start))
                        self.end_headers()
                        self.wfile.write(body[start:])
                        return
                    self.send_response(200)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(total))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/flaky503.msu":
                    if n <= 2:
                        self.send_response(503)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    body = payloads["flaky503"]
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/flaky_trunc.msu":
                    body = payloads["flaky_trunc"]
                    if n == 1:
                        # Truncated body (closes early after half the bytes).
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body[: len(body) // 2])
                        self.wfile.flush()
                        return
                    if n == 2:
                        # Corrupted byte -> exact length, SHA-256 mismatch.
                        bad = bytearray(body)
                        bad[-1] ^= 0xFF
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(bad)))
                        self.end_headers()
                        self.wfile.write(bytes(bad))
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/file1.msu":
                    body = payloads["file1"]
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/file2.msu":
                    with state["lock"]:
                        should_fail = state["fail_file2"]
                    if should_fail:
                        self.send_response(503)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    body = payloads["file2"]
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/rotated_404.msu":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/rotated_ok.msu":
                    body = payloads["rotated"]
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/evil_redirect.msu":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{state['evil_port']}/evil.msu")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/slow_503.msu":
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

        ms_srv = ThreadingHTTPServer(("127.0.0.1", 0), MSHandler)
        state["ms_port"] = ms_srv.server_address[1]

        t_evil = threading.Thread(target=evil_srv.serve_forever, daemon=True)
        t_ms = threading.Thread(target=ms_srv.serve_forever, daemon=True)
        t_evil.start()
        t_ms.start()
        return ms_srv, evil_srv, state, payloads

    def test_python_cli_download_retry_fallback_partial_resume_and_redirect_failfast(self) -> None:
        ms_srv, evil_srv, state, payloads = self._start_mock_update_servers()
        ms_port = state["ms_port"]

        def _test_allowed_url(url: str) -> bool:
            parsed = urllib.parse.urlparse(url)
            return parsed.scheme == "http" and parsed.hostname == "127.0.0.1" and parsed.port == ms_port

        def _mk_entry(order: int, kb: str, fname: str, iso_name: str, data: bytes, url_path: str, uid: str = ""):
            return {
                "enabled": True,
                "guest": "win7",
                "arch": "x64",
                "minBuild": 7601,
                "maxBuild": 7601,
                "order": order,
                "kb": kb,
                "title": kb,
                "updateId": uid,
                "filename": fname,
                "isoFilename": iso_name,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "url": f"http://127.0.0.1:{ms_port}{url_path}",
            }

        try:
            with tempfile.TemporaryDirectory(prefix="vag-test-py-retry-", dir="/tmp") as td:
                root = Path(td)
                with mock.patch.object(vm_create, "is_allowed_update_url", side_effect=_test_allowed_url):
                    # (a) 2x HTTP 503 AND 1x truncation + 1x SHA-256 mismatch both auto-recover on attempt 3.
                    cat_a = root / "cat-a.json"
                    cat_a.write_text(
                        json.dumps(
                            {
                                "schemaVersion": 1,
                                "downloadDialogURL": f"http://127.0.0.1:{ms_port}/DownloadDialog.aspx",
                                "entries": [
                                    _mk_entry(1, "KB4490628", "flaky503.msu", "01_KB4490628_x64.msu", payloads["flaky503"], "/flaky503.msu"),
                                    _mk_entry(2, "KB4474419", "flaky_trunc.msu", "02_KB4474419_x64.msu", payloads["flaky_trunc"], "/flaky_trunc.msu"),
                                ],
                            }
                        ),
                        encoding="utf-8",
                    )
                    cache_a = root / "cache-a"
                    progress_msgs = []
                    staged_a, meta_a = vm_create.ensure_updates_staged(
                        guest="win7",
                        arch="x64",
                        build=7601,
                        mode="require",
                        cache_dir=cache_a,
                        catalog_path=cat_a,
                        retry_delays=(0.01, 0.01),
                        progress_cb=progress_msgs.append,
                    )
                    self.assertEqual(len(staged_a), 2)
                    self.assertEqual(state["hits"].get("/flaky503.msu"), 3)
                    self.assertEqual(state["hits"].get("/flaky_trunc.msu"), 3)
                    self.assertEqual(meta_a["retried_attempts"], 4)
                    self.assertTrue(any("retrying update 1 of 2" in m for m in progress_msgs))
                    self.assertTrue(any("retrying update 2 of 2" in m for m in progress_msgs))
                    self.assertEqual(list(cache_a.rglob("*.part")), [])

                    # (b) File 1 succeeds, File 2 fails all retries -> File 1 stays cached, 0 .part left,
                    #     and retry only fetches File 2 (0 extra hits to File 1!).
                    cat_b = root / "cat-b.json"
                    cat_b.write_text(
                        json.dumps(
                            {
                                "schemaVersion": 1,
                                "downloadDialogURL": f"http://127.0.0.1:{ms_port}/DownloadDialog.aspx",
                                "entries": [
                                    _mk_entry(1, "KB4490628", "file1.msu", "01_KB4490628_x64.msu", payloads["file1"], "/file1.msu"),
                                    _mk_entry(2, "KB4474419", "file2.msu", "02_KB4474419_x64.msu", payloads["file2"], "/file2.msu"),
                                ],
                            }
                        ),
                        encoding="utf-8",
                    )
                    cache_b = root / "cache-b"
                    with self.assertRaises(vm_create.UpdateNetworkError) as ctx_b:
                        vm_create.ensure_updates_staged(
                            guest="win7",
                            arch="x64",
                            build=7601,
                            mode="require",
                            cache_dir=cache_b,
                            catalog_path=cat_b,
                            retry_delays=(0.01, 0.01),
                            progress_cb=lambda _m: None,
                        )
                    self.assertIn("1 of 2 updates saved", str(ctx_b.exception))
                    self.assertEqual(state["hits"].get("/file1.msu"), 1)
                    self.assertEqual(state["hits"].get("/file2.msu"), 3)
                    self.assertEqual(list(cache_b.rglob("*.part")), [])
                    # Flip server so file 2 succeeds -> retry skips file 1!
                    with state["lock"]:
                        state["fail_file2"] = False
                    staged_b, meta_b = vm_create.ensure_updates_staged(
                        guest="win7",
                        arch="x64",
                        build=7601,
                        mode="require",
                        cache_dir=cache_b,
                        catalog_path=cat_b,
                        retry_delays=(0.01, 0.01),
                        progress_cb=lambda _m: None,
                    )
                    self.assertEqual(len(staged_b), 2)
                    self.assertEqual(state["hits"].get("/file1.msu"), 1, "Retry must NOT re-download already-cached File 1")
                    self.assertEqual(state["hits"].get("/file2.msu"), 4)
                    self.assertEqual(meta_b["downloaded_kbs"], ["KB4474419"])

                    # (c) HTTP 404 -> DownloadDialog.aspx fallback auto-recovery (ignoring disallowed link in HTML).
                    cat_c = root / "cat-c.json"
                    cat_c.write_text(
                        json.dumps(
                            {
                                "schemaVersion": 1,
                                "downloadDialogURL": f"http://127.0.0.1:{ms_port}/DownloadDialog.aspx",
                                "entries": [
                                    _mk_entry(
                                        1,
                                        "KB3140245",
                                        "rotated_ok.msu",
                                        "03_KB3140245_x64.msu",
                                        payloads["rotated"],
                                        "/rotated_404.msu",
                                        uid="15561620-b712-4a0e-8de8-f0c27b3a007a",
                                    ),
                                ],
                            }
                        ),
                        encoding="utf-8",
                    )
                    cache_c = root / "cache-c"
                    staged_c, meta_c = vm_create.ensure_updates_staged(
                        guest="win7",
                        arch="x64",
                        build=7601,
                        mode="require",
                        cache_dir=cache_c,
                        catalog_path=cat_c,
                        retry_delays=(0.01, 0.01),
                        progress_cb=lambda _m: None,
                    )
                    self.assertEqual(len(staged_c), 1)
                    self.assertTrue(meta_c["fallback_used"])
                    self.assertEqual(state["hits"].get("/rotated_404.msu"), 1, "404 must trigger fallback immediately without 3x retries")
                    self.assertEqual(state["hits"].get("/DownloadDialog.aspx"), 1)
                    self.assertEqual(state["hits"].get("/rotated_ok.msu"), 1)
                    self.assertEqual(state["evil_hits"], 0)

                    # (d) Off-Microsoft redirect fails fast with UpdateSecurityError (0 retries, 0 evil hits).
                    cat_d = root / "cat-d.json"
                    cat_d.write_text(
                        json.dumps(
                            {
                                "schemaVersion": 1,
                                "downloadDialogURL": f"http://127.0.0.1:{ms_port}/DownloadDialog.aspx",
                                "entries": [
                                    _mk_entry(
                                        1,
                                        "KB4490628",
                                        "evil_redirect.msu",
                                        "01_KB4490628_x64.msu",
                                        payloads["evil"],
                                        "/evil_redirect.msu",
                                        uid="e45cd0f7-e37e-405e-8204-ade6d492b713",
                                    ),
                                ],
                            }
                        ),
                        encoding="utf-8",
                    )
                    cache_d = root / "cache-d"
                    with self.assertRaises(vm_create.UpdateSecurityError):
                        vm_create.ensure_updates_staged(
                            guest="win7",
                            arch="x64",
                            build=7601,
                            mode="require",
                            cache_dir=cache_d,
                            catalog_path=cat_d,
                            retry_delays=(0.01, 0.01),
                            progress_cb=lambda _m: None,
                        )
                    self.assertEqual(state["hits"].get("/evil_redirect.msu"), 1, "Off-Microsoft redirect must fail fast without retrying")
                    self.assertEqual(state["evil_hits"], 0, "Disallowed redirect host must never be contacted")
                    self.assertEqual(list(cache_d.rglob("*.part")), [])

                    # (e) HTTP Range 206 mid-stream drop + resume (2 drops across 200 KiB payload).
                    cat_e = root / "cat-e.json"
                    cat_e.write_text(
                        json.dumps(
                            {
                                "schemaVersion": 1,
                                "downloadDialogURL": f"http://127.0.0.1:{ms_port}/DownloadDialog.aspx",
                                "entries": [
                                    _mk_entry(1, "KB4474419", "range_resume.msu", "02_KB4474419_x64.msu", payloads["range_resume"], "/range_resume.msu"),
                                ],
                            }
                        ),
                        encoding="utf-8",
                    )
                    cache_e = root / "cache-e"
                    resume_msgs = []
                    staged_e, _ = vm_create.ensure_updates_staged(
                        guest="win7",
                        arch="x64",
                        build=7601,
                        mode="require",
                        cache_dir=cache_e,
                        catalog_path=cat_e,
                        retry_delays=(0.01, 0.01),
                        progress_cb=resume_msgs.append,
                    )
                    self.assertEqual(len(staged_e), 1)
                    self.assertEqual(Path(staged_e[0]["localPath"]).read_bytes(), payloads["range_resume"])
                    self.assertEqual(
                        state["ranges"].get("/range_resume.msu"),
                        [None, "bytes=70000-", "bytes=140000-"],
                    )
                    self.assertTrue(any("resuming update 1 of 1" in m for m in resume_msgs))
                    self.assertEqual(list(cache_e.rglob("*.partial")), [])

                    # (f) Server ignores Range and replies 200 OK -> truncates .partial and completes cleanly.
                    cat_f = root / "cat-f.json"
                    cat_f.write_text(
                        json.dumps(
                            {
                                "schemaVersion": 1,
                                "downloadDialogURL": f"http://127.0.0.1:{ms_port}/DownloadDialog.aspx",
                                "entries": [
                                    _mk_entry(1, "KB4490628", "range_ignore.msu", "01_KB4490628_x64.msu", payloads["range_ignore"], "/range_ignore_200.msu"),
                                ],
                            }
                        ),
                        encoding="utf-8",
                    )
                    cache_f = root / "cache-f"
                    half_ignore = len(payloads["range_ignore"]) // 2
                    pre_partial_f = cache_f / "KB4490628" / "x64" / "range_ignore.msu.partial"
                    pre_partial_f.parent.mkdir(parents=True, exist_ok=True)
                    pre_partial_f.write_bytes(payloads["range_ignore"][:half_ignore])
                    staged_f, _ = vm_create.ensure_updates_staged(
                        guest="win7",
                        arch="x64",
                        build=7601,
                        mode="require",
                        cache_dir=cache_f,
                        catalog_path=cat_f,
                        retry_delays=(0.01, 0.01),
                        progress_cb=lambda _m: None,
                    )
                    self.assertEqual(Path(staged_f[0]["localPath"]).read_bytes(), payloads["range_ignore"])
                    self.assertEqual(state["ranges"].get("/range_ignore_200.msu"), [f"bytes={half_ignore}-"])
                    self.assertEqual(list(cache_f.rglob("*.partial")), [])

                    # (g) Corrupt pre-existing .partial -> 206 finishes, SHA-256 fails, unlinks .partial,
                    #     and next attempt downloads cleanly from byte 0 without Range.
                    cat_g = root / "cat-g.json"
                    cat_g.write_text(
                        json.dumps(
                            {
                                "schemaVersion": 1,
                                "downloadDialogURL": f"http://127.0.0.1:{ms_port}/DownloadDialog.aspx",
                                "entries": [
                                    _mk_entry(1, "KB3140245", "range_corrupt.msu", "03_KB3140245_x64.msu", payloads["range_corrupt"], "/range_corrupt_heal.msu"),
                                ],
                            }
                        ),
                        encoding="utf-8",
                    )
                    cache_g = root / "cache-g"
                    half_corrupt = len(payloads["range_corrupt"]) // 2
                    corrupt_prefix = bytearray(payloads["range_corrupt"][:half_corrupt])
                    corrupt_prefix[10] ^= 0xFF
                    pre_partial_g = cache_g / "KB3140245" / "x64" / "range_corrupt.msu.partial"
                    pre_partial_g.parent.mkdir(parents=True, exist_ok=True)
                    pre_partial_g.write_bytes(bytes(corrupt_prefix))
                    staged_g, _ = vm_create.ensure_updates_staged(
                        guest="win7",
                        arch="x64",
                        build=7601,
                        mode="require",
                        cache_dir=cache_g,
                        catalog_path=cat_g,
                        retry_delays=(0.01, 0.01),
                        progress_cb=lambda _m: None,
                    )
                    self.assertEqual(Path(staged_g[0]["localPath"]).read_bytes(), payloads["range_corrupt"])
                    self.assertEqual(state["ranges"].get("/range_corrupt_heal.msu"), [f"bytes={half_corrupt}-", None])
                    self.assertEqual(list(cache_g.rglob("*.partial")), [])
        finally:
            ms_srv.shutdown()
            evil_srv.shutdown()
            ms_srv.server_close()
            evil_srv.server_close()

    def test_objc_catalog_download_retry_fallback_partial_resume_cancel_and_redirect(self) -> None:
        ms_srv, evil_srv, state, payloads = self._start_mock_update_servers()
        ms_port = state["ms_port"]

        def _mk_entry(order: int, kb: str, fname: str, iso_name: str, data: bytes, url_path: str, uid: str = ""):
            return {
                "enabled": True,
                "guest": "win7",
                "arch": "x64",
                "minBuild": 7601,
                "maxBuild": 7601,
                "order": order,
                "kb": kb,
                "title": kb,
                "updateId": uid,
                "filename": fname,
                "isoFilename": iso_name,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "url": f"http://127.0.0.1:{ms_port}{url_path}",
            }

        objc_retry_probe = r'''
#import <Foundation/Foundation.h>
#import "VIMWindowsUpdateCatalog.h"

#define EXPECT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static BOOL runDownloadSync(NSArray<VIMWindowsUpdateEntry *> *entries,
                            NSURL *cacheDir,
                            NSMutableArray<NSString *> *msgs,
                            NSArray<NSDictionary<NSString *, id> *> **outStaged,
                            NSError **outErr) {
    __block BOOL done = NO;
    __block BOOL okRes = NO;
    __block NSArray<NSDictionary<NSString *, id> *> *stagedRes = nil;
    __block NSError *errRes = nil;

    [VIMWindowsUpdateCatalog ensureEntriesCached:entries
                                  cacheDirectory:cacheDir
                                  statusProgress:^(VIMWindowsUpdateProgress *st) {
                                      if (msgs && st.statusMessage.length) {
                                          [msgs addObject:st.statusMessage];
                                      }
                                  }
                                      completion:^(BOOL ok, NSArray<NSDictionary<NSString *, id> *> *staged, NSError *err) {
                                          okRes = ok;
                                          stagedRes = staged;
                                          errRes = err;
                                          done = YES;
                                      }];
    NSDate *limit = [NSDate dateWithTimeIntervalSinceNow:15.0];
    while (!done && [limit timeIntervalSinceNow] > 0) {
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    }
    if (!done) {
        fprintf(stderr, "FAIL: timed out waiting for ensureEntriesCached completion\n");
        return NO;
    }
    if (outStaged) *outStaged = stagedRes;
    if (outErr) *outErr = errRes;
    return okRes;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 5) {
            fprintf(stderr, "usage: retry_probe <ms_port> <mode> <catalog.json> <cache_dir>\n");
            return 2;
        }
        NSInteger msPort = atoi(argv[1]);
        NSString *mode = [NSString stringWithUTF8String:argv[2]];
        NSURL *catURL = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[3]]];
        NSURL *cacheDir = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[4]] isDirectory:YES];
        NSURL *dialogURL = [NSURL URLWithString:[NSString stringWithFormat:@"http://127.0.0.1:%ld/DownloadDialog.aspx", (long)msPort]];

        if ([mode isEqualToString:@"cancel_backoff"]) {
            [VIMWindowsUpdateCatalog setTestingAllowedLoopbackPort:msPort dialogURL:dialogURL retryDelays:@[@5.0, @5.0]];
            NSError *err = nil;
            NSArray<VIMWindowsUpdateEntry *> *entries = [VIMWindowsUpdateCatalog entriesForGuest:@"win7" arch:@"x64" build:7601 catalogURL:catURL error:&err];
            EXPECT(entries.count == 1 && !err, "cancel_backoff catalog loads");

            __block BOOL done = NO;
            __block BOOL okRes = YES;
            __block NSError *errRes = nil;
            __block VIMWindowsUpdateDownloadHandle *handle = nil;
            __block BOOL cancelSent = NO;
            NSTimeInterval t0 = NSProcessInfo.processInfo.systemUptime;

            handle = [VIMWindowsUpdateCatalog ensureEntriesCached:entries
                                                   cacheDirectory:cacheDir
                                                   statusProgress:^(VIMWindowsUpdateProgress *st) {
                                                       if (st.retrying && !cancelSent) {
                                                           cancelSent = YES;
                                                           dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.05 * NSEC_PER_SEC)),
                                                                          dispatch_get_main_queue(), ^{
                                                                              [handle cancel];
                                                                          });
                                                       }
                                                   }
                                                       completion:^(BOOL ok, NSArray<NSDictionary<NSString *, id> *> *staged, NSError *dlErr) {
                                                           (void)staged;
                                                           okRes = ok;
                                                           errRes = dlErr;
                                                           done = YES;
                                                       }];
            NSDate *limit = [NSDate dateWithTimeIntervalSinceNow:4.0];
            while (!done && [limit timeIntervalSinceNow] > 0) {
                [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
            }
            NSTimeInterval elapsed = NSProcessInfo.processInfo.systemUptime - t0;
            EXPECT(done && cancelSent, "cancel_backoff observed retry and completed");
            EXPECT(!okRes, "cancelled download must report ok=NO");
            EXPECT(errRes && [errRes.domain isEqualToString:NSCocoaErrorDomain] && errRes.code == NSUserCancelledError,
                   "cancelled download must return NSUserCancelledError");
            EXPECT(elapsed < 1.5, "cancel during 5s backoff must wake up immediately (<1.5s)");
            return 0;
        }

        [VIMWindowsUpdateCatalog setTestingAllowedLoopbackPort:msPort dialogURL:dialogURL retryDelays:@[@0.02, @0.02]];
        NSError *err = nil;
        NSArray<VIMWindowsUpdateEntry *> *entries = [VIMWindowsUpdateCatalog entriesForGuest:@"win7" arch:@"x64" build:7601 catalogURL:catURL error:&err];
        EXPECT(entries.count > 0 && !err, "catalog entries loaded");

        NSMutableArray<NSString *> *msgs = [NSMutableArray array];
        NSArray<NSDictionary<NSString *, id> *> *staged = nil;
        NSError *dlErr = nil;
        BOOL ok = runDownloadSync(entries, cacheDir, msgs, &staged, &dlErr);

        if ([mode isEqualToString:@"expect_retry_ok"]) {
            EXPECT(ok && staged.count == 2 && !dlErr, "flaky 503 + trunc/sha256 entries auto-recover");
            BOOL sawRetry = NO;
            for (NSString *m in msgs) {
                if ([m containsString:@"Connection interrupted — retrying update"]) {
                    sawRetry = YES;
                    break;
                }
            }
            EXPECT(sawRetry, "emitted calm retry status message");
            return 0;
        }
        if ([mode isEqualToString:@"expect_partial_fail"]) {
            EXPECT(!ok && dlErr != nil, "file 2 exhaustion fails cleanly");
            NSNumber *saved = dlErr.userInfo[VIMWindowsUpdateCompletedCountKey];
            NSString *summary = dlErr.userInfo[VIMWindowsUpdateSummaryReasonKey];
            EXPECT(saved && saved.unsignedIntegerValue == 1, "completed count reports 1 saved update");
            EXPECT(summary.length > 0, "user-friendly summary reason populated");
            return 0;
        }
        if ([mode isEqualToString:@"expect_resume_ok"]) {
            EXPECT(ok && staged.count == 2 && !dlErr, "resume succeeds with both updates staged");
            return 0;
        }
        if ([mode isEqualToString:@"expect_fallback_ok"]) {
            EXPECT(ok && staged.count == 1 && !dlErr, "404 triggers DownloadDialog fallback and succeeds");
            return 0;
        }
        if ([mode isEqualToString:@"expect_redirect_fail"]) {
            EXPECT(!ok && dlErr != nil, "off-Microsoft redirect fails");
            EXPECT([dlErr.domain isEqualToString:VIMWindowsUpdateCatalogErrorDomain] && dlErr.code == 10,
                   "blocked redirect returns security error code 10");
            return 0;
        }
        if ([mode isEqualToString:@"expect_range_resume_ok"]) {
            EXPECT(ok && staged.count == 1 && !dlErr, "HTTP Range 206 mid-stream resume succeeds");
            BOOL sawResume = NO;
            for (NSString *m in msgs) {
                if ([m containsString:@"Connection interrupted — resuming update"]) {
                    sawResume = YES;
                    break;
                }
            }
            EXPECT(sawResume, "emitted calm resuming status message");
            return 0;
        }
        if ([mode isEqualToString:@"expect_single_ok"]) {
            EXPECT(ok && staged.count == 1 && !dlErr, "single entry download/heal succeeds");
            return 0;
        }
        fprintf(stderr, "unknown mode: %s\n", mode.UTF8String);
        return 3;
    }
}
'''

        try:
            with tempfile.TemporaryDirectory(prefix="vag-test-objc-retry-", dir="/tmp") as td:
                root = Path(td)
                src = root / "retry_probe.m"
                bin_path = root / "retry_probe"
                src.write_text(objc_retry_probe, encoding="utf-8")
                subprocess.run(
                    (
                        "xcrun", "clang", "-fobjc-arc",
                        "-DVAG_TESTING_UPDATE_CATALOG",
                        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                        "-I", str(VIM_DIR),
                        str(src),
                        str(VIM_DIR / "VIMWindowsUpdateCatalog.m"),
                        "-framework", "Cocoa",
                        "-o", str(bin_path),
                    ),
                    check=True,
                )

                def _run_probe(mode: str, entries_list, cache_dir: Path) -> None:
                    cat_p = root / f"cat-{mode}.json"
                    cat_p.write_text(json.dumps({"schemaVersion": 1, "entries": entries_list}), encoding="utf-8")
                    res = subprocess.run(
                        [str(bin_path), str(ms_port), mode, str(cat_p), str(cache_dir)],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(res.returncode, 0, msg=f"ObjC probe {mode} failed:\n{res.stderr}")

                # (a) 2x 503 + trunc/SHA-256 auto-recovery
                cache_a = root / "objc-cache-a"
                _run_probe(
                    "expect_retry_ok",
                    [
                        _mk_entry(1, "KB4490628", "flaky503.msu", "01_KB4490628_x64.msu", payloads["flaky503"], "/flaky503.msu"),
                        _mk_entry(2, "KB4474419", "flaky_trunc.msu", "02_KB4474419_x64.msu", payloads["flaky_trunc"], "/flaky_trunc.msu"),
                    ],
                    cache_a,
                )
                self.assertEqual(state["hits"].get("/flaky503.msu"), 3)
                self.assertEqual(state["hits"].get("/flaky_trunc.msu"), 3)
                self.assertEqual(list(cache_a.rglob("*.part")), [])

                # (b) Partial progress preserved across failure & resume
                cache_b = root / "objc-cache-b"
                entries_b = [
                    _mk_entry(1, "KB4490628", "file1.msu", "01_KB4490628_x64.msu", payloads["file1"], "/file1.msu"),
                    _mk_entry(2, "KB4474419", "file2.msu", "02_KB4474419_x64.msu", payloads["file2"], "/file2.msu"),
                ]
                _run_probe("expect_partial_fail", entries_b, cache_b)
                self.assertEqual(state["hits"].get("/file1.msu"), 1)
                self.assertEqual(state["hits"].get("/file2.msu"), 3)
                self.assertEqual(list(cache_b.rglob("*.part")), [])

                with state["lock"]:
                    state["fail_file2"] = False
                _run_probe("expect_resume_ok", entries_b, cache_b)
                self.assertEqual(state["hits"].get("/file1.msu"), 1, "ObjC retry must skip cached File 1")
                self.assertEqual(state["hits"].get("/file2.msu"), 4)

                # (c) 404 -> DownloadDialog.aspx fallback recovery
                cache_c = root / "objc-cache-c"
                _run_probe(
                    "expect_fallback_ok",
                    [
                        _mk_entry(
                            1,
                            "KB3140245",
                            "rotated_ok.msu",
                            "03_KB3140245_x64.msu",
                            payloads["rotated"],
                            "/rotated_404.msu",
                            uid="15561620-b712-4a0e-8de8-f0c27b3a007a",
                        )
                    ],
                    cache_c,
                )
                self.assertEqual(state["hits"].get("/rotated_404.msu"), 1)
                self.assertEqual(state["hits"].get("/DownloadDialog.aspx"), 1)
                self.assertEqual(state["hits"].get("/rotated_ok.msu"), 1)
                self.assertEqual(state["evil_hits"], 0)

                # (d) Off-Microsoft redirect fails fast with 0 retries & 0 evil hits
                cache_d = root / "objc-cache-d"
                _run_probe(
                    "expect_redirect_fail",
                    [
                        _mk_entry(
                            1,
                            "KB4490628",
                            "evil_redirect.msu",
                            "01_KB4490628_x64.msu",
                            payloads["evil"],
                            "/evil_redirect.msu",
                            uid="e45cd0f7-e37e-405e-8204-ade6d492b713",
                        )
                    ],
                    cache_d,
                )
                self.assertEqual(state["hits"].get("/evil_redirect.msu"), 1)
                self.assertEqual(state["evil_hits"], 0)
                self.assertEqual(list(cache_d.rglob("*.part")), [])

                # (e) Instant cancel during 5s retry backoff
                cache_e = root / "objc-cache-e"
                _run_probe(
                    "cancel_backoff",
                    [_mk_entry(1, "KB4490628", "slow_503.msu", "01_KB4490628_x64.msu", payloads["file1"], "/slow_503.msu")],
                    cache_e,
                )
                self.assertEqual(state["hits"].get("/slow_503.msu"), 1)
                self.assertEqual(list(cache_e.rglob("*.part")), [])

                # (f) ObjC HTTP Range 206 mid-stream drop + resume across 2 drops
                cache_f = root / "objc-cache-f"
                _run_probe(
                    "expect_range_resume_ok",
                    [_mk_entry(1, "KB4474419", "range_resume.msu", "02_KB4474419_x64.msu", payloads["range_resume"], "/range_resume.msu")],
                    cache_f,
                )
                self.assertEqual(
                    (cache_f / "KB4474419" / "x64" / "range_resume.msu").read_bytes(),
                    payloads["range_resume"],
                )
                self.assertEqual(
                    state["ranges"].get("/range_resume.msu"),
                    [None, "bytes=70000-", "bytes=140000-"],
                )
                self.assertEqual(list(cache_f.rglob("*.partial")), [])

                # (g) ObjC server-ignores-Range 200 OK fallback
                cache_g = root / "objc-cache-g"
                half_ignore = len(payloads["range_ignore"]) // 2
                pre_g = cache_g / "KB4490628" / "x64" / "range_ignore.msu.partial"
                pre_g.parent.mkdir(parents=True, exist_ok=True)
                pre_g.write_bytes(payloads["range_ignore"][:half_ignore])
                _run_probe(
                    "expect_single_ok",
                    [_mk_entry(1, "KB4490628", "range_ignore.msu", "01_KB4490628_x64.msu", payloads["range_ignore"], "/range_ignore_200.msu")],
                    cache_g,
                )
                self.assertEqual(
                    (cache_g / "KB4490628" / "x64" / "range_ignore.msu").read_bytes(),
                    payloads["range_ignore"],
                )
                self.assertEqual(state["ranges"].get("/range_ignore_200.msu"), [f"bytes={half_ignore}-"])
                self.assertEqual(list(cache_g.rglob("*.partial")), [])

                # (h) ObjC corrupt .partial self-heal (206 fails SHA-256 -> unlink -> clean 200 full retry)
                cache_h = root / "objc-cache-h"
                half_corrupt = len(payloads["range_corrupt"]) // 2
                corrupt_prefix = bytearray(payloads["range_corrupt"][:half_corrupt])
                corrupt_prefix[10] ^= 0xFF
                pre_h = cache_h / "KB3140245" / "x64" / "range_corrupt.msu.partial"
                pre_h.parent.mkdir(parents=True, exist_ok=True)
                pre_h.write_bytes(bytes(corrupt_prefix))
                _run_probe(
                    "expect_single_ok",
                    [_mk_entry(1, "KB3140245", "range_corrupt.msu", "03_KB3140245_x64.msu", payloads["range_corrupt"], "/range_corrupt_heal.msu")],
                    cache_h,
                )
                self.assertEqual(
                    (cache_h / "KB3140245" / "x64" / "range_corrupt.msu").read_bytes(),
                    payloads["range_corrupt"],
                )
                self.assertEqual(state["ranges"].get("/range_corrupt_heal.msu"), [f"bytes={half_corrupt}-", None])
                self.assertEqual(list(cache_h.rglob("*.partial")), [])
        finally:
            ms_srv.shutdown()
            evil_srv.shutdown()
            ms_srv.server_close()
            evil_srv.server_close()


if __name__ == "__main__":
    unittest.main()
