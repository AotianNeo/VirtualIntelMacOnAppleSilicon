"""Comprehensive Slice 2 tests for PR #30 Express Install UX core:

1. Objective-C probe compiling real VIMWindowsProfiles.h + VIMExpressInstallState.m:
   - Username/password/product-key validators & Aero eligibility
   - sources/ei.cfg parsing + Retail vs Volume KMS GVLK selection
   - Autounattend XML across Vista (6002), Win7 (7601), Win8.1 (9600), Win10 (19045)
     (PlainText=false UTF-16LE Base64, LogonCount=8 bridge, P0-1 local-copy stage-express.cmd)
   - XP WINNT.SIF optional product key injection
   - Zero-TOCTOU 0700/0600 + NSURLIsExcludedFromBackupKey on express-setup.iso & floppy
   - VIMExpressInstallState atomic persistence, monotonic progress, staged=true, dynamic timeline,
     CLI fallback synthesis, NT5 exclusion
2. Objective-C probe compiling real VIMWindowsGuestAgent.m + VIMMachine.m:
   - Real UNIX-socket COM2 `express-event` firing `onExpressEvent` WITHOUT setting `connected=YES`
   - Resident `hello`/`status` parsing of all 11 Express/Aero fields + `diagnosticState`
   - VIMMachine zero-TOCTOU 0600 + backup-excluded staging, `retireWindowsExpressMedia:`,
     P1-6 canonical-path guarded Slot 0 auto-eject (matching vs swapped ISO), and
     `abandonWindowsExpressInstall:` (never touches Slot 0)
3. Python CLI parity tests against Source/tools/vag-vm-create.py:
   - 100% parity with VIMWindowsProfiles.h validators, XML, Base64 password, LogonCount=8,
     P0-1 local-copy stage-express.cmd, 0600 ISO/floppy permissions, `--no-auto-logon`,
     State/ExpressInstall.plist generation (zero secrets), and Server 2008 update exclusion.
"""

from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_DIR = REPO_ROOT / "Source"
VIM_DIR = SOURCE_DIR / "VirtualIntelMac"
TOOLS_DIR = SOURCE_DIR / "tools"
EXPRESS_TEMPLATES_DIR = TOOLS_DIR / "ExpressInstall"


def _load_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
vag_create = _load_module("vag_vm_create_express_ux_test", TOOLS_DIR / "vag-vm-create.py")
iso_inspect = vag_create.iso_inspect


PROFILES_AND_STATE_PROBE_M = r"""
#import <Foundation/Foundation.h>
#include <sys/stat.h>
#import "VIMWindowsProfiles.h"
#import "VIMExpressInstallState.h"

static int g_failures = 0;

#define EXPECT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

int main(int argc, const char **argv) {
    @autoreleasepool {
        if (argc < 3) {
            fprintf(stderr, "usage: probe <tmpDir> <templatesDir>\n");
            return 2;
        }
        NSString *tmpDir = [NSString stringWithUTF8String:argv[1]];
        NSString *templatesDir = [NSString stringWithUTF8String:argv[2]];

        // 1. Username validation (SAM, C:\Users\ profile collisions, DOS devices, batch metachars)
        NSString *defUser = VIMWindowsDefaultUsername();
        EXPECT(defUser.length >= 1 && defUser.length <= 20 && VIMWindowsValidateUsername(defUser, NULL),
               "VIMWindowsDefaultUsername produces a valid Windows username");
        for (NSString *good in @[@"Alice", @"John Doe", @"user_1.2-a", @"  Trim Me  ", @"12345678901234567890", @"com10"]) {
            NSError *err = nil;
            NSString *m = [NSString stringWithFormat:@"valid username rejected: %@", good];
            EXPECT(VIMWindowsValidateUsername(good, &err) && err == nil, m.UTF8String);
        }
        EXPECT([VIMWindowsSanitizedUsername(@"  Alice  ") isEqualToString:@"Alice"], "sanitized username trims spaces");
        NSArray<NSString *> *badUsers = @[
            @"", @"   ", @"123456789012345678901", @"alice.", @"...", @". .",
            @"测试", @"üser", @"a\tb", @"a\nb",
            @"a/b", @"a\\b", @"a:b", @"a@b", @"a*b", @"a?b", @"a\"b",
            @"a&b", @"a^b", @"a%b", @"a!b", @"a|b", @"a<b", @"a>b",
            @"Administrator", @"GUEST", @"DefaultAccount", @"WDAGUtilityAccount",
            @"HomeGroupUser$", @"SYSTEM", @"Local Service", @"Network Service",
            @"Anonymous Logon", @"Everyone", @"Creator Owner", @"Users", @"Administrators", @"None",
            @"Default", @"Default User", @"Public", @"All Users",
            @"CON", @"prn", @"AUX", @"nul", @"COM1", @"com9", @"LPT1", @"lpt9", @"con.txt", @"NUL.foo"
        ];
        for (NSString *bad in badUsers) {
            NSError *err = nil;
            NSString *m = [NSString stringWithFormat:@"invalid username accepted: %@", bad];
            EXPECT(!VIMWindowsValidateUsername(bad, &err) && err != nil, m.UTF8String);
        }

        // 2. Password validation & Server complexity hint
        EXPECT(VIMWindowsValidatePassword(@"", NO, NULL), "empty password valid");
        EXPECT(VIMWindowsValidatePassword(nil, YES, NULL), "nil password valid");
        NSString *p127 = [@"" stringByPaddingToLength:127 withString:@"a" startingAtIndex:0];
        NSString *p128 = [@"" stringByPaddingToLength:128 withString:@"a" startingAtIndex:0];
        EXPECT(VIMWindowsValidatePassword(p127, NO, NULL), "127-char password valid");
        EXPECT(!VIMWindowsValidatePassword(p128, NO, NULL), "128-char password rejected");
        EXPECT(!VIMWindowsValidatePassword(@"abc\ndef", NO, NULL), "newline in password rejected");
        EXPECT(VIMWindowsValidatePassword(@"密码\"123", NO, NULL), "Unicode & quote allowed on WIM");
        EXPECT(!VIMWindowsValidatePassword(@"密码", YES, NULL), "non-ASCII rejected on XP NT5");
        EXPECT(!VIMWindowsValidatePassword(@"ab\"cd", YES, NULL), "quote rejected on XP NT5");
        EXPECT(VIMWindowsValidatePassword(@"Pass_123!", YES, NULL), "ASCII password allowed on XP NT5");
        EXPECT(VIMWindowsPasswordNeedsServerComplexityHint(@"", YES), "Server empty pw needs hint");
        EXPECT(VIMWindowsPasswordNeedsServerComplexityHint(@"short", YES), "Server short pw needs hint");
        EXPECT(!VIMWindowsPasswordNeedsServerComplexityHint(@"Complex123!", YES), "Server 8+ pw no hint");
        EXPECT(!VIMWindowsPasswordNeedsServerComplexityHint(@"", NO), "Client empty pw no server hint");

        // 3. Product key normalizer
        NSError *kerr = nil;
        EXPECT([VIMWindowsNormalizeProductKey(@"", &kerr) isEqualToString:@""] && !kerr, "empty key normalizes to empty");
        EXPECT([VIMWindowsNormalizeProductKey(@"  \t  ", &kerr) isEqualToString:@""] && !kerr, "whitespace key normalizes to empty");
        EXPECT([VIMWindowsNormalizeProductKey(@"abcde12345fghij67890klmno", &kerr) isEqualToString:@"ABCDE-12345-FGHIJ-67890-KLMNO"],
               "unhyphenated lowercase key normalized");
        EXPECT([VIMWindowsNormalizeProductKey(@" abcde-12345 - fghij-67890-klmno ", &kerr) isEqualToString:@"ABCDE-12345-FGHIJ-67890-KLMNO"],
               "spaced key normalized");
        EXPECT(VIMWindowsNormalizeProductKey(@"SHORT-KEY", &kerr) == nil && kerr != nil, "short key rejected");
        EXPECT(VIMWindowsNormalizeProductKey(@"ABCDE-12345-FGHIJ-67890-KLMN!", &kerr) == nil, "punctuation key rejected");

        // 4. Aero eligibility
        EXPECT(VIMWindowsShouldEnableAeroForEdition(@"vista", 6002, @"Ultimate", NO), "Vista Ultimate Aero YES");
        EXPECT(VIMWindowsShouldEnableAeroForEdition(@"win7", 7601, @"Professional", NO), "Win7 Pro Aero YES");
        EXPECT(!VIMWindowsShouldEnableAeroForEdition(@"vista", 6002, @"HomeBasic", NO), "Vista HomeBasic Aero NO");
        EXPECT(!VIMWindowsShouldEnableAeroForEdition(@"win7", 7601, @"Starter", NO), "Win7 Starter Aero NO");
        EXPECT(!VIMWindowsShouldEnableAeroForEdition(@"vista", 6002, @"Ultimate", YES), "Server Aero NO");
        EXPECT(!VIMWindowsShouldEnableAeroForEdition(@"win8", 9200, @"Professional", NO), "Win8 Aero NO");
        EXPECT(!VIMWindowsShouldEnableAeroForEdition(@"win10", 19045, @"Professional", NO), "Win10 Aero NO");

        // 5. ei.cfg parsing & channel-aware generic keys
        NSDictionary *ei1 = VIMWindowsParseEiCfgText(@"[EditionID]\r\nEnterprise\r\n[Channel]\r\nVolume\r\n[VL]\r\n1\r\n");
        EXPECT([ei1[@"EditionID"] isEqualToString:@"Enterprise"], "ei.cfg section EditionID");
        EXPECT([ei1[@"Channel"] isEqualToString:@"Volume"], "ei.cfg section Channel");
        EXPECT([ei1[@"VL"] boolValue], "ei.cfg section VL=1");
        NSDictionary *ei2 = VIMWindowsParseEiCfgText(@"EditionID=Business\nVL=1\n");
        EXPECT([ei2[@"Channel"] isEqualToString:@"Volume"], "ei.cfg VL=1 implies Volume channel");
        EXPECT([VIMWindowsGenericInstallKeyForChannel(@"vista", @"Business", 6002, NO, @"Volume") isEqualToString:@"YFKBB-PQJJV-G996G-VWGXY-2V3X8"],
               "Vista Business Volume gets KMS GVLK");
        EXPECT([VIMWindowsGenericInstallKeyForChannel(@"vista", @"Business", 6002, NO, @"Retail") isEqualToString:@"4D2XH-PRBMM-8Q22B-K8BM3-MRW4W"],
               "Vista Business Retail gets Retail setup key");
        EXPECT([VIMWindowsGenericInstallKeyForChannel(@"win10", @"Professional", 19045, NO, @"Volume") isEqualToString:@"W269N-WFGWX-YVC9B-4J6C9-T83GX"],
               "Win10 Pro Volume gets KMS GVLK");

        // 6. Autounattend XML full matrix (Vista 6002, Win7 7601, Win8.1 9600, Win10 19045)
        BOOL pt = NO;
        NSString *emptyEnc = VIMWindowsEncodeAutounattendPassword(@"", &pt);
        EXPECT(pt == YES && emptyEnc.length == 0, "empty password encodes as PlainText=true");
        NSString *pwEnc = VIMWindowsEncodeAutounattendPassword(@"S3cr&t!", &pt);
        EXPECT(pt == NO && pwEnc.length > 0, "non-empty password encodes as PlainText=false");
        NSData *dec = [[NSData alloc] initWithBase64EncodedString:pwEnc options:0];
        NSString *decStr = [[NSString alloc] initWithData:dec encoding:NSUTF16LittleEndianStringEncoding];
        EXPECT([decStr isEqualToString:@"S3cr&t!Password"], "UTF-16LE Base64 round-trips to password+'Password'");

        // Win7 SP1 with non-empty password + AutoLogon OFF -> LogonCount=8 bridge, PlainText=false, P0-1 local copy
        NSString *w7NoAuto = VIMWindowsRenderAutounattendXMLFull(
            @"win7", @"x64", 7601, 4, @"Ultimate", @"Retail", @"zh-CN",
            @"Alice", @"S3cr&t!", NO, nil, NO, NO, YES);
        NSError *xmlErr = nil;
        EXPECT([[NSXMLDocument alloc] initWithXMLString:w7NoAuto options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr] != nil,
               "Win7 AutoLogon=OFF XML parses strictly");
        EXPECT([w7NoAuto containsString:@"<LogonCount>8</LogonCount>"], "AutoLogon=OFF non-empty pw uses LogonCount=8 bridge");
        EXPECT([w7NoAuto containsString:@"<PlainText>false</PlainText>"] && [w7NoAuto containsString:pwEnc],
               "Non-empty password uses Base64 PlainText=false");
        EXPECT(![w7NoAuto containsString:@"S3cr&amp;t!"] && ![w7NoAuto containsString:@"S3cr&t!"],
               "Plaintext password does not appear in XML");
        EXPECT([w7NoAuto containsString:@"copy /y %d:\\express\\stage-express.cmd %SystemDrive%\\vag\\express\\stage-express.cmd"] &&
               [w7NoAuto containsString:@"call %SystemDrive%\\vag\\express\\stage-express.cmd %d:"],
               "P0-1 specialize copies stage-express.cmd locally before calling it");
        // Hard XSD guard (#844/#848): EVERY <Path> AND <CommandLine> across all OS profiles MUST be <= 259 chars!
        for (NSString *sampleXML in @[
            w7NoAuto,
            VIMWindowsRenderAutounattendXMLFull(@"vista", @"x64", 6002, 4, @"Ultimate", @"Retail", @"zh-CN", @"User", @"", YES, nil, NO, NO, YES),
            VIMWindowsRenderAutounattendXMLFull(@"win81", @"x64", 9600, 1, @"Professional", @"Retail", @"en-US", @"User", @"", YES, nil, YES, NO, YES),
            VIMWindowsRenderAutounattendXMLFull(@"win10", @"x64", 19045, 1, @"Professional", @"Retail", @"en-US", @"User", @"", YES, nil, YES, NO, YES),
            VIMWindowsRenderAutounattendXMLFull(@"win11", @"x64", 26100, 1, @"Professional", @"Retail", @"en-US", @"User", @"", YES, nil, YES, NO, YES),
        ]) {
            NSXMLDocument *doc = [[NSXMLDocument alloc] initWithXMLString:sampleXML options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr];
            EXPECT(doc != nil, "sample unattend XML parses cleanly");
            NSArray<NSXMLNode *> *pathNodes = [doc nodesForXPath:@"//*[local-name()='RunSynchronousCommand']/*[local-name()='Path']" error:nil];
            NSArray<NSXMLNode *> *cmdNodes = [doc nodesForXPath:@"//*[local-name()='SynchronousCommand']/*[local-name()='CommandLine']" error:nil];
            EXPECT(pathNodes.count >= 2 && cmdNodes.count >= 2,
                   "sample unattend XML has split specialize Path and FirstLogon CommandLine entries");
            for (NSXMLNode *node in [pathNodes arrayByAddingObjectsFromArray:cmdNodes]) {
                NSString *val = node.stringValue ?: @"";
                NSString *errMsg = [NSString stringWithFormat:@"Unattend %@ exceeds 259 chars (%lu): %@",
                                    node.name, (unsigned long)val.length, val];
                EXPECT(val.length > 0 && val.length <= 259, errMsg.UTF8String);
            }
        }
        EXPECT([w7NoAuto containsString:@"<SkipMachineOOBE>true</SkipMachineOOBE><SkipUserOOBE>true</SkipUserOOBE>"],
               "Win7 preserves zero-click OOBE skip");

        // Win10 with user product key override + empty password + AutoLogon=NO (still empty -> 9999999, PlainText=true)
        NSString *w10Custom = VIMWindowsRenderAutounattendXMLFull(
            @"win10", @"x64", 19045, 1, @"Professional", @"Volume", @"en-US",
            @"Bob", @"", NO, @"abcde-12345-fghij-67890-klmno", YES, NO, YES);
        EXPECT([[NSXMLDocument alloc] initWithXMLString:w10Custom options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr] != nil,
               "Win10 custom key XML parses strictly");
        EXPECT([w10Custom containsString:@"<Key>ABCDE-12345-FGHIJ-67890-KLMNO</Key>"], "User product key overrides generic key");
        EXPECT([w10Custom containsString:@"<Value></Value><PlainText>true</PlainText>"], "Empty password always PlainText=true");
        EXPECT([w10Custom containsString:@"<LogonCount>9999999</LogonCount>"], "Empty password uses 9999999");

        // Vista SP2 Volume channel generic key
        NSString *vistaVL = VIMWindowsRenderAutounattendXMLFull(
            @"vista", @"x64", 6002, 1, @"Business", @"Volume", @"en-US",
            @"User", @"", YES, nil, NO, NO, YES);
        EXPECT([vistaVL containsString:@"<Key>YFKBB-PQJJV-G996G-VWGXY-2V3X8</Key>"], "Vista VL XML uses Volume KMS key");
        EXPECT(![vistaVL containsString:@"HideWirelessSetupInOOBE"], "Vista XML omits Win7-only OOBE tags");

        // XP WINNT.SIF with optional ProductKey
        NSString *xpWithKey = VIMWindowsRenderXPWinntSIFWithProductKey(@"Alice", @"xpPass", @"en-US", @"abcde12345fghij67890klmno");
        EXPECT([xpWithKey containsString:@"ProductKey=ABCDE-12345-FGHIJ-67890-KLMNO\r\n"], "XP SIF injects normalized ProductKey");
        EXPECT([xpWithKey containsString:@"UnattendMode=DefaultHide"], "XP SIF keeps DefaultHide");
        NSString *xpNoKey = VIMWindowsRenderXPWinntSIFWithProductKey(@"Alice", @"", @"en-US", nil);
        EXPECT(![xpNoKey containsString:@"ProductKey="], "XP SIF omits ProductKey when blank");

        // 7. Zero-TOCTOU 0600 + backup-excluded Express ISO & protected floppy
        NSURL *isoURL = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"express-setup.iso"]];
        NSError *isoErr = nil;
        BOOL isoOK = VIMWindowsCreateExpressISOWithOptions(
            w7NoAuto, @"win7", @"x64", 7601, @"Alice", NO, YES,
            nil, nil, templatesDir, isoURL, &isoErr);
        EXPECT(isoOK && !isoErr, "VIMWindowsCreateExpressISOWithOptions succeeds");
        struct stat st = {0};
        EXPECT(stat(isoURL.path.fileSystemRepresentation, &st) == 0 && (st.st_mode & 0777) == 0600,
               "Express ISO has exact 0600 POSIX permissions");
        NSNumber *excluded = nil;
        EXPECT([isoURL getResourceValue:&excluded forKey:NSURLIsExcludedFromBackupKey error:nil] && excluded.boolValue,
               "Express ISO has NSURLIsExcludedFromBackupKey = YES");

        NSURL *floppyURL = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"express-floppy.img"]];
        NSData *floppyData = VIMWindowsBuildFAT12FloppyWithWinntSIF(xpWithKey);
        EXPECT(floppyData.length == 2880 * 512 && VIMWindowsWriteProtectedFile(floppyData, floppyURL, NULL),
               "VIMWindowsWriteProtectedFile writes floppy");
        EXPECT(stat(floppyURL.path.fileSystemRepresentation, &st) == 0 && (st.st_mode & 0777) == 0600,
               "Express floppy has exact 0600 POSIX permissions");

        // 7b. Win7 SP1 WinPE <servicing> injection vs Vista SP2 online-only & corrupt-MSU fallback
        EXPECT(VIMWindowsUsesWinPEServicing(@"win7", 7601), "Win7 SP1 7601 uses WinPE <servicing>");
        EXPECT(!VIMWindowsUsesWinPEServicing(@"win7", 7600), "Win7 RTM 7600 does not use WinPE <servicing>");
        EXPECT(!VIMWindowsUsesWinPEServicing(@"vista", 6002), "Vista SP2 6002 stays on online pkgmgr.exe");
        EXPECT(!VIMWindowsUsesWinPEServicing(@"win10", 19045), "Win10 does not use WinPE <servicing>");

        NSString *injectedW7 = VIMWindowsInjectServicingIntoAutounattendXML(w7NoAuto, @[
            @{
                @"cabFilename": @"Windows6.1-KB4490628-x64.cab",
                @"identity": @{
                    @"name": @"Package_for_KB4490628",
                    @"version": @"6.1.1.2",
                    @"language": @"neutral",
                    @"processorArchitecture": @"amd64",
                    @"publicKeyToken": @"31bf3856ad364e35",
                },
            },
        ]);
        EXPECT(injectedW7 != nil, "VIMWindowsInjectServicingIntoAutounattendXML succeeds on Win7 XML");
        NSXMLDocument *injDoc = [[NSXMLDocument alloc] initWithXMLString:injectedW7 options:NSXMLNodeLoadExternalEntitiesNever error:&xmlErr];
        EXPECT(injDoc != nil && !xmlErr, "Injected <servicing> XML parses strictly");
        NSRange servRange = [injectedW7 rangeOfString:@"<servicing>"];
        NSRange wpRange = [injectedW7 rangeOfString:@"<settings pass=\"windowsPE\">"];
        NSRange cfgSetRange = [injectedW7 rangeOfString:@"<UseConfigurationSet>true</UseConfigurationSet>"];
        NSRange udRange = [injectedW7 rangeOfString:@"<UserData>"];
        EXPECT(servRange.location != NSNotFound && wpRange.location != NSNotFound && servRange.location < wpRange.location,
               "<servicing> precedes <settings pass=windowsPE>");
        EXPECT(cfgSetRange.location != NSNotFound && udRange.location != NSNotFound && cfgSetRange.location < udRange.location,
               "<UseConfigurationSet>true</UseConfigurationSet> precedes <UserData>");
        EXPECT([injectedW7 containsString:@"location=\"%configsetroot%\\servicing\\Windows6.1-KB4490628-x64.cab\""],
               "<servicing> source location uses %configsetroot%\\servicing\\<cab>");

        // Synthetic dummy (non-archive) MSU triggers safe online fallback without failing ISO build
        NSString *dummyMsu = [tmpDir stringByAppendingPathComponent:@"dummy.msu"];
        [@"not-a-real-msu" writeToFile:dummyMsu atomically:YES encoding:NSUTF8StringEncoding error:nil];
        BOOL usedServicingFallback = YES;
        NSURL *fbISO = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"win7-fallback.iso"]];
        BOOL fbOK = VIMWindowsCreateExpressISOWithServicingOptions(
            w7NoAuto, @"win7", @"x64", 7601, @"Alice", YES, YES, nil,
            @[@{@"order": @1, @"kb": @"KB4490628", @"isoFilename": @"01_KB4490628_x64.msu", @"localPath": dummyMsu, @"sha256": @"00", @"bytes": @14}],
            templatesDir, fbISO, &usedServicingFallback, &isoErr);
        EXPECT(fbOK && !isoErr && !usedServicingFallback,
               "Non-archive MSU cleanly falls back to online updates without breaking ISO creation");

        // Synthetic valid archive MSU (tar-wrapped .cab + .xml readable by bsdtar) triggers WinPE <servicing> on Win7,
        // while remaining strictly online on Vista SP2 (6002).
        NSString *msuStage = [tmpDir stringByAppendingPathComponent:@"msu-stage"];
        [NSFileManager.defaultManager createDirectoryAtPath:msuStage withIntermediateDirectories:YES attributes:nil error:nil];
        [@"MSCF-CAB-PAYLOAD" writeToFile:[msuStage stringByAppendingPathComponent:@"Windows6.1-KB4490628-x64.cab"]
                              atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"<?xml version=\"1.0\" encoding=\"utf-8\"?><unattend xmlns=\"urn:schemas-microsoft-com:unattend\"><servicing><package action=\"install\"><assemblyIdentity name=\"Package_for_KB4490628\" version=\"6.1.1.2\" language=\"neutral\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\"/><source location=\"%configsetroot%\\Windows6.1-KB4490628-x64.CAB\"/></package></servicing></unattend>"
            writeToFile:[msuStage stringByAppendingPathComponent:@"Windows6.1-KB4490628-x64.xml"]
             atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSString *synthMsu = [tmpDir stringByAppendingPathComponent:@"synth-kb4490628.msu"];
        NSTask *mkArchive = [NSTask new];
        mkArchive.executableURL = [NSURL fileURLWithPath:@"/usr/bin/bsdtar"];
        mkArchive.arguments = @[@"-cf", synthMsu, @"-C", msuStage, @"Windows6.1-KB4490628-x64.cab", @"Windows6.1-KB4490628-x64.xml"];
        [mkArchive launchAndReturnError:nil];
        [mkArchive waitUntilExit];
        EXPECT(mkArchive.terminationStatus == 0, "created synthetic bsdtar-readable MSU archive");

        BOOL usedServicingW7 = NO;
        NSURL *w7ServISO = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"win7-servicing.iso"]];
        BOOL w7ServOK = VIMWindowsCreateExpressISOWithServicingOptions(
            w7NoAuto, @"win7", @"x64", 7601, @"Alice", YES, YES, nil,
            @[@{@"order": @1, @"kb": @"KB4490628", @"isoFilename": @"01_KB4490628_x64.msu", @"localPath": synthMsu, @"sha256": @"aa", @"bytes": @100}],
            templatesDir, w7ServISO, &usedServicingW7, &isoErr);
        EXPECT(w7ServOK && !isoErr && usedServicingW7,
               "Win7 SP1 7601 activates WinPE <servicing> when MSU extracts cleanly");

        BOOL usedServicingVista = YES;
        NSURL *vistaISO = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"vista-online.iso"]];
        BOOL vistaOK = VIMWindowsCreateExpressISOWithServicingOptions(
            vistaVL, @"vista", @"x64", 6002, @"Alice", YES, YES, nil,
            @[@{@"order": @1, @"kb": @"KB971512", @"isoFilename": @"01_KB971512_x64.msu", @"localPath": synthMsu, @"sha256": @"bb", @"bytes": @100}],
            templatesDir, vistaISO, &usedServicingVista, &isoErr);
        EXPECT(vistaOK && !isoErr && !usedServicingVista,
               "Vista SP2 6002 NEVER activates WinPE <servicing> and stays online");
        excluded = nil;
        EXPECT([floppyURL getResourceValue:&excluded forKey:NSURLIsExcludedFromBackupKey error:nil] && excluded.boolValue,
               "Express floppy has NSURLIsExcludedFromBackupKey = YES");

        // 8. VIMExpressInstallState persistence, monotonicity, staged=true, timeline, CLI fallback, NT5 guard
        NSURL *vmURL = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"TestWin7.vintelmac"]];
        VIMExpressInstallState *state = [VIMExpressInstallState
            initialStateForMachineURL:vmURL
                       expectsUpdates:YES
                    stagedUpdateCount:3
                          expectsAero:YES
                        keepAutoLogon:NO
                          hasPassword:YES
                 originalInstallerISO:@"/tmp/Win7_SP1.iso"];
        EXPECT(state.isActive && state.shouldShowOverlay && !state.isoStagedOnGuest, "Initial state active & unstaged");
        EXPECT(state.allowsWinPEStallDetection, "booting_installer allows WinPE stall detection");
        EXPECT(state.timelineSteps.count == 5, "Win7+updates+Aero timeline has 5 steps");
        EXPECT([state saveWithError:NULL], "Initial state saves atomically");
        NSString *plistText = [NSString stringWithContentsOfURL:state.fileURL encoding:NSUTF8StringEncoding error:nil];
        EXPECT(![plistText containsString:@"S3cr&t!"] && [plistText containsString:@"HasPassword"],
               "ExpressInstall.plist stores only HasPassword bool, never credentials");

        // 8b. Block-I/O driven booting_installer -> installing_windows transition & WinPE progress ramp (#839)
        {
            VIMExpressInstallState *ioState = [VIMExpressInstallState
                initialStateForMachineURL:vmURL expectsUpdates:YES stagedUpdateCount:6
                              expectsAero:YES keepAutoLogon:YES hasPassword:NO
                     originalInstallerISO:@"/tmp/Vista_SP2.iso"];
            ioState.stallReason = VIMExpressStallReasonBootTimeout;
            EXPECT(![ioState noteInstallerIOActivitySystemWriteBytes:(4ULL * 1024ULL * 1024ULL)
                                                      cdromReadBytes:(32ULL * 1024ULL * 1024ULL)],
                   "Small early I/O stays in booting_installer");
            EXPECT([ioState.phase isEqualToString:VIMExpressPhaseBootingInstaller],
                   "Phase stays booting_installer below 16 MiB write / 128 MiB cdrom threshold");
            EXPECT([ioState noteInstallerIOActivitySystemWriteBytes:(20ULL * 1024ULL * 1024ULL)
                                                     cdromReadBytes:(150ULL * 1024ULL * 1024ULL)],
                   "Active WinPE I/O advances booting_installer -> installing_windows");
            EXPECT([ioState.phase isEqualToString:VIMExpressPhaseInstallingWindows] &&
                   ioState.stallReason.length == 0 && ioState.highWaterProgress >= 0.10,
                   "I/O transition sets installing_windows, clears stallReason, advances progress");
            double pStart = ioState.highWaterProgress;
            EXPECT([ioState noteInstallerIOActivitySystemWriteBytes:(3ULL * 1024ULL * 1024ULL * 1024ULL)
                                                     cdromReadBytes:(2ULL * 1024ULL * 1024ULL * 1024ULL)],
                   "3 GiB WinPE expansion smoothly ramps highWaterProgress");
            EXPECT(ioState.highWaterProgress > pStart + 0.08 && ioState.highWaterProgress <= 0.32,
                   "3 GiB WinPE expansion ramps cleanly below specialize anchor (0.34)");
            double pPeak = ioState.highWaterProgress;
            // Reboot reset of cumulative counters to 0 MUST NOT regress progress or phase!
            EXPECT(![ioState noteInstallerIOActivitySystemWriteBytes:0 cdromReadBytes:0] &&
                   ioState.highWaterProgress == pPeak,
                   "Reset blockstats counters never regress progress");
            ioState.stallReason = VIMExpressStallReasonWinPEFreeze;
            EXPECT([ioState clearStallReasonIfActive] && ioState.stallReason.length == 0 &&
                   ![ioState clearStallReasonIfActive],
                   "clearStallReasonIfActive clears stall once and returns NO when already clear");
        }

        [state noteGuestArchitectureDetected];
        EXPECT([state.phase isEqualToString:VIMExpressPhaseInstallingWindows] && state.highWaterProgress >= 0.10,
               "Arch detection transitions booting_installer -> installing_windows");
        [state applyGuestExpressEvent:@{@"type": @"express-event", @"phase": @"specialize", @"detail": @"staging", @"staged": @NO}];
        EXPECT([state.phase isEqualToString:VIMExpressPhaseSpecialize] && !state.isoStagedOnGuest,
               "specialize staged=false keeps isoStagedOnGuest=NO");
        [state applyGuestExpressEvent:@{@"type": @"express-event", @"phase": @"installing_updates", @"detail": @"KB4490628", @"step": @1, @"total": @3, @"staged": @YES}];
        EXPECT([state.phase isEqualToString:VIMExpressPhaseInstallingUpdates] && state.isoStagedOnGuest,
               "local post-install staged=true sets isoStagedOnGuest=YES");
        EXPECT(!state.allowsWinPEStallDetection, "installing_updates disables WinPE pixel-freeze detection");
        double pUpd1 = state.highWaterProgress;
        [state applyGuestExpressEvent:@{@"type": @"express-event", @"phase": @"installing_updates", @"detail": @"KB4474419", @"step": @2, @"total": @3}];
        EXPECT(state.highWaterProgress > pUpd1, "update step 2 advances progress monotonically");
        double pUpd2 = state.highWaterProgress;
        // Out-of-order regression event MUST NOT regress phase or progress!
        [state applyGuestExpressEvent:@{@"type": @"express-event", @"phase": @"oobe", @"detail": @"stale"}];
        EXPECT([state.phase isEqualToString:VIMExpressPhaseInstallingUpdates] && state.highWaterProgress == pUpd2,
               "stale backward event does not regress phase or progress");
        // Rebooting preserves logical phase while setting inRebootTransition
        [state applyGuestExpressEvent:@{@"type": @"express-event", @"phase": @"rebooting"}];
        EXPECT(state.inRebootTransition && [state.phase isEqualToString:VIMExpressPhaseInstallingUpdates],
               "rebooting sets inRebootTransition without clobbering logical phase");
        [state noteRebootTransitionStarted];
        EXPECT(state.rebootCount == 1 && state.inRebootTransition, "noteRebootTransitionStarted increments rebootCount");
        [state noteFirstPostRebootFrameDisplayed];
        EXPECT(!state.inRebootTransition, "first post-reboot frame clears inRebootTransition");
        [state accumulateActiveSeconds:125.5];
        EXPECT([state saveWithError:NULL], "Progressed state saves cleanly");

        // Reload round-trip
        NSDictionary *cfg = @{@"Guest": @"win7", @"GuestBuild": @7601, @"InstallState": @"express-installing", @"ExpressSetupISO": @"State/express-setup.iso"};
        VIMExpressInstallState *reloaded = [VIMExpressInstallState loadForMachineURL:vmURL configuration:cfg];
        EXPECT(reloaded != nil && [reloaded.phase isEqualToString:VIMExpressPhaseInstallingUpdates] &&
               reloaded.isoStagedOnGuest && reloaded.rebootCount == 1 &&
               fabs(reloaded.highWaterProgress - pUpd2) < 1e-6 &&
               fabs(reloaded.accumulatedActiveSeconds - 125.5) < 1e-6,
               "Reloaded ExpressInstall.plist preserves phase, progress, staged flag, rebootCount, elapsed seconds");

        // Guest reporting phase="ready" clamps at 0.98 until host calls markReadyWithAeroFallback:
        [reloaded applyGuestExpressEvent:@{@"type": @"express-event", @"phase": @"ready"}];
        EXPECT(reloaded.isActive && reloaded.highWaterProgress >= 0.98 && ![reloaded.phase isEqualToString:VIMExpressPhaseReady],
               "Guest ready event keeps isActive=YES until VIMSession calls markReadyWithAeroFallback:");
        [reloaded markReadyWithAeroFallback:NO];
        EXPECT(!reloaded.isActive && !reloaded.shouldShowOverlay && reloaded.highWaterProgress == 1.0,
               "markReadyWithAeroFallback: completes state cleanly");

        // CLI-created VM fallback synthesis (no ExpressInstall.plist on disk)
        NSURL *cliVM = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"CLIVM.vintelmac"]];
        VIMExpressInstallState *synth = [VIMExpressInstallState loadForMachineURL:cliVM configuration:@{
            @"Guest": @"vista", @"GuestBuild": @6002, @"InstallState": @"express-installing",
            @"ExpressSetupISO": @"State/VAGExpressSetup.iso", @"OpticalMedia": @"/tmp/Vista.iso",
        }];
        EXPECT(synth != nil && synth.expectsAero && [synth.phase isEqualToString:VIMExpressPhaseBootingInstaller],
               "CLI VM without ExpressInstall.plist synthesizes Vista Aero initial state");

        // Progress milestone anchors across all 4 (expectsUpdates, expectsAero) curves
        struct { BOOL upd; BOOL aero; NSUInteger count; double anchors[5]; } curveCases[4] = {
            { YES, YES, 5, { 0.0, 0.45, 0.70, 0.85, 1.0 } },
            { NO,  YES, 4, { 0.0, 0.60, 0.82, 1.0,  0.0 } },
            { YES, NO,  4, { 0.0, 0.48, 0.75, 1.0,  0.0 } },
            { NO,  NO,  3, { 0.0, 0.60, 1.0,  0.0,  0.0 } },
        };
        for (int ci = 0; ci < 4; ci++) {
            VIMExpressInstallState *cs = [VIMExpressInstallState initialStateForMachineURL:cliVM
                                                                            expectsUpdates:curveCases[ci].upd
                                                                         stagedUpdateCount:curveCases[ci].upd ? 3 : 0
                                                                               expectsAero:curveCases[ci].aero
                                                                             keepAutoLogon:YES
                                                                               hasPassword:NO
                                                                      originalInstallerISO:nil];
            NSArray<VIMExpressStepItem *> *cSteps = cs.timelineSteps;
            EXPECT(cSteps.count == curveCases[ci].count, "milestone curve step count matches");
            for (NSUInteger si = 0; si < cSteps.count && si < curveCases[ci].count; si++) {
                double got = cSteps[si].progressAnchor;
                double exp = curveCases[ci].anchors[si];
                EXPECT(fabs(got - exp) < 1e-6 && fabs([cs progressAnchorForStepID:cSteps[si].stepID] - exp) < 1e-6,
                       "timelineStep progressAnchor matches single-source-of-truth curve");
            }
        }
        // XP / NT5 returns nil (never locks input)
        VIMExpressInstallState *xpState = [VIMExpressInstallState loadForMachineURL:cliVM configuration:@{
            @"Guest": @"winxp", @"GuestBuild": @2600, @"InstallState": @"express-installing",
            @"ExpressFloppy": @"State/express-floppy.img",
        }];
        EXPECT(xpState == nil, "NT5 XP VM does not activate WIM Express Overlay state");

        // 10. Host-physical-memory VRAM defaults & caps (8192 vs 16384 vs 65536, x64 & x86)
        EXPECT(VIMWindowsHostPhysicalMemoryMiB() >= 1024, "host physical memory reported in MiB");
        EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64"}, 8192) == 4096, "8G Mac x64 max VRAM 4096");
        EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64"}, 16384) == 8192, "16G Mac x64 max VRAM 8192");
        EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64"}, 65536) == 8192, "64G Mac x64 max VRAM 8192");
        EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x86"}, 65536) == 2048, "64G Mac x86 max VRAM locked 2048");
        EXPECT(VIMWindowsDefaultVRAMMiBForHostMemory(@"win10", @{@"GuestArch": @"x64", @"MemoryMiB": @8192}, 8192) == 2048, "8G Mac Win10 x64 default VRAM 2048 regardless of guest RAM");
        EXPECT(VIMWindowsDefaultVRAMMiBForHostMemory(@"vista", @{@"GuestArch": @"x64", @"MemoryMiB": @4096}, 16384) == 2048, "16G Mac Vista x64 default VRAM capped at 2048 for Aero Glass");
        EXPECT(VIMWindowsMaxVRAMMiBForHostMemory(@"vista", @{@"GuestArch": @"x64"}, 65536) == 2048, "64G Mac Vista x64 max VRAM capped at 2048");
        EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"vista", @{@"GuestArch": @"x64", @"WindowsVRAMMiB": @4096}, 65536, @{}) == 2048, "Vista x64 clamps saved 4096 VRAM to 2048");
        EXPECT(VIMWindowsDefaultVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x64", @"MemoryMiB": @4096}, 65536) == 4096, "64G Mac Win7 x64 default VRAM 4096 regardless of guest RAM");
        EXPECT(VIMWindowsDefaultVRAMMiBForHostMemory(@"win7", @{@"GuestArch": @"x86"}, 16384) == 2048, "16G Mac x86 default VRAM locked 2048");
        EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win10", @{@"GuestArch": @"x64", @"WindowsVRAMMiB": @8192}, 8192, @{}) == 4096, "8G Mac clamps saved 8192 VRAM to 4096");
        EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win10", @{@"GuestArch": @"x64", @"WindowsVRAMMiB": @8192}, 16384, @{}) == 8192, "16G Mac honors saved 8192 VRAM");
        EXPECT(VIMWindowsEffectiveVRAMMiBForHostMemory(@"win10", @{@"GuestArch": @"x86", @"WindowsVRAMMiB": @4096}, 65536, @{}) == 2048, "x86 clamps saved 4096 VRAM to 2048");

        if (g_failures == 0) {
            printf("PASS: profiles_and_state_probe\n");
            return 0;
        }
        return 1;
    }
}
"""


AGENT_AND_MACHINE_PROBE_M = r"""
#import <AppKit/AppKit.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#import "VIMWindowsGuestAgent.h"
#import "VIMMachine.h"
#import "VIMSnapshotManager.h"
#import "VIMExpressInstallState.h"
#import "VIMWindowsProfiles.h"

static int g_failures = 0;

#define EXPECT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

static void pumpRunLoop(NSTimeInterval seconds) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:seconds];
    while ([deadline timeIntervalSinceNow] > 0) {
        [NSRunLoop.mainRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    }
}

int main(int argc, const char **argv) {
    @autoreleasepool {
        if (argc < 3) {
            fprintf(stderr, "usage: probe <tmpDir> <qemuImgPath>\n");
            return 2;
        }
        NSString *tmpDir = [NSString stringWithUTF8String:argv[1]];
        NSString *qemuImgPath = [NSString stringWithUTF8String:argv[2]];

        // 1. Live UNIX socket test of VIMWindowsGuestAgent express-event + hello/status telemetry
        NSString *sockPath = [tmpDir stringByAppendingPathComponent:@"com2.sock"];
        int listenFd = socket(AF_UNIX, SOCK_STREAM, 0);
        EXPECT(listenFd >= 0, "create UNIX listen socket");
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        strlcpy(addr.sun_path, sockPath.fileSystemRepresentation, sizeof(addr.sun_path));
        EXPECT(bind(listenFd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(listenFd, 2) == 0,
               "bind & listen COM2 test socket");

        VIMWindowsGuestAgent *agent = [VIMWindowsGuestAgent new];
        __block NSDictionary *receivedExpressEvent = nil;
        __block int expressEventCount = 0;
        agent.onExpressEvent = ^(NSDictionary<NSString *, id> *event) {
            receivedExpressEvent = event;
            expressEventCount++;
        };
        NSError *startErr = nil;
        EXPECT([agent startWithSocketPath:sockPath error:&startErr] && !startErr, "agent starts on COM2 test socket");

        int peerFd = accept(listenFd, NULL, NULL);
        EXPECT(peerFd >= 0, "accept agent connection");
        pumpRunLoop(0.05);

        // Send one-shot express-event BEFORE hello: MUST fire onExpressEvent WITHOUT setting connected=YES!
        const char *evLine = "{\"type\":\"express-event\",\"phase\":\"installing_updates\",\"detail\":\"KB4474419\",\"step\":2,\"total\":3,\"staged\":true,\"error\":\"\"}\n";
        ssize_t nw = write(peerFd, evLine, strlen(evLine));
        EXPECT(nw == (ssize_t)strlen(evLine), "write express-event");
        pumpRunLoop(0.15);
        EXPECT(expressEventCount == 1 && receivedExpressEvent != nil, "onExpressEvent fired");
        EXPECT([receivedExpressEvent[@"phase"] isEqualToString:@"installing_updates"] &&
               [receivedExpressEvent[@"staged"] boolValue] == YES,
               "express-event payload preserved");
        EXPECT(!agent.isConnected, "express-event MUST NOT set connected=YES");

        // Now send resident hello with all Express/Aero fields
        const char *helloLine =
            "{\"type\":\"hello\",\"os\":\"Windows 7\",\"user\":\"Alice\",\"hostname\":\"WIN-TEST\","
            "\"agentVersion\":\"2.2\",\"driverVersion\":\"8.17.1.58217\","
            "\"expressTelemetry\":true,\"expressPhase\":\"enabling_aero\",\"expressDetail\":\"winsat\","
            "\"expressStep\":1,\"expressTotalSteps\":1,\"expressComplete\":false,\"expressError\":\"\","
            "\"aeroSupported\":true,\"aeroEnabled\":false,\"aeroStatus\":\"pending\",\"desktopReady\":true}\n";
        nw = write(peerFd, helloLine, strlen(helloLine));
        EXPECT(nw == (ssize_t)strlen(helloLine), "write hello");
        pumpRunLoop(0.15);
        EXPECT(agent.isConnected, "hello sets connected=YES");
        EXPECT(agent.guestExpressTelemetry && [agent.guestExpressPhase isEqualToString:@"enabling_aero"] &&
               [agent.guestExpressDetail isEqualToString:@"winsat"] &&
               agent.guestExpressStep == 1 && agent.guestExpressTotalSteps == 1 &&
               !agent.guestExpressComplete && agent.guestAeroSupported && !agent.guestAeroEnabled &&
               [agent.guestAeroStatus isEqualToString:@"pending"] && agent.guestDesktopReady,
               "hello parses all 11 Express/Aero fields");

        // Send status marking Express complete + Aero enabled
        const char *statusLine =
            "{\"type\":\"status\",\"ips\":[\"10.0.2.15\"],"
            "\"expressTelemetry\":true,\"expressPhase\":\"ready\",\"expressDetail\":\"\","
            "\"expressStep\":1,\"expressTotalSteps\":1,\"expressComplete\":true,\"expressError\":\"\","
            "\"aeroSupported\":true,\"aeroEnabled\":true,\"aeroStatus\":\"enabled\",\"desktopReady\":true}\n";
        nw = write(peerFd, statusLine, strlen(statusLine));
        EXPECT(nw == (ssize_t)strlen(statusLine), "write status");
        pumpRunLoop(0.15);
        EXPECT(agent.guestExpressComplete && agent.guestAeroEnabled &&
               [agent.guestAeroStatus isEqualToString:@"enabled"] && agent.guestDesktopReady,
               "status updates expressComplete & aeroEnabled");
        NSDictionary *diag = [agent diagnosticState];
        EXPECT([diag[@"ExpressComplete"] boolValue] && [diag[@"AeroEnabled"] boolValue] &&
               [diag[@"AeroStatus"] isEqualToString:@"enabled"] && [diag[@"DesktopReady"] boolValue],
               "diagnosticState exposes Express/Aero fields");

        [agent stop];
        close(peerFd);
        close(listenFd);

        // 2. VIMMachine Express media security (0600 + backup-excluded), retire, guarded Slot 0 eject, abandon
        NSURL *libURL = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"Library"]];
        NSURL *origISO = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"Win7Orig.iso"]];
        NSURL *otherISO = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"OtherDisc.iso"]];
        NSURL *srcExpressISO = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"src-express.iso"]];
        NSURL *srcFloppy = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"src-floppy.img"]];
        [@"orig" writeToURL:origISO atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"other" writeToURL:otherISO atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"secret-iso" writeToURL:srcExpressISO atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"secret-floppy" writeToURL:srcFloppy atomically:YES encoding:NSUTF8StringEncoding error:nil];

        NSURL *expectedVMURL = [[libURL URLByAppendingPathComponent:@"Machines"] URLByAppendingPathComponent:@"Win7Test1.vintelmac"];
        VIMExpressInstallState *initState = [VIMExpressInstallState
            initialStateForMachineURL:expectedVMURL expectsUpdates:YES stagedUpdateCount:3
                          expectsAero:YES keepAutoLogon:YES hasPassword:YES
                 originalInstallerISO:origISO.path];

        NSError *merr = nil;
        VIMMachine *m1 = [VIMMachine createWindowsGuest:@"win7" name:@"Win7Test1" diskGiB:32 cores:2 memoryMiB:2048
                                           installerISO:origISO
                                                options:@{
                                                    @"GuestArch": @"x64",
                                                    @"GuestBuild": @7601,
                                                    @"ExpressSetupISOFile": srcExpressISO,
                                                    @"ExpressFloppyFile": srcFloppy,
                                                    @"ExpressInstallState": [initState serializedDictionary],
                                                }
                                                library:libURL
                                              qemuImage:[NSURL fileURLWithPath:qemuImgPath]
                                                  error:&merr];
        EXPECT(m1 != nil && !merr, "createWindowsGuest with Express media & state succeeds");
        EXPECT(m1.isWindowsExpressInstalling, "newly created Express VM reports isWindowsExpressInstalling=YES");
        NSURL *stagedISO = [m1.URL URLByAppendingPathComponent:@"State/express-setup.iso"];
        NSURL *stagedFloppy = [m1.URL URLByAppendingPathComponent:@"State/express-floppy.img"];
        struct stat st = {0};
        EXPECT(stat(stagedISO.path.fileSystemRepresentation, &st) == 0 && (st.st_mode & 0777) == 0600,
               "VIMMachine staged express-setup.iso has 0600 mode");
        EXPECT(stat(stagedFloppy.path.fileSystemRepresentation, &st) == 0 && (st.st_mode & 0777) == 0600,
               "VIMMachine staged express-floppy.img has 0600 mode");
        NSNumber *excl = nil;
        EXPECT([stagedISO getResourceValue:&excl forKey:NSURLIsExcludedFromBackupKey error:nil] && excl.boolValue,
               "VIMMachine staged express-setup.iso excluded from backup");
        EXPECT([NSFileManager.defaultManager fileExistsAtPath:m1.expressInstallStateURL.path],
               "VIMMachine wrote State/ExpressInstall.plist");

        // Early media retirement (staged=true): removes ISO/floppy while preserving InstallState=express-installing & OpticalMedia
        EXPECT([m1 retireWindowsExpressMedia:&merr] && !merr, "retireWindowsExpressMedia succeeds");
        EXPECT(m1.isWindowsExpressInstalling, "retireWindowsExpressMedia preserves InstallState=express-installing");
        EXPECT(![NSFileManager.defaultManager fileExistsAtPath:stagedISO.path] &&
               ![NSFileManager.defaultManager fileExistsAtPath:stagedFloppy.path],
               "retireWindowsExpressMedia unlinks express media");
        EXPECT(m1.configuration[@"ExpressSetupISO"] == nil && m1.configuration[@"OpticalMedia"] != nil,
               "retireWindowsExpressMedia drops ExpressSetupISO and preserves Slot 0 OpticalMedia");

        // Guarded Slot 0 auto-eject: canonical path MATCHES -> ejects OpticalMedia!
        BOOL didEject = NO;
        EXPECT([m1 completeWindowsExpressInstallAndEjectInstallerISOMatchingPath:origISO.path didEjectInstallerISO:&didEject error:&merr] && !merr,
               "completeWindowsExpressInstallAndEjectInstallerISOMatchingPath succeeds");
        EXPECT(didEject == YES && !m1.isWindowsExpressInstalling && m1.configuration[@"OpticalMedia"] == nil,
               "matching Slot 0 canonical path is auto-ejected on clean ready");

        // Guarded Slot 0 auto-eject: canonical path DOES NOT MATCH -> preserves swapped ISO!
        VIMMachine *m2 = [VIMMachine createWindowsGuest:@"win7" name:@"Win7Test2" diskGiB:32 cores:2 memoryMiB:2048
                                           installerISO:otherISO
                                                options:@{
                                                    @"GuestArch": @"x64",
                                                    @"GuestBuild": @7601,
                                                    @"ExpressSetupISOFile": srcExpressISO,
                                                    @"ExpressInstallState": [initState serializedDictionary],
                                                }
                                                library:libURL
                                              qemuImage:[NSURL fileURLWithPath:qemuImgPath]
                                                  error:&merr];
        EXPECT(m2 != nil, "create second VM");
        didEject = YES;
        EXPECT([m2 completeWindowsExpressInstallAndEjectInstallerISOMatchingPath:origISO.path didEjectInstallerISO:&didEject error:&merr],
               "complete with non-matching Slot 0 succeeds");
        EXPECT(didEject == NO && m2.configuration[@"OpticalMedia"] != nil,
               "P1-6 guard preserves non-matching Slot 0 OpticalMedia");

        // Abandon Express mode: transitions to installed, purges express ISO, marks UserDismissedOverlay=YES, NEVER touches Slot 0!
        VIMMachine *m3 = [VIMMachine createWindowsGuest:@"win7" name:@"Win7Test3" diskGiB:32 cores:2 memoryMiB:2048
                                           installerISO:origISO
                                                options:@{
                                                    @"GuestArch": @"x64",
                                                    @"GuestBuild": @7601,
                                                    @"ExpressSetupISOFile": srcExpressISO,
                                                    @"ExpressInstallState": [initState serializedDictionary],
                                                }
                                                library:libURL
                                              qemuImage:[NSURL fileURLWithPath:qemuImgPath]
                                                  error:&merr];
        EXPECT(m3 != nil, "create third VM");
        EXPECT([m3 abandonWindowsExpressInstall:&merr] && !merr, "abandonWindowsExpressInstall succeeds");
        EXPECT(!m3.isWindowsExpressInstalling, "abandon sets InstallState=installed");
        EXPECT(m3.configuration[@"OpticalMedia"] != nil, "P1-6 abandon NEVER ejects Slot 0 OpticalMedia");
        EXPECT(![NSFileManager.defaultManager fileExistsAtPath:[m3.URL URLByAppendingPathComponent:@"State/express-setup.iso"].path],
               "abandon purges State/express-setup.iso");
        NSDictionary *abandonedState = [NSDictionary dictionaryWithContentsOfURL:m3.expressInstallStateURL];
        EXPECT([abandonedState[@"UserDismissedOverlay"] boolValue] == YES,
               "abandon persists UserDismissedOverlay=YES in State/ExpressInstall.plist");

        // UEFI default ON for Win10 x64 in VIMMachine + explicit seabios override
        VIMMachine *mUefi = [VIMMachine createWindowsGuest:@"win10" name:@"Win10UefiDefault" diskGiB:32 cores:4 memoryMiB:4096
                                              installerISO:origISO
                                                   options:@{@"GuestArch": @"x64", @"GuestBuild": @19045}
                                                   library:libURL
                                                 qemuImage:[NSURL fileURLWithPath:qemuImgPath]
                                                     error:&merr];
        // ChimeraVM persists the firmware family and bitness separately.
        EXPECT(mUefi != nil && [mUefi.configuration[@"FirmwareSource"] isEqual:@"ovmf-x64"] &&
               [mUefi.configuration[@"WindowsFirmware"] isEqual:@"uefi64"] &&
               [VIMWindowsFirmwareSource(@"win10", mUefi.configuration) isEqual:@"ovmf-x64"],
               "VIMMachine defaults Win10 x64 to OVMF x64");
        VIMMachine *mBios = [VIMMachine createWindowsGuest:@"win10" name:@"Win10BiosOverride" diskGiB:32 cores:4 memoryMiB:4096
                                              installerISO:origISO
                                                   options:@{@"GuestArch": @"x64", @"GuestBuild": @19045, @"FirmwareSource": @"seabios"}
                                                   library:libURL
                                                 qemuImage:[NSURL fileURLWithPath:qemuImgPath]
                                                     error:&merr];
        EXPECT(mBios != nil && [mBios.configuration[@"FirmwareSource"] isEqual:@"seabios"],
               "VIMMachine honors explicit FirmwareSource=seabios override for Win10 x64");
        EXPECT(!mUefi.tpmEnabled && [mUefi.configuration[@"TPMEnabled"] isEqual:@NO],
               "VIMMachine Win10 x64 defaults TPMEnabled=NO");
        EXPECT([mUefi saveSettings:@{@"TPMEnabled": @YES} error:&merr] && mUefi.tpmEnabled,
               "VIMMachine Win10 x64 UEFI honors TPMEnabled=YES");
        EXPECT(!mBios.tpmEnabled && [mBios saveSettings:@{@"TPMEnabled": @YES} error:&merr] && !mBios.tpmEnabled,
               "VIMMachine Win10 SeaBIOS clamps tpmEnabled=NO even if TPMEnabled=YES");

        // Win11 TPM 2.0 lifecycle: default TPMEnabled=YES, hasInitializedTPMState, resetTPMState (locked + unlocked),
        // comma-in-VM-name movePackageToDirectory:, and VIMSnapshotManager NVRAM + TPM atomic 0600 create/restore/rollback/delete.
        NSURL *qemuImgURL = [NSURL fileURLWithPath:qemuImgPath];
        VIMMachine *m11 = [VIMMachine createWindowsGuest:@"win11" name:@"Win11, TPM Test" diskGiB:80 cores:4 memoryMiB:4096
                                            installerISO:origISO
                                                 options:@{@"GuestArch": @"x64", @"GuestBuild": @26100}
                                                 library:libURL
                                               qemuImage:qemuImgURL
                                                   error:&merr];
        EXPECT(m11 != nil && merr == nil, "create Win11 VM with comma in name");
        EXPECT([m11.configuration[@"FirmwareSource"] isEqual:@"ovmf-x64"] &&
               [m11.configuration[@"WindowsFirmware"] isEqual:@"uefi64"] &&
               [VIMWindowsFirmwareSource(@"win11", m11.configuration) isEqual:@"ovmf-x64"] &&
               [m11.configuration[@"TPMEnabled"] isEqual:@YES] && m11.tpmEnabled,
               "Win11 VM defaults FirmwareSource=ovmf-x64 and tpmEnabled=YES");
        EXPECT([m11.tpmDirectoryURL.lastPathComponent isEqual:@"tpm"] &&
               [m11.tpmStateFileURL.lastPathComponent isEqual:@"tpm2-00.permall"],
               "tpmDirectoryURL and tpmStateFileURL point to State/tpm/tpm2-00.permall");
        EXPECT(!m11.hasInitializedTPMState, "hasInitializedTPMState is NO before TPM init");
        EXPECT([m11 resetTPMState:&merr] && merr == nil, "resetTPMState succeeds idempotently when absent");

        // 0-byte stub and symlink must NOT count as initialized TPM state
        NSFileManager *fm = NSFileManager.defaultManager;
        EXPECT([fm createDirectoryAtURL:m11.tpmDirectoryURL withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:&merr],
               "create State/tpm dir");
        EXPECT([[NSData data] writeToURL:m11.tpmStateFileURL atomically:YES], "write 0-byte TPM stub");
        EXPECT(!m11.hasInitializedTPMState, "0-byte tpm2-00.permall is NOT initialized");
        EXPECT([m11 resetTPMState:&merr], "reset removes 0-byte stub");
        EXPECT(symlink("/etc/hosts", m11.tpmStateFileURL.fileSystemRepresentation) == 0, "create forged symlink");
        EXPECT(!m11.hasInitializedTPMState, "symlink tpm2-00.permall is NOT initialized");
        EXPECT([m11 resetTPMState:&merr], "reset unlinks symlink without following");
        EXPECT([fm fileExistsAtPath:@"/etc/hosts"], "symlink target untouched");

        // Snapshot 1 (pre-TPM): State/OVMF_VARS.fd = VARS-V1, NO tpm2-00.permall
        NSURL *ovmfVarsURL = [m11.URL URLByAppendingPathComponent:@"State/OVMF_VARS.fd"];
        EXPECT([[@"VARS-V1" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:ovmfVarsURL atomically:YES], "seed OVMF_VARS.fd V1");
        __block BOOL opDone = NO;
        __block VIMSnapshot *snap1 = nil;
        __block NSError *opErr = nil;
        [VIMSnapshotManager createSnapshotForMachine:m11 name:@"Pre-TPM" notes:@"Before TPM init" qemuImage:qemuImgURL completion:^(VIMSnapshot *s, NSError *e) {
            snap1 = s; opErr = e; opDone = YES;
        }];
        for (int i = 0; i < 400 && !opDone; i++) {
            [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
        EXPECT(opDone && snap1 != nil && opErr == nil, "create pre-TPM snapshot succeeds");
        EXPECT(snap1.nvramFile.length > 0 && snap1.tpmFile.length == 0, "pre-TPM snapshot captures OVMF_VARS.fd and empty tpmFile");
        struct stat stSnap;
        EXPECT(lstat([m11.URL URLByAppendingPathComponent:snap1.nvramFile].fileSystemRepresentation, &stSnap) == 0 &&
               (stSnap.st_mode & 0777) == 0600, "snapshotted OVMF_VARS.fd has mode 0600");
        EXPECT(lstat([m11.URL URLByAppendingPathComponent:@"State/Snapshots"].fileSystemRepresentation, &stSnap) == 0 &&
               (stSnap.st_mode & 0777) == 0700, "State/Snapshots directory has mode 0700");

        // Initialize TPM state V2 + OVMF_VARS V2 + stale .lock, then take Snapshot 2
        EXPECT([[@"VARS-V2" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:ovmfVarsURL atomically:YES], "seed OVMF_VARS.fd V2");
        EXPECT([[@"TPM-STATE-V2" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:m11.tpmStateFileURL atomically:YES], "seed tpm2-00.permall V2");
        NSURL *tpmLockFile = [m11.tpmDirectoryURL URLByAppendingPathComponent:@".lock"];
        EXPECT([[@"LOCK" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:tpmLockFile atomically:YES], "seed stale .lock");
        EXPECT(m11.hasInitializedTPMState, "hasInitializedTPMState is YES on non-empty regular file");

        opDone = NO; opErr = nil;
        __block VIMSnapshot *snap2 = nil;
        [VIMSnapshotManager createSnapshotForMachine:m11 name:@"With-TPM" notes:@"After TPM init" qemuImage:qemuImgURL completion:^(VIMSnapshot *s, NSError *e) {
            snap2 = s; opErr = e; opDone = YES;
        }];
        for (int i = 0; i < 400 && !opDone; i++) {
            [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
        EXPECT(opDone && snap2 != nil && opErr == nil, "create TPM snapshot succeeds");
        EXPECT(snap2.nvramFile.length > 0 && snap2.tpmFile.length > 0, "TPM snapshot captures BOTH OVMF_VARS.fd and tpm2-00.permall");
        EXPECT(lstat([m11.URL URLByAppendingPathComponent:snap2.tpmFile].fileSystemRepresentation, &stSnap) == 0 &&
               (stSnap.st_mode & 0777) == 0600, "snapshotted tpm2-00.permall has mode 0600");
        NSArray<VIMSnapshot *> *loadedSnaps = [VIMSnapshotManager snapshotsForMachineURL:m11.URL currentIdentifier:NULL];
        EXPECT(loadedSnaps.count == 2 && [loadedSnaps[1].tpmFile isEqual:snap2.tpmFile], "Snapshots.plist persists TPMFile");

        // Mutate live state to V3 + stale .lock, then restore Snapshot 2
        EXPECT([[@"VARS-V3" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:ovmfVarsURL atomically:YES], "mutate OVMF_VARS.fd V3");
        EXPECT([[@"TPM-STATE-V3" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:m11.tpmStateFileURL atomically:YES], "mutate tpm2-00.permall V3");
        EXPECT([[@"STALE" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:tpmLockFile atomically:YES], "recreate stale .lock");
        opDone = NO; opErr = nil;
        [VIMSnapshotManager restoreSnapshot:snap2 forMachine:m11 qemuImage:qemuImgURL completion:^(NSError *e) {
            opErr = e; opDone = YES;
        }];
        for (int i = 0; i < 400 && !opDone; i++) {
            [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
        EXPECT(opDone && opErr == nil, "restore Snapshot 2 succeeds");
        EXPECT([[NSString stringWithContentsOfURL:ovmfVarsURL encoding:NSUTF8StringEncoding error:nil] isEqual:@"VARS-V2"], "restore recovers OVMF_VARS.fd V2");
        EXPECT([[NSString stringWithContentsOfURL:m11.tpmStateFileURL encoding:NSUTF8StringEncoding error:nil] isEqual:@"TPM-STATE-V2"], "restore recovers tpm2-00.permall V2");
        EXPECT(lstat(m11.tpmStateFileURL.fileSystemRepresentation, &stSnap) == 0 && (stSnap.st_mode & 0777) == 0600, "restored tpm2-00.permall has mode 0600");
        EXPECT(lstat(m11.tpmDirectoryURL.fileSystemRepresentation, &stSnap) == 0 && (stSnap.st_mode & 0777) == 0700, "restored State/tpm has mode 0700");
        EXPECT(![fm fileExistsAtPath:tpmLockFile.path], "restore removes stale State/tpm/.lock");

        // Restore Snapshot 1 (pre-TPM): MUST delete post-snapshot tpm2-00.permall and restore OVMF_VARS V1!
        opDone = NO; opErr = nil;
        [VIMSnapshotManager restoreSnapshot:snap1 forMachine:m11 qemuImage:qemuImgURL completion:^(NSError *e) {
            opErr = e; opDone = YES;
        }];
        for (int i = 0; i < 400 && !opDone; i++) {
            [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
        EXPECT(opDone && opErr == nil, "restore pre-TPM Snapshot 1 succeeds");
        EXPECT([[NSString stringWithContentsOfURL:ovmfVarsURL encoding:NSUTF8StringEncoding error:nil] isEqual:@"VARS-V1"], "pre-TPM restore recovers OVMF_VARS.fd V1");
        EXPECT(!m11.hasInitializedTPMState && ![fm fileExistsAtPath:m11.tpmStateFileURL.path],
               "pre-TPM restore deletes post-snapshot State/tpm/tpm2-00.permall");

        // Delete Snapshot 2: MUST remove BOTH NVRAM and TPM snapshot artifacts
        NSURL *snap2NvramPath = [m11.URL URLByAppendingPathComponent:snap2.nvramFile];
        NSURL *snap2TpmPath = [m11.URL URLByAppendingPathComponent:snap2.tpmFile];
        opDone = NO; opErr = nil;
        [VIMSnapshotManager deleteSnapshot:snap2 forMachine:m11 qemuImage:qemuImgURL completion:^(NSError *e) {
            opErr = e; opDone = YES;
        }];
        for (int i = 0; i < 400 && !opDone; i++) {
            [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
        EXPECT(opDone && opErr == nil, "delete Snapshot 2 succeeds");
        EXPECT(![fm fileExistsAtPath:snap2NvramPath.path] && ![fm fileExistsAtPath:snap2TpmPath.path],
               "deleteSnapshot removes both NVRAM and TPM snapshot artifacts");

        // Error propagation: missing snapshot artifact MUST fail loudly (never silently swallowed)
        EXPECT([fm removeItemAtURL:[m11.URL URLByAppendingPathComponent:snap1.nvramFile] error:nil], "delete snap1 nvram artifact");
        opDone = NO; opErr = nil;
        [VIMSnapshotManager restoreSnapshot:snap1 forMachine:m11 qemuImage:qemuImgURL completion:^(NSError *e) {
            opErr = e; opDone = YES;
        }];
        for (int i = 0; i < 400 && !opDone; i++) {
            [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
        EXPECT(opDone && opErr != nil, "restoreSnapshot surfaces error when saved artifact is missing");

        // Re-seed TPM state, test locked-session refusal on resetTPMState:, comma-in-VM-name move, then unlocked reset!
        EXPECT([[@"TPM-MOVE" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:m11.tpmStateFileURL atomically:YES], "reseed TPM state");
        EXPECT([[@"LOCK" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:tpmLockFile atomically:YES], "reseed .lock");
        int runningFD = open([m11.URL URLByAppendingPathComponent:@"State/Session.lock"].fileSystemRepresentation, O_RDWR|O_CREAT|O_CLOEXEC, 0600);
        EXPECT(runningFD >= 0 && flock(runningFD, LOCK_EX|LOCK_NB) == 0, "acquire simulated running Session.lock");
        merr = nil;
        EXPECT(![m11 resetTPMState:&merr] && merr != nil && m11.hasInitializedTPMState,
               "resetTPMState refuses running VM and preserves TPM state");
        close(runningFD);

        merr = nil;
        NSURL *moveDest = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"MovedMachines"] isDirectory:YES];
        EXPECT([fm createDirectoryAtURL:moveDest withIntermediateDirectories:YES attributes:nil error:&merr], "create move dest dir");
        merr = nil;
        NSURL *movedURL = [m11 movePackageToDirectory:moveDest error:&merr];
        EXPECT(movedURL != nil && merr == nil && [movedURL.lastPathComponent isEqual:@"Win11, TPM Test.vintelmac"],
               "movePackageToDirectory handles comma in VM name");
        EXPECT(m11.hasInitializedTPMState &&
               [[NSString stringWithContentsOfURL:m11.tpmStateFileURL encoding:NSUTF8StringEncoding error:nil] isEqual:@"TPM-MOVE"],
               "movePackageToDirectory preserves State/tpm/tpm2-00.permall");
        EXPECT([m11 resetTPMState:&merr] && merr == nil && !m11.hasInitializedTPMState &&
               ![fm fileExistsAtPath:[m11.tpmDirectoryURL URLByAppendingPathComponent:@".lock"].path],
               "resetTPMState removes tpm2-00.permall and stale .lock when stopped");

        // Windows XP (NT 5.x) VIMMachine disk creation writes pre-aligned LBA 2048 MBR while Win7 stays blank.
        merr = nil;
        VIMMachine *mXP = [VIMMachine createWindowsGuest:@"winxp" name:@"XPAlignedTest" diskGiB:32 cores:2 memoryMiB:1024
                                            installerISO:origISO
                                                 options:@{@"GuestArch": @"x86", @"GuestBuild": @2600}
                                                 library:libURL
                                               qemuImage:qemuImgURL
                                                   error:&merr];
        EXPECT(mXP != nil && merr == nil, "create WinXP VM with pre-aligned LBA 2048 MBR");
        EXPECT(![fm fileExistsAtPath:[mXP.URL URLByAppendingPathComponent:@"Disks/.mbr.raw"].path],
               "temporary .mbr.raw cleaned up after WinXP disk creation");
        EXPECT(![fm fileExistsAtPath:[mXP.URL URLByAppendingPathComponent:@"Disks/AlignedSeed.raw"].path],
               "temporary NTFS seed cleaned up after WinXP disk creation");
        NSURL *xpSec0 = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"xp_sec0.bin"]];
        NSURL *w7Sec0 = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"w7_sec0.bin"]];
        NSTask *ddXP = [NSTask new];
        ddXP.executableURL = qemuImgURL;
        ddXP.arguments = @[@"dd", @"-f", @"qcow2",
                           [@"if=" stringByAppendingString:[mXP.URL URLByAppendingPathComponent:@"Disks/System.qcow2"].path],
                           [@"of=" stringByAppendingString:xpSec0.path],
                           @"bs=512", @"count=2049"];
        EXPECT([ddXP launchAndReturnError:&merr], "launch qemu-img dd on WinXP disk");
        [ddXP waitUntilExit];
        EXPECT(ddXP.terminationStatus == 0, "qemu-img dd on WinXP disk succeeded");
        // The native XP path writes an NTFS seed with a random disk signature.
        NSData *xpDisk = [NSData dataWithContentsOfURL:xpSec0];
        EXPECT(xpDisk.length == 2049 * 512, "WinXP read includes the NTFS boot sector");
        if (xpDisk.length == 2049 * 512) {
            const uint8_t *mbr = xpDisk.bytes;
            NSMutableData *expectedMBR = [[VIMMachine alignedXPMBRForDiskGiB:32] mutableCopy];
            EXPECT(memcmp(mbr + 440, "\0\0\0\0", 4) != 0, "WinXP disk signature is nonzero");
            [expectedMBR replaceBytesInRange:NSMakeRange(440, 4) withBytes:mbr + 440];
            EXPECT([[xpDisk subdataWithRange:NSMakeRange(0, 512)] isEqualToData:expectedMBR],
                   "WinXP MBR matches the native chainloader, partition table and signature");
            EXPECT(mbr[446] == 0 && mbr[450] == 7 && mbr[510] == 0x55 && mbr[511] == 0xaa,
                   "WinXP partition is inactive NTFS for the initial installer boot");
            uint32_t start, sectors;
            memcpy(&start, mbr + 454, sizeof(start));
            memcpy(&sectors, mbr + 458, sizeof(sectors));
            EXPECT(start == 2048 && sectors == 32U * 2097152U - 2048, "WinXP NTFS is 1 MiB aligned");
            const uint8_t *boot = mbr + 2048 * 512;
            uint64_t volumeSectors;
            memcpy(&volumeSectors, boot + 40, sizeof(volumeSectors));
            EXPECT(memcmp(boot + 3, "NTFS    ", 8) == 0 && boot[510] == 0x55 && boot[511] == 0xaa &&
                   volumeSectors + 1 == sectors, "WinXP contains a correctly sized NTFS volume");
        }

        // Independently round-trip the ExpressInstall FAT32 seed through QCOW2.
        VIMWindowsAlignedFAT32Layout lay32 = {0};
        EXPECT(VIMWindowsComputeAlignedFAT32Layout(32, &lay32), "compute 32 GiB FAT32 layout");
        NSURL *expectedSeedURL = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"expected_xp_seed.raw"]];
        EXPECT(VIMWindowsWriteAlignedFAT32SeedImage(32, expectedSeedURL, &merr), "build reference FAT32 seed");
        NSURL *fatDisk = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"xp_fat32.qcow2"]];
        NSTask *convert = [NSTask new];
        convert.executableURL = qemuImgURL;
        convert.arguments = @[@"convert", @"-f", @"raw", @"-O", @"qcow2", expectedSeedURL.path, fatDisk.path];
        EXPECT([convert launchAndReturnError:&merr], "launch FAT32 seed conversion");
        [convert waitUntilExit];
        EXPECT(convert.terminationStatus == 0, "FAT32 seed conversion succeeded");
        NSURL *xpHead = [NSURL fileURLWithPath:[tmpDir stringByAppendingPathComponent:@"xp_head.bin"]];
        NSTask *ddHead = [NSTask new];
        ddHead.executableURL = qemuImgURL;
        ddHead.arguments = @[@"dd", @"-f", @"qcow2",
                             [@"if=" stringByAppendingString:fatDisk.path],
                             [@"of=" stringByAppendingString:xpHead.path],
                             @"bs=512", [NSString stringWithFormat:@"count=%u", lay32.fat2LBA + 1U]];
        EXPECT([ddHead launchAndReturnError:&merr], "launch qemu-img dd on WinXP FAT32 head");
        [ddHead waitUntilExit];
        EXPECT(ddHead.terminationStatus == 0, "qemu-img dd on WinXP FAT32 head succeeded");
        NSData *xpHeadData = [NSData dataWithContentsOfURL:xpHead];
        NSData *expectedSeedData = [NSData dataWithContentsOfURL:expectedSeedURL];
        EXPECT(xpHeadData.length >= 512 && [[xpHeadData subdataWithRange:NSMakeRange(0, 512)]
                isEqualToData:VIMWindowsBuildAlignedMBRData(32)], "WinXP FAT32 MBR matches byte-for-byte");
        EXPECT(xpHeadData != nil && expectedSeedData != nil && [xpHeadData isEqualToData:expectedSeedData],
               "WinXP QCOW2 head sectors match VIMWindowsWriteAlignedFAT32SeedImage(32) byte-for-byte");

        NSTask *ddW7 = [NSTask new];
        ddW7.executableURL = qemuImgURL;
        ddW7.arguments = @[@"dd", @"-f", @"qcow2",
                           [@"if=" stringByAppendingString:[m1.URL URLByAppendingPathComponent:@"Disks/System.qcow2"].path],
                           [@"of=" stringByAppendingString:w7Sec0.path],
                           @"bs=512", @"count=1"];
        EXPECT([ddW7 launchAndReturnError:&merr], "launch qemu-img dd on Win7 disk");
        [ddW7 waitUntilExit];
        EXPECT(ddW7.terminationStatus == 0, "qemu-img dd on Win7 disk succeeded");
        NSData *w7Sec0Data = [NSData dataWithContentsOfURL:w7Sec0];
        EXPECT(w7Sec0Data != nil && [w7Sec0Data isEqualToData:[NSMutableData dataWithLength:512]],
               "Win7 QCOW2 sector 0 remains untouched all-zero");

        if (g_failures == 0) {
            printf("PASS: agent_and_machine_probe\n");
            return 0;
        }
        return 1;
    }
}
"""


@unittest.skipUnless(sys.platform == "darwin", "Uses macOS Objective-C / hdiutil")
class ExpressInstallUXObjCTests(unittest.TestCase):
    def test_objc_profiles_validators_xml_iso_permissions_and_state_machine(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vag-express-ux-objc1-") as tmp:
            tmp_dir = Path(tmp)
            probe_m = tmp_dir / "probe.m"
            probe_bin = tmp_dir / "probe"
            probe_m.write_text(PROFILES_AND_STATE_PROBE_M, encoding="utf-8")
            subprocess.run(
                [
                    "xcrun",
                    "clang",
                    "-fobjc-arc",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wno-unused-parameter",
                    f"-I{VIM_DIR}",
                    str(probe_m),
                    str(VIM_DIR / "VIMExpressInstallState.m"),
                    "-framework",
                    "Foundation",
                    "-o",
                    str(probe_bin),
                ],
                check=True,
            )
            res = subprocess.run(
                [str(probe_bin), str(tmp_dir), str(EXPRESS_TEMPLATES_DIR)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(res.returncode, 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            self.assertIn("PASS: profiles_and_state_probe", res.stdout)

            # Mount the generated ISO and inspect express/express.cfg for VAG_KEEP_AUTOLOGON & VAG_ENABLE_AERO
            iso_path = tmp_dir / "express-setup.iso"
            mnt_dir = tmp_dir / "mnt"
            mnt_dir.mkdir()
            subprocess.run(
                ["hdiutil", "attach", "-readonly", "-nobrowse", "-noidme", "-mountpoint", str(mnt_dir), str(iso_path)],
                check=True,
                capture_output=True,
            )
            try:
                cfg_text = (mnt_dir / "express" / "express.cfg").read_text(encoding="utf-8")
                self.assertIn("VAG_KEEP_AUTOLOGON=0\n", cfg_text.replace("\r\n", "\n"))
                self.assertIn("VAG_ENABLE_AERO=1\n", cfg_text.replace("\r\n", "\n"))
                self.assertIn("VAG_USERNAME=Alice\n", cfg_text.replace("\r\n", "\n"))
            finally:
                subprocess.run(["hdiutil", "detach", "-force", str(mnt_dir)], capture_output=True)

    def test_objc_guest_agent_express_event_and_machine_lifecycle(self) -> None:
        qemu_img = vag_create.find_qemu_img()
        with tempfile.TemporaryDirectory(prefix="vag-ex2-", dir="/tmp") as tmp:
            tmp_dir = Path(tmp)
            probe_m = tmp_dir / "agent_machine_probe.m"
            probe_bin = tmp_dir / "agent_machine_probe"
            probe_m.write_text(AGENT_AND_MACHINE_PROBE_M, encoding="utf-8")
            # Compile our Slice 2 files strictly with -Wall -Wextra -Werror, then link helper objects.
            strict_objs: list[str] = []
            for idx, src in enumerate(
                (
                    probe_m,
                    VIM_DIR / "VIMWindowsGuestAgent.m",
                    VIM_DIR / "VIMMachine.m",
                    VIM_DIR / "VIMSnapshotManager.m",
                    VIM_DIR / "VIMExpressInstallState.m",
                )
            ):
                obj = tmp_dir / f"strict_{idx}.o"
                subprocess.run(
                    [
                        "xcrun",
                        "clang",
                        "-fobjc-arc",
                        "-fmodules",
                        "-O2",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-Wno-unused-parameter",
                        "-Wno-deprecated-declarations",
                        f"-I{VIM_DIR}",
                        "-c",
                        str(src),
                        "-o",
                        str(obj),
                    ],
                    check=True,
                )
                strict_objs.append(str(obj))
            subprocess.run(
                [
                    "xcrun",
                    "clang",
                    "-fobjc-arc",
                    "-fmodules",
                    "-O2",
                    "-Wno-deprecated-declarations",
                    f"-I{VIM_DIR}",
                    *strict_objs,
                    str(VIM_DIR / "VIMInstallerAssembly.m"),
                    str(VIM_DIR / "VIMHostSupport.m"),
                    str(VIM_DIR / "VIMFirmwareBoot.m"),
                    str(VIM_DIR / "VIMLibraryLocation.m"),
                    str(VIM_DIR / "VIMAlerts.m"),
                    str(VIM_DIR / "VIMNetworkDefaults.m"),
                    str(VIM_DIR / "VIMAutomaticSetup.m"),
                    str(VIM_DIR / "VIMInstallerCatalog.m"),
                    str(VIM_DIR / "VIMInstallerSource.m"),
                    str(VIM_DIR / "VIMPackagePublication.c"),
                    str(VIM_DIR / "VIMHFSInstallerDisk.c"),
                    str(VIM_DIR / "VIMNTFSFormatter.c"),
                    "-framework",
                    "Cocoa",
                    "-framework",
                    "Security",
                    "-o",
                    str(probe_bin),
                ],
                check=True,
            )
            res = subprocess.run(
                [str(probe_bin), str(tmp_dir), str(qemu_img)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(res.returncode, 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            self.assertIn("PASS: agent_and_machine_probe", res.stdout)


class ExpressInstallUXPythonParityTests(unittest.TestCase):
    def test_python_validators_and_aero_parity(self) -> None:
        self.assertEqual(vag_create.validate_windows_username("  Alice  "), "Alice")
        self.assertEqual(vag_create.validate_windows_username("John Doe"), "John Doe")
        self.assertEqual(vag_create.validate_windows_username("user_1.2-a"), "user_1.2-a")
        self.assertEqual(vag_create.validate_windows_username("12345678901234567890"), "12345678901234567890")
        for bad in (
            "", "   ", "123456789012345678901", "alice.", "...", "测试", "a&b", "a%b", "a!b", "a^b",
            "Administrator", "GUEST", "Default", "Default User", "Public", "All Users",
            "CON", "NUL", "COM1", "LPT9", "con.txt",
        ):
            with self.assertRaises(ValueError, msg=f"should reject {bad!r}"):
                vag_create.validate_windows_username(bad)

        self.assertEqual(vag_create.validate_windows_password(""), "")
        self.assertEqual(vag_create.validate_windows_password("a" * 127), "a" * 127)
        with self.assertRaises(ValueError):
            vag_create.validate_windows_password("a" * 128)
        with self.assertRaises(ValueError):
            vag_create.validate_windows_password("line1\nline2")
        with self.assertRaises(ValueError):
            vag_create.validate_windows_password('bad"quote', is_nt5=True)
        self.assertEqual(vag_create.validate_windows_password('ok"quote', is_nt5=False), 'ok"quote')

        self.assertEqual(vag_create.normalize_product_key("  "), "")
        self.assertEqual(
            vag_create.normalize_product_key("abcde-12345-fghij-67890-klmno"),
            "ABCDE-12345-FGHIJ-67890-KLMNO",
        )
        with self.assertRaises(ValueError):
            vag_create.normalize_product_key("TOO-SHORT")

        self.assertTrue(vag_create.should_enable_aero_for_edition("vista", 6002, "Ultimate", False))
        self.assertTrue(vag_create.should_enable_aero_for_edition("win7", 7601, "Professional", False))
        self.assertFalse(vag_create.should_enable_aero_for_edition("vista", 6002, "HomeBasic", False))
        self.assertFalse(vag_create.should_enable_aero_for_edition("win7", 7601, "Starter", False))
        self.assertFalse(vag_create.should_enable_aero_for_edition("vista", 6002, "Ultimate", True))
        self.assertFalse(vag_create.should_enable_aero_for_edition("win10", 19045, "Professional", False))

    def test_python_autounattend_xml_base64_logoncount_and_p0_1(self) -> None:
        raw_pw = "P@ss&1!"
        expected_b64 = base64.b64encode((raw_pw + "Password").encode("utf-16-le")).decode("ascii")
        xml_bytes = vag_create.build_autounattend_xml(
            guest="win7",
            arch="x64",
            image_index=4,
            winpe_lang="zh-CN",
            install_lang="zh-CN",
            input_locale="0804:00000804",
            system_locale="zh-CN",
            user_locale="zh-CN",
            windows_timezone="China Standard Time",
            username="Alice",
            password=raw_pw,
            computer_name="VAG-WIN7",
            product_key="",
            firmware="seabios",
            build=7601,
            auto_logon=False,
        )
        text = xml_bytes.decode("utf-8")
        ET.fromstring(xml_bytes)  # strict XML parse
        self.assertIn(f"<Value>{expected_b64}</Value>", text)
        self.assertIn("<PlainText>false</PlainText>", text)
        self.assertNotIn(raw_pw, text)
        self.assertIn("<LogonCount>8</LogonCount>", text)
        self.assertIn(
            "copy /y %d:\\express\\stage-express.cmd %SystemDrive%\\vag\\express\\stage-express.cmd",
            text,
        )
        self.assertIn("call %SystemDrive%\\vag\\express\\stage-express.cmd %d:", text)
        # Hard XSD guard (#844/#848): EVERY <Path> AND <CommandLine> across Vista/Win7/Win8.1/Win10/Win11 <= 259 chars!
        ns = {"u": "urn:schemas-microsoft-com:unattend"}
        for g_name, g_build, g_fw in (
            ("vista", 6002, "seabios"),
            ("win7", 7601, "seabios"),
            ("win81", 9600, "ovmf-x64"),
            ("win10", 19045, "ovmf-x64"),
            ("win11", 26100, "ovmf-x64"),
        ):
            sample = vag_create.build_autounattend_xml(
                guest=g_name,
                arch="x64",
                image_index=1,
                winpe_lang="en-US",
                install_lang="en-US",
                input_locale="0409:00000409",
                system_locale="en-US",
                user_locale="en-US",
                windows_timezone="UTC",
                username="User",
                password="",
                computer_name="VAG-TEST",
                product_key="",
                firmware=g_fw,
                build=g_build,
            )
            root = ET.fromstring(sample)
            paths = [
                el.text or ""
                for el in root.findall(".//u:RunSynchronousCommand/u:Path", ns)
            ]
            cmds = [
                el.text or ""
                for el in root.findall(".//u:SynchronousCommand/u:CommandLine", ns)
            ]
            self.assertGreaterEqual(len(paths), 2, f"{g_name} missing split specialize commands")
            self.assertGreaterEqual(len(cmds), 2, f"{g_name} missing split FirstLogonCommands entries")
            for p in paths + cmds:
                self.assertLessEqual(
                    len(p),
                    259,
                    f"{g_name} unattend Path/CommandLine exceeds 259-char XSD maxLength ({len(p)}): {p}",
                )

        # Empty password always uses PlainText=true & LogonCount=9999999
        empty_xml = vag_create.build_autounattend_xml(
            guest="win10",
            arch="x64",
            image_index=1,
            winpe_lang="en-US",
            install_lang="en-US",
            input_locale="0409:00000409",
            system_locale="en-US",
            user_locale="en-US",
            windows_timezone="UTC",
            username="User",
            password="",
            computer_name="VAG-WIN10",
            product_key="VK7JG-NPHTM-C97JM-9MPGT-3V66T",
            firmware="ovmf-x64",
            build=19045,
            auto_logon=False,
        ).decode("utf-8")
        self.assertIn("<Value></Value>", empty_xml)
        self.assertIn("<PlainText>true</PlainText>", empty_xml)
        self.assertIn("<LogonCount>9999999</LogonCount>", empty_xml)

    def test_python_cli_no_auto_logon_express_plist_and_0600_permissions(self) -> None:
        parser = vag_create.build_parser()
        ns = parser.parse_args(
            ["create", "--guest", "win7", "--username", "Alice", "--password", "Secr3t!", "--no-auto-logon"]
        )
        self.assertFalse(ns.auto_logon)
        ns_def = parser.parse_args(["create", "--guest", "win7"])
        self.assertTrue(ns_def.auto_logon)

        if sys.platform != "darwin":
            return

        with tempfile.TemporaryDirectory(prefix="vag-express-cli-") as tmp:
            tmp_dir = Path(tmp)
            out_iso = tmp_dir / "VAGExpressSetup.iso"
            xml_bytes = vag_create.build_autounattend_xml(
                guest="vista",
                arch="x64",
                image_index=4,
                winpe_lang="en-US",
                install_lang="en-US",
                input_locale="0409:00000409",
                system_locale="en-US",
                user_locale="en-US",
                windows_timezone="UTC",
                username="Alice",
                password="Secret!",
                computer_name="VAG-VISTA",
                product_key="VMCB9-FDRV6-6CDQM-RV23K-RP8F7",
                firmware="seabios",
                build=6002,
                auto_logon=False,
            )
            vag_create.build_express_setup_iso(
                output_iso=out_iso,
                guest="vista",
                arch="x64",
                build="6002",
                installer_kind="wim",
                autounattend_bytes=xml_bytes,
                guest_tools_mode="skip",
                guest_tools_source=None,
                with_harness=False,
                harness_dir=None,
                driver_dir=None,
                compact_os="off",
                cleanup_dism=False,
                auto_reboot=True,
                username="Alice",
                password="Secret!",
                staged_updates=[],
                keep_auto_logon=False,
                enable_aero=True,
            )
            mode = stat.S_IMODE(out_iso.stat().st_mode)
            self.assertEqual(mode, 0o600, f"Expected 0600 on Express ISO, got {oct(mode)}")

            mnt = tmp_dir / "mnt"
            mnt.mkdir()
            subprocess.run(
                ["hdiutil", "attach", "-readonly", "-nobrowse", "-noidme", "-mountpoint", str(mnt), str(out_iso)],
                check=True,
                capture_output=True,
            )
            try:
                cfg = (mnt / "express" / "express.cfg").read_text(encoding="utf-8").replace("\r\n", "\n")
                self.assertIn("VAG_KEEP_AUTOLOGON=0\n", cfg)
                self.assertIn("VAG_ENABLE_AERO=1\n", cfg)
                self.assertNotIn("VAG_PASSWORD=", cfg)
            finally:
                subprocess.run(["hdiutil", "detach", "-force", str(mnt)], capture_output=True)

    def test_python_create_vm_writes_express_install_plist_and_skips_server2008_updates(self) -> None:
        if sys.platform != "darwin":
            return
        iso_inspect = _load_module("vag_iso_inspect_express_ux_test", TOOLS_DIR / "vag_iso_inspect.py")
        qemu_img = vag_create.find_qemu_img()
        with tempfile.TemporaryDirectory(prefix="vag-express-create-") as tmp:
            tmp_dir = Path(tmp)
            lib_dir = tmp_dir / "Library"
            fake_iso = tmp_dir / "VistaSP2_x64.iso"
            fake_iso.write_bytes(b"fake-iso")

            # 1. Vista SP2 Client with password + --no-auto-logon -> ExpressInstall.plist has zero secrets
            img = iso_inspect.WIMImageInfo(
                index=4,
                name="Windows Vista Ultimate",
                display_name="Windows Vista Ultimate",
                description="Windows Vista Ultimate",
                arch="x64",
                edition_id="Ultimate",
                flags="Ultimate",
                sku_id="Ultimate",
                installation_type="Client",
                major=6,
                minor=0,
                build=6002,
                sp_build=18005,
                sp_level=2,
                version="6.0.6002.18005",
                guest="vista",
                release_label="Windows Vista SP2",
                is_preview=False,
                is_server=False,
                languages=["zh-CN"],
                default_language="zh-CN",
            )
            insp = iso_inspect.ISOInspectionResult(
                iso_path=str(fake_iso),
                iso_size_bytes=8,
                volume_name="VISTA_SP2_X64",
                filesystem_type="UDF",
                installer_kind="wim",
                guest="vista",
                arch="x64",
                build="6002",
                version="6.0.6002.18005",
                nt_major=6,
                nt_minor=0,
                release_label="Windows Vista SP2",
                default_language="zh-CN",
                languages=["zh-CN"],
                winpe_default_language="zh-CN",
                winpe_languages=["zh-CN"],
                recommended_index=4,
                recommended_sku="Ultimate",
                recommended_display_name="Windows Vista Ultimate",
                supported=True,
                is_preview=False,
                is_server=False,
                images=[img],
            )
            parser = vag_create.build_parser()
            ns = parser.parse_args(
                [
                    "create",
                    "--iso",
                    str(fake_iso),
                    "--name",
                    "VistaClientTest",
                    "--library",
                    str(lib_dir),
                    "--username",
                    "Alice",
                    "--password",
                    "SuperSecret99!",
                    "--no-auto-logon",
                    "--guest-tools",
                    "skip",
                    "--windows-updates",
                    "skip",
                    "--qemu-img",
                    str(qemu_img),
                ]
            )
            res = vag_create.create_vm_from_args(ns, pre_inspected=insp)
            bundle = Path(res["vm_bundle"])
            state_plist = bundle / "State" / "ExpressInstall.plist"
            self.assertTrue(state_plist.is_file())
            raw_xml = state_plist.read_text(encoding="utf-8")
            self.assertNotIn("SuperSecret99!", raw_xml)
            state_data = plistlib.loads(state_plist.read_bytes())
            self.assertEqual(state_data["SchemaVersion"], 1)
            self.assertEqual(state_data["Phase"], "booting_installer")
            self.assertTrue(state_data["HasPassword"])
            self.assertFalse(state_data["KeepAutoLogon"])
            self.assertTrue(state_data["ExpectsAero"])
            self.assertEqual(state_data["OriginalInstallerISO"], str(fake_iso.resolve()))
            iso_file = bundle / "State" / "VAGExpressSetup.iso"
            self.assertEqual(stat.S_IMODE(iso_file.stat().st_mode), 0o600)

            # 2. Server 2008 SP2 (6.0.6002, is_server=True) -> ExpectsAero=False & skips Vista Desktop updates
            srv_img = iso_inspect.WIMImageInfo(
                index=1,
                name="Windows Server 2008 Standard",
                display_name="Windows Server 2008 Standard",
                description="Windows Server 2008 Standard",
                arch="x64",
                edition_id="ServerStandard",
                flags="ServerStandard",
                sku_id="ServerStandard",
                installation_type="Server",
                major=6,
                minor=0,
                build=6002,
                sp_build=18005,
                sp_level=2,
                version="6.0.6002.18005",
                guest="vista",
                release_label="Windows Server 2008 SP2",
                is_preview=False,
                is_server=True,
                languages=["en-US"],
                default_language="en-US",
            )
            srv_insp = iso_inspect.ISOInspectionResult(
                iso_path=str(fake_iso),
                iso_size_bytes=8,
                volume_name="SRV2008_SP2_X64",
                filesystem_type="UDF",
                installer_kind="wim",
                guest="vista",
                arch="x64",
                build="6002",
                version="6.0.6002.18005",
                nt_major=6,
                nt_minor=0,
                release_label="Windows Server 2008 SP2",
                default_language="en-US",
                languages=["en-US"],
                winpe_default_language="en-US",
                winpe_languages=["en-US"],
                recommended_index=1,
                recommended_sku="ServerStandard",
                recommended_display_name="Windows Server 2008 Standard",
                supported=True,
                is_preview=False,
                is_server=True,
                images=[srv_img],
            )
            ns_srv = parser.parse_args(
                [
                    "create",
                    "--iso",
                    str(fake_iso),
                    "--name",
                    "Server2008Test",
                    "--library",
                    str(lib_dir),
                    "--username",
                    "AdminUser",
                    "--password",
                    "Complex123!",
                    "--guest-tools",
                    "skip",
                    "--windows-updates",
                    "auto",
                    "--qemu-img",
                    str(qemu_img),
                ]
            )
            res_srv = vag_create.create_vm_from_args(ns_srv, pre_inspected=srv_insp)
            self.assertEqual(res_srv["express"]["windows_updates"]["mode"], "skip")
            srv_state = plistlib.loads((Path(res_srv["vm_bundle"]) / "State" / "ExpressInstall.plist").read_bytes())
            self.assertFalse(srv_state["ExpectsAero"])
            self.assertFalse(srv_state["ExpectsUpdates"])

    def test_python_win7_winpe_servicing_injection_and_vista_online_guard(self) -> None:
        self.assertTrue(vag_create.uses_winpe_servicing("win7", 7601))
        self.assertTrue(vag_create.uses_winpe_servicing("win7", "7601"))
        self.assertFalse(vag_create.uses_winpe_servicing("win7", 7600))
        self.assertFalse(vag_create.uses_winpe_servicing("vista", 6002))
        self.assertFalse(vag_create.uses_winpe_servicing("win10", 19045))

        with tempfile.TemporaryDirectory(prefix="vag-servicing-py-") as td:
            tmp = Path(td)
            # Build synthetic bsdtar-readable MSU (works on CI without cached Microsoft MSUs)
            msu_stage = tmp / "msu_stage"
            msu_stage.mkdir()
            (msu_stage / "Windows6.1-KB4490628-x64.cab").write_bytes(b"MSCF-SYNTH-CAB")
            (msu_stage / "Windows6.1-KB4490628-x64.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>'
                '<unattend xmlns="urn:schemas-microsoft-com:unattend"><servicing><package action="install">'
                '<assemblyIdentity name="Package_for_KB4490628" version="6.1.1.2" language="neutral" '
                'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35"/>'
                '<source location="%configsetroot%\\Windows6.1-KB4490628-x64.CAB"/>'
                "</package></servicing></unattend>",
                encoding="utf-8",
            )
            synth_msu = tmp / "synth-kb4490628.msu"
            subprocess.run(
                [
                    "/usr/bin/bsdtar",
                    "-cf",
                    str(synth_msu),
                    "-C",
                    str(msu_stage),
                    "Windows6.1-KB4490628-x64.cab",
                    "Windows6.1-KB4490628-x64.xml",
                ],
                check=True,
            )

            # Use real cached Win7 SP1 x64 MSUs if present on this machine, otherwise synthetic MSU.
            cache_dir = vag_create.DEFAULT_UPDATES_CACHE
            real_entries = vag_create.matching_updates_for_guest("win7", "x64", 7601)
            real_staged = []
            for entry in real_entries:
                p = vag_create.verify_cached_update(entry, cache_dir)
                if p is not None:
                    real_staged.append({**entry, "localPath": str(p)})
            if len(real_staged) == len(real_entries) and real_staged:
                win7_staged = real_staged
                expected_kbs = [e["kb"] for e in real_entries]
            else:
                win7_staged = [
                    {
                        "order": 1,
                        "kb": "KB4490628",
                        "isoFilename": "01_KB4490628_x64.msu",
                        "sha256": "0" * 64,
                        "bytes": synth_msu.stat().st_size,
                        "localPath": str(synth_msu),
                    }
                ]
                expected_kbs = ["KB4490628"]

            w7_xml = vag_create.build_autounattend_xml(
                guest="win7",
                arch="x64",
                image_index=4,
                winpe_lang="zh-CN",
                install_lang="zh-CN",
                input_locale="0804:00000804",
                system_locale="zh-CN",
                user_locale="zh-CN",
                product_key="",
                username="Alice",
                password="",
                computer_name="VAG-W7",
                windows_timezone="China Standard Time",
                firmware="seabios",
                nt_version=iso_inspect.NTVersion(6, 1, 7601),
            )
            w7_iso = tmp / "w7-servicing.iso"
            w7_info = vag_create.build_express_setup_iso(
                output_iso=w7_iso,
                guest="win7",
                arch="x64",
                build="7601",
                autounattend_bytes=w7_xml,
                guest_tools_mode="skip",
                guest_tools_source=None,
                with_harness=False,
                harness_dir=None,
                driver_dir=None,
                compact_os="off",
                cleanup_dism=False,
                auto_reboot=True,
                username="Alice",
                staged_updates=win7_staged,
                keep_auto_logon=True,
                enable_aero=True,
            )
            self.assertTrue(w7_info["winpe_servicing"])
            self.assertEqual(w7_info["servicing_packages"], expected_kbs)

            with iso_inspect.mount_iso_readonly(w7_iso) as mnt:
                axml = iso_inspect.find_ci(mnt.mount_point, "Autounattend.xml")
                assert axml is not None
                raw_xml = axml.read_bytes()
                self.assertFalse(raw_xml.startswith(b"\xef\xbb\xbf"))
                xml_text = raw_xml.decode("utf-8")
                self.assertLess(xml_text.index("<servicing>"), xml_text.index('<settings pass="windowsPE">'))
                self.assertLess(xml_text.index("<UseConfigurationSet>true</UseConfigurationSet>"), xml_text.index("<UserData>"))
                root = ET.fromstring(raw_xml)
                ns = {"u": "urn:schemas-microsoft-com:unattend"}
                pkgs = root.findall("u:servicing/u:package", ns)
                self.assertEqual(len(pkgs), len(expected_kbs))
                for pkg in pkgs:
                    src = pkg.find("u:source", ns)
                    assert src is not None
                    loc = src.attrib.get("location", "")
                    self.assertTrue(loc.startswith("%configsetroot%\\servicing\\"))
                    self.assertLessEqual(len(loc), 259)
                    cab_name = loc.split("\\")[-1]
                    self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "servicing", cab_name))
                # Verify all <Path> & <CommandLine> still respect 259-char XSD limit
                for el in list(root.findall(".//u:RunSynchronousCommand/u:Path", ns)) + list(
                    root.findall(".//u:SynchronousCommand/u:CommandLine", ns)
                ):
                    self.assertLessEqual(len(el.text or ""), 259)
                # Zero duplicated .msu payloads in updates/; manifest.json + servicing-order.txt present
                upd_dir = iso_inspect.find_ci(mnt.mount_point, "updates")
                assert upd_dir is not None
                self.assertEqual(list(upd_dir.glob("*.msu")), [])
                manifest = json.loads((upd_dir / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["servicingMode"], "winpe")
                self.assertTrue((upd_dir / "servicing-order.txt").is_file())
                cfg = iso_inspect.find_ci(mnt.mount_point, "express", "express.cfg")
                assert cfg is not None
                cfg_text = cfg.read_text(encoding="ascii")
                self.assertIn("VAG_HAS_UPDATES=1", cfg_text)
                self.assertIn("VAG_WINPE_SERVICING=1", cfg_text)

            # Vista SP2 (6002) MUST NOT emit <servicing> or <UseConfigurationSet> (stays online pkgmgr.exe)
            vista_xml = vag_create.build_autounattend_xml(
                guest="vista",
                arch="x64",
                image_index=4,
                winpe_lang="zh-CN",
                install_lang="zh-CN",
                input_locale="0804:00000804",
                system_locale="zh-CN",
                user_locale="zh-CN",
                product_key="",
                username="Alice",
                password="",
                computer_name="VAG-VISTA",
                windows_timezone="China Standard Time",
                firmware="seabios",
                nt_version=iso_inspect.NTVersion(6, 0, 6002),
            )
            vista_iso = tmp / "vista-online.iso"
            vista_info = vag_create.build_express_setup_iso(
                output_iso=vista_iso,
                guest="vista",
                arch="x64",
                build="6002",
                autounattend_bytes=vista_xml,
                guest_tools_mode="skip",
                guest_tools_source=None,
                with_harness=False,
                harness_dir=None,
                driver_dir=None,
                compact_os="off",
                cleanup_dism=False,
                auto_reboot=True,
                username="Alice",
                staged_updates=[
                    {
                        "order": 1,
                        "kb": "KB971512",
                        "isoFilename": "01_KB971512_x64.msu",
                        "sha256": "0" * 64,
                        "bytes": synth_msu.stat().st_size,
                        "localPath": str(synth_msu),
                    }
                ],
                keep_auto_logon=True,
                enable_aero=True,
            )
            self.assertFalse(vista_info["winpe_servicing"])
            with iso_inspect.mount_iso_readonly(vista_iso) as mnt:
                axml_v = iso_inspect.find_ci(mnt.mount_point, "Autounattend.xml")
                assert axml_v is not None
                v_text = axml_v.read_text(encoding="utf-8")
                self.assertNotIn("<servicing>", v_text)
                self.assertNotIn("<UseConfigurationSet>", v_text)
                self.assertIsNone(iso_inspect.find_ci(mnt.mount_point, "servicing"))
                self.assertIsNotNone(iso_inspect.find_ci(mnt.mount_point, "updates", "01_KB971512_x64.msu"))
                manifest_v = json.loads(
                    (iso_inspect.find_ci(mnt.mount_point, "updates", "manifest.json")).read_text(encoding="utf-8")
                )
                self.assertEqual(manifest_v["servicingMode"], "online")
                cfg_v = iso_inspect.find_ci(mnt.mount_point, "express", "express.cfg")
                assert cfg_v is not None
                self.assertIn("VAG_WINPE_SERVICING=0", cfg_v.read_text(encoding="ascii"))

    def test_host_memory_vram_defaults_and_caps_parity(self) -> None:
        self.assertGreaterEqual(vag_create.host_physical_memory_mib(), 1024)
        for host_mib, exp_def_64, exp_max_64 in (
            (8192, 2048, 4096),
            (16384, 4096, 8192),
            (65536, 4096, 8192),
        ):
            # 64-bit Win7+: host-memory driven, independent of guest RAM tier (Win7 4G vs Win10 8G)
            self.assertEqual(vag_create.max_vram_mib("x64", host_mib), exp_max_64)
            self.assertEqual(vag_create.default_vram_mib("x64", host_mib), exp_def_64)
            for guest, build in (("win7", "7601"), ("win10", "19045")):
                prof = vag_create.default_hardware_profile(guest, "x64", build, host_memory_mib=host_mib)
                self.assertEqual(prof.vram_mib, exp_def_64)
            # Vista x64 (< 7000): locked at 2048 regardless of host RAM for Aero Glass / WinSAT compatibility
            self.assertEqual(vag_create.max_vram_mib("x64", host_mib, build=6002), 2048)
            self.assertEqual(vag_create.default_vram_mib("x64", host_mib, build=6002), 2048)
            prof_vista = vag_create.default_hardware_profile("vista", "x64", "6002", host_memory_mib=host_mib)
            self.assertEqual(prof_vista.vram_mib, 2048)
            # 32-bit x86: strictly locked at 2048 regardless of host RAM
            self.assertEqual(vag_create.max_vram_mib("x86", host_mib), 2048)
            self.assertEqual(vag_create.default_vram_mib("x86", host_mib), 2048)
            prof_x86 = vag_create.default_hardware_profile("win7", "x86", "7601", host_memory_mib=host_mib)
            self.assertEqual(prof_x86.vram_mib, 2048)

        # Validation enforces x86 2048 ceiling, Vista (< 7000) 2048 ceiling, and <= 8 GB Mac 4096 ceiling
        vag_create.validate_vram_mib("x64", 4096, 8192)
        with self.assertRaises(ValueError):
            vag_create.validate_vram_mib("x64", 8192, 8192)
        vag_create.validate_vram_mib("x64", 8192, 16384)
        vag_create.validate_vram_mib("x64", 8192, 65536)
        with self.assertRaises(ValueError):
            vag_create.validate_vram_mib("x86", 4096, 65536)
        with self.assertRaises(ValueError):
            vag_create.validate_vram_mib("x64", 4096, 65536, build=6002)


if __name__ == "__main__":
    unittest.main()
