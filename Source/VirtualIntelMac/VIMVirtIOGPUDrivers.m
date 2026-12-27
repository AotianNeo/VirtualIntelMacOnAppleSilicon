#import "VIMVirtIOGPUDrivers.h"
#import "VIMGuestFamilies.h"
#import "VIMLocalization.h"
#import <CommonCrypto/CommonDigest.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>

static NSString *const VIMVirtIOGPUISOBuilderVersion = @"viogpu-iso-v1";

static NSError *VIMVirtIOGPUError(NSString *message) {
    return [NSError errorWithDomain:@"VirtualIntelMac.VirtIOGPUDrivers"
                               code:1
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

static NSString *VIMSHA256HexForData(NSData *data) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    const uint8_t *bytes = data.bytes;
    NSUInteger remaining = data.length;
    while (remaining > 0) {
        CC_LONG chunk = (CC_LONG)MIN(remaining, (NSUInteger)(1024 * 1024));
        CC_SHA256_Update(&ctx, bytes, chunk);
        bytes += chunk;
        remaining -= chunk;
    }
    CC_SHA256_Final(digest, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static NSString *VIMSHA256HexForFile(NSString *path, NSError **error) {
    NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:error];
    if (!data) return nil;
    return VIMSHA256HexForData(data);
}

NSString *VIMVirtIOGPUPackageSubdirForGuest(NSString *guest) {
    if (!VIMIsWindowsGuest(guest) || VIMIsXPWindowsGuest(guest)) return nil;
    if ([guest isEqual:@"win7"] || [guest isEqual:@"vista"]) return @"win7-pkg";
    return @"win2022-pkg";
}

NSString *VIMVirtIOGPUPackageDirectoryForGuest(NSString *guest, NSString *devRoot) {
    NSString *pkgSub = VIMVirtIOGPUPackageSubdirForGuest(guest);
    if (!pkgSub.length) return nil;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *resPath = NSBundle.mainBundle.resourcePath;
    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    if (resPath.length) {
        [candidates addObject:[resPath stringByAppendingPathComponent:[@"Runtime/Drivers/viogpu3d/" stringByAppendingString:pkgSub]]];
        [candidates addObject:[resPath stringByAppendingPathComponent:[@"Runtime/GuestTools/viogpu3d/" stringByAppendingString:pkgSub]]];
    }
    if (devRoot.length) {
        [candidates addObject:[devRoot stringByAppendingPathComponent:[@"drivers/viogpu3d/" stringByAppendingString:pkgSub]]];
    }
    [candidates addObject:[@"/Users/admin/.gemini/antigravity/scratch/viogpu3d-neptune-macos-pack/drivers/" stringByAppendingString:pkgSub]];
    for (NSString *cand in candidates) {
        if (cand.length && [fm fileExistsAtPath:[cand stringByAppendingPathComponent:@"viogpu3d.inf"]]) {
            return cand;
        }
    }
    return nil;
}

NSString *VIMVirtIOGPUDriverISOCacheDirectory(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/Virtual Intel Mac/GuestTools"];
}

NSString *VIMVirtIOGPUDriverISOPath(NSString *pkgSub, NSString *cacheDir) {
    NSString *dir = cacheDir.length ? cacheDir : VIMVirtIOGPUDriverISOCacheDirectory();
    NSString *label = pkgSub.length ? pkgSub : @"win2022-pkg";
    if ([label hasSuffix:@"-pkg"] && label.length > 4) {
        label = [label substringToIndex:label.length - 4];
    }
    return [dir stringByAppendingPathComponent:[NSString stringWithFormat:@"VirtIO-GPU-3D-%@.iso", label]];
}

NSData *VIMVirtIOGPUInstallScriptData(void) {
    NSString *script =
        @"@echo off\r\n"
        @"setlocal EnableExtensions\r\n"
        @"\r\n"
        @"set \"QUIET=0\"\r\n"
        @"for %%A in (%*) do (\r\n"
        @"    if /I \"%%~A\"==\"/quiet\" set \"QUIET=1\"\r\n"
        @"    if /I \"%%~A\"==\"--quiet\" set \"QUIET=1\"\r\n"
        @"    if /I \"%%~A\"==\"-quiet\" set \"QUIET=1\"\r\n"
        @")\r\n"
        @"\r\n"
        @"net session >nul 2>&1\r\n"
        @"if not \"%ERRORLEVEL%\"==\"0\" (\r\n"
        @"    if \"%QUIET%\"==\"1\" (\r\n"
        @"        powershell -NoProfile -ExecutionPolicy Bypass -Command \"$p = Start-Process -FilePath '%~f0' -ArgumentList '/quiet' -Verb RunAs -Wait -PassThru; exit $p.ExitCode\"\r\n"
        @"    ) else (\r\n"
        @"        powershell -NoProfile -ExecutionPolicy Bypass -Command \"$p = Start-Process -FilePath '%~f0' -Verb RunAs -Wait -PassThru; exit $p.ExitCode\"\r\n"
        @"    )\r\n"
        @"    exit /b %ERRORLEVEL%\r\n"
        @")\r\n"
        @"\r\n"
        @"cd /d \"%~dp0\"\r\n"
        @"set \"EXIT_RC=0\"\r\n"
        @"\r\n"
        @"if not exist \"%~dp0viogpu_test.cer\" (\r\n"
        @"    echo [ERROR] viogpu_test.cer not found next to this script.\r\n"
        @"    set \"EXIT_RC=2\"\r\n"
        @"    goto done\r\n"
        @")\r\n"
        @"if not exist \"%~dp0viogpu3d.inf\" (\r\n"
        @"    echo [ERROR] viogpu3d.inf not found next to this script.\r\n"
        @"    set \"EXIT_RC=2\"\r\n"
        @"    goto done\r\n"
        @")\r\n"
        @"\r\n"
        @"echo [1/2] Importing VirtIO GPU test certificate into Root and TrustedPublisher...\r\n"
        @"certutil -addstore -f Root \"%~dp0viogpu_test.cer\"\r\n"
        @"if not \"%ERRORLEVEL%\"==\"0\" (\r\n"
        @"    echo [ERROR] Failed to import viogpu_test.cer into Root (exit %ERRORLEVEL%^).\r\n"
        @"    set \"EXIT_RC=%ERRORLEVEL%\"\r\n"
        @"    goto done\r\n"
        @")\r\n"
        @"certutil -addstore -f TrustedPublisher \"%~dp0viogpu_test.cer\"\r\n"
        @"if not \"%ERRORLEVEL%\"==\"0\" (\r\n"
        @"    echo [ERROR] Failed to import viogpu_test.cer into TrustedPublisher (exit %ERRORLEVEL%^).\r\n"
        @"    set \"EXIT_RC=%ERRORLEVEL%\"\r\n"
        @"    goto done\r\n"
        @")\r\n"
        @"\r\n"
        @"echo [2/2] Installing VirtIO GPU 3D driver (viogpu3d.inf)...\r\n"
        @"pnputil /add-driver \"%~dp0viogpu3d.inf\" /install\r\n"
        @"set \"PNP_RC=%ERRORLEVEL%\"\r\n"
        @"if \"%PNP_RC%\"==\"0\" (\r\n"
        @"    echo [OK] VirtIO GPU 3D driver installed successfully.\r\n"
        @"    set \"EXIT_RC=0\"\r\n"
        @"    goto done\r\n"
        @")\r\n"
        @"if \"%PNP_RC%\"==\"3010\" (\r\n"
        @"    echo [OK] VirtIO GPU 3D driver installed. Reboot Windows to finish applying changes (exit 3010^).\r\n"
        @"    set \"EXIT_RC=3010\"\r\n"
        @"    goto done\r\n"
        @")\r\n"
        @"if \"%PNP_RC%\"==\"259\" (\r\n"
        @"    echo [OK] VirtIO GPU 3D driver is already up to date (exit 259^).\r\n"
        @"    set \"EXIT_RC=0\"\r\n"
        @"    goto done\r\n"
        @")\r\n"
        @"echo [ERROR] pnputil failed with exit code %PNP_RC%.\r\n"
        @"set \"EXIT_RC=%PNP_RC%\"\r\n"
        @"\r\n"
        @":done\r\n"
        @"if \"%QUIET%\"==\"0\" pause\r\n"
        @"exit /b %EXIT_RC%\r\n";
    return [script dataUsingEncoding:NSASCIIStringEncoding];
}

static NSData *VIMVirtIOGPUAutorunData(void) {
    NSString *autorun =
        @"[autorun]\r\n"
        @"label=VirtIO GPU 3D Drivers\r\n"
        @"open=Install-VirtIO-GPU.cmd\r\n";
    return [autorun dataUsingEncoding:NSASCIIStringEncoding];
}

static NSData *VIMVirtIOGPUReadmeData(NSString *pkgSub) {
    NSString *readme = [NSString stringWithFormat:
        @"ChimeraVM VirtIO GPU 3D Driver Disc (%@)\r\n"
        @"============================================\r\n"
        @"\r\n"
        @"Run Install-VirtIO-GPU.cmd to import viogpu_test.cer and install viogpu3d.inf.\r\n"
        @"The script requests Administrator rights automatically.\r\n"
        @"\r\n"
        @"For unattended installation (no pause prompt):\r\n"
        @"  Install-VirtIO-GPU.cmd /quiet\r\n"
        @"  Install-VirtIO-GPU.cmd --quiet\r\n"
        @"\r\n"
        @"If Windows reports exit code 3010, reboot Windows to activate the updated driver.\r\n"
        @"On Windows 10/11 without test signing, launch ChimeraVM with HVDBT DSE compat\r\n"
        @"enabled (whitelist or permissive).\r\n",
        pkgSub ?: @"win2022-pkg"];
    return [readme dataUsingEncoding:NSASCIIStringEncoding];
}

static NSLock *VIMVirtIOGPUBuildLock(void) {
    static NSLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [NSLock new]; });
    return lock;
}

NSString *VIMBuildVirtIOGPUDriverISO(NSString *pkgDir,
                                    NSString *pkgSub,
                                    NSString *cacheDir,
                                    NSError **error) {
    if (!pkgDir.length) {
        if (error) *error = VIMVirtIOGPUError(VIMLocalized(@"session.missing-virtio-gpu-drivers", @"Bundled VirtIO GPU 3D driver files were not found. Rebuild or reinstall the complete app."));
        return nil;
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *infPath = [pkgDir stringByAppendingPathComponent:@"viogpu3d.inf"];
    if (![fm fileExistsAtPath:infPath]) {
        if (error) *error = VIMVirtIOGPUError(VIMLocalized(@"session.missing-virtio-gpu-drivers", @"Bundled VirtIO GPU 3D driver files were not found. Rebuild or reinstall the complete app."));
        return nil;
    }
    NSString *effectiveCacheDir = cacheDir.length ? cacheDir : VIMVirtIOGPUDriverISOCacheDirectory();
    if (![fm createDirectoryAtPath:effectiveCacheDir withIntermediateDirectories:YES attributes:nil error:error]) {
        return nil;
    }
    NSArray<NSString *> *rawEntries = [fm contentsOfDirectoryAtPath:pkgDir error:error];
    if (!rawEntries) return nil;
    NSMutableArray<NSString *> *files = [NSMutableArray array];
    for (NSString *name in [rawEntries sortedArrayUsingSelector:@selector(compare:)]) {
        if ([name hasPrefix:@"."]) continue;
        NSString *full = [pkgDir stringByAppendingPathComponent:name];
        NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
        if ([attrs[NSFileType] isEqual:NSFileTypeRegular]) {
            [files addObject:name];
        }
    }
    if (![files containsObject:@"viogpu3d.inf"]) {
        if (error) *error = VIMVirtIOGPUError(VIMLocalized(@"session.missing-virtio-gpu-drivers", @"Bundled VirtIO GPU 3D driver files were not found. Rebuild or reinstall the complete app."));
        return nil;
    }

    NSData *cmdData = VIMVirtIOGPUInstallScriptData();
    NSData *autorunData = VIMVirtIOGPUAutorunData();
    NSData *readmeData = VIMVirtIOGPUReadmeData(pkgSub);

    NSMutableString *manifest = [NSMutableString stringWithFormat:@"%@\n%@\n", VIMVirtIOGPUISOBuilderVersion, pkgSub ?: @""];
    for (NSString *name in files) {
        NSString *full = [pkgDir stringByAppendingPathComponent:name];
        NSDictionary *attrs = [fm attributesOfItemAtPath:full error:error];
        if (!attrs) return nil;
        NSString *sha = VIMSHA256HexForFile(full, error);
        if (!sha) return nil;
        [manifest appendFormat:@"%@\t%llu\t%@\n", name, [attrs fileSize], sha];
    }
    [manifest appendFormat:@"Install-VirtIO-GPU.cmd\t%lu\t%@\n", (unsigned long)cmdData.length, VIMSHA256HexForData(cmdData)];
    [manifest appendFormat:@"autorun.inf\t%lu\t%@\n", (unsigned long)autorunData.length, VIMSHA256HexForData(autorunData)];
    [manifest appendFormat:@"README.txt\t%lu\t%@\n", (unsigned long)readmeData.length, VIMSHA256HexForData(readmeData)];
    NSString *fingerprint = VIMSHA256HexForData([manifest dataUsingEncoding:NSUTF8StringEncoding]);

    NSString *isoPath = VIMVirtIOGPUDriverISOPath(pkgSub, effectiveCacheDir);
    NSString *fpPath = [isoPath stringByAppendingString:@".fingerprint"];

    NSLock *lock = VIMVirtIOGPUBuildLock();
    [lock lock];
    @try {
        NSDictionary *isoAttrs = [fm attributesOfItemAtPath:isoPath error:nil];
        NSString *existingFP = [[NSString stringWithContentsOfFile:fpPath encoding:NSUTF8StringEncoding error:nil]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if ([isoAttrs[NSFileType] isEqual:NSFileTypeRegular] &&
            [isoAttrs fileSize] >= 32768ULL &&
            [existingFP isEqual:fingerprint]) {
            return isoPath;
        }

        NSString *tmpl = [effectiveCacheDir stringByAppendingPathComponent:@".viogpu-iso-XXXXXX"];
        char buf[PATH_MAX];
        if (![tmpl getFileSystemRepresentation:buf maxLength:sizeof(buf)] || !mkdtemp(buf)) {
            if (error) *error = VIMVirtIOGPUError([NSString stringWithFormat:@"Could not create temporary directory for VirtIO GPU driver disc (%s).", strerror(errno)]);
            return nil;
        }
        NSString *workDir = [fm stringWithFileSystemRepresentation:buf length:strlen(buf)];
        NSString *contentDir = [workDir stringByAppendingPathComponent:@"content"];
        NSString *tmpISO = [workDir stringByAppendingPathComponent:@"viogpu3d.iso"];
        BOOL ok = [fm createDirectoryAtPath:contentDir withIntermediateDirectories:NO attributes:nil error:error];
        if (ok) {
            for (NSString *name in files) {
                NSString *src = [pkgDir stringByAppendingPathComponent:name];
                NSString *dst = [contentDir stringByAppendingPathComponent:name];
                if (![fm copyItemAtPath:src toPath:dst error:error]) {
                    ok = NO;
                    break;
                }
            }
        }
        if (ok) {
            ok = [cmdData writeToFile:[contentDir stringByAppendingPathComponent:@"Install-VirtIO-GPU.cmd"] options:NSDataWritingAtomic error:error] &&
                 [autorunData writeToFile:[contentDir stringByAppendingPathComponent:@"autorun.inf"] options:NSDataWritingAtomic error:error] &&
                 [readmeData writeToFile:[contentDir stringByAppendingPathComponent:@"README.txt"] options:NSDataWritingAtomic error:error];
        }
        if (ok) {
            NSPipe *errPipe = [NSPipe pipe];
            NSTask *task = [NSTask new];
            task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
            task.arguments = @[@"makehybrid", @"-iso", @"-joliet", @"-default-volume-name", @"VIOGPU3D", @"-o", tmpISO, contentDir];
            task.standardOutput = NSFileHandle.fileHandleWithNullDevice;
            task.standardError = errPipe;
            if (![task launchAndReturnError:error]) {
                ok = NO;
            } else {
                [task waitUntilExit];
                if (task.terminationStatus != 0) {
                    NSData *errData = [errPipe.fileHandleForReading readDataToEndOfFile];
                    NSString *errText = [[NSString alloc] initWithData:errData encoding:NSUTF8StringEncoding];
                    errText = [errText stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
                    if (error) {
                        *error = VIMVirtIOGPUError([NSString stringWithFormat:@"Could not create VirtIO GPU driver disc (hdiutil exit %d%@).",
                                                    task.terminationStatus,
                                                    errText.length ? [@": " stringByAppendingString:errText] : @""]);
                    }
                    ok = NO;
                }
            }
        }
        if (ok) {
            if (rename(tmpISO.fileSystemRepresentation, isoPath.fileSystemRepresentation) != 0) {
                if (error) *error = VIMVirtIOGPUError([NSString stringWithFormat:@"Could not move VirtIO GPU driver disc into cache (%s).", strerror(errno)]);
                ok = NO;
            } else {
                [fingerprint writeToFile:fpPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
            }
        }
        [fm removeItemAtPath:workDir error:nil];
        return ok ? isoPath : nil;
    } @finally {
        [lock unlock];
    }
}

NSString *VIMBuildVirtIOGPUDriverISOForGuest(NSString *guest, NSString *devRoot, NSError **error) {
    NSString *pkgSub = VIMVirtIOGPUPackageSubdirForGuest(guest);
    if (!pkgSub.length) {
        if (error) *error = VIMVirtIOGPUError(VIMLocalized(@"session.virtio-gpu-drivers-unsupported", @"VirtIO GPU 3D drivers are available for Windows Vista, 7, 8, 10, 11, and Server guests."));
        return nil;
    }
    NSString *pkgDir = VIMVirtIOGPUPackageDirectoryForGuest(guest, devRoot);
    if (!pkgDir.length) {
        if (error) *error = VIMVirtIOGPUError(VIMLocalized(@"session.missing-virtio-gpu-drivers", @"Bundled VirtIO GPU 3D driver files were not found. Rebuild or reinstall the complete app."));
        return nil;
    }
    return VIMBuildVirtIOGPUDriverISO(pkgDir, pkgSub, nil, error);
}
