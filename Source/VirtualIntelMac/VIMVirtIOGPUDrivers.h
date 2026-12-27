#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Returns "win7-pkg" or "win2022-pkg" for supported Windows guests, or nil for non-Windows / XP.
FOUNDATION_EXPORT NSString * _Nullable VIMVirtIOGPUPackageSubdirForGuest(NSString *guest);

/// Resolves the bundled or development viogpu3d driver package directory containing viogpu3d.inf.
FOUNDATION_EXPORT NSString * _Nullable VIMVirtIOGPUPackageDirectoryForGuest(NSString *guest, NSString * _Nullable devRoot);

/// Returns the shared guest-tools cache directory used for generated VirtIO GPU driver ISOs.
FOUNDATION_EXPORT NSString *VIMVirtIOGPUDriverISOCacheDirectory(void);

/// Returns the expected cached ISO path for a package subdir ("win7-pkg" / "win2022-pkg").
FOUNDATION_EXPORT NSString *VIMVirtIOGPUDriverISOPath(NSString *pkgSub, NSString * _Nullable cacheDir);

/// Returns the Windows batch script bytes (CRLF, pure ASCII) packaged at ISO root as Install-VirtIO-GPU.cmd.
FOUNDATION_EXPORT NSData *VIMVirtIOGPUInstallScriptData(void);

/// Builds (or reuses if fingerprint matches) a cached ISO-9660 + Joliet image (volume label VIOGPU3D)
/// containing all files from pkgDir byte-for-byte plus Install-VirtIO-GPU.cmd, autorun.inf, and README.txt.
FOUNDATION_EXPORT NSString * _Nullable VIMBuildVirtIOGPUDriverISO(NSString *pkgDir,
                                                                  NSString *pkgSub,
                                                                  NSString * _Nullable cacheDir,
                                                                  NSError * _Nullable * _Nullable error);

/// Convenience wrapper resolving pkgSub + pkgDir for guest and building/reusing the cached ISO.
FOUNDATION_EXPORT NSString * _Nullable VIMBuildVirtIOGPUDriverISOForGuest(NSString *guest,
                                                                          NSString * _Nullable devRoot,
                                                                          NSError * _Nullable * _Nullable error);

NS_ASSUME_NONNULL_END
