#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
/// Zero-config loopback WebDAV Class 2 server for guest shared folders and staged drops.
/// Works natively with Windows 7/Vista WebClient (Z: auto-mount) and macOS mount_webdav.
@interface VIMSharedFolderServer : NSObject
@property(nonatomic, readonly) uint16_t port;
@property(atomic, copy) NSArray<NSDictionary *> *folders;
/// Invoked on the main queue as bytes are streamed for a registered drop token (throttled ~64 KiB / 100 ms).
@property(atomic, copy, nullable) void (^onDropBytesServed)(NSString *token, uint64_t bytesServed, uint64_t totalBytes, NSString *_Nullable currentRelativePath);

- (instancetype)initWithFolders:(NSArray<NSDictionary *> *)folders;
- (BOOL)start:(NSError **)error;
- (void)stop;
/// Ephemeral read-only staging route served only under /_vag_drop/<token>/...
/// Never listed in WebDAV PROPFIND /.
- (void)registerDropDirectory:(NSString *)directory forToken:(NSString *)token;
/// Registers read-only direct file/folder URLs under /_vag_drop/<token>/... without copying into /tmp.
/// Returns manifest entries (@{@"rel": NSString, @"dir": NSNumber(BOOL), @"size": NSNumber(uint64_t)})
/// suitable for VIMWindowsGuestAgent's sendDroppedFiles:baseURL:dropID:completion:.
- (NSArray<NSDictionary *> *)registerDropToken:(NSString *)token
                                       forURLs:(NSArray<NSURL *> *)urls
                                    totalBytes:(nullable uint64_t *)outTotalBytes;
/// Convenience variant that mints a fresh drop token UUID and returns it (or nil if no transferable files were found).
- (nullable NSString *)registerDropTokenForURLs:(NSArray<NSURL *> *)urls
                                        entries:(NSArray<NSDictionary *> *_Nullable *_Nullable)outEntries
                                     totalBytes:(nullable uint64_t *)outTotalBytes;
/// Immediately revokes a drop token and aborts any active HTTP downloads serving that token.
- (void)revokeDropToken:(NSString *)token;
- (void)unregisterDropToken:(NSString *)token;
@end
NS_ASSUME_NONNULL_END
