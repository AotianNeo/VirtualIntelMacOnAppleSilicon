#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
/// Zero-config loopback WebDAV Class 2 server for guest shared folders and staged drops.
/// Works natively with Windows 7/Vista WebClient (Z: auto-mount) and macOS mount_webdav.
@interface VIMSharedFolderServer : NSObject
@property(nonatomic, readonly) uint16_t port;
@property(atomic, copy) NSArray<NSDictionary *> *folders;
- (instancetype)initWithFolders:(NSArray<NSDictionary *> *)folders;
- (BOOL)start:(NSError **)error;
- (void)stop;
/// Ephemeral read-only staging route served only under /_vag_drop/<token>/...
/// Never listed in WebDAV PROPFIND /.
- (void)registerDropDirectory:(NSString *)directory forToken:(NSString *)token;
- (void)unregisterDropToken:(NSString *)token;
@end
NS_ASSUME_NONNULL_END
