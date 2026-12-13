#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/**
 * Always-on local debug socket (0700 dir / 0600 AF_UNIX NDJSON) and per-session
 * discovery JSON publisher for AI agents and scripts.
 *
 * Discovery directory: ~/Library/Caches/com.aotianneo.chimeravm/debug/sessions/<id>.json
 * Control socket:      ~/Library/Caches/com.aotianneo.chimeravm/debug/debug.sock
 *
 * Supported NDJSON operations (1 JSON line in -> 1 JSON line out):
 *   {"op":"list"}
 *   {"op":"screenshot","vm":"<name-or-id>","out":"/optional/path.png"}
 *   {"op":"tclo","vm":"<name-or-id>","app":"toolbox","data_b64":"..."} (or "text":"...")
 *   {"op":"launch","vm":"<name-or-id>","boot_to_firmware":false,"env":{"KEY":"VAL"}}
 */
@interface VIMDebugServer : NSObject
+ (instancetype)sharedServer;
@property(nonatomic, readonly) NSString *debugDirectoryPath;
@property(nonatomic, readonly) NSString *sessionsDirectoryPath;
@property(nonatomic, readonly) NSString *socketPath;
- (void)start;
- (void)stop;
- (void)publishSessionSnapshot:(NSDictionary *)snapshot;
- (void)removeSessionSnapshotForIdentifier:(NSString *)identifier;
@end

NS_ASSUME_NONNULL_END
