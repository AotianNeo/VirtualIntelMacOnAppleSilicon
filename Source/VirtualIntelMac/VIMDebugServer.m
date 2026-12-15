#import "VIMDebugServer.h"
#import "VIMAOTOptimizerController.h"
#import "VIMLibraryLocation.h"
#import "VIMMachine.h"
#import "VIMSession.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static const NSUInteger kVIMDebugMaxRequestBytes = 4u * 1024u * 1024u;

static NSString *VIMDebugSanitizedFilename(NSString *identifier) {
    NSMutableString *out = [NSMutableString stringWithCapacity:identifier.length];
    for (NSUInteger i = 0; i < identifier.length; i++) {
        unichar c = [identifier characterAtIndex:i];
        BOOL ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_';
        [out appendFormat:@"%C", (unichar)(ok ? c : '_')];
    }
    return out.length ? out : @"session";
}

static void VIMDebugWriteJSONLine(int fd, NSDictionary *obj) {
    NSData *json = [NSJSONSerialization isValidJSONObject:obj]
        ? [NSJSONSerialization dataWithJSONObject:obj options:0 error:NULL]
        : nil;
    if (!json) {
        json = [@"{\"ok\":false,\"error\":\"json_encode_failed\"}" dataUsingEncoding:NSUTF8StringEncoding];
    }
    NSMutableData *line = [NSMutableData dataWithCapacity:json.length + 1];
    [line appendData:json];
    const uint8_t nl = '\n';
    [line appendBytes:&nl length:1];

    const uint8_t *ptr = line.bytes;
    size_t remaining = line.length;
    while (remaining > 0) {
        ssize_t n = send(fd, ptr, remaining, 0);
        if (n > 0) {
            ptr += (size_t)n;
            remaining -= (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            if (poll(&pfd, 1, 5000) <= 0) break;
            continue;
        } else {
            break;
        }
    }
}

@interface VIMDebugServer () {
    dispatch_queue_t _queue;
    dispatch_source_t _listenSource;
    int _listenFD;
    BOOL _started;
}
@property(nonatomic, copy, readwrite) NSString *debugDirectoryPath;
@property(nonatomic, copy, readwrite) NSString *sessionsDirectoryPath;
@property(nonatomic, copy, readwrite) NSString *socketPath;
@end

@implementation VIMDebugServer

+ (instancetype)sharedServer {
    static VIMDebugServer *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[self alloc] init];
    });
    return instance;
}

- (instancetype)init {
    if (!(self = [super init])) {
        return nil;
    }
    _listenFD = -1;
    _queue = dispatch_queue_create("com.aotianneo.chimeravm.debug-server", DISPATCH_QUEUE_SERIAL);
    NSURL *caches = [NSFileManager.defaultManager URLsForDirectory:NSCachesDirectory inDomains:NSUserDomainMask].firstObject;
    NSURL *root = [caches URLByAppendingPathComponent:@"com.aotianneo.chimeravm/debug" isDirectory:YES];
    _debugDirectoryPath = root.path;
    _sessionsDirectoryPath = [root URLByAppendingPathComponent:@"sessions" isDirectory:YES].path;
    _socketPath = [root URLByAppendingPathComponent:@"debug.sock"].path;
    return self;
}

- (void)ensureDirectories {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDictionary *attrs = @{NSFilePosixPermissions: @0700};
    [fm createDirectoryAtPath:self.debugDirectoryPath withIntermediateDirectories:YES attributes:attrs error:NULL];
    [fm createDirectoryAtPath:self.sessionsDirectoryPath withIntermediateDirectories:YES attributes:attrs error:NULL];
    chmod(self.debugDirectoryPath.fileSystemRepresentation, 0700);
    chmod(self.sessionsDirectoryPath.fileSystemRepresentation, 0700);
}

- (void)pruneStaleSessionFiles {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:self.sessionsDirectoryPath error:NULL];
    for (NSString *name in entries) {
        if (![name hasSuffix:@".json"]) continue;
        NSString *path = [self.sessionsDirectoryPath stringByAppendingPathComponent:name];
        NSData *data = [NSData dataWithContentsOfFile:path];
        id obj = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
        pid_t pid = [obj isKindOfClass:NSDictionary.class] ? (pid_t)[obj[@"pid"] intValue] : 0;
        if (pid <= 0 || (kill(pid, 0) != 0 && errno == ESRCH)) {
            unlink(path.fileSystemRepresentation);
        }
    }
}

- (void)start {
    dispatch_async(_queue, ^{
        if (self->_started) return;
        [self ensureDirectories];
        [self pruneStaleSessionFiles];

        const char *sockPath = self.socketPath.fileSystemRepresentation;
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        if (!sockPath || strlen(sockPath) >= sizeof(addr.sun_path)) {
            return;
        }
        unlink(sockPath);

        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return;
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));

        addr.sun_family = AF_UNIX;
        strlcpy(addr.sun_path, sockPath, sizeof(addr.sun_path));
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
            chmod(sockPath, 0600) != 0 ||
            listen(fd, 16) != 0) {
            close(fd);
            unlink(sockPath);
            return;
        }

        self->_listenFD = fd;
        self->_started = YES;
        dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, self->_queue);
        __weak typeof(self) weakSelf = self;
        dispatch_source_set_event_handler(src, ^{
            __strong typeof(self) strongSelf = weakSelf;
            if (!strongSelf) return;
            for (;;) {
                int client = accept(strongSelf->_listenFD, NULL, NULL);
                if (client < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                fcntl(client, F_SETFD, FD_CLOEXEC);
                int nosig = 1;
                setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
                [strongSelf handleClientFD:client];
            }
        });
        dispatch_source_set_cancel_handler(src, ^{
            close(fd);
        });
        self->_listenSource = src;
        dispatch_resume(src);
    });
}

- (void)stop {
    dispatch_sync(_queue, ^{
        if (!self->_started) return;
        self->_started = NO;
        if (self->_listenSource) {
            dispatch_source_cancel(self->_listenSource);
            self->_listenSource = nil;
        }
        self->_listenFD = -1;
        unlink(self.socketPath.fileSystemRepresentation);
        [self pruneStaleSessionFiles];
    });
}

- (void)publishSessionSnapshot:(NSDictionary *)snapshot {
    if (![snapshot isKindOfClass:NSDictionary.class]) return;
    NSString *identifier = [snapshot[@"id"] isKindOfClass:NSString.class] ? snapshot[@"id"] : nil;
    if (!identifier.length) return;
    NSMutableDictionary *copy = [snapshot mutableCopy];
    copy[@"app_socket"] = self.socketPath;
    dispatch_async(_queue, ^{
        [self ensureDirectories];
        NSData *json = [NSJSONSerialization dataWithJSONObject:copy
                                                       options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
                                                         error:NULL];
        if (!json) return;
        NSString *filename = [VIMDebugSanitizedFilename(identifier) stringByAppendingPathExtension:@"json"];
        NSString *dest = [self.sessionsDirectoryPath stringByAppendingPathComponent:filename];
        NSString *tmp = [dest stringByAppendingFormat:@".tmp.%d", getpid()];
        if ([json writeToFile:tmp options:0 error:NULL]) {
            chmod(tmp.fileSystemRepresentation, 0600);
            rename(tmp.fileSystemRepresentation, dest.fileSystemRepresentation);
        }
    });
}

- (void)removeSessionSnapshotForIdentifier:(NSString *)identifier {
    if (!identifier.length) return;
    NSString *filename = [VIMDebugSanitizedFilename(identifier) stringByAppendingPathExtension:@"json"];
    NSString *dest = [self.sessionsDirectoryPath stringByAppendingPathComponent:filename];
    dispatch_async(_queue, ^{
        unlink(dest.fileSystemRepresentation);
    });
}

- (void)handleClientFD:(int)clientFD {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int flags = fcntl(clientFD, F_GETFL, 0);
        if (flags >= 0 && (flags & O_NONBLOCK)) {
            fcntl(clientFD, F_SETFL, flags & ~O_NONBLOCK);
        }
        int sndbuf = 256 * 1024;
        setsockopt(clientFD, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        struct timeval tv = { .tv_sec = 30, .tv_usec = 0 };
        setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        NSMutableData *buf = [NSMutableData data];
        uint8_t chunk[4096];
        for (;;) {
            const uint8_t *bytes = buf.bytes;
            const uint8_t *nl = buf.length ? memchr(bytes, '\n', buf.length) : NULL;
            if (!nl) {
                if (buf.length >= kVIMDebugMaxRequestBytes) {
                    VIMDebugWriteJSONLine(clientFD, @{@"ok": @NO, @"error": @"request_too_large"});
                    break;
                }
                ssize_t n = recv(clientFD, chunk, sizeof(chunk), 0);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) {
                    if (buf.length > 0) {
                        [self dispatchRequestLine:buf toClientFD:clientFD];
                    }
                    break;
                }
                [buf appendBytes:chunk length:(size_t)n];
                continue;
            }
            NSUInteger lineLen = (NSUInteger)(nl - bytes);
            NSData *lineData = [buf subdataWithRange:NSMakeRange(0, lineLen)];
            [buf replaceBytesInRange:NSMakeRange(0, lineLen + 1) withBytes:NULL length:0];
            if (lineData.length > 0) {
                [self dispatchRequestLine:lineData toClientFD:clientFD];
            }
        }
        close(clientFD);
    });
}

- (void)dispatchRequestLine:(NSData *)lineData toClientFD:(int)clientFD {
    NSError *jsonErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:lineData options:0 error:&jsonErr];
    if (![parsed isKindOfClass:NSDictionary.class]) {
        VIMDebugWriteJSONLine(clientFD, @{@"ok": @NO, @"error": jsonErr.localizedDescription ?: @"invalid_json"});
        return;
    }
    NSDictionary *req = (NSDictionary *)parsed;
    NSString *op = [req[@"op"] isKindOfClass:NSString.class] ? req[@"op"] : @"";

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSDictionary *reply = @{@"ok": @NO, @"error": @"internal_error"};

    dispatch_async(dispatch_get_main_queue(), ^{
        [self executeOperation:op request:req completion:^(NSDictionary *result) {
            reply = result ?: @{@"ok": @NO, @"error": @"empty_response"};
            dispatch_semaphore_signal(sem);
        }];
    });

    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 125LL * NSEC_PER_SEC));
    VIMDebugWriteJSONLine(clientFD, reply);
}

- (NSArray<VIMMachine *> *)allLibraryMachines {
    NSMutableArray<VIMMachine *> *list = [NSMutableArray array];
    NSURL *dir = VIMLibraryLocation.machinesURL;
    NSArray<NSURL *> *urls = [NSFileManager.defaultManager contentsOfDirectoryAtURL:dir
                                                         includingPropertiesForKeys:nil
                                                                            options:NSDirectoryEnumerationSkipsHiddenFiles
                                                                              error:NULL];
    for (NSURL *url in urls) {
        if (![url.pathExtension.lowercaseString isEqualToString:@"vintelmac"]) continue;
        VIMMachine *m = [VIMMachine loadURL:url error:NULL];
        if (m) [list addObject:m];
    }
    return list;
}

- (nullable VIMMachine *)findMachineForQuery:(NSString *)query {
    if (!query.length) return nil;
    if (query.isAbsolutePath && [query.pathExtension.lowercaseString isEqualToString:@"vintelmac"]) {
        return [VIMMachine loadURL:[NSURL fileURLWithPath:query] error:NULL];
    }
    NSArray<VIMMachine *> *machines = [self allLibraryMachines];
    for (VIMMachine *m in machines) {
        NSString *ident = m.configuration[@"Identifier"];
        if ([ident isEqualToString:query] || [m.name isEqualToString:query]) return m;
    }
    for (VIMMachine *m in machines) {
        if ([m.name.lowercaseString isEqualToString:query.lowercaseString]) return m;
    }
    return nil;
}

- (void)executeOperation:(NSString *)op
                 request:(NSDictionary *)req
              completion:(void (^)(NSDictionary *result))completion {
    if ([op isEqualToString:@"list"]) {
        NSMutableDictionary<NSString *, NSDictionary *> *runningByBundle = [NSMutableDictionary dictionary];
        for (NSDictionary *snap in [VIMSession debugSessionSnapshots]) {
            NSString *bundle = snap[@"vm_bundle"];
            if (bundle.length) runningByBundle[bundle] = snap;
        }
        NSMutableArray<NSDictionary *> *vms = [NSMutableArray array];
        for (VIMMachine *m in [self allLibraryMachines]) {
            NSString *bundle = m.URL.URLByStandardizingPath.path;
            NSDictionary *snap = runningByBundle[bundle];
            NSMutableDictionary *entry = [@{
                @"id": m.configuration[@"Identifier"] ?: @"",
                @"name": m.name ?: @"",
                @"guest": m.guest ?: @"",
                @"vm_bundle": bundle ?: @"",
                @"running": @(snap != nil),
            } mutableCopy];
            if (snap) entry[@"session"] = snap;
            [vms addObject:entry];
        }
        completion(@{@"ok": @YES, @"app_socket": self.socketPath, @"sessions_dir": self.sessionsDirectoryPath, @"vms": vms});
        return;
    }

    if ([op isEqualToString:@"aot_status"]) {
        NSString *query = [req[@"machine"] isKindOfClass:NSString.class] ? req[@"machine"]
                        : ([req[@"vm"] isKindOfClass:NSString.class] ? req[@"vm"] : @"");
        VIMMachine *machine = nil;
        if (query.length) {
            machine = [self findMachineForQuery:query];
            if (!machine) {
                completion(@{@"ok": @NO, @"error": @"vm_not_found"});
                return;
            }
        } else {
            for (VIMMachine *m in [self allLibraryMachines]) {
                if (m.windowsGuest) { machine = m; break; }
            }
        }
        NSMutableDictionary *res = [[[VIMAOTOptimizerController sharedController] statusDictionaryForMachine:machine] mutableCopy];
        res[@"ok"] = @YES;
        if (machine) {
            res[@"machine"] = machine.name ?: @"";
            res[@"id"] = machine.configuration[@"Identifier"] ?: @"";
        }
        completion(res);
        return;
    }

    if ([op isEqualToString:@"aot_optimize"]) {
        NSString *query = [req[@"machine"] isKindOfClass:NSString.class] ? req[@"machine"]
                        : ([req[@"vm"] isKindOfClass:NSString.class] ? req[@"vm"] : @"");
        BOOL cancel = [req[@"cancel"] isKindOfClass:NSNumber.class] && [req[@"cancel"] boolValue];
        VIMAOTOptimizerController *opt = [VIMAOTOptimizerController sharedController];

        VIMMachine *machine = nil;
        if (query.length) {
            machine = [self findMachineForQuery:query];
            if (!machine) {
                completion(@{@"ok": @NO, @"error": @"vm_not_found"});
                return;
            }
        }

        if (cancel) {
            if (machine) {
                [opt cancelOptimizationForMachine:machine reason:@"Cancelled via debug server"];
            } else {
                [opt cancelAllOptimizationsWithReason:@"Cancelled via debug server"];
            }
            NSMutableDictionary *res = [[opt statusDictionaryForMachine:machine] mutableCopy];
            res[@"ok"] = @YES;
            res[@"cancelled"] = @YES;
            completion(res);
            return;
        }

        if (!machine) {
            for (VIMMachine *m in [self allLibraryMachines]) {
                if (m.windowsGuest && ![VIMSession isRunningMachine:m]) {
                    machine = m;
                    break;
                }
            }
            if (!machine) {
                completion(@{@"ok": @NO, @"error": @"no_stopped_windows_vm_found"});
                return;
            }
        }

        NSError *err = nil;
        BOOL started = [opt startOptimizationForMachine:machine manual:YES error:&err];
        if (!started) {
            completion(@{@"ok": @NO, @"error": err.localizedDescription ?: @"aot_optimize_failed"});
            return;
        }
        NSMutableDictionary *res = [[opt statusDictionaryForMachine:machine] mutableCopy];
        res[@"ok"] = @YES;
        res[@"started"] = @YES;
        res[@"machine"] = machine.name ?: @"";
        res[@"id"] = machine.configuration[@"Identifier"] ?: @"";
        completion(res);
        return;
    }

    NSString *vmQuery = [req[@"vm"] isKindOfClass:NSString.class] ? req[@"vm"]
                      : ([req[@"machine"] isKindOfClass:NSString.class] ? req[@"machine"] : @"");
    if (!vmQuery.length) {
        completion(@{@"ok": @NO, @"error": @"missing_vm_field"});
        return;
    }

    if ([op isEqualToString:@"screenshot"]) {
        NSString *outPath = [req[@"out"] isKindOfClass:NSString.class] ? req[@"out"] : nil;
        [VIMSession debugCaptureScreenshotForMachineQuery:vmQuery toPath:outPath completion:completion];
        return;
    }

    if ([op isEqualToString:@"performance_monitor"] || [op isEqualToString:@"perf_monitor"]) {
        NSString *outPath = [req[@"out"] isKindOfClass:NSString.class] ? req[@"out"] : nil;
        NSString *tabName = [req[@"tab"] isKindOfClass:NSString.class] ? req[@"tab"] : nil;
        [VIMSession debugShowPerformanceMonitorForMachineQuery:vmQuery tab:tabName toPath:outPath completion:completion];
        return;
    }

    if ([op isEqualToString:@"set_live_tier"]) {
        NSInteger tier = [req[@"tier"] isKindOfClass:NSNumber.class] ? [req[@"tier"] integerValue] : 0;
        if (tier < 1 || tier > 3) {
            completion(@{@"ok": @NO, @"error": @"tier_must_be_1_2_or_3"});
            return;
        }
        NSString *scope = [req[@"scope"] isKindOfClass:NSString.class] ? req[@"scope"] : @"priority";
        [VIMSession debugSetLiveTierForMachineQuery:vmQuery tier:tier scope:scope completion:completion];
        return;
    }

    if ([op isEqualToString:@"promote_process_tier3"]) {
        NSString *proc = [req[@"process"] isKindOfClass:NSString.class] ? req[@"process"] : @"";
        BOOL always = [req[@"always"] isKindOfClass:NSNumber.class] && [req[@"always"] boolValue];
        if (!proc.length) {
            completion(@{@"ok": @NO, @"error": @"missing_process_field"});
            return;
        }
        [VIMSession debugPromoteProcessTier3ForMachineQuery:vmQuery process:proc always:always completion:completion];
        return;
    }

    if ([op isEqualToString:@"set_process_tier"]) {
        NSString *proc = [req[@"process"] isKindOfClass:NSString.class] ? req[@"process"] : @"";
        NSInteger tier = [req[@"tier"] isKindOfClass:NSNumber.class] ? [req[@"tier"] integerValue] : 0;
        if (!proc.length || tier < 1 || tier > 3) {
            completion(@{@"ok": @NO, @"error": @"invalid_process_or_tier"});
            return;
        }
        [VIMSession debugSetProcessTierForMachineQuery:vmQuery process:proc tier:tier completion:completion];
        return;
    }

    if ([op isEqualToString:@"trigger_tier3_prompt"]) {
        NSString *proc = [req[@"process"] isKindOfClass:NSString.class] ? req[@"process"] : @"7zFM.exe";
        double cpuPct = [req[@"cpu_percent"] isKindOfClass:NSNumber.class] ? [req[@"cpu_percent"] doubleValue] : 142.0;
        [VIMSession debugTriggerTier3PromptForMachineQuery:vmQuery process:proc cpuPercent:cpuPct completion:completion];
        return;
    }

    if ([op isEqualToString:@"tclo"]) {
        NSString *app = [req[@"app"] isKindOfClass:NSString.class] ? req[@"app"] : @"toolbox";
        NSTimeInterval timeout = [req[@"timeout"] isKindOfClass:NSNumber.class] ? [req[@"timeout"] doubleValue] : 15.0;
        NSData *payload = nil;
        if ([req[@"data_b64"] isKindOfClass:NSString.class]) {
            payload = [[NSData alloc] initWithBase64EncodedString:req[@"data_b64"] options:0];
        } else if ([req[@"text"] isKindOfClass:NSString.class]) {
            payload = [req[@"text"] dataUsingEncoding:NSUTF8StringEncoding];
        }
        if (!payload.length) {
            completion(@{@"ok": @NO, @"error": @"missing_data_b64_or_text"});
            return;
        }
        [VIMSession debugSendTCLOForMachineQuery:vmQuery app:app payload:payload timeout:timeout completion:completion];
        return;
    }

    if ([op isEqualToString:@"launch"]) {
        VIMMachine *machine = [self findMachineForQuery:vmQuery];
        if (!machine) {
            completion(@{@"ok": @NO, @"error": @"vm_not_found"});
            return;
        }
        BOOL bootToFirmware = [req[@"boot_to_firmware"] isKindOfClass:NSNumber.class] && [req[@"boot_to_firmware"] boolValue];
        NSMutableDictionary<NSString *, NSString *> *extraEnv = nil;
        if ([req[@"env"] isKindOfClass:NSDictionary.class]) {
            extraEnv = [NSMutableDictionary dictionary];
            [(NSDictionary *)req[@"env"] enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
                (void)stop;
                if ([k isKindOfClass:NSString.class] && [v isKindOfClass:NSString.class]) {
                    extraEnv[k] = v;
                }
            }];
        }
        NSError *err = nil;
        BOOL ok = [VIMSession openMachine:machine bootToFirmware:bootToFirmware extraEnvironment:extraEnv error:&err];
        if (!ok) {
            completion(@{@"ok": @NO, @"error": err.localizedDescription ?: @"launch_failed"});
            return;
        }
        NSDictionary *snap = nil;
        NSString *targetBundle = machine.URL.URLByStandardizingPath.path;
        for (NSDictionary *s in [VIMSession debugSessionSnapshots]) {
            if ([s[@"vm_bundle"] isEqualToString:targetBundle]) {
                snap = s;
                break;
            }
        }
        NSMutableDictionary *res = [@{@"ok": @YES, @"name": machine.name ?: @"", @"id": machine.configuration[@"Identifier"] ?: @""} mutableCopy];
        if (snap) res[@"session"] = snap;
        completion(res);
        return;
    }

    completion(@{@"ok": @NO, @"error": [NSString stringWithFormat:@"unknown_op:%@", op]});
}

@end
