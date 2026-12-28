#import "VIMSharedFolderServer.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static NSString *VIMXMLEscape(NSString *s) {
    if (!s.length) return @"";
    NSMutableString *m=[NSMutableString stringWithCapacity:s.length];
    for(NSUInteger i=0;i<s.length;i++) {
        unichar ch=[s characterAtIndex:i];
        if(ch<0x20&&ch!='\t'&&ch!='\n'&&ch!='\r')continue;
        if(ch=='&')[m appendString:@"&amp;"];
        else if(ch=='<')[m appendString:@"&lt;"];
        else if(ch=='>')[m appendString:@"&gt;"];
        else if(ch=='"')[m appendString:@"&quot;"];
        else if(ch=='\'')[m appendString:@"&apos;"];
        else [m appendFormat:@"%C",ch];
    }
    return m;
}
static NSString *VIMHrefEncode(NSString *path) {
    static NSCharacterSet *allowed;
    static dispatch_once_t once;
    dispatch_once(&once,^{
        allowed=[NSCharacterSet characterSetWithCharactersInString:
            @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/"];
    });
    return [path stringByAddingPercentEncodingWithAllowedCharacters:allowed]?:path;
}
static NSString *VIMWindowsSafeComponent(NSString *name) {
    if(!name.length)return @"";
    static NSCharacterSet *unsafe;
    static dispatch_once_t once;
    dispatch_once(&once,^{
        NSMutableCharacterSet *c=[NSMutableCharacterSet characterSetWithCharactersInString:@"?:\"*<>|\\"];
        [c addCharactersInRange:NSMakeRange(0,0x20)];
        unsafe=[c copy];
    });
    if([name rangeOfCharacterFromSet:unsafe].location==NSNotFound)return name;
    NSMutableString *out=[NSMutableString stringWithCapacity:name.length];
    for(NSUInteger i=0;i<name.length;i++) {
        unichar ch=[name characterAtIndex:i];
        if(ch<0x20)continue;
        switch(ch) {
            case '?': [out appendString:@"\uFF1F"]; break;
            case ':': [out appendString:@"\uFF1A"]; break;
            case '*': [out appendString:@"\uFF0A"]; break;
            case '"': [out appendString:@"\uFF02"]; break;
            case '<': [out appendString:@"\uFF1C"]; break;
            case '>': [out appendString:@"\uFF1E"]; break;
            case '|': [out appendString:@"\uFF5C"]; break;
            case '\\': [out appendString:@"\uFF3C"]; break;
            default: [out appendFormat:@"%C",ch]; break;
        }
    }
    return out;
}
static NSString *VIMHTTPDateFromTime(time_t t) {
    static const char *kDays[7]={"Sun","Mon","Tue","Wed","Thu","Fri","Sat"};
    static const char *kMonths[12]={"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    struct tm g;
    gmtime_r(&t,&g);
    char buf[40];
    snprintf(buf,sizeof(buf),"%s, %02d %s %04d %02d:%02d:%02d GMT",
        kDays[(unsigned)g.tm_wday%7],g.tm_mday,kMonths[(unsigned)g.tm_mon%12],
        g.tm_year+1900,g.tm_hour,g.tm_min,g.tm_sec);
    return [NSString stringWithUTF8String:buf];
}
static NSString *VIMISO8601DateFromTime(time_t t) {
    struct tm g;
    gmtime_r(&t,&g);
    char buf[32];
    snprintf(buf,sizeof(buf),"%04d-%02d-%02dT%02d:%02d:%02dZ",
        g.tm_year+1900,g.tm_mon+1,g.tm_mday,g.tm_hour,g.tm_min,g.tm_sec);
    return [NSString stringWithUTF8String:buf];
}
static BOOL VIMWriteAll(int fd, const void *buf, size_t len) {
    const uint8_t *p=(const uint8_t *)buf;
    while(len>0) {
        ssize_t n=write(fd,p,len);
        if(n<=0){if(n<0&&errno==EINTR)continue;return NO;}
        p+=n;len-=(size_t)n;
    }
    return YES;
}
static BOOL VIMSendResponse(int fd, NSInteger code, NSString *reason, NSDictionary<NSString *,NSString *> *extra, NSData *body, BOOL keepAlive) {
    NSMutableString *hdr=[NSMutableString stringWithFormat:
        @"HTTP/1.1 %ld %@\r\nContent-Length: %lu\r\nConnection: %@\r\nServer: VIMSharedFolders/1.1\r\n",
        (long)code,reason,(unsigned long)body.length,keepAlive?@"keep-alive":@"close"];
    if(keepAlive)[hdr appendString:@"Keep-Alive: timeout=15, max=1000\r\n"];
    for(NSString *k in extra)[hdr appendFormat:@"%@: %@\r\n",k,extra[k]];
    [hdr appendString:@"\r\n"];
    NSData *hdata=[hdr dataUsingEncoding:NSUTF8StringEncoding];
    if(body.length>0&&body.length<=65536) {
        NSMutableData *combined=[NSMutableData dataWithCapacity:hdata.length+body.length];
        [combined appendData:hdata];
        [combined appendData:body];
        return VIMWriteAll(fd,combined.bytes,combined.length);
    }
    if(!VIMWriteAll(fd,hdata.bytes,hdata.length))return NO;
    if(body.length&&!VIMWriteAll(fd,body.bytes,body.length))return NO;
    return YES;
}

static BOOL VIMWriteFileAll(int outFD, const void *buf, size_t len) {
    const uint8_t *p=(const uint8_t *)buf;
    while(len>0) {
        ssize_t n=write(outFD,p,len);
        if(n<=0){if(n<0&&errno==EINTR)continue;return NO;}
        p+=n;len-=(size_t)n;
    }
    return YES;
}

static BOOL VIMReadChunkedBody(int fd, NSMutableData *buf, int outFD) {
    NSData *crlf=[@"\r\n" dataUsingEncoding:NSUTF8StringEncoding];
    uint8_t tmp[65536];
    while(YES) {
        NSRange nl=[buf rangeOfData:crlf options:0 range:NSMakeRange(0,buf.length)];
        while(nl.location==NSNotFound) {
            ssize_t n=read(fd,tmp,sizeof(tmp));
            if(n<=0)return NO;
            [buf appendBytes:tmp length:(NSUInteger)n];
            if(buf.length>65536&&nl.location==NSNotFound)return NO;
            nl=[buf rangeOfData:crlf options:0 range:NSMakeRange(0,buf.length)];
        }
        NSString *sizeLine=[[NSString alloc] initWithData:[buf subdataWithRange:NSMakeRange(0,nl.location)] encoding:NSASCIIStringEncoding];
        [buf replaceBytesInRange:NSMakeRange(0,NSMaxRange(nl)) withBytes:NULL length:0];
        if(!sizeLine)return NO;
        NSRange semi=[sizeLine rangeOfString:@";"];
        if(semi.location!=NSNotFound)sizeLine=[sizeLine substringToIndex:semi.location];
        sizeLine=[sizeLine stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        unsigned long long chunkSize=0;
        if(![[NSScanner scannerWithString:sizeLine] scanHexLongLong:&chunkSize])return NO;
        if(chunkSize==0) {
            while(buf.length<2) {
                ssize_t n=read(fd,tmp,sizeof(tmp));
                if(n<=0)return YES;
                [buf appendBytes:tmp length:(NSUInteger)n];
            }
            if(buf.length>=2&&memcmp(buf.bytes,"\r\n",2)==0)
                [buf replaceBytesInRange:NSMakeRange(0,2) withBytes:NULL length:0];
            return YES;
        }
        unsigned long long need=chunkSize+2;
        while(buf.length<need) {
            if(buf.length>=chunkSize) {
                if(!VIMWriteFileAll(outFD,buf.bytes,(size_t)chunkSize))return NO;
                [buf replaceBytesInRange:NSMakeRange(0,(NSUInteger)chunkSize) withBytes:NULL length:0];
                chunkSize=0;need=2;
                if(buf.length>=2)break;
            } else if(buf.length>=65536&&chunkSize>=65536) {
                NSUInteger flushLen=buf.length;
                if(!VIMWriteFileAll(outFD,buf.bytes,flushLen))return NO;
                [buf setLength:0];
                chunkSize-=flushLen;
                need=chunkSize+2;
            }
            ssize_t n=read(fd,tmp,sizeof(tmp));
            if(n<=0)return NO;
            [buf appendBytes:tmp length:(NSUInteger)n];
        }
        if(chunkSize>0) {
            if(!VIMWriteFileAll(outFD,buf.bytes,(size_t)chunkSize))return NO;
            [buf replaceBytesInRange:NSMakeRange(0,(NSUInteger)chunkSize) withBytes:NULL length:0];
        }
        if(buf.length>=2)[buf replaceBytesInRange:NSMakeRange(0,2) withBytes:NULL length:0];
    }
}

@interface VIMDropTokenEntry : NSObject
@property(nonatomic, copy) NSString *token;
@property(nonatomic, copy, nullable) NSString *directory;
@property(nonatomic, copy, nullable) NSDictionary<NSString *, NSString *> *directFiles;
@property(nonatomic, assign) uint64_t totalBytes;
@property(nonatomic, assign) uint64_t bytesServed;
@property(nonatomic, assign) uint64_t lastReportedBytes;
@property(nonatomic, assign) NSTimeInterval lastReportedTime;
@property(atomic, assign) BOOL revoked;
@property(nonatomic, strong) NSMutableSet<NSNumber *> *activeClientFDs;
@end

@implementation VIMDropTokenEntry
- (instancetype)init {
    if ((self = [super init])) {
        _activeClientFDs = [NSMutableSet new];
    }
    return self;
}
@end

@interface VIMSharedFolderServer ()
@property(nonatomic,readwrite) uint16_t port;
@property int listenFD;
@property dispatch_source_t acceptSource;
@property dispatch_queue_t workerQueue;
@property NSMutableDictionary<NSString *, VIMDropTokenEntry *> *dropTokens;
@end

@implementation VIMSharedFolderServer
- (instancetype)initWithFolders:(NSArray<NSDictionary *> *)folders {
    if((self=[super init])) {
        _folders=[folders copy]?:@[];
        _listenFD=-1;
        _workerQueue=dispatch_queue_create("com.aotianneo.chimeravm.sharedfolders",DISPATCH_QUEUE_CONCURRENT);
        _dropTokens=[NSMutableDictionary new];
    }
    return self;
}
- (void)dealloc { [self stop]; }
- (void)registerDropDirectory:(NSString *)directory forToken:(NSString *)token {
    if(!directory.length||!token.length)return;
    NSString *resolved=directory.stringByResolvingSymlinksInPath;
    VIMDropTokenEntry *entry=[VIMDropTokenEntry new];
    entry.token=token;
    entry.directory=resolved;
    @synchronized(self.dropTokens) {
        self.dropTokens[token]=entry;
    }
}
- (NSArray<NSDictionary *> *)registerDropToken:(NSString *)token
                                       forURLs:(NSArray<NSURL *> *)urls
                                    totalBytes:(nullable uint64_t *)outTotalBytes {
    if(outTotalBytes)*outTotalBytes=0;
    if(!token.length||!urls.count)return @[];
    NSFileManager *fm=NSFileManager.defaultManager;
    NSMutableArray<NSDictionary *> *entries=[NSMutableArray new];
    NSMutableDictionary<NSString *, NSString *> *directFiles=[NSMutableDictionary new];
    NSMutableSet<NSString *> *usedTop=[NSMutableSet new];
    uint64_t totalBytes=0;

    for(NSURL *url in urls) {
        if(!url.isFileURL)continue;
        NSString *srcPath=url.path;
        if(!srcPath.length)continue;
        struct stat st;
        if(lstat(srcPath.fileSystemRepresentation,&st)!=0)continue;
        if(S_ISLNK(st.st_mode))continue;
        BOOL isDir=S_ISDIR(st.st_mode);
        BOOL isReg=S_ISREG(st.st_mode);
        if(!isDir&&!isReg)continue;

        NSString *base=srcPath.lastPathComponent;
        if(!base.length||[base isEqualToString:@"."]||[base isEqualToString:@".."])continue;
        NSString *topName=base;
        NSUInteger suffix=2;
        while([usedTop containsObject:topName]) {
            if(!isDir&&base.pathExtension.length) {
                topName=[NSString stringWithFormat:@"%@ (%lu).%@",base.stringByDeletingPathExtension,(unsigned long)suffix++,base.pathExtension];
            } else {
                topName=[NSString stringWithFormat:@"%@ (%lu)",base,(unsigned long)suffix++];
            }
        }
        [usedTop addObject:topName];

        if(isReg) {
            uint64_t sz=(uint64_t)st.st_size;
            totalBytes+=sz;
            directFiles[topName]=srcPath;
            [entries addObject:@{@"rel":topName,@"dir":@NO,@"size":@(sz)}];
        } else {
            [entries addObject:@{@"rel":topName,@"dir":@YES,@"size":@0}];
            char realBuf[PATH_MAX];
            NSString *canonicalPath=(realpath(srcPath.fileSystemRepresentation,realBuf)!=NULL)
                ?[NSString stringWithUTF8String:realBuf]
                :srcPath.stringByResolvingSymlinksInPath;
            NSURL *canonicalDir=[NSURL fileURLWithPath:canonicalPath];
            NSString *prefix=[canonicalPath hasSuffix:@"/"]?canonicalPath:[canonicalPath stringByAppendingString:@"/"];
            NSDirectoryEnumerator *en=[fm enumeratorAtURL:canonicalDir
                includingPropertiesForKeys:@[NSURLIsDirectoryKey,NSURLIsRegularFileKey,NSURLIsSymbolicLinkKey,NSURLFileSizeKey]
                options:NSDirectoryEnumerationSkipsHiddenFiles errorHandler:nil];
            for(NSURL *child in en) {
                NSDictionary *vals=[child resourceValuesForKeys:@[NSURLIsDirectoryKey,NSURLIsRegularFileKey,NSURLIsSymbolicLinkKey,NSURLFileSizeKey] error:nil];
                if([vals[NSURLIsSymbolicLinkKey] boolValue]) {
                    if([vals[NSURLIsDirectoryKey] boolValue])[en skipDescendants];
                    continue;
                }
                NSString *childPath=child.path;
                struct stat cst;
                if(lstat(childPath.fileSystemRepresentation,&cst)!=0||S_ISLNK(cst.st_mode)) {
                    if(S_ISDIR(cst.st_mode))[en skipDescendants];
                    continue;
                }
                if(![childPath hasPrefix:prefix]) {
                    // Fallback: compare after standardizing /private prefix if enumerator returned non-canonical path.
                    NSString *altPrefix=[@"/private" stringByAppendingString:prefix];
                    if([childPath hasPrefix:altPrefix]) {
                        prefix=altPrefix;
                    } else {
                        continue;
                    }
                }
                NSString *subRel=[childPath substringFromIndex:prefix.length];
                if(!subRel.length)continue;
                NSString *fullRel=[topName stringByAppendingPathComponent:subRel];
                if(S_ISDIR(cst.st_mode)) {
                    [entries addObject:@{@"rel":fullRel,@"dir":@YES,@"size":@0}];
                } else if(S_ISREG(cst.st_mode)) {
                    uint64_t sz=(uint64_t)cst.st_size;
                    totalBytes+=sz;
                    directFiles[fullRel]=childPath;
                    [entries addObject:@{@"rel":fullRel,@"dir":@NO,@"size":@(sz)}];
                }
            }
        }
    }

    if(!entries.count)return @[];
    VIMDropTokenEntry *entry=[VIMDropTokenEntry new];
    entry.token=token;
    entry.directFiles=directFiles;
    entry.totalBytes=totalBytes;
    @synchronized(self.dropTokens) {
        self.dropTokens[token]=entry;
    }
    if(outTotalBytes)*outTotalBytes=totalBytes;
    return entries;
}
- (nullable NSString *)registerDropTokenForURLs:(NSArray<NSURL *> *)urls
                                        entries:(NSArray<NSDictionary *> *_Nullable *_Nullable)outEntries
                                     totalBytes:(nullable uint64_t *)outTotalBytes {
    NSString *token=NSUUID.UUID.UUIDString;
    NSArray<NSDictionary *> *entries=[self registerDropToken:token forURLs:urls totalBytes:outTotalBytes];
    if(outEntries)*outEntries=entries;
    return entries.count?token:nil;
}
- (void)revokeDropEntry:(VIMDropTokenEntry *)entry {
    if(!entry)return;
    entry.revoked=YES;
    @synchronized(entry) {
        for(NSNumber *fdNum in entry.activeClientFDs) {
            shutdown(fdNum.intValue,SHUT_RDWR);
        }
    }
}
- (void)revokeDropToken:(NSString *)token {
    if(!token.length)return;
    VIMDropTokenEntry *entry=nil;
    @synchronized(self.dropTokens) {
        entry=self.dropTokens[token];
        [self.dropTokens removeObjectForKey:token];
    }
    [self revokeDropEntry:entry];
}
- (void)unregisterDropToken:(NSString *)token {
    [self revokeDropToken:token];
}
- (void)recordBytesServed:(uint64_t)delta forDropEntry:(VIMDropTokenEntry *)entry relativePath:(nullable NSString *)relPath forceReport:(BOOL)force {
    if(!entry||entry.revoked)return;
    uint64_t served=0,total=0;
    BOOL shouldNotify=NO;
    @synchronized(entry) {
        if(entry.revoked)return;
        entry.bytesServed+=delta;
        served=entry.bytesServed;
        total=entry.totalBytes;
        NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
        if(force||(served-entry.lastReportedBytes)>=65536ULL||(now-entry.lastReportedTime)>=0.10||(total>0&&served>=total)) {
            entry.lastReportedBytes=served;
            entry.lastReportedTime=now;
            shouldNotify=YES;
        }
    }
    if(!shouldNotify)return;
    void (^cb)(NSString *, uint64_t, uint64_t, NSString *_Nullable)=self.onDropBytesServed;
    if(!cb)return;
    NSString *tok=entry.token;
    NSString *rel=[relPath copy];
    dispatch_async(dispatch_get_main_queue(),^{
        cb(tok,served,total,rel);
    });
}
- (BOOL)start:(NSError **)error {
    if(self.listenFD>=0)return YES;
    int fd=socket(AF_INET,SOCK_STREAM,0);
    if(fd<0){if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];return NO;}
    int one=1;
    setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one));
    struct sockaddr_in addr;
    memset(&addr,0,sizeof(addr));
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    addr.sin_port=0;
    if(bind(fd,(struct sockaddr *)&addr,sizeof(addr))<0||listen(fd,64)<0) {
        int e=errno;close(fd);
        if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil];
        return NO;
    }
    socklen_t len=sizeof(addr);
    if(getsockname(fd,(struct sockaddr *)&addr,&len)<0){int e=errno;close(fd);if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil];return NO;}
    self.listenFD=fd;
    self.port=ntohs(addr.sin_port);
    __weak VIMSharedFolderServer *weakSelf=self;
    dispatch_source_t src=dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,(uintptr_t)fd,0,self.workerQueue);
    dispatch_source_set_event_handler(src,^{
        VIMSharedFolderServer *s=weakSelf;if(!s||s.listenFD<0)return;
        int client=accept(s.listenFD,NULL,NULL);
        if(client<0)return;
        int opt=1;
        setsockopt(client,SOL_SOCKET,SO_NOSIGPIPE,&opt,sizeof(opt));
        setsockopt(client,IPPROTO_TCP,TCP_NODELAY,&opt,sizeof(opt));
        int bufSz=262144;
        setsockopt(client,SOL_SOCKET,SO_SNDBUF,&bufSz,sizeof(bufSz));
        setsockopt(client,SOL_SOCKET,SO_RCVBUF,&bufSz,sizeof(bufSz));
        struct timeval tv={.tv_sec=15,.tv_usec=0};
        setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
        setsockopt(client,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
        dispatch_async(s.workerQueue,^{
            @autoreleasepool { [s handleClient:client]; }
            shutdown(client,SHUT_WR);
            close(client);
        });
    });
    dispatch_source_set_cancel_handler(src,^{ close(fd); });
    self.acceptSource=src;
    dispatch_resume(src);
    return YES;
}
- (void)stop {
    if(self.acceptSource) {
        dispatch_source_cancel(self.acceptSource);
        self.acceptSource=nil;
    } else if(self.listenFD>=0) {
        close(self.listenFD);
    }
    self.listenFD=-1;
    self.port=0;
    NSArray<VIMDropTokenEntry *> *entries=nil;
    @synchronized(self.dropTokens) {
        entries=self.dropTokens.allValues;
        [self.dropTokens removeAllObjects];
    }
    for(VIMDropTokenEntry *entry in entries) {
        [self revokeDropEntry:entry];
    }
}
- (NSDictionary *)shareNamed:(NSString *)name {
    NSArray<NSDictionary *> *list=self.folders;
    for(NSDictionary *entry in list) {
        if([entry[@"Name"] isKindOfClass:NSString.class]&&[entry[@"Name"] isEqualToString:name])return entry;
    }
    return nil;
}
- (NSString *)normalizedRequestPath:(NSString *)rawPath {
    NSString *decoded=rawPath.stringByRemovingPercentEncoding?:rawPath;
    if([decoded isEqualToString:@"/DavWWWRoot"]||[decoded hasPrefix:@"/DavWWWRoot/"]) {
        if(![self shareNamed:@"DavWWWRoot"]) {
            decoded=decoded.length>11?[decoded substringFromIndex:11]:@"/";
        }
    }
    return decoded.length?decoded:@"/";
}
- (NSString *)resolveDropPath:(NSString *)decodedPath dropEntry:(VIMDropTokenEntry *__autoreleasing *)outEntry relPath:(NSString *__autoreleasing *)outRelPath {
    if(![decodedPath hasPrefix:@"/_vag_drop/"])return nil;
    NSString *rest=[decodedPath substringFromIndex:[@"" stringByAppendingString:@"/_vag_drop/"].length];
    NSRange slash=[rest rangeOfString:@"/"];
    if(slash.location==NSNotFound||slash.location==0)return nil;
    NSString *token=[rest substringToIndex:slash.location];
    NSString *rel=[rest substringFromIndex:slash.location+1];
    if(!rel.length)return nil;
    VIMDropTokenEntry *entry=nil;
    @synchronized(self.dropTokens) {
        entry=self.dropTokens[token];
    }
    if(!entry||entry.revoked)return nil;
    if(entry.directFiles) {
        NSString *mapped=entry.directFiles[rel];
        if(!mapped.length)return nil;
        if(outEntry)*outEntry=entry;
        if(outRelPath)*outRelPath=rel;
        return mapped;
    }
    NSString *root=entry.directory;
    if(!root.length)return nil;
    for(NSString *part in [rel componentsSeparatedByString:@"/"]) {
        if([part isEqualToString:@".."]||[part isEqualToString:@"."])return nil;
    }
    NSString *joined=[[root stringByAppendingPathComponent:rel] stringByResolvingSymlinksInPath];
    if(![joined isEqualToString:root]&&![joined hasPrefix:[root stringByAppendingString:@"/"]])return nil;
    if(outEntry)*outEntry=entry;
    if(outRelPath)*outRelPath=rel;
    return joined;
}
- (NSString *)resolveRelativeComponents:(NSArray<NSString *> *)parts insideRoot:(NSString *)root {
    static NSCharacterSet *mappedChars;
    static dispatch_once_t once;
    dispatch_once(&once,^{
        mappedChars=[NSCharacterSet characterSetWithCharactersInString:@"\uFF1F\uFF1A\uFF0A\uFF02\uFF1C\uFF1E\uFF5C\uFF3C"];
    });
    NSString *cur=root;
    for(NSUInteger i=0;i<parts.count;i++) {
        NSString *part=parts[i];
        if(!part.length||[part isEqualToString:@"."])continue;
        if([part isEqualToString:@".."])return nil;
        NSString *direct=[cur stringByAppendingPathComponent:part];
        struct stat st;
        if(lstat(direct.fileSystemRepresentation,&st)==0) {
            cur=direct;
            continue;
        }
        NSString *matched=nil;
        if([part rangeOfCharacterFromSet:mappedChars].location!=NSNotFound) {
            DIR *d=opendir(cur.fileSystemRepresentation);
            if(d) {
                struct dirent *ent;
                while((ent=readdir(d))!=NULL) {
                    if(ent->d_name[0]=='.'&&(ent->d_name[1]=='\0'||(ent->d_name[1]=='.'&&ent->d_name[2]=='\0')))continue;
                    NSString *realName=[NSString stringWithUTF8String:ent->d_name];
                    if(realName&&[VIMWindowsSafeComponent(realName) isEqualToString:part]) {
                        matched=[cur stringByAppendingPathComponent:realName];
                        break;
                    }
                }
                closedir(d);
            }
        }
        cur=matched?:direct;
    }
    NSString *joined=cur.stringByStandardizingPath;
    if(![joined isEqualToString:root]&&![joined hasPrefix:[root stringByAppendingString:@"/"]])return nil;
    return joined;
}
- (NSString *)resolveURLPath:(NSString *)rawPath readOnly:(BOOL *)outReadOnly shareName:(NSString **)outShare isDrop:(BOOL *)outIsDrop dropEntry:(VIMDropTokenEntry *__autoreleasing *)outDropEntry dropRelPath:(NSString *__autoreleasing *)outDropRelPath {
    if(outIsDrop)*outIsDrop=NO;
    if(outDropEntry)*outDropEntry=nil;
    if(outDropRelPath)*outDropRelPath=nil;
    NSString *decoded=[self normalizedRequestPath:rawPath];
    VIMDropTokenEntry *dropEntry=nil;
    NSString *dropRel=nil;
    NSString *dropPath=[self resolveDropPath:decoded dropEntry:&dropEntry relPath:&dropRel];
    if(dropPath) {
        if(outReadOnly)*outReadOnly=YES;
        if(outIsDrop)*outIsDrop=YES;
        if(outDropEntry)*outDropEntry=dropEntry;
        if(outDropRelPath)*outDropRelPath=dropRel;
        return dropPath;
    }
    if([decoded hasPrefix:@"/"])decoded=[decoded substringFromIndex:1];
    while([decoded hasSuffix:@"/"])decoded=[decoded substringToIndex:decoded.length-1];
    if(!decoded.length)return nil;
    NSRange slash=[decoded rangeOfString:@"/"];
    NSString *shareName=(slash.location==NSNotFound)?decoded:[decoded substringToIndex:slash.location];
    NSString *rel=(slash.location==NSNotFound)?@"":[decoded substringFromIndex:slash.location+1];
    NSDictionary *share=[self shareNamed:shareName];
    if(!share)return nil;
    NSString *root=[[share[@"Path"] stringByExpandingTildeInPath] stringByStandardizingPath];
    if(!root.length)return nil;
    if(outReadOnly)*outReadOnly=[share[@"ReadOnly"] boolValue];
    if(outShare)*outShare=shareName;
    if(!rel.length)return root;
    return [self resolveRelativeComponents:[rel pathComponents] insideRoot:root];
}
- (NSString *)resolveURLPath:(NSString *)rawPath readOnly:(BOOL *)outReadOnly shareName:(NSString **)outShare isDrop:(BOOL *)outIsDrop {
    return [self resolveURLPath:rawPath readOnly:outReadOnly shareName:outShare isDrop:outIsDrop dropEntry:nil dropRelPath:nil];
}
- (NSString *)propfindEntryForPath:(NSString *)fsPath href:(NSString *)href displayName:(NSString *)displayName {
    struct stat st;
    if(stat(fsPath.fileSystemRepresentation,&st)!=0)return @"";
    BOOL isDir=S_ISDIR(st.st_mode);
    NSString *fullHref=VIMXMLEscape(VIMHrefEncode(isDir&&![href hasSuffix:@"/"]?[href stringByAppendingString:@"/"]:href));
    NSString *name=VIMXMLEscape(displayName.length?displayName:VIMWindowsSafeComponent(fsPath.lastPathComponent));
    time_t mt=st.st_mtimespec.tv_sec;
    time_t ct=st.st_birthtimespec.tv_sec>0?st.st_birthtimespec.tv_sec:mt;
    NSString *mtime=VIMHTTPDateFromTime(mt);
    NSString *ctime=VIMISO8601DateFromTime(ct);
    unsigned long long size=isDir?0ULL:(unsigned long long)st.st_size;
    NSString *rtype=isDir?@"<D:collection/>":@"";
    NSString *ctype=isDir?@"httpd/unix-directory":@"application/octet-stream";
    return [NSString stringWithFormat:
        @"<D:response><D:href>%@</D:href><D:propstat><D:prop>"
         "<D:displayname>%@</D:displayname>"
         "<D:resourcetype>%@</D:resourcetype>"
         "<D:getcontentlength>%llu</D:getcontentlength>"
         "<D:getcontenttype>%@</D:getcontenttype>"
         "<D:getetag>\"%llu-%llu\"</D:getetag>"
         "<D:getlastmodified>%@</D:getlastmodified>"
         "<D:creationdate>%@</D:creationdate>"
         "<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>"
         "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
        fullHref,name,rtype,size,ctype,(unsigned long long)mt,size,mtime,ctime];
}
- (void)handleClient:(int)fd {
    NSMutableData *buf=[NSMutableData dataWithCapacity:16384];
    NSData *sep=[@"\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding];
    uint8_t *ioBuf=(uint8_t *)malloc(262144);
    if(!ioBuf)return;

    for(int reqCount=0;reqCount<1000;reqCount++) {
        @autoreleasepool {
            NSRange hdrEnd=[buf rangeOfData:sep options:0 range:NSMakeRange(0,buf.length)];
            while(hdrEnd.location==NSNotFound&&buf.length<65536) {
                ssize_t n=read(fd,ioBuf,65536);
                if(n<=0){free(ioBuf);return;}
                [buf appendBytes:ioBuf length:(NSUInteger)n];
                hdrEnd=[buf rangeOfData:sep options:0 range:NSMakeRange(0,buf.length)];
            }
            if(hdrEnd.location==NSNotFound)break;
            NSString *hdrStr=[[NSString alloc] initWithData:[buf subdataWithRange:NSMakeRange(0,hdrEnd.location)] encoding:NSUTF8StringEncoding];
            [buf replaceBytesInRange:NSMakeRange(0,NSMaxRange(hdrEnd)) withBytes:NULL length:0];
            NSArray<NSString *> *lines=[hdrStr componentsSeparatedByString:@"\r\n"];
            if(!lines.count)break;
            NSArray<NSString *> *reqParts=[lines[0] componentsSeparatedByString:@" "];
            if(reqParts.count<2)break;
            NSString *method=reqParts[0].uppercaseString;
            NSString *rawTarget=reqParts[1];
            if([rawTarget hasPrefix:@"http://"]||[rawTarget hasPrefix:@"https://"]) {
                NSURL *u=[NSURL URLWithString:rawTarget];
                if(u.path.length)rawTarget=u.path;
            }
            NSString *proto=(reqParts.count>=3)?reqParts[2].uppercaseString:@"HTTP/1.1";
            NSRange q=[rawTarget rangeOfString:@"?"];
            if(q.location!=NSNotFound)rawTarget=[rawTarget substringToIndex:q.location];
            NSMutableDictionary<NSString *,NSString *> *headers=[NSMutableDictionary new];
            for(NSUInteger i=1;i<lines.count;i++) {
                NSRange colon=[lines[i] rangeOfString:@":"];
                if(colon.location==NSNotFound)continue;
                NSString *k=[[lines[i] substringToIndex:colon.location] lowercaseString];
                NSString *v=[[lines[i] substringFromIndex:colon.location+1] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
                headers[k]=v;
            }
            NSString *connHdr=headers[@"connection"].lowercaseString;
            BOOL isHTTP11=[proto isEqualToString:@"HTTP/1.1"];
            BOOL keepAlive=isHTTP11?(![connHdr containsString:@"close"]):[connHdr containsString:@"keep-alive"];
            long long contentLength=[headers[@"content-length"] longLongValue];
            BOOL isChunked=[headers[@"transfer-encoding"].lowercaseString containsString:@"chunked"];

            if(![method isEqualToString:@"PUT"]) {
                if(isChunked) {
                    keepAlive=NO;
                } else if(contentLength>0) {
                    if(contentLength>1048576) {
                        keepAlive=NO;
                    } else {
                        long long rem=contentLength;
                        if(buf.length>0) {
                            NSUInteger take=(NSUInteger)MIN((long long)buf.length,rem);
                            [buf replaceBytesInRange:NSMakeRange(0,take) withBytes:NULL length:0];
                            rem-=take;
                        }
                        while(rem>0) {
                            ssize_t n=read(fd,ioBuf,(size_t)MIN(65536LL,rem));
                            if(n<=0){keepAlive=NO;break;}
                            rem-=n;
                        }
                    }
                }
            }

            BOOL readOnly=NO,isDrop=NO;
            NSString *shareName=nil;
            VIMDropTokenEntry *dropEntry=nil;
            NSString *dropRelPath=nil;
            NSString *fsPath=[self resolveURLPath:rawTarget readOnly:&readOnly shareName:&shareName isDrop:&isDrop dropEntry:&dropEntry dropRelPath:&dropRelPath];
            NSString *normalizedTarget=[self normalizedRequestPath:rawTarget];
            BOOL okWrite=YES;

            if([method isEqualToString:@"OPTIONS"]) {
                okWrite=VIMSendResponse(fd,200,@"OK",@{@"DAV":@"1, 2",@"Allow":@"OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MOVE, COPY, PROPFIND, PROPPATCH, LOCK, UNLOCK",@"MS-Author-Via":@"DAV"},nil,keepAlive);
            } else if([method isEqualToString:@"PROPPATCH"]&&!isDrop) {
                if(readOnly)okWrite=VIMSendResponse(fd,403,@"Forbidden",@{},nil,keepAlive);
                else {
                    NSString *xml=[NSString stringWithFormat:@"<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>%@</D:href><D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>",VIMXMLEscape(VIMHrefEncode(rawTarget))];
                    okWrite=VIMSendResponse(fd,207,@"Multi-Status",@{@"Content-Type":@"text/xml; charset=\"utf-8\""},[xml dataUsingEncoding:NSUTF8StringEncoding],keepAlive);
                }
            } else if([method isEqualToString:@"LOCK"]&&!isDrop) {
                if(!fsPath)okWrite=VIMSendResponse(fd,404,@"Not Found",@{},nil,keepAlive);
                else if(readOnly)okWrite=VIMSendResponse(fd,403,@"Forbidden",@{},nil,keepAlive);
                else {
                    struct stat lst;
                    if(stat(fsPath.fileSystemRepresentation,&lst)!=0) {
                        int cfd=open(fsPath.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL,0644);
                        if(cfd>=0)close(cfd);
                    }
                    NSString *tok=[@"opaquelocktoken:" stringByAppendingString:NSUUID.UUID.UUIDString.lowercaseString];
                    NSString *xml=[NSString stringWithFormat:
                        @"<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                         "<D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock>"
                         "<D:locktype><D:write/></D:locktype>"
                         "<D:lockscope><D:exclusive/></D:lockscope>"
                         "<D:depth>0</D:depth>"
                         "<D:timeout>Second-3600</D:timeout>"
                         "<D:locktoken><D:href>%@</D:href></D:locktoken>"
                         "</D:activelock></D:lockdiscovery></D:prop>", tok];
                    okWrite=VIMSendResponse(fd,200,@"OK",@{@"Content-Type":@"text/xml; charset=\"utf-8\"",@"Lock-Token":[NSString stringWithFormat:@"<%@>",tok]},[xml dataUsingEncoding:NSUTF8StringEncoding],keepAlive);
                }
            } else if([method isEqualToString:@"UNLOCK"]&&!isDrop) {
                okWrite=VIMSendResponse(fd,204,@"No Content",@{},nil,keepAlive);
            } else if(!fsPath) {
                if([method isEqualToString:@"PROPFIND"]&&([normalizedTarget isEqualToString:@"/"]||!normalizedTarget.length)) {
                    time_t now=time(NULL);
                    NSString *rootHref=VIMXMLEscape(VIMHrefEncode([rawTarget hasPrefix:@"/DavWWWRoot"]?@"/DavWWWRoot/":@"/"));
                    NSString *childPrefix=[rawTarget hasPrefix:@"/DavWWWRoot"]?@"/DavWWWRoot/":@"/";
                    NSMutableString *xml=[NSMutableString stringWithFormat:
                        @"<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">"
                         "<D:response><D:href>%@</D:href><D:propstat><D:prop>"
                         "<D:displayname>Shared Folders</D:displayname>"
                         "<D:resourcetype><D:collection/></D:resourcetype>"
                         "<D:getcontentlength>0</D:getcontentlength>"
                         "<D:getcontenttype>httpd/unix-directory</D:getcontenttype>"
                         "<D:getlastmodified>%@</D:getlastmodified>"
                         "<D:creationdate>%@</D:creationdate>"
                         "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                        rootHref,VIMHTTPDateFromTime(now),VIMISO8601DateFromTime(now)];
                    if(![headers[@"depth"] isEqualToString:@"0"]) {
                        for(NSDictionary *entry in self.folders) {
                            NSString *name=entry[@"Name"],*path=[entry[@"Path"] stringByExpandingTildeInPath];
                            if(name.length&&path.length)[xml appendString:[self propfindEntryForPath:path href:[childPrefix stringByAppendingString:VIMWindowsSafeComponent(name)] displayName:VIMWindowsSafeComponent(name)]];
                        }
                    }
                    [xml appendString:@"</D:multistatus>"];
                    okWrite=VIMSendResponse(fd,207,@"Multi-Status",@{@"Content-Type":@"text/xml; charset=\"utf-8\""},[xml dataUsingEncoding:NSUTF8StringEncoding],keepAlive);
                } else {
                    okWrite=VIMSendResponse(fd,404,@"Not Found",@{},nil,keepAlive);
                }
            } else if([method isEqualToString:@"PROPFIND"]&&!isDrop) {
                struct stat st;
                if(stat(fsPath.fileSystemRepresentation,&st)!=0) {
                    okWrite=VIMSendResponse(fd,404,@"Not Found",@{},nil,keepAlive);
                } else {
                    BOOL isDir=S_ISDIR(st.st_mode);
                    NSString *baseHref=rawTarget.stringByRemovingPercentEncoding?:rawTarget;
                    if(![baseHref hasPrefix:@"/"])baseHref=[@"/" stringByAppendingString:baseHref];
                    BOOL isShareRoot=[fsPath isEqualToString:[[[self shareNamed:shareName][@"Path"] stringByExpandingTildeInPath] stringByStandardizingPath]];
                    NSMutableString *xml=[NSMutableString stringWithCapacity:4096];
                    [xml appendString:@"<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">"];
                    [xml appendString:[self propfindEntryForPath:fsPath href:baseHref displayName:(isShareRoot?VIMWindowsSafeComponent(shareName):VIMWindowsSafeComponent(fsPath.lastPathComponent))]];
                    NSString *depth=headers[@"depth"]?:@"1";
                    if(isDir&&![depth isEqualToString:@"0"]) {
                        NSString *prefix=[baseHref hasSuffix:@"/"]?baseHref:[baseHref stringByAppendingString:@"/"];
                        DIR *d=opendir(fsPath.fileSystemRepresentation);
                        if(d) {
                            struct dirent *ent;
                            while((ent=readdir(d))!=NULL) {
                                if(ent->d_name[0]=='.'&&(ent->d_name[1]=='\0'||(ent->d_name[1]=='.'&&ent->d_name[2]=='\0')))continue;
                                NSString *child=[NSString stringWithUTF8String:ent->d_name];
                                if(!child)continue;
                                NSString *wireChild=VIMWindowsSafeComponent(child);
                                if(!wireChild.length)continue;
                                [xml appendString:[self propfindEntryForPath:[fsPath stringByAppendingPathComponent:child] href:[prefix stringByAppendingString:wireChild] displayName:wireChild]];
                            }
                            closedir(d);
                        }
                    }
                    [xml appendString:@"</D:multistatus>"];
                    okWrite=VIMSendResponse(fd,207,@"Multi-Status",@{@"Content-Type":@"text/xml; charset=\"utf-8\""},[xml dataUsingEncoding:NSUTF8StringEncoding],keepAlive);
                }
            } else if([method isEqualToString:@"GET"]||[method isEqualToString:@"HEAD"]) {
                struct stat st;
                int statRC=(isDrop&&dropEntry.directFiles)?lstat(fsPath.fileSystemRepresentation,&st):stat(fsPath.fileSystemRepresentation,&st);
                if(statRC!=0||(isDrop&&dropEntry.revoked)||(isDrop&&dropEntry.directFiles&&!S_ISREG(st.st_mode))) {
                    okWrite=VIMSendResponse(fd,404,@"Not Found",@{},nil,keepAlive);
                } else if(S_ISDIR(st.st_mode)) {
                    okWrite=VIMSendResponse(fd,200,@"OK",@{@"Content-Type":@"httpd/unix-directory"},nil,keepAlive);
                } else {
                    unsigned long long total=(unsigned long long)st.st_size;
                    unsigned long long start=0,end=(total>0)?(total-1):0;
                    BOOL partial=NO;
                    NSString *rangeHdr=headers[@"range"];
                    if([rangeHdr hasPrefix:@"bytes="]&&total>0) {
                        NSArray *parts=[[rangeHdr substringFromIndex:6] componentsSeparatedByString:@"-"];
                        if(parts.count==2) {
                            if(![parts[0] length]&&[parts[1] length]) {
                                unsigned long long suffix=(unsigned long long)[parts[1] longLongValue];
                                if(suffix>0){start=(suffix>=total)?0:(total-suffix);end=total-1;partial=YES;}
                            } else {
                                start=(unsigned long long)[parts[0] longLongValue];
                                end=[parts[1] length]?MIN(total-1,(unsigned long long)[parts[1] longLongValue]):(total-1);
                                if(start<=end&&start<total)partial=YES;
                            }
                        }
                    }
                    unsigned long long sendLen=(total==0)?0:(end-start+1);
                    NSMutableString *hdr=[NSMutableString stringWithFormat:
                        @"HTTP/1.1 %@ %@\r\nContent-Type: application/octet-stream\r\nAccept-Ranges: bytes\r\nLast-Modified: %@\r\nETag: \"%llu-%llu\"\r\nContent-Length: %llu\r\nConnection: %@\r\n",
                        partial?@"206":@"200",partial?@"Partial Content":@"OK",
                        VIMHTTPDateFromTime(st.st_mtimespec.tv_sec),(unsigned long long)st.st_mtimespec.tv_sec,total,
                        sendLen,keepAlive?@"keep-alive":@"close"];
                    if(keepAlive)[hdr appendString:@"Keep-Alive: timeout=15, max=1000\r\n"];
                    if(partial)[hdr appendFormat:@"Content-Range: bytes %llu-%llu/%llu\r\n",start,end,total];
                    [hdr appendString:@"\r\n"];
                    NSData *hd=[hdr dataUsingEncoding:NSUTF8StringEncoding];
                    okWrite=VIMWriteAll(fd,hd.bytes,hd.length);
                    if(okWrite&&[method isEqualToString:@"GET"]&&sendLen==0&&isDrop&&dropEntry) {
                        [self recordBytesServed:0 forDropEntry:dropEntry relativePath:dropRelPath forceReport:YES];
                    }
                    if(okWrite&&[method isEqualToString:@"GET"]&&sendLen>0) {
                        int openFlags=O_RDONLY|((isDrop&&dropEntry.directFiles)?O_NOFOLLOW:0);
                        int inFD=open(fsPath.fileSystemRepresentation,openFlags);
                        if(inFD>=0) {
                            BOOL trackedFD=NO;
                            if(isDrop&&dropEntry) {
                                @synchronized(dropEntry) {
                                    if(dropEntry.revoked) {
                                        okWrite=NO;
                                        keepAlive=NO;
                                    } else {
                                        [dropEntry.activeClientFDs addObject:@(fd)];
                                        trackedFD=YES;
                                    }
                                }
                            }
                            off_t off=(off_t)start;
                            unsigned long long rem=sendLen;
                            unsigned long long chunkCap=(isDrop&&dropEntry)?65536ULL:262144ULL;
                            while(rem>0&&okWrite) {
                                if(isDrop&&dropEntry&&dropEntry.revoked) {
                                    okWrite=NO;
                                    keepAlive=NO;
                                    break;
                                }
                                size_t want=(size_t)MIN(rem,chunkCap);
                                ssize_t nr=pread(inFD,ioBuf,want,off);
                                if(nr<=0){okWrite=NO;break;}
                                okWrite=VIMWriteAll(fd,ioBuf,(size_t)nr);
                                if(!okWrite)break;
                                off+=nr;rem-=(unsigned long long)nr;
                                if(isDrop&&dropEntry) {
                                    [self recordBytesServed:(uint64_t)nr forDropEntry:dropEntry relativePath:dropRelPath forceReport:(rem==0)];
                                }
                            }
                            if(trackedFD) {
                                @synchronized(dropEntry) {
                                    [dropEntry.activeClientFDs removeObject:@(fd)];
                                }
                            }
                            close(inFD);
                        } else {
                            okWrite=NO;
                        }
                    }
                }
            } else if(readOnly) {
                if([method isEqualToString:@"PUT"])keepAlive=NO;
                okWrite=VIMSendResponse(fd,403,@"Forbidden",@{},nil,keepAlive);
            } else if([method isEqualToString:@"PUT"]) {
                if([headers[@"expect"].lowercaseString containsString:@"100-continue"]) {
                    const char *cont="HTTP/1.1 100 Continue\r\n\r\n";
                    VIMWriteAll(fd,cont,strlen(cont));
                }
                struct stat st;
                BOOL existed=(stat(fsPath.fileSystemRepresentation,&st)==0);
                int outFD=open(fsPath.fileSystemRepresentation,O_WRONLY|O_CREAT|O_TRUNC,0644);
                if(outFD<0) {
                    keepAlive=NO;
                    okWrite=VIMSendResponse(fd,403,@"Forbidden",@{},nil,NO);
                } else {
                    BOOL bodyOK=YES;
                    if(isChunked) {
                        bodyOK=VIMReadChunkedBody(fd,buf,outFD);
                    } else {
                        long long remaining=contentLength;
                        if(buf.length>0&&remaining>0) {
                            NSUInteger take=(NSUInteger)MIN((long long)buf.length,remaining);
                            bodyOK=VIMWriteFileAll(outFD,buf.bytes,take);
                            [buf replaceBytesInRange:NSMakeRange(0,take) withBytes:NULL length:0];
                            remaining-=take;
                        }
                        while(remaining>0&&bodyOK) {
                            ssize_t n=read(fd,ioBuf,(size_t)MIN(262144LL,remaining));
                            if(n<=0){bodyOK=NO;break;}
                            bodyOK=VIMWriteFileAll(outFD,ioBuf,(size_t)n);
                            remaining-=n;
                        }
                    }
                    close(outFD);
                    if(!bodyOK)keepAlive=NO;
                    okWrite=VIMSendResponse(fd,bodyOK?(existed?204:201):500,bodyOK?(existed?@"No Content":@"Created"):@"Internal Server Error",@{},nil,keepAlive);
                }
            } else if([method isEqualToString:@"MKCOL"]) {
                if(mkdir(fsPath.fileSystemRepresentation,0755)==0) {
                    okWrite=VIMSendResponse(fd,201,@"Created",@{},nil,keepAlive);
                } else {
                    int e=errno;
                    okWrite=VIMSendResponse(fd,e==EEXIST?405:409,e==EEXIST?@"Method Not Allowed":@"Conflict",@{},nil,keepAlive);
                }
            } else if([method isEqualToString:@"DELETE"]) {
                NSFileManager *fm=NSFileManager.defaultManager;
                if(![fm fileExistsAtPath:fsPath])okWrite=VIMSendResponse(fd,404,@"Not Found",@{},nil,keepAlive);
                else {
                    BOOL ok=[fm removeItemAtPath:fsPath error:nil];
                    okWrite=VIMSendResponse(fd,ok?204:403,ok?@"No Content":@"Forbidden",@{},nil,keepAlive);
                }
            } else if([method isEqualToString:@"MOVE"]||[method isEqualToString:@"COPY"]) {
                NSFileManager *fm=NSFileManager.defaultManager;
                NSString *destHdr=headers[@"destination"];
                NSURL *destURL=destHdr?[NSURL URLWithString:destHdr]:nil;
                NSString *destRaw=destURL.path?:destHdr;
                BOOL destRO=NO,destDrop=NO;
                NSString *destPath=destRaw?[self resolveURLPath:destRaw readOnly:&destRO shareName:nil isDrop:&destDrop]:nil;
                if(!destPath||destRO||destDrop)okWrite=VIMSendResponse(fd,403,@"Forbidden",@{},nil,keepAlive);
                else {
                    BOOL overwrite=![headers[@"overwrite"] isEqualToString:@"F"];
                    BOOL existed=[fm fileExistsAtPath:destPath];
                    if(existed&&!overwrite) {
                        okWrite=VIMSendResponse(fd,412,@"Precondition Failed",@{},nil,keepAlive);
                    } else {
                        if(existed)[fm removeItemAtPath:destPath error:nil];
                        BOOL ok=[method isEqualToString:@"MOVE"]?[fm moveItemAtPath:fsPath toPath:destPath error:nil]:[fm copyItemAtPath:fsPath toPath:destPath error:nil];
                        okWrite=VIMSendResponse(fd,ok?(existed?204:201):409,ok?(existed?@"No Content":@"Created"):@"Conflict",@{},nil,keepAlive);
                    }
                }
            } else {
                okWrite=VIMSendResponse(fd,405,@"Method Not Allowed",@{},nil,keepAlive);
            }

            if(!keepAlive||!okWrite)break;
        }
    }
    free(ioBuf);
}
@end
