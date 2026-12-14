// Local fake peer: exercise the real QGA delimiter parser, never a live VM.
#import <Foundation/Foundation.h>
#import "VIMQMPConnection.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static void Check(BOOL value, const char *message) {
    if (!value) { fprintf(stderr,"FAIL: %s\n",message); exit(1); }
}
static BOOL Write(int fd, const void *bytes, size_t length) {
    const char *cursor=bytes;
    while (length) {
        ssize_t count=write(fd,cursor,length);
        if (count<0&&errno==EINTR) continue;
        if (count<=0) return NO;
        cursor+=count; length-=count;
    }
    return YES;
}
static NSDictionary *Read(int fd) {
    NSMutableData *data=[NSMutableData data]; unsigned char byte;
    while(data.length<65536&&read(fd,&byte,1)==1) {
        if(byte==0xff) continue;
        if(byte=='\n') return [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
        [data appendBytes:&byte length:1];
    }
    return nil;
}
static BOOL Send(int fd, NSDictionary *object) {
    NSData *json=[NSJSONSerialization dataWithJSONObject:object options:0 error:NULL];
    return Write(fd,json.bytes,json.length)&&Write(fd,"\n",1);
}
int main(void) { @autoreleasepool {
    char directory[]="/tmp/vim-qga-resync.XXXXXX";
    Check(mkdtemp(directory)!=NULL,"Private fixture directory");
    NSString *path=[@(directory) stringByAppendingPathComponent:@"agent"];
    // Verify QMP control queue uses QOS_CLASS_USER_INTERACTIVE and QGA uses a
    // dedicated guest-agent queue label (3e7bb772).
    {
        VIMQMPConnection *qmp=[[VIMQMPConnection alloc] initWithSocketPath:path];
        VIMQMPConnection *qga=[[VIMQMPConnection alloc] initWithGuestAgentSocketPath:path];
        dispatch_queue_t qmpQueue=[qmp valueForKey:@"queue"];
        dispatch_queue_t qgaQueue=[qga valueForKey:@"queue"];
        __block qos_class_t qmpQoS=QOS_CLASS_UNSPECIFIED;
        dispatch_semaphore_t sem=dispatch_semaphore_create(0);
        dispatch_async(qmpQueue,^{ qmpQoS=qos_class_self(); dispatch_semaphore_signal(sem); });
        dispatch_semaphore_wait(sem,DISPATCH_TIME_FOREVER);
        Check(qmpQoS==QOS_CLASS_USER_INTERACTIVE,"QMP control serial queue runs at QOS_CLASS_USER_INTERACTIVE");
        const char *qgaLabel=dispatch_queue_get_label(qgaQueue);
        Check(qgaLabel&&strstr(qgaLabel,"guest-agent")!=NULL,"QGA serial queue uses dedicated guest-agent label");
        [qmp close]; [qga close];
    }
    int listener=socket(AF_UNIX,SOCK_STREAM,0);
    struct sockaddr_un address={.sun_family=AF_UNIX};
    strlcpy(address.sun_path,path.fileSystemRepresentation,sizeof(address.sun_path));
    Check(listener>=0&&!bind(listener,(struct sockaddr *)&address,sizeof(address))&&!listen(listener,1),"Local listener");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT,0),^{
        __block int fd=accept(listener,NULL,NULL); Check(fd>=0,"Accept local owner");
        int one=1; setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one));
        struct timeval timeout={.tv_sec=10};
        setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
        setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
        NSDictionary *sync=Read(fd);
        Check([sync[@"execute"] isEqual:@"guest-sync-delimited"],"Real QGA synchronization request");
        // Old output is not a new response: it must be discarded as it arrives,
        // even when much larger than the retained JSON response limit.
        char stale[4096]; memset(stale,'x',sizeof(stale)); stale[17]='\n';
        for(unsigned i=0;i<1536;i++) if(!Write(fd,stale,sizeof(stale))){close(fd);return;}
        const unsigned char delimiter=0xff;
        if(!Write(fd,&delimiter,1)||!Send(fd,@{@"return":sync[@"arguments"][@"id"]})) {close(fd);return;}
        NSDictionary *query=Read(fd);
        Check([query[@"execute"] isEqual:@"fixture-status"],"No old command is replayed");
        if(!Send(fd,@{@"return":@{@"working":@YES}})){close(fd);return;}
        // Verify 32 MiB QGA cap allows a 2 MiB response (exceeding the 1 MiB QMP cap).
        NSDictionary *med=Read(fd);
        Check([med[@"execute"] isEqual:@"fixture-2mb"],"2 MiB QGA response request");
        if(!Write(fd,"{\"return\":{\"blob\":\"",19)){close(fd);return;}
        char block[4096]; memset(block,'A',sizeof(block));
        for(unsigned i=0;i<512;i++) if(!Write(fd,block,sizeof(block))){close(fd);return;}
        if(!Write(fd,"\"}}\n",4)){close(fd);return;}
        // Verify 5s sliding deadline bounds silence rather than slow serial transfer time (>5.5s total).
        NSDictionary *drip=Read(fd);
        Check([drip[@"execute"] isEqual:@"fixture-sliding"],"Slow dripping QGA response request");
        if(!Write(fd,"{\"return\":{\"drip\":\"",19)){close(fd);return;}
        for(unsigned i=0;i<6;i++) {
            usleep(1000000);
            if(!Write(fd,"x",1)){close(fd);return;}
        }
        if(!Write(fd,"\"}}\n",4)){close(fd);return;}
        // A silent command times out; the owner must hang up (Apple's agent
        // recovers only on a port hang-up) and synchronize on a fresh stream.
        NSDictionary *slow=Read(fd);
        Check([slow[@"execute"] isEqual:@"fixture-slow"],"Slow command reaches the agent");
        Check(Read(fd)==nil,"Timed-out stream is hung up");
        close(fd);
        fd=accept(listener,NULL,NULL); Check(fd>=0,"Owner reconnects");
        setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one));
        setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
        setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
        // A serial agent sees no hang-up: it still sends the late reply first.
        if(!Send(fd,@{@"return":@{@"late":@YES}})){close(fd);return;}
        NSDictionary *resync=Read(fd);
        Check([resync[@"execute"] isEqual:@"guest-sync-delimited"],"Fresh stream resynchronizes");
        if(!Write(fd,&delimiter,1)||!Send(fd,@{@"return":resync[@"arguments"][@"id"]})) {close(fd);return;}
        NSDictionary *large=Read(fd);
        Check([large[@"execute"] isEqual:@"fixture-large"],"Fresh oversized response control");
        // The same data AFTER synchronization must still be refused (> 32 MiB).
        for(unsigned i=0;i<8300;i++) if(!Write(fd,stale+18,sizeof(stale)-18))break;
        close(fd);
    });
    VIMQMPConnection *agent=[[VIMQMPConnection alloc] initWithGuestAgentSocketPath:path];
    __block BOOL done=NO;
    [agent connectWithCompletion:^(NSError *error){
        Check(!error,"Discard six MiB of stale output and synchronize");
        [agent execute:@"fixture-status" arguments:@{} completion:^(id result,NSError *failure){
            Check(!failure&&[result[@"working"] isEqual:@YES],"Fresh response after delimiter");
            [agent execute:@"fixture-2mb" arguments:@{} completion:^(id bigResult,NSError *bigFailure){
                Check(!bigFailure&&[bigResult[@"blob"] length]==512*4096,"2 MiB QGA reply accepted under 32 MiB QGA cap");
                [agent execute:@"fixture-sliding" arguments:@{} completion:^(id dripResult,NSError *dripFailure){
                    Check(!dripFailure&&[dripResult[@"drip"] isEqual:@"xxxxxx"],"Slow QGA transfer >5s succeeds via 5s sliding deadline");
                    [agent execute:@"fixture-slow" arguments:@{} completion:^(id late,NSError *timeout){
                        Check(timeout!=nil&&timeout.code==3,"Silent command times out with transport error code 3");
                        [agent connectWithCompletion:^(NSError *again){
                            Check(!again,"Resynchronize on a fresh stream past the late reply");
                            [agent execute:@"fixture-large" arguments:@{} completion:^(id ignored,NSError *oversized){
                                Check(oversized&&[oversized.localizedDescription containsString:@"size limit"],"Fresh response limit remains enforced");
                                done=YES;
                            }];
                        }];
                    }];
                }];
            }];
        }];
    }];
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:40];
    while(!done&&deadline.timeIntervalSinceNow>0)
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.01]];
    Check(done,"Finite fixture completion");
    [agent close]; close(listener); unlink(path.fileSystemRepresentation); rmdir(directory);
    puts("PASS: QoS/label, 2 MiB under 32 MiB cap, 5s sliding deadline, code-3 timeout hang-up resync, >32 MiB size limit");
    return 0;
}}
