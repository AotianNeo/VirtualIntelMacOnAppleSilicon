/* Exercise both production Mach drains and real Metal blits. Hold the main
 * queue until receipt, then retire either before the handoff or after the
 * first submission, before its GPU completion can run on the main queue. */
#import <Cocoa/Cocoa.h>
#import "VIMDisplayConnection.h"
#import "VIMMetalView.h"
#include <servers/bootstrap.h>
#include "../PassthroughOpenGL/display-surface-message.h"
@interface VIMDisplayConnection (VIMBurstProbe)
- (void)receiveSurface:(mach_port_t)port;
- (void)drainMachSurfacePort:(mach_port_t)port;
@end
static _Atomic unsigned failures;
static void check(BOOL okay,const char *name)
{fprintf(stderr,"%s %s\n",okay?"PASS":"FAIL",name);failures+=!okay;}
struct Burst {
    IOSurfaceRef surfaces[3];mach_port_t replies[3],endpoint,port;
    BOOL early;uint32_t earlyStatus;
};
static void fill(IOSurfaceRef surface,uint32_t color)
{
    check(!IOSurfaceLock(surface,0,NULL),"lock owned producer surface");
    uint32_t *p=IOSurfaceGetBaseAddress(surface);size_t row=IOSurfaceGetBytesPerRow(surface)/4;
    for(unsigned y=0;y<480;++y)for(unsigned x=0;x<640;++x)p[y*row+x]=color;
    check(!IOSurfaceUnlock(surface,0,NULL),"publish owned producer pixels");
}
static void capture(VIMMetalView *view,BOOL hidden,uint32_t expected)
{
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(),^{
        [view capturePNG:^(NSData *png){
            if(hidden)check(!png,"retired burst does not reappear after wake/invalidation");
            else {
                NSBitmapImageRep *image=png?[[NSBitmapImageRep alloc] initWithData:png]:nil;
                NSUInteger samples[5]={0};if(image)[image getPixel:samples atX:320 y:240];
                NSUInteger first=(image.bitmapFormat&NSBitmapFormatAlphaFirst)?1:0;
                BOOL good=image.pixelsWide==640&&image.pixelsHigh==480&&
                    samples[first]==((expected>>16)&255)&&samples[first+1]==((expected>>8)&255)&&samples[first+2]==(expected&255);
                fprintf(stderr,"GPU center RGB=%lu,%lu,%lu expected=%u,%u,%u\n",samples[first],samples[first+1],samples[first+2],
                    (expected>>16)&255,(expected>>8)&255,expected&255);
                check(good,"last accepted frame reaches real Metal pixels without another producer update");
            }
            dispatch_semaphore_signal(done);
        }];
    });
    check(!dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC)),"owned GPU capture completes");
}
typedef NS_ENUM(unsigned, Retirement) {
    Normal, HostSleep, GuestSleep, Invalidate, Reconnect, Stop
};

static VIMDisplayConnection *newConnection(VIMMetalView *view) {
    VIMDisplayConnection *connection=[[VIMDisplayConnection alloc] initWithView:view failure:^(NSError *error){
        fprintf(stderr,"unexpected receiver failure: %s\n",error.localizedDescription.UTF8String);exit(1);
    } error:NULL];
    check(connection!=nil,"create production display connection");
    return connection;
}

static void openEndpoint(VIMDisplayConnection *connection,struct Burst *b) {
    NSString *service=[connection enableSurfaceTransportForRendererPID:getpid() error:NULL];
    check(service!=nil,"create authenticated surface endpoint");
    if(!service)exit(1);
    check(!bootstrap_look_up(bootstrap_port,(char *)service.UTF8String,&b->endpoint),"resolve own surface capability");
    dispatch_source_t listener=[connection valueForKey:@"surfaceListener"];
    b->port=(mach_port_t)dispatch_source_get_handle(listener);
}

static void drain(VIMDisplayConnection *connection,mach_port_t port,BOOL worker) {
    if(!worker){[connection receiveSurface:port];return;}
    // Use the socket reader's drain on a worker. Hold main until the worker has
    // queued every handoff so neither the listener nor a presentation can race it.
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        [connection drainMachSurfacePort:port];
        dispatch_semaphore_signal(done);
    });
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC))){
        fputs("FAIL background drain blocked on main\n",stderr);exit(1);
    }
}

static void phase(VIMMetalView *view,Retirement mode,BOOL worker,BOOL submitted)
{
    struct Burst *b=calloc(1,sizeof(*b));if(!b)exit(2);
    __block VIMDisplayConnection *connection=nil;
    dispatch_sync(dispatch_get_main_queue(),^{
        view.displaySleeping=NO;view.guestDisplaySleeping=NO;[view invalidatePresentation];
        connection=newConnection(view);
        openEndpoint(connection,b);
        fprintf(stderr,"path=%s mode=%u submitted=%d endpoint=%lu display=%lu generation=1\n",
            worker?"reader":"listener",mode,submitted,
            [[connection valueForKey:@"surfaceEndpointEpoch"] unsignedLongValue],
            [[view valueForKey:@"displayEpoch"] unsignedLongValue]);
        const uint32_t colors[]={0xffd93030,0xff22b854,0xff2456d4};
        for(unsigned i=0;i<3;++i) {
            NSDictionary *props=@{(id)kIOSurfaceWidth:@640,(id)kIOSurfaceHeight:@480,
                (id)kIOSurfaceBytesPerElement:@4,(id)kIOSurfaceBytesPerRow:@2560,(id)kIOSurfacePixelFormat:@(0x42475241)};
            b->surfaces[i]=IOSurfaceCreate((__bridge CFDictionaryRef)props);check(b->surfaces[i]!=NULL,"create immutable test version");
            fill(b->surfaces[i],colors[i]);
            check(!mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,b->replies+i),"allocate one-use frame release endpoint");
            check(!VIMSurfaceFrameSend(b->endpoint,b->replies[i],b->surfaces[i],1,i+1,i,640,480,0),"enqueue valid burst frame");
        }
        /* All actual messages pass the production audit-token decoder. The
         * main turn cannot execute a GPU completion between these receives. */
        drain(connection,b->port,worker);
        kern_return_t early=VIMSurfaceReleaseReceive(b->replies[2],1,3,2,&b->earlyStatus,0);
        b->early=early==KERN_SUCCESS;
        check(early==MACH_RCV_TIMED_OUT,"newest frame stays owned across the main queue handoff");
        void (^retire)(void)=^{
            BOOL inFlight=[[view valueForKey:@"frameInFlight"] boolValue];
            check(inFlight==submitted,"controlled ordering relative to GPU submission");
            // Sender and listener live in this process. Destroying the listener's
            // receive right also invalidates our local name for its send right.
            if(mode==Reconnect || mode==Stop)
                check(!mach_port_deallocate(mach_task_self(),b->endpoint),"release sender before retirement");
            switch(mode) {
                case Normal: break;
                case HostSleep: view.displaySleeping=YES;view.displaySleeping=NO;break;
                case GuestSleep: view.guestDisplaySleeping=YES;view.guestDisplaySleeping=NO;break;
                case Invalidate: [view invalidatePresentation];break;
                case Reconnect: [connection disableSurfaceTransport];break;
                case Stop: [connection stop];break;
            }
            fprintf(stderr,"retire endpoint=%lu display=%lu GPU-in-flight=%d\n",
                [[connection valueForKey:@"surfaceEndpointEpoch"] unsignedLongValue],
                [[view valueForKey:@"displayEpoch"] unsignedLongValue],inFlight);
            if(mode==Reconnect || mode==Stop) {
                if(mode==Stop)connection=newConnection(view);
                openEndpoint(connection,b);
            }
        };
        // This block goes behind all three handoffs and ahead of the callbacks
        // that those handoffs will enqueue, regardless of GPU speed.
        if(submitted)dispatch_async(dispatch_get_main_queue(),retire);
        else retire();
    });
    for(unsigned i=0;i<3;++i) {
        uint32_t status=VIMSurfaceFailed;
        kern_return_t kr=0;
        if(i==2&&b->early)status=b->earlyStatus;
        else kr=VIMSurfaceReleaseReceive(b->replies[i],1,i+1,i,&status,5000);
        uint32_t expected=mode||i==1?VIMSurfaceSkipped:VIMSurfaceGPUCompleted;
        fprintf(stderr,"mode=%u ticket=%u slot=%u release=%u expected=%u kr=%x\n",mode,i+1,i,status,expected,kr);
        check(!kr&&status==expected,"source ownership ends at completion, safe coalescing or explicit retirement");
        check(VIMSurfaceReleaseReceive(b->replies[i],1,i+1,i,&status,0)==MACH_RCV_TIMED_OUT,"no second reply for ticket");
        if(i==1)fill(b->surfaces[i],0xffff00ff); // Released intermediate storage is immediately reusable.
    }
    capture(view,mode!=0,0xff2456d4);
    if(!mode) {
        dispatch_semaphore_t captured=dispatch_semaphore_create(0);
        dispatch_sync(dispatch_get_main_queue(),^{
            [view capturePNG:^(NSData *png){
                check(!png,"an in-flight capture cannot return pixels after retirement");
                dispatch_semaphore_signal(captured);
            }];
            [view invalidatePresentation];
        });
        check(!dispatch_semaphore_wait(captured,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC)),
              "retired capture finishes");
    }
    if(mode) {
        dispatch_sync(dispatch_get_main_queue(),^{
            fill(b->surfaces[0],0xff339977);
            check(!VIMSurfaceFrameSend(b->endpoint,b->replies[0],b->surfaces[0],1,4,0,640,480,0),"send new post-retirement version");
            drain(connection,b->port,worker);
        });
        uint32_t status=VIMSurfaceFailed;
        check(!VIMSurfaceReleaseReceive(b->replies[0],1,4,0,&status,5000)&&status==VIMSurfaceGPUCompleted,"fresh post-retirement GPU completion");
        fprintf(stderr,"generation=1 ticket=4 slot=0 release=%u\n",status);
        check(VIMSurfaceReleaseReceive(b->replies[0],1,4,0,&status,0)==MACH_RCV_TIMED_OUT,"one reply for fresh ticket");
        capture(view,NO,0xff339977);
    }
    dispatch_sync(dispatch_get_main_queue(),^{
        check(!mach_port_deallocate(mach_task_self(),b->endpoint),"release sender before listener teardown");
        [connection stop];[view discardFrameStorage];
    });
    for(unsigned i=0;i<3;++i){CFRelease(b->surfaces[i]);mach_port_destroy(mach_task_self(),b->replies[i]);}
    free(b);
}
int main(void){@autoreleasepool {
    [NSApplication sharedApplication];[NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    NSWindow *window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,640,480)
        styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    VIMMetalView *view=[[VIMMetalView alloc] initWithFrame:NSMakeRect(0,0,640,480)];
    __block NSUInteger sizeChanges=0;
    view.guestPixelSizeChanged=^(uint32_t w,uint32_t h) {
        check(NSThread.isMainThread && w==640 && h==480,"report source pixels before host scaling");
        sizeChanges++;
    };
    window.contentView=view;window.title=@"Owned surface-burst correctness check";[window center];[window orderFront:nil];[view layout];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        for(unsigned worker=0;worker<2;++worker){
            phase(view,Normal,worker,NO);
            for(Retirement mode=HostSleep;mode<=Stop;++mode){
                phase(view,mode,worker,NO);
                phase(view,mode,worker,YES);
            }
        }
        dispatch_sync(dispatch_get_main_queue(),^{
            check(sizeChanges==1,"notify once for repeated same-size guest frames");
            [window orderOut:nil];
        });
        fprintf(stderr,"surface-burst failures=%u\n",failures);exit(failures?1:0);
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,20*NSEC_PER_SEC),dispatch_get_main_queue(),^{fputs("FAIL bounded surface probe timed out\n",stderr);exit(1);});
    [NSApp run];return 2;
}}
