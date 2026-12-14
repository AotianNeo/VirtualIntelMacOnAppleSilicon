#import <Foundation/Foundation.h>
#import <Cocoa/Cocoa.h>
#import <CoreVideo/CoreVideo.h>
#include <math.h>

// Request the actual view geometry, not an artificially narrowed framebuffer.
// The owned pre-Metal QEMU driver uses tight scanout rows. Only a 2x mode
// needs even dimensions; 1x modes can represent every whole view point.
static inline NSSize VIMRequestedGuestPixelSizeWithin(NSSize view, CGFloat factor,
    BOOL preMetal, BOOL retina, BOOL largeOpenGL, CGFloat maxWidth) {
    CGFloat quantum=retina||!preMetal?2:1;
    // A guest whose compositor cannot use wide displays keeps the window's
    // shape at a lower density instead of a width it would crash at.
    if(maxWidth>0&&view.width>0)factor=MIN(factor,maxWidth/view.width);
    // Match the display transport's 8192-pixel limit. Preserve the view's
    // shape if it would need more pixels than the primary can hold.
    if(preMetal&&view.width>0&&view.height>0) {
        factor=MIN(factor,8192./MAX(view.width,view.height));
        // A completed guest update is needed for the large-surface upload
        // protocol. Until then, fit the old 64 MiB limit without letterboxing.
        if(!largeOpenGL)
            factor=MIN(factor,sqrt((16.*1024*1024-8192*15)/(view.width*view.height)));
    }
    CGFloat width=floor(view.width*factor/quantum)*quantum;
    CGFloat height=floor(view.height*factor/quantum)*quantum;
    if(preMetal) {
        width=MAX(retina?1440:800,MIN(8192,width));
        height=MAX(retina?900:600,MIN(8192,height));
    } else {
        width=MAX(640,MIN(8192,width));height=MAX(400,MIN(8192,height));
    }
    return NSMakeSize(width,height);
}
static inline NSSize VIMRequestedGuestPixelSize(NSSize view, CGFloat factor,
    BOOL preMetal, BOOL retina, BOOL largeOpenGL) {
    return VIMRequestedGuestPixelSizeWithin(view,factor,preMetal,retina,largeOpenGL,0);
}

// All dimensions are AppKit points, independent of the host's pixel density.
// Fit a 16:10 desktop in 85% of the usable work area after reserving 24 pt
// around the window and its actual toolbar/title-bar height. Prefer familiar
// modes; very small screens get a proportionally fitted, even-pixel fallback.
static inline NSSize VIMDefaultGuestContentSize(NSSize visible, CGFloat chrome) {
    CGFloat width=MAX(1,visible.width-48);
    CGFloat height=MAX(1,visible.height-48-MAX(0,chrome));
    CGFloat fit=MIN(width*.85/1600.,height*.85/1000.);
    fit=MIN(fit,1.);
    const NSSize modes[]={{1600,1000},{1440,900},{1280,800},{1152,720},
                          {1024,640},{960,600},{800,500},{640,400}};
    for(NSUInteger i=0;i<sizeof(modes)/sizeof(modes[0]);i++)
        if(modes[i].width<=1600*fit&&modes[i].height<=1000*fit)return modes[i];
    if(width>=640&&height>=400)return NSMakeSize(640,400);
    // On unusually small displays, use the available space before shrinking
    // below 640x400. Multiples of 16 preserve an exact 8:5 ratio and even pixels.
    CGFloat narrow=floor(MIN(width,height*1.6)/16)*16;
    return NSMakeSize(MAX(16,narrow),MAX(10,narrow*5/8));
}

// Windows desktop guests prefer 16:9 standard resolutions with 8px width
// alignment and generous desktop utilization (~94% after 20pt breathing room).
static inline NSSize VIMDefaultWindowsContentSize(NSSize visible, CGFloat chrome) {
    CGFloat availW=floor(MAX(1,visible.width-40)*0.94);
    CGFloat availH=floor(MAX(1,visible.height-40-MAX(0,chrome))*0.94);
    const NSSize modes[]={
        {1920,1080},{1600,900},{1440,810},{1360,768},
        {1280,720},{1152,648},{1024,768},{800,600}
    };
    for(NSUInteger i=0;i<sizeof(modes)/sizeof(modes[0]);i++)
        if(modes[i].width<=availW&&modes[i].height<=availH)return modes[i];
    CGFloat maxW=floor(MAX(1,visible.width-40)/8)*8;
    CGFloat maxH=floor(MAX(1,visible.height-40-MAX(0,chrome))/2)*2;
    if(maxW>=800&&maxH>=600)return NSMakeSize(800,600);
    CGFloat w=floor(MIN(maxW,maxH*16.0/9.0)/8)*8;
    CGFloat h=floor((w*9.0/16.0)/2)*2;
    return NSMakeSize(MAX(320,w),MAX(200,h));
}

// Windows dynamic resize target: 8px width alignment, 2px height alignment,
// bounded to [800x600, maxWidth x maxHeight] while preserving aspect ratio.
static inline NSSize VIMRequestedWindowsGuestPixelSizeWithin(NSSize view, CGFloat factor,
    CGFloat maxWidth, CGFloat maxHeight) {
    if(view.width<=0||view.height<=0)return NSMakeSize(1280,720);
    if(maxWidth<800.0)maxWidth=3840.0;
    if(maxHeight<600.0)maxHeight=2160.0;
    CGFloat w=view.width*factor,h=view.height*factor;
    if(w>maxWidth||h>maxHeight) {
        CGFloat scale=MIN(maxWidth/w,maxHeight/h);
        w*=scale;h*=scale;
    }
    CGFloat alignedW=floor(w/8.0)*8.0;
    CGFloat alignedH=floor(h/2.0)*2.0;
    alignedW=MAX(800.0,MIN(maxWidth,alignedW));
    alignedH=MAX(600.0,MIN(maxHeight,alignedH));
    return NSMakeSize(alignedW,alignedH);
}
static inline NSSize VIMRequestedWindowsGuestPixelSize(NSSize view, CGFloat factor) {
    return VIMRequestedWindowsGuestPixelSizeWithin(view,factor,5120.0,2880.0);
}
// Quantize host backing scale factor (e.g. 1.0, 1.5, 2.0) to VMware Tools
// desktopEvents.dll percentage steps (100..300 in 25% increments).
static inline uint32_t VIMQuantizedDisplayScalePercent(CGFloat factor) {
    if(!isfinite(factor)||factor<=1.0)return 100u;
    long pct=llround(factor*4.0)*25L;
    if(pct<100L)pct=100L;
    if(pct>300L)pct=300L;
    return (uint32_t)pct;
}

static inline uint64_t VIMScreenRefreshPeriodNs(NSScreen *screen, uint32_t *outMHz) {
    uint64_t periodNs=0;
    uint32_t mhz=0;
    NSScreen *target=screen?:NSScreen.mainScreen;
    if(target) {
        NSNumber *screenNumber=target.deviceDescription[@"NSScreenNumber"];
        if([screenNumber isKindOfClass:NSNumber.class]) {
            CGDirectDisplayID displayID=(CGDirectDisplayID)screenNumber.unsignedIntValue;
            CVDisplayLinkRef link=NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            if(CVDisplayLinkCreateWithCGDisplay(displayID,&link)==kCVReturnSuccess&&link) {
                CVTime nominal=CVDisplayLinkGetNominalOutputVideoRefreshPeriod(link);
                CVDisplayLinkRelease(link);
                if(!(nominal.flags&kCVTimeIsIndefinite)&&nominal.timeScale>0&&nominal.timeValue>0) {
                    double sec=(double)nominal.timeValue/(double)nominal.timeScale;
                    if(sec>0.001&&sec<0.1) {
                        periodNs=(uint64_t)llround(sec*1e9);
                        mhz=(uint32_t)llround(1000.0/sec);
                    }
                }
            }
#pragma clang diagnostic pop
        }
        if(periodNs==0) {
            if(@available(macOS 12.0,*)) {
                NSTimeInterval minInterval=target.minimumRefreshInterval;
                if(minInterval>0.001&&minInterval<0.1) {
                    periodNs=(uint64_t)llround(minInterval*1e9);
                    mhz=(uint32_t)llround(1000.0/minInterval);
                } else if(target.maximumFramesPerSecond>0) {
                    mhz=(uint32_t)target.maximumFramesPerSecond*1000u;
                    periodNs=1000000000000ULL/mhz;
                }
            }
        }
    }
    if(mhz<60000u) {
        if(target) {
            if(@available(macOS 12.0,*)) {
                NSInteger maxFPS=target.maximumFramesPerSecond;
                if(maxFPS>=60&&maxFPS<=240) {
                    mhz=(uint32_t)maxFPS*1000u;
                    periodNs=1000000000000ULL/mhz;
                }
            }
        }
        if(mhz<60000u){mhz=60000u;periodNs=16666667ULL;}
    }
    if(mhz>240000u){mhz=240000u;periodNs=1000000000000ULL/mhz;}
    if(outMHz)*outMHz=mhz;
    return periodNs;
}

static inline uint32_t VIMConfiguredRefreshRateMHz(NSDictionary *configuration, NSScreen *screen) {
    NSString *pref=configuration[@"DisplayRefreshRate"];
    if([pref isKindOfClass:NSString.class]&&![pref isEqual:@"auto"]) {
        NSInteger hz=pref.integerValue;
        if(hz>=24&&hz<=240)return (uint32_t)hz*1000u;
    }
    uint32_t mhz=60000u;
    VIMScreenRefreshPeriodNs(screen,&mhz);
    return mhz;
}
