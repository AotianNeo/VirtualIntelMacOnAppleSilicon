#import <Foundation/Foundation.h>
#import <Cocoa/Cocoa.h>
#import <CoreVideo/CoreVideo.h>
#import "VIMGuestFamilies.h"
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
// bounded to [800x600, maxWidth x maxHeight] while preserving aspect ratio when capped.
static inline NSSize VIMRequestedWindowsGuestPixelSizeWithin(NSSize view, CGFloat factor,
    CGFloat maxWidth, CGFloat maxHeight) {
    if(!isfinite(view.width)||!isfinite(view.height)||view.width<=0||view.height<=0)return NSMakeSize(1280,720);
    if(!isfinite(factor)||factor<=0)factor=1.0;
    if(!isfinite(maxWidth)||maxWidth<800.0)maxWidth=3840.0;
    if(!isfinite(maxHeight)||maxHeight<600.0)maxHeight=2160.0;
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
    if(factor>=3.0)return 300u;
    long pct=llround(factor*4.0)*25L;
    if(pct<100L)pct=100L;
    if(pct>300L)pct=300L;
    return (uint32_t)pct;
}

// Maximum Retina pixel/DPI scale cleanly supported by each Windows guest.
// Derived continuously from VIMWindowsProfiles.h:
// - Pre-WDDM (< 6000: Win2k / XP / Longhorn pre-reset): 1.0x (96 DPI)
// - WDDM 1.0–1.2 (6000..9599: Vista / Win7 / Win8.0): 1.5x (144 DPI / 150%)
// - WDDM 1.3+ HiDPI (>= 9600: Win8.1 / Win10 / Win11+): 2.0x (192 DPI / 200%)
static inline CGFloat VIMWindowsMaxRetinaScaleForGuest(NSString *guest) {
    return (CGFloat)VIMWindowsMaxRetinaScaleForConfiguration(guest, nil);
}
static inline CGFloat VIMWindowsEffectiveRetinaScaleForConfiguration(NSString *guest, NSDictionary *configuration, BOOL retinaEnabled, CGFloat hostBackingScale) {
    if(!retinaEnabled)return 1.0;
    CGFloat backing=(isfinite(hostBackingScale)&&hostBackingScale>1.0)?hostBackingScale:1.0;
    if(backing<=1.0)return 1.0;
    return MIN(backing,(CGFloat)VIMWindowsMaxRetinaScaleForConfiguration(guest,configuration));
}
static inline CGFloat VIMWindowsEffectiveRetinaScale(NSString *guest, BOOL retinaEnabled, CGFloat hostBackingScale) {
    return VIMWindowsEffectiveRetinaScaleForConfiguration(guest,nil,retinaEnabled,hostBackingScale);
}
// Quantize effective Windows scale factor to supported Windows DPI scaling
// presets (100% / 125% / 150% / 200%; LogPixels 96 / 120 / 144 / 192).
// Vista/Win7/Win8.0 cap at 1.5 -> 150% (144); Win8.1/10/11 reach 2.0 -> 200% (192).
static inline uint32_t VIMWindowsScalePercentForBackingScale(CGFloat factor) {
    if(!isfinite(factor)||factor<=1.125)return 100u;
    if(factor<=1.375)return 125u;
    if(factor<=1.75)return 150u;
    return 200u;
}
static inline uint32_t VIMWindowsLogPixelsForScalePercent(uint32_t percent) {
    if(percent>=175u)return 192u;
    if(percent>=138u)return 144u;
    if(percent>=113u)return 120u;
    return 96u;
}
static inline uint32_t VIMWindowsDesiredDPIForConfiguration(NSString *guest, NSDictionary *configuration, BOOL retinaEnabled, CGFloat hostBackingScale) {
    CGFloat effective=VIMWindowsEffectiveRetinaScaleForConfiguration(guest,configuration,retinaEnabled,hostBackingScale);
    return VIMWindowsLogPixelsForScalePercent(VIMWindowsScalePercentForBackingScale(effective));
}
static inline uint32_t VIMWindowsDesiredDPI(NSString *guest, BOOL retinaEnabled, CGFloat hostBackingScale) {
    return VIMWindowsDesiredDPIForConfiguration(guest,nil,retinaEnabled,hostBackingScale);
}
static inline BOOL VIMWindowsRetinaEnabled(NSDictionary *configuration) {
    if(![configuration isKindOfClass:NSDictionary.class])return NO;
    id retinaVal=configuration[@"RetinaEnabled"];
    if([retinaVal isKindOfClass:NSNumber.class])return [retinaVal boolValue];
    id mode=configuration[@"DisplayMode"];
    if([mode isKindOfClass:NSString.class])return ![mode isEqual:@"scaled"];
    return VIMWindowsDefaultRetinaEnabled(configuration[@"Guest"],configuration);
}
static inline BOOL VIMWindowsAutoDisplayScalingEnabled(NSDictionary *configuration) {
    if(![configuration isKindOfClass:NSDictionary.class])return NO;
    id val=configuration[@"AutoDisplayScalingEnabled"];
    if([val isKindOfClass:NSNumber.class])return [val boolValue];
    return VIMWindowsDefaultAutoDisplayScalingEnabled(configuration[@"Guest"],configuration);
}
static inline NSString *VIMWindowsDisplayMode(NSDictionary *configuration) {
    return VIMWindowsRetinaEnabled(configuration)?@"space":@"scaled";
}
static inline CGFloat VIMEffectiveBackingScale(NSWindow *window) {
    NSScreen *screen=window.screen;
    CGFloat scale=screen?window.backingScaleFactor:0;
    if(scale<=0)scale=screen.backingScaleFactor;
    if(scale<=0)scale=NSScreen.mainScreen.backingScaleFactor;
    return scale>0?scale:1.0;
}

// Normalize a window's logical Auto-Fit target size in AppKit points.
// Returns NSZeroSize for non-finite or non-positive sizes.
static inline NSSize VIMNormalizedAutoFitLogicalSize(NSSize size) {
    if(!isfinite(size.width)||!isfinite(size.height)||size.width<=0||size.height<=0)return NSZeroSize;
    CGFloat width=round(MAX(640.0,MIN(8192.0,size.width)));
    CGFloat height=round(MAX(400.0,MIN(8192.0,size.height)));
    return NSMakeSize(width,height);
}
static inline NSSize VIMAutoFitLogicalSizeFromDictionary(NSDictionary *dict) {
    if(![dict isKindOfClass:NSDictionary.class])return NSZeroSize;
    id w=dict[@"Width"],h=dict[@"Height"];
    if(![w isKindOfClass:NSNumber.class]||![h isKindOfClass:NSNumber.class])return NSZeroSize;
    return VIMNormalizedAutoFitLogicalSize(NSMakeSize([w doubleValue],[h doubleValue]));
}
static inline NSDictionary<NSString *, NSNumber *> *VIMAutoFitLogicalSizeDictionary(NSSize size) {
    NSSize normalized=VIMNormalizedAutoFitLogicalSize(size);
    if(normalized.width<=0||normalized.height<=0)return nil;
    return @{@"Width":@((NSInteger)normalized.width),@"Height":@((NSInteger)normalized.height)};
}
// Preserve the latest user-chosen Auto-Fit logical size across refresh-rate
// or Retina/display-mode transitions so transient layout jitter does not snap
// back the guest resolution.
static inline NSSize VIMEffectiveAutoFitLogicalSize(NSSize currentViewSize, NSSize persistedTargetSize,
    BOOL preservingPersistedTarget) {
    NSSize current=VIMNormalizedAutoFitLogicalSize(currentViewSize);
    NSSize persisted=VIMNormalizedAutoFitLogicalSize(persistedTargetSize);
    if(preservingPersistedTarget&&persisted.width>0&&persisted.height>0)return persisted;
    if(current.width>0&&current.height>0)return current;
    return persisted;
}
static inline NSSize VIMAutoFitWindowsGuestPixelSize(NSSize currentViewSize, NSSize persistedTargetSize,
    BOOL preservingPersistedTarget, CGFloat factor) {
    NSSize logical=VIMEffectiveAutoFitLogicalSize(currentViewSize,persistedTargetSize,preservingPersistedTarget);
    return VIMRequestedWindowsGuestPixelSizeWithin(logical,factor,3840.0,2160.0);
}

static inline uint64_t VIMScreenRefreshPeriodNs(NSScreen *screen, uint32_t *outMHz) {
    uint64_t periodNs=0;
    uint32_t mhz=0;
    NSScreen *target=screen?:NSScreen.mainScreen;
    if(target) {
        NSInteger maxFPS=0;
        if(@available(macOS 12.0,*)) {
            maxFPS=target.maximumFramesPerSecond;
            NSTimeInterval minInterval=target.minimumRefreshInterval;
            if(minInterval>0.001&&minInterval<0.1) {
                uint32_t intervalMHz=(uint32_t)llround(1000.0/minInterval);
                if(maxFPS<24||maxFPS>240||llabs((long)(intervalMHz/1000u)-maxFPS)<=1) {
                    periodNs=(uint64_t)llround(minInterval*1e9);
                    mhz=intervalMHz;
                }
            }
            if(mhz==0&&maxFPS>=24&&maxFPS<=240) {
                mhz=(uint32_t)maxFPS*1000u;
                periodNs=1000000000000ULL/mhz;
            }
        }
        NSNumber *screenNumber=target.deviceDescription[@"NSScreenNumber"];
        if([screenNumber isKindOfClass:NSNumber.class]) {
            CGDirectDisplayID displayID=(CGDirectDisplayID)screenNumber.unsignedIntValue;
            CVDisplayLinkRef link=NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            if(displayID!=0&&CVDisplayLinkCreateWithCGDisplay(displayID,&link)==kCVReturnSuccess&&link) {
                CVTime nominal=CVDisplayLinkGetNominalOutputVideoRefreshPeriod(link);
                CVDisplayLinkRelease(link);
                if(!(nominal.flags&kCVTimeIsIndefinite)&&nominal.timeScale>0&&nominal.timeValue>0) {
                    double sec=(double)nominal.timeValue/(double)nominal.timeScale;
                    if(sec>0.001&&sec<0.1) {
                        uint32_t cvMHz=(uint32_t)llround(1000.0/sec);
                        if(mhz==0||(maxFPS>=24&&maxFPS<=240&&llabs((long)(cvMHz/1000u)-maxFPS)<=1)) {
                            periodNs=(uint64_t)llround(sec*1e9);
                            mhz=cvMHz;
                        }
                    }
                }
            }
#pragma clang diagnostic pop
        }
    }
    if(mhz<24000u){mhz=60000u;periodNs=16666667ULL;}
    if(mhz>240000u){mhz=240000u;periodNs=1000000000000ULL/mhz;}
    if(outMHz)*outMHz=mhz;
    return periodNs;
}

static inline NSString *VIMDefaultDisplayRefreshRate(NSDictionary *configuration) {
    if([configuration isKindOfClass:NSDictionary.class]&&VIMIsWindowsGuest(configuration[@"Guest"])) {
        return VIMWindowsDefaultDisplayRefreshRate(configuration[@"Guest"],configuration);
    }
    return @"auto";
}
static inline NSString *VIMDisplayRefreshRatePreference(NSDictionary *configuration) {
    if([configuration isKindOfClass:NSDictionary.class]) {
        NSString *pref=configuration[@"DisplayRefreshRate"];
        if([pref isKindOfClass:NSString.class]&&pref.length)return pref;
    }
    return VIMDefaultDisplayRefreshRate(configuration);
}
static inline uint32_t VIMConfiguredRefreshRateMHz(NSDictionary *configuration, NSScreen *screen) {
    NSString *pref=VIMDisplayRefreshRatePreference(configuration);
    if(![pref isEqual:@"auto"]) {
        NSInteger hz=pref.integerValue;
        if(hz>=24&&hz<=240)return (uint32_t)hz*1000u;
    }
    uint32_t mhz=60000u;
    VIMScreenRefreshPeriodNs(screen,&mhz);
    return mhz;
}
