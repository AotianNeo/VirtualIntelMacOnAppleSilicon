#import "VIMLocalization.h"
#import "VIMGuestFamilies.h"
#import "VIMGuestArtwork.h"
#import "VIMNewMachineWindow.h"
#import "VIMCPUBackend.h"
#import "VIMMachine.h"
#import "VIMLibraryLocation.h"
#import "VIMSession.h"
#import "VIMHostSupport.h"
#import "VIMInstallerWindow.h"
#import "VIMInstallerCatalog.h"
#import "VIMInstallerSource.h"
#import "VIMInstallerAssembly.h"
#import "VIMDownload.h"
#import "VIMWindowsProfiles.h"
#import "VIMWindowsUpdateCatalog.h"
#import "VIMExpressInstallState.h"
#import "VIMAlerts.h"
#import "VIMAutomaticSetup.h"
#import "VIMRecommendedApps.h"
#import "VIMCreationProgressLayout.h"
#import "VIMCreationProgressCopy.h"
#import "VIMOSNaming.h"
#import "VIMPackagePublication.h"
#import "../compat/VIMHostUpdatePolicy.h"
#import "../compat/VIMHostInstallSourcePolicy.h"
#import "../compat/VIMHostInstallTiming.h"
#import "../compat/VIMGuestLocale.h"
#import <CommonCrypto/CommonDigest.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <QuartzCore/QuartzCore.h>
#include <sys/sysctl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

static BOOL ExperimentalModernGuests(void) {
    // A launch-time preference, not a live mutation of an in-progress wizard's
    // item indexes. Both UI layouts remain in the same compiled application.
    static BOOL enabled;static dispatch_once_t once;
    dispatch_once(&once,^{enabled=[NSUserDefaults.standardUserDefaults boolForKey:@"VIMEnableExperimentalModernGuests"];});
    return enabled;
}
static NSArray<NSString *> *CreationGuests(void) {return VIMCreationGuestChoices(ExperimentalModernGuests());}
static NSString *CreationRemainingCopy(NSTimeInterval seconds) {
    if(!isfinite(seconds)||seconds<0)return VIMLocalized(@"creation.estimating-time-remaining", @"Estimating time remaining…");
    if(seconds<60)return VIMLocalized(@"vimnewmachinewindow.less-than-a-minute-remaining", @"Less than a minute remaining");
    NSInteger minutes=MAX(1,(NSInteger)ceil(seconds/60));
    return minutes<60?VIMMinutesRemaining(minutes,YES):VIMHoursRemaining(minutes/60,minutes%60);
}
static NSArray<NSString *> *CreationNames(void) {
    NSMutableArray *names=[NSMutableArray array];for(NSString *guest in CreationGuests())[names addObject:VIMReleaseNameForGuest(guest)];
    return names;
}
static NSDictionary *LibraryDestinationSpace(NSURL *library,NSError **error) {
    NSFileManager *fm=NSFileManager.defaultManager;
    NSURL *root=[VIMLibraryLocation rootURLForLibrary:library];
    NSURL *machines=[VIMLibraryLocation machinesURLForLibrary:library];
    // Prefer the disk's actual destination (Machines may be a symlink or a
    // mount point). A new library may not have a Machines folder yet.
    NSURL *destination=([fm fileExistsAtPath:machines.path]?machines:root).URLByResolvingSymlinksInPath;
    NSDictionary *attributes=[fm attributesOfFileSystemForPath:destination.path error:error];
    if(!attributes)return nil;
    // On APFS, recently freed space frequently becomes purgeable until macOS
    // reclaims it on demand. Honor volumeAvailableCapacityForImportantUsage so
    // clearing space lets the user proceed immediately without waiting.
    NSNumber *important=nil;
    if([destination getResourceValue:&important forKey:NSURLVolumeAvailableCapacityForImportantUsageKey error:nil]&&important) {
        uint64_t freeSize=[attributes[NSFileSystemFreeSize] unsignedLongLongValue];
        if(important.unsignedLongLongValue>freeSize) {
            NSMutableDictionary *merged=[attributes mutableCopy];
            merged[NSFileSystemFreeSize]=important;
            return merged;
        }
    }
    return attributes;
}
static NSInteger DefaultDiskGiB(NSURL *library) {
    static NSMutableDictionary *values,*pending;static dispatch_once_t once;
    dispatch_once(&once,^{values=[NSMutableDictionary new];pending=[NSMutableDictionary new];});
    NSString *key=library.path;
    @synchronized(values) {
        if(values[key])return [values[key] integerValue];
        if(pending[key])return 128;
        pending[key]=@YES;
    }
    // A potentially slow external filesystem query never blocks Continue.
    // Capacity is only a default; Create still checks actual available space.
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{@autoreleasepool {
        NSTimeInterval started=NSProcessInfo.processInfo.systemUptime;
        NSDictionary *space=LibraryDestinationSpace(library,NULL);
        NSInteger size=space&&[space[NSFileSystemFreeSize] unsignedLongLongValue]<(96ULL<<30)?64:128;
        @synchronized(values){values[key]=@(size);[pending removeObjectForKey:key];}
        if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMTraceCreationTiming"])
            NSLog(@"Creation capacity query: %.1f ms",(NSProcessInfo.processInfo.systemUptime-started)*1000);
        dispatch_async(dispatch_get_main_queue(),^{
            [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryCapacityMeasured" object:key];
        });
    }});
    return 128;
}
static NSURL *HostInstallWorker(NSString *guest) {
    NSArray *args=NSProcessInfo.processInfo.arguments;
    NSUInteger worker=[args indexOfObject:@"--host-install-worker"],release=[args indexOfObject:@"--host-install-worker-guest"];
    if(worker!=NSNotFound&&worker+1<args.count&&release!=NSNotFound&&release+1<args.count&&[args[release+1] isEqual:guest]) {
        NSString *path=args[worker+1];
        return path.isAbsolutePath?[NSURL fileURLWithPath:path]:nil;
    }
    NSURL *resources=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"Runtime/HostInstall"];
    NSArray *guests=[NSDictionary dictionaryWithContentsOfURL:[resources URLByAppendingPathComponent:@"SupportedGuests.plist"]][@"Guests"];
    NSURL *program=[resources URLByAppendingPathComponent:@"install-worker"];
    return [guests isKindOfClass:NSArray.class]&&[guests containsObject:guest]?program:nil;
}
static BOOL HostInstallForSelection(NSString *guest,NSURL *installer,NSDictionary *job) {
    if(job[@"Machine"])return NO;
    if([job[@"HostInstall"] boolValue])return YES;
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMUseGuestInstaller"]||!HostInstallWorker(guest))return NO;
    NSString *source=installer.path?:job[@"SourceInstaller"];
    return (VIMIsAssistantGuest(guest)&&[source.pathExtension.lowercaseString isEqual:@"app"])||
        VIMHostInstallUsesESDApp(guest,source)||VIMHostInstallUsesDVD(guest,source)||
        (!installer&&!job[@"SourceInstaller"]&&!job[@"Media"]);
}

// Keep linked alert prose in AppKit's informative-text column, not a separately
// positioned accessory whose inset can differ between alert presentations.
static NSTextField *AlertParagraph(NSView *view,NSString *copy) {
    if([view isKindOfClass:NSTextField.class]&&[((NSTextField *)view).stringValue isEqual:copy])return (NSTextField *)view;
    for(NSView *child in view.subviews){NSTextField *field=AlertParagraph(child,copy);if(field)return field;}
    return nil;
}

// Reserve native field-editor space for the inline reveal button.
@interface VIMPasswordCell : NSTextFieldCell @end
@implementation VIMPasswordCell
- (NSRect)drawingRectForBounds:(NSRect)bounds {NSRect rect=[super drawingRectForBounds:bounds];rect.size.width=MAX(0,rect.size.width-26);return rect;}
@end
@interface VIMSecurePasswordCell : NSSecureTextFieldCell @end
@implementation VIMSecurePasswordCell
- (NSRect)drawingRectForBounds:(NSRect)bounds {NSRect rect=[super drawingRectForBounds:bounds];rect.size.width=MAX(0,rect.size.width-26);return rect;}
@end

@interface NSTextField (VIMGuestPasswordAutofill)
- (void)_setPasswordAutofillEnabled:(BOOL)enabled;
@end

@interface VIMAssistantDropRingView : NSView
@end
@implementation VIMAssistantDropRingView
- (NSView *)hitTest:(NSPoint)point {(void)point;return nil;}
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSRect inset=NSInsetRect(self.bounds,12,12);
    NSBezierPath *ring=[NSBezierPath bezierPathWithRoundedRect:inset xRadius:16 yRadius:16];
    [[NSColor.controlAccentColor colorWithAlphaComponent:0.08] setFill];
    [ring fill];
    CGFloat dash[2]={8,5};
    [ring setLineDash:dash count:2 phase:0];
    ring.lineWidth=2.5;
    [NSColor.controlAccentColor setStroke];
    [ring stroke];
}
@end

static BOOL VIMIsWindowsImageURL(NSURL *URL) {
    if(!URL.isFileURL)return NO;
    NSString *ext=URL.pathExtension.lowercaseString;
    if(![@[@"iso",@"img",@"wim",@"esd"] containsObject:ext])return NO;
    BOOL isDir=NO;
    return [NSFileManager.defaultManager fileExistsAtPath:URL.path isDirectory:&isDir]&&!isDir;
}

static NSArray<UTType *> *WindowsInstallTypes(void) {
    NSMutableArray<UTType *> *types=[NSMutableArray arrayWithObject:UTTypeDiskImage];
    for(NSString *ext in @[@"iso",@"img",@"wim",@"esd"]) {
        UTType *type=[UTType typeWithFilenameExtension:ext];
        if(type)[types addObject:type];
    }
    return types;
}

static NSString *VIMCleanDetectedWindowsName(NSString *rawName,int major,int minor,int arch) {
    NSString *s=[rawName stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]?:@"";
    for(NSString *suffix in @[@" (Volume License)",@" (Retail)",@" (OEM)",@" (VL)"]) {
        if([s hasSuffix:suffix])s=[[s substringToIndex:s.length-suffix.length] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    }
    if(s.length)return s;
    if(major==5&&minor==0)return @"Windows 2000";
    if(major==5&&minor==1)return @"Windows XP";
    if(major==5&&minor==2)return arch==9?@"Windows XP x64":@"Windows Server 2003";
    if(major==6&&minor==0)return @"Windows Vista";
    if(major==6&&minor==1)return @"Windows 7";
    if(major==6&&(minor==2||minor==3))return @"Windows 8";
    return @"Windows";
}
// Nonstandard discs sometimes lack readable edition metadata. Use the file
// name only to suggest a guest in the editable ISO-boot configuration.
static NSString *VIMWindowsGuestHint(NSURL *url) {
    NSString *name=[url.lastPathComponent.lowercaseString stringByReplacingOccurrencesOfString:@"windows" withString:@"win"];
    name=[name stringByReplacingOccurrencesOfString:@" " withString:@""];
    for(NSString *token in @[@"2000",@"win2k",@"w2k",@"2003",@"xp"])
        if([name containsString:token])return @"winxp";
    if([name containsString:@"vista"])return @"vista";
    if([name containsString:@"win7"])return @"win7";
    if([name containsString:@"win8.1"]||[name containsString:@"win81"])return @"win81";
    if([name containsString:@"win8"])return @"win8";
    for(NSString *token in @[@"server",@"2019",@"2022",@"2025"])
        if([name containsString:token])return @"win2022";
    if([name containsString:@"win11"])return @"win11";
    return @"win10";
}

static BOOL VIMIsDeploymentImage(NSURL *url) {
    return [@[@"wim",@"esd"] containsObject:url.pathExtension.lowercaseString];
}

// Only advertise direct deployment for an index the installed vim-deploy
// actually understands. In particular, dual-architecture ISOs can contain
// multiple install.wim files with the same numeric image index.
static NSArray<NSDictionary *> *VIMDeployEditions(NSURL *helper,NSURL *media) {
    if(![NSFileManager.defaultManager isExecutableFileAtPath:helper.path])return @[];
    NSTask *task=[NSTask new];
    task.executableURL=helper;
    task.arguments=@[@"--list",media.path];
    NSPipe *pipe=[NSPipe pipe];
    task.standardOutput=pipe;
    task.standardError=NSFileHandle.fileHandleWithNullDevice;
    if(![task launchAndReturnError:nil])return @[];
    NSData *data=[pipe.fileHandleForReading readDataToEndOfFile];
    [task waitUntilExit];
    if(task.terminationStatus!=0||!data.length)return @[];
    NSString *text=[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    NSMutableArray *editions=[NSMutableArray array];
    for(NSString *line in [text componentsSeparatedByString:@"\n"]) {
        NSArray<NSString *> *fields=[line componentsSeparatedByString:@"\t"];
        if(fields.count!=6||fields[0].integerValue<1||![@[@"0",@"9"] containsObject:fields[1]]||
           ![@[@"5",@"6",@"10"] containsObject:fields[2]])continue;
        VIMWindowsNTVersion version={fields[2].integerValue,fields[3].integerValue,fields[4].integerValue,0};
        if(version.major==5&&VIMIsDeploymentImage(media))continue;
        NSString *name=fields[5].length?fields[5]:@"Windows";
        [editions addObject:@{
            @"Index":@(fields[0].integerValue),@"Arch":fields[1].integerValue==9?@"x64":@"x86",
            @"Major":@(version.major),@"Minor":@(version.minor),@"Build":@(version.build),
            @"Guest":VIMWindowsGuestForNTVersion(version),@"GuestVersion":VIMWindowsVersionString(version),
            @"Name":name,@"IsServer":@([name localizedCaseInsensitiveContainsString:@"Server"]),
            @"Language":@"", @"DirectSupported":@(version.major!=5),
        }];
    }
    return editions;
}

static NSDictionary *VIMInspectWindowsMedia(NSURL *helper,NSURL *media) {
    BOOL standalone=VIMIsDeploymentImage(media);
    NSDictionary *iso=standalone?nil:VIMWindowsInspectISOAtURL(media);
    NSArray<NSDictionary *> *deploy=VIMDeployEditions(helper,media);
    BOOL detected=[iso[@"Supported"] boolValue];
    NSArray<NSDictionary *> *source=detected?iso[@"Editions"]:deploy;
    if(!source.count)return iso?:@{};
    NSMutableArray *editions=[NSMutableArray array];
    for(NSDictionary *raw in source) {
        NSMutableDictionary *edition=[raw mutableCopy];
        if([edition[@"Major"] integerValue]==10&&[edition[@"IsServer"] boolValue])
            edition[@"Guest"]=@"win2022";
        // Windows 2000 media uses the same PIIX3/IDE path as XP.
        if([edition[@"Guest"] isEqual:@"win2k"]&&![CreationGuests() containsObject:@"win2k"])
            edition[@"Guest"]=@"winxp";
        for(NSDictionary *candidate in deploy) {
            if([candidate[@"Index"] isEqual:edition[@"Index"]]&&
               [candidate[@"Arch"] isEqual:edition[@"Arch"]]&&
               [candidate[@"Build"] isEqual:edition[@"Build"]]) {
                edition[@"DirectSupported"]=candidate[@"DirectSupported"];
                break;
            }
        }
        [editions addObject:edition];
    }
    NSUInteger index=[iso[@"DefaultEditionIndex"] unsignedIntegerValue];
    if(index>=editions.count)index=0;
    NSDictionary *chosen=editions[index];
    NSMutableDictionary *info=[iso mutableCopy]?:[NSMutableDictionary dictionary];
    info[@"Supported"]=@YES;
    info[@"ExpressSupported"]=@(detected&&!standalone);
    info[@"Editions"]=editions;
    info[@"DefaultEditionIndex"]=@(index);
    info[@"Guest"]=chosen[@"Guest"];
    return info;
}

@interface VIMAssistantPage : NSVisualEffectView <NSDraggingDestination>
@property(copy, nullable) void (^onDropISO)(NSURL *isoURL);
@property(copy, nullable) void (^onDragHighlightChanged)(BOOL highlighted);
@property BOOL suppressesPageDropRing;
@property(nonatomic) BOOL dropHighlight;
@property(nonatomic, strong) VIMAssistantDropRingView *dropRingView;
@end
@implementation VIMAssistantPage
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])) {
        self.material=NSVisualEffectMaterialSidebar;
        self.blendingMode=NSVisualEffectBlendingModeBehindWindow;
        self.state=NSVisualEffectStateFollowsWindowActiveState;
        [self registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
        self.dropRingView=[[VIMAssistantDropRingView alloc] initWithFrame:self.bounds];
        self.dropRingView.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;
        self.dropRingView.hidden=YES;
        [self addSubview:self.dropRingView];
    }
    return self;
}
- (void)setDropHighlight:(BOOL)dropHighlight {
    _dropHighlight=dropHighlight;
    BOOL showRing=dropHighlight&&!self.suppressesPageDropRing;
    self.dropRingView.hidden=!showRing;
    if(showRing) {
        self.dropRingView.frame=self.bounds;
        [self addSubview:self.dropRingView positioned:NSWindowAbove relativeTo:nil];
        self.dropRingView.needsDisplay=YES;
    }
}
- (nullable NSURL *)droppedISOURLFromDraggingInfo:(id<NSDraggingInfo>)sender {
    if(!self.onDropISO)return nil;
    NSArray<NSURL *> *urls=[sender.draggingPasteboard readObjectsForClasses:@[NSURL.class]
        options:@{NSPasteboardURLReadingFileURLsOnlyKey:@YES}];
    for(NSURL *url in urls) {
        if(VIMIsWindowsImageURL(url))return url;
    }
    return nil;
}
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    BOOL ok=[self droppedISOURLFromDraggingInfo:sender]!=nil;
    self.dropHighlight=ok;
    if(self.onDragHighlightChanged)self.onDragHighlightChanged(ok);
    return ok?NSDragOperationCopy:NSDragOperationNone;
}
- (void)draggingExited:(id<NSDraggingInfo>)sender {
    (void)sender;
    if(self.dropHighlight){
        self.dropHighlight=NO;
        if(self.onDragHighlightChanged)self.onDragHighlightChanged(NO);
    }
}
- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    NSURL *url=[self droppedISOURLFromDraggingInfo:sender];
    self.dropHighlight=NO;
    if(self.onDragHighlightChanged)self.onDragHighlightChanged(NO);
    if(!url||!self.onDropISO)return NO;
    self.onDropISO(url);
    return YES;
}
@end

@interface VIMFrostedCardView : NSView
@property(nonatomic) CGFloat cornerRadius;
@end
@implementation VIMFrostedCardView
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])) {
        _cornerRadius=16.0;
        self.wantsLayer=YES;
        self.layer.cornerRadius=_cornerRadius;
        self.layer.cornerCurve=kCACornerCurveContinuous;
        self.layer.borderWidth=0.0;
        self.layer.masksToBounds=YES;
        [self updateCardAppearance];
    }
    return self;
}
- (void)setCornerRadius:(CGFloat)cornerRadius {
    _cornerRadius=cornerRadius;
    self.layer.cornerRadius=cornerRadius;
}
- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    [self updateCardAppearance];
}
- (void)updateCardAppearance {
    BOOL dark=[[self.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua,NSAppearanceNameDarkAqua]] isEqual:NSAppearanceNameDarkAqua];
    [self.effectiveAppearance performAsCurrentDrawingAppearance:^{
        NSColor *fill=dark
            ?[NSColor.whiteColor colorWithAlphaComponent:0.065]
            :[NSColor.whiteColor colorWithAlphaComponent:0.52];
        self.layer.backgroundColor=fill.CGColor;
        self.layer.borderWidth=0.0;
    }];
}
@end

@interface VIMWindowsEraShowcaseButton : NSButton
@property(nonatomic, strong, nullable) NSImage *eraIcon;
@property(nonatomic, copy) NSString *eraTitle;
@property(nonatomic, copy, nullable) NSString *eraTag;
@property(nonatomic) BOOL mutedEra;
@property(nonatomic) BOOL hovered;
@property(nonatomic, strong, nullable) NSTrackingArea *hoverTracking;
@end
@implementation VIMWindowsEraShowcaseButton
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])) {
        self.bordered=NO;
        self.buttonType=NSButtonTypeMomentaryChange;
        self.focusRingType=NSFocusRingTypeNone;
        self.wantsLayer=YES;
        self.layer.cornerRadius=13.0;
        self.layer.cornerCurve=kCACornerCurveContinuous;
        self.layer.borderWidth=0.0;
        self.layer.masksToBounds=YES;
    }
    return self;
}
- (BOOL)isFlipped {return YES;}
- (BOOL)allowsVibrancy {return NO;}
- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if(self.hoverTracking)[self removeTrackingArea:self.hoverTracking];
    self.hoverTracking=[[NSTrackingArea alloc] initWithRect:self.bounds
        options:NSTrackingMouseEnteredAndExited|NSTrackingActiveInKeyWindow|NSTrackingInVisibleRect
        owner:self userInfo:nil];
    [self addTrackingArea:self.hoverTracking];
}
- (void)mouseEntered:(NSEvent *)event {(void)event;self.hovered=YES;self.needsDisplay=YES;}
- (void)mouseExited:(NSEvent *)event {(void)event;if(self.hovered){self.hovered=NO;self.needsDisplay=YES;}}
- (void)viewDidChangeEffectiveAppearance {[super viewDidChangeEffectiveAppearance];self.needsDisplay=YES;}
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    BOOL dark=[[self.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua,NSAppearanceNameDarkAqua]] isEqual:NSAppearanceNameDarkAqua];
    NSColor *fill=dark
        ?[NSColor.whiteColor colorWithAlphaComponent:self.hovered?0.12:0.065]
        :[NSColor.whiteColor colorWithAlphaComponent:self.hovered?0.74:0.52];
    [fill setFill];
    NSRectFillUsingOperation(self.bounds,NSCompositingOperationSourceOver);
    if(self.eraTag.length) {
        NSDictionary *tagAttrs=@{
            NSFontAttributeName:[NSFont systemFontOfSize:9.0 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName:NSColor.secondaryLabelColor,
        };
        NSSize ts=[self.eraTag sizeWithAttributes:tagAttrs];
        CGFloat pw=ceil(ts.width)+8.0,ph=14.0;
        NSRect pr=NSMakeRect(NSWidth(self.bounds)-pw-6.0,6.0,pw,ph);
        NSBezierPath *pill=[NSBezierPath bezierPathWithRoundedRect:pr xRadius:ph/2 yRadius:ph/2];
        [[NSColor.secondaryLabelColor colorWithAlphaComponent:0.13] setFill];
        [pill fill];
        [self.eraTag drawInRect:NSMakeRect(NSMinX(pr)+4.0,NSMinY(pr)+(ph-ceil(ts.height))/2,ceil(ts.width),ceil(ts.height)) withAttributes:tagAttrs];
    }

    if(self.eraIcon&&self.eraIcon.size.width>0&&self.eraIcon.size.height>0) {
        CGFloat maxSide=32.0;
        CGFloat scale=MIN(maxSide/self.eraIcon.size.width,maxSide/self.eraIcon.size.height);
        NSSize sz=NSMakeSize(round(self.eraIcon.size.width*scale),round(self.eraIcon.size.height*scale));
        NSRect r=NSMakeRect(round((NSWidth(self.bounds)-sz.width)*0.5),
                            11.0+round((maxSide-sz.height)*0.5),
                            sz.width,sz.height);
        [self.eraIcon drawInRect:r fromRect:NSZeroRect operation:NSCompositingOperationSourceOver
                        fraction:self.mutedEra?0.85:1.0 respectFlipped:YES
                           hints:@{NSImageHintInterpolation:@(NSImageInterpolationHigh)}];
    }

    if(self.eraTitle.length) {
        NSMutableParagraphStyle *center=[NSMutableParagraphStyle new];
        center.alignment=NSTextAlignmentCenter;
        center.lineBreakMode=NSLineBreakByTruncatingTail;
        NSDictionary *attrs=@{
            NSFontAttributeName:[NSFont systemFontOfSize:11.0 weight:self.mutedEra?NSFontWeightRegular:NSFontWeightMedium],
            NSForegroundColorAttributeName:self.mutedEra?NSColor.secondaryLabelColor:NSColor.labelColor,
            NSParagraphStyleAttributeName:center,
        };
        [self.eraTitle drawInRect:NSMakeRect(3.0,49.0,NSWidth(self.bounds)-6.0,16.0) withAttributes:attrs];
    }
}
@end

static NSTextField *AssistantText(NSString *text, CGFloat size, NSFontWeight weight) {
    NSTextField *field=[NSTextField wrappingLabelWithString:text];
    field.font=[NSFont systemFontOfSize:size weight:weight];field.textColor=NSColor.labelColor;
    field.selectable=NO;
    return field;
}
static void AddAssistantView(NSView *parent,NSView *view) {
    view.translatesAutoresizingMaskIntoConstraints=NO;[parent addSubview:view];
}

@interface VIMWindowsISODropZoneView : NSView
@property(copy, nullable) void (^onChooseISO)(void);
@property(nonatomic) BOOL dropHighlight;
@property(nonatomic) BOOL hovered;
@property(nonatomic) BOOL inspecting;
@property(nonatomic, strong) NSImageView *discIcon;
@property(nonatomic, strong) NSProgressIndicator *spinner;
@property(nonatomic, strong) NSTextField *promptLabel;
@property(nonatomic, strong) NSButton *chooseButton;
@property(nonatomic, strong, nullable) NSTrackingArea *hoverTracking;
- (void)setInspecting:(BOOL)inspecting filename:(nullable NSString *)filename;
@end

@implementation VIMWindowsISODropZoneView
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])) {
        self.wantsLayer=YES;
        self.layer.cornerRadius=18.0;
        self.layer.cornerCurve=kCACornerCurveContinuous;
        self.layer.masksToBounds=YES;
        NSImage *disc=[NSImage imageWithSystemSymbolName:@"opticaldisc" accessibilityDescription:nil];
        if(@available(macOS 12.0,*)) {
            disc=[disc imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:38 weight:NSFontWeightLight]]?:disc;
        }
        self.discIcon=[NSImageView imageViewWithImage:disc];
        self.discIcon.contentTintColor=NSColor.secondaryLabelColor;
        [self.discIcon.widthAnchor constraintEqualToConstant:46].active=YES;
        [self.discIcon.heightAnchor constraintEqualToConstant:46].active=YES;

        self.spinner=[NSProgressIndicator new];
        self.spinner.style=NSProgressIndicatorStyleSpinning;
        self.spinner.controlSize=NSControlSizeRegular;
        self.spinner.indeterminate=YES;
        self.spinner.displayedWhenStopped=NO;
        self.spinner.hidden=YES;

        NSView *iconSlot=[NSView new];
        [iconSlot.widthAnchor constraintEqualToConstant:46].active=YES;
        [iconSlot.heightAnchor constraintEqualToConstant:46].active=YES;
        AddAssistantView(iconSlot,self.discIcon);
        AddAssistantView(iconSlot,self.spinner);
        [NSLayoutConstraint activateConstraints:@[
            [self.discIcon.centerXAnchor constraintEqualToAnchor:iconSlot.centerXAnchor],
            [self.discIcon.centerYAnchor constraintEqualToAnchor:iconSlot.centerYAnchor],
            [self.spinner.centerXAnchor constraintEqualToAnchor:iconSlot.centerXAnchor],
            [self.spinner.centerYAnchor constraintEqualToAnchor:iconSlot.centerYAnchor],
        ]];

        self.promptLabel=AssistantText(VIMLocalized(@"windows.drop.title", @"Drop Windows ISO, WIM, or ESD Here"),16.5,NSFontWeightSemibold);
        self.promptLabel.alignment=NSTextAlignmentCenter;

        self.chooseButton=[NSButton buttonWithTitle:VIMLocalized(@"windows.install.choose", @"Choose Windows Image…") target:self action:@selector(chooseClicked:)];
        self.chooseButton.font=[NSFont systemFontOfSize:14 weight:NSFontWeightMedium];
        self.chooseButton.bezelStyle=NSBezelStylePush;
        self.chooseButton.controlSize=NSControlSizeLarge;
        self.chooseButton.bezelColor=NSColor.controlAccentColor;
        if(@available(macOS 26.0,*)) {
            self.chooseButton.borderShape=NSControlBorderShapeCapsule;
            self.chooseButton.tintProminence=NSTintProminencePrimary;
        }
        [self.chooseButton.widthAnchor constraintGreaterThanOrEqualToConstant:176].active=YES;
        [self.chooseButton.heightAnchor constraintGreaterThanOrEqualToConstant:36].active=YES;

        NSStackView *stack=[NSStackView stackViewWithViews:@[iconSlot,self.promptLabel,self.chooseButton]];
        stack.orientation=NSUserInterfaceLayoutOrientationVertical;
        stack.alignment=NSLayoutAttributeCenterX;
        stack.spacing=10;
        [stack setCustomSpacing:16 afterView:self.promptLabel];
        AddAssistantView(self,stack);
        [NSLayoutConstraint activateConstraints:@[
            [stack.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [stack.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [stack.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.leadingAnchor constant:28],
            [stack.trailingAnchor constraintLessThanOrEqualToAnchor:self.trailingAnchor constant:-28],
        ]];
    }
    return self;
}
- (void)chooseClicked:(id)sender {
    (void)sender;
    if(!self.inspecting&&self.onChooseISO)self.onChooseISO();
}
- (void)mouseDown:(NSEvent *)event {
    (void)event;
    if(!self.inspecting&&self.onChooseISO)self.onChooseISO();
}
- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if(self.hoverTracking)[self removeTrackingArea:self.hoverTracking];
    self.hoverTracking=[[NSTrackingArea alloc] initWithRect:self.bounds
        options:NSTrackingMouseEnteredAndExited|NSTrackingActiveInKeyWindow|NSTrackingInVisibleRect
        owner:self userInfo:nil];
    [self addTrackingArea:self.hoverTracking];
}
- (void)mouseEntered:(NSEvent *)event {(void)event;self.hovered=YES;self.needsDisplay=YES;}
- (void)mouseExited:(NSEvent *)event {(void)event;if(self.hovered){self.hovered=NO;self.needsDisplay=YES;}}
- (void)setDropHighlight:(BOOL)dropHighlight {
    if(_dropHighlight==dropHighlight)return;
    _dropHighlight=dropHighlight;
    if(!self.inspecting) {
        self.promptLabel.stringValue=dropHighlight
            ?VIMLocalized(@"windows.install.use", @"Use Image")
            :VIMLocalized(@"windows.drop.title", @"Drop Windows ISO, WIM, or ESD Here");
        self.discIcon.contentTintColor=dropHighlight?NSColor.controlAccentColor:NSColor.secondaryLabelColor;
    }
    self.needsDisplay=YES;
}
- (void)setInspecting:(BOOL)inspecting filename:(nullable NSString *)filename {
    _inspecting=inspecting;
    self.discIcon.hidden=inspecting;
    self.spinner.hidden=!inspecting;
    if(inspecting)[self.spinner startAnimation:nil];
    else [self.spinner stopAnimation:nil];
    self.chooseButton.enabled=!inspecting;
    if(inspecting) {
        self.promptLabel.stringValue=filename.length
            ?[NSString stringWithFormat:VIMLocalized(@"creation.iso-inspecting", @"Inspecting %@…"),filename]
            :VIMLocalized(@"windows.drop.inspecting", @"Inspecting Windows image…");
    } else {
        self.promptLabel.stringValue=self.dropHighlight
            ?VIMLocalized(@"windows.install.use", @"Use Image")
            :VIMLocalized(@"windows.drop.title", @"Drop Windows ISO, WIM, or ESD Here");
    }
    self.discIcon.contentTintColor=self.dropHighlight?NSColor.controlAccentColor:NSColor.secondaryLabelColor;
    self.needsDisplay=YES;
}
- (void)viewDidChangeEffectiveAppearance {[super viewDidChangeEffectiveAppearance];self.needsDisplay=YES;}
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    BOOL dark=[[self.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua,NSAppearanceNameDarkAqua]] isEqual:NSAppearanceNameDarkAqua];
    NSRect inset=NSInsetRect(self.bounds,1.5,1.5);
    NSBezierPath *card=[NSBezierPath bezierPathWithRoundedRect:inset xRadius:18 yRadius:18];
    NSColor *fill=self.dropHighlight
        ?[NSColor.controlAccentColor colorWithAlphaComponent:dark?0.16:0.10]
        :(dark
            ?[NSColor.whiteColor colorWithAlphaComponent:self.hovered?0.10:0.05]
            :[NSColor.whiteColor colorWithAlphaComponent:self.hovered?0.58:0.38]);
    [fill setFill];
    [card fill];
    NSColor *stroke=self.dropHighlight
        ?NSColor.controlAccentColor
        :(dark
            ?[NSColor.whiteColor colorWithAlphaComponent:self.hovered?0.26:0.16]
            :[NSColor.blackColor colorWithAlphaComponent:self.hovered?0.24:0.15]);
    [stroke setStroke];
    card.lineWidth=self.dropHighlight?2.25:1.25;
    CGFloat dash[2]={7,5};
    [card setLineDash:dash count:2 phase:0];
    [card stroke];
}
@end

// A single native paragraph, with inline attachments and links, not button rows.
// Keep assistant prose non-selectable while preserving link hit testing.
@interface VIMRecommendationParagraph : NSTextView
@property(copy) void (^openLink)(NSURL *);
@end
@implementation VIMRecommendationParagraph
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame]))
        self.linkTextAttributes=@{NSForegroundColorAttributeName:NSColor.linkColor,NSUnderlineStyleAttributeName:@0};
    return self;
}
- (void)mouseDown:(NSEvent *)event {
    NSPoint point=[self convertPoint:event.locationInWindow fromView:nil];
    point.x-=self.textContainerOrigin.x;point.y-=self.textContainerOrigin.y;
    CGFloat fraction=0;
    NSUInteger index=[self.layoutManager characterIndexForPoint:point inTextContainer:self.textContainer fractionOfDistanceBetweenInsertionPoints:&fraction];
    if(index>=self.textStorage.length)return;
    NSRange range;id link=[self.textStorage attribute:NSLinkAttributeName atIndex:index effectiveRange:&range];
    if(!link)return;
    NSRange glyphs=[self.layoutManager glyphRangeForCharacterRange:range actualCharacterRange:NULL];
    if(!NSPointInRect(point,[self.layoutManager boundingRectForGlyphRange:glyphs inTextContainer:self.textContainer]))return;
    NSURL *URL=[link isKindOfClass:NSURL.class]?link:[NSURL URLWithString:link];
    if(self.openLink)self.openLink(URL);else [NSWorkspace.sharedWorkspace openURL:URL];
}
@end

static NSURL *InstallerDownloadDirectory(NSURL *source,NSString *library) {
    NSData *identity=[source.absoluteString dataUsingEncoding:NSUTF8StringEncoding];unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(identity.bytes,(CC_LONG)identity.length,digest);NSMutableString *key=[NSMutableString string];
    for(unsigned i=0;i<sizeof(digest);i++)[key appendFormat:@"%02x",digest[i]];
    return [[VIMLibraryLocation downloadsURLForMachines:[NSURL fileURLWithPath:library]] URLByAppendingPathComponent:key];
}
@interface VIMCardInfoButton : NSButton
@property BOOL hovered;
@property NSTrackingArea *hoverTracking;
@end
@implementation VIMCardInfoButton
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])) {
        self.bordered=NO;
        self.buttonType=NSButtonTypeMomentaryChange;
        self.imagePosition=NSImageOnly;
        self.focusRingType=NSFocusRingTypeNone;
        NSImage *img=[NSImage imageWithSystemSymbolName:@"info.circle" accessibilityDescription:nil];
        if(@available(macOS 12.0,*)) {
            img=[img imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:13 weight:NSFontWeightRegular]];
        }
        self.image=img;
        self.contentTintColor=NSColor.tertiaryLabelColor;
    }
    return self;
}
- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if(self.hoverTracking)[self removeTrackingArea:self.hoverTracking];
    self.hoverTracking=[[NSTrackingArea alloc] initWithRect:self.bounds
        options:NSTrackingMouseEnteredAndExited|NSTrackingActiveInKeyWindow|NSTrackingInVisibleRect
        owner:self userInfo:nil];
    [self addTrackingArea:self.hoverTracking];
}
- (void)mouseEntered:(NSEvent *)event {
    (void)event;
    self.hovered=YES;
    self.contentTintColor=NSColor.labelColor;
}
- (void)mouseExited:(NSEvent *)event {
    (void)event;
    self.hovered=NO;
    self.contentTintColor=NSColor.tertiaryLabelColor;
}
@end

// The whole row is one accessible button, not nested labels that swallow clicks.
@interface VIMSystemOption : NSButton
@property NSImage *roundel;
@property BOOL recommendation;
@property BOOL cardStyle;
@property BOOL optionDisabled;
@property BOOL badgeMuted;
@property(copy) NSString *subtitle;
@property(copy) NSString *badge;
@property BOOL hovered;
@property NSTrackingArea *hoverTracking;
@property NSUInteger columns;
@property SEL doubleAction;
@property VIMCardInfoButton *infoButton;
@end
@implementation VIMSystemOption
- (void)setState:(NSControlStateValue)state {[super setState:state];self.needsDisplay=YES;}
- (BOOL)acceptsFirstMouse:(NSEvent *)event {return YES;}
- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if(self.hoverTracking)[self removeTrackingArea:self.hoverTracking];
    if(!self.cardStyle)return;
    self.hoverTracking=[[NSTrackingArea alloc] initWithRect:self.bounds
        options:NSTrackingMouseEnteredAndExited|NSTrackingActiveInKeyWindow|NSTrackingInVisibleRect
        owner:self userInfo:nil];
    [self addTrackingArea:self.hoverTracking];
}
- (void)mouseEntered:(NSEvent *)event {
    (void)event;
    if(self.optionDisabled)return;
    self.hovered=YES;self.needsDisplay=YES;
}
- (void)mouseExited:(NSEvent *)event {
    (void)event;
    if(self.hovered){self.hovered=NO;self.needsDisplay=YES;}
}
- (void)performClick:(id)sender {
    if(!self.enabled||self.optionDisabled)return;
    [self.window makeFirstResponder:self];[self sendAction:self.action to:self.target];
}
- (void)mouseDown:(NSEvent *)event {
    if(self.optionDisabled) {
        if(event.clickCount==1&&self.infoButton)[self.infoButton performClick:nil];
        return;
    }
    // NSRadioButtonCell tracks only its own image/title hit regions, which do
    // not match our custom full-width row. Selection is immediate everywhere.
    [self performClick:nil];
    if(event.clickCount==2&&self.enabled&&self.doubleAction)
        [NSApp sendAction:self.doubleAction to:self.target from:self];
}
- (BOOL)accessibilityPerformPress {
    if(!self.enabled||self.optionDisabled)return NO;
    [self performClick:nil];return YES;
}
- (void)drawRect:(NSRect)dirtyRect {
    if(self.cardStyle) {
        BOOL disabled=self.optionDisabled;
        BOOL selected=!disabled&&self.state==NSControlStateValueOn;
        BOOL compact=NSHeight(self.bounds)<=140.0;
        NSBezierPath *card=[NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds,1.5,1.5) xRadius:compact?13:16 yRadius:compact?13:16];
        NSColor *fillColor=disabled
            ?[NSColor.controlBackgroundColor colorWithAlphaComponent:.42]
            :(selected?[NSColor.controlAccentColor colorWithAlphaComponent:.12]
                :[NSColor.controlBackgroundColor colorWithAlphaComponent:self.hovered?.96:.72]);
        [fillColor setFill];
        [card fill];
        NSColor *strokeColor=disabled
            ?[NSColor.separatorColor colorWithAlphaComponent:.35]
            :(selected?NSColor.controlAccentColor
                :[NSColor.separatorColor colorWithAlphaComponent:self.hovered?.85:.55]);
        [strokeColor setStroke];
        card.lineWidth=selected?2.0:1.0;
        [card stroke];

        if(self.badge.length) {
            NSColor *badgeTextColor=(disabled||self.badgeMuted)?NSColor.secondaryLabelColor:NSColor.controlAccentColor;
            NSColor *badgeFillColor=(disabled||self.badgeMuted)
                ?[NSColor.secondaryLabelColor colorWithAlphaComponent:.14]
                :[NSColor.controlAccentColor colorWithAlphaComponent:.15];
            NSDictionary *badgeAttrs=@{
                NSFontAttributeName:[NSFont systemFontOfSize:compact?9.5:11 weight:NSFontWeightSemibold],
                NSForegroundColorAttributeName:badgeTextColor};
            NSSize textSize=[self.badge sizeWithAttributes:badgeAttrs];
            CGFloat pillW=ceil(textSize.width)+(compact?12:16),pillH=compact?17:20;
            NSRect pillRect=NSMakeRect(NSWidth(self.bounds)-pillW-(compact?8:14),compact?8:14,pillW,pillH);
            NSBezierPath *pill=[NSBezierPath bezierPathWithRoundedRect:pillRect xRadius:pillH/2 yRadius:pillH/2];
            [badgeFillColor setFill];
            [pill fill];
            [self.badge drawInRect:NSMakeRect(NSMinX(pillRect)+(compact?6:8),NSMinY(pillRect)+(pillH-ceil(textSize.height))/2,ceil(textSize.width),ceil(textSize.height))
                    withAttributes:badgeAttrs];
        }

        if(self.roundel&&self.roundel.size.width>0&&self.roundel.size.height>0) {
            CGFloat maxSide=compact?42.0:64.0;
            CGFloat topY=compact?27.0:26.0;
            CGFloat scale=MIN(maxSide/self.roundel.size.width,maxSide/self.roundel.size.height);
            NSSize iconSize=NSMakeSize(round(self.roundel.size.width*scale),round(self.roundel.size.height*scale));
            NSRect iconRect=NSMakeRect(round((NSWidth(self.bounds)-iconSize.width)/2),
                                       topY+round((maxSide-iconSize.height)/2),
                                       iconSize.width,iconSize.height);
            [self.roundel drawInRect:iconRect fromRect:NSZeroRect operation:NSCompositingOperationSourceOver
                            fraction:disabled?.35:1.0 respectFlipped:YES hints:@{NSImageHintInterpolation:@(NSImageInterpolationHigh)}];
        }

        NSMutableParagraphStyle *center=[NSMutableParagraphStyle new];
        center.alignment=NSTextAlignmentCenter;
        NSDictionary *titleAttrs=@{
            NSFontAttributeName:[NSFont systemFontOfSize:compact?14:17 weight:NSFontWeightSemibold],
            NSForegroundColorAttributeName:disabled?NSColor.tertiaryLabelColor:NSColor.labelColor,
            NSParagraphStyleAttributeName:center};
        [self.title drawInRect:NSMakeRect(10,compact?77:104,NSWidth(self.bounds)-20,compact?20:24) withAttributes:titleAttrs];

        if(!compact&&self.subtitle.length) {
            NSMutableParagraphStyle *subPara=[NSMutableParagraphStyle new];
            subPara.alignment=NSTextAlignmentCenter;
            subPara.lineSpacing=2.5;
            NSDictionary *subAttrs=@{
                NSFontAttributeName:[NSFont systemFontOfSize:12 weight:NSFontWeightRegular],
                NSForegroundColorAttributeName:NSColor.secondaryLabelColor,
                NSParagraphStyleAttributeName:subPara};
            [self.subtitle drawInRect:NSMakeRect(10,132,NSWidth(self.bounds)-20,42) withAttributes:subAttrs];
        }
        return;
    }
    NSRect icon=NSMakeRect(10,(NSHeight(self.bounds)-36)/2,36,36);
    if(self.state==NSControlStateValueOn) {
        NSBezierPath *ring=[NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds,1,1) xRadius:12 yRadius:12];
        [[NSColor.controlAccentColor colorWithAlphaComponent:.14] setFill];[ring fill];
        [NSColor.controlAccentColor setStroke];ring.lineWidth=2;[ring stroke];
    }
    [self.roundel drawInRect:icon fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1 respectFlipped:YES hints:nil];
    [self.title drawInRect:NSMakeRect(56,(NSHeight(self.bounds)-20)/2,NSWidth(self.bounds)-68,20)
        withAttributes:@{NSFontAttributeName:[NSFont systemFontOfSize:15 weight:NSFontWeightRegular],NSForegroundColorAttributeName:NSColor.labelColor}];
}
- (BOOL)isFlipped {return YES;}
- (BOOL)allowsVibrancy {return NO;}
- (void)keyDown:(NSEvent *)event {
    if(event.keyCode>=123&&event.keyCode<=126) {
        NSArray<VIMSystemOption *> *options=[self.target valueForKey:@"systemOptions"];
        NSInteger count=(NSInteger)options.count;
        NSInteger index=self.tag;
        NSInteger columns=(NSInteger)MAX((NSUInteger)1,self.columns);
        if(self.cardStyle) {
            // Row-major grid navigation, skipping disabled cards (e.g. Windows 11).
            NSInteger candidate=index;
            if(event.keyCode==123) {
                for(NSInteger i=index-1;i>=0;i--)if(!options[i].optionDisabled){candidate=i;break;}
            } else if(event.keyCode==124) {
                for(NSInteger i=index+1;i<count;i++)if(!options[i].optionDisabled){candidate=i;break;}
            } else if(event.keyCode==125) {
                NSInteger down=index+columns;
                if(down<count&&!options[down].optionDisabled)candidate=down;
                else {
                    NSInteger rowStart=((index/columns)+1)*columns;
                    NSInteger rowEnd=MIN(count-1,rowStart+columns-1);
                    for(NSInteger i=rowEnd;i>=rowStart;i--)if(!options[i].optionDisabled){candidate=i;break;}
                }
            } else if(event.keyCode==126) {
                NSInteger up=index-columns;
                if(up>=0&&!options[up].optionDisabled)candidate=up;
            }
            if(candidate!=index&&candidate>=0&&candidate<count) {
                VIMSystemOption *option=options[candidate];
                [option performClick:nil];
                [self.window makeFirstResponder:option];
            }
            return;
        }
        if(event.keyCode==125&&index+1<count)index++;
        if(event.keyCode==126&&index>0)index--;
        NSInteger height=(count+columns-1)/columns;
        if(event.keyCode==123&&index>=height)index-=height;
        if(event.keyCode==124&&index+height<count)index+=height;
        VIMSystemOption *option=options[index];
        if(!option.optionDisabled) {
            if(index!=self.tag)[option performClick:nil];
            [self.window makeFirstResponder:option];
        }
    } else if(self.recommendation&&(event.keyCode==36||event.keyCode==76)) {
        [self performClick:nil];
    } else [super keyDown:event];
}
@end

@interface VIMInstallerArtwork : NSView
@property NSImage *wallpaper;
@end
@implementation VIMInstallerArtwork
- (void)drawRect:(NSRect)dirtyRect {
    NSRect card=NSMakeRect(0,24,NSWidth(self.bounds)-28,NSHeight(self.bounds)-48);
    NSBezierPath *outline=[NSBezierPath bezierPathWithRoundedRect:card xRadius:5 yRadius:5];
    [NSGraphicsContext saveGraphicsState];
    NSShadow *shadow=[NSShadow new];shadow.shadowBlurRadius=22;shadow.shadowOffset=NSMakeSize(0,-7);shadow.shadowColor=[NSColor.blackColor colorWithAlphaComponent:.20];[shadow set];
    [NSColor.windowBackgroundColor setFill];[outline fill];
    [NSGraphicsContext restoreGraphicsState];
    [NSGraphicsContext saveGraphicsState];
    [outline addClip];
    NSRect picture=card;picture.size.height-=22;
    NSSize size=self.wallpaper.size;
    if(size.width>0&&size.height>0) {
        CGFloat scale=MAX(NSWidth(picture)/size.width,NSHeight(picture)/size.height);
        NSRect crop=NSMakeRect((size.width-NSWidth(picture)/scale)/2,(size.height-NSHeight(picture)/scale)/2,NSWidth(picture)/scale,NSHeight(picture)/scale);
        [self.wallpaper drawInRect:picture fromRect:crop operation:NSCompositingOperationSourceOver fraction:1];
    }
    // A real title bar must remain visible against the assistant's dark page.
    // System colors keep the light variant native, without a black-on-black cap.
    BOOL dark=[[self.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua,NSAppearanceNameDarkAqua]] isEqual:NSAppearanceNameDarkAqua];
    NSColor *titleColor=dark?[NSColor.windowBackgroundColor blendedColorWithFraction:.16 ofColor:NSColor.whiteColor]:NSColor.windowBackgroundColor;
    [titleColor setFill];NSRectFill(NSMakeRect(NSMinX(card),NSMaxY(card)-22,NSWidth(card),22));
    [NSGraphicsContext restoreGraphicsState];
}
- (void)viewDidChangeEffectiveAppearance {[super viewDidChangeEffectiveAppearance];self.needsDisplay=YES;}
@end

@interface VIMNewMachineWindow () <NSWindowDelegate,NSTextFieldDelegate,NSPopoverDelegate>
@property(copy) NSString *recommendationShownForGuest;
@property NSPopover *otherSystemsPopover;
@property NSPopover *guestInfoPopover;
@property(copy, nullable) NSString *guestInfoPopoverGuest;
@property(copy, nullable) NSString *guestInfoLastClosedGuest;
@property NSTimeInterval guestInfoClosedAt;
@property VIMCardInfoButton *storageInfoButton;
@property VIMWindowsISODropZoneView *windowsHeroDropZone;
// Set only by the unattended --create-new-guest development path.
@property BOOL testInstall;
@property NSPopUpButton *system;
@property NSTextField *nameField;
@property NSTextField *diskField;
@property NSTextField *status;
@property NSTextField *configurationStatus;
@property NSProgressIndicator *configurationProgress;
@property NSStackView *configurationProgressStack;
@property NSTextField *mediaLabel;
@property NSButton *chooseButton;
@property NSButton *createButton;
@property NSButton *backButton;
@property NSProgressIndicator *progress;
@property NSURL *installer;
@property NSURL *selectedLibraryURL;
@property NSPopUpButton *locationPopup;
@property NSGridRow *locationRow;
@property VIMFrostedCardView *windowsSystemCard;
@property NSView *windowsEditionContainer;
@property VIMFrostedCardView *windowsEssentialsCard;
@property VIMFrostedCardView *windowsAccountCard;
@property NSStackView *windowsAccountBody;
@property NSGridView *windowsAccountForm;
@property NSStackView *windowsAdvancedSection;
@property NSButton *windowsAdvancedToggle;
@property VIMFrostedCardView *windowsAdvancedCard;
@property NSGridView *windowsAdvancedForm;
@property NSTextField *windowsISOLabel;
@property NSButton *changeISOButton;
@property NSButton *clearISOButton;
@property NSPopUpButton *windowsEditionPopup;
@property NSPopUpButton *installMethodPopup;
@property NSPopUpButton *firmwarePopup;
@property NSPopUpButton *diskBusPopup;
@property NSTextField *xpMemoryNote;
@property BOOL userEditedInstallMethod;
@property BOOL preferDirectInstall;
@property NSButton *windowsExpressCheckbox;
@property NSButton *windowsUEFICheckbox;
@property NSButton *windowsTPMCheckbox;
@property NSPopUpButton *windowsVRAMPopup;
@property NSTextField *windowsVRAMHintLabel;
@property NSButton *windowsUpdatesCheckbox;
@property NSTextField *windowsUpdatesStatusLabel;
@property NSButton *windowsUpdatesImportButton;
@property NSButton *windowsUpdatesCancelButton;
@property BOOL windowsUpdatesCompatible;
@property BOOL windowsUpdatesUserPreference;
@property BOOL windowsAutoLogonPreference;
@property BOOL windowsExpressUserPreference;
@property BOOL windowsUEFIUserPreference;
@property BOOL windowsTPMUserPreference;
@property NSUInteger windowsVRAMUserPreference;
@property BOOL configurationInitializedForSession;
@property BOOL userEditedName;
@property BOOL userEditedUsername;
@property BOOL userEditedPassword;
@property BOOL userEditedAutoLogon;
@property BOOL userEditedProductKey;
@property BOOL userEditedCPU;
@property BOOL userEditedMemory;
@property BOOL userEditedExpress;
@property BOOL userEditedUEFI;
@property BOOL userEditedTPM;
@property BOOL userEditedVRAM;
@property BOOL windowsAdvancedExpanded;
@property BOOL formattingProductKey;
@property NSTextField *windowsUsernameErrorLabel;
@property NSTextField *windowsPasswordHintLabel;
@property NSButton *windowsAutoLogonCheckbox;
@property NSTextField *windowsProductKeyField;
@property NSTextField *windowsProductKeyHintLabel;
@property(strong, nullable) VIMWindowsUpdateDownloadHandle *windowsUpdatesDownloadHandle;
@property NSUInteger windowsUpdatesCacheGeneration;
@property(copy, nullable) NSString *windowsUpdatesCacheKey;
@property(strong, nullable) VIMWindowsUpdateCacheStatus *cachedWindowsUpdatesStatus;
@property(copy, nullable) NSDictionary<NSString *, id> *inspectedWindowsISO;
@property NSUInteger isoInspectGeneration;
@property BOOL inspectingISO;
@property BOOL creating;
@property NSTextField *cpuField;
@property NSTextField *memoryField;
@property NSView *choices;
@property NSView *configuration;
@property NSUUID *hostCheckRequest;
@property NSString *hostApprovedGuest;

@property NSMutableDictionary *job;
@property VIMDownload *transfer;
@property VIMInstallerAssembly *assembly;
@property NSArray *files;
@property NSMutableDictionary *inputs;
@property NSUInteger fileIndex;
@property(copy) void (^terminationCompletion)(void);
@property NSButton *pauseResume;
@property NSButton *cancelButton;
@property BOOL cancelling;
@property BOOL resumeAfterTermination;
@property NSTextField *systemTitle;
@property NSSlider *memorySlider;
@property NSSlider *cpuSlider;
@property NSImageView *configurationIcon;
@property NSArray<VIMSystemOption *> *systemOptions;
@property NSTextField *windowsHintLabel;
@property NSTextField *progressDetail;
@property double overallProgress;
@property VIMInstallationActivity *sleepActivity;
@property BOOL showingProgress;
@property BOOL closeAfterCancellation;
@property NSString *pendingFailure;
@property NSString *pendingFailureTitle;
@property NSURL *pendingSetupLog;
@property NSURL *pendingArchiveFailureURL;
@property BOOL archiveInstallerRecovery;
@property BOOL pendingInstallerRecovery;
@property NSMutableDictionary<NSString *,NSNumber *> *downloadLengths;
@property NSMutableDictionary<NSString *,NSNumber *> *downloadReceived;
@property NSMutableArray<NSURLSessionDataTask *> *lengthProbes;
@property NSUInteger downloadGeneration;
@property NSTimeInterval rateSampleTime;
@property int64_t rateSampleBytes;
@property double bytesPerSecond;
@property BOOL downloadOnly;
@property NSStackView *configurationStack;
@property NSGridView *hardwareForm;
@property NSStackView *automaticSection;
@property NSView *passwordFieldContainer;
@property NSGridRow *usernameRow;
@property NSGridRow *passwordRow;
@property NSButton *advancedButton;
@property NSWindow *automaticSheet;
@property NSArray<NSNumber *> *automaticDraft;
@property BOOL creationPassthroughOpenGL;
@property BOOL editingAutomaticOptions;
@property NSSwitch *automaticSwitch;
@property NSSwitch *automaticSharing;
@property NSSwitch *automaticRemoteLogin;
@property NSSwitch *automaticLogin;
@property NSSwitch *downloadSecurityUpdates;
@property NSTimeInterval preparationEstimate;
@property BOOL diskCustomized;
@property NSView *securityUpdatesRow;
@property NSView *securityUpdatesDivider;
@property NSTextField *guestUsername;
@property NSSecureTextField *guestPassword;
@property NSTextField *visibleGuestPassword;
@property NSButton *passwordVisibility;
- (void)focusConfigurationEditor;
- (void)resetConfigurationUnlessResuming;
- (void)continueToConfiguration:(id)sender;
- (void)checkSelectedGuestHost:(dispatch_block_t)proceed;
- (void)showConfigurationPage;
- (void)prepareHostInstalledSystem;
- (void)beginSetupCheckingHost;
- (void)openHostInstalledMachine:(VIMMachine *)machine;
@end
typedef NS_ENUM(NSUInteger, VIMEssentialsFormRow) {
    kVIMEssRowName = 0,
    kVIMEssRowProcessors = 1,
    kVIMEssRowMemory = 2,
    kVIMEssRowStorage = 3,
    kVIMEssRowLocation = 4,
};
typedef NS_ENUM(NSUInteger, VIMAccountFormRow) {
    kVIMAccRowUsername = 0,
    kVIMAccRowPassword = 1,
    kVIMAccRowUpdates = 2,
};
typedef NS_ENUM(NSUInteger, VIMAdvancedFormRow) {
    kVIMAdvRowFirmware = 0,
    kVIMAdvRowTPM = 1,
    kVIMAdvRowVRAM = 2,
    kVIMAdvRowProductKey = 3,
};

@implementation VIMNewMachineWindow
static VIMNewMachineWindow *creationController;
+ (BOOL)isCreating {return creationController.creating;}
+ (void)prewarmLibraryCapacity {(void)DefaultDiskGiB(VIMLibraryLocation.currentURL);}
- (void)resetWizardSessionEdits {
    self.configurationInitializedForSession=NO;
    self.userEditedName=NO;
    self.userEditedUsername=NO;
    self.userEditedPassword=NO;
    self.userEditedAutoLogon=NO;
    self.userEditedProductKey=NO;
    self.userEditedCPU=NO;
    self.userEditedMemory=NO;
    self.diskCustomized=NO;
    self.userEditedInstallMethod=NO;
    self.preferDirectInstall=YES;
    [self.diskBusPopup selectItemAtIndex:0];
    self.userEditedExpress=NO;
    self.userEditedUEFI=NO;
    self.userEditedTPM=NO;
    self.userEditedVRAM=NO;
    self.windowsExpressUserPreference=YES;
    self.windowsUEFIUserPreference=YES;
    self.windowsTPMUserPreference=NO;
    self.windowsVRAMUserPreference=2048;
    self.windowsUpdatesUserPreference=YES;
    self.windowsAutoLogonPreference=YES;
    self.windowsAdvancedExpanded=NO;
    if(self.windowsAdvancedCard)self.windowsAdvancedCard.hidden=YES;
    if(self.windowsAdvancedToggle)self.windowsAdvancedToggle.title=VIMLocalized(@"creation.advanced.toggle-closed", @"Advanced Options ▸");
}
- (void)libraryCapacityMeasured:(NSNotification *)notification {
    NSArray *guests=CreationGuests();
    NSInteger idx=self.system.indexOfSelectedItem;
    if(idx>=0&&(NSUInteger)idx<guests.count&&VIMIsWindowsGuest(guests[(NSUInteger)idx]))return;
    if(!self.job&&!self.creating&&!self.diskCustomized&&[notification.object isEqual:VIMLibraryLocation.currentURL.path])
        self.diskField.integerValue=DefaultDiskGiB(VIMLibraryLocation.currentURL);
}
- (void)controlTextDidChange:(NSNotification *)notification {
    if(notification.object==self.nameField)self.userEditedName=YES;
    if(notification.object==self.guestUsername)self.userEditedUsername=YES;
    if(notification.object==self.guestPassword||notification.object==self.visibleGuestPassword)self.userEditedPassword=YES;
    if(notification.object==self.cpuField)self.userEditedCPU=YES;
    if(notification.object==self.memoryField){self.userEditedMemory=YES;[self updateXPMemoryNote];}
    if(notification.object==self.diskField)self.diskCustomized=YES;
    if(notification.object==self.windowsProductKeyField&&!self.formattingProductKey) {
        self.userEditedProductKey=YES;
        self.formattingProductKey=YES;
        NSString *raw=self.windowsProductKeyField.stringValue?:@"";
        NSMutableString *clean=[NSMutableString stringWithCapacity:25];
        for(NSUInteger i=0;i<raw.length&&clean.length<25;i++) {
            unichar ch=[raw characterAtIndex:i];
            if((ch>='0'&&ch<='9')||(ch>='A'&&ch<='Z'))[clean appendFormat:@"%C",ch];
            else if(ch>='a'&&ch<='z')[clean appendFormat:@"%C",(unichar)(ch-'a'+'A')];
        }
        NSMutableString *formatted=[NSMutableString stringWithCapacity:29];
        for(NSUInteger i=0;i<clean.length;i++) {
            if(i>0&&(i%5)==0)[formatted appendString:@"-"];
            [formatted appendFormat:@"%C",[clean characterAtIndex:i]];
        }
        if(![formatted isEqualToString:raw]) {
            self.windowsProductKeyField.stringValue=formatted;
            NSText *editor=[self.window fieldEditor:NO forObject:self.windowsProductKeyField];
            if(editor)editor.selectedRange=NSMakeRange(formatted.length,0);
        }
        self.formattingProductKey=NO;
    }
    if(notification.object==self.guestUsername||
       notification.object==self.guestPassword||
       notification.object==self.visibleGuestPassword||
       notification.object==self.windowsProductKeyField) {
        [self updateWindowsExpressValidation];
    }
}
+ (void)showConfigurationForGuest:(NSString *)guest {
    if(![CreationGuests() containsObject:guest]||!VIMCreationGuestIsEnabled(guest))return;
    [self showWithInstaller:nil guest:nil];
    if(creationController.creating||creationController.transfer||creationController.assembly)return;
    [creationController.system selectItemAtIndex:[CreationGuests() indexOfObject:guest]];
    [creationController continueToConfiguration:nil];
    // Volatile launch defaults can exercise the real recovery sheet without
    // downloading, overwriting a saved job or creating another VM.
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMSimulateArchiveDownloadFailure"]&&
       [@[@"tiger",@"leopard",@"snowleopard"] containsObject:guest]) {
        NSURL *source=[NSURL URLWithString:[VIMInstallerCatalog fileForGuest:guest role:@"diskimage"][@"URL"]];
        [creationController presentDownloadFailure:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorNotConnectedToInternet userInfo:nil] source:source];
    }
}
// Unattended --create-new-guest runs are development test installs only.
// Without VIM_DEVELOPMENT_GUEST_PASSWORD they use this easy test password.
static NSString *const VIMDevelopmentTestPassword=@"123456";
+ (void)createGuest:(NSString *)guest automaticSetupPassword:(NSString *)password {
    if(![CreationGuests() containsObject:guest]||!VIMCreationGuestIsEnabled(guest))return;
    NSString *testPassword=password.length?password:VIMDevelopmentTestPassword;
    [self showWithInstaller:nil guest:nil];
    VIMNewMachineWindow *controller=creationController;
    if(controller.creating||controller.transfer||controller.assembly)return;
    [controller.system selectItemAtIndex:[CreationGuests() indexOfObject:guest]];
    controller.testInstall=YES;
    // The host prerequisite check is asynchronous. Configure the selected
    // release and fill the password only after it finishes, otherwise the
    // configuration reset can discard the password or suppress Create.
    [controller checkSelectedGuestHost:^{
        [controller showConfigurationPage];
        controller.guestPassword.stringValue=testPassword;
        controller.visibleGuestPassword.stringValue=testPassword;
        [controller beginSetup:nil];
    }];
}
+ (void)downloadInstallerForGuest:(NSString *)guest {
    if(![CreationGuests() containsObject:guest]||!VIMCreationGuestIsEnabled(guest))return;
    [self showWithInstaller:nil guest:nil];
    if(creationController.creating||creationController.transfer||creationController.assembly)return;
    creationController.downloadOnly=YES;
    creationController.job=nil;creationController.installer=nil;creationController.overallProgress=0;
    [creationController.system selectItemAtIndex:[CreationGuests() indexOfObject:guest]];
    [creationController resetConfigurationUnlessResuming];
    [creationController systemChanged:nil];[creationController beginSetup:nil];
}
+ (void)restorePendingSetup {
    NSDictionary *saved=[NSUserDefaults.standardUserDefaults dictionaryForKey:@"VIMCreationJob"];
    if(!saved)return;
    [self showWithInstaller:nil guest:nil];
    // A user-paused job stays paused. Interrupted active work reuses downloads,
    // but restarts preparation in a new attempt directory, never in-place.
    if([@[@"downloading",@"preparing",@"creating"] containsObject:saved[@"Phase"]])
        [creationController beginSetup:nil];
}
+ (BOOL)stopForTermination:(void (^)(void))completion {
    if(!creationController.transfer&&!creationController.assembly)return NO;
    creationController.resumeAfterTermination=![creationController.job[@"Phase"] isEqual:@"stopping"];
    creationController.terminationCompletion=completion;[creationController pause:nil];return YES;
}
+ (void)showWithInstaller:(NSURL *)installer guest:(NSString *)guest {
    static VIMNewMachineWindow *controller;static dispatch_once_t once;
    dispatch_once(&once, ^{controller=[self new];creationController=controller;});
    BOOL configureInstaller=NO;
    if(!controller.creating&&!controller.transfer&&!controller.assembly&&installer) {
        if(!controller.window.visible){
            [controller resetWizardSessionEdits];
            [controller showChoices:nil];
        }
        controller.hostCheckRequest=nil;
        NSUInteger index=guest?[CreationGuests() indexOfObject:guest]:NSNotFound;
        if(index!=NSNotFound){[controller.system selectItemAtIndex:index];configureInstaller=YES;}
        if(VIMIsWindowsImageURL(installer)&&(!guest||VIMIsWindowsGuest(guest))&&VIMIsWindowsGuest(CreationGuests().firstObject)) {
            [controller inspectAndApplyWindowsISO:installer advanceToConfiguration:YES];
        } else {
            controller.installer=installer;controller.mediaLabel.stringValue=installer.path;
        }
    }
    if(!installer&&!controller.creating&&!controller.transfer&&!controller.assembly&&!controller.window.visible) {
        controller.installer=nil;controller.inspectedWindowsISO=nil;controller.showingProgress=NO;
        [controller resetWizardSessionEdits];
        [controller showChoices:nil];
    }
    if([NSProcessInfo.processInfo.arguments containsObject:@"--background"]) {
        [controller.window orderBack:nil];
    } else {
        [controller showWindow:nil];[controller.window makeKeyAndOrderFront:nil];
    }
    if(configureInstaller&&guest&&!VIMIsWindowsGuest(guest))[controller continueToConfiguration:nil];
}
- (instancetype)init {
    NSWindow *window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,740,556)
        styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskFullSizeContentView backing:NSBackingStoreBuffered defer:NO];
    if((self=[super initWithWindow:window])) {
        window.title=VIMLocalized(@"creation.create-windows-vm", @"Create Windows Virtual Machine");window.titleVisibility=NSWindowTitleHidden;window.titlebarAppearsTransparent=YES;
        window.releasedWhenClosed=NO;window.delegate=self;
        window.autorecalculatesKeyViewLoop=YES;
        window.opaque=NO;
        window.backgroundColor=NSColor.clearColor;
        window.movableByWindowBackground=YES;
        window.collectionBehavior=NSWindowCollectionBehaviorFullScreenNone;
        window.contentMinSize=NSMakeSize(740,556);
        window.contentMaxSize=NSMakeSize(740,556);
        VIMAssistantPage *configPage=[VIMAssistantPage new];
        __weak typeof(self) weakConfigSelf=self;
        if(VIMIsWindowsGuest(CreationGuests().firstObject))configPage.onDropISO=^(NSURL *isoURL){[weakConfigSelf handleDroppedWindowsISO:isoURL advanceToConfiguration:NO];};
        window.contentView=configPage;
        self.system=[NSPopUpButton new];
        self.system.autoenablesItems=NO;
        [self.system.widthAnchor constraintEqualToConstant:220].active=YES;
        for(NSUInteger index=0;index<CreationGuests().count;index++) {
            NSString *g=CreationGuests()[index];
            NSString *title=VIMIsWindowsGuest(g)?(VIMSystemTitleForGuest(g)?:g):[NSString stringWithFormat:@"%@ %@",VIMOperatingSystemName(g),CreationNames()[index]];
            BOOL enabled=VIMCreationGuestIsEnabled(g);
            if(!enabled)title=[NSString stringWithFormat:@"%@ (%@)",title,VIMLocalized(@"creation.badge.unavailable", @"Unavailable")];
            [self.system addItemWithTitle:title];
            self.system.lastItem.enabled=enabled;
        }
        NSUInteger defaultIndex=[CreationGuests() indexOfObject:@"win7"];
        if(defaultIndex==NSNotFound)defaultIndex=0;
        [self.system selectItemAtIndex:defaultIndex];
        NSString *defaultGuest=CreationGuests().count?CreationGuests()[defaultIndex]:@"win7";
        self.nameField=[NSTextField textFieldWithString:VIMSystemTitleForGuest(defaultGuest)?:@"Windows 7"];
        self.nameField.delegate=self;
        [self.nameField.widthAnchor constraintEqualToConstant:300].active=YES;
        self.system.target=self;self.system.action=@selector(systemChanged:);
        self.diskField=[NSTextField textFieldWithString:[@(DefaultDiskGiB(VIMLibraryLocation.currentURL)) stringValue]];
        self.diskField.delegate=self;
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(libraryCapacityMeasured:)
            name:@"VIMLibraryCapacityMeasured" object:nil];
        self.cpuField=[NSTextField textFieldWithString:[NSString stringWithFormat:@"%lu",(unsigned long)MIN(4,NSProcessInfo.processInfo.processorCount)]];
        self.cpuField.delegate=self;
        self.memoryField=[NSTextField textFieldWithString:@"4"];
        self.memoryField.delegate=self;
        for(NSTextField *field in @[self.cpuField,self.memoryField,self.diskField]) {
            [field.widthAnchor constraintEqualToConstant:58].active=YES;field.alignment=NSTextAlignmentRight;
        }
        self.mediaLabel=AssistantText(VIMLocalized(@"creation.downloaded-from-apple-your-mac-starts-automatically-when-its-installer", @"Downloaded from Apple. Your Mac starts automatically when its installer is ready."),12,NSFontWeightRegular);self.mediaLabel.textColor=NSColor.secondaryLabelColor;
        self.chooseButton=[NSButton buttonWithTitle:VIMLocalized(@"creation.choose-installer", @"Choose Installer…") target:self action:@selector(choose:)];
        self.createButton=[NSButton buttonWithTitle:VIMLocalized(@"ui.create", @"Create") target:self action:@selector(beginSetup:)];self.createButton.keyEquivalent=@"\r";
        self.status=AssistantText(@"",12,NSFontWeightRegular);self.status.textColor=NSColor.secondaryLabelColor;
        self.configurationStatus=self.status;
        self.configurationProgress=[NSProgressIndicator new];
        self.configurationProgress.style=NSProgressIndicatorStyleBar;
        self.configurationProgress.indeterminate=YES;
        self.configurationProgress.controlSize=NSControlSizeRegular;
        self.configurationProgressStack=[NSStackView stackViewWithViews:@[self.configurationProgress,self.configurationStatus]];
        self.configurationProgressStack.orientation=NSUserInterfaceLayoutOrientationVertical;
        self.configurationProgressStack.alignment=NSLayoutAttributeLeading;
        self.configurationProgressStack.spacing=4;
        self.configurationProgressStack.hidden=YES;
        self.progress=self.configurationProgress;
        self.locationPopup=[NSPopUpButton new];
        self.locationPopup.target=self;self.locationPopup.action=@selector(locationChanged:);
        self.locationPopup.autoenablesItems=NO;
        self.locationPopup.cell.lineBreakMode=NSLineBreakByTruncatingMiddle;
        self.locationPopup.accessibilityLabel=VIMLocalized(@"creation.label.library", @"Library");
        [self.locationPopup.widthAnchor constraintEqualToConstant:300].active=YES;

        // Card 1 — Detected System / Installer ISO header card
        self.configurationIcon=[NSImageView new];
        self.configurationIcon.image=VIMGuestIconImage(defaultGuest)?:[NSImage imageWithSystemSymbolName:@"desktopcomputer" accessibilityDescription:VIMSystemTitleForGuest(defaultGuest)];
        self.configurationIcon.imageScaling=NSImageScaleProportionallyUpOrDown;
        [self.configurationIcon.widthAnchor constraintEqualToConstant:44].active=YES;
        [self.configurationIcon.heightAnchor constraintEqualToConstant:44].active=YES;

        self.systemTitle=AssistantText(VIMSystemTitleForGuest(defaultGuest)?:@"Windows 7",16.5,NSFontWeightSemibold);
        self.systemTitle.lineBreakMode=NSLineBreakByTruncatingTail;
        self.systemTitle.maximumNumberOfLines=1;
        [self.systemTitle setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        [self.systemTitle setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];

        self.windowsISOLabel=[NSTextField labelWithString:VIMLocalized(@"creation.no-iso-selected", @"None (drop ISO or attach later)")];
        self.windowsISOLabel.font=[NSFont systemFontOfSize:12.5];
        self.windowsISOLabel.textColor=NSColor.secondaryLabelColor;
        self.windowsISOLabel.lineBreakMode=NSLineBreakByTruncatingTail;
        [self.windowsISOLabel setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];

        NSStackView *systemHeaderLine=[NSStackView stackViewWithViews:@[self.systemTitle,self.system,self.windowsISOLabel]];
        systemHeaderLine.orientation=NSUserInterfaceLayoutOrientationHorizontal;
        systemHeaderLine.alignment=NSLayoutAttributeFirstBaseline;
        systemHeaderLine.detachesHiddenViews=YES;
        systemHeaderLine.spacing=10;
        [systemHeaderLine setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];

        self.windowsEditionPopup=[NSPopUpButton new];
        self.windowsEditionPopup.target=self;
        self.windowsEditionPopup.action=@selector(windowsEditionChanged:);
        self.windowsEditionPopup.controlSize=NSControlSizeSmall;
        self.windowsEditionPopup.cell.lineBreakMode=NSLineBreakByTruncatingTail;
        [self.windowsEditionPopup.widthAnchor constraintEqualToConstant:260].active=YES;
        NSTextField *editionCaption=[NSTextField labelWithString:VIMLocalized(@"creation.label.edition", @"Edition")];
        editionCaption.font=[NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
        editionCaption.textColor=NSColor.secondaryLabelColor;
        NSStackView *editionRow=[NSStackView stackViewWithViews:@[editionCaption,self.windowsEditionPopup]];
        editionRow.spacing=8;editionRow.alignment=NSLayoutAttributeCenterY;
        editionRow.hidden=YES;
        self.windowsEditionContainer=editionRow;

        self.installMethodPopup=[NSPopUpButton new];
        self.installMethodPopup.controlSize=NSControlSizeSmall;
        self.installMethodPopup.accessibilityLabel=VIMLocalized(@"windows.install.method-label", @"Install");
        self.installMethodPopup.target=self;self.installMethodPopup.action=@selector(windowsInstallMethodChanged:);
        self.firmwarePopup=[NSPopUpButton new];
        self.firmwarePopup.controlSize=NSControlSizeSmall;
        self.firmwarePopup.accessibilityLabel=VIMLocalized(@"windows.firmware.label", @"Firmware");
        self.firmwarePopup.autoenablesItems=NO;
        self.firmwarePopup.target=self;
        self.firmwarePopup.action=@selector(windowsFirmwareChanged:);
        [self.firmwarePopup addItemsWithTitles:VIMWindowsFirmwareLabels()];
        NSStackView *installOptions=[NSStackView stackViewWithViews:@[self.installMethodPopup,self.firmwarePopup]];
        installOptions.detachesHiddenViews=YES;
        installOptions.spacing=8;installOptions.alignment=NSLayoutAttributeCenterY;
        NSStackView *systemMetaStack=[NSStackView stackViewWithViews:@[systemHeaderLine,editionRow,installOptions]];
        systemMetaStack.orientation=NSUserInterfaceLayoutOrientationVertical;
        systemMetaStack.alignment=NSLayoutAttributeLeading;
        systemMetaStack.detachesHiddenViews=YES;
        systemMetaStack.spacing=6;
        [systemMetaStack setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];

        self.changeISOButton=[NSButton buttonWithTitle:VIMLocalized(@"creation.choose-iso-short", @"Choose…") target:self action:@selector(chooseISOForConfiguration:)];
        self.changeISOButton.bezelStyle=NSBezelStylePush;
        self.changeISOButton.controlSize=NSControlSizeSmall;
        self.clearISOButton=[NSButton buttonWithTitle:VIMLocalized(@"creation.clear-iso", @"Clear") target:self action:@selector(clearISO:)];
        self.clearISOButton.bezelStyle=NSBezelStylePush;
        self.clearISOButton.controlSize=NSControlSizeSmall;
        self.clearISOButton.hidden=YES;
        [self.changeISOButton setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        [self.clearISOButton setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        NSStackView *isoButtons=[NSStackView stackViewWithViews:@[self.changeISOButton,self.clearISOButton]];
        isoButtons.spacing=6;isoButtons.alignment=NSLayoutAttributeCenterY;
        isoButtons.detachesHiddenViews=YES;

        NSView *systemSpacer=[NSView new];
        [systemSpacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
        NSStackView *systemCardRow=[NSStackView stackViewWithViews:@[self.configurationIcon,systemMetaStack,systemSpacer,isoButtons]];
        systemCardRow.spacing=14;systemCardRow.alignment=NSLayoutAttributeCenterY;
        self.windowsSystemCard=[VIMFrostedCardView new];
        AddAssistantView(self.windowsSystemCard,systemCardRow);
        [NSLayoutConstraint activateConstraints:@[
            [systemCardRow.leadingAnchor constraintEqualToAnchor:self.windowsSystemCard.leadingAnchor constant:16],
            [systemCardRow.trailingAnchor constraintEqualToAnchor:self.windowsSystemCard.trailingAnchor constant:-16],
            [systemCardRow.topAnchor constraintEqualToAnchor:self.windowsSystemCard.topAnchor constant:12],
            [systemCardRow.bottomAnchor constraintEqualToAnchor:self.windowsSystemCard.bottomAnchor constant:-12],
        ]];

        // Card 2 — Configuration (Essentials: Name, Processors, Memory, Storage, Library)
#if defined(__arm64__)
        BOOL appleSilicon=YES;
#else
        BOOL appleSilicon=NO;
#endif
        NSUInteger hostGiB=NSProcessInfo.processInfo.physicalMemory/(1024ULL*1024*1024);
        NSUInteger maxNewMemoryGiB=MAX((NSUInteger)1,MIN(VIMMaximumMemoryMiB(nil,appleSilicon)/1024,hostGiB>1?hostGiB-1:1));
        self.memorySlider=[NSSlider sliderWithValue:MIN(4,(double)maxNewMemoryGiB) minValue:1 maxValue:maxNewMemoryGiB target:self action:@selector(memoryChanged:)];
        if(maxNewMemoryGiB<=64){self.memorySlider.numberOfTickMarks=(NSInteger)self.memorySlider.maxValue;self.memorySlider.allowsTickMarkValuesOnly=YES;}
        [self.memorySlider.widthAnchor constraintEqualToConstant:210].active=YES;self.memorySlider.accessibilityLabel=VIMLocalized(@"creation.memory-in-gigabytes", @"Memory in gigabytes");
        self.memoryField.target=self;self.memoryField.action=@selector(memoryFieldChanged:);
        self.cpuSlider=[NSSlider sliderWithValue:self.cpuField.doubleValue minValue:1 maxValue:VIMMaximumProcessorCount(nil,appleSilicon) target:self action:@selector(cpuChanged:)];
        [self.cpuSlider.widthAnchor constraintEqualToConstant:210].active=YES;
        self.cpuSlider.accessibilityLabel=VIMLocalized(@"creation.number-of-processors", @"Number of processors");self.cpuField.target=self;self.cpuField.action=@selector(cpuFieldChanged:);
        NSStackView *memory=[NSStackView stackViewWithViews:@[self.memorySlider,self.memoryField,[NSTextField labelWithString:@"GB"]]];memory.spacing=8;memory.alignment=NSLayoutAttributeCenterY;
        NSStackView *cpu=[NSStackView stackViewWithViews:@[self.cpuSlider,self.cpuField,[NSTextField labelWithString:VIMLocalized(@"ui.cores", @"cores")]]];cpu.spacing=8;cpu.alignment=NSLayoutAttributeCenterY;
        self.xpMemoryNote=AssistantText(@"32-bit Windows XP needs a PAE-patched kernel above 3 GB.",11,NSFontWeightRegular);
        self.xpMemoryNote.textColor=NSColor.secondaryLabelColor;
        self.xpMemoryNote.hidden=YES;
        NSStackView *memoryStack=[NSStackView stackViewWithViews:@[memory,self.xpMemoryNote]];
        memoryStack.orientation=NSUserInterfaceLayoutOrientationVertical;
        memoryStack.alignment=NSLayoutAttributeLeading;
        memoryStack.detachesHiddenViews=YES;
        memoryStack.spacing=4;
        self.diskBusPopup=[NSPopUpButton new];
        [self.diskBusPopup addItemWithTitle:@"PIIX3 IDE (Compatible)"];self.diskBusPopup.lastItem.representedObject=@"ide";
        [self.diskBusPopup addItemWithTitle:@"SATA AHCI (ICH9)"];self.diskBusPopup.lastItem.representedObject=@"ahci";
        self.diskBusPopup.hidden=YES;
        self.diskBusPopup.toolTip=@"Use PIIX3 IDE for retail Windows 2000, XP and Server 2003 discs. Choose SATA AHCI only if your ISO includes AHCI drivers.";
        self.storageInfoButton=[[VIMCardInfoButton alloc] initWithFrame:NSZeroRect];
        self.storageInfoButton.target=self;self.storageInfoButton.action=@selector(showStorageInfo:);
        self.storageInfoButton.toolTip=VIMLocalized(@"creation.windows-storage-note", @"Grows as needed; can be enlarged later in Settings.");
        self.storageInfoButton.accessibilityLabel=VIMLocalized(@"creation.info.tooltip", @"View details");
        [self.storageInfoButton.widthAnchor constraintEqualToConstant:18].active=YES;
        [self.storageInfoButton.heightAnchor constraintEqualToConstant:18].active=YES;
        self.diskField.toolTip=VIMLocalized(@"creation.windows-storage-note", @"Grows as needed; can be enlarged later in Settings.");
        NSStackView *disk=[NSStackView stackViewWithViews:@[self.diskField,[NSTextField labelWithString:@"GB"],self.storageInfoButton,self.diskBusPopup]];disk.detachesHiddenViews=YES;disk.spacing=8;disk.alignment=NSLayoutAttributeCenterY;

        NSGridView *essentialsForm=[NSGridView gridViewWithViews:@[
            @[[self alignedFormLabel:@"Name" symbol:@"desktopcomputer"],self.nameField],
            @[[self alignedFormLabel:@"Processors" symbol:@"cpu"],cpu],
            @[[self alignedFormLabel:@"Memory" symbol:@"memorychip"],memoryStack],
            @[[self alignedFormLabel:@"Storage" symbol:@"internaldrive"],disk],
            @[[self alignedFormLabel:@"Location" symbol:@"folder"],self.locationPopup],
        ]];
        essentialsForm.rowSpacing=11;essentialsForm.columnSpacing=14;essentialsForm.yPlacement=NSGridCellPlacementCenter;
        [essentialsForm columnAtIndex:0].xPlacement=NSGridCellPlacementLeading;
        [essentialsForm columnAtIndex:0].width=132;
        [essentialsForm columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;
        self.hardwareForm=essentialsForm;
        self.locationRow=[essentialsForm rowAtIndex:kVIMEssRowLocation];

        NSTextField *essentialsHeader=[NSTextField labelWithString:VIMLocalized(@"creation.card.essentials", @"Configuration")];
        essentialsHeader.font=[NSFont systemFontOfSize:12 weight:NSFontWeightSemibold];
        essentialsHeader.textColor=NSColor.secondaryLabelColor;
        NSStackView *essentialsContent=[NSStackView stackViewWithViews:@[essentialsHeader,essentialsForm]];
        essentialsContent.orientation=NSUserInterfaceLayoutOrientationVertical;
        essentialsContent.alignment=NSLayoutAttributeLeading;
        essentialsContent.spacing=10;
        self.windowsEssentialsCard=[VIMFrostedCardView new];
        AddAssistantView(self.windowsEssentialsCard,essentialsContent);
        [NSLayoutConstraint activateConstraints:@[
            [essentialsContent.leadingAnchor constraintEqualToAnchor:self.windowsEssentialsCard.leadingAnchor constant:16],
            [essentialsContent.trailingAnchor constraintEqualToAnchor:self.windowsEssentialsCard.trailingAnchor constant:-16],
            [essentialsContent.topAnchor constraintEqualToAnchor:self.windowsEssentialsCard.topAnchor constant:12],
            [essentialsContent.bottomAnchor constraintEqualToAnchor:self.windowsEssentialsCard.bottomAnchor constant:-14],
        ]];

        // Card 3 — Account & Setup (Express Install, Username, Password + Auto-Logon, Updates)
        self.automaticSection=[self automaticSetupSection];
        self.guestUsername.delegate=self;
        self.guestPassword.delegate=self;
        self.visibleGuestPassword.delegate=self;
        self.windowsUsernameErrorLabel=[NSTextField wrappingLabelWithString:@""];
        self.windowsUsernameErrorLabel.font=[NSFont systemFontOfSize:11];
        self.windowsUsernameErrorLabel.textColor=NSColor.systemRedColor;
        self.windowsUsernameErrorLabel.maximumNumberOfLines=2;
        self.windowsUsernameErrorLabel.hidden=YES;
        NSStackView *usernameStack=[NSStackView stackViewWithViews:@[self.guestUsername,self.windowsUsernameErrorLabel]];
        usernameStack.orientation=NSUserInterfaceLayoutOrientationVertical;
        usernameStack.alignment=NSLayoutAttributeLeading;
        usernameStack.detachesHiddenViews=YES;
        usernameStack.spacing=3;

        self.windowsPasswordHintLabel=[NSTextField wrappingLabelWithString:@""];
        self.windowsPasswordHintLabel.font=[NSFont systemFontOfSize:11];
        self.windowsPasswordHintLabel.textColor=NSColor.secondaryLabelColor;
        self.windowsPasswordHintLabel.maximumNumberOfLines=2;
        self.windowsPasswordHintLabel.hidden=YES;
        self.windowsAutoLogonCheckbox=[NSButton checkboxWithTitle:VIMLocalized(@"creation.windows-autologon", @"Sign in automatically") target:self action:@selector(windowsAutoLogonChanged:)];
        self.windowsAutoLogonCheckbox.controlSize=NSControlSizeSmall;
        self.windowsAutoLogonCheckbox.state=NSControlStateValueOn;
        self.windowsAutoLogonCheckbox.hidden=YES;
        NSStackView *passwordRowTop=[NSStackView stackViewWithViews:@[self.passwordFieldContainer,self.windowsAutoLogonCheckbox]];
        passwordRowTop.spacing=12;passwordRowTop.alignment=NSLayoutAttributeCenterY;
        passwordRowTop.detachesHiddenViews=YES;
        NSStackView *passwordStack=[NSStackView stackViewWithViews:@[passwordRowTop,self.windowsPasswordHintLabel]];
        passwordStack.orientation=NSUserInterfaceLayoutOrientationVertical;
        passwordStack.alignment=NSLayoutAttributeLeading;
        passwordStack.detachesHiddenViews=YES;
        passwordStack.spacing=3;

        self.windowsExpressCheckbox=[NSButton checkboxWithTitle:VIMLocalized(@"creation.windows-express-short", @"Express Install") target:self action:@selector(windowsOptionsChanged:)];
        self.windowsExpressCheckbox.state=NSControlStateValueOn;
        self.windowsExpressCheckbox.controlSize=NSControlSizeSmall;
        self.windowsExpressCheckbox.toolTip=VIMLocalized(@"creation.windows-express-tooltip-aero", @"Installs Windows, updates, drivers, and enables Aero Glass automatically.");

        self.windowsUpdatesCheckbox=[NSButton checkboxWithTitle:VIMLocalized(@"creation.windows-updates-default", @"Download Windows 7 updates") target:self action:@selector(windowsUpdatesCheckboxChanged:)];
        self.windowsUpdatesCheckbox.state=NSControlStateValueOn;
        self.windowsUpdatesCheckbox.toolTip=VIMLocalized(@"creation.updates.win7-tooltip", @"Downloads official Microsoft updates for Windows 7 SP1 to enable fast shared folders and modern HTTPS.");
        self.windowsUpdatesImportButton=[NSButton buttonWithTitle:VIMLocalized(@"creation.windows-updates-import", @"Import…") target:self action:@selector(importWindowsUpdates:)];
        self.windowsUpdatesImportButton.controlSize=NSControlSizeSmall;
        self.windowsUpdatesCancelButton=[NSButton buttonWithTitle:VIMLocalized(@"common.cancel", @"Cancel") target:self action:@selector(cancelWindowsUpdatesDownload:)];
        self.windowsUpdatesCancelButton.controlSize=NSControlSizeSmall;
        self.windowsUpdatesCancelButton.hidden=YES;
        NSStackView *updatesTopRow=[NSStackView stackViewWithViews:@[self.windowsUpdatesCheckbox,self.windowsUpdatesImportButton,self.windowsUpdatesCancelButton]];
        updatesTopRow.spacing=6;updatesTopRow.alignment=NSLayoutAttributeCenterY;
        updatesTopRow.detachesHiddenViews=YES;
        self.windowsUpdatesStatusLabel=[NSTextField labelWithString:@""];
        self.windowsUpdatesStatusLabel.font=[NSFont systemFontOfSize:11];
        self.windowsUpdatesStatusLabel.textColor=NSColor.secondaryLabelColor;
        self.windowsUpdatesStatusLabel.lineBreakMode=NSLineBreakByTruncatingTail;
        NSStackView *windowsUpdatesRowView=[NSStackView stackViewWithViews:@[updatesTopRow,self.windowsUpdatesStatusLabel]];
        windowsUpdatesRowView.orientation=NSUserInterfaceLayoutOrientationVertical;
        windowsUpdatesRowView.alignment=NSLayoutAttributeLeading;
        windowsUpdatesRowView.spacing=2;

        NSGridView *accountForm=[NSGridView gridViewWithViews:@[
            @[[self alignedFormLabel:@"Username" symbol:@"person"],usernameStack],
            @[[self alignedFormLabel:@"Password" symbol:@"key"],passwordStack],
            @[[self alignedFormLabel:@"Updates" symbol:@"arrow.down.circle"],windowsUpdatesRowView],
        ]];
        accountForm.rowSpacing=11;accountForm.columnSpacing=14;accountForm.yPlacement=NSGridCellPlacementCenter;
        [accountForm columnAtIndex:0].xPlacement=NSGridCellPlacementLeading;
        [accountForm columnAtIndex:0].width=132;
        [accountForm columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;
        self.windowsAccountForm=accountForm;
        self.usernameRow=[accountForm rowAtIndex:kVIMAccRowUsername];
        self.passwordRow=[accountForm rowAtIndex:kVIMAccRowPassword];

        NSTextField *accountHeaderLabel=[NSTextField labelWithString:VIMLocalized(@"creation.card.account", @"Account & Setup")];
        accountHeaderLabel.font=[NSFont systemFontOfSize:12 weight:NSFontWeightSemibold];
        accountHeaderLabel.textColor=NSColor.secondaryLabelColor;
        NSView *accountHeaderSpacer=[NSView new];
        [accountHeaderSpacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
        NSStackView *accountHeaderRow=[NSStackView stackViewWithViews:@[accountHeaderLabel,accountHeaderSpacer,self.windowsExpressCheckbox]];
        accountHeaderRow.spacing=8;accountHeaderRow.alignment=NSLayoutAttributeCenterY;

        NSBox *accountDivider=[NSBox new];accountDivider.boxType=NSBoxSeparator;
        NSStackView *accountBody=[NSStackView stackViewWithViews:@[accountDivider,accountForm]];
        accountBody.orientation=NSUserInterfaceLayoutOrientationVertical;
        accountBody.alignment=NSLayoutAttributeLeading;
        accountBody.spacing=10;
        [accountDivider.widthAnchor constraintEqualToAnchor:accountBody.widthAnchor].active=YES;
        self.windowsAccountBody=accountBody;

        NSStackView *accountContent=[NSStackView stackViewWithViews:@[accountHeaderRow,accountBody]];
        accountContent.orientation=NSUserInterfaceLayoutOrientationVertical;
        accountContent.alignment=NSLayoutAttributeLeading;
        accountContent.detachesHiddenViews=YES;
        accountContent.spacing=8;
        [accountHeaderRow.widthAnchor constraintEqualToAnchor:accountContent.widthAnchor].active=YES;
        [accountBody.widthAnchor constraintEqualToAnchor:accountContent.widthAnchor].active=YES;
        self.windowsAccountCard=[VIMFrostedCardView new];
        AddAssistantView(self.windowsAccountCard,accountContent);
        [NSLayoutConstraint activateConstraints:@[
            [accountContent.leadingAnchor constraintEqualToAnchor:self.windowsAccountCard.leadingAnchor constant:16],
            [accountContent.trailingAnchor constraintEqualToAnchor:self.windowsAccountCard.trailingAnchor constant:-16],
            [accountContent.topAnchor constraintEqualToAnchor:self.windowsAccountCard.topAnchor constant:12],
            [accountContent.bottomAnchor constraintEqualToAnchor:self.windowsAccountCard.bottomAnchor constant:-12],
        ]];

        // Section 4 — Collapsed Advanced Options Disclosure (Firmware, Security/TPM, Video Memory, Product Key)
        self.windowsUEFICheckbox=[NSButton checkboxWithTitle:VIMLocalized(@"creation.windows-uefi-short", @"UEFI") target:self action:@selector(windowsOptionsChanged:)];
        self.windowsUEFICheckbox.state=NSControlStateValueOff;
        self.windowsUEFICheckbox.toolTip=VIMLocalized(@"creation.uefi.tooltip", @"Use UEFI firmware (recommended for 64-bit Windows 8 and later).");

        self.windowsTPMCheckbox=[NSButton checkboxWithTitle:VIMLocalized(@"creation.windows-tpm-short", @"Virtual TPM 2.0") target:self action:@selector(windowsOptionsChanged:)];
        self.windowsTPMCheckbox.state=NSControlStateValueOff;
        self.windowsTPMCheckbox.toolTip=VIMLocalized(@"creation.tpm.tooltip", @"Enable a virtual TPM 2.0 security chip.");

        self.windowsVRAMPopup=[NSPopUpButton new];
        self.windowsVRAMPopup.autoenablesItems=NO;
        self.windowsVRAMPopup.accessibilityLabel=VIMLocalized(@"creation.label.vram", @"Video Memory");
        NSUInteger initMaxVRAM=VIMWindowsMaxVRAMMiBForHostMemory(defaultGuest,nil,VIMWindowsHostPhysicalMemoryMiB());
        for(NSNumber *mib in @[@2048,@4096,@8192]) {
            if(mib.unsignedIntegerValue>initMaxVRAM)continue;
            NSUInteger gb=mib.unsignedIntegerValue/1024;
            [self.windowsVRAMPopup addItemWithTitle:[NSString stringWithFormat:@"%lu GB",(unsigned long)gb]];
            self.windowsVRAMPopup.lastItem.representedObject=mib;
        }
        [self.windowsVRAMPopup.widthAnchor constraintEqualToConstant:108].active=YES;
        self.windowsVRAMPopup.target=self;self.windowsVRAMPopup.action=@selector(windowsVRAMChanged:);
        self.windowsVRAMHintLabel=[NSTextField labelWithString:VIMLocalized(@"settings.vram.hint-x86", @"32-bit Windows is limited to 2 GB VRAM.")];
        self.windowsVRAMHintLabel.font=[NSFont systemFontOfSize:11];
        self.windowsVRAMHintLabel.textColor=NSColor.secondaryLabelColor;
        self.windowsVRAMHintLabel.hidden=YES;
        NSStackView *vramStack=[NSStackView stackViewWithViews:@[self.windowsVRAMPopup,self.windowsVRAMHintLabel]];
        vramStack.spacing=10;vramStack.alignment=NSLayoutAttributeCenterY;
        vramStack.detachesHiddenViews=YES;

        self.windowsProductKeyField=[NSTextField textFieldWithString:@""];
        self.windowsProductKeyField.font=[NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular];
        self.windowsProductKeyField.placeholderString=VIMLocalized(@"creation.windows-product-key-placeholder", @"XXXXX-XXXXX-XXXXX-XXXXX-XXXXX");
        self.windowsProductKeyField.delegate=self;
        [self.windowsProductKeyField.widthAnchor constraintEqualToConstant:260].active=YES;
        self.windowsProductKeyHintLabel=[NSTextField wrappingLabelWithString:VIMLocalized(@"creation.windows-product-key-hint", @"Leave blank to activate later. Must match edition.")];
        self.windowsProductKeyHintLabel.font=[NSFont systemFontOfSize:11];
        self.windowsProductKeyHintLabel.textColor=NSColor.secondaryLabelColor;
        self.windowsProductKeyHintLabel.maximumNumberOfLines=2;
        NSStackView *productKeyStack=[NSStackView stackViewWithViews:@[self.windowsProductKeyField,self.windowsProductKeyHintLabel]];
        productKeyStack.orientation=NSUserInterfaceLayoutOrientationVertical;
        productKeyStack.alignment=NSLayoutAttributeLeading;
        productKeyStack.spacing=3;

        NSGridView *advancedForm=[NSGridView gridViewWithViews:@[
            @[[self alignedFormLabel:@"Firmware" symbol:@"gearshape"],self.windowsUEFICheckbox],
            @[[self alignedFormLabel:@"Security" symbol:@"lock.shield"],self.windowsTPMCheckbox],
            @[[self alignedFormLabel:@"VRAM" symbol:@"display"],vramStack],
            @[[self alignedFormLabel:@"ProductKey" symbol:@"key.horizontal"],productKeyStack],
        ]];
        advancedForm.rowSpacing=11;advancedForm.columnSpacing=14;advancedForm.yPlacement=NSGridCellPlacementCenter;
        [advancedForm columnAtIndex:0].xPlacement=NSGridCellPlacementLeading;
        [advancedForm columnAtIndex:0].width=132;
        [advancedForm columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;
        self.windowsAdvancedForm=advancedForm;

        self.windowsAdvancedCard=[VIMFrostedCardView new];
        self.windowsAdvancedCard.hidden=YES;
        AddAssistantView(self.windowsAdvancedCard,advancedForm);
        [NSLayoutConstraint activateConstraints:@[
            [advancedForm.leadingAnchor constraintEqualToAnchor:self.windowsAdvancedCard.leadingAnchor constant:16],
            [advancedForm.trailingAnchor constraintEqualToAnchor:self.windowsAdvancedCard.trailingAnchor constant:-16],
            [advancedForm.topAnchor constraintEqualToAnchor:self.windowsAdvancedCard.topAnchor constant:12],
            [advancedForm.bottomAnchor constraintEqualToAnchor:self.windowsAdvancedCard.bottomAnchor constant:-12],
        ]];

        self.windowsAdvancedToggle=[NSButton buttonWithTitle:VIMLocalized(@"creation.advanced.toggle-closed", @"Advanced Options ▸") target:self action:@selector(toggleAdvancedOptions:)];
        self.windowsAdvancedToggle.bordered=NO;
        self.windowsAdvancedToggle.font=[NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium];
        self.windowsAdvancedToggle.contentTintColor=NSColor.secondaryLabelColor;

        self.windowsAdvancedSection=[NSStackView stackViewWithViews:@[self.windowsAdvancedToggle,self.windowsAdvancedCard]];
        self.windowsAdvancedSection.orientation=NSUserInterfaceLayoutOrientationVertical;
        self.windowsAdvancedSection.alignment=NSLayoutAttributeLeading;
        self.windowsAdvancedSection.detachesHiddenViews=YES;
        self.windowsAdvancedSection.spacing=8;
        [self.windowsAdvancedCard.widthAnchor constraintEqualToAnchor:self.windowsAdvancedSection.widthAnchor].active=YES;

        [self resetWizardSessionEdits];

        NSStackView *stack=[NSStackView stackViewWithViews:@[
            self.windowsSystemCard,
            self.windowsEssentialsCard,
            self.windowsAccountCard,
            self.windowsAdvancedSection,
            self.configurationProgressStack,
        ]];
        self.configurationStack=stack;
        stack.orientation=NSUserInterfaceLayoutOrientationVertical;
        stack.alignment=NSLayoutAttributeLeading;
        stack.detachesHiddenViews=YES;
        stack.spacing=12;
        stack.translatesAutoresizingMaskIntoConstraints=NO;
        [window.contentView addSubview:stack];
        for(NSView *v in @[self.windowsSystemCard,self.windowsEssentialsCard,self.windowsAccountCard,self.windowsAdvancedSection,self.configurationProgressStack])
            [v.widthAnchor constraintEqualToAnchor:stack.widthAnchor].active=YES;
        [self.configurationProgress.widthAnchor constraintEqualToAnchor:self.configurationProgressStack.widthAnchor].active=YES;
        [self.configurationStatus.widthAnchor constraintEqualToAnchor:self.configurationProgressStack.widthAnchor].active=YES;
        [NSLayoutConstraint activateConstraints:@[
            [stack.leadingAnchor constraintEqualToAnchor:window.contentView.leadingAnchor constant:28],
            [stack.trailingAnchor constraintEqualToAnchor:window.contentView.trailingAnchor constant:-28],
            [stack.topAnchor constraintEqualToAnchor:window.contentView.topAnchor constant:36],
        ]];
        NSButton *back=[NSButton buttonWithTitle:VIMLocalized(@"creation.go-back", @"Go Back") target:self action:@selector(showChoices:)];
        self.backButton=back;
        self.advancedButton=[NSButton buttonWithTitle:VIMLocalized(@"settings.advanced", @"Advanced…") target:self action:@selector(showAutomaticOptions:)];
        [self footerOnPage:window.contentView leading:self.advancedButton trailing:@[back,self.createButton]];
        self.configuration=window.contentView;
        self.job=[[NSUserDefaults.standardUserDefaults dictionaryForKey:@"VIMCreationJob"] mutableCopy];
        if(self.job&&![CreationGuests() containsObject:self.job[@"Guest"]])self.job=nil;
        if(self.job) {
            [self.system selectItemAtIndex:[CreationGuests() indexOfObject:self.job[@"Guest"]]];
            self.nameField.stringValue=self.job[@"Name"]?:@"Mac";
            self.creationPassthroughOpenGL=[self.job[@"PassthroughOpenGLEnabled"]?:@YES boolValue];
            NSString *libraryPath=self.job[@"Library"];
            NSURL *library=libraryPath.isAbsolutePath?[NSURL fileURLWithPath:libraryPath]:VIMLibraryLocation.currentURL;
            self.diskField.integerValue=self.job[@"Disk"]?[self.job[@"Disk"] integerValue]:DefaultDiskGiB(library);
            self.cpuField.stringValue=[self.job[@"CPU"] stringValue]?:@"4";self.memoryField.stringValue=[self.job[@"Memory"] stringValue]?:@"4";
            NSDictionary *setup=self.job[@"AutomaticSetup"];
            if([setup isKindOfClass:NSDictionary.class]) {
                self.automaticSwitch.state=[setup[@"Enabled"] boolValue]?NSControlStateValueOn:NSControlStateValueOff;
                self.guestUsername.stringValue=setup[@"Username"]?:VIMAutomaticSetup.defaultUsername;
                self.automaticSharing.state=[setup[@"FileSharing"] boolValue]?NSControlStateValueOn:NSControlStateValueOff;
                self.automaticRemoteLogin.state=[setup[@"RemoteLogin"] boolValue]?NSControlStateValueOn:NSControlStateValueOff;
                self.automaticLogin.state=[setup[@"AutomaticLogin"] boolValue]?NSControlStateValueOn:NSControlStateValueOff;
                self.guestPassword.stringValue=[VIMAutomaticSetup passwordForIdentifier:setup[@"CredentialIdentifier"] error:NULL]?:@"";
                [self automaticSetupChanged:nil];
            } else if([self.job[@"CreateAccount"] isEqual:@NO]) {
                self.automaticSwitch.state=NSControlStateValueOff;
                [self automaticSetupChanged:nil];
            }
            [self systemChanged:nil];self.memorySlider.doubleValue=self.memoryField.doubleValue;self.cpuSlider.doubleValue=self.cpuField.doubleValue;
            self.downloadSecurityUpdates.state=VIMHostInstallUpdatesEnabled(self.job)?NSControlStateValueOn:NSControlStateValueOff;
            self.createButton.title=VIMLocalized(@"creation.resume-setup", @"Resume Setup");
            self.overallProgress=[self.job[@"Progress"] doubleValue];
        } else [self showChoices:nil];
        [window center];
    }return self;
}
- (BOOL)windowShouldClose:(NSWindow *)sender {
    [self.guestInfoPopover close];
    [self.otherSystemsPopover close];
    if(self.creating){[self presentCreationError:VIMLocalized(@"creation.your-virtual-mac-is-being-created-wait-for-this-step", @"Your virtual machine is being created. Wait for this step to finish before closing the window.")];return NO;}
    if(!self.showingProgress||!self.job)return YES;
    [self confirmCancellationClosing:YES];return NO;
}
- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    if(!self.creating&&!self.showingProgress&&!self.job) {
        self.installer=nil;
        self.inspectedWindowsISO=nil;
        self.inspectingISO=NO;
        self.isoInspectGeneration++;
        [self resetWizardSessionEdits];
    }
}
- (void)windowDidEndSheet:(NSNotification *)notification {dispatch_async(dispatch_get_main_queue(),^{[self presentPendingFailure];});}
- (void)presentCreationError:(NSString *)message {
    [self presentCreationTitle:VIMLocalized(@"creation.your-mac-couldn-t-be-set-up", @"Your Mac couldn’t be set up") detail:message?:VIMLocalized(@"creation.setup-could-not-finish-please-try-again", @"Setup could not finish. Please try again.")];
}
- (void)presentCreationTitle:(NSString *)title detail:(NSString *)detail {
    self.pendingSetupLog=nil;self.pendingFailureTitle=title;self.pendingFailure=detail;[self presentPendingFailure];
}
- (void)presentHostInstallFailure:(NSError *)failure {
    NSString *logPath=failure.userInfo[@"PreparationLog"];
    self.pendingSetupLog=logPath.isAbsolutePath?[NSURL fileURLWithPath:logPath]:nil;
    self.pendingFailureTitle=VIMLocalized(@"creation.your-mac-couldn-t-be-set-up", @"Your Mac couldn’t be set up");
    self.pendingFailure=failure.localizedDescription?:VIMLocalized(@"vimnewmachinewindow.could-not-prepare-this-virtual-mac-your-original-installer", @"Could not prepare this virtual machine. Your original installer was kept.");
    [self presentPendingFailure];
}
- (NSAlert *)creationAlertWithTitle:(NSString *)title detail:(NSString *)detail {
    NSAlert *alert=[NSAlert new];alert.messageText=title;alert.informativeText=detail;
    VIMSetInstallerAlertIcon(alert,CreationGuests()[self.system.indexOfSelectedItem]);
    [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];return alert;
}
- (void)presentPendingFailure {
    if(self.window.attachedSheet)return;
    if(self.pendingArchiveFailureURL){
        NSURL *source=self.pendingArchiveFailureURL;self.pendingArchiveFailureURL=nil;self.archiveInstallerRecovery=YES;
        NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
        NSString *name=CreationNames()[self.system.indexOfSelectedItem];
        NSAlert *alert=[NSAlert new];VIMSetInstallerAlertIcon(alert,guest);
        alert.messageText=[NSString stringWithFormat:VIMLocalized(@"creation.unable-to-download-mac-os-x-from-the-internet-archive", @"Unable to Download Mac OS X %@ from the Internet Archive"),name];
        NSString *filename=source.lastPathComponent;
        NSString *copy=[NSString stringWithFormat:VIMLocalized(@"creation.installing-mac-os-x-requires-downloading-the-installer-from-the", @"Installing Mac OS X %@ requires downloading the installer from the Internet Archive, which is not available in your region. Download %@ using a connection where the Internet Archive is available, then choose Use Existing Installer.\n\nYou can also install Mac OS X Lion 10.7 or later instead, which are directly downloaded from Apple and does not require access to the Internet Archive."),name,filename];
        alert.informativeText=copy;
        [alert addButtonWithTitle:VIMLocalized(@"creation.use-existing-installer", @"Use Existing Installer")];[alert addButtonWithTitle:VIMLocalized(@"creation.choose-different-version", @"Choose Different Version")];
        [alert layout];
        NSTextField *paragraph=AlertParagraph(alert.window.contentView,copy);
        NSMutableParagraphStyle *style=[NSMutableParagraphStyle new];style.alignment=NSTextAlignmentLeft;
        NSMutableAttributedString *text=[[NSMutableAttributedString alloc] initWithString:copy attributes:@{NSFontAttributeName:paragraph.font?:[NSFont systemFontOfSize:13],NSForegroundColorAttributeName:NSColor.labelColor,NSParagraphStyleAttributeName:style}];
        NSRange link=[copy rangeOfString:filename];
        [text addAttributes:@{NSLinkAttributeName:source,NSUnderlineStyleAttributeName:@0} range:link];
        paragraph.editable=NO;paragraph.selectable=YES;paragraph.allowsEditingTextAttributes=YES;
        paragraph.attributedStringValue=text;paragraph.alignment=NSTextAlignmentLeft;
        VIMPresentAlert(alert,self.window,^(NSModalResponse response){
            if(response==NSAlertFirstButtonReturn)[self choose:nil];else [self showChoices:nil];
        });return;
    }
    if(!self.pendingFailure)return;
    if(self.pendingInstallerRecovery){
        NSAlert *alert=[NSAlert new];VIMSetInstallerAlertIcon(alert,CreationGuests()[self.system.indexOfSelectedItem]);
        alert.messageText=self.pendingFailureTitle;alert.informativeText=self.pendingFailure;
        self.pendingFailure=nil;self.pendingFailureTitle=nil;self.pendingInstallerRecovery=NO;
        [alert addButtonWithTitle:VIMLocalized(@"creation.use-existing-installer", @"Use Existing Installer")];[alert addButtonWithTitle:VIMLocalized(@"creation.choose-different-version", @"Choose Different Version")];
        VIMPresentAlert(alert,self.window,^(NSModalResponse response){
            if(response==NSAlertFirstButtonReturn)[self choose:nil];else [self showChoices:nil];
        });return;
    }
    NSAlert *alert=[self creationAlertWithTitle:self.pendingFailureTitle detail:self.pendingFailure];self.pendingFailure=nil;self.pendingFailureTitle=nil;
    NSURL *setupLog=self.pendingSetupLog;self.pendingSetupLog=nil;
    if(setupLog)[alert addButtonWithTitle:VIMLocalized(@"vimnewmachinewindow.show-setup-log", @"Show Setup Log")];
    VIMPresentAlert(alert,self.window,setupLog?^(NSModalResponse response){
        if(response==NSAlertSecondButtonReturn)[NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[setupLog]];
    }:nil);
}
- (void)presentDownloadFailure:(NSError *)failure source:(NSURL *)source {
    BOOL simulated=[NSUserDefaults.standardUserDefaults boolForKey:@"VIMSimulateArchiveDownloadFailure"];
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    // Apple may have replaced a live-resolved package since this job chose it.
    // Resolve again on retry; an unchanged URL still resumes its partial file.
    if(self.job[@"ResolvedFiles"]){[self.job removeObjectForKey:@"ResolvedFiles"];[self saveJob];}
    if([VIMInstallerSource shouldExplainArchiveFailure:failure source:source guest:guest
        region:simulated?@"CN":[NSLocale.currentLocale objectForKey:NSLocaleCountryCode] timeZone:NSTimeZone.localTimeZone.name]){
        self.pendingArchiveFailureURL=source;[self presentPendingFailure];
    } else [self presentCreationError:failure.localizedDescription];
}
- (void)presentInstallerChoiceFailure:(NSString *)detail {
    self.pendingInstallerRecovery=self.archiveInstallerRecovery;
    [self presentCreationTitle:VIMLocalized(@"creation.choose-a-supported-os-installer", @"Choose a supported OS installer") detail:detail];
}
- (NSStackView *)headingWithTitle:(NSTextField *)title guest:(NSString *)guest {
    // Artwork may be acquiring its original installer asset during development.
    // AppKit's imageViewWithImage: requires a non-nil image; missing art must
    // never abort the entire download page before its transfer starts.
    NSImageView *icon=[NSImageView new];icon.image=VIMGuestIconImage(guest)?:[NSImage imageWithSystemSymbolName:@"desktopcomputer" accessibilityDescription:VIMSystemTitleForGuest(guest)];
    icon.imageScaling=NSImageScaleProportionallyUpOrDown;
    [icon.widthAnchor constraintEqualToConstant:VIMIsWindowsGuest(guest)?48:52].active=YES;
    [icon.heightAnchor constraintEqualToConstant:VIMIsWindowsGuest(guest)?48:64].active=YES;
    NSStackView *heading=[NSStackView stackViewWithViews:@[icon,title]];heading.spacing=8;heading.alignment=NSLayoutAttributeCenterY;
    [title.widthAnchor constraintEqualToAnchor:heading.widthAnchor constant:-60].active=YES;return heading;
}
- (NSView *)configurationLabel:(NSString *)title symbol:(NSString *)symbol {
    NSDictionary *labels=@{@"Name":VIMLocalizedLabel(@"Name"),
        @"System":VIMLocalized(@"creation.section.system", @"System"),
        @"Username":VIMLocalized(@"creation.label.username", @"Username"),
        @"Password":VIMLocalized(@"creation.label.password", @"Password"),
        @"Processors":VIMLocalized(@"creation.label.processors", @"Processors"),
        @"Memory":VIMLocalized(@"creation.label.memory", @"Memory"),
        @"Storage":VIMLocalized(@"creation.label.storage", @"Storage"),
        @"Location":VIMLocalized(@"creation.label.library", @"Library"),
        @"Installer":VIMLocalized(@"creation.label.installer-iso", @"Installer ISO"),
        @"Edition":VIMLocalized(@"creation.label.edition", @"Edition"),
        @"Options":VIMLocalized(@"creation.label.options", @"Setup"),
        @"Updates":VIMLocalized(@"creation.label.updates", @"Updates"),
        @"Firmware":VIMLocalized(@"creation.label.firmware", @"Firmware"),
        @"Security":VIMLocalized(@"creation.label.security", @"Security"),
        @"VRAM":VIMLocalized(@"creation.label.vram", @"Video Memory"),
        @"ProductKey":VIMLocalized(@"creation.label.product-key", @"Key")};
    NSImage *image=[[NSImage imageWithSystemSymbolName:symbol accessibilityDescription:nil]
        imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:NSFont.systemFontSize weight:NSFontWeightRegular]];
    if([symbol isEqual:@"arrow.down.circle"]){
        // One text baseline for the symbol and translated CJK/Latin label.
        // Separate image/text view centers include different cell insets.
        NSFont *font=[NSFont systemFontOfSize:NSFont.systemFontSize];
        // Match the other rows'18-point icon column +8-point gap. Offset the
        // attachment by the label cell's2-point inset, retaining one baseline.
        NSImage *symbol=image;
        NSImage *tinted=[NSImage imageWithSize:NSMakeSize(26,18) flipped:NO drawingHandler:^BOOL(NSRect rect){
            NSSize size=symbol.size;CGFloat scale=MIN(1,18/MAX(1,MAX(size.width,size.height)));
            [symbol drawInRect:NSMakeRect((18-size.width*scale)/2,(18-size.height*scale)/2,size.width*scale,size.height*scale)];
            [NSColor.secondaryLabelColor setFill];NSRectFillUsingOperation(rect,NSCompositingOperationSourceIn);return YES;
        }];
        NSTextAttachment *attachment=[NSTextAttachment new];attachment.image=tinted;
        attachment.bounds=NSMakeRect(-2,round((font.ascender+font.descender-18)/2),26,18);
        NSMutableAttributedString *copy=[[NSMutableAttributedString alloc] initWithAttributedString:
            [NSAttributedString attributedStringWithAttachment:attachment]];
        [copy appendAttributedString:[[NSAttributedString alloc] initWithString:labels[title]?:title]];
        [copy addAttributes:@{NSFontAttributeName:font,NSForegroundColorAttributeName:NSColor.labelColor} range:NSMakeRange(0,copy.length)];
        NSTextField *field=[NSTextField labelWithAttributedString:copy];field.accessibilityLabel=labels[title]?:title;
        return [NSStackView stackViewWithViews:@[field]];
    }
    NSImageView *icon=[NSImageView imageViewWithImage:image];icon.contentTintColor=NSColor.secondaryLabelColor;
    [icon.widthAnchor constraintEqualToConstant:18].active=YES;[icon.heightAnchor constraintEqualToConstant:18].active=YES;
    NSStackView *label=[NSStackView stackViewWithViews:@[icon,[NSTextField labelWithString:labels[title]?:title]]];
    label.spacing=8;label.alignment=NSLayoutAttributeCenterY;return label;
}
- (NSView *)alignedFormLabel:(NSString *)title symbol:(NSString *)symbol {
    NSView *label=[self configurationLabel:title symbol:symbol];
    [label.widthAnchor constraintEqualToConstant:132].active=YES;
    return label;
}
- (NSStackView *)automaticSetupSection {
    self.automaticSwitch=[NSSwitch new];self.automaticSwitch.state=NSControlStateValueOn;
    self.automaticSwitch.controlSize=NSControlSizeRegular;
    self.automaticSwitch.target=self;self.automaticSwitch.action=@selector(automaticSetupChanged:);
    self.automaticSwitch.accessibilityLabel=VIMLocalized(@"creation.automatic-setup", @"Automatic Setup");
    self.guestUsername=[NSTextField textFieldWithString:VIMAutomaticSetup.defaultUsername];self.guestUsername.accessibilityLabel=VIMLocalized(@"creation.guest-account-name", @"Guest account name");
    self.guestPassword=[NSSecureTextField new];self.guestPassword.cell=[[VIMSecurePasswordCell alloc] initTextCell:@""];self.guestPassword.bordered=YES;self.guestPassword.bezeled=YES;self.guestPassword.editable=YES;
    self.guestPassword.accessibilityLabel=VIMLocalized(@"creation.guest-password", @"Guest password");
    self.visibleGuestPassword=[NSTextField new];self.visibleGuestPassword.cell=[[VIMPasswordCell alloc] initTextCell:@""];self.visibleGuestPassword.bordered=YES;self.visibleGuestPassword.bezeled=YES;self.visibleGuestPassword.editable=YES;
    // This creates a guest account, not a login to a host app or website.
    // Keep native secure entry without offering the host's saved passwords.
    for(NSTextField *field in @[self.guestPassword,self.visibleGuestPassword])
        if([field respondsToSelector:@selector(_setPasswordAutofillEnabled:)])[field _setPasswordAutofillEnabled:NO];
    self.visibleGuestPassword.hidden=YES;self.visibleGuestPassword.accessibilityLabel=VIMLocalized(@"creation.guest-password-visible", @"Guest password, visible");
    self.passwordVisibility=[NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"eye.slash" accessibilityDescription:VIMLocalized(@"creation.show-password", @"Show password")] target:self action:@selector(toggleGuestPassword:)];
    self.passwordVisibility.bordered=NO;self.passwordVisibility.controlSize=NSControlSizeSmall;self.passwordVisibility.contentTintColor=NSColor.secondaryLabelColor;
    self.passwordVisibility.toolTip=VIMLocalized(@"creation.show-password", @"Show password");self.passwordVisibility.accessibilityLabel=VIMLocalized(@"creation.show-password", @"Show password");
    NSView *password=[NSView new];
    self.passwordFieldContainer=password;
    [password.widthAnchor constraintEqualToConstant:240].active=YES;[password.heightAnchor constraintEqualToConstant:22].active=YES;
    for(NSTextField *field in @[self.guestPassword,self.visibleGuestPassword]){
        field.translatesAutoresizingMaskIntoConstraints=NO;field.font=[NSFont systemFontOfSize:NSFont.systemFontSize];field.focusRingType=NSFocusRingTypeExterior;
        field.drawsBackground=YES;field.backgroundColor=NSColor.textBackgroundColor;field.textColor=NSColor.textColor;
        field.cell.wraps=NO;field.cell.scrollable=YES;field.cell.usesSingleLineMode=YES;
        [password addSubview:field];[NSLayoutConstraint activateConstraints:@[[field.leadingAnchor constraintEqualToAnchor:password.leadingAnchor],[field.trailingAnchor constraintEqualToAnchor:password.trailingAnchor],[field.topAnchor constraintEqualToAnchor:password.topAnchor],[field.bottomAnchor constraintEqualToAnchor:password.bottomAnchor]]];
    }
    self.passwordVisibility.translatesAutoresizingMaskIntoConstraints=NO;[password addSubview:self.passwordVisibility];
    [NSLayoutConstraint activateConstraints:@[[self.passwordVisibility.trailingAnchor constraintEqualToAnchor:password.trailingAnchor constant:-4],[self.passwordVisibility.centerYAnchor constraintEqualToAnchor:password.centerYAnchor],[self.passwordVisibility.widthAnchor constraintEqualToConstant:20],[self.passwordVisibility.heightAnchor constraintEqualToConstant:18]]];
    [self.guestUsername.widthAnchor constraintEqualToConstant:240].active=YES;
    [self.guestUsername.heightAnchor constraintEqualToConstant:22].active=YES;
    self.automaticSharing=[NSSwitch new];self.automaticSharing.state=NSControlStateValueOn;self.automaticSharing.accessibilityLabel=VIMLocalized(@"creation.enable-file-sharing", @"Enable File Sharing");
    self.automaticRemoteLogin=[NSSwitch new];self.automaticRemoteLogin.state=NSControlStateValueOn;self.automaticRemoteLogin.accessibilityLabel=VIMLocalized(@"creation.enable-remote-login", @"Enable Remote Login");
    self.automaticSharing.controlSize=NSControlSizeSmall;self.automaticRemoteLogin.controlSize=NSControlSizeSmall;
    self.automaticLogin=[NSSwitch new];self.automaticLogin.state=NSControlStateValueOn;
    self.automaticLogin.controlSize=NSControlSizeSmall;self.automaticLogin.accessibilityLabel=VIMLocalized(@"creation.automatic-login", @"Automatic Login");
    self.automaticLogin.toolTip=VIMLocalized(@"creation.sign-in-to-this-virtual-mac-automatically-after-it-starts", @"Sign in to this virtual machine automatically after it starts. Its password is stored by the guest’s standard automatic-login service.");
    NSView *headingSpacer=[NSView new];[headingSpacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSStackView *headingTitle=(NSStackView *)[self configurationLabel:VIMLocalized(@"creation.automatic-setup", @"Automatic Setup") symbol:@"wand.and.stars"];
    ((NSTextField *)headingTitle.arrangedSubviews.lastObject).font=[NSFont systemFontOfSize:17 weight:NSFontWeightSemibold];
    NSStackView *heading=[NSStackView stackViewWithViews:@[headingTitle,headingSpacer,self.automaticSwitch]];
    heading.spacing=12;heading.alignment=NSLayoutAttributeCenterY;
    NSTextField *explanation=AssistantText(VIMLocalized(@"vimnewmachinewindow.create-your-account-automatically-turn-this-off-to-complete", @"Create your account automatically. Turn this off to complete Setup Assistant yourself."),13,NSFontWeightRegular);
    explanation.textColor=NSColor.secondaryLabelColor;
    NSBox *divider=[NSBox new];divider.boxType=NSBoxSeparator;
    NSMutableArray *rows=[NSMutableArray array];
    NSArray *titles=@[VIMLocalized(@"settings.file-sharing", @"File Sharing"),VIMLocalized(@"settings.remote-login", @"Remote Login"),VIMLocalized(@"creation.automatic-login", @"Automatic Login")];
    NSArray *symbols=@[@"folder",@"terminal",@"person.crop.circle"];
    NSArray *switches=@[self.automaticSharing,self.automaticRemoteLogin,self.automaticLogin];
    for(NSUInteger index=0;index<titles.count;index++){
        NSView *spacer=[NSView new];[spacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
        NSStackView *row=[NSStackView stackViewWithViews:@[[self configurationLabel:titles[index] symbol:symbols[index]],spacer,switches[index]]];
        row.spacing=12;row.alignment=NSLayoutAttributeCenterY;[rows addObject:row];
    }
    NSStackView *options=[NSStackView stackViewWithViews:rows];
    options.orientation=NSUserInterfaceLayoutOrientationVertical;options.alignment=NSLayoutAttributeLeading;options.spacing=18;
    for(NSView *row in rows)[row.widthAnchor constraintEqualToAnchor:options.widthAnchor].active=YES;
    self.downloadSecurityUpdates=[NSSwitch new];self.downloadSecurityUpdates.controlSize=NSControlSizeSmall;
    self.downloadSecurityUpdates.state=NSControlStateValueOn;self.downloadSecurityUpdates.accessibilityLabel=VIMLocalized(@"vimnewmachinewindow.install-the-latest-security-updates", @"Install the latest security updates");
    NSView *updateSpacer=[NSView new];[updateSpacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSStackView *updateRow=[NSStackView stackViewWithViews:@[[self configurationLabel:VIMLocalized(@"vimnewmachinewindow.install-the-latest-security-updates", @"Install the latest security updates") symbol:@"arrow.down.circle"],updateSpacer,self.downloadSecurityUpdates]];
    updateRow.spacing=12;updateRow.alignment=NSLayoutAttributeCenterY;
    NSBox *updateDivider=[NSBox new];updateDivider.boxType=NSBoxSeparator;
    self.securityUpdatesRow=updateRow;self.securityUpdatesDivider=updateDivider;
    NSStackView *section=[NSStackView stackViewWithViews:@[heading,explanation,divider,options,updateDivider,updateRow]];
    section.orientation=NSUserInterfaceLayoutOrientationVertical;section.alignment=NSLayoutAttributeLeading;section.spacing=14;
    for(NSView *row in @[heading,explanation,divider,options,updateDivider,updateRow])[row.widthAnchor constraintEqualToAnchor:section.widthAnchor].active=YES;
    return section;
}
- (void)automaticSetupChanged:(id)sender {
    BOOL enabled=self.automaticSwitch.state==NSControlStateValueOn;
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    BOOL windowsExpress=VIMIsWindowsGuest(guest)&&[self canUseExpressInstall]&&
        self.windowsExpressCheckbox.state==NSControlStateValueOn;
    BOOL accountEnabled=(windowsExpress||enabled)&&!self.creating;
    for(NSControl *control in @[self.guestUsername,self.guestPassword,self.visibleGuestPassword,self.passwordVisibility])control.enabled=accountEnabled;
    for(NSControl *control in @[self.automaticSharing,self.automaticRemoteLogin,self.automaticLogin])control.enabled=enabled;
    if(!self.editingAutomaticOptions){
        if(!VIMIsWindowsGuest(guest)) {
            self.windowsAccountCard.hidden=self.windowsAccountBody.hidden=!(enabled&&[VIMAutomaticSetup supportsGuest:guest]);
        }
        BOOL visible=windowsExpress||(enabled&&[VIMAutomaticSetup supportsGuest:guest]);
        [self setGrid:self.windowsAccountForm row:kVIMAccRowUsername hidden:!visible];
        [self setGrid:self.windowsAccountForm row:kVIMAccRowPassword hidden:!visible];
    }
}
- (void)showAutomaticOptions:(id)sender {
    if(self.window.attachedSheet)return;
    [self.window makeFirstResponder:nil];
    BOOL includesLatest=VIMIsAssistantGuest(CreationGuests()[self.system.indexOfSelectedItem]);
    self.securityUpdatesRow.hidden=includesLatest;self.securityUpdatesDivider.hidden=includesLatest;
    NSArray<NSSwitch *> *switches=@[self.automaticSwitch,self.automaticSharing,self.automaticRemoteLogin,self.automaticLogin,self.downloadSecurityUpdates];
    NSMutableArray *saved=[NSMutableArray array];for(NSSwitch *control in switches)[saved addObject:@(control.state)];self.automaticDraft=saved;
    if(!self.automaticSheet){
        self.automaticSheet=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,420,320) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
        self.automaticSheet.title=VIMLocalized(@"creation.advanced-setup", @"Advanced Setup");self.automaticSheet.releasedWhenClosed=NO;
        NSView *page=self.automaticSheet.contentView;
        AddAssistantView(page,self.automaticSection);
        NSButton *cancel=[NSButton buttonWithTitle:VIMLocalized(@"common.cancel", @"Cancel") target:self action:@selector(finishAutomaticOptions:)];cancel.tag=0;cancel.keyEquivalent=@"\e";
        NSButton *done=[NSButton buttonWithTitle:VIMLocalized(@"common.ok", @"OK") target:self action:@selector(finishAutomaticOptions:)];done.tag=1;done.keyEquivalent=@"\r";
        NSStackView *buttons=[NSStackView stackViewWithViews:@[cancel,done]];buttons.spacing=12;AddAssistantView(page,buttons);
        for(NSButton *button in @[cancel,done])[button.widthAnchor constraintGreaterThanOrEqualToConstant:80].active=YES;
        [NSLayoutConstraint activateConstraints:@[
            [self.automaticSection.leadingAnchor constraintEqualToAnchor:page.leadingAnchor constant:24],
            [self.automaticSection.trailingAnchor constraintEqualToAnchor:page.trailingAnchor constant:-24],
            [self.automaticSection.topAnchor constraintEqualToAnchor:page.topAnchor constant:24],
            [buttons.trailingAnchor constraintEqualToAnchor:page.trailingAnchor constant:-20],[buttons.bottomAnchor constraintEqualToAnchor:page.bottomAnchor constant:-20]]];
    }
    __weak typeof(self) weakSelf=self;
    [self.automaticSheet.contentView layoutSubtreeIfNeeded];
    [self.automaticSheet setContentSize:NSMakeSize(420,MAX(260,self.automaticSection.fittingSize.height+92))];
    self.editingAutomaticOptions=YES;
    [self.window beginSheet:self.automaticSheet completionHandler:^(NSModalResponse result){
        typeof(self) self=weakSelf;if(!self)return;
        if(result!=NSModalResponseOK){
            for(NSUInteger i=0;i<switches.count;i++)switches[i].state=self.automaticDraft[i].integerValue;
        }
        self.automaticDraft=nil;self.editingAutomaticOptions=NO;[self automaticSetupChanged:nil];[self focusConfigurationEditor];
    }];
}
- (void)finishAutomaticOptions:(NSButton *)sender {
    [self.window endSheet:self.automaticSheet returnCode:sender.tag?NSModalResponseOK:NSModalResponseCancel];
}
- (void)toggleGuestPassword:(id)sender {
    if(![self.window makeFirstResponder:nil])return;
    BOOL show=self.visibleGuestPassword.hidden;
    if(show)self.visibleGuestPassword.stringValue=self.guestPassword.stringValue;
    else self.guestPassword.stringValue=self.visibleGuestPassword.stringValue;
    self.visibleGuestPassword.hidden=!show;self.guestPassword.hidden=show;
    NSString *description=show?VIMLocalized(@"creation.hide-password", @"Hide password"):VIMLocalized(@"creation.show-password", @"Show password");
    self.passwordVisibility.image=[NSImage imageWithSystemSymbolName:show?@"eye":@"eye.slash" accessibilityDescription:description];
    self.passwordVisibility.accessibilityLabel=description;self.passwordVisibility.toolTip=description;
    [self.window recalculateKeyViewLoop];
    [self.window makeFirstResponder:show?self.visibleGuestPassword:self.guestPassword];
    [self updateWindowsExpressValidation];
}
- (void)sizeAssistantForConfiguration:(BOOL)configuration {
    BOOL macOS=!VIMIsWindowsGuest(CreationGuests().firstObject);
    CGFloat width=macOS?872:740;
    CGFloat height=macOS?584:556;
    if(configuration) {
        [self.configuration layoutSubtreeIfNeeded];
        CGFloat fitted=ceil(self.configurationStack.fittingSize.height)+36.0+18.0+68.0;
        height=MAX(456.0,MIN(780.0,fitted));
    }
    NSSize size=NSMakeSize(width,height);
    self.window.contentMinSize=NSZeroSize;self.window.contentMaxSize=size;self.window.contentMinSize=size;
    NSRect oldFrame=self.window.frame;
    NSRect newFrame=[self.window frameRectForContentRect:NSMakeRect(0,0,size.width,size.height)];
    if(self.window.visible&&oldFrame.size.width>0&&oldFrame.size.height>0) {
        newFrame.origin.x=round(NSMidX(oldFrame)-NSWidth(newFrame)*0.5);
        newFrame.origin.y=NSMaxY(oldFrame)-NSHeight(newFrame);
        NSScreen *screen=self.window.screen?:NSScreen.mainScreen;
        if(screen) {
            NSRect vis=screen.visibleFrame;
            if(NSMinY(newFrame)<NSMinY(vis)+12.0)newFrame.origin.y=NSMinY(vis)+12.0;
            if(NSMaxY(newFrame)>NSMaxY(vis))newFrame.origin.y=NSMaxY(vis)-NSHeight(newFrame);
        }
        [self.window setFrame:newFrame display:YES animate:NO];
    } else {
        [self.window setContentSize:size];
    }
}
- (VIMInstallerArtwork *)artworkForGuest:(NSString *)guest page:(NSView *)page {
    VIMInstallerArtwork *art=[VIMInstallerArtwork new];art.wallpaper=VIMGuestWallpaperImage(guest);
    AddAssistantView(page,art);
    [NSLayoutConstraint activateConstraints:@[[art.leadingAnchor constraintEqualToAnchor:page.leadingAnchor constant:-28],[art.widthAnchor constraintEqualToConstant:416],[art.heightAnchor constraintEqualToConstant:328],[art.centerYAnchor constraintEqualToAnchor:page.centerYAnchor constant:-10]]];return art;
}
- (void)footerOnPage:(NSView *)page leading:(NSView *)leading trailing:(NSArray<NSButton *> *)buttons {
    NSBox *line=[NSBox new];line.boxType=NSBoxSeparator;AddAssistantView(page,line);
    [NSLayoutConstraint activateConstraints:@[[line.leadingAnchor constraintEqualToAnchor:page.leadingAnchor],[line.trailingAnchor constraintEqualToAnchor:page.trailingAnchor],[line.bottomAnchor constraintEqualToAnchor:page.bottomAnchor constant:-68]]];
    if(buttons.count>0) {
        NSStackView *trailing=[NSStackView stackViewWithViews:buttons];trailing.spacing=10;AddAssistantView(page,trailing);
        for(NSButton *button in buttons){
            BOOL isPrimary=[button.keyEquivalent isEqualToString:@"\r"];
            button.controlSize=NSControlSizeLarge;
            button.font=[NSFont systemFontOfSize:13.5 weight:isPrimary?NSFontWeightMedium:NSFontWeightRegular];
            if(@available(macOS 26.0,*)) {
                button.bezelStyle=NSBezelStyleGlass;
                button.borderShape=NSControlBorderShapeCapsule;
                if(isPrimary) {
                    button.bezelColor=NSColor.controlAccentColor;
                    button.tintProminence=NSTintProminencePrimary;
                } else {
                    button.bezelColor=nil;
                    button.tintProminence=NSTintProminenceAutomatic;
                }
            } else {
                button.bezelStyle=NSBezelStylePush;
                if(isPrimary)button.bezelColor=NSColor.controlAccentColor;
            }
            [button.widthAnchor constraintGreaterThanOrEqualToConstant:104].active=YES;
            [button.heightAnchor constraintEqualToConstant:36].active=YES;
        }
        if(buttons.count>1)[buttons.firstObject.widthAnchor constraintEqualToAnchor:buttons.lastObject.widthAnchor].active=YES;
        [NSLayoutConstraint activateConstraints:@[[trailing.trailingAnchor constraintEqualToAnchor:page.trailingAnchor constant:-28],[trailing.centerYAnchor constraintEqualToAnchor:page.bottomAnchor constant:-34]]];
    }
    if(leading){
        if([leading isKindOfClass:NSButton.class]){
            NSButton *button=(NSButton *)leading;
            button.controlSize=NSControlSizeLarge;
            button.font=[NSFont systemFontOfSize:13.5];
            if(@available(macOS 26.0,*)) {
                button.bezelStyle=NSBezelStyleGlass;
                button.borderShape=NSControlBorderShapeCapsule;
                button.tintProminence=NSTintProminenceAutomatic;
            } else {
                button.bezelStyle=NSBezelStylePush;
            }
            [button.heightAnchor constraintEqualToConstant:36].active=YES;
        }
        AddAssistantView(page,leading);[NSLayoutConstraint activateConstraints:@[[leading.leadingAnchor constraintEqualToAnchor:page.leadingAnchor constant:28],[leading.centerYAnchor constraintEqualToAnchor:page.bottomAnchor constant:-34]]];
    }
}
- (void)configureWithoutISO:(id)sender {
    (void)sender;
    if(self.creating||self.inspectingISO)return;
    self.installer=nil;
    self.inspectedWindowsISO=nil;
    [self.windowsEditionPopup removeAllItems];
    NSUInteger win7Idx=[CreationGuests() indexOfObject:@"win7"];
    NSInteger sel=self.system.indexOfSelectedItem;
    if(sel<0||(NSUInteger)sel>=CreationGuests().count||!VIMCreationGuestIsEnabled(CreationGuests()[(NSUInteger)sel])) {
        if(win7Idx!=NSNotFound)[self.system selectItemAtIndex:(NSInteger)win7Idx];
    }
    [self continueToConfiguration:nil];
}
- (void)showStorageInfo:(NSButton *)sender {
    if(self.guestInfoPopover.shown&&[self.guestInfoPopoverGuest isEqual:@"_storage"]) {
        [self.guestInfoPopover close];
        return;
    }
    [self.guestInfoPopover close];
    [self.otherSystemsPopover close];
    NSTextField *body=AssistantText(VIMLocalized(@"creation.windows-storage-note", @"Grows as needed; can be enlarged later in Settings."),12.5,NSFontWeightRegular);
    body.preferredMaxLayoutWidth=260;
    body.translatesAutoresizingMaskIntoConstraints=NO;
    NSView *container=[[NSView alloc] initWithFrame:NSMakeRect(0,0,288,64)];
    [container addSubview:body];
    [NSLayoutConstraint activateConstraints:@[
        [body.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:14],
        [body.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-14],
        [body.topAnchor constraintEqualToAnchor:container.topAnchor constant:12],
        [body.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-12],
        [body.widthAnchor constraintEqualToConstant:260],
    ]];
    [container layoutSubtreeIfNeeded];
    NSSize fitted=container.fittingSize;
    container.frame=NSMakeRect(0,0,ceil(fitted.width),ceil(fitted.height));
    NSViewController *controller=[NSViewController new];
    controller.view=container;
    controller.preferredContentSize=container.frame.size;
    NSPopover *popover=[NSPopover new];
    popover.behavior=NSPopoverBehaviorTransient;
    popover.delegate=self;
    popover.contentViewController=controller;
    self.guestInfoPopover=popover;
    self.guestInfoPopoverGuest=@"_storage";
    [popover showRelativeToRect:sender.bounds ofView:sender preferredEdge:NSRectEdgeMaxY];
}
- (void)showChoices:(id)sender {
    if(self.transfer||self.assembly||self.creating)return;
    [self.otherSystemsPopover close];
    [self.guestInfoPopover close];
    self.guestInfoPopoverGuest=nil;
    self.hostCheckRequest=nil;
    self.hostApprovedGuest=nil;
    self.archiveInstallerRecovery=NO;
    self.showingProgress=NO;
    [self sizeAssistantForConfiguration:NO];
    VIMAssistantPage *page=[VIMAssistantPage new];
    __weak typeof(self) weakChoiceSelf=self;
    if(VIMIsWindowsGuest(CreationGuests().firstObject))page.onDropISO=^(NSURL *isoURL){[weakChoiceSelf handleDroppedWindowsISO:isoURL advanceToConfiguration:YES];};
    self.choices=page;self.window.contentView=page;
    self.status=self.configurationStatus;

    NSArray *guests=CreationGuests();
    BOOL allWindows=guests.count>0;
    for(NSString *g in guests) {
        if(!VIMIsWindowsGuest(g)){allWindows=NO;break;}
    }

    NSInteger selectedIndex=self.system.indexOfSelectedItem;
    if(selectedIndex<0||(NSUInteger)selectedIndex>=guests.count||!VIMCreationGuestIsEnabled(guests[(NSUInteger)selectedIndex])) {
        NSUInteger win7Index=[guests indexOfObject:@"win7"];
        if(win7Index!=NSNotFound&&VIMCreationGuestIsEnabled(guests[win7Index])) {
            selectedIndex=(NSInteger)win7Index;
        } else {
            selectedIndex=0;
            for(NSUInteger i=0;i<guests.count;i++) {
                if(VIMCreationGuestIsEnabled(guests[i])){selectedIndex=(NSInteger)i;break;}
            }
        }
        if(guests.count)[self.system selectItemAtIndex:selectedIndex];
    }

    if(allWindows) {
        self.systemOptions=@[];
        page.suppressesPageDropRing=YES;
        NSTextField *title=AssistantText(VIMLocalized(@"creation.windows-hero.title", @"Install Windows"),26,NSFontWeightSemibold);
        NSImageView *appIcon=[NSImageView imageViewWithImage:NSApp.applicationIconImage];
        [appIcon.widthAnchor constraintEqualToConstant:44].active=YES;
        [appIcon.heightAnchor constraintEqualToConstant:44].active=YES;
        NSStackView *heading=[NSStackView stackViewWithViews:@[appIcon,title]];
        heading.spacing=12;heading.alignment=NSLayoutAttributeCenterY;
        AddAssistantView(page,heading);

        NSTextField *subtitle=AssistantText(VIMLocalized(@"windows.install.media", @"Select a Windows ISO, WIM or ESD. Windows XP requires an ISO."),13.5,NSFontWeightRegular);
        subtitle.textColor=NSColor.secondaryLabelColor;
        subtitle.alignment=NSTextAlignmentCenter;
        AddAssistantView(page,subtitle);

        VIMWindowsISODropZoneView *heroZone=[[VIMWindowsISODropZoneView alloc] initWithFrame:NSZeroRect];
        heroZone.onChooseISO=^{
            [weakChoiceSelf choose:nil];
        };
        if(self.inspectingISO) {
            [heroZone setInspecting:YES filename:self.installer.lastPathComponent];
        }
        self.windowsHeroDropZone=heroZone;
        self.chooseButton=heroZone.chooseButton;
        page.onDragHighlightChanged=^(BOOL highlighted){
            heroZone.dropHighlight=highlighted;
        };
        AddAssistantView(page,heroZone);

        NSTextField *supportedHeading=[NSTextField labelWithString:VIMLocalized(@"creation.windows-hero.supported-label", @"Supported Windows versions")];
        supportedHeading.font=[NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
        supportedHeading.textColor=NSColor.secondaryLabelColor;
        AddAssistantView(page,supportedHeading);

        NSArray<NSDictionary<NSString *, id> *> *eraItems=@[
            @{@"guest":@"vista", @"title":@"Windows Vista",   @"muted":@NO},
            @{@"guest":@"win7",  @"title":@"Windows 7",       @"muted":@NO},
            @{@"guest":@"win81", @"title":@"Windows 8 / 8.1", @"muted":@NO},
            @{@"guest":@"win10", @"title":@"Windows 10",      @"muted":@NO},
            @{@"guest":@"win11", @"title":@"Windows 11",      @"muted":@NO},
            @{@"guest":@"winxp", @"title":@"Windows XP",      @"muted":@YES, @"tag":@"2D", @"tip":VIMLocalized(@"creation.hero.xp-note", @"Windows XP SP3 (2D)")},
        ];
        NSMutableArray<NSView *> *eraViews=[NSMutableArray arrayWithCapacity:eraItems.count];
        for(NSDictionary<NSString *, id> *item in eraItems) {
            NSString *g=item[@"guest"];
            VIMWindowsEraShowcaseButton *tile=[[VIMWindowsEraShowcaseButton alloc] initWithFrame:NSZeroRect];
            tile.eraIcon=VIMGuestIconImage(g)?:[NSImage imageWithSystemSymbolName:@"desktopcomputer" accessibilityDescription:item[@"title"]];
            tile.eraTitle=item[@"title"];
            tile.eraTag=item[@"tag"];
            tile.mutedEra=[item[@"muted"] boolValue];
            tile.accessibilityLabel=item[@"tip"]?:item[@"title"];
            tile.toolTip=item[@"tip"]?:[NSString stringWithFormat:VIMLocalized(@"creation.info.a11y", @"Details for %@"),item[@"title"]];
            NSUInteger gIdx=[guests indexOfObject:g];
            if(gIdx!=NSNotFound) {
                tile.tag=(NSInteger)gIdx;
                tile.target=self;
                tile.action=@selector(showGuestInfo:);
            }
            [tile.widthAnchor constraintEqualToConstant:98].active=YES;
            [tile.heightAnchor constraintEqualToConstant:72].active=YES;
            [eraViews addObject:tile];
        }
        NSStackView *eraStrip=[NSStackView stackViewWithViews:eraViews];
        eraStrip.orientation=NSUserInterfaceLayoutOrientationHorizontal;
        eraStrip.alignment=NSLayoutAttributeCenterY;
        eraStrip.spacing=8;
        AddAssistantView(page,eraStrip);

        NSTextField *hint=AssistantText(self.installer?[self currentWindowsISOHintText]:@"",11.5,NSFontWeightRegular);
        hint.textColor=NSColor.secondaryLabelColor;
        hint.alignment=NSTextAlignmentCenter;
        hint.lineBreakMode=NSLineBreakByTruncatingMiddle;
        hint.maximumNumberOfLines=1;
        hint.hidden=(self.installer==nil);
        self.windowsHintLabel=hint;
        AddAssistantView(page,hint);

        [NSLayoutConstraint activateConstraints:@[
            [heading.topAnchor constraintEqualToAnchor:page.topAnchor constant:36],
            [heading.centerXAnchor constraintEqualToAnchor:page.centerXAnchor],
            [subtitle.topAnchor constraintEqualToAnchor:heading.bottomAnchor constant:6],
            [subtitle.centerXAnchor constraintEqualToAnchor:page.centerXAnchor],
            [subtitle.widthAnchor constraintLessThanOrEqualToConstant:620],
            [heroZone.topAnchor constraintEqualToAnchor:subtitle.bottomAnchor constant:22],
            [heroZone.centerXAnchor constraintEqualToAnchor:page.centerXAnchor],
            [heroZone.widthAnchor constraintEqualToConstant:630],
            [heroZone.heightAnchor constraintEqualToConstant:206],
            [supportedHeading.topAnchor constraintEqualToAnchor:heroZone.bottomAnchor constant:22],
            [supportedHeading.centerXAnchor constraintEqualToAnchor:page.centerXAnchor],
            [eraStrip.topAnchor constraintEqualToAnchor:supportedHeading.bottomAnchor constant:10],
            [eraStrip.centerXAnchor constraintEqualToAnchor:page.centerXAnchor],
            [hint.topAnchor constraintEqualToAnchor:eraStrip.bottomAnchor constant:10],
            [hint.centerXAnchor constraintEqualToAnchor:page.centerXAnchor],
            [hint.widthAnchor constraintLessThanOrEqualToConstant:630],
        ]];

        NSButton *withoutISO=[NSButton buttonWithTitle:VIMLocalized(@"creation.windows-hero.without-iso", @"Configure Without ISO…") target:self action:@selector(configureWithoutISO:)];
        NSMutableArray<NSButton *> *trailing=[NSMutableArray array];
        if(self.installer&&!self.inspectingISO) {
            NSButton *next=[NSButton buttonWithTitle:VIMLocalized(@"ui.continue", @"Continue") target:self action:@selector(continueToConfiguration:)];
            next.keyEquivalent=@"\r";
            [trailing addObject:next];
            heroZone.chooseButton.keyEquivalent=@"";
        } else {
            heroZone.chooseButton.keyEquivalent=@"\r";
        }
        NSButton *sources=[NSButton buttonWithTitle:@"Where can I get a Windows ISO image?" target:self action:@selector(showWindowsISOLinks:)];
        sources.bordered=NO;sources.contentTintColor=NSColor.linkColor;
        sources.font=[NSFont systemFontOfSize:12];
        NSStackView *leading=[NSStackView stackViewWithViews:@[withoutISO,sources]];
        leading.spacing=16;
        [self footerOnPage:page leading:leading trailing:trailing];
        [self.window makeFirstResponder:heroZone.chooseButton];
        return;
    }

    self.windowsHeroDropZone=nil;
    BOOL experimental=ExperimentalModernGuests();
    self.window.title=VIMLocalized(@"creation.create-virtual-intel-mac", @"Create ChimeraVM");
    NSTextField *title=AssistantText(self.window.title,27,NSFontWeightSemibold);
    NSImageView *appIcon=[NSImageView imageViewWithImage:NSApp.applicationIconImage];
    [appIcon.widthAnchor constraintEqualToConstant:48].active=YES;
    [appIcon.heightAnchor constraintEqualToConstant:48].active=YES;
    NSStackView *heading=[NSStackView stackViewWithViews:@[appIcon,title]];heading.spacing=12;AddAssistantView(page,heading);
    NSTextField *intro=AssistantText(VIMLocalized(@"creation.choose-a-version-to-run-the-intel-or-powerpc-apps", @"Choose a version to run the Intel or PowerPC apps you love and revisit classic Mac designs. Every version supports graphics acceleration."),13,NSFontWeightRegular);intro.alignment=NSTextAlignmentCenter;AddAssistantView(page,intro);
    NSMutableParagraphStyle *paragraph=[NSMutableParagraphStyle new];paragraph.alignment=NSTextAlignmentCenter;paragraph.lineSpacing=5;
    intro.attributedStringValue=[[NSAttributedString alloc] initWithString:intro.stringValue attributes:@{NSFontAttributeName:intro.font,NSParagraphStyleAttributeName:paragraph,NSForegroundColorAttributeName:NSColor.labelColor}];
    [NSLayoutConstraint activateConstraints:@[[heading.topAnchor constraintEqualToAnchor:page.topAnchor constant:25],[heading.centerXAnchor constraintEqualToAnchor:page.centerXAnchor],[intro.topAnchor constraintEqualToAnchor:heading.bottomAnchor constant:experimental?9:4],[intro.centerXAnchor constraintEqualToAnchor:page.centerXAnchor],[intro.widthAnchor constraintEqualToConstant:450]]];
    NSMutableArray *rows=[NSMutableArray array];
    const NSUInteger columns=experimental?3:2;
    if(selectedIndex<0||(NSUInteger)selectedIndex>=guests.count){selectedIndex=0;if(guests.count)[self.system selectItemAtIndex:0];}
    for(NSUInteger i=0;i<guests.count;i++) {
        VIMSystemOption *button=[VIMSystemOption new];button.title=VIMSystemTitleForGuest(guests[i]);button.target=self;button.action=@selector(selectSystem:);
        button.doubleAction=@selector(continueToConfiguration:);
        button.tag=i;button.columns=columns;button.roundel=VIMGuestIconImage(guests[i]);button.bordered=NO;[button setButtonType:NSButtonTypeRadio];
        button.focusRingType=NSFocusRingTypeNone;
        button.state=(NSInteger)i==selectedIndex?NSControlStateValueOn:NSControlStateValueOff;
        button.accessibilityLabel=button.title;
        [button.heightAnchor constraintEqualToConstant:46].active=YES;[rows addObject:button];
    }
    if(!experimental) {
        VIMSystemOption *newer=[VIMSystemOption new];
        newer.title=VIMLocalized(@"creation.macos-monterey-12-or-later", @"macOS Monterey 12 or later");
        newer.target=self;newer.action=@selector(showNewerSystems:);newer.recommendation=YES;
        newer.tag=rows.count;newer.columns=columns;newer.roundel=[NSImage imageNamed:@"montereyIcon"];
        newer.bordered=NO;newer.focusRingType=NSFocusRingTypeNone;newer.accessibilityLabel=newer.title;
        [newer.heightAnchor constraintEqualToConstant:46].active=YES;[rows addObject:newer];
    }
    // Each chronological column fits its own longest title, including the
    // icon/title insets. Equalizing all three to Snow Leopard's width pushes
    // the outside selection rings beyond the fixed window's edges.
    const NSUInteger height=(rows.count+columns-1)/columns;
    for(NSUInteger column=0;column<columns;column++) {
        CGFloat width=240;
        NSUInteger end=MIN(rows.count,(column+1)*height);
        for(NSUInteger i=column*height;i<end;i++)
            width=MAX(width,ceil([((VIMSystemOption *)rows[i]).title sizeWithAttributes:@{NSFontAttributeName:[NSFont systemFontOfSize:15 weight:NSFontWeightRegular]}].width)+72);
        for(NSUInteger i=column*height;i<end;i++) {
            NSView *row=rows[i];[row.widthAnchor constraintEqualToConstant:width].active=YES;
        }
    }
    self.systemOptions=[rows copy];
    // Content-sized columns, filled in release order down each column.
    NSMutableArray *pairs=[NSMutableArray array];
    for(NSUInteger index=0;index<height;index++){
        NSMutableArray *pair=[NSMutableArray array];
        for(NSUInteger column=0;column<columns;column++)if(index+column*height<rows.count)[pair addObject:rows[index+column*height]];
        NSStackView *line=[NSStackView stackViewWithViews:pair];line.spacing=16;line.alignment=NSLayoutAttributeCenterY;[pairs addObject:line];
    }
    NSStackView *stack=[NSStackView stackViewWithViews:pairs];stack.orientation=NSUserInterfaceLayoutOrientationVertical;stack.alignment=NSLayoutAttributeLeading;stack.spacing=experimental?5:4;AddAssistantView(page,stack);
    [NSLayoutConstraint activateConstraints:@[[stack.centerXAnchor constraintEqualToAnchor:page.centerXAnchor],
        [stack.leadingAnchor constraintGreaterThanOrEqualToAnchor:page.leadingAnchor constant:20],
        [stack.trailingAnchor constraintLessThanOrEqualToAnchor:page.trailingAnchor constant:-20],
        [stack.topAnchor constraintEqualToAnchor:intro.bottomAnchor constant:experimental?19:6]]];
    NSButton *other=[NSButton buttonWithTitle:VIMLocalized(@"vimnewmachinewindow.looking-for-other-versions-of-macos-ios-or-ipados", @"Looking for other versions of macOS, iOS, or iPadOS?") target:self action:@selector(showOtherSystems:)];
    other.bordered=NO;other.font=[NSFont systemFontOfSize:12];other.contentTintColor=NSColor.linkColor;
    AddAssistantView(page,other);
    [NSLayoutConstraint activateConstraints:@[[other.centerXAnchor constraintEqualToAnchor:page.centerXAnchor],
        [other.centerYAnchor constraintEqualToAnchor:page.bottomAnchor constant:experimental?-116:-105]]];
    self.chooseButton.title=VIMLocalized(@"creation.use-an-existing-installer", @"Use an Existing Installer…");self.chooseButton.bezelStyle=NSBezelStyleRounded;
    NSButton *next=[NSButton buttonWithTitle:VIMLocalized(@"ui.continue", @"Continue") target:self action:@selector(continueToConfiguration:)];next.keyEquivalent=@"\r";
    [self footerOnPage:page leading:self.chooseButton trailing:@[next]];
    if(self.systemOptions.count)
        [self.window makeFirstResponder:self.systemOptions[(NSUInteger)selectedIndex]];
}
- (void)showWindowsISOLinks:(NSButton *)sender {
    if(self.otherSystemsPopover.shown){[self.otherSystemsPopover close];return;}
    NSFont *font=[NSFont systemFontOfSize:13];
    NSMutableParagraphStyle *paragraph=[NSMutableParagraphStyle new];paragraph.lineSpacing=3;
    NSDictionary *attributes=@{NSFontAttributeName:font,NSForegroundColorAttributeName:NSColor.labelColor,NSParagraphStyleAttributeName:paragraph};
    NSMutableAttributedString *text=[NSMutableAttributedString new];
    void (^plain)(NSString *)=^(NSString *copy){[text appendAttributedString:[[NSAttributedString alloc] initWithString:copy attributes:attributes]];};
    void (^heading)(NSString *)=^(NSString *copy){
        NSMutableDictionary *style=[attributes mutableCopy];style[NSFontAttributeName]=[NSFont systemFontOfSize:13 weight:NSFontWeightSemibold];
        [text appendAttributedString:[[NSAttributedString alloc] initWithString:[copy stringByAppendingString:@"\n"] attributes:style]];
    };
    void (^link)(NSString *,NSString *)=^(NSString *label,NSString *URL){
        NSUInteger start=text.length;
        plain(label);plain(@" ↗\n");
        [text addAttributes:@{NSLinkAttributeName:[NSURL URLWithString:URL],NSForegroundColorAttributeName:NSColor.linkColor,NSUnderlineStyleAttributeName:@0} range:NSMakeRange(start,text.length-start-1)];
    };
    heading(@"Official Microsoft ISO Downloads (x64)");
    link(@"Windows 11 Disk Image (ISO)",@"https://www.microsoft.com/software-download/windows11");
    link(@"Windows 10 Disk Image (ISO)",@"https://www.microsoft.com/software-download/windows10ISO");
    plain(@"\n");
    heading(@"Windows XP, Vista, 7 & 8");
    link(@"NTRiver Windows ISO Downloads",@"https://ntriver.org/download-windows-office");
    plain(VIMLocalized(@"windows.install.help", @"Click “Choose Windows Image…” to open the downloaded ISO."));
    CGFloat width=390;
    VIMRecommendationParagraph *body=[[VIMRecommendationParagraph alloc] initWithFrame:NSMakeRect(18,16,width,220)];
    body.editable=NO;body.selectable=NO;body.drawsBackground=NO;body.textContainerInset=NSZeroSize;body.textContainer.lineFragmentPadding=0;
    body.textContainer.containerSize=NSMakeSize(width,CGFLOAT_MAX);[body.textStorage setAttributedString:text];
    [body.layoutManager ensureLayoutForTextContainer:body.textContainer];
    CGFloat height=ceil([body.layoutManager usedRectForTextContainer:body.textContainer].size.height);
    body.frame=NSMakeRect(18,16,width,height);
    NSViewController *controller=[NSViewController new];controller.view=[[NSView alloc] initWithFrame:NSMakeRect(0,0,width+36,height+32)];[controller.view addSubview:body];
    controller.preferredContentSize=controller.view.frame.size;
    self.otherSystemsPopover=[NSPopover new];self.otherSystemsPopover.behavior=NSPopoverBehaviorTransient;self.otherSystemsPopover.contentViewController=controller;
    [self.otherSystemsPopover showRelativeToRect:sender.bounds ofView:sender preferredEdge:NSRectEdgeMinY];
}
- (NSDictionary<NSString *, NSString *> *)guestInfoDetailsForGuest:(NSString *)guest {
    NSDictionary<NSString *, NSDictionary<NSString *, NSString *> *> *catalog=@{
        @"winxp": @{
            @"summary": VIMLocalized(@"creation.info.winxp.summary", @"32-bit Windows XP (SP3 recommended) for legacy apps and basic desktop use."),
            @"graphics": VIMLocalized(@"creation.info.winxp.graphics", @"2D graphics (no 3D acceleration)"),
            @"display": VIMLocalized(@"creation.info.winxp.display", @"Standard 1x (96 DPI) · 60 Hz"),
            @"firmware": VIMLocalized(@"creation.firmware.bios", @"BIOS"),
        },
        @"vista": @{
            @"summary": VIMLocalized(@"creation.info.vista.summary", @"Windows Vista SP2 (x64 or x86) with Aero Glass and DirectX 9–11."),
            @"graphics": VIMLocalized(@"creation.info.vista.graphics", @"WDDM 1.0 · D3D9–11 (Metal 3)"),
            @"display": VIMLocalized(@"creation.info.vista.display", @"1x default (optional 150% Retina + MetalFX · 60 Hz)"),
            @"firmware": VIMLocalized(@"creation.firmware.bios", @"BIOS"),
        },
        @"win7": @{
            @"badge": VIMLocalized(@"creation.badge.recommended", @"Recommended"),
            @"summary": VIMLocalized(@"creation.info.win7.summary", @"Ideal for classic apps, Aero Glass, and DirectX 9–11 games (SP1 x64 or x86)."),
            @"graphics": VIMLocalized(@"creation.info.win7.graphics", @"WDDM 1.1 · D3D9–11 (Metal 3)"),
            @"display": VIMLocalized(@"creation.info.win7.display", @"1x default (optional 150% Retina + MetalFX · 60 Hz)"),
            @"firmware": VIMLocalized(@"creation.firmware.bios", @"BIOS"),
        },
        @"win8": @{
            @"summary": VIMLocalized(@"creation.info.win8.summary", @"Windows 8 (x64 or x86) with DirectX 9–11 and USB 3.0. Use Windows 8.1 for 200% Retina."),
            @"graphics": VIMLocalized(@"creation.info.win8.graphics", @"WDDM 1.2 · D3D9–11 (Metal 3)"),
            @"display": VIMLocalized(@"creation.info.win8.display", @"1x default (optional 150% Retina · Adaptive Hz)"),
            @"firmware": VIMLocalized(@"creation.firmware.uefi-or-bios", @"UEFI (recommended) or BIOS"),
        },
        @"win81": @{
            @"summary": VIMLocalized(@"creation.info.win81.summary", @"Lightweight Windows (x64 or x86) with DirectX 9–11 and native 200% Retina."),
            @"graphics": VIMLocalized(@"creation.info.win81.graphics", @"WDDM 1.3 · D3D9–11 (Metal 3)"),
            @"display": VIMLocalized(@"creation.info.win81.display", @"200% Retina on by default · Adaptive Hz"),
            @"firmware": VIMLocalized(@"creation.firmware.uefi-or-bios", @"UEFI (recommended) or BIOS"),
        },
        @"win10": @{
            @"badge": VIMLocalized(@"creation.badge.recommended", @"Recommended"),
            @"summary": VIMLocalized(@"creation.info.win10.summary", @"Great for modern apps and games (1507–22H2, x64 or x86)."),
            @"graphics": VIMLocalized(@"creation.info.win10.graphics", @"WDDM 2.0/2.2 · D3D9–11 (Metal 3)"),
            @"display": VIMLocalized(@"creation.info.win10.display", @"200% Retina on by default · Adaptive Hz"),
            @"firmware": VIMLocalized(@"creation.firmware.uefi-or-bios", @"UEFI (recommended) or BIOS"),
        },
        @"win11": @{
            @"badge": VIMLocalized(@"creation.badge.recommended", @"Recommended"),
            @"summary": VIMLocalized(@"creation.info.win11.summary", @"Latest Windows release (24H2/26H2 x64)."),
            @"graphics": VIMLocalized(@"creation.info.win11.graphics", @"WDDM 2.2 · D3D9–11 (Metal 3)"),
            @"display": VIMLocalized(@"creation.info.win11.display", @"200% Retina on by default · Adaptive Hz"),
            @"firmware": VIMLocalized(@"creation.info.win11.firmware", @"UEFI + Virtual TPM 2.0"),
        },
    };
    return catalog[guest]?:@{};
}
- (void)popoverDidClose:(NSNotification *)notification {
    if(notification.object==self.guestInfoPopover) {
        self.guestInfoLastClosedGuest=self.guestInfoPopoverGuest;
        self.guestInfoClosedAt=NSProcessInfo.processInfo.systemUptime;
        self.guestInfoPopoverGuest=nil;
    }
}
- (void)showGuestInfo:(NSButton *)sender {
    NSArray<NSString *> *guests=CreationGuests();
    if(sender.tag<0||(NSUInteger)sender.tag>=guests.count)return;
    NSString *guest=guests[(NSUInteger)sender.tag];
    if(self.guestInfoPopover.shown&&[self.guestInfoPopoverGuest isEqual:guest]) {
        [self.guestInfoPopover close];
        return;
    }
    if([self.guestInfoLastClosedGuest isEqual:guest]&&
       (NSProcessInfo.processInfo.systemUptime-self.guestInfoClosedAt)<0.25) {
        self.guestInfoLastClosedGuest=nil;
        return;
    }
    [self.guestInfoPopover close];
    [self.otherSystemsPopover close];
    NSDictionary<NSString *, NSString *> *details=[self guestInfoDetailsForGuest:guest];
    const CGFloat contentW=284;
    NSImageView *icon=[NSImageView imageViewWithImage:VIMGuestIconImage(guest)?:[NSImage imageWithSystemSymbolName:@"desktopcomputer" accessibilityDescription:nil]];
    icon.imageScaling=NSImageScaleProportionallyUpOrDown;
    [icon.widthAnchor constraintEqualToConstant:20].active=YES;
    [icon.heightAnchor constraintEqualToConstant:20].active=YES;
    NSTextField *heading=[NSTextField labelWithString:VIMSystemTitleForGuest(guest)];
    heading.font=[NSFont systemFontOfSize:14 weight:NSFontWeightSemibold];
    heading.textColor=NSColor.labelColor;
    [heading setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSMutableArray<NSView *> *headerViews=[NSMutableArray arrayWithObjects:icon,heading,nil];
    NSString *badge=details[@"badge"];
    if(badge.length) {
        NSView *spacer=[NSView new];[spacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
        NSTextField *badgeLabel=[NSTextField labelWithString:badge];
        badgeLabel.font=[NSFont systemFontOfSize:10.5 weight:NSFontWeightSemibold];
        BOOL accent=[guest isEqual:@"win7"]||[guest isEqual:@"win10"]||[guest isEqual:@"win11"];
        badgeLabel.textColor=accent?NSColor.controlAccentColor:NSColor.secondaryLabelColor;
        [headerViews addObject:spacer];
        [headerViews addObject:badgeLabel];
    }
    NSStackView *headerRow=[NSStackView stackViewWithViews:headerViews];
    headerRow.spacing=8;headerRow.alignment=NSLayoutAttributeCenterY;

    NSMutableParagraphStyle *para=[NSMutableParagraphStyle new];
    para.lineSpacing=3;para.lineBreakMode=NSLineBreakByWordWrapping;
    NSString *summaryStr=details[@"summary"]?:@"";
    NSTextField *summary=AssistantText(summaryStr,12.5,NSFontWeightRegular);
    summary.preferredMaxLayoutWidth=contentW;
    summary.attributedStringValue=[[NSAttributedString alloc] initWithString:summaryStr attributes:@{
        NSFontAttributeName:summary.font,
        NSForegroundColorAttributeName:NSColor.labelColor,
        NSParagraphStyleAttributeName:para,
    }];

    NSBox *divider=[NSBox new];divider.boxType=NSBoxSeparator;

    NSArray<NSArray<NSString *> *> *specs=@[
        @[VIMLocalized(@"creation.info.label.graphics", @"Graphics"), details[@"graphics"]?:@""],
        @[VIMLocalized(@"creation.info.label.display", @"Display"), details[@"display"]?:@""],
        @[VIMLocalized(@"creation.info.label.firmware", @"Firmware"), details[@"firmware"]?:@""],
    ];
    NSMutableArray<NSArray<NSView *> *> *gridRows=[NSMutableArray array];
    for(NSArray<NSString *> *row in specs) {
        NSTextField *k=[NSTextField labelWithString:row[0]];
        k.font=[NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
        k.textColor=NSColor.secondaryLabelColor;
        [k setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        [k setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        NSTextField *v=AssistantText(row[1],11.5,NSFontWeightRegular);
        v.textColor=NSColor.labelColor;
        v.preferredMaxLayoutWidth=contentW-72;
        [gridRows addObject:@[k,v]];
    }
    NSGridView *specGrid=[NSGridView gridViewWithViews:gridRows];
    specGrid.rowSpacing=5;specGrid.columnSpacing=10;
    specGrid.yPlacement=NSGridCellPlacementTop;
    [specGrid columnAtIndex:0].xPlacement=NSGridCellPlacementLeading;
    [specGrid columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;

    NSStackView *stack=[NSStackView stackViewWithViews:@[headerRow,summary,divider,specGrid]];
    stack.orientation=NSUserInterfaceLayoutOrientationVertical;
    stack.alignment=NSLayoutAttributeLeading;
    stack.spacing=10;
    stack.translatesAutoresizingMaskIntoConstraints=NO;
    for(NSView *v in @[headerRow,summary,divider,specGrid])
        [v.widthAnchor constraintEqualToAnchor:stack.widthAnchor].active=YES;

    NSView *container=[[NSView alloc] initWithFrame:NSMakeRect(0,0,contentW+32,180)];
    [container addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:16],
        [stack.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-16],
        [stack.topAnchor constraintEqualToAnchor:container.topAnchor constant:14],
        [stack.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-14],
        [stack.widthAnchor constraintEqualToConstant:contentW],
    ]];
    [container layoutSubtreeIfNeeded];
    NSSize fitted=container.fittingSize;
    container.frame=NSMakeRect(0,0,ceil(fitted.width),ceil(fitted.height));

    NSViewController *controller=[NSViewController new];
    controller.view=container;
    controller.preferredContentSize=container.frame.size;
    NSPopover *popover=[NSPopover new];
    popover.behavior=NSPopoverBehaviorTransient;
    popover.delegate=self;
    popover.contentViewController=controller;
    self.guestInfoPopover=popover;
    self.guestInfoPopoverGuest=guest;
    [popover showRelativeToRect:sender.bounds ofView:sender preferredEdge:NSRectEdgeMaxY];
}
- (void)showOtherSystems:(NSButton *)sender {
    [self showSystemRecommendations:sender modernOnly:NO];
}
- (void)showNewerSystems:(NSButton *)sender {
    [self showSystemRecommendations:sender modernOnly:YES];
}
- (void)showSystemRecommendations:(NSButton *)sender modernOnly:(BOOL)modernOnly {
    if(self.otherSystemsPopover.shown){[self.otherSystemsPopover close];return;}
    NSFont *font=[NSFont systemFontOfSize:13];
    NSMutableParagraphStyle *paragraph=[NSMutableParagraphStyle new];paragraph.lineSpacing=3;
    NSDictionary *attributes=@{NSFontAttributeName:font,NSForegroundColorAttributeName:NSColor.labelColor,NSParagraphStyleAttributeName:paragraph};
    NSMutableAttributedString *text=[NSMutableAttributedString new];
    void (^plain)(NSString *)=^(NSString *copy){[text appendAttributedString:[[NSAttributedString alloc] initWithString:copy attributes:attributes]];};
    void (^heading)(NSString *)=^(NSString *copy){
        NSMutableDictionary *style=[attributes mutableCopy];style[NSFontAttributeName]=[NSFont systemFontOfSize:13 weight:NSFontWeightSemibold];
        [text appendAttributedString:[[NSAttributedString alloc] initWithString:[copy stringByAppendingString:@"\n"] attributes:style]];
    };
    void (^app)(NSString *,NSString *,NSString *)=^(NSString *name,NSString *image,NSString *URL){
        NSTextAttachment *icon=[NSTextAttachment new];
        if([image isEqual:@"HostTerminal"]) {
            NSURL *terminal=[NSWorkspace.sharedWorkspace URLForApplicationWithBundleIdentifier:@"com.apple.Terminal"]?:[NSURL fileURLWithPath:@"/System/Applications/Utilities/Terminal.app"];
            icon.image=[NSWorkspace.sharedWorkspace iconForFile:terminal.path];
        } else icon.image=[NSImage imageNamed:image]?:[NSImage imageWithSystemSymbolName:@"display" accessibilityDescription:nil];
        icon.bounds=NSMakeRect(0,-3,18,18);
        NSUInteger start=text.length;
        [text appendAttributedString:[NSAttributedString attributedStringWithAttachment:icon]];
        plain(@"\u2060\u00a0\u2060");
        plain([name stringByReplacingOccurrencesOfString:@" " withString:@"\u00a0"]);plain(@"\u2060");
        NSTextAttachment *arrow=[NSTextAttachment new];
        NSImage *symbol=[NSImage imageWithSystemSymbolName:@"arrow.up.right" accessibilityDescription:VIMLocalized(@"creation.opens-website", @"Opens website")];
        if(@available(macOS 12.0,*))symbol=[symbol imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithHierarchicalColor:NSColor.linkColor]];
        // Keep the arrow and icon clickable, without a text or image underline.
        arrow.image=[NSImage imageWithSize:NSMakeSize(12,12) flipped:NO drawingHandler:^BOOL(NSRect bounds){
            [symbol drawInRect:NSMakeRect(1,2,10,10)];return YES;
        }];
        arrow.bounds=NSMakeRect(0,-1,12,12);[text appendAttributedString:[NSAttributedString attributedStringWithAttachment:arrow]];
        [text addAttributes:@{NSLinkAttributeName:[NSURL URLWithString:URL],NSForegroundColorAttributeName:NSColor.linkColor,
            NSUnderlineStyleAttributeName:@0} range:NSMakeRange(start,text.length-start)];
    };
    if(modernOnly) {
        int arm=0;size_t size=sizeof(arm);sysctlbyname("hw.optional.arm64",&arm,&size,NULL,0);
        plain(VIMLocalized(@"creation.you-can-virtualize-macos-monterey-12-and-later-using", @"You can virtualize macOS Monterey 12 and later using "));
        if(arm) {
            app(@"VirtualBuddy",@"RecommendedVirtualBuddy",VIMVirtualBuddyReleaseURL().absoluteString);plain(@", ");
            app(@"UTM",@"RecommendedUTM",@"https://getutm.app");plain(VIMLocalized(@"ui.or", @", or "));
            app(@"Virtual Mac on iPad",@"RecommendedVirtualMac",@"https://github.com/nfzerox/VirtualMacOniPad");
            plain(VIMLocalized(@"creation.then-run-intel-based-apps-using-rosetta", @", then run Intel-based apps using Rosetta."));
        } else {
            app(@"Parallels Desktop 26",@"RecommendedParallels",@"https://www.parallels.com/products/desktop/");plain(@".");
        }
    } else {
    heading(VIMLocalized(@"vimnewmachinewindow.powerpc-versions-of-mac-os-x", @"PowerPC versions of Mac OS X"));
    app(@"Ptolemy",@"RecommendedPtolemy",@"https://github.com/dadanobel/ptolemy/releases");plain(VIMLocalized(@"creation.or", @" or "));
    app(@"ppc-osx-vgpu",@"HostTerminal",@"https://github.com/linuxkid473/ppc-osx-vgpu");
    plain(@"\n\n");heading(VIMLocalized(@"vimnewmachinewindow.apple-silicon-versions-of-macos", @"Apple silicon versions of macOS"));
    app(@"VirtualBuddy",@"RecommendedVirtualBuddy",VIMVirtualBuddyReleaseURL().absoluteString);plain(VIMLocalized(@"creation.or", @" or "));
    app(@"UTM",@"RecommendedUTM",@"https://getutm.app");
    plain(@"\n\n");heading(VIMLocalized(@"vimnewmachinewindow.macos-on-iphone-or-ipad", @"macOS on iPhone or iPad"));
    app(@"Henge",@"RecommendedHenge",@"https://github.com/Leviidev/Henge");plain(VIMLocalized(@"creation.or", @" or "));
    app(@"Virtual Mac on iPad",@"RecommendedVirtualMac",@"https://github.com/nfzerox/VirtualMacOniPad");
    plain(@"\n\n");heading(VIMLocalized(@"creation.ios-and-ipados", @"iOS and iPadOS"));
    app(@"Light Touch",@"RecommendedLightTouch",@"https://samhenri.gold/lighttouch/");plain(VIMLocalized(@"creation.or", @" or "));
    app(@"vphone",@"RecommendedVphone",@"https://github.com/Lakr233/vphone-cli/releases/");
    }
    CGFloat width=modernOnly?350:390;
    VIMRecommendationParagraph *body=[[VIMRecommendationParagraph alloc] initWithFrame:NSMakeRect(18,16,width,240)];
    body.editable=NO;body.selectable=NO;body.drawsBackground=NO;body.textContainerInset=NSZeroSize;body.textContainer.lineFragmentPadding=0;
    body.textContainer.containerSize=NSMakeSize(width,CGFLOAT_MAX);[body.textStorage setAttributedString:text];
    [body.layoutManager ensureLayoutForTextContainer:body.textContainer];
    CGFloat height=ceil([body.layoutManager usedRectForTextContainer:body.textContainer].size.height);
    body.frame=NSMakeRect(18,16,width,height);
    NSViewController *controller=[NSViewController new];controller.view=[[NSView alloc] initWithFrame:NSMakeRect(0,0,width+36,height+32)];[controller.view addSubview:body];
    controller.preferredContentSize=controller.view.frame.size;
    self.otherSystemsPopover=[NSPopover new];self.otherSystemsPopover.behavior=NSPopoverBehaviorTransient;self.otherSystemsPopover.contentViewController=controller;
    [self.otherSystemsPopover showRelativeToRect:sender.bounds ofView:sender preferredEdge:NSRectEdgeMinY];
}
- (void)selectSystem:(NSButton *)sender {
    [self.otherSystemsPopover close];
    [self.guestInfoPopover close];
    self.guestInfoPopoverGuest=nil;
    NSArray *guests=CreationGuests();
    if(sender.tag<0||(NSUInteger)sender.tag>=guests.count||!VIMCreationGuestIsEnabled(guests[(NSUInteger)sender.tag]))return;
    if(self.system.indexOfSelectedItem!=sender.tag)self.hostCheckRequest=nil;
    [self.system selectItemAtIndex:sender.tag];[self systemChanged:nil];
    NSString *guest=guests[self.system.indexOfSelectedItem];
    if(!VIMIsWindowsGuest(guest))self.installer=nil;
    self.downloadSecurityUpdates.state=NSControlStateValueOn;
    for(VIMSystemOption *option in self.systemOptions)option.state=(!option.optionDisabled&&option.tag==sender.tag)?NSControlStateValueOn:NSControlStateValueOff;
    if(VIMIsWindowsGuest(guest)) {
        NSString *hintText=[self currentWindowsISOHintText];
        self.windowsHintLabel.stringValue=hintText;
        self.mediaLabel.stringValue=hintText;
        return;
    }
    self.mediaLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"creation.will-be-downloaded-from-and-prepared-automatically", @"%@ will be downloaded from %@ and prepared automatically."),
        VIMOperatingSystemName(guest),[@[@"tiger",@"leopard",@"snowleopard"] containsObject:guest]?VIMLocalized(@"creation.the-internet-archive", @"the Internet Archive"):@"Apple"];
}
- (void)checkSelectedGuestHost:(dispatch_block_t)proceed {
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    if(!VIMGuestRequiresPVGHostSupport(guest)||[self.hostApprovedGuest isEqual:guest]){
        proceed();return;
    }
    NSString *notice=VIMHostUpdateNoticeForGuest(NSProcessInfo.processInfo.operatingSystemVersion,guest);
    if(notice){VIMPresentHostUpdateRequiredAlert(notice,self.window);return;}
    if(self.hostCheckRequest)return;
    NSUUID *request=NSUUID.UUID;self.hostCheckRequest=request;
    VIMCheckRosettaForPVG(^(BOOL missing,NSError *failure){
        if(![self.hostCheckRequest isEqual:request])return;
        self.hostCheckRequest=nil;
        if(!self.window.visible||![guest isEqual:CreationGuests()[self.system.indexOfSelectedItem]])return;
        if(failure){VIMPresentError(failure,self.window);return;}
        if(missing){VIMPresentRosettaRequiredAlert(self.window,YES);return;}
        self.hostApprovedGuest=guest;
        proceed();
    });
}
// VirtualBuddy virtualizes macOS 12 and later natively on Apple silicon, far
// faster than an emulated Intel Mac. Intel hosts can't run it; show the page
// there only for testing (defaults write ... VIMShowVirtualBuddyRecommendation).
static BOOL ShowsVirtualBuddyRecommendation(NSString *guest) {
    if(!VIMIsPostBigSurGuest(guest))return NO;
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMShowVirtualBuddyRecommendation"])return YES;
    int arm=0;size_t size=sizeof(arm);sysctlbyname("hw.optional.arm64",&arm,&size,NULL,0);
    return arm&&NSProcessInfo.processInfo.operatingSystemVersion.majorVersion>=12;
}
- (void)showVirtualBuddyRecommendation {
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    self.showingProgress=NO;
    [self sizeAssistantForConfiguration:NO];
    NSView *page=[VIMAssistantPage new];self.window.contentView=page;
    [self artworkForGuest:guest page:page];
    NSTextField *title=AssistantText([NSString stringWithFormat:VIMLocalized(@"vimnewmachinewindow.run-macos-faster-with-virtualbuddy", @"Run macOS %@ faster with VirtualBuddy"),VIMReleaseNameForGuest(guest)],23,NSFontWeightSemibold);
    NSString *release=VIMSystemTitleForGuest(guest);
    NSMutableParagraphStyle *paragraph=[NSMutableParagraphStyle new];paragraph.lineSpacing=4;paragraph.lineBreakMode=NSLineBreakByWordWrapping;
    const CGFloat column=400;
    NSTextField *(^Body)(NSString *)=^NSTextField *(NSString *text){
        NSTextField *field=AssistantText(text,13,NSFontWeightRegular);field.preferredMaxLayoutWidth=column;
        field.attributedStringValue=[[NSAttributedString alloc] initWithString:text attributes:@{NSFontAttributeName:field.font,NSForegroundColorAttributeName:NSColor.labelColor,NSParagraphStyleAttributeName:paragraph}];
        [field.widthAnchor constraintEqualToConstant:column].active=YES;return field;
    };
    // macOS guests contain their own Rosetta installation. Do not promise
    // compatibility with an unreleased host OS or future Apple silicon.
    NSTextField *intro=Body([NSString stringWithFormat:VIMLocalized(@"vimnewmachinewindow.virtualbuddy-runs-the-apple-silicon-version-of-with-hardware", @"VirtualBuddy runs the Apple silicon version of %@ with hardware acceleration. Intel apps use Rosetta inside the virtual machine, independently of this Mac’s Rosetta installation."),release]);
    NSTextField *when=Body(VIMLocalized(@"vimnewmachinewindow.continue-with-virtual-intel-mac-for-intel-specific-apps", @"Continue with ChimeraVM for Intel-only apps, OpenGL-based apps, plug-ins, or kernel extensions that can’t run using Rosetta."));
    NSImageView *icon=[NSImageView imageViewWithImage:[NSImage imageNamed:@"RecommendedVirtualBuddy"]?:NSApp.applicationIconImage];
    [icon.widthAnchor constraintEqualToConstant:44].active=YES;[icon.heightAnchor constraintEqualToConstant:44].active=YES;
    NSTextField *name=AssistantText(@"VirtualBuddy",15,NSFontWeightSemibold);
    NSTextField *about=AssistantText(VIMLocalized(@"vimnewmachinewindow.virtualize-macos-12-and-later-on-apple-silicon", @"Virtualize macOS 12 and later on Apple silicon"),11,NSFontWeightRegular);about.textColor=NSColor.secondaryLabelColor;
    NSStackView *labels=[NSStackView stackViewWithViews:@[name,about]];labels.orientation=NSUserInterfaceLayoutOrientationVertical;labels.alignment=NSLayoutAttributeLeading;labels.spacing=2;
    NSButton *get=[NSButton buttonWithTitle:VIMLocalized(@"vimnewmachinewindow.get", @"Get") target:self action:@selector(openVirtualBuddy:)];get.bezelStyle=NSBezelStyleRounded;
    get.font=[NSFont systemFontOfSize:13 weight:NSFontWeightSemibold];get.contentTintColor=NSColor.whiteColor;
    get.attributedTitle=[[NSAttributedString alloc] initWithString:VIMLocalized(@"vimnewmachinewindow.get", @"Get") attributes:@{NSFontAttributeName:get.font,NSForegroundColorAttributeName:NSColor.whiteColor}];
    get.bordered=NO;get.wantsLayer=YES;get.layer.backgroundColor=NSColor.systemBlueColor.CGColor;
    get.layer.cornerRadius=13;get.layer.masksToBounds=YES;
    [get.widthAnchor constraintEqualToConstant:60].active=YES;[get.heightAnchor constraintEqualToConstant:26].active=YES;
    NSStackView *card=[NSStackView stackViewWithViews:@[icon,labels]];card.spacing=12;card.alignment=NSLayoutAttributeCenterY;
    [card addView:get inGravity:NSStackViewGravityTrailing];
    // NSBox keeps the dynamic fill current across light and dark appearance.
    NSBox *box=[NSBox new];box.boxType=NSBoxCustom;box.cornerRadius=10;box.borderWidth=0;
    if(@available(macOS 26.0,*))box.fillColor=NSColor.quaternarySystemFillColor;
    else {
        box.fillColor=[NSColor.controlBackgroundColor blendedColorWithFraction:.06 ofColor:NSColor.labelColor];
        box.borderWidth=.5;box.borderColor=NSColor.separatorColor;
    }
    box.contentViewMargins=NSZeroSize;box.translatesAutoresizingMaskIntoConstraints=NO;
    card.translatesAutoresizingMaskIntoConstraints=NO;[box addSubview:card];
    [NSLayoutConstraint activateConstraints:@[[card.leadingAnchor constraintEqualToAnchor:box.leadingAnchor constant:14],[card.trailingAnchor constraintEqualToAnchor:box.trailingAnchor constant:-14],
        [card.topAnchor constraintEqualToAnchor:box.topAnchor constant:12],[card.bottomAnchor constraintEqualToAnchor:box.bottomAnchor constant:-12],[box.widthAnchor constraintEqualToConstant:column]]];
    VIMRecommendationParagraph *back=[[VIMRecommendationParagraph alloc] initWithFrame:NSMakeRect(0,0,column,20)];
    back.editable=NO;back.selectable=NO;back.drawsBackground=NO;back.textContainerInset=NSZeroSize;back.textContainer.lineFragmentPadding=0;
    NSMutableAttributedString *backText=[[NSMutableAttributedString alloc] initWithString:VIMLocalized(@"vimnewmachinewindow.choose-a-different-version-of-macos", @"Choose a different version of macOS\u00a0\u2060")
        attributes:@{NSFontAttributeName:[NSFont systemFontOfSize:13],NSForegroundColorAttributeName:NSColor.linkColor}];
    NSTextAttachment *backArrow=[NSTextAttachment new];
    NSImage *backSymbol=[NSImage imageWithSystemSymbolName:@"arrow.up.right" accessibilityDescription:nil];
    if(@available(macOS 12.0,*))backSymbol=[backSymbol imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithHierarchicalColor:NSColor.linkColor]];
    backArrow.image=backSymbol;
    backArrow.bounds=NSMakeRect(2,0,10,10);[backText appendAttributedString:[NSAttributedString attributedStringWithAttachment:backArrow]];
    [backText addAttribute:NSLinkAttributeName value:[NSURL URLWithString:@"virtualintelmac://choose-version"] range:NSMakeRange(0,backText.length)];
    back.linkTextAttributes=@{NSForegroundColorAttributeName:NSColor.linkColor,NSUnderlineStyleAttributeName:@0};
    [back.textStorage setAttributedString:backText];[back.widthAnchor constraintEqualToConstant:column].active=YES;[back.heightAnchor constraintEqualToConstant:20].active=YES;
    __weak typeof(self) weakSelf=self;back.openLink=^(NSURL *URL){[weakSelf showChoices:nil];};
    NSMutableArray<NSView *> *content=[NSMutableArray arrayWithArray:@[title,intro,box,when]];
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMShowVirtualBuddyDifferentVersionLink"])[content addObject:back];
    NSStackView *stack=[NSStackView stackViewWithViews:content];
    stack.orientation=NSUserInterfaceLayoutOrientationVertical;stack.alignment=NSLayoutAttributeLeading;stack.spacing=14;AddAssistantView(page,stack);
    [title.widthAnchor constraintEqualToConstant:column].active=YES;
    [NSLayoutConstraint activateConstraints:@[[stack.leadingAnchor constraintEqualToAnchor:page.leadingAnchor constant:432],[stack.widthAnchor constraintEqualToConstant:column],[stack.centerYAnchor constraintEqualToAnchor:page.centerYAnchor constant:-10]]];
    NSButton *proceed=[NSButton buttonWithTitle:VIMLocalized(@"vimnewmachinewindow.continue-anyway", @"Continue Anyway") target:self action:@selector(continuePastRecommendation:)];proceed.keyEquivalent=@"\r";
    NSButton *goBack=[NSButton buttonWithTitle:VIMLocalized(@"vimnewmachinewindow.back", @"Back") target:self action:@selector(showChoices:)];
    [self footerOnPage:page leading:goBack trailing:@[proceed]];
}
- (void)openVirtualBuddy:(id)sender {
    [NSWorkspace.sharedWorkspace openURL:VIMVirtualBuddyReleaseURL()];
}
- (void)continuePastRecommendation:(id)sender {
    self.recommendationShownForGuest=CreationGuests()[self.system.indexOfSelectedItem];
    [self continueToConfiguration:sender];
}
- (void)continueToConfiguration:(id)sender {
    [self.guestInfoPopover close];
    self.guestInfoPopoverGuest=nil;
    NSArray *guests=CreationGuests();
    NSString *chosen=guests[self.system.indexOfSelectedItem];
    if(!VIMCreationGuestIsEnabled(chosen))return;
    if(ShowsVirtualBuddyRecommendation(chosen)&&![self.recommendationShownForGuest isEqual:chosen]&&!self.job){
        // The configuration below the recommendation must already describe
        // this release (name, sizes), including for unattended creation.
        [self resetConfigurationUnlessResuming];[self systemChanged:nil];
        [self showVirtualBuddyRecommendation];return;
    }
    [self checkSelectedGuestHost:^{[self showConfigurationPage];}];
}
- (void)showConfigurationPage {
    NSTimeInterval started=NSProcessInfo.processInfo.systemUptime;
    self.showingProgress=NO;
    [self resetConfigurationUnlessResuming];
    [self refreshLocationPopup];
    [self refreshWindowsISORow];
    [self systemChanged:nil];
    self.status=self.configurationStatus;
    self.progress=self.configurationProgress;
    self.configurationProgressStack.hidden=YES;
    self.window.contentView=self.configuration;
    [self sizeAssistantForConfiguration:YES];
    [self focusConfigurationEditor];
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMTraceCreationTiming"])
        NSLog(@"Creation configuration transition: %.1f ms",(NSProcessInfo.processInfo.systemUptime-started)*1000);
}
- (void)refreshLocationPopup {
    NSArray<NSURL *> *libraries=VIMLibraryLocation.allURLs;
    BOOL showPicker=libraries.count>1;
    [self setGrid:self.hardwareForm row:kVIMEssRowLocation hidden:!showPicker];
    [self.locationPopup removeAllItems];
    NSURL *defaultRoot=VIMLibraryLocation.currentURL;
    NSURL *desired=self.selectedLibraryURL?:defaultRoot;
    NSInteger selectIndex=-1;
    for(NSUInteger i=0;i<libraries.count;i++) {
        NSURL *lib=libraries[i];
        BOOL isDefault=[lib.path isEqual:defaultRoot.path];
        BOOL connected=[NSFileManager.defaultManager fileExistsAtPath:lib.path];
        NSString *displayName=lib.lastPathComponent.length?lib.lastPathComponent:lib.path;
        NSString *title=isDefault?[NSString stringWithFormat:VIMLocalized(@"creation.library-default-format", @"%@ (Default)"),displayName]:displayName;
        if(!connected)title=[NSString stringWithFormat:VIMLocalized(@"creation.library-disconnected-format", @"%@ (Disconnected)"),displayName];
        [self.locationPopup addItemWithTitle:title];
        NSMenuItem *item=self.locationPopup.lastItem;
        item.representedObject=lib;
        item.toolTip=lib.path;
        item.enabled=connected;
        NSImage *icon=connected?[NSWorkspace.sharedWorkspace iconForFile:lib.path].copy:[NSImage imageWithSystemSymbolName:@"externaldrive.badge.xmark" accessibilityDescription:nil];
        icon.size=NSMakeSize(16,16);
        item.image=icon;
        if([lib.path isEqual:desired.path]&&connected)selectIndex=(NSInteger)i;
    }
    if(selectIndex<0&&libraries.count>0) {
        selectIndex=0;
        for(NSUInteger i=0;i<libraries.count;i++) {
            if([libraries[i].path isEqual:defaultRoot.path]){selectIndex=(NSInteger)i;break;}
        }
    }
    if(selectIndex>=0&&selectIndex<self.locationPopup.numberOfItems) {
        [self.locationPopup selectItemAtIndex:selectIndex];
        self.selectedLibraryURL=self.locationPopup.selectedItem.representedObject?:defaultRoot;
    } else {
        self.selectedLibraryURL=defaultRoot;
    }
}
- (void)locationChanged:(NSPopUpButton *)sender {
    NSURL *chosen=[sender.selectedItem.representedObject isKindOfClass:NSURL.class]?sender.selectedItem.representedObject:VIMLibraryLocation.currentURL;
    self.selectedLibraryURL=chosen;
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    if(!self.diskCustomized&&!VIMIsWindowsGuest(guest)) {
        self.diskField.integerValue=DefaultDiskGiB(chosen);
    }
}
- (NSString *)currentWindowsISOHintText {
    if(self.inspectingISO&&self.installer) {
        return [NSString stringWithFormat:VIMLocalized(@"creation.iso-inspecting", @"Inspecting %@…"),self.installer.lastPathComponent];
    }
    if(self.installer&&[self.inspectedWindowsISO[@"Supported"] boolValue]) {
        NSDictionary *ed=[self selectedWindowsEdition];
        NSString *summary=ed?[NSString stringWithFormat:@"%@ · NT %@ · %@ · %@",ed[@"Name"],ed[@"GuestVersion"],ed[@"Arch"],ed[@"Language"]]:(self.inspectedWindowsISO[@"Summary"]?:self.installer.lastPathComponent);
        return [NSString stringWithFormat:VIMLocalized(@"creation.iso-detected", @"Detected: %@ (%@)"),summary,self.installer.lastPathComponent];
    }
    if(self.installer) {
        return [NSString stringWithFormat:VIMLocalized(@"creation.iso-selected", @"ISO: %@"),self.installer.lastPathComponent];
    }
    return VIMLocalized(@"creation.windows-iso-hint-drag", @"You can also attach an ISO after creating the virtual machine.");
}
- (nullable NSDictionary<NSString *, id> *)selectedWindowsEdition {
    NSArray *editions=[self.inspectedWindowsISO[@"Editions"] isKindOfClass:NSArray.class]?self.inspectedWindowsISO[@"Editions"]:nil;
    if(!editions.count)return nil;
    NSInteger idx=self.windowsEditionPopup.indexOfSelectedItem;
    if(idx>=0&&(NSUInteger)idx<editions.count)return editions[(NSUInteger)idx];
    NSUInteger defIdx=[self.inspectedWindowsISO[@"DefaultEditionIndex"] unsignedIntegerValue];
    return defIdx<editions.count?editions[defIdx]:editions.firstObject;
}
- (BOOL)windowsISOAllowsUEFI {
    return !self.installer||![self.inspectedWindowsISO[@"Supported"] boolValue]||
        self.inspectedWindowsISO[@"HasUEFIBoot"]==nil||[self.inspectedWindowsISO[@"HasUEFIBoot"] boolValue];
}
- (void)applyDefaultWindowsFirmwareAndOptionsForGuest:(NSString *)guest {
    NSDictionary *ed=[self selectedWindowsEdition];
    NSString *arch=ed[@"Arch"]?:VIMWindowsCanonicalArch(guest,nil);
    NSUInteger build=[ed[@"Build"] unsignedIntegerValue];
    if(build==0)build=VIMWindowsResolveNTVersion(guest,nil).build;
    BOOL hasUEFIBoot=[self windowsISOAllowsUEFI];
    BOOL defaultUEFI=VIMWindowsDefaultUEFIForProfile(guest,arch,build,hasUEFIBoot);
    NSMutableDictionary *probeCfg=[NSMutableDictionary dictionary];
    if(arch.length)probeCfg[@"GuestArch"]=arch;
    if(build>0)probeCfg[@"GuestBuild"]=[NSString stringWithFormat:@"%lu",(unsigned long)build];
    VIMWindowsCapabilities caps=VIMWindowsCapabilitiesForConfiguration(guest,probeCfg);
    if(caps.requiresTPM2&&hasUEFIBoot) {
        self.windowsUEFICheckbox.state=NSControlStateValueOn;
        self.windowsTPMCheckbox.state=NSControlStateValueOn;
    } else {
        if(!defaultUEFI) {
            self.windowsUEFICheckbox.state=NSControlStateValueOff;
        } else if(self.userEditedUEFI) {
            self.windowsUEFICheckbox.state=self.windowsUEFIUserPreference?NSControlStateValueOn:NSControlStateValueOff;
        } else {
            self.windowsUEFICheckbox.state=NSControlStateValueOn;
        }
        BOOL uefiOn=(self.windowsUEFICheckbox.state==NSControlStateValueOn);
        if(caps.supportsTPM2&&uefiOn&&self.userEditedTPM) {
            self.windowsTPMCheckbox.state=self.windowsTPMUserPreference?NSControlStateValueOn:NSControlStateValueOff;
        } else {
            self.windowsTPMCheckbox.state=NSControlStateValueOff;
        }
    }
    if(self.userEditedExpress) {
        self.windowsExpressCheckbox.state=self.windowsExpressUserPreference?NSControlStateValueOn:NSControlStateValueOff;
    } else {
        // The built-in XP/11 helpers remain the default for classic ISO boot.
        // Express is an explicit alternative with its own answer media.
        BOOL native=VIMIsXPWindowsGuest(guest)||[guest isEqual:@"win11"];
        self.windowsExpressCheckbox.state=native?NSControlStateValueOff:NSControlStateValueOn;
    }
    [self refreshInstallMethodsForGuest:guest resetFirmware:YES];
}
- (void)syncWindowsVRAMControlForGuest:(NSString *)guest
                                  seed:(nullable NSDictionary<NSString *, id> *)seed
                         hostMemoryMiB:(NSUInteger)hostMemoryMiB {
    VIMWindowsCapabilities caps=VIMWindowsCapabilitiesForConfiguration(guest,seed);
    NSUInteger maxVRAM=VIMWindowsMaxVRAMMiBForHostMemory(guest,seed,hostMemoryMiB);
    NSUInteger targetVRAM=VIMWindowsDefaultVRAMMiBForHostMemory(guest,seed,hostMemoryMiB);
    if(caps.is64Bit&&self.userEditedVRAM&&
       (self.windowsVRAMUserPreference==2048||self.windowsVRAMUserPreference==4096||self.windowsVRAMUserPreference==8192)) {
        targetVRAM=MIN(self.windowsVRAMUserPreference,maxVRAM);
    }
    [self.windowsVRAMPopup removeAllItems];
    for(NSNumber *mib in @[@2048,@4096,@8192]) {
        if(mib.unsignedIntegerValue>maxVRAM)continue;
        NSUInteger gb=mib.unsignedIntegerValue/1024;
        [self.windowsVRAMPopup addItemWithTitle:[NSString stringWithFormat:@"%lu GB",(unsigned long)gb]];
        self.windowsVRAMPopup.lastItem.representedObject=mib;
        self.windowsVRAMPopup.lastItem.enabled=YES;
        if(mib.unsignedIntegerValue==targetVRAM)[self.windowsVRAMPopup selectItem:self.windowsVRAMPopup.lastItem];
    }
    self.windowsVRAMPopup.enabled=caps.is64Bit&&maxVRAM>2048&&!self.creating;
    if(!caps.is64Bit) {
        self.windowsVRAMHintLabel.stringValue=VIMLocalized(@"settings.vram.hint-x86", @"32-bit Windows is limited to 2 GB VRAM.");
        self.windowsVRAMHintLabel.hidden=NO;
    } else if(maxVRAM<=2048) {
        self.windowsVRAMHintLabel.stringValue=VIMLocalized(@"settings.vram.hint-vista", @"Windows Vista is limited to 2 GB VRAM for Aero Glass compatibility.");
        self.windowsVRAMHintLabel.hidden=NO;
    } else {
        self.windowsVRAMHintLabel.hidden=YES;
    }
}
- (void)syncWindowsVRAMControlForGuest:(NSString *)guest seed:(nullable NSDictionary<NSString *, id> *)seed {
    [self syncWindowsVRAMControlForGuest:guest seed:seed hostMemoryMiB:VIMWindowsHostPhysicalMemoryMiB()];
}
- (NSDictionary<NSString *, id> *)effectiveWindowsSeedConfigForGuest:(NSString *)guest {
    NSMutableDictionary<NSString *, id> *seed=[NSMutableDictionary new];
    NSDictionary *ed=[self selectedWindowsEdition];
    if(ed) {
        if(ed[@"Arch"])seed[@"GuestArch"]=ed[@"Arch"];
        if(ed[@"GuestVersion"])seed[@"GuestVersion"]=ed[@"GuestVersion"];
        if(ed[@"Build"])seed[@"GuestBuild"]=[NSString stringWithFormat:@"%@",ed[@"Build"]];
    }
    VIMWindowsCapabilities caps=VIMWindowsCapabilitiesForConfiguration(guest,seed);
    BOOL useUEFI=caps.supportsOVMF64&&[self windowsISOAllowsUEFI]&&(caps.requiresTPM2||self.windowsUEFICheckbox.state==NSControlStateValueOn);
    seed[@"FirmwareSource"]=useUEFI?@"ovmf-x64":@"seabios";
    BOOL useTPM=useUEFI&&caps.supportsTPM2&&(caps.requiresTPM2||self.windowsTPMCheckbox.state==NSControlStateValueOn);
    if(!self.firmwarePopup.hidden) {
        NSString *mode=VIMWindowsFirmwareModes()[self.firmwarePopup.indexOfSelectedItem];
        seed[@"WindowsFirmware"]=mode;
        seed[@"FirmwareSource"]=[mode isEqual:@"bios"]?@"seabios":([mode isEqual:@"uefi32"]?@"ovmf-ia32":@"ovmf-x64");
        useTPM=[mode isEqual:@"uefi64"]&&caps.supportsTPM2&&(caps.requiresTPM2||self.windowsTPMCheckbox.state==NSControlStateValueOn);
    }
    if(VIMIsXPWindowsGuest(guest)) {
        seed[@"DiskBus"]=self.diskBusPopup.selectedItem.representedObject?:@"ide";
        seed[@"StorageBus"]=seed[@"DiskBus"];
    }
    seed[@"TPMEnabled"]=@(useTPM);
    if(caps.hasWDDM) {
        NSUInteger hostMemoryMiB=VIMWindowsHostPhysicalMemoryMiB();
        NSUInteger maxVRAM=VIMWindowsMaxVRAMMiBForHostMemory(guest,seed,hostMemoryMiB);
        NSUInteger vramMiB=VIMWindowsDefaultVRAMMiBForHostMemory(guest,seed,hostMemoryMiB);
        if(caps.is64Bit&&self.userEditedVRAM&&
           (self.windowsVRAMUserPreference==2048||self.windowsVRAMUserPreference==4096||self.windowsVRAMUserPreference==8192)) {
            vramMiB=MIN(self.windowsVRAMUserPreference,maxVRAM);
        }
        seed[@"WindowsVRAMMiB"]=@(vramMiB);
    }
    return seed;
}
- (void)applyTunedWindowsDefaultsForGuest:(NSString *)guest seed:(nullable NSDictionary<NSString *, id> *)seed {
    NSUInteger defCPU=VIMWindowsDefaultCPUCount(guest,seed);
    NSUInteger defMemMiB=VIMWindowsDefaultMemoryMiB(guest,seed);
    NSUInteger defDiskGiB=VIMWindowsDefaultDiskGiB(guest,seed);
    NSDictionary *edition=[self selectedWindowsEdition];
    if(edition&&!self.userEditedName)
        self.nameField.stringValue=VIMCleanDetectedWindowsName(edition[@"Name"],[edition[@"Major"] intValue],[edition[@"Minor"] intValue],[edition[@"Arch"] isEqual:@"x64"]?9:0);
    if(!self.userEditedCPU) {
        double clampedCPU=MAX(1.0,MIN((double)defCPU,self.cpuSlider.maxValue));
        self.cpuField.integerValue=(NSInteger)clampedCPU;
        self.cpuSlider.doubleValue=clampedCPU;
    }
    if(!self.userEditedMemory) {
        NSUInteger defMemGiB=MAX((NSUInteger)1,(defMemMiB+512)/1024);
        double clampedMemGiB=MAX(1.0,MIN((double)defMemGiB,self.memorySlider.maxValue));
        self.memoryField.integerValue=(NSInteger)clampedMemGiB;
        self.memorySlider.doubleValue=clampedMemGiB;
    }
    if(!self.diskCustomized) {
        self.diskField.integerValue=(NSInteger)defDiskGiB;
    }
    [self syncWindowsVRAMControlForGuest:guest seed:seed];
}
- (NSURL *)deployHelperURL {
    NSURL *bundled=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"Runtime/bin/vim-deploy"];
    if([NSFileManager.defaultManager isExecutableFileAtPath:bundled.path])return bundled;
    NSString *root=VIMDevelopmentSourceRoot();
    if(root.length) {
        NSURL *dev=[[NSURL fileURLWithPath:root isDirectory:YES] URLByAppendingPathComponent:@"Build/ntdeploy/vim-deploy"];
        if([NSFileManager.defaultManager isExecutableFileAtPath:dev.path])return dev;
    }
    return bundled;
}
- (BOOL)usesDirectInstall {
    return self.installer&&[[self selectedWindowsEdition][@"DirectSupported"] boolValue]&&
        [self.installMethodPopup.selectedItem.representedObject isEqual:@"direct"];
}
- (BOOL)canUseExpressInstall {
    return self.installer&&[self.inspectedWindowsISO[@"ExpressSupported"] boolValue]&&![self usesDirectInstall];
}
- (void)refreshInstallMethodsForGuest:(NSString *)guest resetFirmware:(BOOL)resetFirmware {
    NSDictionary *ed=[self selectedWindowsEdition];
    BOOL standalone=VIMIsDeploymentImage(self.installer);
    BOOL direct=[ed[@"DirectSupported"] boolValue];
    BOOL xp=VIMIsXPWindowsGuest(guest);
    [self.installMethodPopup removeAllItems];
    if(direct) {
        [self.installMethodPopup addItemWithTitle:VIMLocalized(@"windows.install.direct-fast", @"Direct Install (Fast)")];
        self.installMethodPopup.lastItem.representedObject=@"direct";
    }
    if(self.installer&&!standalone) {
        [self.installMethodPopup addItemWithTitle:VIMLocalized(@"windows.install.iso-classic", @"Boot from ISO")];
        self.installMethodPopup.lastItem.representedObject=@"iso";
        if(!direct||(self.userEditedInstallMethod&&!self.preferDirectInstall))
            [self.installMethodPopup selectItem:self.installMethodPopup.lastItem];
    }
    self.installMethodPopup.hidden=!direct;
    self.installMethodPopup.enabled=!self.creating&&self.installMethodPopup.numberOfItems>1;
    self.diskBusPopup.hidden=!xp;
    BOOL x86=[ed[@"Arch"] isEqual:@"x86"];
    BOOL classic=[self usesDirectInstall]||(![self canUseExpressInstall]||self.windowsExpressCheckbox.state==NSControlStateValueOff);
    self.firmwarePopup.hidden=!VIMIsWindowsGuest(guest)||xp||!classic||!self.installer;
    if(resetFirmware) {
        NSString *mode=VIMIsUEFIWindowsGuest(guest)?(x86?@"uefi32":@"uefi64"):@"bios";
        [self.firmwarePopup selectItemAtIndex:[VIMWindowsFirmwareModes() indexOfObject:mode]];
    }
    for(NSUInteger i=0;i<VIMWindowsFirmwareModes().count;i++) {
        NSString *mode=VIMWindowsFirmwareModes()[i];
        BOOL allowed=[mode isEqual:@"bios"]||!ed;
        if(!xp&&ed) {
            if(x86)allowed|=[mode isEqual:@"uefi32"]&&([ed[@"Major"] integerValue]>6||[ed[@"Minor"] integerValue]>=2);
            else allowed|=[mode isEqual:@"uefi64"];
        }
        [self.firmwarePopup itemAtIndex:i].enabled=allowed;
    }
    if(!self.firmwarePopup.selectedItem.enabled)[self.firmwarePopup selectItemAtIndex:0];
    [self updateXPMemoryNote];
}
- (void)updateXPMemoryNote {
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    self.xpMemoryNote.hidden=!VIMIsXPWindowsGuest(guest)||[[self selectedWindowsEdition][@"Arch"] isEqual:@"x64"]||self.memoryField.integerValue<=3;
}
- (void)windowsInstallMethodChanged:(NSPopUpButton *)sender {
    self.userEditedInstallMethod=YES;
    self.preferDirectInstall=[sender.selectedItem.representedObject isEqual:@"direct"];
    [self applyDefaultWindowsFirmwareAndOptionsForGuest:CreationGuests()[self.system.indexOfSelectedItem]];
    [self refreshWindowsISORow];
}
- (void)windowsFirmwareChanged:(NSPopUpButton *)sender {
    (void)sender;
    [self refreshWindowsISORow];
}
- (void)handleDroppedWindowsISO:(NSURL *)isoURL advanceToConfiguration:(BOOL)advance {
    if(self.creating||self.transfer||self.assembly||!isoURL)return;
    [self inspectAndApplyWindowsISO:isoURL advanceToConfiguration:advance];
}
- (void)inspectAndApplyWindowsISO:(NSURL *)isoURL advanceToConfiguration:(BOOL)advance {
    self.installer=isoURL;
    self.inspectedWindowsISO=nil;
    self.inspectingISO=YES;
    NSUInteger gen=++self.isoInspectGeneration;
    [self.windowsHeroDropZone setInspecting:YES filename:isoURL.lastPathComponent];
    NSString *hint=[self currentWindowsISOHintText];
    self.windowsHintLabel.stringValue=hint;
    self.windowsHintLabel.hidden=NO;
    self.mediaLabel.stringValue=hint;
    [self refreshWindowsISORow];
    __weak typeof(self) weakSelf=self;
    NSURL *helper=[self deployHelperURL];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        NSDictionary<NSString *, id> *info=VIMInspectWindowsMedia(helper,isoURL);
        dispatch_async(dispatch_get_main_queue(), ^{
            VIMNewMachineWindow *s=weakSelf;
            if(!s||s.isoInspectGeneration!=gen)return;
            s.inspectingISO=NO;
            [s.windowsHeroDropZone setInspecting:NO filename:nil];
            if(![info[@"Supported"] boolValue]) {
                s.inspectedWindowsISO=nil;
                if(VIMIsDeploymentImage(isoURL)) {
                    [s clearISO:nil];
                    [s presentCreationTitle:VIMLocalized(@"windows.install.unavailable", @"No supported Windows image found")
                                     detail:VIMLocalized(@"windows.install.supported", @"Choose an x86 or x64 image of Windows XP/Server 2003 (NT 5.x), NT 6.x or 10.x.")];
                    return;
                }
                NSString *errText=[info[@"Error"] isKindOfClass:NSString.class]?info[@"Error"]:@"Could not identify Windows version in this ISO.";
                if([errText containsString:@"Unsupported Windows architecture"]) {
                    s.installer=nil;
                    [s presentCreationTitle:VIMLocalized(@"creation.unsupported-windows-iso", @"Unsupported Windows ISO") detail:errText];
                }
                if(s.installer) {
                    NSString *suggested=VIMWindowsGuestHint(isoURL);
                    NSUInteger guestIndex=[CreationGuests() indexOfObject:suggested];
                    if(guestIndex!=NSNotFound)[s.system selectItemAtIndex:guestIndex];
                    [s systemChanged:s.system];
                }
                if(advance&&s.installer&&s.window.contentView!=s.configuration) {
                    [s showConfigurationPage];
                } else {
                    [s refreshWindowsISORow];
                }
                s.windowsHintLabel.stringValue=[s currentWindowsISOHintText];
                s.windowsHintLabel.hidden=(s.windowsHeroDropZone!=nil&&s.installer==nil);
                return;
            }
            NSArray *rawEditions=[info[@"Editions"] isKindOfClass:NSArray.class]?info[@"Editions"]:@[];
            NSString *detectedGuest=info[@"Guest"];
            NSMutableArray *enabledEditions=[NSMutableArray array];
            for(NSDictionary *ed in rawEditions) {
                NSString *eg=ed[@"Guest"]?:@"";
                if([CreationGuests() containsObject:eg]&&VIMCreationGuestIsEnabled(eg)) {
                    [enabledEditions addObject:ed];
                }
            }
            if(!enabledEditions.count) {
                NSString *summary=info[@"Summary"]?:isoURL.lastPathComponent;
                s.installer=nil;
                s.inspectedWindowsISO=nil;
                [s.windowsEditionPopup removeAllItems];
                [s refreshWindowsISORow];
                s.windowsHintLabel.stringValue=[s currentWindowsISOHintText];
                s.windowsHintLabel.textColor=NSColor.secondaryLabelColor;
                s.windowsHintLabel.hidden=(s.windowsHeroDropZone!=nil);
                s.mediaLabel.stringValue=[s currentWindowsISOHintText];
                [s presentCreationTitle:VIMLocalized(@"creation.unsupported-windows-iso", @"Unsupported Windows ISO")
                                 detail:[NSString stringWithFormat:VIMLocalized(@"creation.unsupported-wizard-iso", @"Detected %@. This Windows version is not supported in the setup wizard yet."),summary]];
                return;
            }
            NSMutableDictionary *filteredInfo=[info mutableCopy];
            if(enabledEditions.count!=rawEditions.count) {
                NSUInteger newDef=VIMWindowsPreferredEditionArrayIndex(enabledEditions);
                NSDictionary *chosen=enabledEditions[newDef];
                filteredInfo[@"Editions"]=[enabledEditions copy];
                filteredInfo[@"DefaultEditionIndex"]=@(newDef);
                filteredInfo[@"Guest"]=chosen[@"Guest"];
                filteredInfo[@"GuestArch"]=chosen[@"Arch"];
                filteredInfo[@"GuestVersion"]=chosen[@"GuestVersion"];
                filteredInfo[@"GuestBuild"]=chosen[@"Build"];
                filteredInfo[@"Language"]=chosen[@"Language"];
                filteredInfo[@"Summary"]=[NSString stringWithFormat:@"%@ · NT %@ · %@ · %@",
                    chosen[@"Name"],chosen[@"GuestVersion"],chosen[@"Arch"],chosen[@"Language"]];
                detectedGuest=chosen[@"Guest"];
            }
            s.inspectedWindowsISO=filteredInfo;
            NSUInteger guestIdx=[CreationGuests() indexOfObject:detectedGuest];
            if(guestIdx!=NSNotFound&&VIMCreationGuestIsEnabled(detectedGuest)) {
                [s.system selectItemAtIndex:(NSInteger)guestIdx];
                for(VIMSystemOption *option in s.systemOptions)
                    option.state=(!option.optionDisabled&&option.tag==(NSInteger)guestIdx)?NSControlStateValueOn:NSControlStateValueOff;
            }
            [s.windowsEditionPopup removeAllItems];
            NSArray *editions=[filteredInfo[@"Editions"] isKindOfClass:NSArray.class]?filteredInfo[@"Editions"]:@[];
            for(NSDictionary *ed in editions) {
                NSString *title=[NSString stringWithFormat:@"%@ (%@)",ed[@"Name"]?:@"Windows",ed[@"Arch"]?:@""];
                // NSMenu permits duplicate labels while NSPopUpButton's convenience
                // API can collapse them, breaking the array-to-WIM index mapping.
                [s.windowsEditionPopup.menu addItemWithTitle:title action:nil keyEquivalent:@""];
            }
            NSUInteger defEd=[filteredInfo[@"DefaultEditionIndex"] unsignedIntegerValue];
            if(editions.count&&defEd<editions.count)[s.windowsEditionPopup selectItemAtIndex:(NSInteger)defEd];

            NSString *activeGuest=CreationGuests()[s.system.indexOfSelectedItem];
            [s applyDefaultWindowsFirmwareAndOptionsForGuest:activeGuest];
            NSDictionary *seed=[s effectiveWindowsSeedConfigForGuest:activeGuest];
            [s applyTunedWindowsDefaultsForGuest:activeGuest seed:seed];
            if(advance&&s.window.contentView!=s.configuration) {
                [s showConfigurationPage];
            } else {
                [s systemChanged:nil];
                [s refreshWindowsISORow];
            }
            NSString *updatedHint=[s currentWindowsISOHintText];
            s.windowsHintLabel.stringValue=updatedHint;
            s.windowsHintLabel.textColor=NSColor.labelColor;
            s.windowsHintLabel.hidden=NO;
            s.mediaLabel.stringValue=updatedHint;
        });
    });
}
- (void)windowsEditionChanged:(NSPopUpButton *)sender {
    (void)sender;
    NSDictionary *ed=[self selectedWindowsEdition];
    if(ed[@"Guest"]) {
        NSUInteger idx=[CreationGuests() indexOfObject:ed[@"Guest"]];
        if(idx!=NSNotFound)[self.system selectItemAtIndex:(NSInteger)idx];
    }
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    [self applyDefaultWindowsFirmwareAndOptionsForGuest:guest];
    NSDictionary *seed=[self effectiveWindowsSeedConfigForGuest:guest];
    [self applyTunedWindowsDefaultsForGuest:guest seed:seed];
    [self refreshWindowsISORow];
    [self systemChanged:nil];
}
- (void)windowsOptionsChanged:(NSButton *)sender {
    if(sender==self.windowsExpressCheckbox) {
        self.userEditedExpress=YES;
        self.windowsExpressUserPreference=(sender.state==NSControlStateValueOn);
        [self applyDefaultWindowsFirmwareAndOptionsForGuest:CreationGuests()[self.system.indexOfSelectedItem]];
    } else if(sender==self.windowsUEFICheckbox) {
        self.userEditedUEFI=YES;
        self.windowsUEFIUserPreference=(sender.state==NSControlStateValueOn);
        if(sender.state==NSControlStateValueOff) {
            self.windowsTPMCheckbox.state=NSControlStateValueOff;
        } else if(self.userEditedTPM) {
            self.windowsTPMCheckbox.state=self.windowsTPMUserPreference?NSControlStateValueOn:NSControlStateValueOff;
        }
    } else if(sender==self.windowsTPMCheckbox) {
        self.userEditedTPM=YES;
        self.windowsTPMUserPreference=(sender.state==NSControlStateValueOn);
    }
    [self automaticSetupChanged:nil];
    [self refreshWindowsISORow];
    if(self.window.contentView==self.configuration)[self sizeAssistantForConfiguration:YES];
}
- (void)windowsUpdatesCheckboxChanged:(NSButton *)sender {
    if(self.windowsUpdatesCompatible) {
        self.windowsUpdatesUserPreference=(sender.state==NSControlStateValueOn);
    }
    [self refreshWindowsISORow];
}
- (void)windowsVRAMChanged:(NSPopUpButton *)sender {
    NSNumber *vram=sender.selectedItem.representedObject;
    if(![vram isKindOfClass:NSNumber.class])return;
    self.userEditedVRAM=YES;
    self.windowsVRAMUserPreference=vram.unsignedIntegerValue;
}
- (void)windowsAutoLogonChanged:(NSButton *)sender {
    self.userEditedAutoLogon=YES;
    self.windowsAutoLogonPreference=(sender.state==NSControlStateValueOn);
}
- (void)toggleAdvancedOptions:(id)sender {
    (void)sender;
    self.windowsAdvancedExpanded=!self.windowsAdvancedExpanded;
    self.windowsAdvancedCard.hidden=!self.windowsAdvancedExpanded;
    self.windowsAdvancedToggle.title=self.windowsAdvancedExpanded
        ?VIMLocalized(@"creation.advanced.toggle-open", @"Advanced Options ▾")
        :VIMLocalized(@"creation.advanced.toggle-closed", @"Advanced Options ▸");
    if(self.window.contentView==self.configuration)[self sizeAssistantForConfiguration:YES];
    [self updateWindowsExpressValidation];
}
- (void)updateWindowsExpressValidation {
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    BOOL windows=VIMIsWindowsGuest(guest);
    BOOL canExpress=windows&&[self canUseExpressInstall];
    BOOL expressOn=canExpress&&self.windowsExpressCheckbox.state==NSControlStateValueOn;
    NSString *installerKind=self.inspectedWindowsISO[@"InstallerKind"]?:@"";
    BOOL isNT5=[installerKind isEqual:@"nt5"];
    NSDictionary *ed=[self selectedWindowsEdition];
    BOOL isServer=[ed[@"IsServer"] boolValue];

    if(!expressOn) {
        self.windowsUsernameErrorLabel.hidden=YES;
        self.windowsPasswordHintLabel.hidden=YES;
        self.windowsAutoLogonCheckbox.hidden=YES;
        self.guestPassword.placeholderString=@"";
        self.visibleGuestPassword.placeholderString=@"";
        if(!self.creating)self.createButton.enabled=!(windows&&self.inspectingISO);
        return;
    }

    NSString *pwPlaceholder=VIMLocalized(@"creation.windows-password-placeholder", @"Optional");
    self.guestPassword.placeholderString=pwPlaceholder;
    self.visibleGuestPassword.placeholderString=pwPlaceholder;

    // 1. Username validation
    NSError *userErr=nil;
    BOOL userValid=VIMWindowsValidateUsername(self.guestUsername.stringValue,&userErr);
    if(!userValid) {
        self.windowsUsernameErrorLabel.stringValue=VIMLocalized(@"creation.windows-username-invalid", @"Use 1–20 English letters, numbers, spaces, . _ - (not reserved).");
        self.windowsUsernameErrorLabel.hidden=NO;
    } else {
        self.windowsUsernameErrorLabel.hidden=YES;
    }

    // 2. Password validation & Auto-Logon UI truthfulness
    NSString *pw=self.visibleGuestPassword.hidden?(self.guestPassword.stringValue?:@""):(self.visibleGuestPassword.stringValue?:@"");
    NSError *pwErr=nil;
    BOOL passValid=VIMWindowsValidatePassword(pw,isNT5,&pwErr);
    if(!passValid) {
        self.windowsPasswordHintLabel.stringValue=isNT5
            ?VIMLocalized(@"creation.windows-password-invalid-nt5", @"Use printable ASCII without quotes (max 127 chars).")
            :VIMLocalized(@"creation.windows-password-invalid", @"Max 127 characters, no line breaks.");
        self.windowsPasswordHintLabel.textColor=NSColor.systemRedColor;
        self.windowsPasswordHintLabel.hidden=NO;
    } else if(!isNT5&&VIMWindowsPasswordNeedsServerComplexityHint(pw,isServer)) {
        self.windowsPasswordHintLabel.stringValue=VIMLocalized(@"creation.windows-server-password-hint", @"Server editions require a complex password (8+ chars).");
        self.windowsPasswordHintLabel.textColor=NSColor.systemOrangeColor;
        self.windowsPasswordHintLabel.hidden=NO;
    } else {
        self.windowsPasswordHintLabel.hidden=YES;
    }

    // Auto-Logon checkbox (WIM guests only)
    if(isNT5) {
        self.windowsAutoLogonCheckbox.hidden=YES;
    } else {
        self.windowsAutoLogonCheckbox.hidden=NO;
        if(!pw.length) {
            self.windowsAutoLogonCheckbox.state=NSControlStateValueOn;
            self.windowsAutoLogonCheckbox.enabled=NO;
            self.windowsAutoLogonCheckbox.toolTip=VIMLocalized(@"creation.windows-autologon-empty-note", @"Set a password to require sign-in");
        } else {
            self.windowsAutoLogonCheckbox.enabled=!self.creating;
            self.windowsAutoLogonCheckbox.state=self.windowsAutoLogonPreference?NSControlStateValueOn:NSControlStateValueOff;
            self.windowsAutoLogonCheckbox.toolTip=nil;
        }
    }

    // 3. Optional Product Key validation
    NSString *rawKey=[self.windowsProductKeyField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]?:@"";
    BOOL keyValid=YES;
    if(rawKey.length>0) {
        NSError *keyErr=nil;
        keyValid=(VIMWindowsNormalizeProductKey(rawKey,&keyErr)!=nil);
    }
    if(!keyValid) {
        self.windowsProductKeyHintLabel.stringValue=VIMLocalized(@"creation.windows-product-key-invalid", @"Enter 25 letters/numbers (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX).");
        self.windowsProductKeyHintLabel.textColor=NSColor.systemRedColor;
    } else {
        self.windowsProductKeyHintLabel.stringValue=VIMLocalized(@"creation.windows-product-key-hint", @"Leave blank to activate later. Must match edition.");
        self.windowsProductKeyHintLabel.textColor=NSColor.secondaryLabelColor;
    }

    if(!self.creating) {
        self.createButton.enabled=!(windows&&self.inspectingISO)&&userValid&&passValid&&keyValid;
    }
}
- (void)setGrid:(NSGridView *)grid row:(NSUInteger)rowIndex hidden:(BOOL)hidden {
    if(!grid||rowIndex>=(NSUInteger)grid.numberOfRows)return;
    [grid rowAtIndex:(NSInteger)rowIndex].hidden=hidden;
    for(NSUInteger column=0;column<(NSUInteger)grid.numberOfColumns;column++)
        [grid cellAtColumnIndex:(NSInteger)column rowIndex:(NSInteger)rowIndex].contentView.hidden=hidden;
}
- (void)refreshWindowsISORow {
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    BOOL windows=VIMIsWindowsGuest(guest);
    BOOL isoDetected=self.installer!=nil&&[self.inspectedWindowsISO[@"Supported"] boolValue];
    [self refreshInstallMethodsForGuest:guest resetFirmware:NO];
    self.windowsSystemCard.hidden=NO;
    self.changeISOButton.hidden=!windows;
    self.systemTitle.hidden=windows&&!isoDetected;
    self.system.hidden=!windows||isoDetected;

    NSDictionary *ed=[self selectedWindowsEdition];
    if(self.installer) {
        if(self.inspectingISO) {
            self.windowsISOLabel.stringValue=VIMLocalized(@"windows.drop.inspecting", @"Inspecting Windows image…");
            self.windowsISOLabel.hidden=NO;
        } else if(ed) {
            NSUInteger edBuild=[ed[@"Build"] unsignedIntegerValue];
            NSString *verText=nil;
            NSDictionary<NSNumber *, NSString *> *releaseNames=@{
                @28000:@"26H1", @26300:@"26H2", @26200:@"25H2", @26100:@"24H2",
                @22631:@"23H2", @22621:@"22H2", @22000:@"21H2",
                @19045:@"22H2", @19044:@"21H2", @19043:@"21H1", @19042:@"20H2", @19041:@"2004",
                @18363:@"1909", @18362:@"1903", @17763:@"1809", @17134:@"1803",
                @16299:@"1709", @15063:@"1703", @14393:@"1607", @10586:@"1511", @10240:@"1507",
                @7601:@"SP1", @6002:@"SP2", @6001:@"SP1",
            };
            verText=releaseNames[@(edBuild)];
            if(!verText&&edBuild==2600&&[ed[@"Name"] isKindOfClass:NSString.class]&&[ed[@"Name"] containsString:@"SP3"])verText=@"SP3";
            if(!verText)verText=[NSString stringWithFormat:@"NT %@",ed[@"GuestVersion"]?:@""];
            self.windowsISOLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"creation.iso-detail-format", @"%@ · %@ · %@"),verText,ed[@"Arch"]?:@"",ed[@"Language"]?:@"en-US"];
            self.windowsISOLabel.hidden=NO;
        } else {
            self.windowsISOLabel.stringValue=@"";
            self.windowsISOLabel.hidden=YES;
        }
        self.windowsISOLabel.textColor=NSColor.secondaryLabelColor;
        self.windowsISOLabel.toolTip=self.installer.path;
        self.windowsSystemCard.toolTip=self.installer.path;
        self.changeISOButton.toolTip=self.installer.path;
        self.changeISOButton.title=VIMLocalized(@"windows.install.change", @"Change Image…");
        self.clearISOButton.hidden=NO;
    } else {
        self.windowsISOLabel.stringValue=VIMLocalized(@"creation.no-iso-selected", @"None (drop ISO or attach later)");
        self.windowsISOLabel.hidden=NO;
        self.windowsISOLabel.textColor=NSColor.secondaryLabelColor;
        self.windowsISOLabel.toolTip=nil;
        self.windowsSystemCard.toolTip=nil;
        self.changeISOButton.toolTip=nil;
        self.changeISOButton.title=VIMLocalized(@"creation.choose-iso-short", @"Choose…");
        self.clearISOButton.hidden=YES;
    }
    NSArray *editions=[self.inspectedWindowsISO[@"Editions"] isKindOfClass:NSArray.class]?self.inspectedWindowsISO[@"Editions"]:nil;
    BOOL showEditions=windows&&self.installer!=nil&&editions.count>1;
    if(!windows) {
        self.clearISOButton.hidden=YES;
        self.windowsISOLabel.hidden=NO;
        self.windowsISOLabel.stringValue=self.installer.lastPathComponent?:VIMSystemTitleForGuest(guest);
    }
    self.windowsEditionContainer.hidden=!showEditions;

    NSDictionary *seed=windows?[self effectiveWindowsSeedConfigForGuest:guest]:nil;
    VIMWindowsCapabilities caps=VIMWindowsCapabilitiesForConfiguration(guest,seed);
    BOOL canExpress=windows&&[self canUseExpressInstall];
    BOOL canUEFI=windows&&self.firmwarePopup.hidden&&caps.supportsOVMF64&&[self windowsISOAllowsUEFI];
    BOOL explicitUEFI=!self.firmwarePopup.hidden&&[seed[@"WindowsFirmware"] isEqual:@"uefi64"];
    BOOL canTPM=(canUEFI||explicitUEFI)&&caps.supportsTPM2;
    BOOL canVRAM=windows&&caps.hasWDDM;
    self.windowsExpressCheckbox.hidden=!canExpress;
    self.windowsUEFICheckbox.hidden=!canUEFI;
    if(!canUEFI) {
        self.windowsUEFICheckbox.state=NSControlStateValueOff;
        self.windowsUEFICheckbox.enabled=NO;
    } else if(caps.requiresTPM2) {
        self.windowsUEFICheckbox.state=NSControlStateValueOn;
        self.windowsUEFICheckbox.enabled=NO;
        self.windowsUEFICheckbox.title=VIMLocalized(@"creation.windows-uefi-required", @"UEFI (Required)");
        self.windowsUEFICheckbox.toolTip=VIMLocalized(@"creation.uefi.required-win11-tooltip", @"Required by Windows 11.");
    } else {
        self.windowsUEFICheckbox.enabled=!self.creating;
        self.windowsUEFICheckbox.title=VIMLocalized(@"creation.windows-uefi-short", @"UEFI");
        self.windowsUEFICheckbox.toolTip=VIMLocalized(@"creation.uefi.tooltip", @"Use UEFI firmware (recommended for 64-bit Windows 8 and later).");
    }
    self.windowsTPMCheckbox.hidden=!canTPM;
    BOOL uefiOn=explicitUEFI||(canUEFI&&self.windowsUEFICheckbox.state==NSControlStateValueOn);
    if(!canTPM) {
        self.windowsTPMCheckbox.state=NSControlStateValueOff;
        self.windowsTPMCheckbox.enabled=NO;
    } else if(caps.requiresTPM2) {
        self.windowsTPMCheckbox.state=NSControlStateValueOn;
        self.windowsTPMCheckbox.enabled=NO;
        self.windowsTPMCheckbox.title=VIMLocalized(@"creation.windows-tpm-required", @"Virtual TPM 2.0 (Required)");
        self.windowsTPMCheckbox.toolTip=VIMLocalized(@"creation.tpm.required-win11-tooltip", @"Required by Windows 11.");
    } else if(!uefiOn) {
        self.windowsTPMCheckbox.state=NSControlStateValueOff;
        self.windowsTPMCheckbox.enabled=NO;
        self.windowsTPMCheckbox.title=VIMLocalized(@"creation.windows-tpm-short", @"Virtual TPM 2.0");
        self.windowsTPMCheckbox.toolTip=VIMLocalized(@"creation.tpm.requires-uefi-tooltip", @"Virtual TPM 2.0 requires UEFI firmware.");
    } else {
        if(self.userEditedTPM)self.windowsTPMCheckbox.state=self.windowsTPMUserPreference?NSControlStateValueOn:NSControlStateValueOff;
        self.windowsTPMCheckbox.enabled=!self.creating;
        self.windowsTPMCheckbox.title=VIMLocalized(@"creation.windows-tpm-short", @"Virtual TPM 2.0");
        self.windowsTPMCheckbox.toolTip=VIMLocalized(@"creation.tpm.tooltip", @"Enable a virtual TPM 2.0 security chip.");
    }
    if(windows)[self syncWindowsVRAMControlForGuest:guest seed:seed];

    NSUInteger previewBuild=[ed[@"Build"] unsignedIntegerValue]?:VIMWindowsResolveNTVersion(guest,seed).build;
    BOOL previewAero=VIMWindowsShouldEnableAeroForEdition(guest,previewBuild,ed[@"EditionID"],[ed[@"IsServer"] boolValue]);
    BOOL hasGuestTools=canExpress&&[VIMSession guestToolsISOPath].length>0;
    self.windowsExpressCheckbox.toolTip=!hasGuestTools?VIMLocalized(@"creation.windows-express-no-tools", @"Installs Windows automatically. Install guest drivers separately after setup."):previewAero
        ?VIMLocalized(@"creation.windows-express-tooltip-aero", @"Installs Windows, updates, drivers, and enables Aero Glass automatically.")
        :VIMLocalized(@"creation.windows-express-tooltip-standard", @"Installs Windows and ChimeraVM drivers automatically.");

    BOOL expressOn=canExpress&&self.windowsExpressCheckbox.state==NSControlStateValueOn;
    BOOL macSetup=!windows&&[VIMAutomaticSetup supportsGuest:guest]&&self.automaticSwitch.state==NSControlStateValueOn;
    self.windowsAccountCard.hidden=!(macSetup||canExpress);
    self.windowsAccountBody.hidden=!(macSetup||expressOn);

    BOOL showUpdates=NO;
    self.windowsUpdatesCompatible=NO;
    if(windows&&expressOn&&ed!=nil) {
        NSString *edArch=ed[@"Arch"]?:@"x64";
        NSUInteger edBuild=[ed[@"Build"] unsignedIntegerValue];
        if(edBuild==0)edBuild=VIMWindowsResolveNTVersion(guest,seed).build;
        BOOL isServer=[ed[@"IsServer"] boolValue];
        BOOL isVista=[guest isEqual:@"vista"];
        BOOL isWin7=[guest isEqual:@"win7"];
        if(isVista&&isServer) {
            showUpdates=YES;
            self.windowsUpdatesCompatible=NO;
            self.windowsUpdatesCheckbox.state=NSControlStateValueOff;
            self.windowsUpdatesCheckbox.enabled=NO;
            self.windowsUpdatesCheckbox.title=VIMLocalized(@"creation.windows-updates-unavailable-server2008", @"Modern updates unavailable for Server 2008");
            self.windowsUpdatesStatusLabel.stringValue=@"";
            self.windowsUpdatesImportButton.hidden=YES;
        } else {
            NSArray<VIMWindowsUpdateEntry *> *catEntries=[VIMWindowsUpdateCatalog entriesForGuest:guest arch:edArch build:edBuild catalogURL:nil error:nil];
            if(catEntries.count>0) {
                showUpdates=YES;
                self.windowsUpdatesCompatible=YES;
                self.windowsUpdatesCheckbox.enabled=!self.creating;
                self.windowsUpdatesCheckbox.state=self.windowsUpdatesUserPreference?NSControlStateValueOn:NSControlStateValueOff;
                int64_t totalBytes=0;
                for(VIMWindowsUpdateEntry *e in catEntries)totalBytes+=e.bytes;
                NSString *sizeStr=[NSByteCountFormatter stringFromByteCount:totalBytes countStyle:NSByteCountFormatterCountStyleFile];
                NSString *cachedTitleFmt=isVista
                    ?VIMLocalized(@"creation.vista-updates-cached-title", @"Windows Vista SP2 updates (%@)")
                    :VIMLocalized(@"creation.windows-updates-cached-title", @"Required Windows 7 updates (%@)");
                NSString *downloadTitleFmt=isVista
                    ?VIMLocalized(@"creation.vista-updates-download-title", @"Download Windows Vista updates (%@)")
                    :VIMLocalized(@"creation.windows-updates-download-title", @"Download Windows 7 updates (%@)");
                self.windowsUpdatesCheckbox.toolTip=isVista
                    ?VIMLocalized(@"creation.updates.vista-tooltip", @"Downloads official Microsoft updates for Windows Vista SP2 to enable DirectX 11 and modern HTTPS.")
                    :VIMLocalized(@"creation.updates.win7-tooltip", @"Downloads official Microsoft updates for Windows 7 SP1 to enable fast shared folders and modern HTTPS.");
                NSString *cacheKey=[NSString stringWithFormat:@"%@|%@|%lu",guest,edArch,(unsigned long)edBuild];
                if([self.windowsUpdatesCacheKey isEqualToString:cacheKey]&&self.cachedWindowsUpdatesStatus) {
                    VIMWindowsUpdateCacheStatus *uStatus=self.cachedWindowsUpdatesStatus;
                    if(uStatus.allCached) {
                        self.windowsUpdatesCheckbox.title=[NSString stringWithFormat:cachedTitleFmt,sizeStr];
                        self.windowsUpdatesStatusLabel.stringValue=VIMLocalized(@"creation.updates.ready-offline", @"Ready offline");
                        self.windowsUpdatesStatusLabel.textColor=NSColor.systemGreenColor;
                        self.windowsUpdatesImportButton.hidden=YES;
                    } else {
                        self.windowsUpdatesCheckbox.title=[NSString stringWithFormat:downloadTitleFmt,sizeStr];
                        if(uStatus.cachedCount>0) {
                            self.windowsUpdatesStatusLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"creation.updates.partial-ready", @"%lu of %lu ready"),(unsigned long)uStatus.cachedCount,(unsigned long)uStatus.totalCount];
                        } else {
                            self.windowsUpdatesStatusLabel.stringValue=isVista
                                ?VIMLocalized(@"creation.updates.vista-summary", @"Enables DirectX 11 & modern HTTPS")
                                :VIMLocalized(@"creation.updates.win7-summary", @"Enables fast shared folders & modern HTTPS");
                        }
                        self.windowsUpdatesStatusLabel.textColor=NSColor.secondaryLabelColor;
                        self.windowsUpdatesImportButton.hidden=NO;
                    }
                } else {
                    // Verify cached MSU SHA-256 asynchronously off the main thread so UI never freezes.
                    self.windowsUpdatesCheckbox.title=[NSString stringWithFormat:downloadTitleFmt,sizeStr];
                    self.windowsUpdatesStatusLabel.stringValue=VIMLocalized(@"creation.windows-updates-checking-badge", @"Checking local update cache…");
                    self.windowsUpdatesStatusLabel.textColor=NSColor.secondaryLabelColor;
                    self.windowsUpdatesImportButton.hidden=NO;
                    NSUInteger gen=++self.windowsUpdatesCacheGeneration;
                    __weak VIMNewMachineWindow *weakSelf=self;
                    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                        VIMWindowsUpdateCacheStatus *uStatus=[VIMWindowsUpdateCatalog cacheStatusForGuest:guest arch:edArch build:edBuild cacheDirectory:nil];
                        dispatch_async(dispatch_get_main_queue(),^{
                            VIMNewMachineWindow *s=weakSelf;
                            if(!s||s.windowsUpdatesCacheGeneration!=gen)return;
                            s.windowsUpdatesCacheKey=cacheKey;
                            s.cachedWindowsUpdatesStatus=uStatus;
                            [s refreshWindowsISORow];
                        });
                    });
                }
            } else if((isWin7&&edBuild>0&&edBuild<7601)||(isVista&&edBuild>0&&edBuild<6002)) {
                showUpdates=YES;
                self.windowsUpdatesCompatible=NO;
                self.windowsUpdatesCheckbox.state=NSControlStateValueOff;
                self.windowsUpdatesCheckbox.enabled=NO;
                self.windowsUpdatesCheckbox.title=VIMLocalized(@"creation.windows-updates-require-sp", @"Modern updates require Service Pack");
                self.windowsUpdatesStatusLabel.stringValue=isVista
                    ?VIMLocalized(@"creation.vista-updates-require-sp2", @"Requires Windows Vista SP2 (6002)")
                    :VIMLocalized(@"creation.win7-updates-require-sp1", @"Requires Windows 7 SP1 (7601)");
                self.windowsUpdatesStatusLabel.textColor=NSColor.secondaryLabelColor;
                self.windowsUpdatesImportButton.hidden=YES;
            }
        }
    }
    [self setGrid:self.windowsAccountForm row:kVIMAccRowUpdates hidden:!showUpdates];

    [self setGrid:self.windowsAdvancedForm row:kVIMAdvRowFirmware hidden:!canUEFI];
    [self setGrid:self.windowsAdvancedForm row:kVIMAdvRowTPM hidden:!canTPM];
    [self setGrid:self.windowsAdvancedForm row:kVIMAdvRowVRAM hidden:!canVRAM];
    [self setGrid:self.windowsAdvancedForm row:kVIMAdvRowProductKey hidden:!expressOn];
    BOOL hasAnyAdvanced=(canUEFI||canTPM||canVRAM||expressOn);
    self.windowsAdvancedSection.hidden=!hasAnyAdvanced;
    self.windowsAdvancedCard.hidden=!(hasAnyAdvanced&&self.windowsAdvancedExpanded);
    self.windowsAdvancedToggle.title=self.windowsAdvancedExpanded
        ?VIMLocalized(@"creation.advanced.toggle-open", @"Advanced Options ▾")
        :VIMLocalized(@"creation.advanced.toggle-closed", @"Advanced Options ▸");

    [self automaticSetupChanged:nil];
    [self updateWindowsExpressValidation];
    if(self.window.contentView==self.configuration)[self sizeAssistantForConfiguration:YES];
}
- (void)importWindowsUpdatesForEntries:(NSArray<VIMWindowsUpdateEntry *> *)entries
                                 guest:(NSString *)guest
                            completion:(void (^_Nullable)(NSUInteger importedCount))completion {
    if(!entries.count) {
        if(completion)completion(0);
        return;
    }
    BOOL isVista=[guest isEqual:@"vista"];
    NSOpenPanel *panel=[NSOpenPanel openPanel];
    panel.canChooseDirectories=YES;
    panel.canChooseFiles=NO;
    panel.allowsMultipleSelection=NO;
    panel.prompt=VIMLocalized(@"creation.windows-updates-import-prompt", @"Import");
    panel.message=isVista
        ?VIMLocalized(@"creation.updates.vista-import", @"Choose a folder containing Windows Vista SP2 update (.msu) files.")
        :VIMLocalized(@"creation.updates.win7-import", @"Choose a folder containing Windows 7 SP1 update (.msu) files.");
    __weak VIMNewMachineWindow *weakSelf=self;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK||!panel.URL) {
            if(completion)completion(0);
            return;
        }
        VIMNewMachineWindow *s=weakSelf;
        if(!s)return;
        NSURL *pickedURL=panel.URL;
        s.windowsUpdatesImportButton.enabled=NO;
        s.windowsUpdatesStatusLabel.stringValue=VIMLocalized(@"creation.windows-updates-importing-badge", @"Verifying local update files…");
        s.windowsUpdatesStatusLabel.textColor=NSColor.secondaryLabelColor;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
            NSError *impErr=nil;
            NSUInteger imported=[VIMWindowsUpdateCatalog importUpdatesFromDirectory:pickedURL entries:entries cacheDirectory:nil error:&impErr];
            dispatch_async(dispatch_get_main_queue(),^{
                VIMNewMachineWindow *live=weakSelf;
                if(!live)return;
                live.windowsUpdatesImportButton.enabled=!live.creating;
                live.windowsUpdatesCacheKey=nil;
                live.cachedWindowsUpdatesStatus=nil;
                [live refreshWindowsISORow];
                if(imported==0) {
                    NSAlert *alert=[NSAlert new];
                    alert.messageText=VIMLocalized(@"creation.windows-updates-import-none-title", @"No Matching Updates Found");
                    NSString *noMatchDefault=isVista
                        ?VIMLocalized(@"creation.vista-updates-import-none-detail", @"No verified Windows Vista SP2 update (.msu) files were found in the selected folder.")
                        :VIMLocalized(@"creation.windows-updates-import-none-detail", @"No verified Windows 7 SP1 update (.msu) files were found in the selected folder.");
                    alert.informativeText=impErr?[VIMWindowsUpdateCatalog userFriendlyReasonForError:impErr]:noMatchDefault;
                    [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
                    VIMPresentAlert(alert,live.window,^(NSModalResponse r){
                        (void)r;
                        if(completion)completion(0);
                    });
                } else {
                    if(completion)completion(imported);
                }
            });
        });
    }];
}
- (void)importWindowsUpdates:(id)sender {
    (void)sender;
    if(self.creating)return;
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    NSDictionary *ed=[self selectedWindowsEdition];
    if(!ed)return;
    NSString *edArch=ed[@"Arch"]?:@"x64";
    NSUInteger edBuild=[ed[@"Build"] unsignedIntegerValue]?:VIMWindowsResolveNTVersion(guest,[self effectiveWindowsSeedConfigForGuest:guest]).build;
    NSArray<VIMWindowsUpdateEntry *> *entries=[VIMWindowsUpdateCatalog entriesForGuest:guest arch:edArch build:edBuild catalogURL:nil error:nil];
    [self importWindowsUpdatesForEntries:entries guest:guest completion:nil];
}
- (void)cancelWindowsUpdatesDownload:(id)sender {
    (void)sender;
    [self.windowsUpdatesDownloadHandle cancel];
}
- (void)chooseISOForConfiguration:(id)sender {
    (void)sender;
    if(self.creating)return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=NO;panel.canChooseFiles=YES;panel.allowsMultipleSelection=NO;
    panel.canCreateDirectories=NO;panel.resolvesAliases=YES;
    panel.title=VIMLocalized(@"windows.install.choose", @"Choose Windows Image…");
    panel.allowedContentTypes=WindowsInstallTypes();panel.prompt=VIMLocalized(@"windows.install.use", @"Use Image");
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK||!panel.URL)return;
        [self inspectAndApplyWindowsISO:panel.URL advanceToConfiguration:NO];
    }];
}
- (void)clearISO:(id)sender {
    (void)sender;
    if(self.creating)return;
    self.isoInspectGeneration++;
    self.inspectingISO=NO;
    self.installer=nil;
    self.inspectedWindowsISO=nil;
    [self.windowsEditionPopup removeAllItems];
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    if(VIMIsWindowsGuest(guest)) {
        [self applyDefaultWindowsFirmwareAndOptionsForGuest:guest];
        NSDictionary *seed=[self effectiveWindowsSeedConfigForGuest:guest];
        [self applyTunedWindowsDefaultsForGuest:guest seed:seed];
    }
    NSString *hintText=[self currentWindowsISOHintText];
    self.mediaLabel.stringValue=hintText;
    self.windowsHintLabel.stringValue=hintText;
    self.windowsHintLabel.textColor=NSColor.secondaryLabelColor;
    [self refreshWindowsISORow];
}
- (void)resetConfigurationUnlessResuming {
    NSUInteger index=(NSUInteger)self.system.indexOfSelectedItem;
    NSString *guest=CreationGuests()[index];
    BOOL resuming=[self.job[@"Guest"] isEqual:guest];
    self.createButton.title=resuming?VIMLocalized(@"creation.resume-setup", @"Resume Setup"):VIMLocalized(@"ui.create", @"Create");
    if(resuming)return;
    BOOL windows=VIMIsWindowsGuest(guest);
    if(windows&&self.configurationInitializedForSession) {
        [self applyDefaultWindowsFirmwareAndOptionsForGuest:guest];
        NSDictionary *seed=[self effectiveWindowsSeedConfigForGuest:guest];
        [self applyTunedWindowsDefaultsForGuest:guest seed:seed];
        if(!self.userEditedName&&![self selectedWindowsEdition])
            self.nameField.stringValue=VIMSystemTitleForGuest(guest);
        return;
    }
    if(!self.userEditedName) {
        self.nameField.stringValue=windows?VIMSystemTitleForGuest(guest):CreationNames()[index];
    }
    if(windows) {
        [self applyDefaultWindowsFirmwareAndOptionsForGuest:guest];
        NSDictionary *seed=[self effectiveWindowsSeedConfigForGuest:guest];
        [self applyTunedWindowsDefaultsForGuest:guest seed:seed];
    } else {
        if(!self.userEditedCPU) {
            self.cpuField.doubleValue=MIN(4,self.cpuSlider.maxValue);
            self.cpuSlider.doubleValue=self.cpuField.doubleValue;
        }
        if(!self.userEditedMemory) {
            self.memoryField.doubleValue=MIN(4,self.memorySlider.maxValue);
            self.memorySlider.doubleValue=self.memoryField.doubleValue;
        }
        if(!self.diskCustomized) {
            self.diskField.integerValue=DefaultDiskGiB(VIMLibraryLocation.currentURL);
        }
    }
    self.downloadSecurityUpdates.state=self.installer?NSControlStateValueOff:NSControlStateValueOn;
    for(NSSwitch *control in @[self.automaticSwitch,self.automaticSharing,self.automaticRemoteLogin,self.automaticLogin])
        control.state=NSControlStateValueOn;
    if(!self.userEditedUsername) {
        self.guestUsername.stringValue=windows?VIMWindowsDefaultUsername():VIMAutomaticSetup.defaultUsername;
    }
    if(!self.userEditedPassword) {
        self.guestPassword.stringValue=@"";self.visibleGuestPassword.stringValue=@"";
    }
    if(!self.userEditedAutoLogon) {
        self.windowsAutoLogonPreference=YES;
    }
    if(!self.userEditedProductKey) {
        self.windowsProductKeyField.stringValue=@"";
    }
    self.creationPassthroughOpenGL=YES;
    if(!self.visibleGuestPassword.hidden)[self toggleGuestPassword:nil];
    self.configurationInitializedForSession=YES;
}
- (void)focusConfigurationEditor {
    [self.configuration layoutSubtreeIfNeeded];
    [self.window recalculateKeyViewLoop];
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    if(VIMIsWindowsGuest(guest)) {
        [self.window makeFirstResponder:self.nameField];
        return;
    }
    NSTextField *password=self.visibleGuestPassword.hidden?self.guestPassword:self.visibleGuestPassword;
    [self.window makeFirstResponder:self.passwordRow.hidden||!password.enabled?self.nameField:password];
}
- (void)systemChanged:(id)sender {
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    BOOL windows=VIMIsWindowsGuest(guest);
    if(windows&&sender==self.system) {
        [self applyDefaultWindowsFirmwareAndOptionsForGuest:guest];
        NSDictionary *seed=[self effectiveWindowsSeedConfigForGuest:guest];
        [self applyTunedWindowsDefaultsForGuest:guest seed:seed];
    }
    self.advancedButton.hidden=windows;
    self.systemTitle.stringValue=windows?(VIMSystemTitleForGuest(guest)?:@"Windows"):VIMLocalized(@"creation.configure-your-mac", @"Configure Your Mac");
    self.storageInfoButton.hidden=!windows;
    [self automaticSetupChanged:nil];
    [self refreshLocationPopup];
    [self refreshWindowsISORow];
    self.configurationIcon.image=VIMGuestIconImage(guest)?:[NSImage imageWithSystemSymbolName:@"desktopcomputer" accessibilityDescription:VIMSystemTitleForGuest(guest)];
    self.configurationIcon.imageScaling=NSImageScaleProportionallyUpOrDown;
    if(!self.userEditedName&&windows&&![self selectedWindowsEdition]) {
        self.nameField.stringValue=VIMSystemTitleForGuest(guest);
    } else if(!self.userEditedName) {
        BOOL isDefaultTitle=!self.nameField.stringValue.length||[CreationNames() containsObject:self.nameField.stringValue];
        if(!isDefaultTitle) {
            for(NSString *g in VIMSupportedGuests()) {
                if([self.nameField.stringValue isEqual:VIMSystemTitleForGuest(g)]){isDefaultTitle=YES;break;}
            }
        }
        if(isDefaultTitle)
            self.nameField.stringValue=windows?VIMSystemTitleForGuest(guest):CreationNames()[self.system.indexOfSelectedItem];
    }
}
- (void)memoryChanged:(NSSlider *)sender {self.userEditedMemory=YES;self.memoryField.integerValue=(NSInteger)llround(sender.doubleValue);sender.doubleValue=self.memoryField.integerValue;[self updateXPMemoryNote];}
- (void)memoryFieldChanged:(id)sender {(void)sender;self.userEditedMemory=YES;self.memorySlider.doubleValue=self.memoryField.doubleValue;[self updateXPMemoryNote];}
- (void)cpuChanged:(NSSlider *)sender {self.userEditedCPU=YES;self.cpuField.integerValue=(NSInteger)llround(sender.doubleValue);sender.doubleValue=self.cpuField.integerValue;}
- (void)cpuFieldChanged:(id)sender {self.userEditedCPU=YES;self.cpuSlider.doubleValue=self.cpuField.doubleValue;}
- (void)choose:(id)sender {
    NSString *selectedGuest=CreationGuests()[self.system.indexOfSelectedItem];
    if(VIMIsWindowsGuest(selectedGuest)) {
        NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=NO;panel.canChooseFiles=YES;panel.allowsMultipleSelection=NO;
        panel.canCreateDirectories=NO;panel.resolvesAliases=YES;panel.title=VIMLocalized(@"windows.install.choose", @"Choose Windows Image…");
        panel.allowedContentTypes=WindowsInstallTypes();panel.prompt=VIMLocalized(@"windows.install.use", @"Use Image");
        [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
            if(response!=NSModalResponseOK||!panel.URL)return;
            [self inspectAndApplyWindowsISO:panel.URL advanceToConfiguration:YES];
        }];
        return;
    }
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=YES;panel.canChooseFiles=YES;panel.allowsMultipleSelection=NO;
    panel.canCreateDirectories=NO;panel.resolvesAliases=YES;panel.title=VIMLocalized(@"creation.choose-an-os-installer", @"Choose an OS Installer");
    panel.allowedContentTypes=@[UTTypeApplicationBundle,UTTypeDiskImage];panel.treatsFilePackagesAsDirectories=NO;panel.prompt=VIMLocalized(@"creation.use-installer", @"Use Installer");
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK){
            if(self.archiveInstallerRecovery)[self presentInstallerChoiceFailure:VIMLocalized(@"creation.choose-a-downloaded-installer-or-choose-a-different-os-version", @"Choose a downloaded installer, or choose a different OS version to continue.")];
            return;
        }
        self.chooseButton.enabled=NO;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0), ^{
        NSError *error=nil;NSString *guest=[VIMInstallerAssembly guestForInstallerApplication:panel.URL error:&error];
        dispatch_async(dispatch_get_main_queue(), ^{
        self.chooseButton.enabled=YES;
        if(!guest&&[error.domain isEqual:VIMInstallerReleaseErrorDomain]){[self presentUnsupportedRelease:error];return;}
        if(!guest){[self presentInstallerChoiceFailure:error.localizedDescription];return;}
        NSUInteger index=[CreationGuests() indexOfObject:guest];
        if(index==NSNotFound){[self presentInstallerChoiceFailure:VIMLocalized(@"creation.choose-a-tiger-leopard-or-snow-leopard-restore-dvd-or", @"Choose a Tiger, Leopard or Snow Leopard restore DVD, or a Lion through Big Sur installer app.")];return;}
        self.archiveInstallerRecovery=NO;
        if(index<self.systemOptions.count)[self selectSystem:self.systemOptions[index]];
        else {[self.system selectItemAtIndex:(NSInteger)index];[self systemChanged:nil];}
        self.installer=panel.URL;self.downloadSecurityUpdates.state=NSControlStateValueOff;
        self.mediaLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"ui.installer", @"Installer: %@"),panel.URL.lastPathComponent];[self continueToConfiguration:nil];
        });
        });
    }];
}
- (void)presentUnsupportedRelease:(NSError *)error {
    // A wrong Tiger–Snow Leopard dot release is the most common manual-media
    // mistake. Explain it and offer the qualified image, not a generic error.
    NSString *guest=error.userInfo[@"Guest"];NSURL *download=error.userInfo[VIMSupportedReleaseURLKey];
    NSUInteger index=[CreationGuests() indexOfObject:guest];
    NSAlert *alert=[NSAlert new];alert.messageText=error.localizedDescription;
    alert.informativeText=error.localizedRecoverySuggestion?:@"";
    if(index!=NSNotFound)VIMSetInstallerAlertIcon(alert,guest);
    if(index!=NSNotFound)[alert addButtonWithTitle:VIMLocalized(@"creation.download-automatically", @"Download Automatically")];
    if(download)[alert addButtonWithTitle:VIMLocalized(@"creation.open-download-page", @"Open Download Page")];
    [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
    VIMPresentAlert(alert,self.window,^(NSModalResponse response){
        NSModalResponse automatic=index!=NSNotFound?NSAlertFirstButtonReturn:NSNotFound;
        NSModalResponse page=download?(index!=NSNotFound?NSAlertSecondButtonReturn:NSAlertFirstButtonReturn):NSNotFound;
        if(response==automatic) {
            self.archiveInstallerRecovery=NO;self.installer=nil;
            if(index<self.systemOptions.count)[self selectSystem:self.systemOptions[index]];
            else {[self.system selectItemAtIndex:(NSInteger)index];[self systemChanged:nil];}
            [self continueToConfiguration:nil];
        } else if(response==page)[NSWorkspace.sharedWorkspace openURL:download];
    });
}
- (void)saveJob {
    [NSUserDefaults.standardUserDefaults setObject:self.job forKey:self.downloadOnly?@"VIMInstallerDownloadJob":@"VIMCreationJob"];
    [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
}
- (void)setPhase:(NSString *)phase {
    if(self.job){self.job[@"Phase"]=phase;[self saveJob];}
    BOOL busy=[@[@"downloading",@"preparing",@"creating",@"stopping"] containsObject:phase];
    if(busy&&!self.sleepActivity)self.sleepActivity=[VIMInstallationActivity beginWithReason:VIMLocalized(@"creation.preparing-a-virtual-mac-installer", @"Preparing a virtual machine installer")];
    else if(!busy)self.sleepActivity=nil;
    self.pauseResume.title=busy?VIMLocalized(@"installerwindow.pause", @"Pause"):([phase isEqual:@"failed"]?VIMLocalized(@"library.try-again", @"Try Again"):VIMLocalized(@"ui.resume", @"Resume"));
    self.pauseResume.enabled=![phase isEqual:@"creating"]&&![phase isEqual:@"stopping"];
    self.cancelButton.enabled=![phase isEqual:@"creating"]&&![phase isEqual:@"stopping"];
}
- (void)togglePause:(id)sender {
    if(self.transfer||self.assembly)[self pause:sender];else [self beginSetup:sender];
}
- (BOOL)wholeNumber:(NSTextField *)field minimum:(NSInteger)minimum maximum:(NSInteger)maximum {
    NSScanner *scanner=[NSScanner scannerWithString:field.stringValue];NSInteger value=0;
    return [scanner scanInteger:&value]&&scanner.isAtEnd&&value>=minimum&&value<=maximum;
}
// Keep the original configuration view alive while a worker owns the disk.
// The returned block is called on the main queue, in helper event order.
- (VIMWindowsDeploymentProgress)windowsProgressForGuest:(NSString *)guest media:(NSURL *)media
                                          applyingImage:(BOOL)applying {
    NSView *page=[VIMAssistantPage new];
    self.window.contentView=page;
    [self artworkForGuest:guest page:page];
    NSString *headingTitle=[self selectedWindowsEdition][@"Name"]?:VIMSystemTitleForGuest(guest);
    NSTextField *title=AssistantText(headingTitle,24,NSFontWeightSemibold);
    NSStackView *heading=[self headingWithTitle:title guest:guest];
    NSTextField *source=AssistantText(media.lastPathComponent,13,NSFontWeightRegular);
    source.toolTip=media.path;
    NSTextField *status=AssistantText(@"",13,NSFontWeightMedium);
    NSTextField *detail=AssistantText(@"",12,NSFontWeightRegular);
    detail.font=[NSFont monospacedDigitSystemFontOfSize:12 weight:NSFontWeightRegular];
    detail.textColor=source.textColor=NSColor.secondaryLabelColor;
    for(NSTextField *label in @[source,status,detail])VIMConstrainCreationProgressRow(label);
    NSProgressIndicator *bar=[NSProgressIndicator new];
    bar.style=NSProgressIndicatorStyleBar;
    bar.minValue=0;bar.maxValue=1;
    NSStackView *stack=[NSStackView stackViewWithViews:@[heading,source,status,bar,detail]];
    NSScrollView *logScroll=nil;
    NSTextView *logView=nil;
    if(applying) {
        logScroll=[NSScrollView new];
        logScroll.hasVerticalScroller=YES;
        logScroll.hasHorizontalScroller=NO;
        logScroll.autohidesScrollers=YES;
        logScroll.borderType=NSNoBorder;
        logScroll.drawsBackground=YES;
        logScroll.backgroundColor=[NSColor.controlBackgroundColor colorWithAlphaComponent:0.85];
        logScroll.wantsLayer=YES;
        logScroll.layer.cornerRadius=8;
        logScroll.layer.borderWidth=1;
        logScroll.layer.borderColor=NSColor.separatorColor.CGColor;
        logScroll.layer.masksToBounds=YES;
        logView=[[NSTextView alloc] initWithFrame:NSMakeRect(0,0,420,132)];
        logView.editable=NO;
        logView.selectable=YES;
        logView.drawsBackground=NO;
        logView.automaticQuoteSubstitutionEnabled=NO;
        logView.automaticDashSubstitutionEnabled=NO;
        logView.textContainerInset=NSMakeSize(10,8);
        logView.minSize=NSMakeSize(0,132);
        logView.maxSize=NSMakeSize(FLT_MAX,FLT_MAX);
        logView.verticallyResizable=YES;
        logView.horizontallyResizable=NO;
        logView.autoresizingMask=NSViewWidthSizable;
        logView.textContainer.widthTracksTextView=YES;
        logView.textContainer.lineFragmentPadding=0;
        logScroll.documentView=logView;
        [logScroll.heightAnchor constraintEqualToConstant:132].active=YES;
        [stack addArrangedSubview:logScroll];

        NSTextField *hint=AssistantText(VIMLocalized(@"windows.install.first-boot", @"Windows will finish setup on first boot. This may take several minutes and the virtual machine may restart automatically."),13,NSFontWeightRegular);
        hint.textColor=NSColor.secondaryLabelColor;
        [stack addArrangedSubview:hint];
    }
    stack.orientation=NSUserInterfaceLayoutOrientationVertical;
    stack.alignment=NSLayoutAttributeLeading;
    stack.spacing=12;
    [stack setCustomSpacing:4 afterView:status];
    [stack setCustomSpacing:4 afterView:bar];
    if(logScroll)[stack setCustomSpacing:8 afterView:detail];
    AddAssistantView(page,stack);
    for(NSView *view in stack.arrangedSubviews)[view.widthAnchor constraintEqualToAnchor:stack.widthAnchor].active=YES;
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:page.leadingAnchor constant:432],
        [stack.trailingAnchor constraintEqualToAnchor:page.trailingAnchor constant:-40],
        [stack.centerYAnchor constraintEqualToAnchor:page.centerYAnchor constant:-8]]];
    NSDictionary *labels=@{
        @"read":VIMLocalized(@"windows.install.read", @"Reading Windows image…"),
        @"apply":VIMLocalized(@"windows.install.writing", @"Applying Windows to the new disk…"),
        @"disk":VIMLocalized(@"windows.install.disk", @"Creating virtual disk…"),
        @"partition":VIMLocalized(@"windows.install.partition", @"Partitioning and formatting the disk…"),
        @"structure":VIMLocalized(@"windows.install.structure", @"Creating folders and file records…"),
        @"extract":VIMLocalized(@"windows.install.extract", @"Extracting Windows files…"),
        @"metadata":VIMLocalized(@"windows.install.metadata", @"Applying file permissions and attributes…"),
        @"hive":VIMLocalized(@"windows.install.hive", @"Building Windows registry hives…"),
        @"boot":VIMLocalized(@"windows.install.boot", @"Installing boot files…"),
        @"verify":VIMLocalized(@"windows.install.verify", @"Checking the disk layout…"),
        @"save":VIMLocalized(@"windows.install.save", @"Saving virtual machine settings…"),
    };
    NSTimeInterval startedAt=NSProcessInfo.processInfo.systemUptime;
    __block NSTimeInterval extractStartedAt=0;
    __block NSString *lastPhase=nil;
    __block NSMutableArray<NSString *> *logLines=[NSMutableArray array];
    NSFont *monoFont=[NSFont monospacedSystemFontOfSize:11 weight:NSFontWeightRegular];
    NSMutableParagraphStyle *para=[NSMutableParagraphStyle new];
    para.lineBreakMode=NSLineBreakByTruncatingMiddle;
    para.lineSpacing=2;
    NSDictionary *dimAttrs=@{NSFontAttributeName:monoFont,NSForegroundColorAttributeName:NSColor.secondaryLabelColor,NSParagraphStyleAttributeName:para};
    NSDictionary *brightAttrs=@{NSFontAttributeName:monoFont,NSForegroundColorAttributeName:NSColor.labelColor,NSParagraphStyleAttributeName:para};
    void (^appendLog)(NSString *)=^(NSString *lineText) {
        if(!logView||!lineText.length)return;
        NSInteger elapsed=(NSInteger)MAX(0,NSProcessInfo.processInfo.systemUptime-startedAt);
        NSString *entry=[NSString stringWithFormat:@"[%02ld:%02ld] %@",
            (long)(elapsed/60),(long)(elapsed%60),lineText];
        if([logLines.lastObject isEqualToString:entry])return;
        [logLines addObject:entry];
        static const NSUInteger kMaxLogLines=250;
        NSTextStorage *storage=logView.textStorage;
        [storage beginEditing];
        if(storage.length>0) {
            [storage addAttribute:NSForegroundColorAttributeName
                            value:NSColor.secondaryLabelColor
                            range:NSMakeRange(0,storage.length)];
        }
        if(logLines.count>kMaxLogLines) {
            [logLines removeObjectsInRange:NSMakeRange(0,logLines.count-kMaxLogLines)];
            NSMutableAttributedString *rebuilt=[NSMutableAttributedString new];
            for(NSUInteger i=0;i<logLines.count;i++) {
                NSString *row=[logLines[i] stringByAppendingString:@"\n"];
                NSDictionary *attrs=(i+1==logLines.count)?brightAttrs:dimAttrs;
                [rebuilt appendAttributedString:[[NSAttributedString alloc] initWithString:row attributes:attrs]];
            }
            [storage setAttributedString:rebuilt];
        } else {
            NSString *row=[entry stringByAppendingString:@"\n"];
            [storage appendAttributedString:[[NSAttributedString alloc] initWithString:row attributes:brightAttrs]];
        }
        [storage endEditing];
        [logView scrollRangeToVisible:NSMakeRange(storage.length,0)];
    };
    return ^(NSString *phase,uint64_t done,uint64_t total) {
        if([phase isEqual:@"stop"]){[bar stopAnimation:nil];return;}
        if([phase hasPrefix:@"detail:"]) {
            appendLog([phase substringFromIndex:7]);
            return;
        }
        if(!labels[phase])return;
        status.stringValue=labels[phase];
        bar.accessibilityLabel=status.stringValue;
        if(![phase isEqual:lastPhase]) {
            lastPhase=phase;
            if([phase isEqual:@"extract"]&&extractStartedAt==0)
                extractStartedAt=NSProcessInfo.processInfo.systemUptime;
            appendLog([@"▸ " stringByAppendingString:labels[phase]]);
        }
        if([phase isEqual:@"extract"] && total) {
            double fraction=fmin(1.0,fmax(0.0,(double)done/total));
            VIMSetDeterminateCreationProgress(bar,fraction);
            NSTimeInterval dt=NSProcessInfo.processInfo.systemUptime-extractStartedAt;
            BOOL useMB=total<1073741824ULL;
            NSString *sizeText=useMB
                ?[NSString localizedStringWithFormat:@"%.1f / %.1f MB",done/1048576.0,total/1048576.0]
                :[NSString localizedStringWithFormat:@"%.2f / %.2f GiB",done/1073741824.0,total/1073741824.0];
            if(dt>0.25 && done>0) {
                double mbps=(done/1048576.0)/dt;
                detail.stringValue=[NSString localizedStringWithFormat:@"%d%%  ·  %@  ·  %.0f MB/s",
                    (int)(100*fraction),sizeText,mbps];
            } else {
                detail.stringValue=[NSString localizedStringWithFormat:@"%d%%  ·  %@",
                    (int)(100*fraction),sizeText];
            }
        } else if(total>0) {
            double fraction=fmin(1.0,fmax(0.0,(double)done/total));
            VIMSetDeterminateCreationProgress(bar,fraction);
            detail.stringValue=[NSString localizedStringWithFormat:@"%d%%  ·  %llu / %llu",
                (int)(100*fraction),(unsigned long long)done,(unsigned long long)total];
        } else {
            detail.stringValue=@"";
            bar.indeterminate=YES;
            [bar startAnimation:nil];
        }
    };
}
- (void)createWindowsMachineWithGuest:(NSString *)guest installerISO:(NSURL *)installerISO {
    if(self.inspectingISO||!VIMCreationGuestIsEnabled(guest))return;
    if(![self.window makeFirstResponder:nil])return;
    NSString *name=[self.nameField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSString *recipient=name.length?name:VIMLocalized(@"creation.this-virtual-machine", @"this virtual machine");
    NSInteger maxCores=self.cpuSlider.maxValue,maxMemory=self.memorySlider.maxValue;
    if(![self wholeNumber:self.cpuField minimum:1 maximum:maxCores]) {
        [self presentCreationTitle:VIMLocalized(@"creation.enter-a-valid-number-of-cores", @"Enter a valid number of cores") detail:[NSString stringWithFormat:VIMLocalized(@"creation.you-can-assign-between-1-and-ld-cores-to", @"You can assign between 1 and %ld cores to %@."),(long)maxCores,recipient]];return;
    }
    if(![self wholeNumber:self.memoryField minimum:1 maximum:maxMemory]) {
        [self presentCreationTitle:VIMLocalized(@"creation.enter-a-valid-amount-of-memory", @"Enter a valid amount of memory") detail:[NSString stringWithFormat:VIMLocalized(@"creation.you-can-assign-between-1-and-ld-gb-of-memory", @"You can assign between 1 and %ld GB of memory to %@. Leave memory available for macOS and graphics processing."),(long)maxMemory,recipient]];return;
    }
    if((uint64_t)self.memoryField.integerValue*1024*1024*1024>=NSProcessInfo.processInfo.physicalMemory) {
        [self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:VIMLocalized(@"creation.leave-memory-available-windows", @"Leave memory available for this Mac. Allocating all of your host’s memory can make both systems unresponsive. Choose a smaller amount.")];return;
    }
    NSScanner *scanner=[NSScanner scannerWithString:self.diskField.stringValue];long long size=0;
    if(!name.length||![scanner scanLongLong:&size]||!scanner.isAtEnd||size<8||size>2048) {
        [self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:VIMLocalized(@"creation.windows-valid-name-and-disk", @"Enter a valid name and a disk size from 8 to 2048 GB.")];return;
    }
    NSString *toolPath=[VIMMachine resolvedQemuImgPath];
    if(!toolPath.length) {
        [self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:VIMLocalized(@"creation.missing-qemu-img-runtime", @"The qemu-img disk tool is missing from the application runtime.")];return;
    }
    NSURL *image=[NSURL fileURLWithPath:toolPath];
    NSUInteger cores=(NSUInteger)self.cpuField.integerValue;
    NSUInteger memoryMiB=(NSUInteger)self.memoryField.integerValue*1024;
    NSURL *library=self.selectedLibraryURL?:VIMLibraryLocation.currentURL;
    NSError *spaceError=nil;
    if(![NSFileManager.defaultManager createDirectoryAtURL:library withIntermediateDirectories:YES attributes:nil error:&spaceError]) {
        [self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:spaceError.localizedDescription?:VIMLocalized(@"creation.connect-your-library-drive-before-continuing", @"Connect your library drive before continuing.")];return;
    }
    NSDictionary *space=LibraryDestinationSpace(library,&spaceError);
    if(!space) {
        [self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:spaceError.localizedDescription?:VIMLocalized(@"creation.connect-your-library-drive-before-continuing", @"Connect your library drive before continuing.")];return;
    }
    uint64_t required=16ULL<<30;
    if([space[NSFileSystemFreeSize] unsignedLongLongValue]<required) {
        [self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:[NSString stringWithFormat:VIMLocalized(@"creation.windows-insufficient-space", @"Your library drive needs at least %@ available to create and install this Windows virtual machine."),[NSByteCountFormatter stringFromByteCount:(long long)required countStyle:NSByteCountFormatterCountStyleFile]]];return;
    }
    BOOL direct=[self usesDirectInstall];
    NSUInteger imageIndex=direct?[[self selectedWindowsEdition][@"Index"] unsignedIntegerValue]:0;
    if((direct&&!imageIndex)||(!direct&&VIMIsDeploymentImage(installerISO))) {
        [self presentCreationTitle:VIMLocalized(@"windows.install.unavailable", @"No supported Windows image found")
                             detail:VIMLocalized(@"windows.install.media", @"Select a Windows ISO, WIM or ESD. Windows XP requires an ISO.")];
        return;
    }
    NSMutableDictionary<NSString *, id> *createOptions=[[self effectiveWindowsSeedConfigForGuest:guest] mutableCopy];
    BOOL wantExpress=([self canUseExpressInstall]&&self.windowsExpressCheckbox.state==NSControlStateValueOn);
    NSDictionary<NSString *, id> *selectedEd=[self selectedWindowsEdition];
    NSString *installerKind=self.inspectedWindowsISO[@"InstallerKind"]?:@"";
    BOOL isNT5=[installerKind isEqual:@"nt5"];
    NSString *expressUser=[[self.guestUsername.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] copy];
    NSString *expressPass=[(self.visibleGuestPassword.hidden?self.guestPassword.stringValue:self.visibleGuestPassword.stringValue) copy]?:@"";
    NSString *rawProductKey=[[self.windowsProductKeyField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] copy]?:@"";
    NSString *expressProductKey=nil;
    BOOL keepAutoLogon=(expressPass.length==0)?YES:self.windowsAutoLogonPreference;
    if(wantExpress&&selectedEd) {
        NSError *valErr=nil;
        if(!VIMWindowsValidateUsername(expressUser,&valErr)) {
            [self updateWindowsExpressValidation];
            [self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:VIMLocalized(@"creation.windows-username-invalid", @"Use 1–20 English letters, numbers, spaces, . _ - (not reserved).")];
            return;
        }
        if(!VIMWindowsValidatePassword(expressPass,isNT5,&valErr)) {
            [self updateWindowsExpressValidation];
            [self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:isNT5?VIMLocalized(@"creation.windows-password-invalid-nt5", @"Use printable ASCII without quotes (max 127 chars)."):VIMLocalized(@"creation.windows-password-invalid", @"Max 127 characters, no line breaks.")];
            return;
        }
        if(rawProductKey.length>0) {
            expressProductKey=VIMWindowsNormalizeProductKey(rawProductKey,&valErr);
            if(!expressProductKey) {
                [self updateWindowsExpressValidation];
                [self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:VIMLocalized(@"creation.windows-product-key-invalid", @"Enter 25 letters/numbers (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX).")];
                return;
            }
        }
    }

    VIMWindowsCapabilities createCaps=VIMWindowsCapabilitiesForConfiguration(guest,createOptions);
    NSUInteger createMaxVRAM=VIMWindowsMaxVRAMMiBForHostMemory(guest,createOptions,VIMWindowsHostPhysicalMemoryMiB());
    void (^setControlsEnabled)(BOOL)=^(BOOL enabled){
        self.chooseButton.enabled=self.backButton.enabled=self.changeISOButton.enabled=self.clearISOButton.enabled=
        self.locationPopup.enabled=self.system.enabled=self.nameField.enabled=self.diskField.enabled=
        self.cpuField.enabled=self.memoryField.enabled=self.cpuSlider.enabled=self.memorySlider.enabled=
        self.diskBusPopup.enabled=self.firmwarePopup.enabled=
        self.windowsEditionPopup.enabled=self.windowsExpressCheckbox.enabled=
        self.windowsUpdatesImportButton.enabled=self.windowsAdvancedToggle.enabled=self.windowsProductKeyField.enabled=enabled;
        self.windowsUEFICheckbox.enabled=enabled&&createCaps.supportsOVMF64&&[self windowsISOAllowsUEFI]&&!createCaps.requiresTPM2;
        self.windowsTPMCheckbox.enabled=enabled&&createCaps.supportsTPM2&&!createCaps.requiresTPM2&&[createOptions[@"FirmwareSource"] isEqual:@"ovmf-x64"];
        self.guestUsername.enabled=self.guestPassword.enabled=self.visibleGuestPassword.enabled=self.passwordVisibility.enabled=enabled;
        self.windowsVRAMPopup.enabled=enabled&&createCaps.is64Bit&&createMaxVRAM>2048;
        self.windowsUpdatesCheckbox.enabled=enabled&&self.windowsUpdatesCompatible;
        self.windowsAutoLogonCheckbox.enabled=enabled&&(expressPass.length>0);
        self.installMethodPopup.enabled=enabled&&self.installMethodPopup.numberOfItems>1;
        self.createButton.enabled=enabled&&!self.inspectingISO;
    };

    void (^proceedWithStagedUpdates)(NSArray<NSDictionary<NSString *, id> *> * _Nullable)=^(NSArray<NSDictionary<NSString *, id> *> * _Nullable stagedUpdates){
        self.creating=YES;
        setControlsEnabled(NO);
        self.windowsUpdatesCancelButton.hidden=YES;
        self.status=self.configurationStatus;
        self.progress=self.configurationProgress;
        self.configurationProgress.indeterminate=YES;
        self.configurationStatus.stringValue=VIMLocalized(@"creation.creating-virtual-disk", @"Creating virtual disk…");
        self.configurationProgressStack.hidden=NO;
        [self.configurationProgress startAnimation:nil];
        NSString *toolsPath=wantExpress?[VIMSession guestToolsISOPath]:nil;
        NSString *guestToolsISO=(toolsPath.length&&[NSFileManager.defaultManager isReadableFileAtPath:toolsPath])?toolsPath:nil;
        VIMWindowsDeploymentProgress update=nil;
        if(direct) {
            [self.configurationProgress stopAnimation:nil];
            self.configurationProgressStack.hidden=YES;
            update=[self windowsProgressForGuest:guest media:installerISO applyingImage:YES];
            update(@"apply",0,0);
        }
        NSString *isoChannel=[self.inspectedWindowsISO[@"Channel"] isKindOfClass:NSString.class]?[self.inspectedWindowsISO[@"Channel"] copy]:nil;
        NSString *canonicalInstallerISO=installerISO.URLByResolvingSymlinksInPath.path;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
            NSError *error=nil;
            NSURL *tempExpressFile=nil;
            VIMMachine *machine=nil;
            @try {
                if(wantExpress&&selectedEd) {
                    NSString *tmpPath=[NSTemporaryDirectory() stringByAppendingPathComponent:[@"vag-exp-" stringByAppendingString:NSUUID.UUID.UUIDString]];
                    if(isNT5) {
                        NSString *sif=VIMWindowsRenderXPWinntSIFWithProductKey(expressUser,expressPass,selectedEd[@"Language"],expressProductKey);
                        NSData *flp=VIMWindowsBuildFAT12FloppyWithWinntSIF(sif);
                        tempExpressFile=[NSURL fileURLWithPath:[tmpPath stringByAppendingPathExtension:@"img"]];
                        if(!flp) {
                            tempExpressFile=nil;
                            error=[NSError errorWithDomain:NSPOSIXErrorDomain code:EIO userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"creation.express-floppy-failed", @"Could not build the Windows XP Express Install floppy image.")}];
                        } else if(!VIMWindowsWriteProtectedFile(flp,tempExpressFile,&error)) {
                            tempExpressFile=nil;
                        } else {
                            createOptions[@"ExpressFloppyFile"]=tempExpressFile;
                        }
                    } else {
                        BOOL uefiGPT=[createOptions[@"FirmwareSource"] isEqual:@"ovmf-x64"];
                        BOOL tpmEnabled=VIMWindowsTPMEnabled(guest,createOptions);
                        NSString *edArch=selectedEd[@"Arch"]?:@"x64";
                        NSUInteger edBuild=[selectedEd[@"Build"] unsignedIntegerValue]?:VIMWindowsResolveNTVersion(guest,createOptions).build;
                        BOOL isServer=[selectedEd[@"IsServer"] boolValue];
                        BOOL hasTemplates=(VIMWindowsExpressTemplatesDirectory()!=nil);
                        BOOL enableAero=guestToolsISO.length&&hasTemplates&&VIMWindowsShouldEnableAeroForEdition(guest,edBuild,selectedEd[@"EditionID"],isServer);
                        NSString *xml=VIMWindowsRenderAutounattendXMLWithHardware(
                            guest,
                            edArch,
                            edBuild,
                            [selectedEd[@"Index"] integerValue],
                            selectedEd[@"EditionID"],
                            isoChannel,
                            selectedEd[@"Language"],
                            expressUser,
                            expressPass,
                            keepAutoLogon,
                            expressProductKey,
                            uefiGPT,
                            tpmEnabled,
                            memoryMiB,
                            (NSUInteger)size,
                            isServer,
                            hasTemplates);
                        tempExpressFile=[NSURL fileURLWithPath:[tmpPath stringByAppendingPathExtension:@"iso"]];
                        BOOL usedWinPEServicing=NO;
                        if(VIMWindowsCreateExpressISOWithServicingOptions(xml,guest,edArch,edBuild,expressUser,keepAutoLogon,enableAero,guestToolsISO,stagedUpdates,nil,tempExpressFile,&usedWinPEServicing,&error)) {
                            createOptions[@"ExpressSetupISOFile"]=tempExpressFile;
                            VIMExpressInstallState *initState=[VIMExpressInstallState initialStateForMachineURL:[NSURL fileURLWithPath:@"/"]
                                                                                                 expectsUpdates:(stagedUpdates.count>0&&!usedWinPEServicing)
                                                                                              stagedUpdateCount:(usedWinPEServicing?0:(NSInteger)stagedUpdates.count)
                                                                                                    expectsAero:enableAero
                                                                                                  keepAutoLogon:keepAutoLogon
                                                                                                    hasPassword:(expressPass.length>0)
                                                                                           originalInstallerISO:canonicalInstallerISO];
                            // Without the resident tools there are no progress messages.
                            // Show the real display instead of leaving the overlay waiting.
                            if(!guestToolsISO.length||!hasTemplates)initState.manualTakeover=YES;
                            createOptions[@"ExpressInstallState"]=[initState serializedDictionary];
                        } else {
                            tempExpressFile=nil;
                        }
                    }
                }
                if(direct) {
                    machine=[VIMMachine createWindowsGuest:guest name:name diskGiB:(NSUInteger)size
                        cores:cores memoryMiB:memoryMiB diskBus:createOptions[@"DiskBus"]
                        installerISO:installerISO firmwareMode:createOptions[@"WindowsFirmware"]
                        imageIndex:imageIndex options:createOptions library:library qemuImage:image
                        progress:^(NSString *phase,uint64_t done,uint64_t total) {
                            dispatch_async(dispatch_get_main_queue(),^{update(phase,done,total);});
                        } error:&error];
                } else if(!error) {
                    machine=[VIMMachine createWindowsGuest:guest name:name diskGiB:(NSUInteger)size
                        cores:cores memoryMiB:memoryMiB installerISO:installerISO options:createOptions
                        library:library qemuImage:image error:&error];
                }
            } @finally {
                if(tempExpressFile)[NSFileManager.defaultManager removeItemAtURL:tempExpressFile error:nil];
            }
            dispatch_async(dispatch_get_main_queue(), ^{
                if(update) {
                    update(@"stop",0,0);
                    self.window.contentView=self.configuration;
                }
                self.creating=NO;
                setControlsEnabled(YES);
                [self updateWindowsExpressValidation];
                [self.configurationProgress stopAnimation:nil];
                self.configurationProgressStack.hidden=YES;
                self.configurationStatus.stringValue=@"";
                if(!machine){[self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:error.localizedDescription?:VIMLocalized(@"creation.could-not-create-windows-vm", @"Could not create this Windows virtual machine.")];return;}
                [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
                if(!installerISO) {
                    [VIMSession showMachineWindow:machine];
                    [self close];
                    return;
                }
                NSError *launchError=nil;
                if([VIMSession openMachine:machine error:&launchError])[self close];
                else [self presentCreationTitle:VIMLocalized(@"creation.your-vm-couldn-t-be-set-up", @"Your virtual machine couldn’t be set up") detail:[NSString stringWithFormat:VIMLocalized(@"creation.windows-created-but-could-not-start", @"The virtual machine was created but could not start: %@"),launchError.localizedDescription]];
            });
        });
    };

    if(wantExpress&&selectedEd&&!isNT5&&self.windowsUpdatesCompatible&&self.windowsUpdatesCheckbox.state==NSControlStateValueOn) {
        NSString *edArch=selectedEd[@"Arch"]?:@"x64";
        NSUInteger edBuild=[selectedEd[@"Build"] unsignedIntegerValue]?:VIMWindowsResolveNTVersion(guest,createOptions).build;
        NSArray<VIMWindowsUpdateEntry *> *uEntries=[VIMWindowsUpdateCatalog entriesForGuest:guest arch:edArch build:edBuild catalogURL:nil error:nil];
        if(uEntries.count>0) {
            BOOL isVista=[guest isEqual:@"vista"];
            self.creating=YES;
            setControlsEnabled(NO);
            self.windowsUpdatesCancelButton.hidden=NO;
            self.configurationProgress.indeterminate=NO;
            self.configurationProgress.minValue=0;
            self.configurationProgress.maxValue=1;
            self.configurationProgress.doubleValue=0;
            self.configurationStatus.stringValue=isVista
                ?VIMLocalized(@"creation.vista-updates-downloading", @"Preparing Windows Vista updates…")
                :VIMLocalized(@"creation.windows-updates-downloading", @"Preparing Windows 7 updates…");
            self.configurationProgressStack.hidden=NO;
            __weak typeof(self) weakSelf=self;
            self.windowsUpdatesDownloadHandle=[VIMWindowsUpdateCatalog ensureEntriesCached:uEntries cacheDirectory:nil statusProgress:^(VIMWindowsUpdateProgress *st){
                typeof(self) s=weakSelf;
                if(!s)return;
                double frac=(st.totalBytes>0)?MIN(1.0,MAX(0.0,(double)st.completedBytes/(double)st.totalBytes)):0.0;
                s.configurationProgress.doubleValue=frac;
                s.configurationStatus.stringValue=st.statusMessage;
            } completion:^(BOOL ok,NSArray<NSDictionary<NSString *,id> *> *staged,NSError *dlErr){
                typeof(self) s=weakSelf;
                if(!s)return;
                s.windowsUpdatesDownloadHandle=nil;
                s.windowsUpdatesCancelButton.hidden=YES;
                s.windowsUpdatesCacheKey=nil;
                s.cachedWindowsUpdatesStatus=nil;
                [s refreshWindowsISORow];
                if(ok) {
                    proceedWithStagedUpdates(staged);
                    return;
                }
                s.creating=NO;
                setControlsEnabled(YES);
                s.configurationProgressStack.hidden=YES;
                s.configurationStatus.stringValue=@"";
                if(dlErr&&[dlErr.domain isEqualToString:NSCocoaErrorDomain]&&dlErr.code==NSUserCancelledError) {
                    return;
                }
                NSString *reason=[VIMWindowsUpdateCatalog userFriendlyReasonForError:dlErr];
                NSUInteger savedCount=[dlErr.userInfo[VIMWindowsUpdateCompletedCountKey] unsignedIntegerValue];
                NSUInteger totalCount=[dlErr.userInfo[VIMWindowsUpdateTotalCountKey] unsignedIntegerValue]?:uEntries.count;
                NSString *resumeNote=savedCount>0
                    ?[NSString stringWithFormat:VIMLocalized(@"creation.windows-updates-failed-saved-partial", @"%lu of %lu updates were saved, so retrying will resume where it left off."), (unsigned long)savedCount, (unsigned long)totalCount]
                    :VIMLocalized(@"creation.windows-updates-failed-saved-generic", @"Completed files are saved automatically, so retrying picks up where it left off.");
                NSAlert *alert=[NSAlert new];
                alert.messageText=isVista
                    ?VIMLocalized(@"creation.vista-updates-failed-title", @"Couldn’t Download Windows Vista Updates")
                    :VIMLocalized(@"creation.windows-updates-failed-title", @"Couldn’t Download Windows 7 Updates");
                NSString *detailFmt=isVista
                    ?VIMLocalized(@"creation.vista-updates-failed-detail", @"%@ %@\n\nIf you continue without updates, DirectX 11 and modern HTTPS won’t be enabled until you install them later.")
                    :VIMLocalized(@"creation.windows-updates-failed-detail", @"%@ %@\n\nIf you continue without updates, shared folders will use compatibility mode and you can update anytime later.");
                alert.informativeText=[NSString stringWithFormat:detailFmt,reason,resumeNote];
                [alert addButtonWithTitle:VIMLocalized(@"creation.windows-updates-retry", @"Retry")];
                [alert addButtonWithTitle:VIMLocalized(@"creation.windows-updates-import-local", @"Import Local Files…")];
                [alert addButtonWithTitle:VIMLocalized(@"creation.windows-updates-continue-without", @"Continue Without Updates")];
                [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
                VIMPresentAlert(alert,s.window,^(NSModalResponse resp){
                    if(resp==NSAlertFirstButtonReturn) {
                        [s createWindowsMachineWithGuest:guest installerISO:installerISO];
                    } else if(resp==NSAlertSecondButtonReturn) {
                        [s importWindowsUpdatesForEntries:uEntries guest:guest completion:^(NSUInteger importedCount){
                            if(importedCount>0) {
                                [s createWindowsMachineWithGuest:guest installerISO:installerISO];
                            }
                        }];
                    } else if(resp==NSAlertThirdButtonReturn) {
                        proceedWithStagedUpdates(nil);
                    }
                });
            }];
            return;
        }
    }

    proceedWithStagedUpdates(nil);
}
- (void)beginSetup:(id)sender {
    if(self.creating||self.transfer||self.assembly)return;
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    if(VIMIsWindowsGuest(guest)) {
        if(self.inspectingISO)return;
        [self createWindowsMachineWithGuest:guest installerISO:self.installer];
        return;
    }
    if(!self.downloadOnly&&[self.job[@"HostInstall"] boolValue]&&!self.job[@"Machine"]&&[self.job[@"Guest"] isEqual:guest]) {
        // A committed disk has already consumed its scratch budget and account
        // request. Recover it before requesting that space/password/source again.
        // Recovery never starts a worker: an absent result takes the full normal
        // creation path below, including its prerequisite and capacity checks.
        NSDictionary *job=[self.job copy];
        NSUUID *identifier=[[NSUUID alloc] initWithUUIDString:job[@"Identifier"]];
        if(!identifier){[self presentCreationError:VIMLocalized(@"vimnewmachinewindow.the-saved-creation-job-is-invalid", @"The saved creation job is invalid.")];return;}
        NSURL *library=[NSURL fileURLWithPath:job[@"Library"]];
        NSURL *work=[[VIMLibraryLocation machinesURLForLibrary:library]
            URLByAppendingPathComponent:[@".host-install-" stringByAppendingString:identifier.UUIDString] isDirectory:YES];
        self.hostCheckRequest=nil;
        self.creating=YES;self.createButton.enabled=NO;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
            NSError *error=nil;
            VIMMachine *machine=[VIMMachine recoverHostInstallJob:work library:library guest:guest name:job[@"Name"]
                cores:[job[@"CPU"] unsignedIntegerValue] memoryMiB:[job[@"Memory"] unsignedIntegerValue]*1024 error:&error];
            dispatch_async(dispatch_get_main_queue(),^{
                self.creating=NO;self.createButton.enabled=YES;
                if(machine){[self openHostInstalledMachine:machine];return;}
                if(error){[self presentHostInstallFailure:error];return;}
                [self beginSetupCheckingHost];
            });
        });
        return;
    }
    [self beginSetupCheckingHost];
}
- (void)beginSetupCheckingHost {
    if(self.creating||self.transfer||self.assembly)return;
    if(self.downloadOnly){[self beginSetupAfterHostCheck];return;}
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    BOOL selectedInstaller=self.installer||self.job[@"SourceInstaller"]||[self.job[@"UserSelectedInstaller"] boolValue];
    // Modern guests already check Intel execution through their PVG helper.
    // Selected media and resumed catalog jobs must not bypass period-tool
    // prerequisites just because they no longer need a download.
    BOOL installerOnly=!VIMGuestRequiresPVGHostSupport(guest)&&VIMHostInstallerRequiresRosetta(guest,selectedInstaller);
    if(installerOnly&&HostInstallForSelection(guest,self.installer,self.job)) {
        if(self.hostCheckRequest)return;
        NSUUID *request=NSUUID.UUID;self.hostCheckRequest=request;
        VIMCheckRosettaForHostInstaller(^(BOOL missing,NSError *failure){
            if(![self.hostCheckRequest isEqual:request])return;
            self.hostCheckRequest=nil;
            if(!self.window.visible||![guest isEqual:CreationGuests()[self.system.indexOfSelectedItem]])return;
            if(failure){VIMPresentError(failure,self.window);return;}
            if(missing){VIMPresentHostInstallerRosettaAlert(self.window);return;}
            [self beginSetupAfterHostCheck];
        });
        return;
    }
    [self checkSelectedGuestHost:^{[self beginSetupAfterHostCheck];}];
}
- (void)beginSetupAfterHostCheck {
    if(self.creating||self.transfer||self.assembly)return;
    if([self.job[@"HostInstall"] boolValue]&&self.job[@"Machine"]) {
        NSError *error=nil;VIMMachine *machine=[VIMMachine loadURL:[NSURL fileURLWithPath:self.job[@"Machine"]] error:&error];
        if(machine)[self openHostInstalledMachine:machine];else [self presentCreationError:error.localizedDescription];
        return;
    }
    // Clicking Create does not necessarily end AppKit's field-editor session.
    // Commit the secure editor (and numeric fields) before saving the job.
    if(![self.window makeFirstResponder:nil])return;
    NSString *name=[self.nameField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSString *recipient=name.length?name:VIMLocalized(@"creation.this-virtual-mac", @"this virtual machine");
    NSInteger maxCores=self.cpuSlider.maxValue,maxMemory=self.memorySlider.maxValue;
    if(![self wholeNumber:self.cpuField minimum:1 maximum:maxCores]) {
        [self presentCreationTitle:VIMLocalized(@"creation.enter-a-valid-number-of-cores", @"Enter a valid number of cores") detail:[NSString stringWithFormat:VIMLocalized(@"creation.you-can-assign-between-1-and-ld-cores-to", @"You can assign between 1 and %ld cores to %@."),(long)maxCores,recipient]];return;
    }
    if(![self wholeNumber:self.memoryField minimum:1 maximum:maxMemory]) {
        [self presentCreationTitle:VIMLocalized(@"creation.enter-a-valid-amount-of-memory", @"Enter a valid amount of memory") detail:[NSString stringWithFormat:VIMLocalized(@"creation.you-can-assign-between-1-and-ld-gb-of-memory", @"You can assign between 1 and %ld GB of memory to %@. Leave memory available for macOS and graphics processing."),(long)maxMemory,recipient]];return;
    }
    if(![self wholeNumber:self.diskField minimum:40 maximum:2048]) {
        [self presentCreationTitle:VIMLocalized(@"creation.enter-a-valid-storage-size", @"Enter a valid storage size") detail:[NSString stringWithFormat:VIMLocalized(@"creation.you-can-assign-between-40-and-2048-gb-of-storage", @"You can assign between 40 and 2048 GB of storage to %@."),recipient]];return;
    }
    if(!name.length) {
        [self presentCreationTitle:VIMLocalized(@"creation.enter-a-name-for-your-mac", @"Enter a name for your Mac") detail:VIMLocalized(@"creation.give-this-virtual-mac-a-name-so-you-can-find", @"Give this virtual machine a name so you can find it in your library.")];return;
    }
    self.nameField.stringValue=name;
    if((uint64_t)self.memoryField.integerValue*1024*1024*1024>=NSProcessInfo.processInfo.physicalMemory) {
        [self presentCreationError:VIMLocalized(@"creation.leave-memory-available-for-this-mac-allocating-all-of-your", @"Leave memory available for this Mac. Allocating all of your host’s memory can make both Macs unresponsive. Choose a smaller amount.")];return;
    }
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    NSString *password=self.visibleGuestPassword.hidden?self.guestPassword.stringValue:self.visibleGuestPassword.stringValue;
    BOOL automatic=!self.downloadOnly&&[VIMAutomaticSetup supportsGuest:guest]&&self.automaticSwitch.state==NSControlStateValueOn;
    if(automatic) {
        NSError *issue=nil;
        if(![VIMAutomaticSetup validateUsername:self.guestUsername.stringValue error:&issue]||![VIMAutomaticSetup validatePassword:password error:&issue]) {
            [self presentCreationTitle:VIMLocalized(@"creation.check-your-virtual-mac-s-account", @"Check your virtual machine’s account") detail:issue.localizedDescription];return;
        }
        if(!password.length) {
            NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"creation.enter-a-password-for-your-virtual-mac", @"Enter a password for your virtual machine");
            alert.informativeText=VIMLocalized(@"creation.automatic-setup-needs-a-password-to-create-your-account-to", @"Automatic Setup needs a password to create your account. To set up the account yourself, turn off Automatic Setup in \"Advanced...\".");
            VIMSetInstallerAlertIcon(alert,guest);[alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
            VIMPresentAlert(alert,self.window,^(NSModalResponse result){
                [self.window makeFirstResponder:self.visibleGuestPassword.hidden?self.guestPassword:self.visibleGuestPassword];
            });return;
        }
    }
    if(self.job&&![self.job[@"Guest"] isEqual:guest]){
        if(self.job[@"AutomaticSetup"]&&!self.job[@"Machine"])[VIMAutomaticSetup removePasswordForIdentifier:self.job[@"Identifier"] error:NULL];
        self.job=nil;
    }
    if(!self.job){self.job=[@{@"Identifier":NSUUID.UUID.UUIDString,@"Library":(self.selectedLibraryURL?:VIMLibraryLocation.currentURL).path,@"Guest":guest} mutableCopy];self.overallProgress=0;}
    if(!self.job[@"HostLocale"])self.job[@"HostLocale"]=VIMCaptureGuestLocale();
    self.job[@"CreateAccount"]=@(automatic);
    self.job[@"PassthroughOpenGLEnabled"]=@([guest isEqual:@"mojave"]&&self.creationPassthroughOpenGL);
    if(automatic) {
        NSError *issue=nil;
        if(![VIMAutomaticSetup savePassword:password identifier:self.job[@"Identifier"] error:&issue]){[self presentCreationError:issue.localizedDescription];return;}
        self.job[@"AutomaticSetup"]=@{@"FormatVersion":@1,@"Enabled":@YES,@"Username":self.guestUsername.stringValue,
            @"FileSharing":@(self.automaticSharing.state==NSControlStateValueOn),@"RemoteLogin":@(self.automaticRemoteLogin.state==NSControlStateValueOn),
            @"AutomaticLogin":@(self.automaticLogin.state==NSControlStateValueOn),@"CredentialIdentifier":self.job[@"Identifier"]};
        if(self.testInstall){NSMutableDictionary *setup=[self.job[@"AutomaticSetup"] mutableCopy];setup[@"ScreenSaverDisabled"]=@YES;self.job[@"AutomaticSetup"]=setup;}
    } else {
        if(self.job[@"AutomaticSetup"]&&!self.job[@"Machine"])[VIMAutomaticSetup removePasswordForIdentifier:self.job[@"Identifier"] error:NULL];
        [self.job removeObjectForKey:@"AutomaticSetup"];
    }
    // Account creation and OS installation are independent. With Automatic
    // Setup off, assemble the same disk and drivers and let the user run Buddy.
    // Modern installer apps contain the same signed outer Apple package as a
    // catalog download. Lion–Catalina apps supply InstallESD directly (and
    // separate Recovery files from High Sierra). DVDs need their own adapter.
    NSString *sourceInstaller=self.installer.path?:self.job[@"SourceInstaller"];
    BOOL assistantApp=VIMIsAssistantGuest(guest)&&[sourceInstaller.pathExtension.lowercaseString isEqual:@"app"];
    if(!self.downloadOnly&&HostInstallForSelection(guest,self.installer,self.job))
        self.job[@"HostInstall"]=@YES;
    if(!self.downloadOnly&&!self.installer&&!self.job[@"SourceInstaller"]&&!self.job[@"Media"]) {
        NSDictionary *retained=[VIMInstallerAssembly retainedInstallerForGuest:guest library:[NSURL fileURLWithPath:self.job[@"Library"]]];
        if(retained[@"Media"]&&![self.job[@"HostInstall"] boolValue])self.job[@"Media"]=[retained[@"Media"] path];
        // A prepared guest-installer app is not a user-selected original
        // source for host assembly. Reuse its original download instead;
        // otherwise it bypasses catalog updates and may not match the native
        // disk-image recipe at all. Explicit selections were handled above.
        else if(retained[@"SourceInstaller"]&&![self.job[@"HostInstall"] boolValue])
            self.job[@"SourceInstaller"]=[retained[@"SourceInstaller"] path];
    }
    NSError *spaceError=nil;
    if(![NSFileManager.defaultManager createDirectoryAtPath:self.job[@"Library"] withIntermediateDirectories:YES attributes:nil error:&spaceError]){[self presentCreationError:spaceError.localizedDescription];return;}
    // Measure the volume that will hold this Mac's disk: the selected library's
    // Machines destination, which may be a symlink or mount on another drive.
    NSDictionary *space=LibraryDestinationSpace([NSURL fileURLWithPath:self.job[@"Library"]],&spaceError);
    if(!space){[self presentCreationError:spaceError.localizedDescription?:VIMLocalized(@"creation.connect-your-library-drive-before-continuing", @"Connect your library drive before continuing.")];return;}
    // The guest disk is sparse, so reserve what setup actually writes, not its
    // capacity: downloads, the peak of installer assembly and media creation
    // (scratch is deleted as each step finishes), and the installed system.
    // Assistant installers grow by release (Big Sur 12 GB to Tahoe 18 GB).
    NSDictionary *assistant=@{@"bigsur":@[@28,@64],@"monterey":@[@30,@66],@"ventura":@[@32,@68],
                              @"sonoma":@[@34,@74],@"sequoia":@[@38,@80],@"tahoe":@[@42,@90]};
    NSArray *budget=assistant[guest]?:@[@22,@44];
    uint64_t required=[budget[self.job[@"Media"]?0:1] unsignedLongLongValue]<<30;
    BOOL splitMedia=[@[@"lion",@"mountainlion",@"mavericks",@"yosemite",@"elcapitan",@"sierra"] containsObject:guest];
    if([self.job[@"HostInstall"] boolValue]) {
        BOOL cached=NO;
        for(NSDictionary *entry in [VIMInstallerCatalog currentCatalogWithError:nil].supportedInstallers) {
            if(![entry[@"Guest"] isEqual:guest])continue;
            NSArray *resolved=self.job[@"ResolvedFiles"];
            NSArray *sources=[entry[@"SoftwareUpdate"] isKindOfClass:NSDictionary.class]&&
                [resolved isKindOfClass:NSArray.class]&&resolved.count?resolved:entry[@"Files"];
            cached=sources.count>0;
            for(NSDictionary *source in sources) {
                NSURL *url=[NSURL URLWithString:source[@"URL"]];
                if(!url){cached=NO;break;}
                NSURL *dir=InstallerDownloadDirectory(url,self.job[@"Library"]);
                NSDictionary *download=[NSDictionary dictionaryWithContentsOfURL:[dir URLByAppendingPathComponent:@"Download.plist"]];
                if(![download[@"Complete"] boolValue]||![download[@"SourceURL"] isEqual:url.absoluteString]||
                    ![NSFileManager.defaultManager fileExistsAtPath:[dir URLByAppendingPathComponent:@"Payload.pkg"].path]) {
                    cached=NO;break;
                }
            }
            break;
        }
        // A new preparation attempt starts from its cached installer, not from the
        // previous worker's discarded partial disk. Reset before the new
        // progress indicator is attached so it never visibly animates back.
        if(cached)self.overallProgress=.50;
        else if([self.job[@"HostInstallDownloadComplete"] boolValue])self.overallProgress=0;
        self.job[@"Progress"]=@(self.overallProgress);
        if([guest isEqual:@"tiger"])required=(cached?15ULL:20ULL)<<30;
        else if(splitMedia)required=(cached?20ULL:25ULL)<<30;
        else if([@[@"leopard",@"snowleopard"] containsObject:guest])required=(cached?27ULL:35ULL)<<30;
        else if([guest isEqual:@"catalina"])required=(cached?48ULL:56ULL)<<30;
        // Both the flat working disk and its QCOW2 export are thin. Count
        // populated data and missing downloads, never the advertised capacity.
        else if(VIMIsAssistantGuest(guest)) {
            uint64_t downloadGiB=[@{@"bigsur":@12,@"monterey":@12,@"ventura":@13,@"sonoma":@14,
                @"sequoia":@16,@"tahoe":@18}[guest] unsignedLongLongValue];
            required=(VIMAssistantHostScratchGiB(guest)+((cached||assistantApp)?0:downloadGiB))<<30;
        }
        // The APFS path retains its larger reserve while the staged HFS
        // filesystem, conversion and bundled graphics assets overlap.
    }
    if(!self.job[@"Machine"]&&[space[NSFileSystemFreeSize] unsignedLongLongValue]<required) {
        [self presentCreationError:[NSString stringWithFormat:VIMLocalized(@"creation.your-library-drive-needs-at-least-available-for-this-disk", @"Your library drive needs at least %@ available for this disk and installer preparation."),[NSByteCountFormatter stringFromByteCount:required countStyle:NSByteCountFormatterCountStyleFile]]];return;
    }
    self.job[@"Name"]=self.nameField.stringValue;self.job[@"CPU"]=@(self.cpuField.integerValue);
    self.job[@"DownloadSecurityUpdates"]=@(self.downloadSecurityUpdates.state==NSControlStateValueOn);
    if(![self.job[@"DownloadSecurityUpdates"] boolValue]) {
        [self.job removeObjectForKey:@"HostUpdatesResolved"];
        [self.job removeObjectForKey:@"HostUpdateFiles"];
        [self.job removeObjectForKey:@"HostUpdateNotice"];
    }
    self.job[@"Memory"]=@(self.memoryField.integerValue);self.job[@"Disk"]=@(self.diskField.integerValue);
    BOOL restoreSource=[@[@"tiger",@"leopard",@"snowleopard"] containsObject:guest]&&[self.installer.pathExtension.lowercaseString isEqual:@"dmg"];
    if(self.installer&&([self.installer.pathExtension.lowercaseString isEqual:@"app"]||restoreSource||[self.job[@"HostInstall"] boolValue])){
        self.job[@"SourceInstaller"]=self.installer.path;self.job[@"UserSelectedInstaller"]=@YES;[self.job removeObjectForKey:@"Media"];
    }
    else if(self.installer){self.job[@"Media"]=self.installer.path;[self.job removeObjectForKey:@"SourceInstaller"];}
    [self saveJob];
    if(self.job[@"Machine"]) {
        NSError *error=nil;VIMMachine *machine=[VIMMachine loadURL:[NSURL fileURLWithPath:self.job[@"Machine"]] error:&error];
        if(machine&&(!self.job[@"AutomaticSetup"]||[machine saveAutomaticSetup:self.job[@"AutomaticSetup"] error:&error])&&[machine saveSettings:@{@"CPUCount":self.job[@"CPU"],@"MemoryMiB":@([self.job[@"Memory"] integerValue]*1024)} error:&error]&&[VIMSession openMachine:machine error:&error]){[self finishJob];[self close];}
        else [self presentCreationError:error.localizedDescription];return;
    }
    if(![self.job[@"HostInstall"] boolValue]&&self.job[@"Media"]&&[NSFileManager.defaultManager fileExistsAtPath:self.job[@"Media"]]) {
        self.installer=[NSURL fileURLWithPath:self.job[@"Media"]];[self create:nil];return;
    }
    if(self.job[@"SourceInstaller"]) {
        NSError *issue=nil;NSURL *app=[NSURL fileURLWithPath:self.job[@"SourceInstaller"]];
        if(![VIMInstallerAssembly validateInstallerApplication:app guest:guest error:&issue]){[self presentCreationTitle:[NSString stringWithFormat:VIMLocalized(@"creation.choose-a-matching-installer", @"Choose a matching %@ installer"),VIMOperatingSystemName(guest)] detail:issue.localizedDescription];return;}
        [self showProgress];
        if(VIMHostInstallWantsUpdates(self.job,self.downloadOnly,[VIMInstallerCatalog installerForGuest:guest])) {
            self.files=@[];self.inputs=[NSMutableDictionary dictionary];self.fileIndex=0;
            [self resolveOptionalHostUpdates];
        } else [self prepareMedia];
        return;
    }
    [self startCatalogDownloadForGuest:guest];
}
/// Catalog downloads. Big Sur and later name no fixed package: Apple keeps
/// only each release's newest full installer, so the job resolves it live from
/// Apple's software update catalog once and keeps that choice for resumes.
- (void)startCatalogDownloadForGuest:(NSString *)guest {
    NSError *error=nil;VIMInstallerCatalog *catalog=[VIMInstallerCatalog currentCatalogWithError:&error];
    NSDictionary *installer=nil;for(NSDictionary *entry in catalog.supportedInstallers)if([entry[@"Guest"] isEqual:guest])installer=entry;
    self.files=installer[@"Files"];
    BOOL live=[installer[@"SoftwareUpdate"] isKindOfClass:NSDictionary.class];
    BOOL resolved=live&&[self.job[@"ResolvedFiles"] isKindOfClass:NSArray.class]&&[self.job[@"ResolvedFiles"] count];
    if(resolved)self.files=self.job[@"ResolvedFiles"];
    if(!live&&!self.files.count){[self presentCreationError:error.localizedDescription?:VIMLocalized(@"creation.the-installer-list-is-unavailable-try-again-later", @"The installer list is unavailable. Try again later.")];return;}
    self.inputs=[NSMutableDictionary dictionary];self.fileIndex=0;[self showProgress];
    // Fixed Files on a live recipe are a known-base fallback, not permission
    // to skip the current catalog. Only a resumed job keeps its prior choice.
    if(!live||resolved){[self resolveOptionalHostUpdates];return;}
    self.status.stringValue=VIMLocalized(@"viminstallerwindow.finding-the-latest-installer-from-apple", @"Finding the latest installer from Apple…");self.progressDetail.stringValue=VIMLocalized(@"vimnewmachinewindow.checking-apple-s-software-update-catalog", @"Checking Apple’s software update catalog.");
    // Catalog lookups are brief. Keep the native bar determinate at its
    // current value; AppKit can retain an indeterminate layer after switching.
    self.pauseResume.enabled=NO;
    NSUInteger generation=self.downloadGeneration;__weak typeof(self) weakSelf=self;
    [VIMInstallerCatalog resolveAssistantForGuest:guest completion:^(NSDictionary *file,NSError *failure){
        typeof(self) self=weakSelf;if(!self||generation!=self.downloadGeneration||![self.job[@"Guest"] isEqual:guest])return;
        if([self finishCancellation]||[self completeTermination])return;
        self.pauseResume.enabled=YES;
        if(!file){[self setPhase:@"failed"];[self presentCreationError:failure.localizedDescription?:VIMLocalized(@"vimnewmachinewindow.apple-s-software-update-catalog-is-unavailable-try-again", @"Apple’s software update catalog is unavailable. Try again later.")];return;}
        self.job[@"ResolvedFiles"]=@[file];self.job[@"InstallerVersion"]=file[@"Version"];self.job[@"InstallerBuild"]=file[@"Build"];[self saveJob];
        self.files=self.job[@"ResolvedFiles"];
        [self resolveOptionalHostUpdates];
    }];
}
- (void)resolveOptionalHostUpdates {
    NSString *guest=self.job[@"Guest"];
    BOOL eligible=VIMHostInstallWantsUpdates(self.job,self.downloadOnly,[VIMInstallerCatalog installerForGuest:guest]);
    if(!eligible){[self loadDownloadLengths];[self nextFile];return;}
    if([self.job[@"HostUpdatesResolved"] boolValue]) {
        if(!self.job[@"HostUpdateNotice"]&&[self.job[@"HostUpdateFiles"] isKindOfClass:NSArray.class])
            self.files=[self.files arrayByAddingObjectsFromArray:self.job[@"HostUpdateFiles"]];
        [self loadDownloadLengths];[self nextFile];return;
    }
    self.status.stringValue=VIMLocalized(@"vimnewmachinewindow.checking-for-system-updates", @"Checking for system updates…");
    self.progressDetail.stringValue=VIMLocalized(@"vimnewmachinewindow.the-original-installer-will-still-be-used-if-optional", @"The original installer will still be used if optional updates are unavailable.");
    self.pauseResume.enabled=NO;
    NSUInteger generation=self.downloadGeneration;__weak typeof(self) weakSelf=self;
    [VIMInstallerCatalog resolveHostUpdatesForGuest:guest completion:^(NSArray *files,NSError *failure){
        typeof(self) self=weakSelf;if(!self||generation!=self.downloadGeneration||![self.job[@"Guest"] isEqual:guest])return;
        if([self finishCancellation]||[self completeTermination])return;
        self.pauseResume.enabled=YES;
        self.job[@"HostUpdatesResolved"]=@YES;
        if(failure)self.job[@"HostUpdateNotice"]=@{@"Status":@"original-system-kept",
            @"Reason":VIMLocalized(@"vimnewmachinewindow.additional-system-updates-could-not-be-downloaded-the-original", @"Additional system updates could not be downloaded. The original system was kept.")};
        else {self.job[@"HostUpdateFiles"]=files?:@[];self.files=[self.files arrayByAddingObjectsFromArray:files?:@[]];}
        [self saveJob];[self loadDownloadLengths];[self nextFile];
    }];
}
- (void)showProgress {
    self.showingProgress=YES;
    [self sizeAssistantForConfiguration:NO];
    NSView *page=[VIMAssistantPage new];self.window.contentView=page;
    [self artworkForGuest:self.job[@"Guest"] page:page];
    self.status=AssistantText(VIMLocalized(@"creation.preparing-your-mac", @"Preparing your Mac…"),13,NSFontWeightRegular);
    self.progressDetail=AssistantText(VIMLocalized(@"creation.estimating-remaining-time", @"Estimating remaining time…"),12,NSFontWeightRegular);self.progressDetail.textColor=NSColor.secondaryLabelColor;
    self.progressDetail.font=[NSFont monospacedDigitSystemFontOfSize:12 weight:NSFontWeightRegular];
    VIMConstrainCreationProgressRow(self.status);
    VIMConstrainCreationProgressRow(self.progressDetail);
    NSString *system=VIMIsModernGuest(self.job[@"Guest"])?[@"macOS " stringByAppendingString:VIMReleaseNameForGuest(self.job[@"Guest"])]:self.system.titleOfSelectedItem;
    BOOL existing=self.job[@"SourceInstaller"]!=nil;
    BOOL hostInstall=[self.job[@"HostInstall"] boolValue];
    NSTextField *title=AssistantText([(hostInstall?VIMLocalized(@"vimnewmachinewindow.creating", @"Creating\n"):(existing?VIMLocalized(@"ui.preparing", @"Preparing\n"):VIMLocalized(@"ui.downloading", @"Downloading\n"))) stringByAppendingString:system],27,NSFontWeightSemibold);
    NSStackView *heading=[self headingWithTitle:title guest:self.job[@"Guest"]];
    NSString *os=VIMOperatingSystemName(self.job[@"Guest"]);
    NSString *preparation=existing?[NSString stringWithFormat:VIMLocalized(@"creation.we-ll-prepare-your-installer", @"We’ll prepare your %@ installer."),os]:
        [@[@"tiger",@"leopard",@"snowleopard"] containsObject:self.job[@"Guest"]]?[NSString stringWithFormat:VIMLocalized(@"creation.we-ll-download-mac-os-x-from-the-internet-archive", @"We’ll download Mac OS X %@ from the Internet Archive and prepare its installer."),CreationNames()[[CreationGuests() indexOfObject:self.job[@"Guest"]]]]:
        [NSString stringWithFormat:VIMLocalized(@"creation.we-ll-download-from-apple-and-prepare-its-installer", @"We’ll download %@ from Apple and prepare its installer."),os];
    NSString *instructions=
        [@[@"tiger",@"leopard",@"snowleopard"] containsObject:self.job[@"Guest"]]?VIMLocalized(@"creation.when-the-installer-opens-follow-the-onscreen-instructions-and-install", @"When the installer opens, follow the onscreen instructions and install on Macintosh HD."):
        [NSString stringWithFormat:VIMLocalized(@"creation.when-utilities-appears-choose-reinstall-and-install-on-macintosh-hd", @"When %@ Utilities appears, choose Reinstall %@ and install on Macintosh HD."),os,os];
    NSString *hostPreparation=existing?VIMLocalized(@"vimnewmachinewindow.we-ll-use-your-installer-to-prepare-the-virtual", @"We’ll use your installer to prepare the virtual disk. Your virtual machine will start when it’s ready."):
        [NSString stringWithFormat:VIMLocalized(@"vimnewmachinewindow.we-ll-download-from-and-prepare-your-virtual-disk", @"We’ll download %@ from %@ and prepare your virtual disk. Your virtual machine will start when it’s ready."),system,
        [@[@"tiger",@"leopard",@"snowleopard"] containsObject:self.job[@"Guest"]]?VIMLocalized(@"creation.the-internet-archive", @"the Internet Archive"):@"Apple"];
    NSString *introCopy=VIMCreationProgressIntroduction(self.downloadOnly,hostInstall,
        [self.job[@"AutomaticSetup"][@"Enabled"] boolValue],preparation,hostPreparation,instructions,
        VIMLocalized(@"creation.your-virtual-mac-will-install-and-set-itself-up-automatically", @"Your virtual machine will install and set itself up automatically."));
    NSTextField *intro=AssistantText(introCopy,13,NSFontWeightRegular);
    NSMutableParagraphStyle *paragraph=[NSMutableParagraphStyle new];paragraph.lineSpacing=4;paragraph.lineBreakMode=NSLineBreakByWordWrapping;
    intro.attributedStringValue=[[NSAttributedString alloc] initWithString:intro.stringValue attributes:@{NSFontAttributeName:intro.font,NSForegroundColorAttributeName:NSColor.labelColor,NSParagraphStyleAttributeName:paragraph}];
    self.pauseResume=[NSButton buttonWithTitle:VIMLocalized(@"installerwindow.pause", @"Pause") target:self action:@selector(togglePause:)];
    self.cancelButton=[NSButton buttonWithTitle:VIMLocalized(@"common.cancel", @"Cancel") target:self action:@selector(cancelSetup:)];
    // AppKit can animate a reused indicator from the preceding job's end value.
    // Set the new page's initial value before the fresh indicator is attached.
    self.progress=[NSProgressIndicator new];self.progress.style=NSProgressIndicatorStyleBar;
    self.progress.indeterminate=NO;self.progress.minValue=0;self.progress.maxValue=1;self.progress.doubleValue=self.overallProgress;
    NSStackView *stack=[NSStackView stackViewWithViews:@[heading,intro,self.status,self.progress,self.progressDetail]];
    stack.orientation=NSUserInterfaceLayoutOrientationVertical;stack.alignment=NSLayoutAttributeLeading;stack.spacing=16;AddAssistantView(page,stack);
    [stack setCustomSpacing:28 afterView:intro];[stack setCustomSpacing:4 afterView:self.status];[stack setCustomSpacing:4 afterView:self.progress];
    for(NSView *view in stack.arrangedSubviews)[view.widthAnchor constraintEqualToAnchor:stack.widthAnchor].active=YES;
    [NSLayoutConstraint activateConstraints:@[[stack.leadingAnchor constraintEqualToAnchor:page.leadingAnchor constant:432],[stack.trailingAnchor constraintEqualToAnchor:page.trailingAnchor constant:-40],[stack.centerYAnchor constraintEqualToAnchor:page.centerYAnchor constant:-10]]];
    [self footerOnPage:page leading:nil trailing:@[self.cancelButton,self.pauseResume]];
    [self setPhase:self.job[@"Phase"]?:@"downloading"];
}
- (void)updateOverallProgress:(double)fraction {
    // One monotonic bar across the download and the preparation worker.
    self.overallProgress=MAX(self.overallProgress,MIN(1,MAX(0,fraction)));
    VIMSetDeterminateCreationProgress(self.progress,self.overallProgress);
    if([self.job[@"Phase"] isEqual:@"preparing"]&&![self.job[@"HostInstall"] boolValue])
        self.progressDetail.stringValue=VIMLocalized(@"creation.download-complete-preparing-the-installer", @"Download complete. Preparing the installer.");
    if(self.job&&fabs([self.job[@"Progress"] doubleValue]-self.overallProgress)>=.005){
        self.job[@"Progress"]=@(self.overallProgress);
        // Phase changes refresh the library. Byte updates should not rescan it.
        [NSUserDefaults.standardUserDefaults setObject:self.job forKey:self.downloadOnly?@"VIMInstallerDownloadJob":@"VIMCreationJob"];
    }
}
- (void)stopLengthProbes {
    self.downloadGeneration++;for(NSURLSessionDataTask *task in self.lengthProbes)[task cancel];self.lengthProbes=nil;
}
- (void)refreshPreparationEstimate {
    self.preparationEstimate=-1;
    if([self.job[@"HostInstall"] boolValue]&&!self.downloadOnly) {
        NSURL *library=[NSURL fileURLWithPath:self.job[@"Library"]?:VIMLibraryLocation.currentURL.path];
        NSURL *target=[VIMLibraryLocation machinesURLForLibrary:library];
        if(![NSFileManager.defaultManager fileExistsAtPath:target.path])target=library;
        BOOL updates=VIMHostInstallUpdatesEnabled(self.job)&&[self.job[@"HostUpdateFiles"] count]>0&&!self.job[@"HostUpdateNotice"];
        NSArray *history=VIMHostInstallTimingHistory(VIMHostInstallTimingLoadModel(NSBundle.mainBundle),NSUserDefaults.standardUserDefaults,
            VIMHostInstallTimingProfileAtURL(target),self.job[@"Guest"],updates);
        self.preparationEstimate=VIMHostInstallTimingTotal(history);
    }
}
- (void)loadDownloadLengths {
    [self stopLengthProbes];NSUInteger generation=self.downloadGeneration;
    self.downloadLengths=[NSMutableDictionary dictionary];self.downloadReceived=[NSMutableDictionary dictionary];self.lengthProbes=[NSMutableArray array];
    self.rateSampleTime=0;self.bytesPerSecond=0;[self refreshPreparationEstimate];
    __weak typeof(self) weakSelf=self;
    for(NSDictionary *file in self.files) {
        NSString *key=file[@"URL"];NSURL *source=[NSURL URLWithString:key];
        if([file[@"Size"] longLongValue]>0){self.downloadLengths[key]=file[@"Size"];continue;}
        NSDictionary *metadata=[NSDictionary dictionaryWithContentsOfURL:[InstallerDownloadDirectory(source,self.job[@"Library"]) URLByAppendingPathComponent:@"Download.plist"]];
        if([metadata[@"SourceURL"] isEqual:key]&&[metadata[@"Length"] isKindOfClass:NSNumber.class]&&[metadata[@"Length"] longLongValue]>0) {self.downloadLengths[key]=metadata[@"Length"];continue;}
        // Headers only: do not download any installer a second time. The same
        // URL mapping as VIMDownload keeps development on the mock server.
        NSMutableURLRequest *request=[NSMutableURLRequest requestWithURL:[VIMInstallerCatalog downloadURLForAppleURL:source] cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:15];
        request.HTTPMethod=@"HEAD";[request setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
        NSURLSessionDataTask *task=[NSURLSession.sharedSession dataTaskWithRequest:request completionHandler:^(NSData *data,NSURLResponse *response,NSError *error){
            dispatch_async(dispatch_get_main_queue(),^{
                typeof(self) self=weakSelf;if(!self||generation!=self.downloadGeneration)return;
                if(!error&&[response isKindOfClass:NSHTTPURLResponse.class]&&[(NSHTTPURLResponse *)response statusCode]==200&&response.expectedContentLength>0&&response.expectedContentLength<=100LL*1024*1024*1024) {
                    // A GET response already observed is more authoritative
                    // than a delayed HEAD. Refresh the bar as well as its text.
                    if([self.downloadLengths[key] longLongValue]<=0)self.downloadLengths[key]=@(response.expectedContentLength);
                    if(self.fileIndex<self.files.count) {
                        NSString *current=self.files[self.fileIndex][@"URL"];
                        double fraction=VIMCreationDownloadFraction([self.downloadReceived[current] longLongValue],-1,[self.downloadLengths[current] longLongValue]);
                        [self updateOverallProgress:[self downloadProgressForFileFraction:fraction]];
                    }
                    [self refreshDownloadDetail];
                }
            });
        }];[self.lengthProbes addObject:task];[task resume];
    }
}
- (void)refreshDownloadDetail {
    int64_t received=0,total=0;BOOL known=self.files.count>0;
    for(NSDictionary *file in self.files) {
        NSString *key=file[@"URL"];received+=[self.downloadReceived[key] longLongValue];
        int64_t length=[self.downloadLengths[key] longLongValue];if(length<=0)known=NO;else total+=length;
    }
    NSString *amount=known?[NSString stringWithFormat:VIMLocalized(@"creation.2f-gb-of-2f-gb", @"%.2f GB of %.2f GB"),received/1e9,total/1e9]:[NSString stringWithFormat:VIMLocalized(@"creation.2f-gb-downloaded", @"%.2f GB downloaded"),received/1e9];
    NSString *rate=self.bytesPerSecond>0?[NSString stringWithFormat:VIMLocalized(@"creation.2f-mb-s", @" (%.2f MB/s)"),self.bytesPerSecond/1e6]:VIMLocalized(@"creation.calculating-speed", @" (Calculating speed…)");
    double seconds=VIMCreationRemainingSeconds([self.job[@"HostInstall"] boolValue],self.downloadOnly,
        known,received,total,self.bytesPerSecond,self.preparationEstimate);
    NSString *remaining=CreationRemainingCopy(seconds);
    if(self.downloadOnly&&known&&received>=total)remaining=VIMLocalized(@"creation.download-complete", @"Download complete");
    self.progressDetail.stringValue=[NSString stringWithFormat:@"%@%@ - %@",amount,rate,remaining];
}
- (double)downloadProgressForFileFraction:(double)fraction {
    // Use the total byte count once all parts report their size. Until then
    // role weights keep multi-part downloads on one continuous bar.
    NSDictionary *weights=@{@"assistant":@.03,@"recovery":@.1,@"esd":@.87};
    BOOL measured=YES;
    for(NSDictionary *file in self.files)
        if([self.downloadLengths[file[@"URL"]] longLongValue]<=0){measured=NO;break;}
    double total=0,completed=0;
    for(NSUInteger index=0;index<self.files.count;index++) {
        NSDictionary *file=self.files[index];
        double weight=measured?[self.downloadLengths[file[@"URL"]] doubleValue]:[weights[file[@"Role"]] doubleValue];
        if(weight<=0)weight=1;
        total+=weight;if(index<self.fileIndex)completed+=weight;else if(index==self.fileIndex)completed+=weight*fraction;
    }
    double boundary=[self.job[@"HostInstall"] boolValue]?.50:.70;
    return total>0?boundary*completed/total:0;
}
- (void)nextFile {
    if(self.fileIndex==self.files.count){
        if(self.downloadOnly){
            [self stopLengthProbes];[self setPhase:@"downloaded"];
            self.status.stringValue=VIMLocalized(@"creation.download-complete", @"Download complete");self.progressDetail.stringValue=VIMLocalized(@"creation.the-installer-download-is-saved-in-your-library-s-downloads", @"The installer download is saved in your library’s Downloads folder.");
            [self updateOverallProgress:1];self.pauseResume.enabled=NO;return;
        }
        [self prepareMedia];return;
    }
    NSURL *source=[NSURL URLWithString:self.files[self.fileIndex][@"URL"]];
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMSimulateArchiveDownloadFailure"]&&
       [@[@"tiger",@"leopard",@"snowleopard"] containsObject:self.job[@"Guest"]]){
        [self stopLengthProbes];[self setPhase:@"failed"];
        [self presentDownloadFailure:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorNotConnectedToInternet userInfo:nil] source:source];return;
    }
    NSError *error=nil;self.transfer=[[VIMDownload alloc] initWithSourceURL:source directory:InstallerDownloadDirectory(source,self.job[@"Library"]) error:&error];
    if(!self.transfer){[self setPhase:@"failed"];[self presentCreationError:error.localizedDescription];return;}
    // Retain the aggregate rate across parts instead of flashing an unknown
    // total ETA at every file boundary. A new acquisition resets it above.
    self.rateSampleTime=0;
    [self setPhase:@"downloading"];
    [self updateOverallProgress:self.overallProgress];
    self.status.stringValue=[NSString stringWithFormat:VIMLocalized(@"ui.downloading.named", @"Downloading %@…"),VIMOperatingSystemName(self.job[@"Guest"])];
    __weak typeof(self) weakSelf=self;
    self.transfer.progress=^(int64_t received,int64_t total){
        typeof(self) self=weakSelf;if(!self)return;
        self.downloadReceived[source.absoluteString]=@(received);if(total>0)self.downloadLengths[source.absoluteString]=@(total);
        NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
        if(self.rateSampleTime==0){self.rateSampleTime=now;self.rateSampleBytes=received;}
        else if(received<self.rateSampleBytes){self.rateSampleTime=now;self.rateSampleBytes=received;self.bytesPerSecond=0;}
        else if(now-self.rateSampleTime>=.5) {
            double rate=(received-self.rateSampleBytes)/(now-self.rateSampleTime);
            self.bytesPerSecond=self.bytesPerSecond>0?.7*self.bytesPerSecond+.3*rate:rate;self.rateSampleTime=now;self.rateSampleBytes=received;
        }
        double fraction=VIMCreationDownloadFraction(received,total,[self.downloadLengths[source.absoluteString] longLongValue]);
        [self updateOverallProgress:[self downloadProgressForFileFraction:fraction]];
        self.status.stringValue=[NSString stringWithFormat:VIMLocalized(@"ui.downloading.named", @"Downloading %@…"),VIMOperatingSystemName(self.job[@"Guest"])];
        [self refreshDownloadDetail];
    };
    [self.transfer startWithCompletion:^(NSURL *file,NSError *failure,BOOL paused){
        typeof(self) self=weakSelf;if(!self)return;self.transfer=nil;
        if([self finishCancellation]||[self completeTermination])return;
        NSDictionary *record=self.files[self.fileIndex];
        // Availability/transport failures of optional Apple updates must not
        // prevent the base install. Local disk/write failures remain failures.
        BOOL optionalUnavailable=VIMOptionalUpdateDownloadUnavailable(failure);
        if(!paused&&optionalUnavailable&&[record[@"Optional"] boolValue]) {
            self.job[@"HostUpdateNotice"]=@{@"Status":@"original-system-kept",
                @"Reason":VIMLocalized(@"vimnewmachinewindow.additional-system-updates-could-not-be-downloaded-the-original", @"Additional system updates could not be downloaded. The original system was kept.")};
            [self.job removeObjectForKey:@"HostUpdateFiles"];
            NSMutableArray *base=[NSMutableArray array];
            for(NSDictionary *entry in self.files) {
                if(![entry[@"Optional"] boolValue])[base addObject:entry];
                else [self.inputs removeObjectForKey:entry[@"Role"]];
            }
            self.files=base;self.fileIndex=base.count;[self saveJob];[self nextFile];return;
        }
        if(paused||failure){[self stopLengthProbes];[self setPhase:failure?@"failed":@"paused"];if(failure)[self presentDownloadFailure:failure source:source];else self.status.stringValue=VIMLocalized(@"creation.download-paused", @"Download paused");[self.progress stopAnimation:nil];return;}
        NSDictionary *attributes=[NSFileManager.defaultManager attributesOfItemAtPath:file.path error:nil];
        if(attributes[NSFileSize])self.downloadReceived[source.absoluteString]=self.downloadLengths[source.absoluteString]=attributes[NSFileSize];
        [self updateOverallProgress:[self downloadProgressForFileFraction:1]];
        self.inputs[self.files[self.fileIndex][@"Role"]]=file;self.fileIndex++;[self nextFile];
    }];
}
/// Earlier failed, paused or superseded attempts are never resumed (each run
/// uses a new directory). Keep only attempts whose media a Mac still boots.
static void VIMRemoveAbandonedPreparation(NSURL *root,NSURL *library,NSString *jobMedia,NSString *jobInstaller) {
    NSFileManager *fm=NSFileManager.defaultManager;
    NSMutableSet *referenced=[NSMutableSet set];
    if(jobMedia.length)[referenced addObject:jobMedia.stringByResolvingSymlinksInPath];
    if(jobInstaller.length)[referenced addObject:jobInstaller.stringByResolvingSymlinksInPath];
    NSArray *packages=[fm contentsOfDirectoryAtURL:[VIMLibraryLocation machinesURLForLibrary:library] includingPropertiesForKeys:nil options:0 error:nil];
    if(!packages)return; // Offline/unreadable library: never infer unused media.
    for(NSURL *package in packages) {
        if(![package.pathExtension isEqual:@"vintelmac"])continue;
        NSDictionary *config=[NSDictionary dictionaryWithContentsOfURL:[package URLByAppendingPathComponent:@"Machine.plist"]];
        NSString *media=config[@"InstallerMedia"];
        if(!config)return; // Unreadable configuration: keep everything.
        if([media isKindOfClass:NSString.class]&&media.isAbsolutePath)[referenced addObject:media.stringByResolvingSymlinksInPath];
    }
    for(NSURL *attempt in [fm contentsOfDirectoryAtURL:root includingPropertiesForKeys:nil options:0 error:nil]?:@[]) {
        // Completed products can be reused and may be between preparation and
        // publication in a different app process. Never treat them as scratch.
        if([fm fileExistsAtPath:[attempt URLByAppendingPathComponent:@"Media/Media.plist"].path]||
           [fm fileExistsAtPath:[attempt URLByAppendingPathComponent:@"Assembly/Assembly.plist"].path])continue;
        NSString *prefix=[attempt.URLByResolvingSymlinksInPath.path stringByAppendingString:@"/"];
        BOOL used=NO;for(NSString *path in referenced)if([path hasPrefix:prefix])used=YES;
        if(!used&&[[NSUUID alloc] initWithUUIDString:attempt.lastPathComponent])[fm removeItemAtURL:attempt error:nil];
    }
}
- (void)prepareMedia {
    if([self.job[@"HostInstall"] boolValue]){[self prepareHostInstalledSystem];return;}
    [self stopLengthProbes];
    [self setPhase:@"preparing"];
    self.status.stringValue=VIMLocalized(@"creation.checking-download-and-preparing-your-mac", @"Checking download and preparing your Mac…");[self updateOverallProgress:.70];
    VIMInstallerAssembly *worker=[VIMInstallerAssembly new];self.assembly=worker;
    NSString *guest=self.job[@"Guest"];NSDictionary *inputs=[self.inputs copy];NSString *existingInstaller=[self.job[@"SourceInstaller"] copy];
    NSString *preparedInput=[self.job[@"PreparedInstaller"] copy];
    NSURL *root=[VIMLibraryLocation installersURLForMachines:[NSURL fileURLWithPath:self.job[@"Library"]]];
    NSURL *attempt=[root URLByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSError *lockError=nil;NSFileManager *fm=NSFileManager.defaultManager;
    if(![fm createDirectoryAtURL:root withIntermediateDirectories:YES attributes:nil error:&lockError]){self.assembly=nil;[self setPhase:@"failed"];[self presentCreationError:lockError.localizedDescription];return;}
    int preparationLock=open([root URLByAppendingPathComponent:@".Preparation.lock"].fileSystemRepresentation,O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);struct stat lockInfo;
    if(preparationLock<0||fstat(preparationLock,&lockInfo)||!S_ISREG(lockInfo.st_mode)||lockInfo.st_nlink!=1||flock(preparationLock,LOCK_EX|LOCK_NB)) {
        if(preparationLock>=0)close(preparationLock);self.assembly=nil;[self setPhase:@"failed"];[self presentCreationError:VIMLocalized(@"creation.another-mac-is-preparing-an-installer-in-this-library-try", @"Another Mac is preparing an installer in this library. Try again when it finishes.")];return;
    }
    VIMRemoveAbandonedPreparation(root,[NSURL fileURLWithPath:self.job[@"Library"]],self.job[@"Media"],existingInstaller);
    worker.progress=^(NSString *stage){self.status.stringValue=stage;};
    worker.workProgress=^(double fraction){[self updateOverallProgress:.70+.30*fraction];};
    worker.timeRemaining=^(NSTimeInterval seconds){
        NSInteger minutes=MAX(1,(NSInteger)ceil(seconds/60));
        self.progressDetail.stringValue=VIMMinutesRemaining(minutes,YES);
    };
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSError *error=nil;NSURL *installer=nil;
        if([NSFileManager.defaultManager createDirectoryAtURL:attempt withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:&error]) {
            if(existingInstaller)installer=[NSURL fileURLWithPath:existingInstaller];
            else installer=[worker assembleGuest:guest files:inputs jobDirectory:[attempt URLByAppendingPathComponent:@"Assembly"] error:&error];
        }
        if(installer&&!existingInstaller) {
            // Persist the replacement input before retiring completed downloads.
            // A cancelled/failed media step resumes from this complete app.
            dispatch_sync(dispatch_get_main_queue(),^{self.job[@"SourceInstaller"]=installer.path;self.job[@"PreparedInstaller"]=installer.path;[self saveJob];});
            // Restore-DVD guests use the download itself as the installer.
            // Only an assembled app supersedes its downloaded inputs here.
            if([installer.pathExtension.lowercaseString isEqual:@"app"])
                [VIMInstallerAssembly retireCompletedDownloads:inputs];
        }
        NSURL *media=nil;
        if(installer&&!worker.cancelled)media=VIMIsAssistantGuest(guest)?
            [worker createAssistantMediaFromInstaller:installer guest:guest jobDirectory:[attempt URLByAppendingPathComponent:@"Media"] error:&error]:
            [worker createRecoveryMediaFromInstaller:installer guest:guest jobDirectory:[attempt URLByAppendingPathComponent:@"Media"] error:&error];
        if(media) {
            // Publish the replacement first; keep potentially slow exFAT
            // deletion off AppKit's main thread, including multi-GB app data.
            dispatch_sync(dispatch_get_main_queue(),^{self.installer=media;self.job[@"Media"]=media.path;[self saveJob];});
            NSString *prepared=existingInstaller?preparedInput:installer.path;
            if(![NSUserDefaults.standardUserDefaults boolForKey:@"VIMKeepInstallers"]&&prepared) {
                NSURL *app=[NSURL fileURLWithPath:prepared],*assembly=app.URLByDeletingLastPathComponent,*oldAttempt=assembly.URLByDeletingLastPathComponent;
                struct stat appInfo,assemblyInfo,attemptInfo;
                if([assembly.lastPathComponent isEqual:@"Assembly"]&&[[NSUUID alloc] initWithUUIDString:oldAttempt.lastPathComponent]&&
                   [oldAttempt.URLByDeletingLastPathComponent.URLByResolvingSymlinksInPath.path isEqual:root.URLByResolvingSymlinksInPath.path]&&
                   !lstat(oldAttempt.fileSystemRepresentation,&attemptInfo)&&S_ISDIR(attemptInfo.st_mode)&&
                   !lstat(assembly.fileSystemRepresentation,&assemblyInfo)&&S_ISDIR(assemblyInfo.st_mode)&&
                   !lstat(app.fileSystemRepresentation,&appInfo)&&S_ISDIR(appInfo.st_mode)&&[NSFileManager.defaultManager removeItemAtURL:assembly error:nil])
                    dispatch_sync(dispatch_get_main_queue(),^{[self.job removeObjectsForKeys:@[@"SourceInstaller",@"PreparedInstaller"]];[self saveJob];});
            }
        }
        dispatch_async(dispatch_get_main_queue(),^{
            worker.progress=nil;worker.workProgress=nil;worker.timeRemaining=nil;self.assembly=nil;[self.progress stopAnimation:nil];
            close(preparationLock);
            if([self finishCancellation]||[self completeTermination])return;
            if(!media){[self setPhase:worker.cancelled?@"paused":@"failed"];if(!worker.cancelled)[self presentCreationTitle:VIMLocalized(@"creation.the-installer-couldn-t-be-prepared", @"The installer couldn’t be prepared") detail:[NSString stringWithFormat:@"%@\n\n%@",error.localizedDescription?:VIMLocalized(@"creation.preparation-could-not-finish", @"Preparation could not finish."),error.localizedRecoverySuggestion?:VIMLocalized(@"creation.your-downloads-are-saved-try-again-to-resume-setup", @"Your downloads are saved. Try again to resume setup.")]];else self.status.stringValue=VIMLocalized(@"creation.preparation-paused", @"Preparation paused");return;}
            [self updateOverallProgress:1];self.progressDetail.stringValue=VIMLocalized(@"creation.installer-ready-creating-your-virtual-mac", @"Installer ready. Creating your virtual machine.");[self create:nil];
        });
    });
}
- (void)openHostInstalledMachine:(VIMMachine *)machine {
    self.job[@"Machine"]=machine.URL.path;[self saveJob];
    [VIMAutomaticSetup removePasswordForIdentifier:self.job[@"Identifier"] error:nil];
    NSError *error=nil;
    if([VIMSession openMachine:machine error:&error]){
        NSDictionary *receipt=[NSDictionary dictionaryWithContentsOfURL:[machine.URL URLByAppendingPathComponent:@"State/HostAssembly.plist"]];
        NSDictionary *notice=receipt[@"HostUpdateNotice"];
        [self finishJob];[self close];
        if(notice) {
            NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"vimnewmachinewindow.your-mac-is-ready-without-the-optional-updates", @"Your Mac is ready without the optional updates");
            alert.informativeText=VIMLocalized(@"vimnewmachinewindow.the-original-system-was-installed-successfully-but-additional-system", @"The original system was installed successfully, but additional system updates could not be applied. You can check Software Update inside your virtual machine later.");
            VIMSetInstallerAlertIcon(alert,machine.guest);[alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
            VIMPresentAlert(alert,NSApp.keyWindow,nil);
        }
        return;
    }
    [self setPhase:@"failed"];
    [self presentCreationError:[NSString stringWithFormat:VIMLocalized(@"creation.your-mac-was-saved-in-the-library-but-could-not", @"Your Mac was saved in the library, but could not start: %@"),error.localizedDescription?:VIMLocalized(@"vimnewmachinewindow.try-starting-it-from-the-library", @"Try starting it from the library.")]];
}
- (void)prepareHostInstalledSystem {
    [self stopLengthProbes];
    // Older saved jobs acquire one snapshot when resuming. Later retries keep
    // it, even if the host's language or time zone changes in the meantime.
    if(!self.job[@"HostLocale"]){self.job[@"HostLocale"]=VIMCaptureGuestLocale();[self saveJob];}
    NSDictionary *job=[self.job copy],*profile=job[@"AutomaticSetup"];
    NSString *guest=job[@"Guest"];
    NSURL *program=HostInstallWorker(guest);
    if(!program||![NSFileManager.defaultManager isExecutableFileAtPath:program.path]) {
        [self setPhase:@"failed"];[self presentCreationError:VIMLocalized(@"vimnewmachinewindow.this-build-does-not-have-the-required-host-installer", @"This build does not have the required host installer. Your original installer was kept.")];return;
    }
    NSUUID *identifier=[[NSUUID alloc] initWithUUIDString:job[@"Identifier"]];
    if(!identifier){[self setPhase:@"failed"];[self presentCreationError:VIMLocalized(@"vimnewmachinewindow.the-saved-creation-job-is-invalid", @"The saved creation job is invalid.")];return;}
    NSMutableDictionary *media=[NSMutableDictionary dictionary];
    for(NSString *role in self.inputs)media[role]=[self.inputs[role] path];
    if(job[@"SourceInstaller"])media[@"installer"]=job[@"SourceInstaller"];
    NSURL *library=[NSURL fileURLWithPath:job[@"Library"]],*machines=[VIMLibraryLocation machinesURLForLibrary:library];
    NSURL *work=[machines URLByAppendingPathComponent:[@".host-install-" stringByAppendingString:identifier.UUIDString] isDirectory:YES];
    VIMInstallerAssembly *worker=[VIMInstallerAssembly new];self.assembly=worker;
    self.job[@"HostInstallDownloadComplete"]=@YES;
    // A paused or failed attempt keeps its download, not its partial disk.
    self.overallProgress=.50;self.job[@"Progress"]=@.50;
    [self setPhase:@"preparing"];[self updateOverallProgress:.50];
    self.status.stringValue=VIMLocalized(@"vimnewmachinewindow.preparing-the-installed-system", @"Preparing the installed system…");
    [self refreshPreparationEstimate];self.progressDetail.stringValue=CreationRemainingCopy(self.preparationEstimate);
    __weak typeof(self) weakSelf=self;
    worker.progress=^(NSString *stage){
        typeof(self) window=weakSelf;
        if(window.assembly==worker)window.status.stringValue=stage;
    };
    worker.workProgress=^(double fraction){
        typeof(self) window=weakSelf;
        if(window.assembly==worker)[window updateOverallProgress:.50+.50*fraction];
    };
    worker.timeRemaining=^(NSTimeInterval seconds){
        typeof(self) window=weakSelf;
        if(window.assembly!=worker)return;
        window.progressDetail.stringValue=CreationRemainingCopy(seconds);
    };
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSError *error=nil;VIMMachine *machine=nil;NSFileManager *fm=NSFileManager.defaultManager;
        BOOL canWork=[fm createDirectoryAtURL:machines withIntermediateDirectories:YES attributes:nil error:&error];
        if(canWork)canWork=!mkdir(work.fileSystemRepresentation,0700)||errno==EEXIST;
        struct stat info;
        canWork=canWork&&!lstat(work.fileSystemRepresentation,&info)&&S_ISDIR(info.st_mode);
        int owner=canWork?open([work URLByAppendingPathComponent:@".Worker.lock"].fileSystemRepresentation,
                                O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600):-1;
        if(owner>=0&&!fstat(owner,&info)&&S_ISREG(info.st_mode)&&info.st_nlink==1&&!flock(owner,LOCK_EX|LOCK_NB)) {
            BOOL idle=[VIMInstallerAssembly recoverHostInstallInDirectory:work error:&error];
            NSURL *stage=[work URLByAppendingPathComponent:@"Prepared.vintelmac" isDirectory:YES];
            VIMMachine *(^publish)(NSError **)=^VIMMachine *(NSError **failure){
                return [VIMMachine publishHostInstallJob:work library:library guest:guest name:job[@"Name"]
                    cores:[job[@"CPU"] unsignedIntegerValue] memoryMiB:[job[@"Memory"] unsignedIntegerValue]*1024 error:failure];
            };
            // Recover a result committed just before interruption, without
            // requiring its installer or setup password again.
            if(idle&&!worker.cancelled)machine=publish(&error);
            if(idle&&!machine&&!worker.cancelled&&lstat(stage.fileSystemRepresentation,&info)&&errno==ENOENT) {
                error=nil;
                BOOL cleaned=[VIMInstallerAssembly cleanHostInstallAttemptsInDirectory:work error:&error];
                NSString *password=cleaned?(profile?[VIMAutomaticSetup passwordForIdentifier:profile[@"CredentialIdentifier"] error:&error]:@""):nil;
                NSURL *attempt=[work URLByAppendingPathComponent:NSUUID.UUID.UUIDString isDirectory:YES];
                if(password&&media.count&&[fm createDirectoryAtURL:attempt withIntermediateDirectories:NO attributes:@{NSFilePosixPermissions:@0700} error:&error]) {
                    NSMutableDictionary *request=[@{@"FormatVersion":@1,@"Guest":guest,@"Media":media,@"DiskGiB":job[@"Disk"],
                        @"UserSelectedInstaller":@([job[@"UserSelectedInstaller"] boolValue]),
                        @"DownloadSecurityUpdates":@(VIMHostInstallUpdatesEnabled(job)),
                        @"HostLocale":job[@"HostLocale"],
                        @"CreateAccount":@(profile!=nil),@"Username":profile[@"Username"]?:@"",@"AutomaticLogin":@([profile[@"AutomaticLogin"] boolValue]),
                        @"RemoteLogin":@([profile[@"RemoteLogin"] boolValue]),@"FileSharing":@([profile[@"FileSharing"] boolValue]),
                        @"PassthroughOpenGLEnabled":@([job[@"PassthroughOpenGLEnabled"] boolValue]),
                        @"Application":NSBundle.mainBundle.bundlePath} mutableCopy];
                    [request addEntriesFromDictionary:VIMHostInstallUpdateRequest(job,media)];
                    if([worker runHostInstallWorker:program attempt:attempt request:request password:password error:&error]&&!worker.cancelled) {
                        NSURL *prepared=[attempt URLByAppendingPathComponent:@"Prepared.vintelmac" isDirectory:YES];
                        if(!VIMPublishPreparedPackage(prepared.fileSystemRepresentation,stage.fileSystemRepresentation))machine=publish(&error);
                        else error=[NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"vimnewmachinewindow.the-host-installer-did-not-leave-a-complete-prepared", @"The host installer did not leave a complete prepared disk.")}];
                    }
                }
            }
        }
        if(owner>=0)close(owner);
        dispatch_async(dispatch_get_main_queue(),^{
            worker.progress=nil;worker.workProgress=nil;worker.timeRemaining=nil;
            self.assembly=nil;[self.progress stopAnimation:nil];self.progress.indeterminate=NO;
            if(machine){self.job[@"Machine"]=machine.URL.path;[self saveJob];
                [VIMAutomaticSetup removePasswordForIdentifier:job[@"Identifier"] error:nil];}
            if([self finishCancellation]||[self completeTermination])return;
            if(worker.cancelled) {
                [self setPhase:@"paused"];self.status.stringValue=VIMLocalized(@"creation.preparation-paused", @"Preparation paused");
                self.progressDetail.stringValue=VIMLocalized(@"vimnewmachinewindow.your-download-is-saved-resume-to-start-preparation-again", @"Your download is saved. Resume to start preparation again.");
                return;
            }
            if(!machine){[self setPhase:@"failed"];[self presentHostInstallFailure:error];return;}
            [self updateOverallProgress:1];[self openHostInstalledMachine:machine];
        });
    });
}
- (void)pause:(id)sender {
    [self stopLengthProbes];
    [self setPhase:@"stopping"];
    if(self.assembly){self.assembly.cancelled=YES;self.status.stringValue=VIMLocalized(@"creation.stopping-preparation-safely", @"Stopping preparation safely…");}
    else [self.transfer pause];
}
- (NSAlert *)cancellationAlert {
    NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"creation.are-you-sure-you-want-to-cancel-creating-this-mac", @"Are you sure you want to cancel creating this Mac?");
    VIMSetInstallerAlertIcon(alert,CreationGuests()[self.system.indexOfSelectedItem]);
    alert.informativeText=VIMLocalized(@"creation.downloaded-files-and-any-mac-already-created-will-be-kept", @"Downloaded files and any Mac already created will be kept.");
    // AppKit lays out the first button on the right. Keep No on the left and
    // make it the safe Return-key default, as in the reference confirmation.
    [alert addButtonWithTitle:VIMLocalized(@"ui.yes", @"Yes")];[alert addButtonWithTitle:VIMLocalized(@"ui.no", @"No")];alert.buttons.firstObject.keyEquivalent=@"";alert.buttons.lastObject.keyEquivalent=@"\r";
    return alert;
}
- (void)cancelSetup:(id)sender {
    [self confirmCancellationClosing:NO];
}
- (void)confirmCancellationClosing:(BOOL)closing {
    if(self.creating||self.window.attachedSheet)return;
    self.closeAfterCancellation=closing;
    NSAlert *alert=[self cancellationAlert];
    VIMPresentAlert(alert,self.window,^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn||self.creating){self.closeAfterCancellation=NO;return;}
        self.cancelling=YES;
        if(self.transfer||self.assembly)[self pause:nil];else [self finishCancellation];
    });
}
- (BOOL)finishCancellation {
    if(!self.cancelling)return NO;
    BOOL close=self.closeAfterCancellation;self.closeAfterCancellation=NO;
    self.cancelling=NO;[self finishJob];[self.progress stopAnimation:nil];[self showChoices:nil];
    if(close)[self.window close];
    [self completeTermination];return YES;
}
- (BOOL)completeTermination {
    if(!self.terminationCompletion)return NO;
    // Preserve active intent for launch recovery, except an explicit user pause.
    if(self.job){self.job[@"Phase"]=self.resumeAfterTermination?@"downloading":@"paused";[self saveJob];}
    void (^completion)(void)=self.terminationCompletion;self.terminationCompletion=nil;dispatch_async(dispatch_get_main_queue(),completion);return YES;
}
- (void)finishJob {
    [self stopLengthProbes];self.pendingFailure=nil;self.pendingFailureTitle=nil;self.pendingSetupLog=nil;self.showingProgress=NO;
    self.sleepActivity=nil;
    if(!self.job[@"Machine"]&&self.job[@"AutomaticSetup"])
        [VIMAutomaticSetup removePasswordForIdentifier:self.job[@"Identifier"] error:NULL];
    [NSUserDefaults.standardUserDefaults removeObjectForKey:self.downloadOnly?@"VIMInstallerDownloadJob":@"VIMCreationJob"];
    self.job=nil;self.installer=nil;self.overallProgress=0;self.downloadOnly=NO;
    [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
}
- (void)create:(id)sender {
    if(self.creating)return;
    NSString *guest=CreationGuests()[self.system.indexOfSelectedItem];
    NSString *name=[self.nameField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSScanner *scanner=[NSScanner scannerWithString:self.diskField.stringValue];long long size=0;
    if(!self.installer||!name.length||![scanner scanLongLong:&size]||!scanner.isAtEnd||size<40||size>2048){
        [self setPhase:@"failed"];
        [self presentCreationError:VIMLocalized(@"creation.choose-an-installer-enter-a-name-and-use-a-disk", @"Choose an installer, enter a name, and use a disk size from 40 to 2048 GB.")];return;
    }
    NSURL *runtime=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"Runtime"];
    NSURL *firmware=[runtime URLByAppendingPathComponent:[@"Firmware" stringByAppendingPathComponent:guest]];
    NSURL *code=[firmware URLByAppendingPathComponent:@"CODE.fd"];
    NSURL *vars=[firmware URLByAppendingPathComponent:@"VARS.fd"];
    NSURL *common=[runtime URLByAppendingPathComponent:@"Firmware/Common"];
    if(![NSFileManager.defaultManager fileExistsAtPath:code.path])code=[common URLByAppendingPathComponent:@"CODE.fd"];
    NSURL *boot=[common URLByAppendingPathComponent:@"EFI.img"];
    if(![NSFileManager.defaultManager fileExistsAtPath:boot.path])boot=[firmware URLByAppendingPathComponent:@"EFI.img"];
    NSURL *image=[runtime URLByAppendingPathComponent:@"bin/qemu-img"];
    NSString *root=VIMDevelopmentSourceRoot();
    if(root.length) {
        NSURL *source=[NSURL fileURLWithPath:root isDirectory:YES];
        firmware=[source URLByAppendingPathComponent:[@"Build/DevelopmentFirmware" stringByAppendingPathComponent:guest]];
        code=[firmware URLByAppendingPathComponent:@"CODE.fd"];vars=[firmware URLByAppendingPathComponent:@"VARS.fd"];
        // Development uses the same quiet GPT/ESP image as packaged builds,
        // not the legacy optical boot media with a visible desktop volume.
        boot=[source URLByAppendingPathComponent:[NSString stringWithFormat:@"Build/DevelopmentFirmware/%@/EFI.img",guest]];
        image=[source URLByAppendingPathComponent:@"Build/qemu/build-arm64-pvg/qemu-img"];
    }
    for(NSURL *file in @[code,vars,boot,image])if(![NSFileManager.defaultManager fileExistsAtPath:file.path]){
        [self setPhase:@"failed"];
        [self presentCreationError:[NSString stringWithFormat:VIMLocalized(@"creation.this-build-is-missing-a-creation-resource", @"This build is missing a creation resource: %@"),file.lastPathComponent]];return;
    }
    NSURL *library=self.job?[NSURL fileURLWithPath:self.job[@"Library"]]:VIMLibraryLocation.currentURL,*installer=self.installer;
    self.creating=YES;self.createButton.enabled=self.chooseButton.enabled=self.system.enabled=self.nameField.enabled=self.diskField.enabled=NO;
    [self setPhase:@"creating"];
    self.status.stringValue=VIMLocalized(@"creation.creating-macintosh-hd", @"Creating Macintosh HD.");
    [self.progress startAnimation:nil];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        NSError *error=nil;
        VIMMachine *machine=[VIMMachine createGuest:guest name:name diskGiB:(NSUInteger)size library:library
            firmware:code nvram:vars bootMedia:boot installer:installer qemuImage:image error:&error];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.creating=NO;self.createButton.enabled=self.chooseButton.enabled=self.system.enabled=self.nameField.enabled=self.diskField.enabled=YES;
            [self.progress stopAnimation:nil];
            if(!machine){[self setPhase:@"failed"];[self presentCreationError:error.localizedDescription?:VIMLocalized(@"creation.could-not-create-this-mac", @"Could not create this Mac.")];return;}
            self.job[@"Machine"]=machine.URL.path;[self saveJob];
            NSError *settingsError=nil;
            if(self.job[@"AutomaticSetup"]&&![machine saveAutomaticSetup:self.job[@"AutomaticSetup"] error:&settingsError]) {
                [self setPhase:@"failed"];[self presentCreationError:settingsError.localizedDescription];return;
            }
            if(![machine saveSettings:@{@"CPUCount":self.job[@"CPU"]?:@4,@"MemoryMiB":@([self.job[@"Memory"] integerValue]*1024)} error:&settingsError]) {
                [self setPhase:@"failed"];[self presentCreationError:settingsError.localizedDescription];return;
            }
            [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
            self.status.stringValue=[NSString stringWithFormat:VIMLocalized(@"creation.your-mac-is-ready-to-install", @"Your Mac is ready to install %@."),VIMOperatingSystemName(guest)];
            NSError *launchError=nil;
            if([VIMSession openMachine:machine error:&launchError]){[self finishJob];[self close];}
            else {[self setPhase:@"failed"];[self presentCreationError:[NSString stringWithFormat:VIMLocalized(@"creation.your-mac-was-saved-in-the-library-but-could-not", @"Your Mac was saved in the library, but could not start: %@"),launchError.localizedDescription]];}
        });
    });
}
@end
